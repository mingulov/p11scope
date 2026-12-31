use crate::attach::identity_iter::{
    ANCHOR_DUP, ANCHOR_OK, KIND_ANCHOR, KIND_END, RECORD_MAGIC, RECORD_VERSION,
};
use crate::fixture_guard::DieWithParent as _;
use scopekit_procfs::maps::MapEntry;
use std::cell::{Cell, RefCell};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::rc::Rc;

fn opened(dir: &std::path::Path, name: &str) -> (File, ExaminedObject) {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dir.join(name))
        .unwrap();
    file.set_len(4096).unwrap();
    file.write_at(b"original", 0).unwrap();
    let meta = file.metadata().unwrap();
    let identity = StatFileId::from_word(meta.dev(), meta.ino(), None);
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: libc::major(meta.dev()) as u64,
            minor: libc::minor(meta.dev()) as u64,
        },
        inode: meta.ino(),
    };
    (
        file,
        ExaminedObject {
            key,
            identity,
            key_is_identity: false,
        },
    )
}

fn custody(cap: usize, callers: BTreeMap<ObjectKey, usize>) -> ExaminedCustody {
    ExaminedCustody::new(
        ReservationOwner::for_examined(SegmentPolicy::from_headroom(64, 0, 0), cap),
        callers,
    )
}

fn fixture_session() -> IdentitySession {
    IdentitySession {
        object: SessionObject::Fixture {
            _object: tempfile::tempfile().unwrap(),
            anchor: anchor_stream(&[(0, ANCHOR_OK, 0)]),
            target: b"fixture target bytes".to_vec(),
            config: None,
            fail_config: false,
            fail_config_after: 0,
            reads: Cell::new(0),
            target_steps: RefCell::new(std::collections::VecDeque::new()),
            target_trace: Arc::new(std::sync::Mutex::new(FixtureRunTrace::default())),
            scope_words: RefCell::new(BTreeMap::new()),
            target_run_limit: std::time::Duration::from_secs(3600),
        },
        scope: crate::attach::identity_iter::ScopeBitmap::default(),
        generation: 0,
        token: Arc::new(()),
        binding: None,
        sticky: None,
        consecutive_deadlines: 0,
        fallback: KernelFallbackLedger::default(),
    }
}

fn owner_counterexample(case: usize) {
    let dir = tempfile::tempdir().unwrap();
    let pins = PinnedObjects::empty();
    let prepare = |name: &str| {
        let (file, examined) = opened(dir.path(), name);
        let mut custody = custody(1, BTreeMap::new());
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, examined, file));
        AnchorPass::prepare(&pins, [], custody)
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    session.replace_scope(&[std::process::id()]).unwrap();
    let mut pass = prepare("first.so");
    match case {
        0 => {} // An uninstalled arena never authorizes a target run.
        1 => {
            pass = session.install_unowned_for_test(pass, 1, deadline).unwrap();
            let mut foreign = fixture_session();
            foreign.replace_scope(&[std::process::id()]).unwrap();
            session = foreign;
        }
        2 => {
            pass = session.install_unowned_for_test(pass, 1, deadline).unwrap();
            if let SessionObject::Fixture { anchor, .. } = &mut session.object {
                for record in anchor.as_chunks_mut::<32>().0 {
                    record[28..32].copy_from_slice(&2u32.to_le_bytes());
                }
            }
            let other = session
                .install_unowned_for_test(prepare("second.so"), 2, deadline)
                .unwrap();
            drop(other);
        }
        3 => {
            let installed = session.install_unowned_for_test(pass, 1, deadline).unwrap();
            let mapping = anchor_mapping(installed.arena.as_ref().unwrap().base());
            drop(installed);
            assert!(!anchor_mapping_held(&mapping));
            pass = prepare("second.so");
        }
        _ => {
            if let SessionObject::Fixture { fail_config, .. } = &mut session.object {
                *fail_config = true;
            }
            assert!(session.install_unowned_for_test(pass, 1, deadline).is_err());
            pass = prepare("second.so");
        }
    }
    let before = match &session.object {
        SessionObject::Fixture { reads, .. } => reads.get(),
        _ => unreachable!(),
    };
    assert!(
        pass.read_run(&session, RunKind::Target, None, deadline, 128)
            .is_err(),
        "case {case}: a pass read another or absent installation"
    );
    let after = match &session.object {
        SessionObject::Fixture { reads, .. } => reads.get(),
        _ => unreachable!(),
    };
    assert_eq!(before, after, "refused ownership performed iterator I/O");
}

#[test]
fn d3b_uninstalled_pass_cannot_read_ready_session() {
    owner_counterexample(0);
}
#[test]
fn d3b_foreign_session_cannot_read_installed_pass() {
    owner_counterexample(1);
}
#[test]
fn d3b_superseded_installation_cannot_read_old_pass() {
    owner_counterexample(2);
}
#[test]
fn d3b_released_installation_cannot_read_new_pass() {
    owner_counterexample(3);
}
#[test]
fn d3b_failed_installation_cannot_authorize_next_pass() {
    owner_counterexample(4);
}

#[test]
fn d3b_owned_installation_reads_only_while_custody_is_live() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "held.so");
    let held_fd = FdToken::of(&file);
    let mut custody = custody(1, BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, file));
    let pins = PinnedObjects::empty();
    let pass = AnchorPass::prepare(&pins, [], custody);
    let mut session = fixture_session();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut installed = session.install_anchors(pass, 1, deadline).unwrap();
    assert!(fd_open(held_fd));
    assert_eq!(
        installed.read_target(None, deadline, 128).unwrap(),
        b"fixture target bytes"
    );
    assert!(installed.read_target(None, deadline, 1).is_err());
    assert!(
        fd_open(held_fd),
        "failed target released custody before guard drop"
    );
    drop(installed);
    assert!(!fd_open(held_fd));
    assert!(session.binding.is_none());
    assert!(!session.scope.ready());
}

/// A nested install runs only the anchor program, which never reads the
/// scope bitmap, and every nested target run re-establishes the
/// permissive bitmap before reading: the install must skip the
/// selective write (a full clear plus refill, ~131k bpf syscalls,
/// inside the witness deadline) while still authorizing the anchor run.
#[test]
fn nested_install_skips_the_selective_scope_write() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "held.so");
    let mut custody = custody(1, BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, file));
    let pins = PinnedObjects::empty();
    let pass = AnchorPass::prepare(&pins, [], custody);
    let mut session = fixture_session();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let (ready, words) =
        crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), || {
            let installed = session
                .install_anchors(pass, 1, deadline)
                .expect("a nested install authorizes its anchor run");
            let ready = installed.session.scope.ready();
            let words = match &installed.session.object {
                SessionObject::Fixture { scope_words, .. } => scope_words.borrow().clone(),
                SessionObject::Kernel(_) => panic!("a fixture session lost its object"),
            };
            drop(installed);
            (ready, words)
        });
    assert!(
        ready,
        "a write-less install must still authorize the anchor run"
    );
    assert!(words.is_empty(), "a nested install wrote scope: {words:?}");
}

/// The agreed-numbering twin: a non-nested install still installs the
/// selective observer scope the target runs narrow from.
#[test]
fn agreed_install_writes_the_selective_observer_scope() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "held.so");
    let mut custody = custody(1, BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, file));
    let pins = PinnedObjects::empty();
    let pass = AnchorPass::prepare(&pins, [], custody);
    let mut session = fixture_session();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let installed = session
        .install_anchors(pass, 1, deadline)
        .expect("an agreed install authorizes its anchor run");
    assert!(
        installed.session.scope.ready(),
        "an agreed install authorizes its runs"
    );
    match &installed.session.object {
        SessionObject::Fixture { scope_words, .. } => {
            let words = scope_words.borrow();
            assert_eq!(
                words.len(),
                1,
                "an agreed install writes exactly the observer word: {words:?}"
            );
        }
        SessionObject::Kernel(_) => panic!("a fixture session lost its object"),
    }
    drop(installed);
}

fn mapped(address: u64) -> bool {
    let mut residency = 0u8;
    // SAFETY: mincore observes one aligned page and does not dereference it.
    unsafe { libc::mincore(address as *mut libc::c_void, 4096, &mut residency) == 0 }
}

fn anchor_mapping(address: u64) -> MapEntry {
    let maps = std::fs::read("/proc/self/maps").unwrap();
    let entry = scopekit_procfs::maps::parse_maps(&maps)
        .unwrap()
        .into_iter()
        .find(|entry| entry.start <= address && address < entry.end)
        .expect("the live anchor has a mapping");
    assert_ne!(entry.inode, 0, "the anchor maps the retained fixture file");
    entry
}

fn anchor_mapping_held(mapping: &MapEntry) -> bool {
    // The unique fixture remains named, so its inode cannot be recycled while
    // this observation runs. Compare its actual maps key and path; unrelated
    // tests may already have reused the numeric address after arena drop.
    // This is teardown evidence only, never physical-identity or pass authority.
    let maps = std::fs::read("/proc/self/maps").unwrap();
    scopekit_procfs::maps::parse_maps(&maps)
        .unwrap()
        .iter()
        .any(|entry| {
            entry.start < mapping.end
                && mapping.start < entry.end
                && ObjectKey::of(entry) == ObjectKey::of(mapping)
                && entry.raw_path == mapping.raw_path
        })
}

#[test]
fn d3b_reused_anchor_address_cannot_authorize_uninstalled_or_stale_pass() {
    const TEST: &str = "discovery::kernel_identity::tests::d3b_reused_anchor_address_cannot_authorize_uninstalled_or_stale_pass";
    if !crate::test_support::isolation::enter(TEST, "anchor-reuse") {
        return;
    }

    struct ReusedAddress {
        base: *mut libc::c_void,
        len: usize,
    }
    impl Drop for ReusedAddress {
        fn drop(&mut self) {
            // SAFETY: this guard owns exactly the successful mapping below.
            unsafe { libc::munmap(self.base, self.len) };
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let pins = PinnedObjects::empty();
    let prepare = |name: &str| {
        let (file, examined) = opened(dir.path(), name);
        let mut custody = custody(1, BTreeMap::new());
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, examined, file));
        AnchorPass::prepare(&pins, [], custody)
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let installed = session
        .install_unowned_for_test(prepare("released.so"), 1, deadline)
        .unwrap();
    let arena = installed.arena.as_ref().unwrap();
    let address = arena.base();
    let len = arena.len() as usize;
    let mapping = anchor_mapping(address);
    let stale = installed.binding.as_ref().unwrap().clone();
    drop(installed);
    // SAFETY: NOREPLACE claims only an unmapped range. A racing allocation
    // makes the test refuse, never overwrite somebody else's mapping.
    let base = unsafe {
        libc::mmap(
            address as *mut libc::c_void,
            len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    assert_ne!(
        base,
        libc::MAP_FAILED,
        "{}",
        std::io::Error::last_os_error()
    );
    let reused = ReusedAddress { base, len };
    assert_eq!(reused.base.addr() as u64, address);
    assert!(
        mapped(address),
        "a different VMA now occupies the old address"
    );
    assert!(
        !anchor_mapping_held(&mapping),
        "address reuse must not revive the released fixture mapping"
    );

    let mut pass = prepare("uninstalled.so");
    assert_ne!(pass.arena.as_ref().unwrap().base(), address);
    assert!(session.scope.ready() && session.binding.is_some());
    let read_count = || match &session.object {
        SessionObject::Fixture { reads, .. } => reads.get(),
        _ => unreachable!(),
    };
    let before = read_count();
    for binding in [None, Some(stale)] {
        pass.binding = binding;
        assert!(
            pass.read_run(&session, RunKind::Target, None, deadline, 128)
                .is_err(),
            "an occupied old address authorized an uninstalled or stale pass"
        );
        assert_eq!(before, read_count(), "refusal performed iterator I/O");
    }
}

#[test]
fn capture_watched_admitted_aliases_never_reserve_an_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "watched.so");
    drop(file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("watched.so"),
        None,
        1,
        "watched",
    );
    let id = pins.pinned().next().unwrap().id;
    let target = pins.retain_inventory_target(id).unwrap();
    let exclusions = KernelAnchorExclusions::from_targets([&target, &target]);
    assert_eq!(exclusions.files.len(), 1);
    assert!(Arc::ptr_eq(
        exclusions.files.values().next().unwrap(),
        &target.retirement_lease()
    ));
    let alias = ObjectKey {
        inode: examined.key.inode + 1,
        ..examined.key
    };
    let pass = AnchorPass::prepare_excluding(
        &pins,
        [(examined.key, id), (alias, id)],
        custody(0, BTreeMap::new()),
        &exclusions,
    );
    assert!(
        pass.arena.is_none(),
        "watched aliases created an observer mmap"
    );
    assert!(pass.candidates.is_empty());
    assert!(pass.expected_matches.is_empty());
}

#[test]
fn capture_watched_examined_file_alias_never_reserves_an_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let (file, mut examined) = opened(dir.path(), "watched.so");
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("watched.so"),
        None,
        1,
        "watched",
    );
    let id = pins.pinned().next().unwrap().id;
    let target = pins.retain_inventory_target(id).unwrap();
    let exclusions = KernelAnchorExclusions::from_targets([&target]);
    // Script only a differently exposed maps key. The actual opened file
    // remains the same retained inode, including when its metadata changes.
    examined.key.inode += 1;
    file.set_len(8192).unwrap();
    assert!(!target.check_unchanged().unwrap());
    let exclusions_after_change = KernelAnchorExclusions::from_targets([&target]);
    for exclusions in [&exclusions, &exclusions_after_change] {
        let mut held = custody(1, BTreeMap::new());
        let scan = held.begin_scan();
        assert!(held.offer_for_test(scan, examined, file.try_clone().unwrap()));
        let pass = AnchorPass::prepare_excluding(&pins, [], held, exclusions);
        assert!(
            pass.arena.is_none(),
            "examined alias mapped a watched inode"
        );
        assert!(pass.candidates.is_empty());
        assert!(pass.expected_examined.is_empty());
    }
}

#[test]
fn capture_watched_key_collision_only_excludes_acceleration() {
    let dir = tempfile::tempdir().unwrap();
    let (watched_file, watched) = opened(dir.path(), "watched.so");
    drop(watched_file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("watched.so"),
        None,
        1,
        "watched",
    );
    let target = pins
        .retain_inventory_target(pins.pinned().next().unwrap().id)
        .unwrap();
    let exclusions = KernelAnchorExclusions::from_targets([&target]);
    let (foreign_file, mut foreign) = opened(dir.path(), "foreign.so");
    assert_ne!(foreign.identity, watched.identity);
    foreign.key = watched.key;
    let (unrelated_file, unrelated) = opened(dir.path(), "unrelated.so");
    let mut held = custody(2, BTreeMap::new());
    let scan = held.begin_scan();
    assert!(held.offer_for_test(scan, foreign, foreign_file));
    assert!(held.offer_for_test(scan, unrelated, unrelated_file));
    let pass = AnchorPass::prepare_excluding(&pins, [], held, &exclusions);
    assert_eq!(pass.candidates.len(), 1);
    assert_eq!(pass.candidates[0].keys, BTreeSet::from([unrelated.key]));
    let mut session = fixture_session();
    let installed = session
        .install_anchors(
            pass,
            1,
            std::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .unwrap();
    let pass = installed.pass.as_ref().unwrap();
    assert_eq!(
        pass.expected_examined[&unrelated.key],
        BTreeSet::from([Slot(0)])
    );
    assert!(!pass.expected_examined.contains_key(&watched.key));
}

#[test]
fn d3b_pinned_files_precede_examined_and_are_borrowed_without_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let (file, admitted) = opened(dir.path(), "admitted.so");
    drop(file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("admitted.so"),
        None,
        1,
        "fixture",
    );
    let id = pins.pinned().next().unwrap().id;
    let admitted_file = pins.file_for(id).unwrap();
    let mut custody = custody(2, BTreeMap::new());
    let mut examined_keys = Vec::new();
    for name in ["one.so", "two.so"] {
        let (file, examined) = opened(dir.path(), name);
        examined_keys.push(examined.key);
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, examined, file));
    }
    std::fs::remove_file(dir.path().join("admitted.so")).unwrap();
    let pass = AnchorPass::prepare_limits(
        &pins,
        [(admitted.key, id)],
        custody,
        2,
        2,
        &KernelAnchorExclusions::default(),
    );
    assert_eq!(pass.candidates.len(), 2);
    assert!(std::ptr::eq(pass.candidates[0].file.file(), &*admitted_file));
    assert_eq!(pass.candidates[0].slot, Slot(0));
    let loser = *examined_keys.iter().max().unwrap();
    assert_eq!(pass.fallback[&loser], AnchorDeny::AnchorCap);
    let arena = pass.arena.as_ref().unwrap();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let entries = scopekit_procfs::maps::parse_maps(maps.as_bytes()).unwrap();
    let anchor = entries
        .iter()
        .find(|entry| entry.start == arena.slot_page(0).unwrap())
        .unwrap();
    assert_eq!(anchor.file_offset, 0);
    assert_eq!(&anchor.permissions[..3], b"r--");
    assert_eq!((EXAMINED_ANCHOR_CAP, TOTAL_ANCHOR_CAP), (512, 1024));
    drop(pass);
    assert!(
        admitted_file.metadata().is_ok(),
        "anchor owner closed a borrowed admitted File"
    );
}

#[test]
fn d3b_offer_census_is_bounded_sticky_and_sees_admitted_growth() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(2, BTreeMap::new());
    let owner = custody.owner.clone();
    let (file, examined) = opened(dir.path(), "first.so");
    let fd = FdToken::of(&file);
    let scan = custody.begin_scan();
    assert!(
        custody.offer_with_census(scan, examined, file, || Ok(SegmentPolicy::from_headroom(
            3, 0, 0
        )))
    );
    let (file, other) = opened(dir.path(), "other.so");
    assert!(
        !custody.offer_with_census(scan, other, file, || Ok(SegmentPolicy::from_headroom(
            2, 0, 0
        ))),
        "admitted growth consumed the immediate envelope"
    );
    assert!(
        fd_open(fd),
        "ordinary low headroom discarded earlier complete custody"
    );
    let (file, failed) = opened(dir.path(), "failed.so");
    assert!(
        !custody.offer_with_census(scan, failed, file, || Err(CensusError::Unavailable(
            "injected read/entry failure".into()
        )))
    );
    assert!(!fd_open(fd));
    assert_eq!(owner.snapshot().examined, 0);
    let (file, later) = opened(dir.path(), "later.so");
    assert!(!custody.offer_with_census(scan, later, file, || panic!("census failure was retried")));
    let pins = PinnedObjects::empty();
    let pass = AnchorPass::prepare(&pins, [], custody);
    assert!(pass.candidates.is_empty());
    for key in [examined.key, other.key, failed.key, later.key] {
        assert_eq!(pass.fallback[&key], AnchorDeny::FdHeadroom);
    }
}

#[test]
fn d3b_cap_losing_offer_does_not_enumerate_fds() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "first.so");
    let mut custody = custody(1, BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, file));
    let (file, _) = opened(dir.path(), "other.so");
    assert!(!custody.offer_with_census(scan, examined, file, || panic!(
        "cap-losing offer enumerated FDs"
    )));
}

/// A census timeout refuses one offer without closing custody: the
/// stalled 10 ms census is a scheduling transient, not FD exhaustion,
/// so the member retries next pass while the rest of this pass keeps
/// its anchors (the v7.3.1-n34 trigger).
#[test]
fn d3b_offer_census_timeout_refuses_one_offer_without_closing_custody() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(2, BTreeMap::new());
    let (file, examined) = opened(dir.path(), "first.so");
    let fd = FdToken::of(&file);
    let scan = custody.begin_scan();
    assert!(
        custody.offer_with_census(scan, examined, file, || Ok(SegmentPolicy::from_headroom(
            64, 0, 0
        )))
    );
    // A new scan invalidates the cached census, so the next offer
    // re-takes it and hits the injected stall.
    let scan = custody.begin_scan();
    let (file, stalled) = opened(dir.path(), "stalled.so");
    assert!(
        !custody.offer_with_census(scan, stalled, file, || Err(CensusError::Timeout)),
        "a timed-out census refuses its own offer"
    );
    assert_eq!(
        custody.deny_for(scan, stalled.key),
        Some(AnchorDeny::CensusTimeout),
        "the refusal names the timeout for the witness stage"
    );
    assert!(
        !custody.failed(),
        "a timeout must not close custody for the whole pass"
    );
    assert!(
        fd_open(fd),
        "a timeout must not drop earlier complete custody"
    );
    let (file, later) = opened(dir.path(), "later.so");
    assert!(
        custody.offer_with_census(scan, later, file, || Ok(SegmentPolicy::from_headroom(
            64, 0, 0
        ))),
        "offers after a timeout re-take the census and admit"
    );
}

#[derive(Clone, Copy)]
pub(super) struct FdToken {
    raw: i32,
    dev: u64,
    ino: u64,
}
impl FdToken {
    pub(super) fn of(file: &File) -> Self {
        let meta = file.metadata().unwrap();
        Self {
            raw: file.as_raw_fd(),
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}
fn fd_open(fd: FdToken) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes stat on success; no descriptor ownership changes.
    if unsafe { libc::fstat(fd.raw, stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: successful fstat initialized stat.
    let stat = unsafe { stat.assume_init() };
    // This is an FD-reuse guard for our unique real fixture files, not a
    // physical-identity attribution proof based on inode metadata.
    stat.st_dev == fd.dev && stat.st_ino == fd.ino
}

pub(super) struct ClosedFdEvidence {
    _original: FdToken,
    _path: tempfile::TempPath,
    closed: bool,
}
impl ClosedFdEvidence {
    pub(super) fn capture(original: FdToken, path: tempfile::TempPath) -> Self {
        // The named entry keeps this inode allocated while we check the
        // original descriptor. It retains no additional descriptor.
        let closed = !fd_open(original);
        assert!(closed, "original fixture FD remains open after consumption");
        Self {
            _original: original,
            _path: path,
            closed,
        }
    }

    pub(super) fn was_closed(&self) -> bool {
        // A later descriptor can reuse this number, including another OFD
        // of the same inode. Preserve the physical check made at consumption.
        self.closed
    }
}

#[test]
fn d3c_fd_close_snapshot_survives_rebound_same_inode() {
    const TEST: &str =
        "discovery::kernel_identity::tests::d3c_fd_close_snapshot_survives_rebound_same_inode";
    if !crate::test_support::isolation::enter(TEST, "fd-close-snapshot") {
        return;
    }

    use std::io::{Seek as _, SeekFrom};
    use std::os::fd::{FromRawFd as _, OwnedFd};

    let (mut original, path) = tempfile::NamedTempFile::new().unwrap().into_parts();
    let mut independent = File::open(&path).unwrap();
    original.seek(SeekFrom::Start(13)).unwrap();
    independent.seek(SeekFrom::Start(29)).unwrap();
    assert_eq!(original.stream_position().unwrap(), 13);
    assert_eq!(independent.stream_position().unwrap(), 29);
    let token = FdToken::of(&original);
    let other = FdToken::of(&independent);
    assert_ne!(token.raw, other.raw);
    assert_eq!((token.dev, token.ino), (other.dev, other.ino));
    drop(original);
    let closed = ClosedFdEvidence::capture(token, path);
    assert!(closed.was_closed());

    // SAFETY: this single-test child has closed token.raw and owns the
    // independent source FD. dup2 installs a newly owned destination FD.
    let rebound = unsafe { libc::dup2(independent.as_raw_fd(), token.raw) };
    assert_eq!(rebound, token.raw);
    // SAFETY: successful dup2 returned this unique owned destination FD.
    let mut rebound = File::from(unsafe { OwnedFd::from_raw_fd(rebound) });
    assert_eq!(rebound.stream_position().unwrap(), 29);
    assert!(
        fd_open(token),
        "rebind did not reproduce the old oracle match"
    );
    assert!(
        closed.was_closed(),
        "late FD reuse erased the original close observation"
    );
}

#[test]
#[should_panic(expected = "original fixture FD remains open after consumption")]
fn d3c_fd_close_snapshot_rejects_live_original() {
    let (original, path) = tempfile::NamedTempFile::new().unwrap().into_parts();
    ClosedFdEvidence::capture(FdToken::of(&original), path);
}

fn anchor_stream(outcomes: &[(u32, u32, u64)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for &(slot, outcome, root) in outcomes {
        let mut record = [0u8; 32];
        record[..2].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
        record[2] = RECORD_VERSION;
        record[3] = KIND_ANCHOR;
        record[4..8].copy_from_slice(&slot.to_le_bytes());
        record[8..16].copy_from_slice(&root.to_le_bytes());
        record[24..28].copy_from_slice(&outcome.to_le_bytes());
        record[28..32].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&record);
    }
    let mut end = [0u8; 32];
    end[..2].copy_from_slice(&RECORD_MAGIC.to_le_bytes());
    end[2] = RECORD_VERSION;
    end[3] = KIND_END;
    end[28..32].copy_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&end);
    bytes
}

#[test]
fn d3b_custody_retains_exact_open_file_after_replace_or_unlink() {
    for unlink in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("examined.so");
        let (file, examined) = opened(dir.path(), "examined.so");
        let fd = FdToken::of(&file);
        let mut custody = custody(2, BTreeMap::new());
        let scan = custody.begin_scan();
        assert!(custody.offer_for_test(scan, examined, file));
        if unlink {
            std::fs::remove_file(&path).unwrap();
        } else {
            std::fs::rename(&path, dir.path().join("replaced.so")).unwrap();
            std::fs::write(&path, b"replacement").unwrap();
        }
        let held = &custody.candidates[0];
        assert_eq!(
            held.file.as_raw_fd(),
            fd.raw,
            "custody reconstructed a pathname"
        );
        assert_eq!(held.file.metadata().unwrap().ino(), examined.identity.ino);
        let mut bytes = [0; 8];
        held.file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"original");
        drop(custody);
        assert!(!fd_open(fd), "the exact retained file outlived custody");
    }
}

#[test]
fn d3b_equal_metadata_never_deduplicates_distinct_open_files() {
    let dir = tempfile::tempdir().unwrap();
    let (first, examined) = opened(dir.path(), "first.so");
    let (second, actual_second) = opened(dir.path(), "second.so");
    assert_ne!(
        examined.identity, actual_second.identity,
        "real fixture files are distinct"
    );
    // Script equal metadata only to test the custody policy. This is not a
    // demonstrated filesystem collision or a kernel physical-identity proof.
    let mut custody = custody(2, BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, first));
    assert!(custody.offer_for_test(scan, examined, second));
    assert_eq!(custody.candidates.len(), 2);
    let pins = PinnedObjects::empty();
    let mut pass = AnchorPass::prepare(&pins, [], custody);
    assert_eq!(pass.candidates.len(), 2);
    pass.accept_anchor_run(&anchor_stream(&[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)]), 1)
        .unwrap();
    assert_eq!(
        pass.expected[&examined.key],
        BTreeSet::from([Slot(0), Slot(1)])
    );
    // Only a valid DUP outcome is allowed to collapse the slot expectations.
    pass.accept_anchor_run(&anchor_stream(&[(0, ANCHOR_OK, 0), (1, ANCHOR_DUP, 0)]), 1)
        .unwrap();
    assert_eq!(pass.expected[&examined.key], BTreeSet::from([Slot(0)]));
    assert!(
        pass.accept_anchor_run(&anchor_stream(&[(0, ANCHOR_DUP, 1), (1, ANCHOR_DUP, 0)]), 1)
            .is_err()
    );
    assert!(
        pass.expected.is_empty(),
        "invalid aliases retained previous expectations"
    );
}

#[test]
fn d3b_global_overflow_ranking_is_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let opened: Vec<_> = (0..6)
        .map(|i| opened(dir.path(), &format!("{i}.so")))
        .collect();
    let mut ranks = BTreeMap::new();
    for (i, (_, object)) in opened.iter().enumerate() {
        ranks.insert(object.key, i / 2);
    }
    let mut expected: Vec<_> = ranks.keys().copied().collect();
    expected.sort_by_key(|key| (std::cmp::Reverse(ranks[key]), *key));
    let mut custody = custody(2, ranks);
    let owner = custody.owner.clone();
    for (file, object) in opened {
        let scan = custody.begin_scan();
        custody.offer_for_test(scan, object, file);
    }
    let mut actual: Vec<_> = custody
        .candidates
        .iter()
        .map(|held| held.examined.key)
        .collect();
    actual.sort_unstable();
    let mut wanted = expected[..2].to_vec();
    wanted.sort_unstable();
    assert_eq!(actual, wanted, "global cap or rank multiplied per member");
    assert_eq!(
        (owner.snapshot().examined, owner.snapshot().peak_examined),
        (2, 2)
    );
    let pins = PinnedObjects::empty();
    let pass = AnchorPass::prepare(&pins, [], custody);
    assert_eq!(pass.candidates.len(), 2);
    assert_eq!(
        pass.fallback.keys().copied().collect::<BTreeSet<_>>(),
        expected[2..].iter().copied().collect()
    );
    drop(pass);
    assert_eq!(owner.snapshot().examined, 0);
}

#[test]
fn d3b_missing_one_candidate_forces_whole_key_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (first, examined) = opened(dir.path(), "first.so");
    let (second, _) = opened(dir.path(), "second.so");
    let mut custody = custody(1, BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, first));
    assert!(!custody.offer_for_test(scan, examined, second));
    let pins = PinnedObjects::empty();
    let mut pass = AnchorPass::prepare(&pins, [], custody);
    pass.accept_anchor_run(&anchor_stream(&[(0, ANCHOR_OK, 0)]), 1)
        .unwrap();
    assert!(!pass.expected.contains_key(&examined.key));
    assert_eq!(pass.fallback[&examined.key], AnchorDeny::AnchorCap);
}
