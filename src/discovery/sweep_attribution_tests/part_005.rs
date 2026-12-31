
/// The index a deep scan of the `caller5` representative builds: the
/// provider bound to `OBJECT`, libc examined without a module.
fn caller5_index() -> KnownKeyIndex {
    KnownKeyIndex::build(
        [(key(PROVIDER), Some(OBJECT))],
        &BTreeMap::from([(key(PROVIDER), OBJECT)]),
        examined_of(&caller5()),
        &Checks::default(),
    )
    .0
}

fn run_counting(
    sweep: &[(u32, Vec<MapEntry>)],
    probe: &mut CountingProbe,
) -> (SweepAttribution, u64) {
    let mut budget = CaptureWorkBudget::default();
    let attribution = attribute_unselected(
        sweep,
        &BTreeSet::new(),
        &BTreeSet::from([10_000]),
        &caller5_index(),
        probe,
        &mut budget,
    );
    (attribution, budget.work_units_count())
}

/// The ruling's first consequence: a process that maps the provider only
/// without `x` (a scanner reading the file) is not its caller. Nothing is
/// confirmed or proved for it, and it is neither a loss nor a coverage gap
/// — also for an unknown library and a known-but-ineligible key it maps
/// data-only. Only libc's text (an examined key) is statted.
#[test]
fn a_data_only_mapper_of_the_provider_is_never_attributed() {
    const REJECTED: u64 = 55;
    let mut scanner = data_only(0x1000_0000, PROVIDER, PROVIDER_PATH);
    scanner.extend(lib5(0x2000_0000, LIBC, "/usr/lib/libc.so.6"));
    scanner.extend(data_only(0x4000_0000, 88, "/opt/unknown/libother.so"));
    scanner.extend(data_only(
        0x5000_0000,
        REJECTED,
        "/opt/vendor/librejected.so",
    ));
    let sweep = vec![(10_000, caller5()), (10_001, scanner)];
    let index = KnownKeyIndex::build(
        [(key(PROVIDER), Some(OBJECT)), (key(REJECTED), None)],
        &BTreeMap::from([(key(PROVIDER), OBJECT)]),
        examined_of(&caller5()),
        &Checks::default(),
    )
    .0;
    assert_eq!(
        index.classify(key(REJECTED)),
        KeyClass::Ineligible(AttributionLoss::KeyRejected)
    );
    let mut probe = Probe::over(&sweep);
    let attribution = run(&sweep, &BTreeSet::from([10_000]), &index, &mut probe);
    assert!(attribution.members.is_empty(), "{:?}", attribution.members);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    assert!(
        attribution.unexamined.is_empty(),
        "{:?}",
        attribution.unexamined
    );
    assert_eq!(attribution.probed, 0, "no confirmation read");
    assert!(probe.calls.is_empty());
    assert_eq!(probe.statted, vec![(10_001, LIBC_TEXT)]);
}

/// A normal `dlopen` caller is attributed, and its confirmation proves
/// exactly the executable ranges of the keys that need proof: the
/// provider's text and libc's text, never their eight other ranges.
#[test]
fn a_dlopen_caller_is_attributed_by_proving_its_executable_ranges_only() {
    let sweep = vec![(10_000, caller5()), (10_001, caller5())];
    let mut probe = CountingProbe::over(&sweep);
    let (attribution, charged) = run_counting(&sweep, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_001], "{:?}", attribution.member_losses);
    let object = &attribution.members[0].objects[0];
    assert_eq!((object.key, object.object), (key(PROVIDER), OBJECT));
    assert_eq!(object.path, PROVIDER_PATH);
    assert!(!object.double_loaded);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    assert!(attribution.unexamined.is_empty());
    assert_eq!(probe.reads_of(10_001), vec![PROVIDER_TEXT, LIBC_TEXT]);
    assert_eq!(charged, 2, "one work unit per proved range");
}

/// The ruling's second consequence: a maps-key collision (btrfs) on a
/// non-executable range of the key no longer costs the edge when the
/// executable range is the held file — whether the colliding identity is
/// never read (the production path) or is in hand anyway.
#[test]
fn a_collision_on_a_data_range_does_not_cost_an_exec_proven_edge() {
    let other_subvolume = RangeProof::MapFiles(StatFileId::from_word(47, PROVIDER, None));
    let data: Vec<(u64, u64)> = data_only(0x1000_0000, PROVIDER, PROVIDER_PATH)
        .iter()
        .map(|entry| (entry.start, entry.end))
        .collect();
    let collided: MappedIdentities = data
        .iter()
        .map(|range| (*range, other_subvolume.clone()))
        .collect();

    let sweep = vec![(10_000, caller5()), (10_001, caller5())];
    let mut probe = CountingProbe::over(&sweep);
    probe.faults.insert(10_001, collided.clone());
    let (attribution, _) = run_counting(&sweep, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_001], "{:?}", attribution.member_losses);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    assert!(
        probe
            .reads_of(10_001)
            .iter()
            .all(|range| !data.contains(range)),
        "a data range is never read"
    );

    // The confirmation hands over the colliding data-range identities too:
    // the match still proves only its executable range.
    let mut mapped = collided;
    mapped.insert(PROVIDER_TEXT, RangeProof::MapFiles(vm_file(PROVIDER)));
    mapped.insert(LIBC_TEXT, RangeProof::MapFiles(vm_file(LIBC)));
    let mut scripted = Probe::over(&sweep);
    scripted.overrides.insert(
        10_001,
        Confirmation::Confirmed(ConfirmedRead {
            start_time: 5_001,
            exe: exe(),
            entries: caller5(),
            mapped,
        }),
    );
    let attribution = run(
        &sweep,
        &BTreeSet::from([10_000]),
        &caller5_index(),
        &mut scripted,
    );
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_001], "{:?}", attribution.member_losses);
}

/// The executable range is still proved like for like: when it fails, the
/// caller is not attributed, with that range's own reason.
#[test]
fn an_exec_range_that_fails_its_proof_is_not_attributed_with_its_reason() {
    let cases = [
        (
            Ok(StatFileId::from_word(47, PROVIDER, None)),
            AttributionLoss::IdentityMismatch,
            "a mapping holds another file",
        ),
        (
            Err(RANGE_NOT_MAPPED.to_string()),
            AttributionLoss::MappingChanged,
            "a mapping changed before its map_files entry was read",
        ),
        (
            Err("Operation not permitted (os error 1)".to_string()),
            AttributionLoss::MapFilesUnavailable,
            "the map_files identity of a mapping could not be read",
        ),
    ];
    for (fault, loss, reason) in cases {
        let sweep = vec![(10_000, caller5()), (10_001, caller5())];
        let mut probe = CountingProbe::over(&sweep);
        probe.faults.insert(
            10_001,
            MappedIdentities::from([(PROVIDER_TEXT, RangeProof::from(fault))]),
        );
        let (attribution, _) = run_counting(&sweep, &mut probe);
        assert!(attribution.members.is_empty(), "{loss:?}");
        assert_eq!(attribution.losses, BTreeMap::from([(loss, 1)]));
        let (first, detail) = &attribution.member_losses[&10_001];
        assert_eq!(*first, loss);
        assert!(detail.contains(reason), "{detail}");
        // The reason reaches reports: it names no address of the caller.
        assert!(!detail.contains("10001000"), "{detail}");
    }
}

/// A key with several executable ranges (a split or second text mapping):
/// every one must prove; one failing costs the edge.
#[test]
fn every_executable_range_of_a_key_must_prove() {
    let second_text = (0x1000_5000, 0x1000_6000);
    let mut split = caller5();
    let mut extra = mapping(second_text.0, b"r-xp", PROVIDER, PROVIDER_PATH);
    extra.file_offset = 0x5000;
    split.push(extra);
    let sweep = vec![(10_000, caller5()), (10_001, split)];

    let mut probe = CountingProbe::over(&sweep);
    let (attribution, _) = run_counting(&sweep, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_001], "{:?}", attribution.member_losses);
    assert_eq!(
        probe.reads_of(10_001),
        vec![PROVIDER_TEXT, LIBC_TEXT, second_text]
    );

    let mut probe = CountingProbe::over(&sweep);
    probe.faults.insert(
        10_001,
        MappedIdentities::from([(second_text, RangeProof::MapFiles(vm_file(9_999)))]),
    );
    let (attribution, _) = run_counting(&sweep, &mut probe);
    assert!(attribution.members.is_empty());
    assert_eq!(
        attribution.losses,
        BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
    );
    let (_, detail) = &attribution.member_losses[&10_001];
    // The second range's file is the reason; its address is not named.
    assert!(detail.contains("st_ino 9999"), "{detail}");
    assert!(!detail.contains("10005000"), "{detail}");
}

/// The proof count, exactly, for libraries of five ranges (one
/// executable): ten callers prove the provider's and libc's text (2 each),
/// five idle processes prove libc's text unpinned (1 each), and a scanner
/// mapping the provider data-only proves only libc's text (1) and is never
/// confirmed. 26 `map_files` reads and 26 work units, where proving every
/// range read 10 × 10 + 5 × 5 + (4 + 5) = 134.
#[test]
fn proof_count_for_five_range_libraries_is_one_per_executable_range() {
    let mut sweep: Vec<(u32, Vec<MapEntry>)> =
        (10_000..=10_010).map(|pid| (pid, caller5())).collect();
    sweep.extend((20_001..=20_005).map(|pid| (pid, lib5(0x2000_0000, LIBC, "/usr/lib/libc.so.6"))));
    let mut scanner = data_only(0x1000_0000, PROVIDER, PROVIDER_PATH);
    scanner.extend(lib5(0x2000_0000, LIBC, "/usr/lib/libc.so.6"));
    sweep.push((30_001, scanner));

    let mut probe = CountingProbe::over(&sweep);
    let (attribution, charged) = run_counting(&sweep, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, (10_001..=10_010).collect::<Vec<u32>>());
    assert_eq!(attribution.probed, 10, "the scanner is never confirmed");
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    assert!(attribution.unexamined.is_empty());
    let reads = probe.reads.borrow().len();
    assert_eq!(reads, 26, "{:?}", probe.reads.borrow());
    assert_eq!(charged, 26);
    assert_eq!(probe.reads_of(30_001), vec![LIBC_TEXT]);
    for pid in 20_001..=20_005 {
        assert_eq!(probe.reads_of(pid), vec![LIBC_TEXT]);
    }
}

/// A real process (unprivileged): one page of a `.so` mapped read-only is
/// never confirmed or proved, even with an index binding its exact key.
#[test]
fn a_real_data_only_mapping_is_never_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("libdataonly.so");
    std::fs::write(&path, vec![0x22u8; 8192]).unwrap();
    let child = SwapChild::spawn_with(&[(&path, false)]);
    let snapshot = child.maps();
    let line = snapshot
        .iter()
        .find(|entry| entry.start == child.address)
        .expect("the child's mapping")
        .clone();
    assert_eq!(&line.permissions, b"r--p");
    let index = index_binding(ObjectKey::of(&line), vm_file(line.inode), None);
    let attribution = attribute_child(&child, snapshot, &index);
    assert!(attribution.members.is_empty(), "{:?}", attribution.members);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    assert_eq!(attribution.probed, 0);
}

/// A real process: an executable mapping of the same kind of file is
/// confirmed and its range proved — attributed as root (`map_files`
/// readable), a `map_files_unavailable` loss otherwise (fail closed).
#[test]
fn a_real_executable_mapping_is_confirmed_and_proved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("libexec.so");
    std::fs::write(&path, vec![0x33u8; 8192]).unwrap();
    let child = SwapChild::spawn(&path);
    let snapshot = child.maps();
    let line = snapshot
        .iter()
        .find(|entry| entry.start == child.address)
        .expect("the child's mapping")
        .clone();
    assert_eq!(&line.permissions, b"r-xp");
    let held =
        crate::discovery::identity::self_mapped_file(&std::fs::File::open(&path).unwrap()).map(|mapped| mapped.identity);
    let index = index_binding(
        ObjectKey::of(&line),
        held.clone().unwrap_or(vm_file(line.inode)),
        None,
    );
    let attribution = attribute_child(&child, snapshot, &index);
    assert_eq!(attribution.probed, 1, "confirmed");
    if held.is_ok() {
        let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
        assert_eq!(
            pids,
            vec![child.pid as u32],
            "{:?}",
            attribution.member_losses
        );
    } else {
        assert!(attribution.members.is_empty());
        assert_eq!(
            attribution.losses,
            BTreeMap::from([(AttributionLoss::MapFilesUnavailable, 1)])
        );
    }
}

/// Root on a btrfs TMPDIR, through the production probe: two subvolumes'
/// files share a maps key. A caller maps the held file executable and the
/// other one read-only under the same key: the data range is not a caller
/// range, so the edge stands on its proven text. Swapping the roles (the
/// other file executable) is an identity mismatch, and a process mapping
/// the held file only read-only is not a caller at all.
#[test]
#[ignore = "root (map_files) on a btrfs TMPDIR: creates two subvolumes there"]
fn privileged_a_btrfs_collision_on_a_data_range_keeps_the_exec_proven_edge() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path and buffer, read only on success.
    assert_eq!(
        unsafe { libc::statfs(c_parent.as_ptr(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful statfs.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let magic = (unsafe { stat.assume_init().f_type }) as u64 & 0xffff_ffff;
    assert_eq!(magic, 0x9123_683e, "TMPDIR must be on btrfs");
    create_subvolume(parent, "s");
    create_subvolume(parent, "t");
    let held_path = parent.join("s/libcollide.so");
    let other_path = parent.join("t/libcollide.so");
    std::fs::write(&held_path, vec![0xa5u8; 8192]).unwrap();
    std::fs::write(&other_path, vec![0x5au8; 8192]).unwrap();
    let (a, b) = (
        std::fs::metadata(&held_path).unwrap(),
        std::fs::metadata(&other_path).unwrap(),
    );
    assert_eq!(a.ino(), b.ino(), "fresh subvolumes repeat inode numbers");
    assert_ne!(a.dev(), b.dev());
    let held =
        crate::discovery::identity::self_mapped_file(&std::fs::File::open(&held_path).unwrap()).map(|mapped| mapped.identity)
            .expect("map_files is readable as root");

    let line_at = |child: &SwapChild, address: u64| {
        child
            .maps()
            .into_iter()
            .find(|entry| entry.start == address)
            .expect("the child's mapping")
    };
    // The held file's text plus the other file read-only, one maps key.
    let caller = SwapChild::spawn_with(&[(&held_path, true), (&other_path, false)]);
    let (text, data) = (
        line_at(&caller, caller.addresses[0]),
        line_at(&caller, caller.addresses[1]),
    );
    assert_eq!(&text.permissions, b"r-xp");
    assert_eq!(&data.permissions, b"r--p");
    assert_eq!(
        ObjectKey::of(&text),
        ObjectKey::of(&data),
        "both files render one maps key"
    );
    let index = index_binding(ObjectKey::of(&text), held, None);
    let attribution = attribute_child(&caller, caller.maps(), &index);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(
        pids,
        vec![caller.pid as u32],
        "{:?}",
        attribution.member_losses
    );
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);

    // The other file executable, the held one read-only: a mismatch.
    let swapped = SwapChild::spawn_with(&[(&other_path, true), (&held_path, false)]);
    let attribution = attribute_child(&swapped, swapped.maps(), &index);
    assert!(attribution.members.is_empty(), "{:?}", attribution.members);
    assert_eq!(
        attribution.losses,
        BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
    );

    // The held file read-only only: not a caller, nothing proved.
    let reader = SwapChild::spawn_with(&[(&held_path, false)]);
    let attribution = attribute_child(&reader, reader.maps(), &index);
    assert!(attribution.members.is_empty(), "{:?}", attribution.members);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    assert_eq!(attribution.probed, 0);

    drop((caller, swapped, reader));
    std::fs::remove_file(&held_path).unwrap();
    std::fs::remove_file(&other_path).unwrap();
    std::fs::remove_dir(parent.join("s")).unwrap();
    std::fs::remove_dir(parent.join("t")).unwrap();
}

fn d4_kernel_collision_attribution(
    child: &SwapChild,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
) -> SweepAttribution {
    d4_kernel_attribution_for_pid(
        child.pid as u32,
        snapshot,
        pins,
        object,
        key,
        session,
        generation,
    )
}

fn d4_kernel_attribution_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
) -> SweepAttribution {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};

    let (mut index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert!(
        index.map_files_keys().contains(&key),
        "Btrfs collision must require actual per-range proof"
    );
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    custody
        .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
        .expect("shared physical reservation owner");
    let pass = AnchorPass::prepare(pins, [(key, object)], custody);
    assert!(pass.fallback.is_empty(), "{:?}", pass.fallback);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut installed = session
        .install_anchors(pass, generation, deadline)
        .expect("install actual held-file anchors");
    let trace = Arc::new(Mutex::new(ProofTrace::default()));
    let out = {
        let mut probe = KernelMemberProbe::new(
            &mut installed,
            OsConfirmIo::with_pool(None).observing(trace.clone()),
            deadline,
        );
        probe
            .install_expectations(&mut index)
            .expect("actual validated anchor expectations");
        assert!(
            index
                .match_slots
                .get(&key)
                .is_some_and(|slots| !slots.is_empty()),
            "the held provider has no validated actual kernel slot"
        );
        let mut budget = CaptureWorkBudget::default();
        assert!(
            !budget.has_collection_work(),
            "exercise actual kernel proof, not scoped fallback"
        );
        attribute_unselected(
            &[(pid, snapshot)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut probe,
            &mut budget,
        )
    };
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(fallback.passes, 0, "{fallback:?}");
    assert_eq!(fallback.pids, 0, "{fallback:?}");
    assert_eq!(fallback.keys, 0, "{fallback:?}");
    assert!(fallback.first_reason.is_none(), "{fallback:?}");
    assert!(
        trace.lock().unwrap().reads.is_empty(),
        "the required kernel leg performed userspace range-proof reads"
    );
    out
}

/// Actual identity-substrate parity on one live population: two equal-byte
/// files in separate Btrfs subvolumes have one lexical maps key but different
/// physical identities. No gcc, source files or external provider are needed
/// at runtime: the real identity object is embedded in this libtest.
/// Same-line remapping and the complete five D4 rows remain separate gates.
#[test]
#[ignore = "root Btrfs disk TMPDIR plus eligible BTF/task_vma identity; actual kernel/userspace parity"]
fn privileged_d4_btrfs_subvolume_collision_backend_parity() {
    use crate::discovery::identity::{PinnedObjects, test_fixture::real_scan_pin};
    use crate::discovery::kernel_identity::IdentitySession;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt as _;

    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_parent = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path and writable statfs buffer, read only on success.
    assert_eq!(
        unsafe { libc::statfs(c_parent.as_ptr(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: initialized by the successful statfs above.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff;
    assert_eq!(magic, 0x9123_683e, "actual fixture TMPDIR must be Btrfs");
    create_subvolume(parent, "a");
    create_subvolume(parent, "b");
    let a_path = parent.join("a/libcollision.so");
    let b_path = parent.join("b/libcollision.so");
    std::fs::write(&a_path, vec![0xa5u8; 8192]).unwrap();
    std::fs::copy(&a_path, &b_path).unwrap();
    let a_file = std::fs::File::open(&a_path).unwrap();
    let b_file = std::fs::File::open(&b_path).unwrap();
    let a = a_file.metadata().unwrap();
    let b = b_file.metadata().unwrap();
    assert_eq!(
        std::fs::read(&a_path).unwrap(),
        std::fs::read(&b_path).unwrap()
    );
    assert_eq!(
        a.ino(),
        b.ino(),
        "fresh subvolume files share the inode number"
    );
    assert_ne!(
        (a.dev(), a.ino()),
        (b.dev(), b.ino()),
        "full physical IDs must differ"
    );

    let caller = SwapChild::spawn_with(&[(&a_path, true), (&b_path, false)]);
    let wrong = SwapChild::spawn_with(&[(&b_path, true), (&a_path, false)]);
    let reader = SwapChild::spawn_with(&[(&a_path, false)]);
    let snapshots = [caller.maps(), wrong.maps(), reader.maps()];
    fn line_at(snapshot: &[MapEntry], address: u64) -> &MapEntry {
        snapshot
            .iter()
            .find(|entry| entry.start == address)
            .expect("independent live mapping")
    }
    let a_text = line_at(&snapshots[0], caller.addresses[0]);
    let b_data = line_at(&snapshots[0], caller.addresses[1]);
    let b_text = line_at(&snapshots[1], wrong.addresses[0]);
    let a_data = line_at(&snapshots[1], wrong.addresses[1]);
    let reader_data = line_at(&snapshots[2], reader.address);
    assert_eq!(a_text.permissions, *b"r-xp");
    assert_eq!(b_text.permissions, *b"r-xp");
    for data in [b_data, a_data, reader_data] {
        assert_eq!(data.permissions, *b"r--p");
    }
    let key = ObjectKey::of(a_text);
    for entry in [b_data, b_text, a_data, reader_data] {
        assert_eq!(
            ObjectKey::of(entry),
            key,
            "actual lexical collision, not scripted keys"
        );
    }
    let digest = scopekit_heldfile::hex(&Sha256::digest(std::fs::read(&a_path).unwrap()));
    let pins: PinnedObjects = real_scan_pin(&a_path, Some(key), 0, &digest);
    let object = pins.pinned().next().expect("actual held-file pin").id;
    let (userspace_index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        &pins,
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert!(userspace_index.map_files_keys().contains(&key));
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session = IdentitySession::probe_and_load(&btf, probe_dir.path())
        .expect("actual strict-loaded kernel session; no refused/fallback positive");
    for (position, child) in [&caller, &wrong, &reader].into_iter().enumerate() {
        let userspace = attribute_child(child, snapshots[position].clone(), &userspace_index);
        let kernel = d4_kernel_collision_attribution(
            child,
            snapshots[position].clone(),
            &pins,
            object,
            key,
            &mut session,
            position as u64 + 1,
        );
        assert_eq!(
            userspace.members, kernel.members,
            "exact same-population backend members"
        );
        assert_eq!(
            userspace.losses, kernel.losses,
            "same actual loss classifications"
        );
        for (backend, out) in [("userspace", userspace), ("kernel", kernel)] {
            let members: Vec<_> = out.members.iter().map(|member| member.pid).collect();
            match position {
                0 => {
                    assert_eq!(
                        members,
                        [caller.pid as u32],
                        "{backend} exact healthy caller"
                    );
                    assert_eq!(
                        out.members[0]
                            .objects
                            .iter()
                            .map(|matched| (matched.key, matched.object))
                            .collect::<Vec<_>>(),
                        [(key, object)],
                        "{backend} exact held original-provider edge"
                    );
                    assert!(out.losses.is_empty(), "{backend}: {:?}", out.member_losses);
                    assert_eq!(out.probed, 1, "{backend} nonempty executable proof demand");
                }
                1 => {
                    assert!(
                        members.is_empty(),
                        "{backend} attributed the distinct equal-byte file"
                    );
                    assert_eq!(
                        out.losses,
                        BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
                    );
                    assert_eq!(out.probed, 1, "{backend} real negative proof demand");
                }
                2 => {
                    assert!(
                        members.is_empty(),
                        "{backend} attributed a data-only mapping"
                    );
                    assert!(out.losses.is_empty(), "{backend}: {:?}", out.member_losses);
                    assert_eq!(
                        out.probed, 0,
                        "{backend} data-only input costs no executable proof"
                    );
                }
                _ => unreachable!(),
            }
        }
    }
    eprintln!(
        "D4_BTRFS_COLLISION callers={}/{}/{} userspace=1/0/0 kernel=1/0/0 \
         equal_bytes=true lexical_collision=true fallback=none",
        caller.pid, wrong.pid, reader.pid
    );
    drop((caller, wrong, reader));
    drop((session, pins, a_file, b_file));
    std::fs::remove_file(&a_path).unwrap();
    std::fs::remove_file(&b_path).unwrap();
    std::fs::remove_dir(parent.join("a")).unwrap();
    std::fs::remove_dir(parent.join("b")).unwrap();
}
