
/// Existing-API required-positive regression, NOT a qualified zombie port.
/// The post-exit semantic assertions deliberately remain required positives:
/// today's zombie/leader-only refusals do not satisfy the selected population.
/// Both real backends are attempted and the owned helper is normally reaped
/// BEFORE those assertions, even when either backend panics internally.
#[test]
#[ignore = "root x86-64 LP64 Btrfs disk TMPDIR and eligible BTF/task_vma; required zombie-leader positive baseline"]
fn privileged_d4_btrfs_zombie_leader_single_survivor_backend_parity() {
    use crate::discovery::identity::{PinnedObjects, test_fixture::real_scan_pin};
    use crate::discovery::kernel_identity::IdentitySession;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const {
        assert!(
            cfg!(all(target_arch = "x86_64", target_pointer_width = "64")),
            "fixture: actual zombie survivor requires x86-64 LP64"
        );
    }
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .expect("fixture: required kernel identity capability; refusal cannot qualify");
    let btf = aya::Btf::from_sys_fs().expect("fixture: readable host BTF");
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path();
    let raw_parent = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: valid owned directory name and output buffer.
    assert_eq!(
        unsafe { libc::statfs(raw_parent.as_ptr(), stat.as_mut_ptr()) },
        0
    );
    // SAFETY: successful statfs initialized the output.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff;
    assert_eq!(
        magic, 0x9123_683e,
        "fixture: actual disk TMPDIR must be Btrfs"
    );
    create_subvolume(parent, "a");
    let path = parent.join("a/libzombie.so");
    let bytes = vec![0x5cu8; 8192];
    std::fs::write(&path, &bytes).unwrap();
    let held = std::fs::File::open(&path).unwrap();
    let identity = |file: &std::fs::File| {
        let metadata = file.metadata().unwrap();
        StatFileId::from_word(metadata.dev(), metadata.ino(), None)
    };
    let physical = identity(&held);
    let (mut child, ready) = D4ZombieChild::spawn(&path);
    let observation = D4ZombieObservation::acquire(&ready);
    let original_birth = observation
        .original
        .start_time()
        .expect("fixture: retained original birth");
    let pid = ready.mapping.tgid;
    let worker = ready.mapping.tid;
    let creator = ready.creator;
    let digest = scopekit_heldfile::hex(&Sha256::digest(&bytes));
    let before_maps = observation.maps(&ready);
    let before_line = before_maps
        .iter()
        .find(|entry| (entry.start, entry.end) == (ready.mapping.start, ready.mapping.end))
        .expect("fixture: actual worker executable VMA")
        .clone();
    let key = ObjectKey::of(&before_line);
    let pins: PinnedObjects = real_scan_pin(&path, Some(key), 0, &digest);
    let object = pins.pinned().next().expect("fixture: actual held-A pin").id;
    let (index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        &pins,
    );
    assert!(refused.is_empty(), "fixture: {refused:?}");
    assert!(
        index.map_files_keys().contains(&key),
        "fixture: actual Btrfs range proof required"
    );
    let probe_dir = tempfile::tempdir().unwrap();
    let mut session = IdentitySession::probe_and_load(&btf, probe_dir.path())
        .expect("fixture: actual strict kernel session; no fallback positive");

    // Fixture checks are separate from the required attribution positives.
    // Catch them too so a failed observation can still release the owned
    // group normally. Q retires the controller even if Z was never sent.
    let outcomes = catch_unwind(AssertUnwindSafe(|| {
        d4_zombie_task_set(
            &observation.tasks().expect("fixture: before task set"),
            &ready,
            false,
        )
        .expect("fixture: exactly leader/controller/raw worker before exit");
        observation.retirement_ready(&ready);
        let verify_mapping = |snapshot: &[MapEntry]| {
            observation.validate(&ready);
            assert_eq!(
                (ready.mapping.dev, ready.mapping.ino),
                (physical.dev.word(), physical.ino),
                "fixture: actual worker fstat matches held file"
            );
            assert_eq!(
                observation.identity(&ready, &format!("fd/{}", ready.mapping.fd)),
                physical,
                "fixture: actual live-member FD names held A"
            );
            assert_eq!(
                observation.identity(
                    &ready,
                    &format!(
                        "map_files/{:x}-{:x}",
                        ready.mapping.start, ready.mapping.end
                    )
                ),
                physical,
                "fixture: actual live-member vm_file names held A"
            );
            let lines: Vec<_> = snapshot
                .iter()
                .filter(|entry| ObjectKey::of(entry) == key)
                .collect();
            assert_eq!(
                lines,
                [&before_line],
                "fixture: exact held VMA remains unchanged"
            );
            assert_eq!(before_line.permissions, *b"r-xp");
            assert_eq!(before_line.file_offset, 0);
            assert_eq!(
                before_line.raw_path.as_deref(),
                Some(path.as_os_str().as_encoded_bytes())
            );
            assert!(is_caller_range(&before_line));
            assert_eq!(
                proof_ranges(snapshot, &index.map_files_keys()),
                [(ready.mapping.start, ready.mapping.end)],
                "fixture: one exact actual proof range"
            );
            assert_eq!(identity(&held), physical);
            assert_eq!(identity(&pins.file_for(object).unwrap()), physical);
            assert!(
                pins.object_unchanged(object)
                    .expect("fixture: actual held anchor unchanged")
            );
            let mut actual_bytes = vec![0; bytes.len()];
            held.read_exact_at(&mut actual_bytes, 0).unwrap();
            assert_eq!(actual_bytes, bytes, "fixture: held A bytes remain stable");
        };
        verify_mapping(&before_maps);
        let before_userspace = catch_unwind(AssertUnwindSafe(|| {
            attribute_pid(pid, before_maps.clone(), &index)
        }));
        let before_kernel = catch_unwind(AssertUnwindSafe(|| {
            d4_kernel_attribution_for_pid(
                pid,
                before_maps.clone(),
                &pins,
                object,
                key,
                &mut session,
                1,
            )
        }));
        child.zombify();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let after_tasks = loop {
            match observation.tasks() {
                Ok(tasks) if d4_zombie_task_set(&tasks, &ready, true).is_ok() => break tasks,
                Ok(tasks) => assert!(
                    std::time::Instant::now() < deadline,
                    "fixture: retirement never reached exactly one live survivor: {tasks:?}"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "fixture: retiring controller enumeration did not settle: {error}"
                    );
                }
                Err(error) => panic!("fixture: retained task enumeration failed: {error}"),
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        // The retained MEMBER's maps are opened anew AFTER the zombie
        // barrier. No leader maps path or saved snapshot substitutes for it.
        let after_maps = observation.maps(&ready);
        verify_mapping(&after_maps);
        eprintln!(
            "D4_ZOMBIE_TRUTH caller={pid} worker={worker} retired_controller={creator} tasks={after_tasks:?} original_birth={original_birth:?} group_pidfd_ready=false fd={} range={:x}-{:x} file={}:{} clone_return={} parent_tid={}",
            ready.mapping.fd,
            ready.mapping.start,
            ready.mapping.end,
            physical.dev.word(),
            physical.ino,
            ready.returned_tid,
            ready.parent_tid
        );
        let after_userspace = catch_unwind(AssertUnwindSafe(|| {
            attribute_pid(pid, after_maps.clone(), &index)
        }));
        let after_kernel = catch_unwind(AssertUnwindSafe(|| {
            d4_kernel_attribution_for_pid(pid, after_maps, &pins, object, key, &mut session, 2)
        }));
        // Both backend calls above have happened before any positive check.
        verify_mapping(&observation.maps(&ready));
        d4_zombie_task_set(
            &observation
                .tasks()
                .expect("fixture: final retained task set"),
            &ready,
            true,
        )
        .expect("fixture: sole survivor stays live through both proofs");
        (
            before_userspace,
            before_kernel,
            after_userspace,
            after_kernel,
        )
    }));
    let cleanup = child.finish();
    // On a fixture failure the owned guard also kills/reaps, but that is
    // distinct from this normal release/reap required by semantic baseline.
    cleanup.expect("fixture: normal whole-group release/reap required before semantic assertions");
    assert_eq!(
        observation.original.original_exited(),
        Ok(true),
        "fixture: original group exited"
    );
    assert!(!observation.original.still_the_same());
    for id in [pid, worker, creator] {
        assert!(
            !std::path::Path::new(&format!("/proc/{id}")).exists(),
            "fixture: owned task {id} gone"
        );
    }
    drop((observation, session, pins, held));
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(parent.join("a")).unwrap();
    probe_dir
        .close()
        .expect("fixture: remove owned kernel probe directory");
    dir.close()
        .expect("fixture: remove owned Btrfs zombie directory");
    eprintln!(
        "D4_ZOMBIE_CLEANUP caller={pid} worker={worker} controller={creator} normal_release=true whole_group_reaped=true owned_files_removed=true"
    );
    let (before_userspace, before_kernel, after_userspace, after_kernel) =
        outcomes.unwrap_or_else(|failure| std::panic::resume_unwind(failure));
    for (label, result) in [
        ("before/userspace", &before_userspace),
        ("before/kernel", &before_kernel),
        ("zombie/userspace", &after_userspace),
        ("zombie/kernel", &after_kernel),
    ] {
        match result {
            Ok(out) => eprintln!(
                "D4_ZOMBIE_RESULT {label} members={} probed={} unavailable={} exited={:?} losses={:?}",
                out.members.len(),
                out.probed,
                out.unavailable,
                out.exited,
                out.losses
            ),
            Err(_) => eprintln!("D4_ZOMBIE_RESULT {label} backend_panicked=true"),
        }
    }
    let before_userspace = before_userspace.expect("fixture/backend: before userspace panic");
    let before_kernel = before_kernel.expect("fixture/backend: before kernel panic");
    let after_userspace = after_userspace.expect("fixture/backend: zombie userspace panic");
    let after_kernel = after_kernel.expect("fixture/backend: zombie kernel panic");
    for (phase, userspace, kernel) in [
        ("leader live", &before_userspace, &before_kernel),
        (
            "leader zombie / sole live worker",
            &after_userspace,
            &after_kernel,
        ),
    ] {
        for (backend, out) in [("userspace", userspace), ("kernel", kernel)] {
            assert_eq!(
                out.members
                    .iter()
                    .map(|member| member.pid)
                    .collect::<Vec<_>>(),
                [pid],
                "required positive: {phase}/{backend} must attribute original TGID's held A; current refusal is a regression, not qualification"
            );
            assert_eq!(out.members[0].start_time, original_birth);
            assert_eq!(
                out.members[0]
                    .objects
                    .iter()
                    .map(|matched| (matched.key, matched.object, matched.path.as_str()))
                    .collect::<Vec<_>>(),
                [(key, object, path.to_str().unwrap())]
            );
            assert_eq!(out.probed, 1);
            assert_eq!(out.unavailable, 0);
            assert!(
                out.exited.is_empty(),
                "required live group: {phase}/{backend}"
            );
            assert!(out.losses.is_empty(), "{phase}/{backend}: {:?}", out.losses);
        }
        assert_eq!(
            userspace.members, kernel.members,
            "independently required {phase} edges"
        );
    }
}

/// Root with a loop-mounted ext4: there a held file's maps key is its
/// identity, so no per-range stat runs at all. Before A6 a process that
/// mapped the file only read-only was attributed on the key alone; now
/// only the executable mapper is.
#[test]
#[ignore = "root: mounts a loop ext4 image (mkfs.ext4, mount, umount)"]
fn privileged_a_data_only_mapper_of_an_identity_key_is_never_attributed_on_ext4() {
    let ext4 = Ext4Loop::new();
    let path = ext4.mount.join("libidentity.so");
    std::fs::write(&path, vec![0x44u8; 8192]).unwrap();
    let caller = SwapChild::spawn(&path);
    let reader = SwapChild::spawn_with(&[(&path, false)]);
    let line = caller
        .maps()
        .into_iter()
        .find(|entry| entry.start == caller.address)
        .expect("the caller's mapping");
    let key_k = ObjectKey::of(&line);
    let index = index_binding(
        key_k,
        StatFileId::from_word(libc::makedev(key_k.device.major as u32, key_k.device.minor as u32), key_k.inode, None),
        Some(0xef53),
    );
    assert!(
        !index.map_files_keys().contains(&key_k),
        "an identity key: no per-range proof"
    );
    let attributed = attribute_child(&caller, caller.maps(), &index);
    let pids: Vec<u32> = attributed.members.iter().map(|m| m.pid).collect();
    assert_eq!(
        pids,
        vec![caller.pid as u32],
        "{:?}",
        attributed.member_losses
    );

    let read_only = attribute_child(&reader, reader.maps(), &index);
    assert!(read_only.members.is_empty(), "{:?}", read_only.members);
    assert!(read_only.losses.is_empty(), "{:?}", read_only.losses);
    assert_eq!(read_only.probed, 0);
    drop((caller, reader));
}

#[test]
fn a_caller_range_is_any_executable_shared_object_mapping() {
    for perms in [b"r-xp", b"--xp", b"rwxp", b"r-xs"] {
        assert!(
            is_caller_range(&mapping(0x1000, perms, PROVIDER, "/usr/lib/p.so")),
            "{} must be a caller range",
            String::from_utf8_lossy(perms)
        );
    }
    for perms in [b"r--p", b"rw-p", b"---p", b"r--s"] {
        assert!(
            !is_caller_range(&mapping(0x1000, perms, PROVIDER, "/usr/lib/p.so")),
            "{} must not be a caller range",
            String::from_utf8_lossy(perms)
        );
    }
    assert!(
        !is_caller_range(&mapping(0x1000, b"r-xp", PROVIDER, "/usr/bin/tool")),
        "an executable non-shared-object mapping is not a provider caller range"
    );
}

// The production confirmation functions run against normally returning proof
// reads. This fixture cancels after the first read, with another range/member
// queued; it does not claim to interrupt an in-flight kernel operation.
struct CgroupProofProbe {
    inner: CountingProbe,
    control: scopekit_cgroup::walk::CollectionControl,
    cancel_first: bool,
    opens: RefCell<Vec<u32>>,
}
struct CgroupProofIo<'a> {
    inner: CountingIo<'a>,
    control: &'a scopekit_cgroup::walk::CollectionControl,
    cancel_first: bool,
    opens: &'a RefCell<Vec<u32>>,
}
impl CgroupProofProbe {
    fn new(sweep: &[(u32, Vec<MapEntry>)], cancel_first: bool) -> Self {
        Self {
            inner: CountingProbe::over(sweep),
            control: scopekit_cgroup::walk::CollectionControl::new(None),
            cancel_first,
            opens: RefCell::new(Vec::new()),
        }
    }
    fn io(&self, pid: u32) -> CgroupProofIo<'_> {
        CgroupProofIo {
            inner: self.inner.io(pid),
            control: &self.control,
            cancel_first: self.cancel_first,
            opens: &self.opens,
        }
    }
    fn budget(&self) -> CaptureWorkBudget {
        let control = self.control.clone();
        let mut budget = CaptureWorkBudget::default();
        budget.set_collection_work(crate::discovery::scan::CollectionWork::new(move |_| {
            control.check().is_ok()
        }));
        budget
    }
}
impl ConfirmIo for CgroupProofIo<'_> {
    type Pin = u64;
    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<StatFileId, String> {
        let answer = self.inner.mapped_file(pid, start, end);
        if self.cancel_first && self.inner.reads.borrow().len() == 1 {
            self.control.cancel();
        }
        answer
    }
    fn open(&mut self, pid: u32) -> Result<u64, String> {
        self.opens.borrow_mut().push(pid);
        self.inner.open(pid)
    }
    fn start_time(&self, pin: &u64) -> Option<u64> {
        self.inner.start_time(pin)
    }
    fn still_the_same(&self, pin: &u64) -> bool {
        self.inner.still_the_same(pin)
    }
    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        self.inner.exe(pid)
    }
    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        self.inner.maps(pid, budget)
    }
    fn gone(&self, pid: u32) -> bool {
        self.inner.gone(pid)
    }
}
impl MemberProbe for CgroupProofProbe {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        confirm_with(&mut self.io(pid), pid, prove, budget)
    }
    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        stat_unpinned(&mut self.io(pid), pid, ranges, budget)
    }
}

#[test]
fn cgroup_review_confirmation_stop_prevents_next_range_and_member() {
    let sweep = vec![(10_001, caller5()), (10_002, caller5())];
    let index = caller5_index();
    assert_eq!(
        proof_ranges(&caller5(), &index.map_files_keys()).len(),
        2,
        "the fixture has two independent proof ranges"
    );
    let mut probe = CgroupProofProbe::new(&sweep, true);
    let mut budget = probe.budget();
    let attribution = attribute_unselected(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index,
        &mut probe,
        &mut budget,
    );
    assert_eq!(
        probe.inner.reads.borrow().len(),
        1,
        "a returning first proof read cancels before the next range"
    );
    assert_eq!(
        *probe.opens.borrow(),
        vec![10_001],
        "the next member cannot open a generation after cancellation"
    );
    assert!(attribution.members.is_empty());
    assert!(budget.stopped_reason().is_some());
}

#[test]
fn cgroup_review_unpinned_stop_prevents_next_range() {
    let sweep = vec![(10_001, caller5())];
    let probe = CgroupProofProbe::new(&sweep, true);
    let mut budget = probe.budget();
    let answers = stat_unpinned(
        &mut probe.io(10_001),
        10_001,
        &[PROVIDER_TEXT, LIBC_TEXT],
        &mut budget,
    );
    assert_eq!(
        probe.inner.reads.borrow().len(),
        1,
        "precharged ranges cannot drain after cancellation"
    );
    assert_eq!(answers.len(), 1, "the unread suffix remains unproven");
    assert!(budget.stopped_reason().is_some());
}

#[test]
fn cgroup_review_confirmation_without_stop_preserves_both_members() {
    let sweep = vec![(10_001, caller5()), (10_002, caller5())];
    let mut probe = CgroupProofProbe::new(&sweep, false);
    let mut budget = probe.budget();
    let attribution = attribute_unselected(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &caller5_index(),
        &mut probe,
        &mut budget,
    );
    assert_eq!(probe.inner.reads.borrow().len(), 4);
    assert_eq!(*probe.opens.borrow(), vec![10_001, 10_002]);
    assert_eq!(attribution.members.len(), 2);
    assert!(budget.stopped_reason().is_none());
}

/// Reconciliation must keep each normally returning operation behind the
/// scoped collector's cancellation fence, including the live finish checks.
struct CgroupOrderedIo {
    inner: OrderedIo,
    control: scopekit_cgroup::walk::CollectionControl,
    stop_after: &'static str,
}

impl CgroupOrderedIo {
    fn returned(&self, operation: &str) {
        if operation == self.stop_after {
            self.control.cancel();
        }
    }
}

impl ConfirmIo for CgroupOrderedIo {
    type Pin = u64;

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<StatFileId, String> {
        self.mapped_files(pid, &[(start, end)]).remove(0)
    }

    fn mapped_files(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
    ) -> Vec<Result<StatFileId, String>> {
        let answer = self.inner.mapped_files(pid, ranges);
        self.returned("proof");
        answer
    }

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        let answer = self.inner.open(pid);
        self.returned("open");
        answer
    }

    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        self.inner.record("start_time");
        self.inner.start_time(pin)
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        let answer = self.inner.still_the_same(pin);
        self.returned("same");
        answer
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        let finishing = self.inner.read();
        let answer = self.inner.exe(pid);
        self.returned(if finishing { "after" } else { "before" });
        answer
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        let answer = self.inner.maps(pid, budget);
        self.returned("maps");
        answer
    }

    fn gone(&self, pid: u32) -> bool {
        self.inner.gone(pid)
    }
}

#[test]
fn d3a_cgroup_stop_checks_each_confirmation_boundary() {
    let order = [
        "open",
        "exe",
        "maps",
        "mapped_files",
        "exe",
        "still_the_same",
    ];
    for (stop_after, completed) in [
        ("already_stopped", 0),
        ("open", 1),
        ("before", 2),
        ("maps", 3),
        ("proof", 4),
        ("after", 5),
        ("same", 6),
    ] {
        let control = scopekit_cgroup::walk::CollectionControl::new(None);
        let checked = control.clone();
        let mut budget = CaptureWorkBudget::default();
        budget.set_collection_work(crate::discovery::scan::CollectionWork::new(move |_| {
            checked.check().is_ok()
        }));
        if completed == 0 {
            control.cancel();
        }
        let mut io = CgroupOrderedIo {
            inner: OrderedIo::new(false),
            control,
            stop_after,
        };
        let policy = SegmentPolicy::from_headroom(3, 4, 1);
        let owner = ReservationOwner::new(policy);
        let resources = owner.immediate();
        let confirmation = confirm_with_resources(
            &mut io,
            10_001,
            &BTreeSet::from([key(PROVIDER)]),
            &mut budget,
            Some(&resources),
        );
        assert!(
            matches!(confirmation, Confirmation::Lost(AttributionLoss::Budget, _)),
            "stop after {stop_after} published a completed confirmation: {confirmation:?}"
        );
        assert_eq!(
            &*io.inner.calls.borrow(),
            &order[..completed],
            "{stop_after}"
        );
        assert!(budget.stopped_reason().is_some(), "{stop_after}");
        assert_eq!(owner.snapshot().used, [0; 4], "{stop_after}");
    }
}

/// A zero-request proof must not create a directory FD or depend on access to
/// a process that the operation never needs to inspect.
#[test]
fn d3a_empty_proof_does_not_open_a_directory() {
    let mut io = OsConfirmIo::default();
    assert!(io.mapped_files(std::process::id(), &[]).is_empty());
    assert!(
        io.map_files.is_none(),
        "an empty proof retained an unnecessary directory"
    );
}

/// Catches treating unsupported/missing kernel evidence as a positive, using
/// a numeric file identity as a slot, or accepting only one text range.
#[test]
fn d3a_kernel_proofs_require_complete_slot_expectations() {
    let checks = Checks::default();
    let mut index = provider_index(&checks);
    let mut entries = provider_caller();
    entries.push(mapping(
        0x1000_3000,
        b"r-xp",
        PROVIDER,
        "/usr/lib/softhsm/libsofthsm2.so",
    ));
    let sweep = vec![(10_001, entries.clone())];
    let first = (0x1000_1000, 0x1000_2000);
    let second = (0x1000_3000, 0x1000_4000);
    let libc = (0x2000_1000, 0x2000_2000);
    index
        .set_kernel_slots(key(PROVIDER), BTreeSet::from([Slot(1), Slot(2)]))
        .unwrap();
    index
        .set_kernel_slots(key(LIBC), BTreeSet::from([Slot(3), Slot(4)]))
        .unwrap();
    for (proof, loss) in [
        (
            RangeProof::Kernel(Slot(99)),
            Some(AttributionLoss::IdentityMismatch),
        ),
        (
            RangeProof::KernelNone,
            Some(AttributionLoss::IdentityMismatch),
        ),
        (RangeProof::NotMapped, Some(AttributionLoss::MappingChanged)),
        (
            RangeProof::Unavailable("unvisited requested range".into()),
            Some(AttributionLoss::MapFilesUnavailable),
        ),
        (RangeProof::Kernel(Slot(2)), None),
    ] {
        let mut probe = Probe::over(&sweep);
        probe.mapped.insert(
            10_001,
            MappedIdentities::from([
                (first, RangeProof::Kernel(Slot(1))),
                (second, proof),
                (libc, RangeProof::Kernel(Slot(4))),
            ]),
        );
        let out = run(&sweep, &BTreeSet::new(), &index, &mut probe);
        assert!(
            out.unexamined.is_empty(),
            "validated examined alias must remain examined"
        );
        match loss {
            Some(loss) => {
                assert!(out.members.is_empty());
                assert_eq!(out.member_losses[&10_001].0, loss);
                if loss == AttributionLoss::IdentityMismatch {
                    assert!(!out.member_losses[&10_001].1.contains("st_dev"));
                    assert!(!out.member_losses[&10_001].1.contains("st_ino"));
                }
            }
            None => {
                assert_eq!(
                    out.members
                        .iter()
                        .map(|member| member.pid)
                        .collect::<Vec<_>>(),
                    [10_001]
                );
                assert!(out.losses.is_empty());
            }
        }
    }
    index
        .set_kernel_slots(key(PROVIDER), BTreeSet::new())
        .unwrap();
    let mut probe = Probe::over(&sweep);
    probe.mapped.insert(
        10_001,
        MappedIdentities::from([
            (first, RangeProof::Kernel(Slot(1))),
            (second, RangeProof::Kernel(Slot(1))),
            (libc, RangeProof::Kernel(Slot(4))),
        ]),
    );
    let out = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    assert!(out.members.is_empty());
    assert_eq!(
        out.member_losses[&10_001].0,
        AttributionLoss::IdentityMismatch
    );
}

#[test]
fn d3a_global_reservations_enforce_each_envelope() {
    for (headroom, workers, retained) in [
        (0, 0, 0),
        (3, 0, 0),
        (4, 0, 0),
        (5, 0, 0),
        (6, 1, 1),
        (9, 2, 2),
        (12, 3, 3),
        (64, 4, 53),
    ] {
        let policy = SegmentPolicy::from_headroom(headroom, 4, 100);
        assert_eq!((policy.workers, policy.retained), (workers, retained));
        let owner = ReservationOwner::new(policy);
        let batch = owner.batch();
        let pins: Vec<_> = (0..retained).map(|_| batch.pin().unwrap()).collect();
        assert!(batch.pin().is_err());
        let workers: Vec<_> = (0..workers).map(|_| batch.transient().unwrap()).collect();
        assert!(batch.transient().is_err());
        let immediate = owner.immediate();
        let immediate_pin = immediate.pin();
        let immediate_io = immediate.transient();
        if headroom >= 3 {
            assert!(immediate_pin.is_ok());
            assert!(immediate_io.is_ok());
        } else {
            assert!(immediate_pin.is_err());
            assert!(immediate_io.is_err());
        }
        assert!(immediate.pin().is_err());
        assert!(immediate.transient().is_err());
        assert!(owner.snapshot().peak_total <= headroom);
        assert!(owner.snapshot().peak_allowance <= headroom);
        drop((pins, workers, immediate_pin, immediate_io));
        assert_eq!(owner.snapshot().used, [0; 4]);
    }
    let policy = SegmentPolicy::from_headroom(usize::MAX, usize::MAX, 2);
    assert_eq!((policy.workers, policy.retained), (2, 2));
    assert_eq!(ReservationOwner::new(policy).snapshot().peak_allowance, 9);
}

#[test]
fn d3b_examined_holds_use_one_global_allowance() {
    let policy = SegmentPolicy::from_headroom(10, 0, 0);
    let owner = ReservationOwner::for_examined(policy, 2);
    assert_eq!(owner.examined_capacity(), 2);
    let first = owner.examined().unwrap();
    let first_file = std::fs::File::open("/dev/null").unwrap();
    let sibling = owner.clone();
    let second = sibling.examined().unwrap();
    let second_file = std::fs::File::open("/dev/null").unwrap();
    assert!(owner.examined().is_err(), "cap multiplied by owner clones");
    let immediate = owner.immediate();
    let pin = immediate.pin().unwrap();
    let io = immediate.transient().unwrap();
    assert_eq!(
        (owner.snapshot().examined, owner.snapshot().peak_examined),
        (2, 2)
    );
    assert!(owner.snapshot().peak_total <= policy.headroom);
    drop((first_file, second_file));
    drop((first, second, pin, io));
    assert_eq!(owner.snapshot().examined, 0);
    assert_eq!(owner.snapshot().used, [0; 4]);
}

#[test]
fn d3b_strict_census_never_accepts_a_partial_count() {
    let entries = || [Ok::<_, ()>(()), Ok(()), Ok(())].into_iter();
    // Three FDs include the census itself; held/admitted/current scan FDs
    // would be among the other two, never subtracted a second time.
    assert_eq!(census_allowance(100, entries(), 4, || true).unwrap(), 34);
    assert_eq!(census_allowance(64, entries(), 4, || true).unwrap(), 0);
    assert_eq!(
        census_allowance(100, entries(), 3, || true).unwrap_err(),
        FD_CENSUS_REASON
    );
    assert_eq!(
        census_allowance(100, [Ok(()), Err(())].into_iter(), 4, || true).unwrap_err(),
        FD_CENSUS_REASON
    );
    let polls = std::cell::Cell::new(0);
    assert!(
        census_allowance(100, entries(), 4, || {
            polls.set(polls.get() + 1);
            polls.get() < 4
        })
        .is_err(),
        "late census accepted its partial count"
    );
    assert!(
        census_allowance(100, entries(), 4, || false).is_err(),
        "clock refusal was ignored"
    );
    assert!(census_allowance(100, std::iter::empty::<Result<(), ()>>(), 4, || true).is_err());
    // Exercise the real unprivileged directory/syscall path too. Headroom
    // is environment dependent, so its numeric value is not an oracle.
    match SegmentPolicy::try_snapshot(0, 0) {
        Ok(live) => assert_eq!((live.workers, live.retained), (0, 0)),
        Err(reason) => assert_eq!(reason, FD_CENSUS_REASON),
    }
}

/// Waiting for a processor, here a sleep inside one step, does not end a walk.
#[test]
fn a_walk_that_waited_for_a_processor_counts_to_the_end() {
    use super::fd_census::census_allowance_typed;
    let waited = std::iter::once_with(|| {
        std::thread::sleep(std::time::Duration::from_millis(30));
        Ok::<(), ()>(())
    });
    let entries = [Ok(())].into_iter().chain(waited).chain([Ok(())]);
    assert_eq!(census_allowance_typed(100, entries, 4, || true), Ok(34));
}

/// The typed census obeys its enclosing budget: a spent one stops the
/// walk with a timeout, a live one counts to the end.
#[test]
fn a_typed_census_stops_only_with_its_enclosing_budget() {
    assert_eq!(
        SegmentPolicy::try_snapshot_typed(0, 0, || false).unwrap_err(),
        CensusError::Timeout
    );
    match SegmentPolicy::try_snapshot_typed(0, 0, || true) {
        Ok(live) => assert_eq!((live.workers, live.retained), (0, 0)),
        Err(CensusError::Unavailable(_)) => {}
        Err(CensusError::Timeout) => panic!("a live enclosing budget timed out"),
    }
}
