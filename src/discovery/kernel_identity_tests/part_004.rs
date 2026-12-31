
#[test]
fn d3c_proof_selection_threshold_and_labels() {
    assert_eq!(AUTO_KERNEL_PROOF_PID_THRESHOLD, 2_400);
    assert!(matches!(
        select_proof_run(2_400, Some(AUTO_KERNEL_PROOF_PID_THRESHOLD), false),
        SegmentSelection::Kernel
    ));
    assert!(matches!(
        select_proof_run(2_399, Some(AUTO_KERNEL_PROOF_PID_THRESHOLD), false),
        SegmentSelection::Userspace(KernelFallbackReason::BelowThreshold)
    ));
    // Forced kernel bypasses the cost threshold only; resources and run caps
    // are still enforced where the run is attempted.
    assert!(matches!(
        select_proof_run(1, None, false),
        SegmentSelection::Kernel
    ));
    // K2: overlay presence forces the kernel run however small the batch.
    assert!(matches!(
        select_proof_run(1, Some(AUTO_KERNEL_PROOF_PID_THRESHOLD), true),
        SegmentSelection::Kernel
    ));
    assert!(matches!(
        select_proof_run(2_399, Some(AUTO_KERNEL_PROOF_PID_THRESHOLD), true),
        SegmentSelection::Kernel
    ));
    for (reason, label, detail) in [
        (
            KernelFallbackReason::BelowThreshold,
            "below_threshold",
            None,
        ),
        (KernelFallbackReason::FdHeadroom, "fd_headroom", None),
        (
            KernelFallbackReason::TargetLimit,
            "fd_headroom",
            Some("target_run_limit"),
        ),
        (
            KernelFallbackReason::AnchorNotInstalled,
            "anchor_not_installed",
            None,
        ),
        (KernelFallbackReason::Scope, "scope_unavailable", None),
        (KernelFallbackReason::Deadline, "deadline", None),
        (KernelFallbackReason::Clock, "clock_unavailable", None),
        (KernelFallbackReason::StreamInvalid, "stream_invalid", None),
        (
            KernelFallbackReason::TargetUnavailable,
            "target_unavailable",
            None,
        ),
        (KernelFallbackReason::Unvisited, "unvisited", None),
        (
            KernelFallbackReason::ConflictingDuplicate,
            "conflicting_duplicate",
            None,
        ),
    ] {
        assert_eq!(reason.label(), label);
        assert_eq!(reason.detail(), detail);
    }
}

fn set_stream_gen(bytes: &mut [u8], generation: u64) {
    for record in bytes.as_chunks_mut::<32>().0 {
        record[28..32].copy_from_slice(&(generation as u32).to_le_bytes());
    }
}

fn gen_target(generation: u64, records: &[(u32, (u64, u64), u32)]) -> Vec<u8> {
    let mut bytes = target_stream(records);
    set_stream_gen(&mut bytes, generation);
    bytes
}

/// A reusable provider/examined world for multi-pass session cells. Each
/// pass opens its own examined hold; pins stay borrowed across passes.
struct D3cWorld {
    dir: tempfile::TempDir,
    pins: PinnedObjects,
    provider_id: PinnedObjectId,
    provider: ExaminedObject,
    examined: ExaminedObject,
}

fn d3c_world() -> D3cWorld {
    let dir = tempfile::tempdir().unwrap();
    let (file, provider) = opened(dir.path(), "provider.so");
    drop(file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("provider.so"),
        None,
        1,
        "d3c-world-fixture",
    );
    let provider_id = pins.pinned().next().unwrap().id;
    let (held, examined) = opened(dir.path(), "examined.so");
    drop(held);
    D3cWorld {
        dir,
        pins,
        provider_id,
        provider,
        examined,
    }
}

fn d3c_policy(headroom: usize, candidates: usize) -> SegmentPolicy {
    SegmentPolicy::from_headroom(headroom, 2, candidates)
}

struct D3cPass {
    owner: ReservationOwner,
    runs: Arc<std::sync::Mutex<FixtureRunTrace>>,
}

/// Install one pass on a shared session: per-pass custody, owner and anchor
/// bytes at `generation`, with scripted target steps for this pass only.
#[allow(clippy::too_many_arguments)]
fn d3c_install<'s, 'p>(
    world: &'p D3cWorld,
    session: &'s mut IdentitySession,
    generation: u64,
    headroom: usize,
    candidates: usize,
    anchor: &[(u32, u32, u64)],
    mut steps: Vec<FixtureTarget>,
    deadline: std::time::Instant,
) -> (InstalledAnchorPass<'s, 'p>, D3cPass) {
    for step in &mut steps {
        match step {
            FixtureTarget::Bytes(bytes) | FixtureTarget::Deadline(bytes) => {
                set_stream_gen(bytes, generation);
            }
            FixtureTarget::Failure(_) => {}
        }
    }
    let mut anchor_bytes = anchor_stream(anchor);
    set_stream_gen(&mut anchor_bytes, generation);
    let runs = if let SessionObject::Fixture {
        anchor,
        target_steps,
        target_trace,
        ..
    } = &mut session.object
    {
        *anchor = anchor_bytes;
        *target_steps.borrow_mut() = steps.into();
        target_trace.clone()
    } else {
        unreachable!()
    };
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1);
    let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
    let scan = custody.begin_scan();
    let held = File::open(world.dir.path().join("examined.so")).unwrap();
    assert!(custody.offer_for_test(scan, world.examined, held));
    custody.reconcile(d3c_policy(headroom, candidates)).unwrap();
    let pass = AnchorPass::prepare(
        &world.pins,
        [(world.provider.key, world.provider_id)],
        custody,
    );
    let installed = session.install_anchors(pass, generation, deadline).unwrap();
    (installed, D3cPass { owner, runs })
}

fn d3c_world_map(
    world: &D3cWorld,
    pids: &[(u32, Vec<usize>)],
) -> (
    BTreeMap<u32, Vec<scopekit_procfs::maps::MapEntry>>,
    BTreeMap<ObjectKey, scopekit_identity::file::keys::StatFileId>,
) {
    let facts = [world.provider, world.examined];
    let entries = |number: usize| {
        let (start, end) = segment_range(number);
        scopekit_procfs::maps::MapEntry {
            start,
            end,
            permissions: *b"r-xp",
            file_offset: 0,
            device: facts[number].key.device,
            inode: facts[number].key.inode,
            raw_path: Some(b"/fixture/provider.so".to_vec()),
        }
    };
    let world_map = pids
        .iter()
        .map(|(pid, keys)| (*pid, keys.iter().map(|&number| entries(number)).collect()))
        .collect();
    let identities = facts
        .into_iter()
        .map(|fact| (fact.key, fact.identity))
        .collect();
    (world_map, identities)
}

fn d3c_index(
    world: &D3cWorld,
) -> (
    KnownKeyIndex,
    Vec<super::super::sweep_attribution::RefusedObject>,
) {
    KnownKeyIndex::build(
        [(world.provider.key, Some(world.provider_id))],
        &BTreeMap::from([(world.provider.key, world.provider_id)]),
        [world.examined],
        &AdapterChecks(world.provider.identity, Some(0x01021994)),
    )
}

thread_local! {
    static POST_PARSE_EXPIRE: Cell<bool> = const { Cell::new(false) };
}

/// Arm one deterministic cooperative-deadline crossing right after the next
/// successful target parse. The capture budget stays live, so the discard
/// must fall back inside the original pins rather than stop the segment.
pub(super) fn arm_post_parse_expiry() {
    POST_PARSE_EXPIRE.set(true);
}

pub(super) fn maybe_cross_work_deadline(work: &mut TargetWorkDeadline) {
    if POST_PARSE_EXPIRE.take() {
        work.deadline = std::time::Instant::now() - std::time::Duration::from_millis(1);
    }
}

thread_local! {
    static PRE_MEMBER_CHECK_EXPIRE: Cell<bool> = const { Cell::new(false) };
}

/// Arm one deterministic cooperative-deadline crossing just before the
/// post-write member `work.check`. The install-time and eligibility
/// checks already passed, so only that site observes the crossing.
pub(super) fn arm_pre_member_check_expiry() {
    PRE_MEMBER_CHECK_EXPIRE.set(true);
}

pub(super) fn maybe_expire_pre_member_check(work: &mut TargetWorkDeadline) {
    if PRE_MEMBER_CHECK_EXPIRE.take() {
        work.deadline = std::time::Instant::now() - std::time::Duration::from_millis(1);
    }
}

/// One direct promotion packet: shared charged preparation on the original
/// pin, then the kernel hook, then live finish. The hook is the installed
/// probe's; the packet I/O is a fresh handle on the shared world/events.
#[allow(clippy::too_many_arguments)]
fn d3c_packet_with(
    hook: &mut impl SegmentProof,
    world_map: &BTreeMap<u32, Vec<scopekit_procfs::maps::MapEntry>>,
    identities: &BTreeMap<ObjectKey, scopekit_identity::file::keys::StatFileId>,
    events: &Arc<std::sync::Mutex<SegmentEvents>>,
    runs: &Arc<std::sync::Mutex<FixtureRunTrace>>,
    owner: &ReservationOwner,
    resources: &IoResources,
    prove_set: &BTreeSet<ObjectKey>,
    pid: u32,
    budget: &mut CaptureWorkBudget,
) -> Confirmation {
    let mut segio = SegmentIo {
        world: world_map,
        identities,
        events: events.clone(),
        runs: runs.clone(),
        owner: owner.clone(),
        exe_reads: Cell::new(0),
        imm_base: owner.snapshot().used[3],
    };
    let prepared = super::super::sweep_attribution::prepare_confirmation(
        &mut segio,
        pid,
        prove_set,
        budget,
        Some(resources),
    )
    .unwrap();
    super::super::confirm_shards::prove_and_finish_prepared(
        &mut segio, pid, prepared, hook, resources, budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn d3c_packet(
    hook: &mut impl SegmentProof,
    world_map: &BTreeMap<u32, Vec<scopekit_procfs::maps::MapEntry>>,
    identities: &BTreeMap<ObjectKey, scopekit_identity::file::keys::StatFileId>,
    events: &Arc<std::sync::Mutex<SegmentEvents>>,
    runs: &Arc<std::sync::Mutex<FixtureRunTrace>>,
    owner: &ReservationOwner,
    prove_set: &BTreeSet<ObjectKey>,
    pid: u32,
    budget: &mut CaptureWorkBudget,
) -> Confirmation {
    let resources = owner.batch();
    d3c_packet_with(
        hook, world_map, identities, events, runs, owner, &resources, prove_set, pid, budget,
    )
}

fn confirmed_mapped(confirmation: &Confirmation) -> &MappedIdentities {
    match confirmation {
        Confirmation::Confirmed(read) => &read.mapped,
        other => panic!("expected a confirmed read, got {other:?}"),
    }
}

fn assert_kernel_slot(confirmation: &Confirmation, slot: Slot) {
    let mapped = confirmed_mapped(confirmation);
    assert!(!mapped.is_empty(), "kernel proof answered no range");
    assert!(
        mapped
            .values()
            .all(|proof| *proof == super::super::sweep_attribution::RangeProof::Kernel(slot)),
        "a promotion packet did not prove every range by kernel: {mapped:?}"
    );
}

fn assert_userspace_mapped(confirmation: &Confirmation) {
    let mapped = confirmed_mapped(confirmation);
    assert!(!mapped.is_empty(), "fallback answered no range");
    assert!(
        mapped.values().all(|proof| matches!(
            proof,
            super::super::sweep_attribution::RangeProof::MapFiles(_)
        )),
        "fallback reused kernel evidence: {mapped:?}"
    );
}

#[test]
fn d3c_three_target_attempts_include_phase_d() {
    // Mixed shapes on one guard: two whole-system segments, then two
    // per-PID promotion packets. The fourth request falls back inside its
    // original pin; the cap reason is the run-limit detail.
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let (world_map, identities) = d3c_world_map(
        &world,
        &[
            (5100, vec![0]),
            (5101, vec![0]),
            (5102, vec![0]),
            (5103, vec![0]),
        ],
    );
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        1,
        6,
        4,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![
            FixtureTarget::Bytes(gen_target(1, &[(5100, segment_range(0), 0)])),
            FixtureTarget::Bytes(gen_target(1, &[(5101, segment_range(0), 0)])),
            FixtureTarget::Bytes(gen_target(1, &[(5102, segment_range(0), 0)])),
        ],
        deadline,
    );
    let (mut index, refused) = d3c_index(&world);
    assert!(refused.is_empty());
    let prove_set = index.map_files_keys();
    let make_seg = || SegmentIo {
        world: &world_map,
        identities: &identities,
        events: events.clone(),
        runs: pass.runs.clone(),
        owner: pass.owner.clone(),
        exe_reads: Cell::new(0),
        imm_base: pass.owner.snapshot().used[3],
    };
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(&mut installed, make_seg(), deadline);
    probe.install_expectations(&mut index).unwrap();
    let sweep: Vec<(u32, Vec<scopekit_procfs::maps::MapEntry>)> = [
        (5100, world_map[&5100].clone()),
        (5101, world_map[&5101].clone()),
    ]
    .to_vec();
    let out = super::super::confirm_shards::attribute_unselected_with_segment_proof(
        &sweep,
        &BTreeSet::new(),
        &BTreeSet::new(),
        &index,
        &mut budget,
        d3c_policy(6, 4),
        &pass.owner,
        2,
        &make_seg,
        probe.segment_proof(),
    );
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [5100, 5101]
    );
    let third = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        5102,
        &mut budget,
    );
    assert_kernel_slot(&third, Slot(0));
    let fourth = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        5103,
        &mut budget,
    );
    assert_userspace_mapped(&fourth);
    assert_eq!(budget.work_units_count(), 4);
    let pin5100 = events.lock().unwrap().pin_fds[&5100];
    let pin5101 = events.lock().unwrap().pin_fds[&5101];
    let pin5102 = events.lock().unwrap().pin_fds[&5102];
    let trace = pass.runs.lock().unwrap();
    assert_eq!(trace.scopes.len(), 3, "a fourth target run was attempted");
    assert_eq!(
        trace.pidfds,
        [Some(pin5100), Some(pin5101), Some(pin5102)],
        "a counted run did not borrow its original pin"
    );
    drop(trace);
    drop(probe);
    assert_eq!(installed.target_attempts, 3);
    assert_eq!(installed.failed_target, None);
    drop(installed);
    assert_eq!(
        events.lock().unwrap().fallback,
        [(5103, segment_range(0).0, segment_range(0).1)],
        "the capped request did not fall back inside its original pin"
    );
    assert_eq!(
        session.fallback.totals(),
        KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(KernelFallbackReason::TargetLimit),
        }
    );

    // Four uniform segments: the fourth falls back, its step stays queued.
    let uniform = segment_cell(
        &[
            (5110, vec![0]),
            (5111, vec![0]),
            (5112, vec![0]),
            (5113, vec![0]),
        ],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[5110], 0)),
            FixtureTarget::Bytes(segment_target(&[5111], 0)),
            FixtureTarget::Bytes(segment_target(&[5112], 0)),
            FixtureTarget::Bytes(segment_target(&[5113], 0)),
        ],
    );
    assert_eq!(uniform.attempts, 3);
    assert_eq!(uniform.runs.lock().unwrap().scopes.len(), 3);
    assert_eq!(uniform.remaining_steps, 1);
    assert_eq!(uniform.out.members.len(), 4);
    assert_eq!(uniform.charges, 4);
    assert_eq!(
        uniform.events.lock().unwrap().fallback,
        [(5113, segment_range(0).0, segment_range(0).1)]
    );
    assert_eq!(
        uniform.fallback,
        KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(KernelFallbackReason::TargetLimit),
        }
    );

    // A failed run consumes an attempt too, then demotes the rest of the pass.
    let mut bad = segment_target(&[5121], 0);
    bad[0] = 0;
    let failed = segment_cell(
        &[(5120, vec![0]), (5121, vec![0]), (5122, vec![0])],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[5120], 0)),
            FixtureTarget::Bytes(bad),
            FixtureTarget::Bytes(segment_target(&[5122], 0)),
        ],
    );
    assert_eq!(failed.attempts, 2);
    assert_eq!(failed.failed_target, Some(RunFailure::StreamInvalid));
    assert_eq!(failed.runs.lock().unwrap().scopes.len(), 2);
    assert_eq!(failed.remaining_steps, 1);
    assert_eq!(failed.out.members.len(), 3);
    assert_eq!(failed.charges, 3);
}

#[test]
fn d3c_phase_d_borrows_original_pidfd() {
    // A promotion for a PID that cannot be reopened numerically must still
    // prove by kernel on the original retained pidfd.
    // It has to be a number that the kernel could give, so take the highest
    // one that no process holds now.
    let bogus = (1..crate::attach::identity_iter::SCOPE_WORDS as u32 * 64)
        .rev()
        .find(|pid| crate::attach::identity_iter::open_pidfd(*pid).is_err())
        .expect("a free process number");
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let (world_map, identities) = d3c_world_map(
        &world,
        &[(bogus, vec![0]), (5301, vec![0]), (5302, vec![0])],
    );
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        1,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            1,
            &[(bogus, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, refused) = d3c_index(&world);
    assert!(refused.is_empty());
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.snapshot().used[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let promoted = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        bogus,
        &mut budget,
    );
    assert_kernel_slot(&promoted, Slot(0));
    assert_eq!(budget.work_units_count(), 1);
    assert!(
        events.lock().unwrap().fallback.is_empty(),
        "the borrowed-fd promotion fell back to userspace"
    );
    let bogus_pin = events.lock().unwrap().pin_fds[&bogus];
    assert_eq!(
        pass.runs.lock().unwrap().pidfds,
        [Some(bogus_pin)],
        "the promotion did not run on its original retained pidfd"
    );
    drop(probe);
    assert_eq!(installed.target_attempts, 1);
    drop(installed);

    // The shared reservation guard refuses a foreign owner without any run.
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        2,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            2,
            &[(5301, segment_range(0), 0)],
        ))],
        deadline,
    );
    let runs_before = pass.runs.lock().unwrap().scopes.len();
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.snapshot().used[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let foreign = ReservationOwner::new(SegmentPolicy::from_headroom(16, 2, 1));
    let foreign_resources = foreign.batch();
    let refused = d3c_packet_with(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &foreign_resources,
        &prove_set,
        5301,
        &mut budget,
    );
    assert_userspace_mapped(&refused);
    assert_eq!(
        pass.runs.lock().unwrap().scopes.len(),
        runs_before,
        "a foreign reservation reached the target iterator"
    );
    drop(probe);
    assert_eq!(installed.target_attempts, 0);
    drop(installed);

    // The pass guard refuses a released installation without any run.
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        3,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            3,
            &[(5302, segment_range(0), 0)],
        ))],
        deadline,
    );
    installed.session.binding = None;
    let runs_before = pass.runs.lock().unwrap().scopes.len();
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.snapshot().used[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let unowned = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        5302,
        &mut budget,
    );
    assert_userspace_mapped(&unowned);
    assert_eq!(
        pass.runs.lock().unwrap().scopes.len(),
        runs_before,
        "a released installation reached the target iterator"
    );
    drop(probe);
    assert_eq!(installed.target_attempts, 0);
    drop(installed);
}

/// A packet I/O that can withhold its borrowed pidfd: `offer_pidfd`
/// decides whether the charged single-Confirm batch promotes. Every
/// other call delegates to the shared segment world untouched.
struct TogglePidfdIo<'w> {
    inner: SegmentIo<'w>,
    offer_pidfd: bool,
}

impl ConfirmIo for TogglePidfdIo<'_> {
    type Pin = SegmentPin;

    fn borrowed_pidfd<'a>(&self, pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        if self.offer_pidfd {
            self.inner.borrowed_pidfd(pin)
        } else {
            None
        }
    }

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<StatFileId, String> {
        self.inner.mapped_file(pid, start, end)
    }

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        self.inner.open(pid)
    }

    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        self.inner.start_time(pin)
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        self.inner.still_the_same(pin)
    }

    fn exe(&self, pid: u32) -> Option<crate::discovery::caller_registry::ExeIdentity> {
        self.inner.exe(pid)
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        self.inner.maps(pid, budget)
    }

    fn gone(&self, pid: u32) -> bool {
        self.inner.gone(pid)
    }
}

struct NestedPidfdObservation {
    confirmation: Confirmation,
    attempts: u32,
    failed_target: Option<RunFailure>,
    scopes: Vec<BTreeSet<u32>>,
    concrete_runs: usize,
    outcomes: usize,
    per_pid: BTreeMap<u32, KernelFallbackReason>,
    totals: KernelFallbackTotals,
    fallback: Vec<(u32, u64, u64)>,
}

/// One scalar confirm through the production prepare → prove → finish
/// path under the given pidfd/numbering shape. The scripted target
/// emits the request pid numerically, so a cross-domain numeric join
/// would prove by kernel: only the fail-closed gate refuses the run.
fn nested_pidfd_cell(offer_pidfd: bool, nested: bool) -> NestedPidfdObservation {
    let numbering = if nested {
        crate::pidns::test_seam::nested()
    } else {
        crate::pidns::PidNumbering::agreeing()
    };
    numbered_pidfd_cell(offer_pidfd, numbering)
}

/// [`nested_pidfd_cell`] under an explicit numbering (foreign-/proc
/// shapes cannot be named by a bool).
fn numbered_pidfd_cell(
    offer_pidfd: bool,
    numbering: crate::pidns::PidNumbering,
) -> NestedPidfdObservation {
    const PID: u32 = 6100;
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let (world_map, identities) = d3c_world_map(&world, &[(PID, vec![0])]);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        1,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            1,
            &[(PID, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, refused) = d3c_index(&world);
    assert!(refused.is_empty());
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let resources = pass.owner.batch();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.snapshot().used[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let mut packet = TogglePidfdIo {
        inner: SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.snapshot().used[3],
        },
        offer_pidfd,
    };
    let confirmation = crate::pidns::test_seam::with_numbering(numbering, || {
        let prepared = super::super::sweep_attribution::prepare_confirmation(
            &mut packet,
            PID,
            &prove_set,
            &mut budget,
            Some(&resources),
        )
        .expect("the scalar request prepares");
        super::super::confirm_shards::prove_and_finish_prepared(
            &mut packet,
            PID,
            prepared,
            probe.segment_proof(),
            &resources,
            &mut budget,
        )
    });
    let trace = pass.runs.lock().unwrap();
    let scopes = trace.scopes.clone();
    let concrete_runs = trace.concrete_runs;
    let outcomes = trace.outcomes.len();
    drop(trace);
    drop(probe);
    let attempts = installed.target_attempts;
    let failed_target = installed.failed_target;
    let per_pid = installed
        .session
        .fallback
        .current
        .as_ref()
        .map(|pass| pass.per_pid.clone())
        .unwrap_or_default();
    drop(installed);
    let totals = session.fallback_totals();
    let fallback = events.lock().unwrap().fallback.clone();
    NestedPidfdObservation {
        confirmation,
        attempts,
        failed_target,
        scopes,
        concrete_runs,
        outcomes,
        per_pid,
        totals,
        fallback,
    }
}
