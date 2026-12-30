
impl CaptureScene {
    pub(super) fn new(endpoints: u64) -> Self {
        Self::with_limits(endpoints, RegistryLimits::default_limits())
    }

    pub(super) fn with_limits(endpoints: u64, limits: RegistryLimits) -> Self {
        use crate::discovery::inventory_attach_set::tests as fx;
        let dir = tempfile::tempdir().unwrap();
        let path = fx::provider(&dir, "a.so", "provider-a");
        let pins = fx::pass_pins(&[(&path, "sha-a")]);
        let module = fx::module(&pins, &path, &fx::offsets(endpoints));
        let source = crate::discovery::caller_registry::tests::ScriptedSource::default();
        let mut coordinator = InventoryCoordinator::new(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            source.clone(),
            limits,
        )
        .unwrap();
        // Scripted scenes define their own clocks: the stale-exit
        // guard always sees comparable stamps here, whatever time
        // namespace the test host runs under. Production
        // coordinators keep the auto-detected decision. The
        // binder sees it too, so binder-direct drivers (which
        // bypass the stage_native sync) observe the same scripted
        // clock.
        coordinator.leader_exit.exit_clocks_comparable = true;
        coordinator.binder.set_exit_clocks_comparable(true);
        let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
        let absorbed = coordinator.attach_set.absorb(
            &fx::lower_named(std::slice::from_ref(&module), &pins, policy),
            &pins,
        );
        Self {
            _dir: dir,
            source,
            coordinator,
            delta: absorbed.delta,
            verdicts: absorbed.verdicts,
            pins,
            path,
        }
    }

    /// As the lane does after a look: every hook that it asked for is set.
    pub(super) fn attach_all(&mut self, at_ns: u64, custody: ScopeCustody) {
        self.attach_some(at_ns, custody);
        self.coordinator.note_all_hooked(Some(at_ns));
    }

    pub(super) fn attach_some(&mut self, at_ns: u64, custody: ScopeCustody) {
        let receipt = ExtendReceipt {
            attached: self
                .delta
                .endpoints
                .iter()
                .map(|endpoint| crate::attach::capture::AttachedEndpoint {
                    id: endpoint.id,
                    object: endpoint.object,
                    at_ns,
                })
                .collect(),
            custody: Some(custody),
            ..ExtendReceipt::default()
        };
        self.coordinator
            .note_extend_receipt(&receipt, ReceiptKind::Pass);
    }

    pub(super) fn project(&mut self, pid: u32, now_ns: u64) {
        let path = self.path.clone();
        self.project_paths(pid, &[&path], now_ns);
    }

    pub(super) fn project_paths(&mut self, pid: u32, paths: &[&std::path::Path], now_ns: u64) {
        // Collected under the incarnation reconcile holds for the pid.
        let generation = self
            .coordinator
            .adapter
            .live_id(pid)
            .and_then(|caller| self.coordinator.adapter.record(caller))
            .map(|record| crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            });
        let catalog = capture_catalog(&self.pins, paths, pid, generation);
        self.coordinator
            .project_catalog(&catalog, &self.verdicts, now_ns);
    }

    pub(super) fn coverage(
        &self,
        caller: CallerId,
    ) -> crate::discovery::caller_registry::UseCoverage {
        let registry = &self.coordinator.registry;
        let edge = registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the caller has an edge");
        registry.coverage(edge)
    }
}

fn watched(coverage: &crate::discovery::caller_registry::UseCoverage) -> bool {
    matches!(
        coverage,
        crate::discovery::caller_registry::UseCoverage::WatchedNoUse { .. }
    )
}

fn lost_with(coverage: &crate::discovery::caller_registry::UseCoverage, needle: &str) -> bool {
    matches!(
        coverage,
        crate::discovery::caller_registry::UseCoverage::Unknown(UnknownReason::Loss(reason))
            if reason.contains(needle)
    )
}

fn incarnation(pid: u32, start_time: u64) -> CaptureScopeCoverage {
    CaptureScopeCoverage::Pid(ScopeIncarnation {
        pid,
        start_time: Some(start_time),
    })
}

pub(super) fn witness_batch() -> WitnessBatch {
    WitnessBatch {
        domain: crate::attach::capture::NativeDomainId::mint(),
        phase: crate::attach::capture::CapturePhase::Active,
        rows: Vec::new(),
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 64,
        health: crate::attach::capture::CaptureHealth::default(),
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: 150,
        rows_anchor_ns: 151,
        rows_read_ns: 151,
        counts_read_ns: 151,
        changed_objects: Vec::new(),
        files: Default::default(),
        custody: ScopeCustody::PidHeld,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    }
}

#[test]
fn cgroup_receipts_and_clean_reads_never_claim_quiet_membership() {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    scene.attach_all(100, ScopeCustody::CgroupHeld);
    let mut clean = witness_batch();
    clean.custody = ScopeCustody::CgroupHeld;
    for at in [120, 180] {
        scene.coordinator.note_witness_batch(&clean);
        scene.project(7, at);
        scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            scene.coverage(caller),
            UseCoverage::Unknown(UnknownReason::ScopeMembershipUnproven)
        );
    }
    assert_eq!(
        scene.coordinator.capture_scope_verdict(caller, 7),
        ScopeVerdict::Cgroup
    );
    scene.coordinator.end_capture_coverage(200);
    scene.project(7, 250);
    scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene.coverage(caller),
        UseCoverage::Unknown(UnknownReason::ScopeMembershipUnproven)
    );
}

#[test]
fn cgroup_membership_uncertainty_preserves_counted_positive_history() {
    let (mut native, caller) = NativeScene::new();
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    native.scene.attach_all(100, ScopeCustody::CgroupHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Unknown(UnknownReason::ScopeMembershipUnproven)
    );
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    let cgroup_read = |native: &NativeScene, rows| {
        let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, rows) else {
            unreachable!("the scripted read constructs a witness batch")
        };
        batch.custody = ScopeCustody::CgroupHeld;
        batch
    };
    native.stage(NativeBatch::Witness(cgroup_read(&native, vec![row])));
    native.drain();
    native.stage(NativeBatch::Witness(cgroup_read(&native, Vec::new())));
    native.scene.coordinator.commit_batch(false).unwrap();
    let mut refreshed = cgroup_read(&native, Vec::new());
    refreshed.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: native.scene.delta.endpoints[0].object,
        count: 7,
    }];
    native.stage(NativeBatch::Witness(refreshed));
    native.scene.project(7, 2000);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        }
    );
    let edge = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .unwrap();
    assert_eq!(edge.entry_count, 7);
}

fn cgroup_retained_history_scene() -> (NativeScene, CallerId) {
    let (mut native, caller) = NativeScene::new();
    std::fs::write(native.scene._dir.path().join("cgroup.procs"), b"").unwrap();
    native.scene.coordinator.engine.inputs.scope = crate::scope::cgroup(native.scene._dir.path()).unwrap();
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    native.scene.attach_all(100, ScopeCustody::CgroupHeld);
    native.scene.project(7, 120);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    let first = native.row(41, 1, 7, 100, 0);
    let cgroup_read = |native: &NativeScene, rows| {
        let NativeBatch::Witness(mut batch) = native.stamps.read(native.domain, rows) else {
            unreachable!("the scripted read constructs a witness batch")
        };
        batch.custody = ScopeCustody::CgroupHeld;
        batch
    };
    native.stage(NativeBatch::Witness(cgroup_read(&native, vec![first])));
    native.drain();
    native.stage(NativeBatch::Witness(cgroup_read(&native, Vec::new())));
    native.scene.coordinator.commit_batch(false).unwrap();
    let mut refreshed = cgroup_read(&native, Vec::new());
    refreshed.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: native.scene.delta.endpoints[0].object,
        count: 7,
    }];
    native.stage(NativeBatch::Witness(refreshed));
    native.scene.project(7, 2_000);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false,
        }
    );
    (native, caller)
}

fn assert_cgroup_old_history_only(native: &NativeScene, caller: CallerId) {
    let adapter = &native.scene.coordinator.adapter;
    assert!(adapter.record(caller).unwrap().retired);
    assert_eq!(
        adapter.live_id(7),
        None,
        "a tracked PID cannot authorize an outside or unproven successor"
    );
    assert_eq!(
        adapter.len(),
        1,
        "never mint a successor just to retire old"
    );
    let edge = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the old history stays retained");
    assert_eq!(edge.entry_count, 7);
    assert_eq!(
        edge.mapping,
        crate::discovery::caller_registry::MappingState::Ended,
        "registry retirement must be consumed"
    );
}

/// Heap-built retained-history scene (H6 slice 2 oracles): see
/// `NativeScene::boxed` for why multi-scene oracles box.
fn boxed_cgroup_retained_history_scene() -> (Box<NativeScene>, CallerId) {
    let (native, caller) = cgroup_retained_history_scene();
    (Box::new(native), caller)
}

#[test]
fn cgroup_reconcile_empty_scope_never_admits_outside_exec_successor() {
    let (mut native, caller) = cgroup_retained_history_scene();
    native.scene.source.exec(7, 200, "/bin/outside");
    native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut native.cookies,
        "scoped collection has no positive member transaction",
        2_000,
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_cgroup_old_history_only(&native, caller);
    assert_eq!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .lifecycle,
        crate::discovery::caller_registry::CallerLifecycle::ExecRetired
    );
}

#[test]
fn cgroup_reconcile_partial_scope_never_admits_unknown_reused_successor() {
    let (mut native, caller) = cgroup_retained_history_scene();
    native.scene.source.spawn(7, 700);
    native.scene.source.blind(7);
    native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut native.cookies,
        "scoped membership sampling was interrupted",
        2_000,
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_cgroup_old_history_only(&native, caller);
}

#[test]
fn cgroup_exec_transition_never_admits_successor_without_current_scope_transaction() {
    let (mut native, caller) = cgroup_retained_history_scene();
    let later = native.row(41, 2, 7, 200, 1);
    native.witness(vec![later]);
    assert_cgroup_old_history_only(&native, caller);
    assert_eq!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .lifecycle,
        crate::discovery::caller_registry::CallerLifecycle::ExecRetired
    );
}

fn cgroup_os_scene() -> (
    tempfile::TempDir,
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>,
) {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let fixture = tempfile::tempdir().unwrap();
    std::fs::write(
        fixture.path().join("cgroup.procs"),
        format!("{}\n", child.id()),
    )
    .unwrap();
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(fixture.path()).unwrap(),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        crate::discovery::caller_registry::OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    (fixture, child, coordinator)
}

/// Heap-built OS scene (H6 slice 2 oracles): see
/// `NativeScene::boxed` for why multi-scene oracles box.
fn boxed_cgroup_os_scene() -> (
    tempfile::TempDir,
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    Box<InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>>,
) {
    let (fixture, child, coordinator) = cgroup_os_scene();
    (fixture, child, Box::new(coordinator))
}

/// One witness read, both horizons, on an OS coordinator: the
/// scripted native proof channel (H6 slice 2 oracles).
fn stage_os_rows(
    coordinator: &mut InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>,
    identity: &mut OneTicket,
    stamps: &Stamps,
    domain: NativeDomainId,
    rows: Vec<WitnessRow>,
    now_ns: u64,
) -> Vec<CallerEvent> {
    let mut events = Vec::new();
    for batch in [
        stamps.read(domain, rows),
        stamps.drain(domain),
        stamps.read(domain, Vec::new()),
    ] {
        events.extend(
            coordinator
                .stage_native(batch, &mut *identity, now_ns)
                .events,
        );
    }
    events
}

/// Mint one held exec handoff on an OS coordinator through the
/// scripted native proof channel: a pre-admission row, then the
/// proving row that retires the caller and holds its custody (H6
/// slice 2 oracles). The handoff mechanics themselves are proven
/// with a real exec by the core recovery leg; these legs compose
/// the held handoff with scope-boundary transactions.
fn mint_os_handoff(
    coordinator: &mut InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>,
    caller: CallerId,
    pid: u32,
    leg: &str,
) {
    let domain = NativeDomainId::mint();
    let mut identity = OneTicket { domain, ticket: 41 };
    coordinator
        .binder
        .note_exec_coverage(ExecCoverage::scripted(domain, 0));
    let seen = coordinator.adapter.record(caller).unwrap().first_seen_ns;
    let stamps = Stamps::from(seen);
    let object = AttachObjectId::scripted(0);
    assert!(
        stage_os_rows(
            &mut *coordinator,
            &mut identity,
            &stamps,
            domain,
            vec![WitnessRow::scripted(
                domain,
                41,
                1,
                object,
                EndpointId(0),
                pid,
                seen + 100
            )],
            seen + 10,
        )
        .is_empty(),
        "{leg}: the pre-admission row retires nothing"
    );
    let events = stage_os_rows(
        &mut *coordinator,
        &mut identity,
        &stamps,
        domain,
        vec![WitnessRow::scripted(
            domain,
            41,
            2,
            object,
            EndpointId(1),
            pid,
            seen + 200,
        )],
        seen + 10,
    );
    assert!(
        matches!(
            events.as_slice(),
            [CallerEvent::Retired { id, .. }] if *id == caller
        ),
        "{leg}: the proving row retires the old image: {events:?}"
    );
    coordinator.commit_batch(false).unwrap();
    assert!(
        coordinator.successor.pending_successors.contains_key(&caller),
        "{leg}: the native proof holds its handoff"
    );
    assert_eq!(coordinator.adapter.live_id(pid), None, "{leg}");
}

/// One cgroup transaction end to end: collect, apply, commit, take
/// the completion (H6 slice 2 oracles).
fn cgroup_pass(
    coordinator: &mut InventoryCoordinator<crate::discovery::caller_registry::OsProcessSource>,
    state: CgroupWalkState,
    limits: CgroupWalkLimits,
    now_ns: u64,
) -> CgroupCompletion {
    let collection = coordinator
        .cgroup_collector(
            state,
            limits,
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    coordinator
        .apply_cgroup_collection(collection, now_ns)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    coordinator.take_cgroup_completion().unwrap()
}

pub(crate) fn cgroup_provider_scene() -> (
    tempfile::TempDir,
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    InventoryCoordinator<OsProcessSource>,
) {
    let dir = tempfile::tempdir().unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let provider = gcc(
        dir.path(),
        "scoped-provider.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    gcc(
        dir.path(),
        "scoped-driver",
        &manifest.join("tests/fixtures/catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let child = spawn_cgroup_provider_child(dir.path(), &provider, "ready");
    std::fs::write(dir.path().join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(dir.path()).unwrap(),
        HookRegistry::builtin(),
        vec![provider],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    (dir, child, coordinator)
}

pub(crate) fn spawn_cgroup_provider_child(
    dir: &std::path::Path,
    provider: &std::path::Path,
    ready_name: &str,
) -> crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild {
    spawn_cgroup_providers_child(dir, &[provider], ready_name)
}

pub(crate) fn spawn_cgroup_providers_child(
    dir: &std::path::Path,
    providers: &[&std::path::Path],
    ready_name: &str,
) -> crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let ready = dir.join(ready_name);
    OwnedStoppedChild::spawn_stopped(
        std::process::Command::new(dir.join("scoped-driver"))
            .arg("--ready")
            .arg(&ready)
            .arg("--call")
            .args(providers)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
        |pid| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !ready.exists() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "owned provider child did not finish startup"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // SAFETY: pid names the child retained by spawn_stopped.
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
        },
    )
}

/// A cgroup scene whose one member maps no provider (a plain
/// `sleep` child): collection and commit stay cheap, so the
/// prune-refusal twins can drain the shared work below the prune's
/// cost while still funding everything after it.
pub(crate) fn cgroup_plain_scene() -> (
    tempfile::TempDir,
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    InventoryCoordinator<OsProcessSource>,
) {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let dir = tempfile::tempdir().unwrap();
    let child = OwnedStoppedChild::spawn_stopped(
        std::process::Command::new("/bin/sleep")
            .arg("300")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
        |pid| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    && stat.contains("(sleep)")
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "owned plain child did not exec sleep"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // SAFETY: pid names the child retained by spawn_stopped.
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
        },
    );
    std::fs::write(dir.path().join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(dir.path()).unwrap(),
        HookRegistry::builtin(),
        vec![],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    (dir, child, coordinator)
}

/// Sparse ELF64 with one `.dynsym`/`.dynstr` pair of the given byte
/// sizes (pandoc/ghci shapes): a sparse hole keeps the fixture small
/// on disk while the table walk reads the declared spans.
fn write_dynsym_dynstr_elf(path: &std::path::Path, dynsym_bytes: u64, dynstr_bytes: u64) {
    const DYNSYM_OFF: u64 = 4096;
    const SHSTRTAB_OFF: u64 = 320;
    let dynstr_off = DYNSYM_OFF + dynsym_bytes;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&4u16.to_le_bytes());
    header[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&DYNSYM_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&dynsym_bytes.to_le_bytes());
    shdr1[40..44].copy_from_slice(&2u32.to_le_bytes());
    shdr1[48..56].copy_from_slice(&8u64.to_le_bytes());
    shdr1[56..64].copy_from_slice(&24u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr2[24..32].copy_from_slice(&dynstr_off.to_le_bytes());
    shdr2[32..40].copy_from_slice(&dynstr_bytes.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr3 = [0u8; 64];
    shdr3[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr3[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr3[32..40].copy_from_slice(&11u64.to_le_bytes());
    shdr3[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&shdr3).unwrap();
    out.write_all(b"\0.shstrtab\0").unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(dynstr_off + dynstr_bytes).unwrap();
}

/// Build a shared object carrying `bytes` of initialized file-backed
/// data (a haskoki-class memory footprint: megabytes of data mappings,
/// tiny tables) as `out` under `dir`. It exports one hook symbol so
/// the scan treats it as a provider file and actually snapshots and
/// decodes its data; a hook-less file's data is never examined.
fn gcc_big_data_fixture(dir: &std::path::Path, out: &str, bytes: usize) -> PathBuf {
    let source = dir.join(format!("{out}.c"));
    std::fs::write(
        &source,
        format!(
            "/* {bytes} bytes of file-backed data. */\n\
                 __attribute__((used)) static const unsigned char fixture_blob[{bytes}] = {{1}};\n\
                 unsigned long C_GetFunctionList(void *list) {{ (void)list; return 0; }}\n"
        ),
    )
    .unwrap();
    gcc(dir, out, &source, &["-shared", "-fPIC"], &[])
}

/// Build a shared object with `bytes` of file-backed data ahead of a
/// real 68-slot table plus one wide interface: the table sits last,
/// so a pass that cannot afford the whole object finds nothing and
/// must resume across passes to reach it.
fn gcc_table_last_provider(dir: &std::path::Path, out: &str, bytes: usize) -> PathBuf {
    let mut stubs = String::new();
    for index in 0..67 {
        stubs.push_str(&format!("S({index}) "));
    }
    let mut slots = String::from("s0, s1, s2, C_GetFunctionList");
    for index in 3..67 {
        slots.push_str(&format!(", s{index}"));
    }
    let source = dir.join(format!("{out}.c"));
    std::fs::write(
        &source,
        format!(
            "/* {bytes} bytes of file-backed data ahead of the table. */\n\
                 typedef unsigned char CK_BYTE;\n\
                 typedef unsigned long CK_RV;\n\
                 typedef struct {{ CK_BYTE major; CK_BYTE minor; }} CK_VERSION;\n\
                 typedef struct {{ CK_VERSION version; void *functions[68]; }} Table;\n\
                 #define S(n) static CK_RV s##n(void) {{ return 0; }}\n\
                 {stubs}\n\
                 CK_RV C_GetFunctionList(void **out);\n\
                 __attribute__((section(\".provider_scan\"), used)) static unsigned char scan_blob[{bytes}] = {{1}};\n\
                 __attribute__((section(\".provider_scan\"), used)) static Table provider_table = {{{{2, 40}}, {{{slots}}}}};\n\
                 CK_RV C_GetFunctionList(void **out) {{ if (out) *out = &provider_table; return 0; }}\n"
        ),
    )
    .unwrap();
    gcc(dir, out, &source, &["-shared", "-fPIC"], &[])
}

/// Spawn one owned large-table driver over `mapped` (and optionally a
/// real provider), stopped after its readiness handshake.
fn spawn_table_driver(
    dir: &std::path::Path,
    driver: &std::path::Path,
    ready_name: &str,
    mapped: &[std::path::PathBuf],
    provider: Option<&std::path::Path>,
) -> crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild {
    let providers: Vec<&std::path::Path> = provider.into_iter().collect();
    spawn_table_driver_multi(dir, driver, ready_name, mapped, &providers)
}

/// Spawn one owned driver over `mapped` plus every `providers` entry
/// (dlopened in order), stopped after its readiness handshake.
fn spawn_table_driver_multi(
    dir: &std::path::Path,
    driver: &std::path::Path,
    ready_name: &str,
    mapped: &[std::path::PathBuf],
    providers: &[&std::path::Path],
) -> crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let ready = dir.join(ready_name);
    let mut command = std::process::Command::new(driver);
    command.arg(&ready);
    for path in mapped {
        command.arg("--map").arg(path);
    }
    for provider in providers {
        command.arg("--provider").arg(provider);
    }
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    OwnedStoppedChild::spawn_stopped(&mut command, |pid| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "owned large-table child did not finish startup"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // SAFETY: pid names the child retained by spawn_stopped.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
    })
}

/// Resume a stopped fixture child (it idles in pause() until commanded).
fn cont_child(pid: u32) {
    // SAFETY: pid names the test's own retained child.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) }, 0);
}

/// Spawn one owned driver with a reload handshake (autostopped after
/// READY1): returns the child plus the reload command and READY2
/// paths. The test resumes the child, runs a roomy pass that pins,
/// commands a reload (same files, fresh addresses: pins hold while
/// decode cursors miss), and stops it again before the small passes.
fn spawn_table_driver_reloadable(
    dir: &std::path::Path,
    driver: &std::path::Path,
    ready_name: &str,
    mapped: &[std::path::PathBuf],
    providers: &[&std::path::Path],
    cmd_name: &str,
    ready2_name: &str,
) -> (
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let ready = dir.join(ready_name);
    let cmd = dir.join(cmd_name);
    let ready2 = dir.join(ready2_name);
    let mut command = std::process::Command::new(driver);
    command.arg(&ready);
    for path in mapped {
        command.arg("--map").arg(path);
    }
    for provider in providers {
        command.arg("--provider").arg(provider);
    }
    command
        .arg("--reload-cmd")
        .arg(&cmd)
        .arg("--reload-ready")
        .arg(&ready2);
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let child = OwnedStoppedChild::spawn_stopped(&mut command, |pid| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "owned large-table child did not finish startup"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // SAFETY: pid names the child retained by spawn_stopped.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
    });
    (child, cmd, ready2)
}

/// Programs without a library of interest, to make a cgroup large.
pub(crate) struct Sleepers(Vec<std::process::Child>);

impl Sleepers {
    pub(crate) fn new(count: usize) -> Self {
        let sleep = || std::process::Command::new("/bin/sleep").arg("300").spawn();
        Self((0..count).map(|_| sleep().unwrap()).collect())
    }

    /// Their lines of a `cgroup.procs`.
    pub(crate) fn listed(&self) -> String {
        (self.0.iter())
            .map(|child| format!("{}\n", child.id()))
            .collect()
    }
}

impl Drop for Sleepers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
