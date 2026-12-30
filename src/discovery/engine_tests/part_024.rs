
impl DiscoveryLifecycleFixture {
    fn child_pidfd(child: &SystemScopeChildGuard) -> std::os::fd::OwnedFd {
        use std::os::fd::FromRawFd as _;

        // SAFETY: pidfd_open takes a live owned child's PID and flags zero,
        // returning a new descriptor owned exclusively by this fixture.
        let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, child.pid(), 0) };
        assert!(
            descriptor >= 0,
            "retain child exit readiness: {}",
            std::io::Error::last_os_error()
        );
        unsafe { std::os::fd::OwnedFd::from_raw_fd(descriptor as i32) }
    }

    fn acquire_manifest(provider: &Path, manifest: &Path, log: &Path) {
        let output = std::fs::File::create(log).unwrap();
        let mut helper = SystemScopeChildGuard::new(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "discovery::engine::tests::lifecycle_manifest_helper_entrypoint",
                    "--ignored",
                    "--nocapture",
                ])
                .env_clear_keep_coverage()
                .env("P11SCOPE_TEST_DISCOVERY_PROVIDER", provider)
                .env("P11SCOPE_TEST_DISCOVERY_MANIFEST", manifest)
                .stdin(std::process::Stdio::null())
                .stdout(output.try_clone().unwrap())
                .stderr(output)
                .die_with_parent()
                .spawn()
                .expect("exec an isolated offline manifest helper"),
        );
        let pidfd = Self::child_pidfd(&helper);
        let helper_pid = helper.child.id();
        assert!(
            wait_manifest_helper_exit(
                &pidfd,
                helper_pid,
                std::time::Duration::from_secs(60),
                manifest_helper_cpu_cap_ticks(60),
            ),
            "manifest helper must finish within its owned-process deadline: \
             pid={helper_pid} cpu_ticks={:?} loadavg={} log:\n{}",
            manifest_helper_cpu_ticks(helper_pid),
            std::fs::read_to_string("/proc/loadavg")
                .unwrap_or_default()
                .trim(),
            std::fs::read_to_string(log).unwrap_or_default()
        );
        let status = helper.child.wait().expect("reap the exact manifest helper");
        helper.live = false;
        assert!(
            status.success(),
            "isolated manifest helper failed: {status}\n{}",
            std::fs::read_to_string(log).unwrap()
        );
    }

    pub(super) fn start() -> Self {
        let dir = tempfile::tempdir().expect("a discovery lifecycle fixture directory");
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/discovery-lifecycle.c");
        let provider = dir.path().join("lifecycle-provider.so");
        let driver = dir.path().join("lifecycle-driver");
        for (output, extra) in [
            (
                &provider,
                &["-shared", "-fPIC", "-DDISCOVERY_LIFECYCLE_PROVIDER"][..],
            ),
            (&driver, &[][..]),
        ] {
            assert!(
                std::process::Command::new("gcc")
                    .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                    .args(extra)
                    .arg(&source)
                    .arg("-o")
                    .arg(output)
                    .arg("-ldl")
                    .status()
                    .expect("compile the owned discovery fixture")
                    .success()
            );
        }
        let manifest = dir.path().join("provider.json");
        Self::acquire_manifest(
            &provider,
            &manifest,
            &dir.path().join("manifest-helper.log"),
        );

        let mut child = SystemScopeChildGuard::new(
            std::process::Command::new(&driver)
                .arg(&provider)
                .env_clear()
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .die_with_parent()
                .spawn()
                .expect("start the owned loader behind its pre-load barrier"),
        );
        let output = child.child.stdout.take().unwrap();
        let pidfd = Self::child_pidfd(&child);
        let mut fixture = Self {
            _dir: dir,
            provider,
            manifest,
            child,
            output,
            pidfd,
        };
        assert_eq!(
            fixture.read_ack(),
            format!("READY {}\n", fixture.child.pid())
        );
        fixture
    }

    fn read_ack(&mut self) -> String {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut ack = Vec::new();
        while !ack.ends_with(b"\n") {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !remaining.is_zero() && ack.len() < 256,
                "bounded fixture acknowledgement: {ack:?}"
            );
            assert!(system_scope_poll_fd(self.output.as_raw_fd(), remaining).unwrap());
            let mut byte = [0];
            assert_eq!(
                self.output.read(&mut byte).unwrap(),
                1,
                "fixture exited before acknowledgement: {ack:?}"
            );
            ack.push(byte[0]);
        }
        String::from_utf8(ack).unwrap()
    }

    fn discover_before_load(&self) -> Engine {
        let pid = self.child.pid();
        let mut args = system_args(vec![self.provider.clone()], None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        args.manifests = vec![self.manifest.clone()];
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the owned generation");
        let engine = Engine::discover(&args, &Scope::Pid(pid), Some(view))
            .expect("manifest-backed discovery before dlopen");
        assert_eq!(engine.publish.discovery.uncorroborated, 1);
        assert_eq!(engine.publish.discovery.modules.len(), 1);
        assert!(!engine.publish.discovery.modules[0].corroborated);
        assert_eq!(
            engine.publish.discovery.modules[0].corroboration,
            ["uncorroborated"]
        );
        assert!(
            (engine.publish.modules.iter()).all(|module| module.scanned.is_read_from_file()),
            "the child has not mapped the provider"
        );
        engine
    }

    /// U-14: the scan-only sibling of `discover_before_load` — no
    /// `--manifest` is ever passed, so the object this fixture's provider
    /// is scanned from is pinned only through the process view that mapped
    /// it (`identity::PinnedObjects`, no manifest-owned claim survives it).
    /// `verify-attach-e2e.sh`'s `observed-scan` lane is the same shape.
    fn discover_scan_only_before_load(&self) -> Engine {
        let pid = self.child.pid();
        let mut args = system_args(vec![self.provider.clone()], None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the owned generation");
        let engine = Engine::discover(&args, &Scope::Pid(pid), Some(view))
            .expect("scan-only discovery before dlopen");
        assert!(
            (engine.publish.modules.iter()).all(|module| module.scanned.is_read_from_file()),
            "the child has not mapped the provider"
        );
        engine
    }

    /// U-14 unstaged: the scan-only sibling with no `--module` hint, so
    /// nothing is staged and a late load keeps its `late_discovery` window.
    fn discover_scan_only_before_load_unstaged(&self) -> Engine {
        let pid = self.child.pid();
        let mut args = system_args(Vec::new(), None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the owned generation");
        let engine = Engine::discover(&args, &Scope::Pid(pid), Some(view))
            .expect("scan-only discovery before dlopen");
        assert!(
            engine.publish.modules.is_empty(),
            "the child has not mapped the provider"
        );
        engine
    }

    /// Packet 6.13: bare `--prearm-module` before dlopen — no manifest, so
    /// only export-proved offsets plan, and the record reads pre-arm-only.
    fn discover_prearm_before_load(&self) -> Engine {
        let pid = self.child.pid();
        let mut args = system_args(Vec::new(), None);
        args.scope = crate::cli::ScopeArg::Pid(pid);
        args.prearm_modules = vec![self.provider.clone()];
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the owned generation");
        let engine = Engine::discover(&args, &Scope::Pid(pid), Some(view))
            .expect("pre-arm discovery before dlopen");
        assert!(
            (engine.publish.modules.iter()).all(|module| module.scanned.is_read_from_file()),
            "the child has not mapped the provider"
        );
        assert_eq!(engine.publish.discovery.modules.len(), 1);
        assert_eq!(engine.publish.discovery.modules[0].sources, ["prearm"]);
        assert_eq!(
            engine.publish.discovery.modules[0].corroboration,
            ["uncorroborated"]
        );
        engine
    }

    pub(super) fn load(&mut self) {
        use std::os::unix::fs::MetadataExt as _;

        self.child
            .child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"L")
            .unwrap();
        let identity = std::fs::metadata(&self.provider).unwrap();
        assert_eq!(
            self.read_ack(),
            format!(
                "LOADED {} {} {} 68\n",
                self.child.pid(),
                identity.dev(),
                identity.ino()
            )
        );
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.pid()
    }

    pub(super) fn provider_path(&self) -> &Path {
        &self.provider
    }

    fn exit_and_reap(&mut self) {
        use std::os::fd::AsRawFd as _;

        self.child
            .child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"X")
            .unwrap();
        assert!(
            system_scope_poll_fd(self.pidfd.as_raw_fd(), std::time::Duration::from_secs(10))
                .unwrap(),
            "owned fixture must exit after release"
        );
        let status = self.child.child.wait().expect("reap the exact owned child");
        self.child.live = false;
        assert!(status.success(), "fixture exit: {status}");
    }
}

/// A provider first mapped by an already-running holder after capture
/// start must keep one stable set of active slots across inventory
/// refreshes of the unchanged holder view: each refresh that re-pins the
/// same file under a fresh object id retires the whole slot generation
/// (detaching its probes) and allocates a duplicate one, so the holder's
/// calls land in detach/reattach windows and are never counted.
#[test]
fn late_provider_keeps_single_active_slots_across_refreshes() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_scan_only_before_load();
    // Pin the wall tick quantum: the slot counts below measure re-pin
    // stability, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    fixture.load();
    engine.request_refresh(fixture.child.pid(), None);
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();
    let slots_first = engine.plan().slots.len();
    assert!(
        slots_first > 0,
        "a late load must plan slots, got {slots_first}"
    );
    assert_eq!(
        engine.plan().active_slot_count(),
        slots_first,
        "late slots start active"
    );
    let targets_first: Vec<(PinnedObjectId, u64)> = engine
        .plan()
        .slots
        .iter()
        .map(|slot| (slot.object, slot.file_offset))
        .collect();
    for _ in 0..5 {
        engine.request_refresh(fixture.child.pid(), None);
        refresh_inventory_once(&mut engine);
        engine.publish_current_capture_facts().unwrap();
    }
    assert_eq!(
        engine.plan().slots.len(),
        slots_first,
        "no duplicate slot rows across refreshes of the unchanged holder"
    );
    assert_eq!(
        engine.plan().active_slot_count(),
        slots_first,
        "the late provider stays active while its holder lives"
    );
    let targets_last: Vec<(PinnedObjectId, u64)> = engine
        .plan()
        .slots
        .iter()
        .map(|slot| (slot.object, slot.file_offset))
        .collect();
    assert_eq!(
        targets_last, targets_first,
        "the same pinned objects stay attached across refreshes"
    );
}

/// Unlike the synthetic corroboration unit tests, these regressions acquire
/// their manifest and scanned table independently from a real shared object.
/// Calling refresh requests service; only accepted tables plus publication
/// establish agreement. No loader event or elapsed delay is an acknowledgement.
#[test]
fn lifecycle_completed_discovery_agreement_survives_real_child_exit() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_before_load();
    // Pin the wall quanta: the completeness pins below measure acquisition
    // logic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    let generation = engine.view_table.views[0].id();
    fixture.load();
    engine.request_refresh(fixture.child.pid(), None);
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();

    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.view_table.views[0].id(), generation);
    assert!(
        engine.view_table.views[0].still_the_same(),
        "agreement is acknowledged while the child is alive"
    );
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == generation
                && module
                    .scanned
                    .tables
                    .iter()
                    .any(|table| table.entries.len() == 68)),
        "a real complete table must have been acquired: {:?}",
        engine.publish.modules
    );
    assert_eq!(engine.publish.discovery.uncorroborated, 0, "{:?}", engine.publish.discovery);
    assert_eq!(engine.publish.discovery.conflicts, 0);
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    assert!(engine.publish.discovery.modules[0].corroborated);
    assert_eq!(engine.publish.discovery.modules[0].corroboration, ["agreed"]);
    let identity = (
        engine.publish.discovery.modules[0].dev,
        engine.publish.discovery.modules[0].ino,
        engine.publish.discovery.modules[0].sha256.clone(),
    );

    fixture.exit_and_reap();
    refresh_inventory_once(&mut engine);
    engine.publish_current_capture_facts().unwrap();

    assert!(engine.expected_target_exit());
    assert!(engine.view_table.views.is_empty());
    assert!(
        (engine.publish.modules.iter())
            .all(|module| module.scanned.is_read_from_file()),
        "only the staged file survives the exit"
    );
    // U-14: this fixture is manifest-backed (`discover_before_load` passes
    // `args.manifests`), so its object stays pinned independently of the
    // process view that exited — `identity::PinnedObjects::remove_view`
    // "without disturbing ... a manifest that still owns the same opened
    // object". active_slots therefore survives the exit exactly like the
    // capture-lifetime facts around it; see
    // `lifecycle_scan_only_exit_reports_zero_active_slots` for the scan-only
    // case, where the same exit drives it to 0.
    let facts = engine.capture_facts();
    assert!(facts.slots > 0, "allocated slots survive the exit");
    assert_eq!(
        facts.active_slots, facts.slots,
        "a manifest-attested object stays active after its process view exits"
    );
    assert_eq!(engine.publish.discovery.uncorroborated, 0, "{:?}", engine.publish.discovery);
    assert_eq!(engine.publish.discovery.conflicts, 0);
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "the historical provider survives retirement"
    );
    let module = &engine.publish.discovery.modules[0];
    assert_eq!((module.dev, module.ino, module.sha256.clone()), identity);
    assert!(module.corroborated);
    assert_eq!(module.corroboration, ["agreed"]);
    assert!(engine.publish.plan.skipped.is_empty(), "{:?}", engine.publish.plan.skipped);
}

/// Packet 6.13: the terminal path over a bare pre-arm watch. Nothing ever
/// links (the scripted session holds no links), so liveness leaves the
/// watch pinned-unarmed, and the scope-end finish cancels it and merges
/// the assembly keys onto every record.
#[test]
fn prearm_finish_closes_watches_and_merges_assembly_keys() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    assert!(engine.has_prearm_watches());
    // The proved export set is nonempty: the watch arms-nothing-yet rather
    // than reading unavailable.
    assert!(
        !engine.plan().slots.is_empty(),
        "bare pre-arm must plan its proved exports"
    );
    let state_of = |engine: &Engine| {
        engine.publish.discovery.modules[0]
            .watch
            .as_ref()
            .expect("discovery renders the watch")
            .state
    };
    assert_eq!(state_of(&engine), PrearmWatchState::PinnedUnarmed);

    let session = ScriptedSession::default();
    engine.refresh_prearm_liveness(&session, None);
    assert_eq!(state_of(&engine), PrearmWatchState::PinnedUnarmed);

    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        None,
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    let record = &engine.publish.discovery.modules[0];
    let watch = record.watch.as_ref().expect("finish renders every watch");
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ScopeEnd));
    // The clock is unknown in this drive, so no `until_ns` is claimable —
    // but the end still latches exactly once via `ended_by`.
    assert_eq!(watch.until_ns, None);
    // Assembly ran: the key is present and null (nothing attached), and
    // the never-mapped watch discloses no window of its own.
    assert_eq!(record.attached_at_ns, Some(None));
    assert_eq!(record.unobserved_windows, None);
}

/// Packet 6.13 residual: one bare pre-arm watch driven to its terminal
/// state with scripted links/stamps and explicit terminal health, all with
/// zero observed use. Stamps land at 1000, the frozen stop at 5000: a
/// qualified interval closes at the stop, a truncated one at its proof.
fn finish_prearm_terminal_health(
    kernel: crate::metrics::KernelEvidence,
    malformed_records: u64,
    gap_episodes: u64,
) -> crate::render::PrearmWatch {
    use crate::render::PrearmWatchEnd;

    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    assert!(engine.has_prearm_watches());
    assert!(
        !engine.plan().slots.is_empty(),
        "bare pre-arm must plan its proved exports"
    );
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 1000);
    }
    if gap_episodes > 0 {
        engine.intake.physical_gap.episodes = gap_episodes;
    }
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &kernel,
        malformed_records,
        None,
        false,
        None,
    );
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    *engine.publish.discovery.modules[0]
        .watch
        .as_ref()
        .expect("finish renders every watch")
}

/// Quiet and healthy with zero use: armed plus clean terminal health
/// reads `armed_idle` over the closed stop-bounded interval.
#[test]
fn prearm_quiet_healthy_arms_idle_with_closed_bounds() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    let watch = finish_prearm_terminal_health(crate::metrics::KernelEvidence::default(), 0, 0);
    assert_eq!(watch.state, PrearmWatchState::ArmedIdle);
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(watch.until_ns, Some(5000));
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ScopeEnd));
}

/// Call-event loss with zero observed use: the quiet claim is refused and
/// the armed interval truncates as health loss, never `armed_idle`.
#[test]
fn prearm_call_ring_loss_refuses_idle() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    let kernel = crate::metrics::KernelEvidence {
        ring_loss: 1,
        ..Default::default()
    };
    let watch = finish_prearm_terminal_health(kernel, 0, 0);
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::HealthLoss));
    // The truncation closes at the last proven-clean bound (the arm 1000),
    // never at the link-only advanced stop 5000.
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(watch.until_ns, Some(1000));
}

/// Scope and identity refusals with zero use end scope-uncertain: cgroup
/// admission, kernel/discovery ABI and kernel identity/control signals.
#[test]
fn prearm_scope_identity_refusal_ends_scope_uncertain() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    let cgroup = crate::metrics::KernelEvidence {
        cgroup_scope_failures: 1,
        ..Default::default()
    };
    let identity = crate::metrics::KernelEvidence {
        control: crate::metrics::KernelControl {
            identity_unavailable: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let kernel_abi = crate::metrics::KernelEvidence {
        abi_refusals: 1,
        ..Default::default()
    };
    for kernel in [cgroup, identity, kernel_abi] {
        let watch = finish_prearm_terminal_health(kernel, 0, 0);
        assert_eq!(watch.state, PrearmWatchState::Ended);
        assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ScopeUncertain));
        assert_eq!(watch.since_ns, Some(1000));
        assert_eq!(watch.until_ns, Some(1000));
    }
    // Discovery-side ABI refusal refuses through the engine's own snapshot.
    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 1000);
    }
    engine.publish.counter_snapshot.abi_refusals = 1;
    engine.finish_prearm_capture(
        &session,
        crate::render::PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let watch = engine.publish.discovery.modules[0]
        .watch
        .as_ref()
        .expect("finish renders every watch");
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ScopeUncertain));
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(watch.until_ns, Some(1000));
}

/// A malformed call feed with zero use refuses the quiet claim as loss.
#[test]
fn prearm_malformed_feed_refuses_idle() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    let watch = finish_prearm_terminal_health(crate::metrics::KernelEvidence::default(), 1, 0);
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::HealthLoss));
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(watch.until_ns, Some(1000));
}

/// Link gaps refuse the quiet claim: a finally lost link truncates at the
/// arm instant, and a recorded gap episode voids idle even when the final
/// snapshot shows every link live.
#[test]
fn prearm_link_gaps_refuse_idle() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    // Detach: arm with live links, then lose every link before the end.
    // The claim truncates at the last verified instant (the arm 1000), not
    // at the detection time (the stop 5000).
    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    let mut linked = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        linked.scripted_links.insert(slot.index);
        linked.scripted_stamps.insert(slot.index, 1000);
    }
    engine.refresh_prearm_liveness(&linked, Some(1000));
    let unlinked = ScriptedSession::default();
    engine.finish_prearm_capture(
        &unlinked,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let watch = engine.publish.discovery.modules[0]
        .watch
        .as_ref()
        .expect("finish renders every watch");
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::HealthLoss));
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(watch.until_ns, Some(1000));
    // Rebuild: a healed gap the final snapshot cannot see still voids the
    // uninterrupted-quiet claim.
    let watch = finish_prearm_terminal_health(crate::metrics::KernelEvidence::default(), 0, 1);
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::HealthLoss));
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(watch.until_ns, Some(1000));
}

/// Packet 6.13 round-2 (F3): an object change detected after the first
/// stop must not extend the published bound past it. The watch arms at
/// 1000, the first stop freezes at 1000, and the change is detected later
/// at real-clock time: the published `until_ns` never exceeds the stop.
/// Round-3 (re-audit finding 1): the stop caps the coverage end only — the
/// published bracket still equals the real held-FD evidence.
#[test]
fn prearm_object_change_detected_after_stop_never_exceeds_first_stop() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};
    use std::io::Write as _;

    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    assert!(engine.has_prearm_watches());
    let watch_id = engine
        .prearm_watch.prearm
        .watches()
        .keys()
        .next()
        .copied()
        .expect("one pre-arm watch");
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 1000);
    }
    // A last successful held-FD check after the synthetic stop: the
    // published bracket must preserve it, not rewrite it to the stop.
    assert_eq!(engine.pinned().check_object_unchanged(watch_id), Ok(true));
    // Dirty the pinned provider after arming so the terminal refresh
    // detects the change at real-clock time (far past the frozen stop).
    std::thread::sleep(std::time::Duration::from_millis(20));
    {
        let provider = fixture.provider_path();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(provider)
            .expect("dirty the pinned provider");
        file.write_all(b"x").expect("extend the pinned provider");
        file.sync_all().expect("persist the change");
    }
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(1000),
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let watch = engine.publish.discovery.modules[0]
        .watch
        .as_ref()
        .expect("finish renders every watch");
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ObjectChanged));
    assert_eq!(watch.since_ns, Some(1000));
    let until = watch
        .until_ns
        .expect("an object-changed end carries its bound");
    assert!(
        until <= 1000,
        "published bound {until} exceeds the first stop 1000"
    );
    // Round-3 (re-audit finding 1): the stop bounds the coverage end only.
    // The published bracket must equal the real held-FD evidence — both
    // checks ran after the synthetic stop, and neither may be rewritten.
    let real = engine
        .pinned()
        .change_bracket(watch_id)
        .expect("detection latched a real held-FD bracket");
    assert!(
        real.last_ok_ns > 1000 && real.detected_ns > 1000,
        "both bracket checks ran after the synthetic stop 1000: {real:?}"
    );
    assert_eq!(
        watch.changed,
        Some(real),
        "published bracket must equal the held-FD evidence"
    );
}

/// Packet 6.13 round-4 (re-audit finding 1): an object change detected
/// during terminal cleanup after an *unknown* first stop must not publish
/// a numeric coverage end — the detection ran in the blind tail past the
/// stop, so it cannot bound coverage. The watch still ends
/// `object_changed` with the exact held-FD bracket, but `until_ns` stays
/// unknown.
#[test]
fn prearm_unknown_first_stop_keeps_end_unknown_after_object_change() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};
    use std::io::Write as _;

    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    assert!(engine.has_prearm_watches());
    let watch_id = engine
        .prearm_watch.prearm
        .watches()
        .keys()
        .next()
        .copied()
        .expect("one pre-arm watch");
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 1000);
    }
    // A last successful held-FD check before dirtying: the published
    // bracket must preserve it, even though the coverage end is unknown.
    assert_eq!(engine.pinned().check_object_unchanged(watch_id), Ok(true));
    // Dirty the pinned provider after arming so the terminal refresh
    // detects the change at real-clock time, in the blind tail.
    std::thread::sleep(std::time::Duration::from_millis(20));
    {
        let provider = fixture.provider_path();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(provider)
            .expect("dirty the pinned provider");
        file.write_all(b"x").expect("extend the pinned provider");
        file.sync_all().expect("persist the change");
    }
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        None,
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let watch = engine.publish.discovery.modules[0]
        .watch
        .as_ref()
        .expect("finish renders every watch");
    assert_eq!(watch.state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ObjectChanged));
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(
        watch.until_ns, None,
        "a blind-tail detection must not publish a numeric coverage end"
    );
    let real = engine
        .pinned()
        .change_bracket(watch_id)
        .expect("detection latched a real held-FD bracket");
    assert_eq!(
        watch.changed,
        Some(real),
        "published bracket must equal the held-FD evidence"
    );
}

/// Packet 6.13 round-4 (re-audit finding 1, control): a healthy watch
/// closed at an unknown first stop ends with an unknown boundary and no
/// change bracket.
#[test]
fn prearm_unknown_first_stop_healthy_watch_ends_unknown() {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};

    let fixture = DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    assert!(engine.has_prearm_watches());
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 1000);
    }
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        None,
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    let watch = engine.publish.discovery.modules[0]
        .watch
        .as_ref()
        .expect("finish renders every watch");
    assert_eq!(watch.state, PrearmWatchState::ArmedIdle);
    assert_eq!(watch.ended_by, Some(PrearmWatchEnd::ScopeEnd));
    assert_eq!(watch.since_ns, Some(1000));
    assert_eq!(watch.until_ns, None);
    assert_eq!(watch.changed, None);
}
