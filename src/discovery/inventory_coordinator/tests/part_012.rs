
#[test]
fn scoped_driver_dies_with_aborted_observer() {
    // Anti-orphan regression: an EXPLICITLY-OWNED fixture dies with
    // its observer even while SIGSTOPped, instead of lingering
    // stopped on shared coordination. The twin orphans a real
    // driver through a choreographed shell under the isolated
    // helper reaper: the shell waits for driver readiness,
    // SIGSTOPs the driver, then waits for the twin's release. The
    // twin first proves the fixture is LIVE and STOPPED (state T —
    // the startup orphan guard only runs before readiness, so a
    // stopped driver proves the guard passed and the stop landed),
    // releases the shell, and asserts the helper reaped the pid —
    // reading /proc state so a lingering zombie cannot masquerade
    // as survival. Fails pre-fix with the orphan still stopped.
    let dir = tempfile::tempdir().unwrap();
    let (provider, driver) = build_scoped_pair(dir.path());
    let reaper = build_orphan_reaper(dir.path());
    let mut twin = spawn_orphan_observer(dir.path(), &reaper, &driver, &provider, "1", "1");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !twin.sync.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "observer never staged the stopped fixture: {}",
            std::fs::read_to_string(&twin.log).unwrap_or_default()
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let pid: u32 = std::fs::read_to_string(&twin.pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // Live AND stopped: SIGSTOP delivery is async, so poll for T.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let state = proc_state(pid);
        if state == Some('T') {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "owned fixture never reached stopped state: pid {pid} state {state:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // SAFETY: kill(pid, 0) only probes existence; T proves liveness.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
    std::fs::write(&twin.go, b"go").unwrap();
    let status = twin.reaper.0.wait().unwrap();
    assert!(
        status.success(),
        "helper reaper reaps the orphaned owned fixture: {}",
        std::fs::read_to_string(&twin.reaper_log).unwrap_or_default()
    );
    // The report proves THIS helper did the reaping — not PID 1 or
    // an unrelated subreaper — and that the death signal (not an
    // exit) killed the stopped fixture.
    let report = std::fs::read_to_string(&twin.reaped).unwrap();
    assert_eq!(
        report,
        format!("REAPED {pid} signal=9\n"),
        "the helper reaped the signal-killed fixture"
    );
    // Reaped, not merely dead: poll /proc disappearance, reporting
    // the last state so survival (T/R/S) and unreaped death (Z)
    // stay distinguishable.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match proc_state(pid) {
            None => return,
            Some(state) => {
                if std::time::Instant::now() >= deadline {
                    // SAFETY: pid names only the twin's orphaned driver.
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                    }
                    panic!(
                        "orphaned owned fixture not reaped 5s after its observer died: pid {pid} state {state}"
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

#[test]
fn rust_parent_death_kills_owned_fixture_without_c_flag() {
    // Rust-path parent-death twin: the driver runs WITHOUT
    // --die-with-parent, so only the PR_SET_PDEATHSIG armed by
    // OwnedStoppedChild::harden_spawn (which survives exec) can
    // kill it; the C path cannot mask a removed Rust
    // registration. A helper thread performs the hardened spawn
    // and the SIGSTOP handshake, proves the fixture live and
    // stopped, then exits: the death signal fires for the dead
    // spawner thread even though the test process lives on
    // (spawn() returns only after exec, so the registration runs
    // strictly before the thread can exit — no arm-vs-exit race).
    // The twin then observes the zombie (Z) — a state only death
    // produces — before reaping through the retained handle.
    // Fails if the Rust registration is removed: the orphan stays
    // stopped.
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let dir = tempfile::tempdir().unwrap();
    let (provider, driver) = build_scoped_pair(dir.path());
    let ready = dir.path().join("ready");
    let helper = std::thread::spawn(move || {
        let child = OwnedStoppedChild::spawn_stopped(
            std::process::Command::new(&driver)
                .arg("--ready")
                .arg(&ready)
                .arg("--call")
                .arg(&provider)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null()),
            |pid| {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !ready.exists() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "rust-owned driver did not finish startup"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                // SAFETY: pid names the child retained by spawn_stopped.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
            },
        );
        // Live AND stopped before the thread exits: SIGSTOP
        // delivery is async, so poll for T.
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if proc_state(pid) == Some('T') {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "rust-owned fixture never reached stopped state: pid {pid}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // The thread exits with the live stopped child retained:
        // the death signal fires for the dead spawner thread.
        child
    });
    let child = helper
        .join()
        .expect("helper thread completes the hardened spawn");
    let pid = child.id();
    // Dead, not surviving: poll for the zombie the retained
    // handle has not reaped yet, so death stays distinguishable
    // from a lingering stop.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match proc_state(pid) {
            Some('Z') => break,
            state => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "rust-owned fixture survived its spawner thread: pid {pid} state {state:?}"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
    drop(child);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if proc_state(pid).is_none() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "rust-owned fixture not reaped after death: pid {pid}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn ground_truth_fixture_survives_observer_exit() {
    // Scoped-policy twin: a fixture WITHOUT --die-with-parent must
    // outlive its observer, so post-observer /proc verification keeps
    // working (the identity sweeps read holders' live mappings AFTER
    // the observer exits). Same choreography as the owned twin, but
    // unowned and unstopped: after the shell exits, the twin proves
    // the driver was orphaned (adopted by the helper reaper), is
    // alive, and still serves mapping ground truth — then the
    // helper reaps it after the twin's SIGKILL. Fails if
    // parent-death handling ever goes unconditional.
    let dir = tempfile::tempdir().unwrap();
    let (provider, driver) = build_scoped_pair(dir.path());
    let reaper = build_orphan_reaper(dir.path());
    let mut twin = spawn_orphan_observer(dir.path(), &reaper, &driver, &provider, "0", "0");
    let helper = twin.reaper.0.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !twin.sync.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "observer never staged the fixture: {}",
            std::fs::read_to_string(&twin.log).unwrap_or_default()
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let pid: u32 = std::fs::read_to_string(&twin.pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // SAFETY: kill(pid, 0) only probes existence.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);
    std::fs::write(&twin.go, b"go").unwrap();
    // The shell exits on release while the helper reaper stays
    // alive waiting for the driver: wait for the shell pid itself
    // to vanish (the reaper waitpids it promptly).
    let shell: u32 = std::fs::read_to_string(&twin.shell)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if proc_state(shell).is_none() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "observer shell never exited after release: {}",
            std::fs::read_to_string(&twin.log).unwrap_or_default()
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // A death signal would land in milliseconds; two seconds of
    // survival proves the policy stayed scoped.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let state = proc_state(pid);
    assert!(
        matches!(state, Some('R' | 'S')),
        "ground-truth fixture survives its observer: pid {pid} state {state:?}"
    );
    let ppid = proc_ppid(pid);
    assert_eq!(
        ppid,
        Some(helper),
        "fixture adopted by the helper reaper after observer exit: ppid {ppid:?} helper {helper}"
    );
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    assert!(
        maps.contains("scoped-provider.so"),
        "live mappings stay readable for ground truth"
    );
    // SAFETY: pid names only the twin's driver.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    let status = twin.reaper.0.wait().unwrap();
    assert!(
        status.success(),
        "helper reaper reaps the ground-truth fixture: {}",
        std::fs::read_to_string(&twin.reaper_log).unwrap_or_default()
    );
    let report = std::fs::read_to_string(&twin.reaped).unwrap();
    assert_eq!(
        report,
        format!("REAPED {pid} signal=9\n"),
        "the helper reaped the signal-killed fixture"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if proc_state(pid).is_none() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "ground-truth fixture not reaped after SIGKILL: pid {pid}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn owned_spawn_reports_exec_failure() {
    // The selective scrub preserves Rust's spawn-error channel: an
    // exec failure must surface as spawn() Err carrying the real
    // errno, not as a bogus Ok child. Fails pre-fix (indiscriminate
    // close) with Ok for a dead pid.
    let mut command = std::process::Command::new("/nonexistent/p11scope-fixture-probe");
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::harden_spawn(
        &mut command,
    );
    let err = command
        .spawn()
        .expect_err("exec failure must surface, not a bogus Ok child");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::NotFound,
        "the real errno crosses the channel: {err}"
    );
}

struct ReturningLivenessSource {
    control: CollectionControl,
    armed: std::rc::Rc<std::cell::Cell<bool>>,
    returned: std::rc::Rc<std::cell::Cell<usize>>,
    successful: std::rc::Rc<std::cell::Cell<usize>>,
    stop_on_return: bool,
    proc_fallback: bool,
    signal_on_return: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl crate::discovery::caller_registry::ProcessSource for ReturningLivenessSource {
    type Pin = crate::process::PidPin;

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        OsProcessSource.open(pid)
    }
    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        // The fallback branch performs the same actual /proc start-time
        // operation as PidPin's documented fallback, without changing the
        // ordinary source or forcing the host's pidfd capability off.
        let same = if self.proc_fallback {
            crate::process::process_start_time(pin.pid()).ok() == pin.start_time()
        } else {
            OsProcessSource.still_the_same(pin)
        };
        if self.armed.get() {
            self.returned.set(self.returned.get() + 1);
            if same {
                self.successful.set(self.successful.get() + 1);
            }
            if self.stop_on_return {
                if let Some(signals) = &self.signal_on_return {
                    signals.store(1, std::sync::atomic::Ordering::SeqCst);
                } else {
                    self.control.cancel();
                }
            }
        }
        same
    }
    fn start_time(&self, pid: u32) -> Option<u64> {
        OsProcessSource.start_time(pid)
    }
    fn exe_identity(&self, pid: u32) -> Option<crate::discovery::caller_registry::ExeIdentity> {
        OsProcessSource.exe_identity(pid)
    }
    fn gone(&self, pid: u32) -> bool {
        OsProcessSource.gone(pid)
    }
    fn proven_exited(&self, pid: u32) -> bool {
        OsProcessSource.proven_exited(pid)
    }
    fn leader_proven_live(&self, pid: u32, pin: &Self::Pin) -> bool {
        OsProcessSource.leader_proven_live(pid, pin)
    }
}

fn cgroup_returning_liveness_control(
    stop_on_return: bool,
    proc_fallback: bool,
    original_signal_source: bool,
) {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (fixture, child, old_coordinator) = cgroup_provider_scene();
    drop(old_coordinator);
    let signal_flag =
        original_signal_source.then(crate::inventory_dashboard::StopFlag::test_without_handlers);
    let signals = signal_flag.as_ref().map(|flag| flag.signal_source());
    let control = signals.as_ref().map_or_else(
        || CollectionControl::new(None),
        |source| CollectionControl::new(None).with_operator_stop_source(Arc::clone(source)),
    );
    let armed = std::rc::Rc::new(std::cell::Cell::new(false));
    let returned = std::rc::Rc::new(std::cell::Cell::new(0));
    let successful = std::rc::Rc::new(std::cell::Cell::new(0));
    let source = ReturningLivenessSource {
        control: control.clone(),
        armed: armed.clone(),
        returned: returned.clone(),
        successful: successful.clone(),
        stop_on_return,
        proc_fallback,
        signal_on_return: signals,
    };
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(fixture.path()).unwrap(),
        HookRegistry::builtin(),
        vec![fixture.path().join("scoped-provider.so")],
        vec![],
        source,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            control,
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(child.id())
            .is_some_and(|preparation| preparation.check()),
        "the real provider child supplies attributable facts before preparation"
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    provider_read_test::observe(
        move || armed.set(true), // after actual provider retention, before final sampling
        || coordinator.commit_batch(false).unwrap(),
    );
    assert_eq!(
        returned.get(),
        1,
        "exactly the final source liveness operation returned"
    );
    assert_eq!(
        successful.get(),
        1,
        "the retained child remained the same generation"
    );
    if let Some(flag) = &signal_flag {
        assert_eq!(flag.signal_count(), usize::from(stop_on_return));
    }
    let completion = coordinator.take_cgroup_completion().unwrap();
    if stop_on_return {
        assert_eq!(
            completion.admitted, 0,
            "stop during returning liveness must precede ID mint"
        );
        assert_eq!(coordinator.adapter.live_id(child.id()), None);
        assert_eq!(coordinator.adapter.records().count(), 0);
        assert_eq!(coordinator.attach_set.len(), 0);
        assert_eq!(coordinator.registry.caller_count(), 0);
        assert_eq!(
            completion.outcome,
            ScopedCollectionOutcome::Cancelled(
                crate::scope::inventory_cgroup::CollectionStop::OperatorStop
            )
        );
    } else {
        assert_eq!(completion.admitted, 1);
        assert!(coordinator.adapter.live_id(child.id()).is_some());
        assert!(coordinator.attach_set.len() > 0);
        assert!(coordinator.registry.edges().next().is_some());
    }
}

#[test]
fn cgroup_returning_liveness_stop_prevents_caller_mint() {
    cgroup_returning_liveness_control(true, false, false);
}

#[test]
fn cgroup_returning_liveness_proc_fallback_stop_prevents_caller_mint() {
    cgroup_returning_liveness_control(true, true, false);
}

#[test]
fn cgroup_returning_liveness_healthy_child_keeps_admission() {
    cgroup_returning_liveness_control(false, false, false);
}

#[test]
fn cgroup_runtime_original_signal_after_returning_liveness_prevents_mint() {
    cgroup_returning_liveness_control(true, false, true);
}

#[test]
fn cgroup_runtime_original_signal_liveness_healthy_keeps_admission() {
    cgroup_returning_liveness_control(false, false, true);
}

fn cgroup_original_signal_retention_control(stop_on_return: bool) {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let flag = crate::inventory_dashboard::StopFlag::test_without_handlers();
    let original_source = flag.signal_source();
    let control =
        CollectionControl::new(None).with_operator_stop_source(Arc::clone(&original_source));
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            control,
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(child.id())
            .is_some_and(|preparation| preparation.check()),
        "real provider child has attributable facts"
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    let returned = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = returned.clone();
    provider_read_test::observe(
        move || {
            count.set(count.get() + 1);
            if stop_on_return {
                original_source.store(1, std::sync::atomic::Ordering::SeqCst);
            }
        },
        || coordinator.commit_batch(false).unwrap(),
    );
    assert!(
        returned.get() > 0,
        "actual held provider metadata read returned"
    );
    assert_eq!(flag.signal_count(), usize::from(stop_on_return));
    let completion = coordinator.take_cgroup_completion().unwrap();
    if stop_on_return {
        assert_eq!(
            completion.admitted, 0,
            "original signal during final preparation must stop ID mint"
        );
        assert_eq!(coordinator.adapter.live_id(child.id()), None);
        assert_eq!(coordinator.attach_set.len(), 0);
        assert_eq!(coordinator.registry.caller_count(), 0);
        assert_eq!(
            completion.outcome,
            ScopedCollectionOutcome::Cancelled(
                crate::scope::inventory_cgroup::CollectionStop::OperatorStop
            )
        );
    } else {
        assert_eq!(completion.admitted, 1);
        assert!(coordinator.attach_set.len() > 0);
        assert!(coordinator.registry.edges().next().is_some());
    }
}

#[test]
fn cgroup_runtime_original_signal_after_returning_provider_prevents_mint() {
    cgroup_original_signal_retention_control(true);
}

#[test]
fn cgroup_runtime_original_signal_provider_healthy_keeps_admission() {
    cgroup_original_signal_retention_control(false);
}

#[test]
fn cgroup_review_provider_transaction_admits_after_retention_and_final_sample() {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(child.id())
            .is_some_and(|preparation| preparation.check()),
        "a real provider scan produced attributable facts for the held child"
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let read_counter = reads.clone();
    provider_read_test::observe(
        move || read_counter.set(read_counter.get() + 1),
        || coordinator.commit_batch(false).unwrap(),
    );
    assert!(
        reads.get() > 0,
        "real provider retention metadata reads ran"
    );
    assert!(
        coordinator.attach_set.len() > 0,
        "provider endpoints actually admitted"
    );
    assert!(coordinator.registry.edges().count() > 0);
    assert_eq!(coordinator.take_cgroup_completion().unwrap().admitted, 1);
}

#[test]
fn cgroup_review_movement_during_retention_prevents_admission_and_targets() {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (fixture, child, mut coordinator) = cgroup_provider_scene();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(child.id())
            .is_some_and(|preparation| preparation.check())
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    let membership = fixture.path().join("cgroup.procs");
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let read_counter = reads.clone();
    provider_read_test::observe(
        move || {
            read_counter.set(read_counter.get() + 1);
            std::fs::write(&membership, b"").unwrap();
        },
        || coordinator.commit_batch(false).unwrap(),
    );
    assert!(
        reads.get() > 0,
        "movement occurred after actual provider retention read"
    );
    assert_eq!(
        coordinator.adapter.len(),
        0,
        "the final sample must enclose provider reads"
    );
    assert_eq!(coordinator.attach_set.len(), 0);
    assert_eq!(coordinator.registry.edges().count(), 0);
    assert!(coordinator.take_target_delta().is_empty());
    assert_ne!(
        coordinator.take_cgroup_completion().unwrap().outcome,
        ScopedCollectionOutcome::Complete
    );
}

#[test]
fn cgroup_review_mixed_retention_move_keeps_the_other_valid_member() {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (fixture, moved, mut coordinator) = cgroup_provider_scene();
    let provider = &coordinator.engine.module_hints[0];
    let kept = spawn_cgroup_provider_child(fixture.path(), provider, "ready-second");
    let membership = fixture.path().join("cgroup.procs");
    std::fs::write(&membership, format!("{}\n{}\n", moved.id(), kept.id())).unwrap();
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(moved.id())
            .is_some_and(|preparation| preparation.check())
    );
    assert!(
        collection
            .preparation(kept.id())
            .is_some_and(|preparation| preparation.check())
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    let retained_member = format!("{}\n", kept.id());
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let read_counter = reads.clone();
    provider_read_test::observe(
        move || {
            read_counter.set(read_counter.get() + 1);
            std::fs::write(&membership, &retained_member).unwrap();
        },
        || coordinator.commit_batch(false).unwrap(),
    );
    assert!(
        reads.get() > 0,
        "movement occurred at actual retention metadata read"
    );
    assert_eq!(
        coordinator.adapter.live_id(moved.id()),
        None,
        "the member removed before the final sample is withheld"
    );
    let kept_id = coordinator
        .adapter
        .live_id(kept.id())
        .expect("valid member remains useful");
    assert_eq!(coordinator.adapter.len(), 1);
    assert!(coordinator.attach_set.len() > 0);
    assert!(
        coordinator
            .registry
            .edges()
            .any(|edge| edge.caller == kept_id)
    );
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(completion.admitted, 1);
    assert_ne!(completion.outcome, ScopedCollectionOutcome::Complete);
}

#[test]
fn cgroup_review_stop_during_retention_prevents_admission_and_targets() {
    use crate::discovery::inventory_attach_set::provider_read_test;
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let control = CollectionControl::new(None);
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            control.clone(),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(child.id())
            .is_some_and(|preparation| preparation.check())
    );
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    // In production this holds for later passes only: a pass-0 worker
    // that already returned has its stop state frozen, so a stop after
    // the first collection finishes lets that pass publish (controller
    // ruling 2026-11-10 05:05). This direct collection is never frozen.
    let reads = std::rc::Rc::new(std::cell::Cell::new(0));
    let read_counter = reads.clone();
    provider_read_test::observe(
        move || {
            read_counter.set(read_counter.get() + 1);
            control.cancel();
        },
        || coordinator.commit_batch(false).unwrap(),
    );
    assert!(
        reads.get() > 0,
        "stop was requested after actual provider retention read"
    );
    assert_eq!(
        coordinator.adapter.len(),
        0,
        "stop cannot authorize a caller before provider reads end"
    );
    assert_eq!(coordinator.attach_set.len(), 0);
    assert_eq!(coordinator.registry.edges().count(), 0);
    assert!(coordinator.take_target_delta().is_empty());
    assert_eq!(
        coordinator.take_cgroup_completion().unwrap().outcome,
        ScopedCollectionOutcome::Cancelled(
            crate::scope::inventory_cgroup::CollectionStop::OperatorStop
        )
    );
}

#[test]
fn cgroup_operator_stop_after_scan_publishes_partial_pass0() {
    // Data-always (owner, binding): an operator stop during pass-0
    // publishes what was scanned so far with a named incomplete gap,
    // never discarding to 0. The stop lands after the worker returned
    // its scanned member but before the final sample (commit-sample
    // stage): the transaction cannot complete, but the scan is real.
    let (_fixture, child, mut coordinator) = cgroup_provider_scene();
    let control = CollectionControl::new(None);
    let collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            control.clone(),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection.preparation(child.id()).is_some(),
        "actual provider scan ran before the stop"
    );
    control.cancel();
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        coordinator.registry.caller_count(),
        1,
        "the scanned caller publishes instead of discarding to 0"
    );
    assert!(
        coordinator.registry.edges().next().is_some(),
        "the scanned caller's module edge publishes"
    );
    let gaps: Vec<String> = coordinator
        .registry
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect();
    assert!(
        gaps.iter()
            .any(|subject| subject == "collection incomplete (stopped by operator)"),
        "the partial scan names the operator stop: {gaps:?}"
    );
    assert!(
        !gaps
            .iter()
            .any(|subject| subject == "cgroup scope transaction incomplete"),
        "scan-only replaces the generic transaction gap: {gaps:?}"
    );
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Cancelled(
            crate::scope::inventory_cgroup::CollectionStop::OperatorStop
        )
    );
    assert_eq!(completion.admitted, 1);
}
