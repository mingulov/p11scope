
/// A zombie (exited but unreaped) member of the initial scan is silent like
/// a reaped exit: it can map nothing new and make no new calls, so there
/// is no unknown to publish. Before the fix, reaped-only detection missed
/// zombies and the scan published an unreadable-member skip that failed
/// strict system cells under short-lived-process churn.
#[test]
fn initial_scan_zombie_member_is_silent_like_a_reaped_exit() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..2)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let live = children.0[0].id();
    let zombie = children.0[1].id();
    for pid in [live, zombie] {
        wait_sleep_child_parked(pid);
    }
    children.0[1].kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !process::main_thread_finished(zombie) {
        assert!(
            std::time::Instant::now() < deadline,
            "SIGKILLed child did not become an unreaped zombie"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        !process::look(zombie).is_free(),
        "the unreaped zombie still has /proc stat"
    );
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{live}\n{zombie}\n"),
    )
    .expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == live),
        "the live member is retained"
    );
    assert!(
        !engine.cgroup.base_counters.object_skips.iter().any(|skip| {
            skip.subject == UNREADABLE_MEMBER_SUBJECT && skip.reason == UNREADABLE_MEMBER_REASON
        }),
        "a zombie member earns silence, not an unreadable-member skip: {:?}",
        engine.cgroup.base_counters.object_skips
    );
}

/// Task 2 (cgroup-256 B1): the multi-process scan cap is a CLI-settable Engine
/// field, not a hardcoded constant. Five live members with the cap at two: the
/// initial pass scans at most two and publishes a skip naming the effective
/// value, ordinary refresh ticks keep the retained set (filling a free slot
/// by rotation, never past the cap) and republish the bound as a deferral
/// gap, and the reconciliation pass republishes it as a rarity selection.
/// (Task 4: identical members share one provider group, so five `sleep`s
/// deep-scan as one representative — the bound is an upper bound now, not a
/// pid-order head-take.)
#[test]
fn max_scan_pids_bounds_initial_scan_and_refresh() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..5)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let mut args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: Some(2),
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    // Readiness (same idiom as the id-exhaustion sibling): a pre-exec child
    // still maps this test binary, which would split the provider groups and
    // move the representatives. Discover only once every child execed sleep.
    for child in &children.0 {
        wait_sleep_child_parked(child.id());
    }

    // The sweep can transiently degrade under parallel load (one maps read
    // fails, that pid trails as an individual, and the representatives move),
    // so retry for an agreeing discovery. A deterministically broken selection
    // never agrees and still fails on the last attempt (Task-2 retry idiom).
    let mut lowest_first = pids.clone();
    lowest_first.sort_unstable();
    let mut agreed = None;
    for _ in 0..50 {
        let candidate =
            Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
        let view_pids: Vec<u32> = candidate.view_table.views.iter().map(|view| view.pid()).collect();
        let agrees = view_pids.as_slice() == &lowest_first[..view_pids.len()];
        agreed = Some(candidate);
        if agrees {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut engine = agreed.unwrap();
    // Pin the wall tick quantum: the rotation/count pins below measure
    // selection arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.turnover.max_scan_pids, 2);
    assert!(
        (1..=2).contains(&engine.view_table.views.len()),
        "the initial scan covers at most the capped count (identical members share one representative): {}",
        engine.view_table.views.len()
    );
    assert!(
        engine.cgroup.base_counters.object_skips.iter().any(|skip| {
            skip.reason.contains("; discovery selected")
                && skip.reason.contains("for deep scanning by provider rarity")
        }),
        "the initial skip names the actual selected set: {:?}",
        engine.cgroup.base_counters.object_skips
    );
    let initial: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert_eq!(
        initial.as_slice(),
        &lowest_first[..initial.len()],
        "the retained views are the lowest-pid members (one representative per provider group, lowest pid first, in every environment)"
    );
    refresh_inventory_once(&mut engine);
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert!(
        initial.iter().all(|pid| kept.contains(pid)),
        "an ordinary tick displaces nothing: {initial:?} -> {kept:?}"
    );
    assert!(
        kept.len() <= 2,
        "rotation never admits past the cap: {kept:?}"
    );
    if initial.len() == 1 {
        assert_eq!(
            kept.len(),
            2,
            "one free slot admits exactly one rotation candidate"
        );
    }
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("live discovery deferred")
                && skip.reason.contains("to the periodic reconciliation sweep")
        }),
        "the ordinary refresh skip names the deferral gap: {:?}",
        engine.publish.counters.object_skips
    );
    // The reconciliation pass republishes the bound as a rarity selection.
    refresh_inventory_once(&mut engine);
    refresh_inventory_once(&mut engine);
    refresh_inventory_once(&mut engine);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("live discovery selected")
                && skip.reason.contains("for deep scanning by provider rarity")
        }),
        "the reconcile skip names the actual selected set: {:?}",
        engine.publish.counters.object_skips
    );
    // ABC-T4 coverage: at every cap the selected set is minimal — exactly
    // min(cap, available candidates), never a redundant member more. The
    // discovery's internal sweep and this probe sweep are independent samples
    // that can disagree transiently under parallel load, so retry for an
    // agreeing pair and fail on the last attempt (same idiom as above).
    for cap in 1..=4usize {
        args.max_scan_pids = Some(cap);
        let mut attempt = None;
        for _ in 0..50 {
            let capped =
                Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
            let mut sweep_budget = CaptureWorkBudget::default();
            let (sweep, _) = sweep_process_maps(&pids, &mut sweep_budget).into_selection();
            // Probe one below the sweep length so selection takes the grouped
            // path: `usize::MAX` would return the under-cap identity (all pids),
            // not the representative-plus-individual candidate count.
            let candidates =
                select_scan_candidates(&sweep, sweep.len().saturating_sub(1), ScanPreference::LowestPid).len();
            let agrees = capped.view_table.views.len() == cap.min(candidates);
            attempt = Some((capped, candidates));
            if agrees {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let (capped, candidates) = attempt.unwrap();
        assert!(
            (1..=4).contains(&capped.view_table.views.len()),
            "cap {cap} covers at most the capped count: {}",
            capped.view_table.views.len()
        );
        assert_eq!(
            capped.view_table.views.len(),
            cap.min(candidates),
            "cap {cap} selects exactly the minimal set"
        );
    }

    for child in &mut children.0 {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// ABC-T2 hardening: `Some(0)` via direct `CaptureArgs` construction clamps
/// to the default, exactly like `None` — `take(0)` is unreachable. An empty
/// cgroup needs no live members, so the clamp pins down without fixtures.
#[test]
fn some_zero_max_scan_pids_clamps_to_default_like_none() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("a cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let args_with = |max_scan_pids| CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let zero = Engine::discover(&args_with(Some(0)), &scope, None)
        .expect("a zero-capped cgroup still captures");
    let unset = Engine::discover(&args_with(None), &scope, None)
        .expect("an uncapped cgroup still captures");
    assert_eq!(
        zero.turnover.max_scan_pids, unset.turnover.max_scan_pids,
        "`Some(0)` behaves identically to `None`"
    );
    assert_eq!(
        zero.turnover.max_scan_pids, MAX_SCAN_PIDS,
        "`Some(0)` clamps to the default"
    );
    assert!(
        zero.view_table.views.is_empty() && unset.view_table.views.is_empty(),
        "an empty cgroup admits no views either way"
    );
}

/// ABC-T4 hardening: a zero cap short-circuits the refresh sweep to empty —
/// no maps reads, zero budget charge — while the bound skip still publishes.
/// (`discover_plan` can no longer see a zero cap after the `Some(0)` clamp,
/// so the refresh tick is the live carrier of this edge.)
#[test]
fn zero_cap_refresh_short_circuits_the_sweep_to_empty() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..5)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    // Readiness (same idiom as the cap sibling): discover only once every
    // child execed sleep, so no maps read races a fork-exec transition.
    for child in &children.0 {
        wait_sleep_child_parked(child.id());
    }

    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    let before: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();

    engine.turnover.max_scan_pids = 0;
    let budget_before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    let budget_after = engine.budget.attempted_io_bytes();

    assert_eq!(
        budget_after - budget_before,
        0,
        "a zero cap performs no scan reads on refresh"
    );
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert_eq!(
        kept, before,
        "the tick selects nothing new and retires nothing"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                .contains("live discovery selected 0 new candidates")
                && skip.reason.contains("for deep scanning by provider rarity")
        }),
        "the refresh skip still names the effective value: {:?}",
        engine.publish.counters.object_skips
    );
    for child in &mut children.0 {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// Task 3.1b: an ordinary over-cap refresh tick performs no maps sweep.
/// Five retained views under a cap of two leave nothing to select, so the
/// tick must charge zero budget bytes and publish no rarity selection —
/// the full sweep belongs to the slower reconciliation pass, not to every
/// tick against the lifetime budget.
#[test]
fn ordinary_over_cap_refresh_performs_no_maps_sweep() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..5)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    for child in &children.0 {
        wait_sleep_child_parked(child.id());
    }

    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    // Pin the wall tick quantum: the pins below measure over-cap tick
    // arithmetic, not scheduler wall time under parallel load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert_eq!(engine.view_table.views.len(), 5, "all five members are retained");
    engine.turnover.max_scan_pids = 2;

    let budget_before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    let budget_after = engine.budget.attempted_io_bytes();

    assert_eq!(
        budget_after - budget_before,
        0,
        "an ordinary over-cap tick reads no maps"
    );
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason.contains("live discovery selected")
                && skip.reason.contains("for deep scanning by provider rarity")
        }),
        "no rarity selection runs on an ordinary tick: {:?}",
        engine.publish.counters.object_skips
    );
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert_eq!(kept.len(), 5, "the tick retires nothing");

    for child in &mut children.0 {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// Hermeticity foundation: the fake-pid range used by overflow and
/// pressure fills must start above every pid the kernel can allocate
/// (64-bit PID_MAX_LIMIT), so those fills can never collide with a real
/// /proc entry on any host.
#[test]
fn fake_pid_floor_exceeds_pid_max_limit() {
    // Compile-time pin: a lowered floor must break the build, not one host's run.
    const {
        assert!(
            FAKE_PID_FLOOR > 4_194_304,
            "FAKE_PID_FLOOR must exceed PID_MAX_LIMIT"
        );
    }
}

/// Task 3.1b: lifecycle/loader refresh requests enqueue bounded work. Past
/// the cap, excess requests are refused — never an unbounded userspace
/// queue. A reachable member defers (the pass cursor retries it); the
/// excess here names gone pids, so each is dropped with its counted loss
/// (run-path R2) — while a re-request for an already queued pid stays
/// free.
#[test]
fn refresh_request_queue_is_bounded_with_explicit_overflow() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut pending = PendingViewRetirements::new();
    // Hermetic fill: every fill pid must be an impossible pid (no /proc
    // entry on any host), so relief can never admit an overflow newcomer
    // no matter which pids are alive on the test host.
    let fill_base = FAKE_PID_FLOOR;
    assert!(
        fill_base >= FAKE_PID_FLOOR,
        "the overflow fill must sit above every real pid"
    );
    for pid in fill_base..=(fill_base + MAX_PENDING_REFRESH as u32 + 43) {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(pid),
            &mut pending,
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    // The 44 overflow EXECs name impossible pids: no later pass can reach
    // them, so each is dropped work with its loss (run-path R2), never an
    // unfinished row.
    assert_eq!(engine.intake.discovery_truncated, 44);
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped + engine.newcomer.newcomer_ages.dropped_unknown,
        44
    );
    let rows: Vec<&str> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live discovery refresh")
        .map(|skip| skip.reason.as_str())
        .collect();
    assert_eq!(
        rows,
        vec![super::REFRESH_QUEUE_DROPPED_REASON],
        "overflow publishes one explicit dropped row: {:?}",
        engine.publish.counters.object_skips
    );
    // Re-requesting a queued pid is a no-op, not more overflow.
    engine.request_refresh(fill_base, None);
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert_eq!(engine.intake.discovery_truncated, 44);
}

/// Task 3.1b: the loader half of the bounded-work contract. Deferred loader
/// memory scans already cap at the loader-context ledger; past it, the
/// excess scan is dropped with the same explicit truncation evidence.
#[test]
fn loader_deferral_bound_drops_with_explicit_loss() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    for index in 0..=(crate::discovery::loader::MAX_LOADER_CONTEXTS as u32) {
        engine.defer_loader_memory_scan(
            PendingLoaderScanKey {
                view: ProcessViewId::for_test(index),
                context,
            },
            7,
            1,
        );
    }
    assert_eq!(
        engine.loader.pending_loader_scans.len(),
        crate::discovery::loader::MAX_LOADER_CONTEXTS
    );
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader memory discovery"
                && skip
                    .reason
                    .contains("exceeded the bounded loader-context ledger")
        }),
        "loader overflow publishes explicit loss: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Churn ledger: a full ledger holds the stalest deferrals — likeliest
/// for processes that already exited — while fresh arrivals carry live
/// processes. Past the cap, an arrival strictly newer than the stalest
/// held entry evicts it (the same bounded-ledger truncation, only the
/// victim changes) so the ledger always holds the freshest bounded
/// window. Tied and older arrivals still drop as before.
#[test]
fn loader_ledger_full_evicts_stalest_for_fresher_arrival() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    for index in 0..crate::discovery::loader::MAX_LOADER_CONTEXTS as u32 {
        engine.defer_loader_memory_scan(
            PendingLoaderScanKey {
                view: ProcessViewId::for_test(index),
                context,
            },
            100 + u64::from(index),
            1,
        );
    }
    assert_eq!(
        engine.loader.pending_loader_scans.len(),
        crate::discovery::loader::MAX_LOADER_CONTEXTS
    );
    engine.defer_loader_memory_scan(
        PendingLoaderScanKey {
            view: ProcessViewId::for_test(1000),
            context,
        },
        10_000,
        1,
    );
    assert_eq!(
        engine.loader.pending_loader_scans.len(),
        crate::discovery::loader::MAX_LOADER_CONTEXTS,
        "eviction keeps the ledger bounded"
    );
    assert!(
        !engine
            .loader.pending_loader_scans
            .keys()
            .any(|key| key.view == ProcessViewId::for_test(0)),
        "the stalest entry leaves for the fresher arrival"
    );
    assert!(
        engine
            .loader.pending_loader_scans
            .keys()
            .any(|key| key.view == ProcessViewId::for_test(1000)),
        "the fresher arrival is admitted"
    );
    assert_eq!(engine.intake.discovery_truncated, 1);
}

/// Churn service: under overload the ledger holds dead scans ahead of
/// live newcomers; key order would spend the frame budget on the dead.
/// Due scans serve freshest-first (hook timestamp, ties by key) so one
/// live scan proves the provider file for every later process mapping it.
#[test]
fn loader_service_orders_freshest_first() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    let key = |view: u32| PendingLoaderScanKey {
        view: ProcessViewId::for_test(view),
        context,
    };
    engine.loader.pending_loader_scans.insert(key(1), (10, 1));
    engine.loader.pending_loader_scans.insert(key(2), (30, 1));
    engine.loader.pending_loader_scans.insert(key(3), (20, 1));
    let due: BTreeSet<PendingLoaderScanKey> = engine.loader.pending_loader_scans.keys().copied().collect();
    let order = Engine::order_loader_scans_freshest_first(&engine.loader.pending_loader_scans, &due);
    assert_eq!(order, vec![key(2), key(3), key(1)]);
}

/// Freshest-first ties keep key order: equal hook timestamps serve in the
/// same order the old key-ordered loop served them.
#[test]
fn loader_service_orders_equal_timestamps_by_key() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    let key = |view: u32| PendingLoaderScanKey {
        view: ProcessViewId::for_test(view),
        context,
    };
    engine.loader.pending_loader_scans.insert(key(3), (10, 1));
    engine.loader.pending_loader_scans.insert(key(1), (10, 1));
    engine.loader.pending_loader_scans.insert(key(2), (10, 1));
    let due: BTreeSet<PendingLoaderScanKey> = engine.loader.pending_loader_scans.keys().copied().collect();
    let order = Engine::order_loader_scans_freshest_first(&engine.loader.pending_loader_scans, &due);
    assert_eq!(order, vec![key(1), key(2), key(3)]);
}

/// Stale `due` keys (absent from the ledger) sink below every known scan;
/// the service loop skips them where they land.
#[test]
fn loader_service_sinks_stale_due_keys_last() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    let key = |view: u32| PendingLoaderScanKey {
        view: ProcessViewId::for_test(view),
        context,
    };
    engine.loader.pending_loader_scans.insert(key(1), (10, 1));
    engine.loader.pending_loader_scans.insert(key(2), (30, 1));
    let stale = key(9);
    let due: BTreeSet<PendingLoaderScanKey> = [key(1), key(2), stale].into_iter().collect();
    let order = Engine::order_loader_scans_freshest_first(&engine.loader.pending_loader_scans, &due);
    assert_eq!(order, vec![key(2), key(1), stale]);
}

/// A full ledger drops an arrival no newer than the stalest held entry:
/// every held key survives, the arrival never enters, and the truncation
/// carries the drop (not eviction) reason.
#[test]
fn loader_ledger_full_drops_older_arrival_unchanged() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    for index in 0..crate::discovery::loader::MAX_LOADER_CONTEXTS as u32 {
        engine.defer_loader_memory_scan(
            PendingLoaderScanKey {
                view: ProcessViewId::for_test(index),
                context,
            },
            100 + u64::from(index),
            1,
        );
    }
    let held: BTreeSet<PendingLoaderScanKey> =
        engine.loader.pending_loader_scans.keys().copied().collect();
    engine.defer_loader_memory_scan(
        PendingLoaderScanKey {
            view: ProcessViewId::for_test(1000),
            context,
        },
        50,
        1,
    );
    assert_eq!(
        engine
            .loader.pending_loader_scans
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        held,
        "an older arrival must not disturb the held window"
    );
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader memory discovery"
                && skip.reason.contains("bounded loader-context ledger")
                && !skip.reason.contains("evicted")
        }),
        "the drop names the bounded ledger without claiming an eviction: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Churn-eviction growth and overload-drop growth are distinguishable: the
/// evicted-victim path records its own reason while counting the same
/// bounded-ledger truncation as the dropped-arrival path.
#[test]
fn loader_ledger_eviction_records_its_own_loss_reason() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    for index in 0..crate::discovery::loader::MAX_LOADER_CONTEXTS as u32 {
        engine.defer_loader_memory_scan(
            PendingLoaderScanKey {
                view: ProcessViewId::for_test(index),
                context,
            },
            100 + u64::from(index),
            1,
        );
    }
    engine.defer_loader_memory_scan(
        PendingLoaderScanKey {
            view: ProcessViewId::for_test(1000),
            context,
        },
        10_000,
        1,
    );
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader memory discovery"
                && skip.reason.contains("bounded loader-context ledger")
                && skip.reason.contains("evicted")
        }),
        "the eviction names its victim as evicted, not dropped: {:?}",
        engine.publish.counters.object_skips
    );
}
