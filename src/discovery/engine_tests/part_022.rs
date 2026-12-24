
/// Churn regression (system-churn P0): three short-lived workers map the
/// SAME provider file. Discovery proves the file once (one module, not
/// one per worker); scripted calls from the two live workers count
/// (never 0 when calls happened); the worker that exits before its
/// deferred scan leaves a NAMED gap (exit-only truncation citing the
/// expected exit) instead of silent loss. Deterministic: live holders
/// (maps-verified), scripted events, synchronous kill+wait — no timing.
#[test]
fn churned_workers_share_one_file_proof_and_count_calls_with_named_gaps() {
    let (mut fixture, view, library) = loaded_tabled_provider();
    let pid0 = view.pid();
    let pid1 = fixture.spawn_peer_library(&library);
    let pid2 = fixture.spawn_peer_library(&library);
    let pids = [pid0, pid1, pid2];
    let peer_view1 = ProcessView::open(ProcessViewId::for_test(1), pid1).unwrap();
    let peer_view2 = ProcessView::open(ProcessViewId::for_test(2), pid2).unwrap();
    let (cgroup_engine, _scope_dir) = engine_over_cgroup_naming(&pids);
    let mut engine = Engine::empty();
    engine.inputs.scope = cgroup_engine.inputs.scope;
    engine.view_table.ids.set_next(3);
    engine.inputs.module_hints = vec![library.clone(), library.clone(), library];
    engine.view_table.views.push(view);
    engine.view_table.views.push(peer_view1);
    engine.view_table.views.push(peer_view2);
    engine.seed_initial_cgroup_views();
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    assert!(engine.request_refresh(pid0, crate::attach::monotonic_ns()));
    assert!(engine.request_refresh(pid1, crate::attach::monotonic_ns()));
    assert!(engine.request_refresh(pid2, crate::attach::monotonic_ns()));
    let outcome =
        apply_unpaced_setup_tick(&mut engine, &mut session).expect("the churn setup tick applies");
    assert!(
        outcome.required_complete,
        "the setup tick must complete: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(engine.view_table.views.len(), 3, "three workers are retained");
    assert_eq!(
        engine
            .publish.plan
            .modules
            .iter()
            .filter(|module| module.path.ends_with("tabled-provider.so"))
            .count(),
        1,
        "one shared file proves once, not once per worker"
    );
    assert!(
        !engine.publish.plan.slots.is_empty(),
        "the proven file offers slots to count on"
    );
    assert_eq!(
        engine.publish.plan.slots[0].index, 0,
        "scripted calls target the first slot"
    );

    // Calls by the two live workers count through the real reducer.
    let mut state = semantics::State::new(&engine.publish.plan);
    for pid in [pids[0], pids[1]] {
        let call = || p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::CALL,
            pid_tgid: u64::from(pid) << 32,
            session: 7,
            slot_id: 0,
            slot: 0,
            capture: p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ..p11scope_ebpf_common::Event::default()
        };
        let mut drain = crate::events::EventDrain::over_test_domain(
            crate::events::ScriptedRecords::events([call(), call()], usize::MAX),
            1,
        );
        let process = semantics::ProcessKey::from_pid(pid);
        let may_remain = drain.poll(None, |ev| {
            state.observe_process(process, &ev);
            std::ops::ControlFlow::Continue(())
        });
        assert!(!may_remain, "the scripted drain consumes its whole script");
        assert_eq!(drain.malformed(), 0, "the script decodes cleanly");
    }
    assert_eq!(
        state
            .cgroups()
            .values()
            .map(|cgroup| cgroup.calls)
            .sum::<u64>(),
        4,
        "calls by churned workers count (never 0 when calls happened)"
    );
    // The worker that exits before its deferred scan leaves a named gap.
    // The setup tick already armed every worker's loader (twin route).
    for view in engine.view_table.views.iter() {
        assert_eq!(
            engine.loader_registry.ids_for_view(view.id()).len(),
            1,
            "the setup tick arms each worker's loader"
        );
    }
    session.counters.loader_hits = 1;
    let view3 = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == pids[2])
        .expect("exiting worker admitted")
        .id();
    let context = engine.loader_registry.ids_for_view(view3)[0];
    let spec = engine
        .loader_registry
        .context(context)
        .unwrap()
        .spec
        .clone();
    let mapping = spec.mapping.as_ref().unwrap();
    let mut record = loader_record_for(context, pids[2]);
    record.table_ptr = mapping.start + (spec.hook.file_offset - mapping.file_offset);
    record.hook_ts_ns = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == view3)
        .unwrap()
        .admitted_ns();
    record.announced_count = 1;
    let pending_before = engine.loader.pending_loader_scans.len();
    let losses_before = engine.capture_facts().discovery_losses()[3];
    let exit_before = engine.capture_facts().exit_ended_truncations();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(
        engine.loader.pending_loader_scans.len(),
        pending_before + 1,
        "the exiting worker files one deferred scan"
    );
    fixture.peers[1].kill().unwrap();
    fixture.peers[1].wait().unwrap();
    assert!(engine.original_exited(view3));
    let due: BTreeSet<PendingLoaderScanKey> = engine
        .loader.pending_loader_scans
        .keys()
        .filter(|key| key.view == view3)
        .copied()
        .collect();
    assert_eq!(due.len(), 1, "only the exiting worker's scan is due");
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    engine
        .service_pending_loader_scans(
            due,
            &mut session,
            &mut additions_allowed,
            &mut pending_views,
        )
        .unwrap();
    assert!(
        !engine
            .loader.pending_loader_scans
            .keys()
            .any(|key| key.view == view3),
        "the dead worker's scan settles instead of retrying"
    );
    assert!(
        engine.view_table.views.iter().any(|view| view.id() == view3),
        "the miss keeps its view (no retirement cascade)"
    );
    assert_eq!(
        engine.capture_facts().discovery_losses()[3],
        losses_before + 1,
        "the miss counts loss exactly once"
    );
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        exit_before + 1,
        "the miss names the exit (exit-only)"
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live loader memory discovery"
            && skip.reason.contains("expected process exit")
    }));
}

/// Task 3.1b: ordinary rotation admits unscanned views into free slots and
/// never displaces a retained view. Five members under a cap of two: the
/// first ordinary pass fills the free slot (if any) with the lowest
/// unscanned pid, later passes keep the admitted set, and the deferral gap
/// names exact counts without naming any pid.
#[test]
fn retained_views_survive_ordinary_rotation_passes() {
    let mut children = e06_spawn_settled_sleeps(5);
    let mut pids: Vec<_> = children.iter().map(SystemScopeChildGuard::pid).collect();
    pids.sort_unstable();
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
        max_scan_pids: Some(2),
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let initial: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert!(
        (1..=2).contains(&initial.len()),
        "identical members share representatives: {}",
        initial.len()
    );

    refresh_inventory_once(&mut engine);
    let after_first: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert!(
        initial.iter().all(|pid| after_first.contains(pid)),
        "rotation displaces nothing: {initial:?} -> {after_first:?}"
    );
    if initial.len() == 1 {
        // One free slot: rotation admits the lowest unscanned pid.
        let lowest_unknown = pids.iter().find(|pid| !initial.contains(pid)).unwrap();
        assert_eq!(after_first.len(), 2);
        assert!(
            after_first.contains(lowest_unknown),
            "rotation admits the lowest unscanned pid: {after_first:?}"
        );
    } else {
        assert_eq!(after_first, initial, "a full cap admits nothing");
    }
    // The deferral gap is exact and categorical: counts only, no pids.
    let deferred = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| skip.reason.contains("periodic reconciliation sweep"));
    assert_eq!(
        deferred.map(|skip| skip.reason.as_str()),
        Some(
            "5 processes in scope; live discovery deferred 3 unscanned processes to the periodic reconciliation sweep (limit 2)"
        ),
        "deferral gap names exact counts: {:?}",
        engine.publish.counters.object_skips
    );

    // Cadence 2: pass 2 reconciles and may rotate for unscanned pids;
    // pass 3 is the next ordinary pass. Rotation behavior itself is
    // pinned by the rarity and cursor tests; here only the cap fill is.
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 2, "the reconcile keeps the cap full");
    let after_reconcile: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    refresh_inventory_once(&mut engine);
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert!(
        after_reconcile.iter().all(|pid| kept.contains(pid)),
        "later ordinary passes displace nothing: {after_reconcile:?} -> {kept:?}"
    );
    assert_eq!(kept.len(), 2, "the cap stays full without churn");
    for child in &mut children {
        child.reap().unwrap();
    }
}

/// Task 3.1b: the reconciliation pass re-reads maps (never from a cache),
/// keeps rarity-ordered admission for what its slice covers, and parks the
/// cursor at the last pid read. Ordinary passes around it charge nothing.
/// Package C: with the cap full of exploratory views, the reconcile pass
/// rotates one out for the rarity-selected newcomer (ordinary passes still
/// displace nothing); the second reconcile admits forward, never churning
/// the cooling evictee back in.
/// (Mandated semantic change: the first reconcile used to select 0 into
/// zero free slots.)
#[test]
fn reconcile_pass_rereads_maps_rarity_selects_and_advances_cursor() {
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
    let mut pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    pids.sort_unstable();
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
        max_scan_pids: Some(2),
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    for child in &children.0 {
        wait_sleep_child_parked(child.id());
    }

    // The initial sweep can transiently degrade under parallel load (one maps
    // read fails or races a fork-exec transition, that pid trails as an
    // individual, and the representatives move), so retry for an agreeing
    // lowest-first discovery. A deterministically broken selection never
    // agrees and still fails on the last attempt (Task-2 retry idiom).
    // Refresh-time reads are safe: the children settled long before pass 2.
    let mut agreed = None;
    for _ in 0..50 {
        let candidate =
            Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
        let view_pids: Vec<u32> = candidate.view_table.views.iter().map(|view| view.pid()).collect();
        let agrees = view_pids.as_slice() == [pids[0]];
        agreed = Some(candidate);
        if agrees {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut engine = agreed.unwrap();
    assert_eq!(
        engine
            .view_table.views
            .iter()
            .map(|view| view.pid())
            .collect::<Vec<_>>(),
        vec![pids[0]],
        "the retained view is the lowest-pid member"
    );
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    // Deterministic paging (same confound as the E05 scale twin): the
    // wall-time quanta are covered by their own tests, so pin them here —
    // the pass pins below measure rotation/rarity/cursor arithmetic, not
    // scheduler wall time under parallel load (a quantum-cut admission
    // otherwise defers the pass-1 rotation scan with correct explicit
    // evidence).
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);

    // Passes 1-3 are ordinary: only the pass-1 rotation admission charges
    // (initial discovery agreed on exactly the lowest rep, so one free slot
    // rotates exactly the lowest unknown in).
    let before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    let pass1 = engine.budget.attempted_io_bytes() - before;
    assert!(pass1 > 0, "the rotation admission deep-scans its one view");
    assert_eq!(engine.view_table.views.len(), 2);
    let mut pass1_views: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    pass1_views.sort_unstable();
    assert_eq!(pass1_views, pids[..2]);

    // Cadence 2: reconciles land on the even passes; the slice, rarity
    // and cursor pins below are unchanged, only their passes move.
    // Pass 2 reconciles: the slice re-reads every enumerated maps file,
    // rarity selection runs over the slice, and the cursor parks at the end.
    let polls_before_pass2 = engine.turnover.polling_rescans_queued;
    let before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    let pass4 = engine.budget.attempted_io_bytes() - before;
    assert!(pass4 > 0, "the reconcile slice reads maps, never cached");
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pids[4]));
    let rarity = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| skip.reason.contains("live discovery selected"));
    assert_eq!(
        rarity.map(|skip| skip.reason.as_str()),
        Some(
            "5 processes in scope; live discovery selected 1 new candidate for deep scanning by provider rarity (limit 2)"
        ),
        "reconcile keeps rarity admission: {:?}",
        engine.publish.counters.object_skips
    );
    // Package C: the three unknowns share one provider group and exceed the
    // two slots, so the grouped path takes the group representative (lowest
    // pid) and rotation evicts the lowest retained pid for it. Both evidence
    // records are categorical counts.
    let mut pass2_views: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    pass2_views.sort_unstable();
    assert_eq!(
        pass2_views,
        vec![pids[1], pids[2]],
        "pass 2 rotates the lowest retained pid out for the group representative"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery rotation"
                && skip.reason
                    == "exploratory rotation evicted 1 provider-free process view to reach unscanned processes (limit 2)"
        }),
        "rotation publishes its exact evidence: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery rotation"
                && skip.reason == "1 unscanned process is cooling down after exploratory rotation"
        }),
        "the cooldown publishes its exact evidence: {:?}",
        engine.publish.counters.object_skips
    );
    // The surviving retained exploratory view was covered too, so it polls
    // same-tick (a rescan, not a displacement — the view set above proves it).
    // Queuing a poll is internal evidence, not a published loss (F1): the
    // fruitless rescan publishes no skip of its own.
    assert_eq!(
        engine.turnover.polling_rescans_queued - polls_before_pass2,
        1,
        "the surviving retained view polls"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("for polling rescan")),
        "queuing the poll publishes no skip: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| { skip.reason != POLLED_PROVIDER_LOSS }),
        "a fruitless poll finds no provider to publish: {:?}",
        engine.publish.counters.object_skips
    );

    // Pass 3 is ordinary again: it charges nothing and displaces
    // nothing; pass 4 reconciles and re-reads — maps bytes are never
    // served from a cache.
    let before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.budget.attempted_io_bytes() - before,
        0,
        "ordinary pass 3 charges nothing"
    );
    let mut kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    kept.sort_unstable();
    assert_eq!(kept, pass2_views, "ordinary pass 3 displaces nothing");
    let before = engine.budget.attempted_io_bytes();
    refresh_inventory_once(&mut engine);
    assert!(
        engine.budget.attempted_io_bytes() - before > 0,
        "the next reconcile re-reads maps too"
    );
    // The second sweep admits forward: the cooled-out evictee sits out, so
    // the remaining two unknowns fit the two slots exactly (identity, not
    // grouping) and both rotate in — neither is the just-evicted lowest pid.
    let mut pass4b_views: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    pass4b_views.sort_unstable();
    assert_eq!(
        pass4b_views,
        vec![pids[3], pids[4]],
        "pass 4 walks forward past the cooling evictee"
    );
    for child in &mut children.0 {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// Task 3.1b: the reconcile cursor is incremental — each sweep covers the
/// next slice and wraps — and each incomplete slice publishes its exact
/// coverage plus its generation-revalidation count as a categorical gap.
/// Package C: sweeps covering only retained pids rotate nothing; the first
/// sweep reaching unknowns rotates one exploratory view out per selected
/// newcomer, and the wrapped sweep revalidates only what is still retained.
/// (Mandated semantic change: the wrapped slice used to revalidate a view
/// that rotation has since moved on from.)
#[test]
fn reconcile_cursor_advances_incrementally_and_wraps() {
    let mut children = e06_spawn_settled_sleeps(5);
    let mut pids: Vec<_> = children.iter().map(SystemScopeChildGuard::pid).collect();
    pids.sort_unstable();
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
        max_scan_pids: Some(2),
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    // Identical settled sleepers form one provider shape; over-cap rarity
    // selection admits its single representative, the lowest pid. Two shapes
    // would rarity-order instead (a linker-startup transient singleton sorts
    // first), so this pins the exact one-shape contract, not a pid prefix.
    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    engine.scheduler.set_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let initial: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert_eq!(
        initial,
        vec![pids[0]],
        "one settled shape admits exactly the lowest pid"
    );
    engine.scheduler.set_slice_pids_for_test(2);

    // Cadence 2: one ordinary pass between reconciles; sweeps land on
    // passes 2, 4 and 6. Slice, cursor and rotation pins are unchanged.
    refresh_inventory_once(&mut engine);
    // The cap is full with the two lowest pids after the ordinary passes.
    let mut kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    kept.sort_unstable();
    assert_eq!(kept, pids[..2]);

    // Pass 2: first slice covers the two lowest pids, both retained.
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pids[1]));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "reconciliation sweep covered 2 of 5 observed processes and revalidated 2 retained generations; 3 deferred to the next sweep"
        }),
        "first slice gap is exact: {:?}",
        engine.publish.counters.object_skips
    );
    // Nothing unknown in the slice, so nothing rotates — but both covered
    // retained exploratory views are queued for a polling rescan, since
    // unarmed views otherwise never re-examine their process.
    let mut kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    kept.sort_unstable();
    assert_eq!(kept, pids[..2]);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("evicted")),
        "a slice over retained pids only evicts nothing"
    );
    assert_eq!(
        engine.turnover.polling_rescans_queued, 2,
        "covered retained exploratory views poll"
    );
    // Both polls are fruitless (provider-free sleeps), so neither publishes:
    // queuing is not a loss and there is no gained provider either (F1).
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("for polling rescan")),
        "queuing the polls publishes no skip: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| { skip.reason != POLLED_PROVIDER_LOSS }),
        "fruitless polls find no provider to publish: {:?}",
        engine.publish.counters.object_skips
    );

    // Pass 4: next slice covers the following two pids, neither retained.
    refresh_inventory_once(&mut engine);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pids[3]));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "reconciliation sweep covered 2 of 5 observed processes and revalidated 0 retained generations; 3 deferred to the next sweep"
        }),
        "second slice gap is exact: {:?}",
        engine.publish.counters.object_skips
    );
    // The two unknowns fit the two slots exactly (identity, not grouping),
    // so both rotate in and both lowest retained pids rotate out.
    let mut kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    kept.sort_unstable();
    assert_eq!(
        kept,
        vec![pids[2], pids[3]],
        "pass 4 rotates both unknowns in for both lowest retained pids"
    );

    // Pass 6: the slice wraps past the end to the lowest pid — which
    // rotation moved on from at pass 4, so nothing there revalidates.
    refresh_inventory_once(&mut engine);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.scheduler.cursor_for_test(), Some(pids[0]));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "reconciliation sweep covered 2 of 5 observed processes and revalidated 0 retained generations; 3 deferred to the next sweep"
        }),
        "wrapped slice gap is exact: {:?}",
        engine.publish.counters.object_skips
    );
    for child in &mut children {
        child.reap().unwrap();
    }
}

/// Waiter-driven eviction: a viewless waiter whose pid sits outside the
/// current reconcile slice settles within one sweep. The cursor is parked
/// on the waiter, so the next 64-pid slice cannot cover it; without waiter
/// demand it would wait for the cursor to wrap all the way around. 70
/// provider-free sleeps over a 4-view cap keep every tick over-cap with
/// full exploratory views, so only an eviction makes room.
#[test]
fn reconcile_waiter_outside_slice_settles_within_one_sweep() {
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
        (0..70)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let mut pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    pids.sort_unstable();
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
        max_scan_pids: Some(4),
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");

    // Every child must have execed into sleep: a pre-exec child still shows
    // the test binary's mappings and would scan as a provider carrier.
    for child in &children.0 {
        wait_sleep_child_parked(child.id());
    }

    let mut engine = Engine::discover(&args, &scope, None).expect("a capped cgroup still captures");
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    // Fill the cap through ordinary rotation; the bound only guards the
    // harness (each tick admits into every free slot).
    for _ in 0..20 {
        if engine.view_table.views.len() >= 4 {
            break;
        }
        refresh_inventory_once(&mut engine);
    }
    assert_eq!(engine.view_table.views.len(), 4, "rotation fills the 4-view cap");
    // The waiter is the highest viewless pid: rotation admits lowest-first,
    // so it is still out, and the cursor park below puts the next slice
    // furthest from it.
    let waiter = pids
        .iter()
        .copied()
        .rev()
        .find(|pid| !engine.view_table.views.iter().any(|view| view.pid() == *pid))
        .expect("a viewless pid remains over a 4-view cap");
    assert!(engine.request_refresh(waiter, None), "the waiter queues");
    engine.scheduler.advance_cursor(waiter);
    let sweeps_before = engine.scheduler.reconcile_sweeps_for_test();
    for _ in 0..6 {
        refresh_inventory_once(&mut engine);
        if engine.scheduler.reconcile_sweeps_for_test() > sweeps_before {
            break;
        }
    }
    assert_eq!(
        engine.scheduler.reconcile_sweeps_for_test(),
        sweeps_before + 1,
        "exactly one sweep ran"
    );
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == waiter),
        "the out-of-slice waiter settles within one sweep"
    );
    for child in &mut children.0 {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
