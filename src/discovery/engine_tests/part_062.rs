
/// View-collapse fix8 F3 (codex blocking): an initial named-process pin
/// wait must pend the original generation for a retry tick — never
/// terminate startup. Named discovery under a zero-headroom table keeps
/// the original view (same id, same pidfd generation, no reopen),
/// files the counted pending gap, binds the refresh to the retained
/// view, owes a handles-first retry, and the real startup guard starts
/// the session; after capacity frees, the refresh rescans the SAME
/// retained view and the plan gains the provider. Runs in an isolated
/// child: lowering the hard limit is process-global and irreversible.
#[test]
fn named_initial_pin_wait_pends_for_retry_instead_of_terminating_startup() {
    const TEST: &str = "discovery::engine::tests::named_initial_pin_wait_pends_for_retry_instead_of_terminating_startup";
    if !crate::test_support::isolation::enter(TEST, "named-wait") {
        return;
    }
    const SOFT: u64 = 256;
    // The fixture provider is built and loaded before the limit drops,
    // and the named view is retained from scope resolution before the
    // table fills — exactly like the production startup order.
    let provider = E07Provider::dlopen();
    let live_pid = std::process::id();
    let named_view = ProcessView::open(ProcessViewId::for_test(0), live_pid).expect("the named view opens");
    let current = crate::test_support::isolation::FdLimitGuard::current();
    assert!(
        current.rlim_max >= SOFT,
        "the box must allow a 256 hard fd limit for the named-wait child"
    );
    let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
    // Blockers hold the table to zero projected pin-opens above the
    // reserve (the intra-scan-stop twin's arithmetic): the loop-top
    // still admits, the view pin consumes one more, and the first pin
    // would breach — so the pin wait fires deterministically. Real
    // room stays ample, so only the projection can stop this scan.
    let target_open = SOFT - crate::fd_budget::VIEW_ADMISSION_FD_RESERVE - 1;
    let mut blockers = Vec::new();
    loop {
        let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
            .expect("a readable count while holding blockers") as u64;
        assert!(
            open <= target_open,
            "ambient fds already past the {target_open} target: {open}"
        );
        if open == target_open {
            break;
        }
        blockers
            .push(std::fs::File::open("/dev/null").expect("a blocker must open below the target"));
    }
    let args = crate::cli::CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![provider.path.clone()],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Pid(live_pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: crate::attach::BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = Scope::Pid(live_pid);
    let mut engine =
        Engine::discover(&args, &scope, Some(named_view)).expect("named discovery pends");
    // The original generation stays retained — same id, same pid, same
    // pidfd custody — with its scan pending, not dropped.
    assert_eq!(
        engine.view_table.views.len(),
        1,
        "the pin wait pends the view, it never drops it"
    );
    assert_eq!(engine.view_table.views[0].pid(), live_pid);
    assert!(
        engine.view_table.views[0].still_the_same(),
        "the retained view is the original generation"
    );
    let view_id = engine.view_table.views[0].id();
    assert!(
        !engine.view_table.scan_inputs.contains_key(&view_id),
        "nothing scanned yet: the scan pends for the retry tick"
    );
    assert!(
        engine.publish.plan.modules.is_empty(),
        "the pending plan is honestly empty"
    );
    // The retry is owed through the ordinary vehicles: a refresh bound
    // to the retained view (never a pid reopen) plus the handles-first
    // mark, under the counted pending gap.
    assert_eq!(
        engine
            .refresh_queue
            .get(&live_pid)
            .and_then(|request| request.owner),
        Some(view_id),
        "the retry binds the original retained view: {:?}",
        engine.refresh_queue.get(&live_pid)
    );
    assert!(
        engine.handles.handles_deferred.contains_key(&live_pid),
        "the deferral marks the pid for a handles-first retry"
    );
    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips.iter().any(|skip| skip.subject == "library file open"),
        "the pin wait is counted: {skips:?}"
    );
    assert!(
        skips.iter().any(|skip| skip.reason.contains("next tick")),
        "the pending gap names the retry: {skips:?}"
    );
    // The REAL startup guard starts the session over the pending view:
    // no terminal startup error, the native-start closure runs once.
    let starts = Cell::new(0);
    let session = start_retained_with(&mut engine, true, crate::process::stale_view_ids, |_, _| {
        starts.set(starts.get() + 1);
        Ok(FakeSession(Default::default()))
    })
    .expect("startup reaches a session over the pending view");
    assert_eq!(starts.get(), 1, "the session starts exactly once");
    drop(session);
    // After capacity frees, the refresh rescans the SAME retained view
    // — no reopen, no replacement pid — and the provider publishes.
    drop(blockers);
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    let tick_start = 1_000_000u64;
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
    let (refreshed_scans, failed_pids, deferred_pids, refresh_skips) =
        engine.scan_inventory_views(&BTreeSet::from([view_id]), "test refresh", &mut tick_now);
    assert!(
        failed_pids.is_empty() && deferred_pids.is_empty(),
        "the retry rescan runs: {failed_pids:?} {deferred_pids:?} {refresh_skips:?}"
    );
    assert_eq!(refreshed_scans.len(), 1);
    assert_eq!(refreshed_scans[0].0, view_id);
    assert!(
        !refreshed_scans[0].1.is_empty(),
        "the retry finds the provider modules"
    );
    let serviced = engine.refresh_request_snapshot();
    engine.complete_refresh_requests(&serviced, &BTreeSet::new());
    assert!(
        !engine.refresh_queue.contains_key(&live_pid),
        "the serviced retry completes its refresh request"
    );
    let candidate = engine
        .inventory_candidate(
            &BTreeSet::new(),
            &refreshed_scans,
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .expect("the retry builds a candidate");
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .expect("the retry applies");
    assert!(
        !engine.publish.plan.modules.is_empty(),
        "the retry publishes the provider"
    );
    assert_eq!(engine.view_table.views.len(), 1);
    assert_eq!(engine.view_table.views[0].id(), view_id);
    assert_eq!(engine.view_table.views[0].pid(), live_pid);
    assert!(
        engine.view_table.views[0].still_the_same(),
        "the retried view is still the original generation"
    );
}

/// View-collapse fix8 F3 at the loop-top (same defect shape as the
/// pin-wait path): a named capture whose initial pass defers at the
/// reserve gate — before any scan opens — pends its original
/// generation the same way: retained view, bound refresh,
/// handles-first mark, counted gap, session start, and a successful
/// retry on the same view. Runs in an isolated child.
#[test]
fn named_initial_reserve_deferral_pends_for_retry_instead_of_terminating_startup() {
    const TEST: &str = "discovery::engine::tests::named_initial_reserve_deferral_pends_for_retry_instead_of_terminating_startup";
    if !crate::test_support::isolation::enter(TEST, "named-reserve") {
        return;
    }
    const SOFT: u64 = 256;
    let provider = E07Provider::dlopen();
    let live_pid = std::process::id();
    let named_view = ProcessView::open(ProcessViewId::for_test(0), live_pid).expect("the named view opens");
    let current = crate::test_support::isolation::FdLimitGuard::current();
    assert!(
        current.rlim_max >= SOFT,
        "the box must allow a 256 hard fd limit for the named-reserve child"
    );
    let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
    // Blockers hold the table past the reserve before the pass starts,
    // so the loop-top gate defers before any scan opens.
    let target_open = SOFT - crate::fd_budget::VIEW_ADMISSION_FD_RESERVE + 1;
    let mut blockers = Vec::new();
    loop {
        let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
            .expect("a readable count while holding blockers") as u64;
        assert!(
            open <= target_open,
            "ambient fds already past the {target_open} target: {open}"
        );
        if open == target_open {
            break;
        }
        blockers
            .push(std::fs::File::open("/dev/null").expect("a blocker must open below the target"));
    }
    let args = crate::cli::CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![provider.path.clone()],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Pid(live_pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: crate::attach::BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = Scope::Pid(live_pid);
    let mut engine =
        Engine::discover(&args, &scope, Some(named_view)).expect("named discovery pends");
    assert_eq!(
        engine.view_table.views.len(),
        1,
        "the loop-top deferral pends the view, it never drops it"
    );
    assert_eq!(engine.view_table.views[0].pid(), live_pid);
    assert!(
        engine.view_table.views[0].still_the_same(),
        "the retained view is the original generation"
    );
    let view_id = engine.view_table.views[0].id();
    assert!(
        !engine.view_table.scan_inputs.contains_key(&view_id),
        "nothing scanned yet: the scan pends for the retry tick"
    );
    assert_eq!(
        engine
            .refresh_queue
            .get(&live_pid)
            .and_then(|request| request.owner),
        Some(view_id),
        "the retry binds the original retained view: {:?}",
        engine.refresh_queue.get(&live_pid)
    );
    assert!(
        engine.handles.handles_deferred.contains_key(&live_pid),
        "the deferral marks the pid for a handles-first retry"
    );
    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips.iter().any(|skip| skip
            .reason
            .contains("capture file-descriptor reserve exhausted")),
        "the reserve tail is filed: {skips:?}"
    );
    let starts = Cell::new(0);
    let session = start_retained_with(&mut engine, true, crate::process::stale_view_ids, |_, _| {
        starts.set(starts.get() + 1);
        Ok(FakeSession(Default::default()))
    })
    .expect("startup reaches a session over the pending view");
    assert_eq!(starts.get(), 1, "the session starts exactly once");
    drop(session);
    // After capacity frees, the refresh rescans the SAME retained view
    // and the provider publishes.
    drop(blockers);
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    let tick_start = 1_000_000u64;
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
    let (refreshed_scans, failed_pids, deferred_pids, refresh_skips) =
        engine.scan_inventory_views(&BTreeSet::from([view_id]), "test refresh", &mut tick_now);
    assert!(
        failed_pids.is_empty() && deferred_pids.is_empty(),
        "the retry rescan runs: {failed_pids:?} {deferred_pids:?} {refresh_skips:?}"
    );
    assert_eq!(refreshed_scans.len(), 1);
    assert!(
        !refreshed_scans[0].1.is_empty(),
        "the retry finds the provider modules"
    );
    let candidate = engine
        .inventory_candidate(
            &BTreeSet::new(),
            &refreshed_scans,
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .expect("the retry builds a candidate");
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .expect("the retry applies");
    assert!(
        !engine.publish.plan.modules.is_empty(),
        "the retry publishes the provider"
    );
    assert_eq!(engine.view_table.views[0].id(), view_id);
    assert!(
        engine.view_table.views[0].still_the_same(),
        "the retried view is still the original generation"
    );
}

/// Mutation caught: retrying without subtracting an originally accepted stale
/// view can spin forever under cgroup churn. Before any session exists, each
/// accepted view that went stale is removed with one plan rebuild, and the
/// session then starts exactly once.
#[test]
fn cgroup_retries_retire_one_original_view_each_time_and_publish_partial() {
    let views: Vec<_> = (0..3)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let original: Vec<_> = views.iter().map(ProcessView::id).collect();
    let mut discovered = lifecycle_discovered(views);
    let checks = Cell::new(0usize);
    let starts = Cell::new(0usize);
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let session = start_retained_with(
        &mut discovered,
        false,
        |_| {
            checks.set(checks.get() + 1);
            original
                .get(checks.get() - 1)
                .copied()
                .into_iter()
                .collect()
        },
        |_, _| {
            starts.set(starts.get() + 1);
            log.borrow_mut().push("start");
            Ok(FakeSession(std::rc::Rc::clone(&log)))
        },
    )
    .unwrap();

    assert_eq!(starts.get(), 1, "the session starts once");
    assert_eq!(
        checks.get(),
        original.len() + 2,
        "one check per removal, one before and one after the start"
    );
    assert!(discovered.view_table.views.is_empty());
    assert_eq!(
        discovered
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == STALE_VIEW_REASON)
            .count(),
        original.len(),
        "each retired accepted view remains accounted internally"
    );
    assert_eq!(
        discovered.publish.plan.skipped.len(),
        1,
        "identical public cgroup losses use the existing bounded deduplication"
    );
    assert!(
        discovered
            .publish.plan
            .skipped
            .iter()
            .map(render::capture_skipped_out)
            .all(|skip| skip.name == "discovery subject" && skip.reason == "discovery unavailable")
    );
    assert_eq!(*log.borrow(), ["start"], "no session was torn down");
    drop(session);
}

/// A counter start that meets stale views during attach preparation keeps
/// its Counters policy. The retain loop rebuilds the plan from the surviving
/// views' scan inputs, which always lowers a Detailed plan; without a
/// re-admission under the start budget the session holds prepared counter
/// banks while the Engine plan — and therefore the capture's counter owner
/// inputs — silently leaves the Counters policy, and the first collection
/// read bails with "prepared counter collection unavailable (owner limits
/// and reserver required)". Zero modules, one stale view before the start.
#[test]
fn counter_start_readmits_retained_plan_under_its_budget_after_stale_removal() {
    let views: Vec<_> = (0..2)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let stale = views[0].id();
    let mut discovered = lifecycle_discovered(views);
    // Mirrors `start_session_with` just before the retain loop: the empty
    // discovery plan re-admitted under the counter endpoint budget.
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    discovered.publish.plan = discovered.publish.plan.with_counters_policy(budget).unwrap();
    let checks = Cell::new(0usize);
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let session = start_retained_with(
        &mut discovered,
        false,
        |_| {
            checks.set(checks.get() + 1);
            (checks.get() == 1).then_some(stale).into_iter().collect()
        },
        |_, _| {
            log.borrow_mut().push("start");
            Ok(FakeSession(std::rc::Rc::clone(&log)))
        },
    )
    .unwrap();
    assert!(
        matches!(
            discovered.publish.plan.admission_policy(),
            crate::plan::AdmissionPolicy::Detailed(_)
        ),
        "stale-view removal rebuilds the retained plan Detailed"
    );
    discovered
        .restore_counters_policy_after_retain(budget)
        .unwrap();
    assert!(
        matches!(
            discovered.publish.plan.admission_policy(),
            crate::plan::AdmissionPolicy::Counters(kept) if kept == budget
        ),
        "the retained plan is re-admitted under the unchanged start budget"
    );
    assert!(
        discovered.publish.plan.slots.is_empty(),
        "re-admission keeps the retained slots"
    );
    drop(session);
}

/// H-2. A multi-process capture started a whole new session — every link
/// detached, the plan rebuilt, BPF reloaded and reattached — whenever any
/// retained view went stale during the seconds-long load and attach, once per
/// ambient exit and with no bound, and the dropped session's loss counters went
/// with it. It now starts once and retires the stale view live, like any
/// member that ends mid-capture: a provable exit is an expected removal (no
/// loss); anything else defers with a partial mark until a later pass
/// proves it, never recorded as loss without positive evidence of change.
#[test]
fn multi_process_start_retires_views_that_went_stale_during_attach_live() {
    // Custody before readiness: the spawn is constructed inside the
    // guard, so custody precedes the fallible settle wait below.
    let exiting = std::cell::RefCell::new(ChildReaper(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    ));
    let exiting_pid = exiting.borrow().0.id();
    wait_sleep_child_settled(exiting_pid);
    let views = vec![
        ProcessView::open(ProcessViewId::for_test(0), exiting_pid).unwrap(),
        crate::process::unprovable_process_view_for_test(ProcessViewId::for_test(1), std::process::id())
            .unwrap(),
        ProcessView::open(ProcessViewId::for_test(2), std::process::id()).unwrap(),
    ];
    let (exited, unprovable, kept) = (views[0].id(), views[1].id(), views[2].id());
    let mut discovered = lifecycle_discovered(views);
    discovered.inputs.scope = Scope::System;
    let checks = Cell::new(0usize);
    let starts = Cell::new(0usize);
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let session = start_retained_with(
        &mut discovered,
        false,
        |views| {
            checks.set(checks.get() + 1);
            if checks.get() == 1 {
                // Nothing is stale yet when the session starts.
                return Vec::new();
            }
            if checks.get() == 2 {
                let mut exiting = exiting.borrow_mut();
                exiting.0.kill().unwrap();
                exiting.0.wait().unwrap();
            }
            crate::process::stale_view_ids(views)
        },
        |_, _| {
            starts.set(starts.get() + 1);
            log.borrow_mut().push("start");
            Ok(FakeSession(std::rc::Rc::clone(&log)))
        },
    )
    .expect("an ambient exit during attach never fails a multi-process start");

    assert_eq!(starts.get(), 1, "one session, never restarted");
    assert_eq!(*log.borrow(), ["start"], "the session was not torn down");
    assert_eq!(
        discovered.view_table.views.len(),
        3,
        "stale views retire live, not here"
    );
    assert_eq!(
        discovered.retire.retirement_intents.get(&exited),
        Some(&RetirementCause::ExpectedRemoval),
        "a provable exit is the process ending"
    );
    // E17 midfinal correction: a generation whose state cannot be proven
    // is deferred with a partial mark, never recorded as loss — there is
    // no positive evidence anything changed, and the live pass re-checks.
    assert!(
        !discovered.retire.retirement_intents.contains_key(&unprovable),
        "an unprovable generation records no intent: {:?}",
        discovered.retire.retirement_intents
    );
    assert!(!discovered.retire.retirement_intents.contains_key(&kept));
    assert!(
        discovered
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the unprovable generation's deferral is published: {:?}",
        discovered.publish.counters.object_skips
    );

    // The startup record pass retires them like any live retirement.
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    discovered
        .process_discovery_records(
            &mut ScriptedSession::default(),
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut *collect,
            &mut PauseClosure::new(true),
        )
        .unwrap();
    assert!(discovered.retire.retirement_intents.is_empty());
    assert!(discovered.retire.pending_retirements.is_empty());
    assert!(
        discovered.view_table.views.iter().all(|view| view.id() != exited),
        "the exited view is gone"
    );
    assert!(discovered.view_table.views.iter().any(|view| view.id() == kept));
    drop(session);
}

/// Mutation caught: retaining only the initial `Agreed` outcome drops the
/// manifest's valid offsets when its sole agreeing scan owner is retired.
#[test]
fn stale_sole_owner_agreement_falls_back_to_the_retained_manifest() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x40);
    let stale = view.id();
    let mut discovered = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    assert_eq!(discovered.publish.plan.slots.len(), 1);
    assert_eq!(discovered.publish.plan.modules[0].source, "scan+manifest");
    assert!(
        discovered.publish.plan.slots[0].semantic_authorized,
        "an agreed explicit manifest remains an exact plan claim"
    );
    assert_eq!(
        discovered.publish.plan.slots[0].semantics,
        crate::kinds::descriptor("C_Sign").unwrap()
    );
    assert_eq!(discovered.publish.plan.entries_seen, 1);

    remove_stale_views(&mut discovered, &[stale]).unwrap();

    assert_eq!(discovered.publish.plan.slots.len(), 1);
    assert_eq!(discovered.publish.plan.slots[0].names, ["C_Sign"]);
    assert_eq!(discovered.publish.plan.slots[0].file_offset, 0x40);
    assert!(discovered.publish.plan.slots[0].semantic_authorized);
    assert_eq!(discovered.publish.plan.modules[0].source, "manifest");
    assert_eq!(discovered.publish.counters.uncorroborated, 1);
    assert_eq!(discovered.publish.identity_mismatches, 0);
}

/// Mutation caught: a stale path-matching view's mismatch must not remain
/// latched and abort the rebuild after that view's scan slot is subtracted.
#[test]
fn stale_only_identity_mismatch_becomes_manifest_fallback_for_stable_scope() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let path = provider.display().to_string();
    let own = pin_as_manifest_object(&path);
    let old_sha = own.pinned().next().unwrap().sha256.to_string();
    let manifest = manifest_naming(&path, Some(old_sha));

    let replacement = dir.path().join("replacement.so");
    std::fs::copy("/bin/true", &replacement).unwrap();
    std::fs::rename(&replacement, &provider).unwrap();
    let file = scopekit_heldfile::open_object(&provider).unwrap();
    let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        inode: mapping.inode,
    };
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: current_mount_namespace(),
        key,
        path: path.clone(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: path.clone(),
                file_offset: 0x80,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![],
    };
    let (mut scan_pins, skipped) = pin_scanned_objects(
        std::process::id(),
        std::slice::from_ref(&module),
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    // Synthetic entry uses a fake offset; prove it so the strict rebuild
    // keeps capture viable the way the test intends.
    scan_pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let stale = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let stable = ProcessView::open(ProcessViewId::for_test(1), std::process::id()).unwrap();
    let stale_id = stale.id();
    let input = ManifestInput {
        path: PathBuf::from("stale-manifest.json"),
        manifest,
        pins: own,
        stale: Vec::new(),
    };
    let mut discovered =
        discovered_from_inputs(vec![stale, stable], vec![module], scan_pins, vec![input]);
    assert_eq!(discovered.publish.identity_mismatches, 1);
    assert_eq!(
        discovered.publish.plan.slots.len(),
        1,
        "the scan initially keeps capture viable"
    );

    remove_stale_views(&mut discovered, &[stale_id]).unwrap();

    assert_eq!(
        discovered.view_table.views.len(),
        1,
        "the unrelated stable view remains"
    );
    assert_eq!(discovered.publish.identity_mismatches, 0);
    assert_eq!(discovered.publish.plan.modules[0].source, "manifest");
    assert_eq!(discovered.publish.plan.slots[0].names, ["C_Sign"]);
}

/// Mutation caught: subtracting the only conflicting scan owner must recompute
/// the manifest as uncorroborated instead of preserving stale conflict evidence.
#[test]
fn stale_conflict_owner_is_removed_from_final_counter_and_corroboration() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x80);
    let stale = view.id();
    let mut discovered = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    assert_eq!(discovered.publish.counters.conflicts, 1);
    assert_eq!(discovered.publish.plan.slots.len(), 2);

    remove_stale_views(&mut discovered, &[stale]).unwrap();

    assert_eq!(discovered.publish.counters.conflicts, 0);
    assert_eq!(discovered.publish.plan.slots.len(), 1);
    assert_eq!(discovered.publish.plan.modules[0].source, "manifest");
    assert_eq!(
        discovered.publish.discovery.modules[0].corroboration,
        ["uncorroborated"]
    );
}

#[test]
fn repeated_manifest_only_outcomes_preserve_order_and_multiplicity() {
    let (_, pins) = pinned_owned_fixture();
    let summary = pins.pinned().next().unwrap();
    let path = summary.path.to_string();
    let sha256 = summary.sha256.to_string();
    let input = |name| ManifestInput {
        path: PathBuf::from(name),
        manifest: manifest_naming(&path, Some(sha256.clone())),
        pins: pin_as_manifest_object(&path),
        stale: Vec::new(),
    };
    let mut discovered = lifecycle_discovered(Vec::new());
    discovered.inputs.manifest_inputs = vec![input("first.json"), input("second.json")];

    rebuild_discovered(&mut discovered).unwrap();

    assert_eq!(discovered.publish.plan.modules.len(), 1);
    assert_eq!(
        discovered.publish.discovery.modules[0].corroboration,
        ["uncorroborated", "uncorroborated"],
        "one accepted outcome must remain visible for each repeated --manifest input"
    );
}

#[test]
fn repeated_manifest_outcomes_recompute_after_the_scan_owner_is_removed() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x40);
    let stale = view.id();
    let mut duplicate = ManifestInput {
        path: PathBuf::from("duplicate-manifest.json"),
        manifest: input.manifest.clone(),
        pins: pin_as_manifest_object(&input.manifest.module_path),
        stale: Vec::new(),
    };
    let Resolution::Resolved { file_offset, .. } =
        &mut duplicate.manifest.surfaces[0].functions[0].resolution
    else {
        unreachable!()
    };
    *file_offset = 0x80;
    let mut discovered = discovered_from_inputs(vec![view], modules, pins, vec![input, duplicate]);

    assert_eq!(
        discovered.publish.discovery.modules[0].corroboration,
        ["agreed", "conflict"],
        "outcomes retain repeated manifest input order"
    );

    remove_stale_views(&mut discovered, &[stale]).unwrap();

    assert_eq!(discovered.publish.plan.modules.len(), 1);
    assert_eq!(
        discovered.publish.discovery.modules[0].corroboration,
        ["uncorroborated", "uncorroborated"],
        "rebuilds must retain each accepted manifest outcome, not synthesize one"
    );
}

#[test]
fn later_manifest_identity_collision_drops_stale_scan_ids_before_planning() {
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    let dependency = dir.path().join("dependency.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    std::fs::copy("/bin/sh", &dependency).unwrap();
    let paths = vec![provider.clone(), dependency.clone()];
    let targets = vec![1; 67];
    let scan = scanned_manifest_replacement(&paths, &targets);
    let dependency_key = scan.tables[0].entries[0].object;
    let scan_pins = pin_scan(&scan);

    // `copy` truncates the existing file: its raw map key remains the same,
    // while its opened pin and hash become incomparable to the scan's pin.
    std::fs::copy("/bin/true", &dependency).unwrap();
    let input =
        manifest_input_from_pinning("later-collision.json", valid_manifest_for(&paths, &targets));
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let stale = view.id();
    let mut discovered = lifecycle_discovered(vec![view]);
    discovered.view_table.scan_inputs.insert(
        stale,
        ScanInput {
            modules: vec![scan],
            pins: scan_pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs.push(input);

    rebuild_discovered(&mut discovered).unwrap();

    assert!(
        discovered
            .publish.plan
            .modules
            .iter()
            .all(|module| discovered.publish.pinned.summary(module.object).is_some()),
        "no pre-absorption module ID may reach the final plan"
    );
    assert!(
        discovered
            .publish.plan
            .slots
            .iter()
            .all(|slot| discovered.publish.pinned.summary(slot.object).is_some()),
        "no pre-absorption dependency ID may reach the final plan"
    );
    assert!(
        discovered.publish.plan.slots.iter().all(|slot| {
            discovered
                .publish.pinned
                .summary(slot.object)
                .is_none_or(|summary| summary.key != dependency_key)
        }),
        "the rejected collision group cannot lend its old dependency offsets"
    );
    assert_eq!(
        discovered.publish.discovery.modules[0].corroboration,
        ["conflict"],
        "the surviving exact provider owns the conflict outcome"
    );

    remove_stale_views(&mut discovered, &[stale]).unwrap();
    assert!(
        discovered
            .publish.plan
            .slots
            .iter()
            .all(|slot| discovered.publish.pinned.summary(slot.object).is_some()),
        "a stable-view rebuild resolves fresh final IDs from pristine inputs"
    );
}
