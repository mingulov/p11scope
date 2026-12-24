
#[test]
fn async_global_settled_frame_rechecks_current_scope_instead_of_old_candidate() {
    let mut case = Case::new();
    let scope = case.bounded_scope();
    case.engine
        .request_refresh_consumed(case.child.pid(), Some(101));
    let candidate = case.candidate();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    e06_write_listing(scope.path(), &[]);
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released()
            == 2
    });
    case.engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    assert!(case.engine.take_immediate_exec_recovery_frame());
    case.engine
        .drain_discovery_shallow_from(&mut case.session, false)
        .unwrap();
    assert!(
        case.engine.view_table.views.is_empty(),
        "fresh membership removed the original provider"
    );
    assert!(case.engine.publish.modules.is_empty());
    assert_eq!(
        case.engine.publish.plan.slots.len(),
        1,
        "the old candidate's peer was never published"
    );
    assert!(case.session.attached_slots.iter().all(|count| *count == 0));
}

#[test]
fn async_global_pending_records_keep_newer_exec_order_and_transport_loss() {
    let mut case = Case::new();
    case.engine
        .request_refresh_consumed(case.child.pid(), Some(31));
    let original = case.engine.refresh_queue.snapshot_map_for_test();
    case.hold_pending();
    let first = refresh_exec(case.child.pid());
    let second = refresh_exec(9_000_000);
    case.engine
        .apply_discovery_batch(&mut case.session, vec![first.record, second.record], 1)
        .unwrap();
    assert_eq!(
        case.engine.refresh_queue.snapshot_map_for_test(),
        original,
        "queued newer execs cannot settle or renew the old request early"
    );
    assert_eq!(case.engine.intake.pending_discovery_records.len(), 2);
    assert_eq!(
        case.engine.intake.pending_discovery_records[0].record.pid_tgid >> 32,
        u64::from(case.child.pid())
    );
    assert_eq!(
        case.engine.intake.pending_discovery_records[1].record.pid_tgid >> 32,
        9_000_000
    );
    assert_eq!(
        case.engine.intake.malformed_discovery, 1,
        "real transport loss stays explicit behind the barrier"
    );
    assert!(
        case.engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.reason.contains("malformed private discovery")),
        "a pending frame must publish the actual transport omission"
    );
}

#[test]
fn async_global_quiet_handoff_still_runs_one_fresh_scoped_scan_after_hint_consumption() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    assert!(case.engine.refresh_queue.is_empty());
    let scans = case.engine.turnover.deep_scans;
    let candidate = case.candidate();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released()
            == 2
    });
    case.engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    // The actual run loop consumes this scheduling hint before the next frame.
    assert!(case.engine.take_immediate_exec_recovery_frame());
    assert!(!case.engine.take_immediate_exec_recovery_frame());
    case.engine
        .drain_discovery_shallow_from(&mut case.session, false)
        .unwrap();
    assert!(
        case.engine.turnover.deep_scans > scans,
        "the owed frame must rescan actual current scope despite quiet queues"
    );
    assert_eq!(
        case.engine.publish.plan.slots.len(),
        1,
        "fresh scanning cannot replay the synthetic peer candidate"
    );
    assert!(case.session.attached_slots.iter().all(|count| *count == 0));
    assert!(!case.engine.retire.global_retirement_frame_owed);
    assert!(!case.engine.take_immediate_exec_recovery_frame());
}

#[test]
fn async_global_fix_round_fallback_first_scan_parks_other_held_view() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    let peers = e06_spawn_sleeps(1);
    let other = ProcessView::open(ProcessViewId::for_test(4), peers[0].pid()).unwrap();
    let other_id = other.id();
    case.engine.view_table.views.push(other);
    let first = case.scan_context(case.engine.view_table.views[0].id(), None);
    let second = case.scan_context(other_id, None);
    // Service is freshest-first: the handoff-triggering scan carries the
    // newer hook timestamp so it is served first and parks the other.
    case.engine.loader.pending_loader_scans.insert(first, (22, 1));
    case.engine.loader.pending_loader_scans.insert(second, (11, 1));
    let scans = case.engine.turnover.deep_scans;
    let outcome = case
        .engine
        .service_pending_loader_scans(
            BTreeSet::from([first, second]),
            &mut case.session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        case.engine.retire.pending_global_retirement.is_some(),
        "the first real scan handed off its original owned static pair"
    );
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!outcome.required_complete());
    assert_eq!(
        case.engine.turnover.deep_scans,
        scans + 1,
        "the later held view must not be scanned behind the ticket"
    );
    assert_eq!(
        case.engine.loader.pending_loader_scans.get(&second),
        Some(&(11, 1))
    );
    assert!(case.session.attached_slots.is_empty());
}

/// Churn ledger and service, live: the ledger fills to its cap through the
/// real deferral path with a real dead worker's scan as the stalest entry;
/// a live newcomer's arrival evicts exactly that dead scan; and service
/// through the real path serves the live view's freshest scan first (it
/// hands off and parks the stale one), even though key order would serve
/// the stale scan first. Live holders throughout; synchronous kill+wait —
/// no timing.
#[test]
fn churn_ledger_evicts_dead_scan_and_serves_live_freshest_first() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    let mut peers = e06_spawn_sleeps(2);
    let dead_view = ProcessView::open(ProcessViewId::for_test(4), peers[0].pid()).unwrap();
    let dead_id = dead_view.id();
    let live_view = ProcessView::open(ProcessViewId::for_test(5), peers[1].pid()).unwrap();
    let live_id = live_view.id();
    case.engine.view_table.views.push(dead_view);
    case.engine.view_table.views.push(live_view);
    let views0 = case.engine.view_table.views[0].id();
    // The stale deferral is created first so its key sorts first: key order
    // would serve (and hand off from) the stale scan, leaving the fresh one
    // pending. Serving the fresh one first proves freshest-first.
    let stale = case.scan_context(views0, None);
    let fresh = case.scan_context(views0, None);
    assert!(
        stale < fresh,
        "key order must prefer the stale scan for this proof"
    );
    let dead = case.scan_context(dead_id, None);
    let newcomer = case.scan_context(live_id, None);
    // Fill the ledger through the real deferral path: synthetic stale
    // ballast standing in for dead churn, plus the three real deferrals
    // with the dead worker's scan stalest of all.
    let ballast = crate::discovery::loader::LoaderContextId::from_case_id(0);
    for index in 0..(crate::discovery::loader::MAX_LOADER_CONTEXTS - 3) as u32 {
        case.engine.defer_loader_memory_scan(
            PendingLoaderScanKey {
                view: ProcessViewId::for_test(100 + index),
                context: ballast,
            },
            101 + u64::from(index),
            1,
        );
    }
    case.engine.defer_loader_memory_scan(dead, 5, 1);
    case.engine.defer_loader_memory_scan(stale, 11, 1);
    case.engine.defer_loader_memory_scan(fresh, 22, 1);
    assert_eq!(
        case.engine.loader.pending_loader_scans.len(),
        crate::discovery::loader::MAX_LOADER_CONTEXTS,
        "the ledger must be full before the newcomer arrives"
    );
    // The dead worker exits before its scan resolves; the live newcomer's
    // arrival evicts exactly that dead scan through the real path.
    peers[0].reap().unwrap();
    assert!(
        case.engine.original_exited(dead_id),
        "the evicted worker must be truly dead"
    );
    let truncated = case.engine.intake.discovery_truncated;
    case.engine.defer_loader_memory_scan(newcomer, 2000, 1);
    assert_eq!(
        case.engine.loader.pending_loader_scans.len(),
        crate::discovery::loader::MAX_LOADER_CONTEXTS,
        "eviction keeps the ledger bounded"
    );
    assert!(
        !case.engine.loader.pending_loader_scans.contains_key(&dead),
        "the dead worker's scan leaves for the live newcomer"
    );
    assert!(
        case.engine.loader.pending_loader_scans.contains_key(&newcomer),
        "the live newcomer's arrival is admitted"
    );
    assert_eq!(
        case.engine.intake.discovery_truncated,
        truncated + 1,
        "the evicted scan counts its truncation"
    );
    // Service serves the live view's freshest scan first: it hands off and
    // parks the stale one behind the handoff.
    let scans = case.engine.turnover.deep_scans;
    let outcome = case
        .engine
        .service_pending_loader_scans(
            BTreeSet::from([stale, fresh]),
            &mut case.session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        case.engine.retire.pending_global_retirement.is_some(),
        "the first real scan handed off its original owned static pair"
    );
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!outcome.required_complete());
    assert_eq!(
        case.engine.turnover.deep_scans,
        scans + 1,
        "only the freshest scan runs before the handoff parks the rest"
    );
    assert!(
        !case.engine.loader.pending_loader_scans.contains_key(&fresh),
        "the freshest scan was served first"
    );
    assert_eq!(
        case.engine.loader.pending_loader_scans.get(&stale),
        Some(&(11, 1)),
        "the stale scan parks behind the handoff"
    );
    assert!(case.session.attached_slots.is_empty());
}

#[test]
fn async_global_fix_round_nonpressure_backlog_handoff_keeps_fifo_over_one_quantum() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    let object = case.engine.publish.plan.slots[0].object;
    let key = case.engine.publish.pinned.summary(object).unwrap().key;
    let maps = Engine::read_maps(&case.engine.view_table.views[0], &mut case.engine.budget).unwrap();
    let mapping = maps
        .iter()
        .find(|mapping| mapping.permissions[2] == b'x' && ObjectKey::of(mapping) == key)
        .unwrap()
        .clone();
    let address = mapping.start + 1;
    let context = case.scan_context(case.engine.view_table.views[0].id(), Some(mapping));
    let mut loader = loader_record_for(context.context, case.child.pid());
    loader.table_ptr = address;
    loader.hook_ts_ns = case.engine.view_table.views[0].admitted_ns() + 1;
    case.session.counters.loader_hits = 1;
    let mut records = vec![QueuedDiscoveryRecord {
        record: loader,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    }];
    for index in 1..300 {
        let mut queued = refresh_exec(9_000_000);
        queued.record.hook_ts_ns = index;
        records.push(queued);
    }
    case.engine.intake.pending_discovery_records = records;
    let outcome = case
        .engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    assert!(outcome.pending && outcome.changed);
    assert!(case.engine.retire.pending_global_retirement.is_some());
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(
        case.engine.pressure.pressure_service_passes, 0,
        "this is an ordinary loader handoff"
    );
    assert!(!case.engine.pressure.pressure_rotation_pending && !case.engine.frame.frame_deferred);
    let actual: Vec<_> = case
        .engine
        .intake.pending_discovery_records
        .iter()
        .map(|queued| queued.record.hook_ts_ns)
        .collect();
    assert_eq!(
        actual,
        (1..300).collect::<Vec<_>>(),
        "older unserviced head suffix must precede the newer queue rest"
    );
}

#[test]
fn async_global_fix_round_deferred_pending_refused_and_terminal_publish_fresh_counters() {
    for (refused, terminal, backlog) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (false, false, true),
        (true, false, true),
    ] {
        let mut case = Case::with_close_failure(refused);
        case.hold_pending();
        if refused {
            case.release();
            wait_for(|| {
                case.session
                    .global_retirement
                    .as_ref()
                    .unwrap()
                    .borrow_mut()
                    .poll(case.engine.retire.pending_global_retirement.as_ref().unwrap())
                    == crate::attach::RetirementPoll::Refused
            });
        }
        case.session.counters.ring_loss = 3;
        case.session.counters.export_state_failures = 4;
        case.session.counters.export_bounded_read_failures = 5;
        case.session.counters.loader_state_read_failures = 7;
        if backlog {
            let outcome = case
                .engine
                .service_backlog_quantum(&mut case.session)
                .unwrap();
            assert!(outcome.pending && !outcome.progressed);
        } else {
            let mut collect = |_: &mut dyn EngineSession| Ok((Vec::new(), 0));
            let outcome = case
                .engine
                .apply_discovery_batch_with(
                    &mut case.session,
                    Vec::new(),
                    0,
                    !terminal,
                    terminal,
                    &mut collect,
                    None,
                )
                .unwrap();
            assert!(!outcome.required_complete);
        }
        assert_eq!(
            case.engine.capture_facts().discovery_losses(),
            [3, 4, 5, 0],
            "fresh absolute producer loss stays visible while ownership is deferred"
        );
        assert_eq!(case.engine.publish.counter_snapshot.loader_state_read_failures, 7);
        assert!(
            case.engine
                .publish.plan
                .skipped
                .iter()
                .any(|skip| skip.reason.contains("loader-state read failures"))
        );
        assert!(
            case.engine
                .publish.plan
                .skipped
                .iter()
                .any(|skip| skip.reason.contains("could not reserve"))
        );
        assert!(case.engine.retire.pending_global_retirement.is_some());
        assert!(case.session.attached_slots.is_empty());
    }
    let mut case = Case::new();
    case.hold_pending();
    case.session.fail_counter_reads([true]);
    let record = refresh_exec(9_000_000).record;
    assert!(
        case.engine
            .apply_discovery_batch(&mut case.session, vec![record], 0)
            .is_err()
    );
    assert_eq!(
        case.engine.intake.pending_discovery_records.len(),
        1,
        "failed loss reads must retain the undispatched prefix"
    );
    assert!(case.engine.retire.pending_global_retirement.is_some());
}

/// Task 7 wiring: a pid first enumerated this pass (no arrival mark yet)
/// is admitted ahead of a deferred, marked backlog pid. With a batch of
/// one, the first tick admits the backlog head and marks the tail; the
/// next tick the fresh pid jumps ahead of the marked one.
#[test]
fn newcomer_pid_admitted_before_deferred_backlog() {
    let guards = e06_spawn_sleeps(4);
    let mut pids: Vec<u32> = guards.iter().map(|guard| guard.pid()).collect();
    pids.sort_unstable();
    let (initial, backlog_head, backlog_tail, newcomer) = (pids[0], pids[1], pids[2], pids[3]);
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[initial]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_max_new_views_for_test(1);

    e06_write_listing(scope_dir.path(), &[initial, backlog_head, backlog_tail]);
    refresh_inventory_once(&mut engine);
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert_eq!(kept.len(), 2, "one backlog pid admits: {kept:?}");
    assert!(
        kept.contains(&backlog_head),
        "the backlog head admits first: {kept:?}"
    );
    assert!(!kept.contains(&backlog_tail), "the tail defers: {kept:?}");
    assert!(
        engine.newcomer.newcomer_first_seen.contains_key(&backlog_tail),
        "the deferred tail is marked backlog"
    );

    e06_write_listing(
        scope_dir.path(),
        &[initial, backlog_head, backlog_tail, newcomer],
    );
    assert!(
        !engine.newcomer.newcomer_first_seen.contains_key(&newcomer),
        "the fresh pid is an unmarked newcomer"
    );
    refresh_inventory_once(&mut engine);
    let kept: Vec<u32> = engine.view_table.views.iter().map(|view| view.pid()).collect();
    assert_eq!(kept.len(), 3, "one more pid admits: {kept:?}");
    assert!(
        kept.contains(&newcomer),
        "the newcomer jumps ahead of the marked backlog: {kept:?}"
    );
    assert!(
        !kept.contains(&backlog_tail),
        "the marked tail waits another tick: {kept:?}"
    );
}

/// Task 7 call-site pin: the engine passes the bounded production share
/// (half the 64-tick batch) to the admission window, not the whole batch.
/// 40 marked backlog pids plus 40 fresh newcomers admit as an exact 32/32
/// split. A call site passing `max_new_views` would admit all 40 fresh;
/// a share of 1 would admit only 24 (the backlog cannot fill the rest).
#[test]
fn newcomer_share_bounded_at_the_engine_call_site() {
    let batch = MAX_NEW_VIEWS_PER_TICK;
    let share = MAX_NEWCOMER_ADMISSIONS_PER_TICK;
    assert_eq!(share * 2, batch, "the production share is half the batch");
    // One initial view, 48 backlog candidates (8 admit, 40 defer marked),
    // and 40 fresh newcomers.
    let guards = e06_spawn_sleeps(1 + 48 + 40);
    let mut pids: Vec<u32> = guards.iter().map(|guard| guard.pid()).collect();
    pids.sort_unstable();
    let initial = pids[0];
    let backlog_pool: Vec<u32> = pids[1..49].to_vec();
    let fresh_pool: Vec<u32> = pids[49..].to_vec();
    assert_eq!(fresh_pool.len(), 40);
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[initial]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("an uncapped cgroup captures");
    assert_eq!(engine.view_table.views.len(), 1);
    // Deterministic counts: the wall-time quanta have their own tests, so
    // pin the tick quantum — 64 admission scans must never defer mid-window
    // under parallel-test load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.scheduler.set_max_new_views_for_test(8);

    // Phase 1: 48 newcomers against a batch of 8 admit 8 and mark the other
    // 40 as backlog.
    let mut listing = vec![initial];
    listing.extend(backlog_pool.iter().copied());
    e06_write_listing(scope_dir.path(), &listing);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.view_table.views.len(), 9, "eight backlog pids admit");
    let views: std::collections::BTreeSet<u32> =
        engine.view_table.views.iter().map(|view| view.pid()).collect();
    let backlog: std::collections::BTreeSet<u32> = backlog_pool
        .iter()
        .copied()
        .filter(|pid| !views.contains(pid))
        .collect();
    assert_eq!(backlog.len(), 40, "forty backlog pids defer");
    for pid in &backlog {
        assert!(
            engine.newcomer.newcomer_first_seen.contains_key(pid),
            "deferred pid {pid} is marked backlog"
        );
    }

    // Phase 2: the production batch sees 40 marked backlog plus 40 fresh.
    engine.scheduler.set_max_new_views_for_test(batch);
    listing.extend(fresh_pool.iter().copied());
    e06_write_listing(scope_dir.path(), &listing);
    for pid in &fresh_pool {
        assert!(
            !engine.newcomer.newcomer_first_seen.contains_key(pid),
            "fresh pid {pid} is an unmarked newcomer"
        );
    }
    refresh_inventory_once(&mut engine);
    let views: std::collections::BTreeSet<u32> =
        engine.view_table.views.iter().map(|view| view.pid()).collect();
    let fresh: std::collections::BTreeSet<u32> = fresh_pool.into_iter().collect();
    let fresh_admitted = views.intersection(&fresh).count();
    let backlog_admitted = views.intersection(&backlog).count();
    assert_eq!(views.len(), 9 + batch, "one full batch admits");
    assert_eq!(
        fresh_admitted, share,
        "fresh takes exactly the bounded share: {fresh_admitted} of {share}"
    );
    assert_eq!(
        backlog_admitted,
        batch - share,
        "backlog keeps the rest of the batch"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery tick"
                && skip.reason
                    == "new processes pending beyond the tick admission limit; deferred to the next tick"
        }),
        "the deferral is exact: {:?}",
        engine.publish.counters.object_skips
    );
    let deferred: std::collections::BTreeSet<u32> = fresh
        .union(&backlog)
        .copied()
        .filter(|pid| !views.contains(pid))
        .collect();
    assert_eq!(deferred.len(), 16, "sixteen pids defer to the next tick");
    for pid in &deferred {
        assert!(
            engine.newcomer.newcomer_first_seen.contains_key(pid),
            "deferred pid {pid} stays marked"
        );
    }
}

/// A refresh that returns early on a pending global retirement applied no
/// candidate: a learned staging stays unapplied (the latch that keeps the
/// next frame from skipping the apply, and that a member hold reads),
/// whatever the refresh's `Ok` says.
#[test]
fn async_global_pending_refresh_keeps_a_learned_staging_unapplied() {
    let mut case = Case::new();
    case.hold_pending();
    case.engine.learn.learned_unapplied = true;
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    let refreshed = case.engine.refresh_inventory(
        &mut case.session,
        &mut true,
        &mut Vec::new(),
        &mut PendingViewRetirements::new(),
        &mut *collect,
        &mut PauseClosure::new(true),
        &mut tick_now,
    );
    assert!(
        matches!(refreshed, Ok(false)),
        "the pending retirement ends the tick early: {refreshed:?}"
    );
    assert!(
        case.engine.learn.learned_unapplied,
        "no candidate applied, so the staging is still unapplied"
    );
}

/// A mid-capture global retirement of live counting cover opens a
/// `coverage_retired` unobserved window on the affected record, files the
/// paired finite gap row, and counts the retired live slots: the detach
/// interval is disclosed instead of silently losing calls. The peer
/// module's same-apply attach must not suppress module one's window.
#[test]
fn async_global_live_retire_opens_a_counted_coverage_window() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut candidate = peer_candidate(&mut engine, &modules);
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let retired_modules: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    assert!(
        !retired_modules.is_empty(),
        "the retired slot names its module"
    );
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(
        !outcome.detach_failed,
        "premise: the scripted detach commits"
    );
    assert!(
        !engine.publish.plan.is_active(0),
        "premise: the retired slot leaves the active plan"
    );
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "one window opens for the retired live cover"
    );
    let windows_view = engine.coverage_retire_windows();
    let window = &windows_view[0];
    assert_eq!(window.modules, retired_modules);
    assert_eq!(window.slots, 1);
    assert!(window.start_ns > 0);
    assert_eq!(window.end_ns, None, "nothing revived it yet");
    assert_eq!(engine.coverage_retired_slots(), 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::render::COVERAGE_RETIRED_SUBJECT
                && skip.reason == crate::render::COVERAGE_RETIRED_REASON
        }),
        "the paired finite gap row files: {:?}",
        engine.publish.counters.object_skips
    );
    let facts = engine.capture_facts();
    let record = facts
        .discovery
        .modules
        .iter()
        .find(|record| retired_modules.contains(&record.id))
        .expect("the retired module projects a record");
    let windows = record
        .unobserved_windows
        .as_ref()
        .expect("the record discloses its retire window");
    assert!(
        windows.iter().any(|window| {
            window.reason == crate::render::UnobservedReason::CoverageRetired
                && window.start_ns > 0
                && window.end_ns >= window.start_ns
        }),
        "a coverage_retired window with sane bounds: {windows:?}"
    );
}

/// Re-attaching a retired module closes its coverage window at the
/// revival instant instead of stretching it to capture end.
#[test]
fn async_global_revived_module_closes_its_coverage_window() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut candidate = peer_candidate(&mut engine, &modules);
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "premise: the retire opened its window"
    );
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules[..1]));
    let revive = engine.live_candidate(pins, modules.to_vec(), skipped);
    let revive = revive.expect("the intact pins offer a revive candidate");
    assert!(
        !revive.delta.new.is_empty() || !revive.delta.replace.is_empty(),
        "premise: the revive re-attaches module one"
    );
    let mut additions = true;
    engine
        .apply_candidate(&mut session, revive, &mut additions, false, &[])
        .unwrap();
    assert_eq!(
        engine.coverage_retire_windows().len(),
        1,
        "reviving closes the window instead of opening another"
    );
    let windows_view = engine.coverage_retire_windows();
    let window = &windows_view[0];
    let end = window.end_ns.expect("the revive stamps the window end");
    assert!(
        end >= window.start_ns,
        "the closed window keeps sane bounds"
    );
}

/// One retire of two modules opens one window per module. A partial
/// revival closes only the revived module's window: the still-dark
/// module's record keeps its window open, never silently un-disclosing
/// its tail loss. Only the second revival closes the second window.
#[test]
fn async_global_partial_revive_keeps_the_dark_modules_window_open() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut session = ScriptedSession::default();
    let peer = peer_candidate(&mut engine, &modules);
    let mut additions = true;
    engine
        .apply_candidate(&mut session, peer, &mut additions, false, &[])
        .unwrap();
    assert_eq!(
        engine.publish.plan.slots.len(),
        2,
        "premise: both providers hold a slot"
    );
    let first = engine.publish.plan.slots[0].index;
    let second = engine.publish.plan.slots[1].index;
    session.scripted_stamps.insert(first, 1);
    session.scripted_stamps.insert(second, 1);
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules));
    let mut retire = engine
        .live_candidate(pins, modules.to_vec(), skipped)
        .expect("the intact pins offer a candidate");
    assert!(
        retire.delta.new.is_empty() && retire.delta.replace.is_empty(),
        "premise: nothing is left to attach"
    );
    retire.delta.retire.push(engine.publish.plan.slots[0].clone());
    retire.delta.retire.push(engine.publish.plan.slots[1].clone());
    retire.plan.deactivate(first);
    retire.plan.deactivate(second);
    let mut additions = true;
    engine
        .apply_candidate(&mut session, retire, &mut additions, false, &[])
        .unwrap();
    let opened = engine.coverage_retire_windows();
    assert_eq!(opened.len(), 2, "one window per retired module: {opened:?}");
    let windowed: std::collections::BTreeSet<crate::plan::ModuleId> = opened
        .iter()
        .flat_map(|window| window.modules.iter().copied())
        .collect();
    assert_eq!(
        windowed.len(),
        2,
        "the windows name both modules: {opened:?}"
    );
    assert!(
        opened
            .iter()
            .all(|window| window.modules.len() == 1 && window.end_ns.is_none()),
        "each window names one module and stays open: {opened:?}"
    );
    assert_eq!(engine.coverage_retired_slots(), 2);
    let one_mods: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules));
    let mut partial = engine
        .live_candidate(pins, modules.to_vec(), skipped)
        .expect("the intact pins offer a revive candidate");
    assert_eq!(
        partial.delta.new.len(),
        2,
        "premise: the revive re-attaches both modules"
    );
    // A revival allocates fresh slot positions; partition by module,
    // not by the retired positions.
    let (keep, drop): (Vec<_>, Vec<_>) = partial
        .delta
        .new
        .iter()
        .cloned()
        .partition(|slot| slot.module_ids.iter().any(|id| one_mods.contains(id)));
    assert_eq!(keep.len(), 1, "premise: one new slot covers module one");
    assert_eq!(drop.len(), 1, "premise: one new slot covers module two");
    partial.delta.new = keep;
    for slot in &drop {
        partial.plan.deactivate(slot.index);
    }
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, partial, &mut additions, false, &[])
        .unwrap();
    assert!(
        outcome.accepted(),
        "premise: the partial revive commits (detach_failed={} changed={})",
        outcome.detach_failed,
        outcome.changed,
    );
    let live_mods: std::collections::BTreeSet<crate::plan::ModuleId> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index))
        .flat_map(|slot| slot.module_ids.iter().copied())
        .collect();
    assert!(
        one_mods.iter().all(|id| live_mods.contains(id)),
        "premise: module one revived: {live_mods:?}"
    );
    let partial_view = engine.coverage_retire_windows();
    assert!(
        partial_view
            .iter()
            .flat_map(|window| window.modules.iter())
            .any(|id| !live_mods.contains(id)),
        "premise: a windowed module stayed dark: {live_mods:?}"
    );
    for window in &partial_view {
        let module = *window.modules.iter().next().unwrap();
        if live_mods.contains(&module) {
            let end = window
                .end_ns
                .expect("the revived module's window closes at its revival");
            assert!(end >= window.start_ns, "sane bounds: {window:?}");
        } else {
            assert_eq!(
                window.end_ns, None,
                "the partial revival leaves the dark module's window open"
            );
        }
    }
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[0], &modules));
    let full = engine
        .live_candidate(pins, modules.to_vec(), skipped)
        .expect("the intact pins offer the second revive");
    let mut additions = true;
    engine
        .apply_candidate(&mut session, full, &mut additions, false, &[])
        .unwrap();
    let full_view = engine.coverage_retire_windows();
    assert_eq!(full_view.len(), 2, "revivals open no new window");
    for window in &full_view {
        let end = window
            .end_ns
            .expect("the full revival stamps every window end");
        assert!(
            end >= window.start_ns,
            "the closed window keeps sane bounds"
        );
    }
}
