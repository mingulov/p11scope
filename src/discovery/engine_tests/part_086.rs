
/// H5 positive: a fresh EXEC head parked at a full request map waits while
/// the service pass completes a live retained-provider refresh — a real
/// rescan, loader rearm and provider publication — then dispatches into the
/// freed slot with zero loss. Three observations pin the episode: the parked
/// head is byte-identical mid-episode, work charges accrue exactly once per
/// service (renewals charge nothing), and every unrelated request keeps its
/// exact serial and original age across all three opportunities.
#[test]
fn pressure_services_unprotected_request_before_original_head() {
    // Oracle first: bare refused-decoy and successful selected-request
    // transactions with no parked head or park/resume disposition. The
    // refused scan warms file-shared ELF facts, so both cold refusal and
    // warm completion have the same cache state as the main episode.
    // Their exact scan/work costs prove pressure adds no extra charge.
    let (mut oracle_fixture, mut oracle, _oarmed, _orecord, mut oracle_session) =
        armed_seed_route(1);
    oracle.frame.frame_work_budget_ns = u64::MAX;
    // The exact scan/work pins below assert in-frame pressure outcomes:
    // hold the tick quantum's wall clock like RefreshFairnessFixture does,
    // so a loaded runner cannot defer the service pass past the 200ms
    // default and rule the entry out without an attempt.
    oracle.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let oracle_pid = oracle.view_table.views[0].pid();
    let mut oracle_peers: Vec<u32> = (0..2).map(|_| oracle_fixture.spawn_peer()).collect();
    // Exact work equality needs identical maps censuses: a deep scan
    // charges per maps line, and settled peers can differ by one line.
    let oracle_census = align_peer_census(&mut oracle_fixture, &mut oracle_peers, None);
    oracle_peers.sort_unstable();
    let (oracle_decoy, oracle_peer) = (oracle_peers[0], oracle_peers[1]);
    for (index, peer) in oracle_peers.iter().enumerate() {
        wait_peer_mapped(*peer, "seed-provider.so");
        oracle
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(1 + index as u32), *peer).unwrap());
    }
    oracle.view_table.ids.set_next(3);
    assert!(oracle.request_refresh_consumed(oracle_pid, Some(1_000)));
    assert!(oracle.request_refresh_consumed(oracle_decoy, Some(1_100)));
    assert!(oracle.request_refresh_consumed(oracle_peer, Some(1_200)));
    for offset in 0..253u32 {
        assert!(
            oracle
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(oracle.refresh_queue.len(), MAX_PENDING_REFRESH);
    let oracle_selection = PressureSelection {
        pid: oracle_peer,
        serial: oracle.refresh_queue[&oracle_peer].serial,
    };
    let oracle_protection = oracle.pressure_protection_for(&[], &[]);
    let mut oracle_collect = Engine::collect_discovery_records;
    let mut oracle_diverted = Vec::new();
    let oracle_decoy_before = oracle.refresh_queue[&oracle_decoy].clone();
    let oracle_cold_cache = oracle.budget.retained_counts().exports;
    assert_eq!(oracle_cold_cache, 0, "the bare refusal starts cold");
    let oracle_scans_before = oracle.turnover.deep_scans;
    let oracle_work_before = oracle.budget.work_units_count();
    oracle_session.refuse_preflights([true]);
    let refused = oracle
        .pressure_service_pass(
            &mut oracle_session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut oracle_collect,
            &mut PauseClosure::new(true),
            &oracle_protection,
            PressureSelection {
                pid: oracle_decoy,
                serial: oracle_decoy_before.serial,
            },
            0,
            &mut oracle_diverted,
        )
        .expect("the bare decoy refusal completes");
    assert!(refused.attempted, "the bare refusal ran a real attempt");
    assert_eq!(oracle.turnover.deep_scans, oracle_scans_before + 1);
    assert_eq!(
        oracle.refresh_queue.get(&oracle_decoy),
        Some(&oracle_decoy_before),
        "the bare refusal preserves its request serial and age"
    );
    let oracle_warm_cache = oracle.budget.retained_counts().exports;
    assert!(
        oracle_warm_cache > oracle_cold_cache,
        "the real refused scan warms shared ELF facts"
    );
    assert_eq!(
        oracle.budget.table_candidates_count(),
        0,
        "the seed has no function table; ELF metadata creates no candidates"
    );
    let oracle_refusal_work_delta = oracle.budget.work_units_count() - oracle_work_before;
    assert!(oracle_refusal_work_delta > 0);
    oracle_session.refuse_preflights([false, false]);
    let oracle_scans_before = oracle.turnover.deep_scans;
    let oracle_work_before = oracle.budget.work_units_count();
    let oracle_outcome = oracle
        .pressure_service_pass(
            &mut oracle_session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut oracle_collect,
            &mut PauseClosure::new(true),
            &oracle_protection,
            oracle_selection,
            0,
            &mut oracle_diverted,
        )
        .expect("the bare service transaction completes");
    assert!(oracle_outcome.attempted, "the oracle ran a real attempt");
    assert!(
        !oracle.refresh_queue.contains_key(&oracle_peer),
        "the bare transaction completes the live request"
    );
    assert!(
        !oracle
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(2))
            .is_empty(),
        "the oracle completion really rearmed"
    );
    assert!(
        !oracle_session.attached_slots.is_empty(),
        "the oracle completion really published"
    );
    assert!(
        oracle_diverted.is_empty(),
        "the empty oracle session diverts nothing"
    );
    assert_eq!(
        oracle.turnover.deep_scans,
        oracle_scans_before + 2,
        "one ordinary completion scans candidate plus setup"
    );
    let oracle_work_delta = oracle
        .budget
        .work_units_count()
        .saturating_sub(oracle_work_before);
    assert_eq!(
        oracle.budget.retained_counts().exports,
        oracle_warm_cache,
        "the bare completion reuses the warmed ELF facts"
    );
    assert_eq!(
        oracle.budget.table_candidates_count(),
        0,
        "completion does not mistake metadata for a raw function table"
    );
    assert!(
        oracle_work_delta > 0,
        "the oracle completion charged real work"
    );
    // Two live real-provider peers with settled old contexts: pid-order
    // selection serves the decoy first (its preflight refuses, ruling it
    // out) and the unprotected request second (it completes with a genuine
    // rescan, rearm and publication). The armed seed request stays
    // protected and is never selected.
    let (mut fixture, mut engine, _armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    // Same in-frame hold as the oracle above: the episode pins exact
    // scans, attempts and work deltas, not scheduler wall time.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let pid = engine.view_table.views[0].pid();
    let mut peers: Vec<u32> = (0..2).map(|_| fixture.spawn_peer()).collect();
    assert_eq!(
        align_peer_census(&mut fixture, &mut peers, Some(&oracle_census)),
        oracle_census,
        "both engines measure peers with the oracle maps census"
    );
    peers.sort_unstable();
    for peer in &peers {
        wait_peer_mapped(*peer, "seed-provider.so");
    }
    let (decoy, unprotected) = (peers[0], peers[1]);
    assert!(
        unprotected < FAKE_PID_FLOOR,
        "pid-order selection needs both live peers below the fake range"
    );
    for (index, peer) in peers.iter().enumerate() {
        engine
            .view_table.views
            .push(ProcessView::open(ProcessViewId::for_test(1 + index as u32), *peer).unwrap());
    }
    engine.view_table.ids.set_next(3);
    let unprotected_view = ProcessViewId::for_test(2);
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    assert!(engine.request_refresh_consumed(decoy, Some(1_100)));
    assert!(engine.request_refresh_consumed(unprotected, Some(1_200)));
    for offset in 0..253u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert!(
        engine
            .loader_registry
            .ids_for_view(unprotected_view)
            .is_empty(),
        "the unprotected request starts with settled old contexts"
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(1))
            .is_empty(),
        "the decoy request starts with settled old contexts"
    );
    let pid_before = engine.refresh_queue[&pid].clone();
    let decoy_before = engine.refresh_queue[&decoy].clone();
    let unprotected_before = engine.refresh_queue[&unprotected].clone();
    let unrelated_before: Vec<RefreshRequest> = (0..253u32)
        .map(|offset| engine.refresh_queue[&(FAKE_PID_FLOOR + offset)].clone())
        .collect();
    let unrelated_unchanged = |engine: &Engine| {
        for (offset, before) in unrelated_before.iter().enumerate() {
            assert_eq!(
                engine.refresh_queue.get(&(FAKE_PID_FLOOR + offset as u32)),
                Some(before),
                "unrelated request {offset} keeps its serial and age"
            );
        }
    };
    let serial_before = engine.refresh_queue.last_serial_for_test();
    let work_before = engine.budget.work_units_count();
    let scans_before = engine.turnover.deep_scans;
    let arms_before = engine.loader_arms();
    let head_pid = 6_000_000u32;
    let head = refresh_exec(head_pid);
    let head_snapshot = (
        head.record.pid_tgid,
        head.record.kind,
        head.record.case_id,
        head.record.hook_ts_ns,
    );
    let mut collect = Engine::collect_discovery_records;
    // First opportunity: the decoy rescans honestly, then its candidate
    // preflight refuses and the request is retained with serial and age.
    // The head waits parked, byte-identical, while rotation continues.
    session.refuse_preflights([true]);
    let mut records = vec![head];
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the refused selection keeps the batch alive");
    assert!(records.is_empty(), "the first opportunity parks the head");
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        1,
        "exactly the head waits parked"
    );
    let parked = &engine.intake.pending_discovery_records[0];
    assert_eq!(
        (
            parked.record.pid_tgid,
            parked.record.kind,
            parked.record.case_id,
            parked.record.hook_ts_ns
        ),
        head_snapshot,
        "the parked head is unchanged mid-episode"
    );
    assert_eq!(parked.terminal_owner, None);
    assert!(parked.terminal_exports.is_empty());
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "the head waits parked while rotation continues"
    );
    assert_eq!(engine.pressure.pressure_service_passes, 1);
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the refused rescan is a real attempt"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 1,
        "exactly the selected rescan ran"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "rotation refuses nothing");
    assert_eq!(
        engine.refresh_queue.get(&decoy),
        Some(&decoy_before),
        "the refused selection keeps its serial and age"
    );
    assert_eq!(
        engine.refresh_queue.get(&unprotected),
        Some(&unprotected_before),
        "the next selection waits untouched"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&pid_before),
        "the armed request was never selected"
    );
    unrelated_unchanged(&engine);
    assert_eq!(
        engine
            .pressure.pressure_episode
            .as_ref()
            .map(|episode| episode.ruled_out.clone()),
        Some(BTreeSet::from([decoy])),
        "one rotation rules out exactly the refused entry"
    );
    assert!(
        engine.pressure.pressure_rotation_pending,
        "rotation continues past the refused entry"
    );
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        serial_before,
        "the refused attempt mints no serial"
    );
    let work_after_first = engine.budget.work_units_count();
    assert!(
        work_after_first > work_before,
        "the refused rescan charged real work"
    );
    // The oracle measured another live process, whose maps can differ by a
    // few lines; a second or a missing scan is far outside the margin.
    let one_scan = |work: u64, oracle: u64| work.abs_diff(oracle) <= oracle / 20;
    let refusal_work = work_after_first - work_before;
    assert!(
        one_scan(refusal_work, oracle_refusal_work_delta),
        "the refusal opportunity charges one cold scan: {refusal_work}, bare scan {oracle_refusal_work_delta}"
    );
    // Second opportunity: the unprotected provider completes with a genuine
    // rescan, rearm and publication, and the unchanged head resumes into
    // the freed slot with exactly one accepted serial.
    let mut records = std::mem::take(&mut engine.intake.pending_discovery_records);
    session.refuse_preflights([false, false]);
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the successful provider frees the head");
    assert!(records.is_empty(), "the parked prefix fully dispatched");
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "nothing waits parked after the head settles"
    );
    assert_eq!(engine.pressure.pressure_service_passes, 2);
    assert_eq!(
        engine.pressure.pressure_attempts, 2,
        "the successful completion is a real attempt"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 3,
        "one refused rescan plus the ordinary two-scan completion"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "service loses nothing");
    assert_eq!(
        engine.newcomer.newcomer_ages.dropped_unknown, 0,
        "no dropped age was recorded"
    );
    let head_request = engine
        .refresh_queue
        .get(&head_pid)
        .expect("the original head dispatched into the freed slot");
    assert_eq!(
        head_request.serial,
        serial_before + 1,
        "exactly one accepted serial for the original head"
    );
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        serial_before + 1,
        "park, service and dispatch mint exactly one serial"
    );
    assert!(
        !engine.refresh_queue.contains_key(&unprotected),
        "the unprotected provider completed"
    );
    assert!(
        !engine
            .loader_registry
            .ids_for_view(unprotected_view)
            .is_empty(),
        "the service pass rearmed the serviced view"
    );
    assert!(
        !session.attached_slots.is_empty(),
        "the service pass published the real provider"
    );
    assert!(
        engine.loader_arms() > arms_before,
        "the successful completion armed its loader"
    );
    assert_eq!(
        engine.refresh_queue.get(&decoy),
        Some(&decoy_before),
        "the ruled-out entry survives with serial and age"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&pid_before),
        "the armed request was never selected"
    );
    unrelated_unchanged(&engine);
    assert!(
        engine.pressure.pressure_episode.is_none(),
        "the settled head discards its episode"
    );
    assert!(
        !engine.pressure.pressure_rotation_pending,
        "no rotation outlives its head"
    );
    let work_after_second = engine.budget.work_units_count();
    assert!(
        work_after_second > work_after_first,
        "the successful service charged real work"
    );
    let success_work = work_after_second.saturating_sub(work_after_first);
    assert!(
        one_scan(success_work, oracle_work_delta),
        "the success opportunity charges one bare transaction: {success_work}, bare transaction {oracle_work_delta}"
    );
    // Third opportunity: the suffix renews every unrelated request in
    // order with original ages kept. Renewals dispatch no scan and charge
    // no work; the head and the skipped entries are never re-dispatched.
    let mut records: Vec<QueuedDiscoveryRecord> = (0..253u32)
        .map(|offset| refresh_exec(FAKE_PID_FLOOR + offset))
        .collect();
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the suffix renewals keep the batch alive");
    assert!(records.is_empty(), "every renewal dispatched");
    assert_eq!(engine.intake.discovery_truncated, 0, "renewals refuse nothing");
    assert_eq!(engine.turnover.deep_scans, scans_before + 3, "renewals scan nothing");
    assert_eq!(
        engine.budget.work_units_count(),
        work_after_second,
        "renewals and replays charge no work"
    );
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        serial_before + 1 + 253,
        "one serial per renewal, none extra"
    );
    let mut previous = serial_before + 1;
    for offset in 0..253u32 {
        let request = &engine.refresh_queue[&(FAKE_PID_FLOOR + offset)].clone();
        assert_eq!(
            request.first_seen_ns,
            Some(2_000 + u64::from(offset)),
            "suffix renewals keep their original ages"
        );
        assert!(
            request.serial > previous,
            "suffix renewal serials advance in exact order"
        );
        previous = request.serial;
    }
    assert_eq!(
        engine
            .refresh_queue
            .get(&head_pid)
            .map(|request| request.serial),
        Some(serial_before + 1),
        "the head was never re-dispatched"
    );
    assert_eq!(
        engine.refresh_queue.get(&decoy),
        Some(&decoy_before),
        "the ruled-out entry still keeps its serial and age"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&pid_before),
        "the armed request still keeps its serial and age"
    );
}

/// H5 isolation: a positive service pass — real rescan, rearm and
/// publication — leaves every H1 fairness cursor untouched: no under-cap
/// tick, no over-cap pass, no rotation-cursor or poll-cursor move, and no
/// scan-class alternation consumed. The flanking ordinary ticks prove H1
/// cadence proceeds exactly as if the service never ran.
#[test]
fn pressure_service_pass_leaves_h1_fairness_accounting_untouched() {
    let mut fixture = RefreshFairnessFixture::new();
    let retained_pid = fixture.engine.view_table.views[0].pid();
    fixture.engine.frame.frame_work_budget_ns = u64::MAX;
    // Fresh H1 baseline: no ordinary tick has run, so every cursor starts
    // absent and the alternation starts at its default.
    assert_eq!(fixture.engine.scheduler.cursor_for_test(), None);
    assert!(!fixture.engine.scheduler.newcomers_first(true, true));
    assert!(
        fixture
            .engine
            .request_refresh_consumed(retained_pid, Some(2_000))
    );
    for offset in 0..255u32 {
        assert!(
            fixture
                .engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(3_000 + u64::from(offset)))
        );
    }
    assert_eq!(fixture.engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let under_cap_before = fixture.engine.scheduler.under_cap_ticks_for_test();
    let over_cap_before = fixture.engine.scheduler.over_cap_passes();
    let cursor_before = fixture.engine.scheduler.cursor_for_test();
    let new_order_before = fixture.engine.scheduler.new_view_order(&[3, 5, 7]);
    let retained_order_before = fixture.engine.scheduler.retained_view_order(&[3, 5, 7]);
    let poll_order_before = fixture.engine.scheduler.poll_order(&[3, 5, 7]);
    let alternation_before = fixture.engine.scheduler.newcomers_first(true, true);
    let scans_before = fixture.engine.turnover.deep_scans;
    let arms_before = fixture.engine.loader_arms();
    let head_pid = 6_000_000u32;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(exec_record_for(head_pid))
        .chain((0..255u32).map(|offset| exec_record_for(FAKE_PID_FLOOR + offset)))
        .map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        })
        .collect();
    // Direct record pass, not a drain: no ordinary tick runs behind the
    // service, so any cursor move is the service pass's own.
    let mut session = ScriptedSession::with_records([], 0);
    let mut collect = Engine::collect_discovery_records;
    fixture
        .engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("pressure service keeps the batch alive");
    assert!(records.is_empty(), "the serviced prefix fully dispatched");
    let engine = &fixture.engine;
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "the episode ran its positive service pass"
    );
    assert_eq!(engine.pressure.pressure_attempts, 1);
    assert!(
        engine.turnover.deep_scans > scans_before,
        "the service pass rescanned the live provider view"
    );
    assert!(
        engine.loader_arms() > arms_before,
        "the service pass rearmed the live provider view"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "the parked head was serviced, not dropped"
    );
    assert_eq!(
        engine.scheduler.under_cap_ticks_for_test(),
        under_cap_before,
        "service consumes no under-cap tick"
    );
    assert_eq!(
        engine.scheduler.over_cap_passes(),
        over_cap_before,
        "service consumes no over-cap pass"
    );
    assert_eq!(
        engine.scheduler.cursor_for_test(),
        cursor_before,
        "service moves no reconcile cursor"
    );
    assert_eq!(
        engine.scheduler.new_view_order(&[3, 5, 7]),
        new_order_before,
        "service moves no newcomer cursor"
    );
    assert_eq!(
        engine.scheduler.retained_view_order(&[3, 5, 7]),
        retained_order_before,
        "service moves no retained cursor"
    );
    assert_eq!(
        engine.scheduler.poll_order(&[3, 5, 7]),
        poll_order_before,
        "service moves no poll cursor"
    );
    assert_eq!(
        engine.scheduler.newcomers_first(true, true),
        alternation_before,
        "service consumes no alternation share"
    );
    // H1 cadence proceeds after the episode exactly as without it: a
    // settling tick drains the stale map, then live work on ordinary
    // ticks alternates the scan classes and advances the under-cap count
    // the service never touched.
    refresh_inventory_once(&mut fixture.engine);
    assert!(
        fixture.engine.refresh_queue.is_empty(),
        "the settling tick drains the stale map"
    );
    assert!(
        !fixture.engine.scheduler.newcomers_first(true, true),
        "a workless tick consumes no alternation share"
    );
    assert!(fixture.engine.request_refresh(retained_pid, Some(4_000)));
    refresh_inventory_once(&mut fixture.engine);
    assert!(
        fixture.engine.scheduler.newcomers_first(true, true),
        "the first live tick after service alternates"
    );
    fixture.include_newcomer();
    refresh_inventory_once(&mut fixture.engine);
    assert_eq!(
        fixture.engine.scheduler.newcomers_first(true, true),
        alternation_before,
        "the newcomer tick alternates back"
    );
    assert_eq!(
        fixture.engine.scheduler.under_cap_ticks_for_test(),
        under_cap_before + 3,
        "only ordinary ticks advance the under-cap count"
    );
}

/// H5 ordering, direct pass: a parked head waits while the selected
/// unprotected stale request — and only it — is serviced; the retained
/// view's armed loader context, the pending terminal journal and every
/// protected serial survive the service pass untouched, and the parked
/// loader record still validates afterwards. The synthetic terminal batch
/// record (unresolvable binding) widens protection to block-all, so only
/// provably context-free stale requests stay eligible.
#[test]
fn pressure_ordering_direct_pass_keeps_loader_and_terminal_context() {
    let (_fixture, mut engine, armed, loader_record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = engine.view_table.views[0].pid();
    // A pending terminal journal plus an incomplete batch holding a
    // selection record under terminal authority. The owner is synthetic —
    // the property under test is that the pass leaves pending terminal
    // state alone, while the divert test covers genuine terminal interplay.
    let journal_owner = LoaderContextId::from_case_id(250);
    assert!(
        engine.loader_registry.context(journal_owner).is_none(),
        "the synthetic journal owner collides with nothing"
    );
    engine
        .open_terminal_journal(journal_owner, Vec::new())
        .unwrap();
    let selection = successful_selection_record(pid, 9999, 0);
    engine.retain_terminal_batch([selection], false, 0).unwrap();
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    for offset in 0..254u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert!(engine.request_refresh_consumed(FAKE_PID_FLOOR + 255, Some(3_000)));
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    // Only the retained pid is protected here (the parked loader names it);
    // the fake requests are unprotected stale entries, of which the service
    // completes exactly its lowest selection.
    let real_before = engine.refresh_queue[&pid].clone();
    let scans_before = engine.turnover.deep_scans;
    // A drain would snapshot the session's loader-hit counter; the direct
    // pass sets the same authority explicitly.
    engine.publish.counter_snapshot.loader_hits = 1;
    let head_pid = 6_000_000u32;
    let mut head = exec_record_for(head_pid);
    head.hook_ts_ns = u64::MAX;
    let mut records = vec![
        QueuedDiscoveryRecord {
            record: head,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        },
        QueuedDiscoveryRecord {
            record: loader_record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        },
    ];
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("pressure service keeps the batch alive");
    assert!(records.is_empty(), "the parked pair both dispatched");
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "the parked head was serviced, not dropped"
    );
    assert!(
        engine.refresh_queue.contains_key(&head_pid),
        "the original head dispatched into the freed slot"
    );
    assert!(
        !engine.refresh_queue.contains_key(&FAKE_PID_FLOOR),
        "the selected stale request was serviced"
    );
    // The selected transaction completes only its selection: every other
    // unprotected request is retained with its serial and age.
    for offset in 1..254u32 {
        let request = engine.refresh_queue.get(&(FAKE_PID_FLOOR + offset));
        assert_eq!(
            request.map(|request| request.first_seen_ns),
            Some(Some(2_000 + u64::from(offset))),
            "unselected stale requests keep their original ages"
        );
    }
    assert!(
        engine.refresh_queue.contains_key(&(FAKE_PID_FLOOR + 255)),
        "the unselected unprotected request is retained, not cleared"
    );
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "one head episode runs exactly one service pass"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the stale completion is the episode's one real attempt"
    );
    assert_eq!(
        engine.turnover.deep_scans,
        scans_before + 1,
        "the only scan is the parked loader's validation dispatch, not service"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&real_before),
        "the protected live request keeps its serial and age across service"
    );
    assert_eq!(
        engine.loader.loader_records_accepted, 1,
        "the parked loader record still validated against its live context"
    );
    assert!(
        engine.loader_registry.context(armed).is_some(),
        "the armed context survived the service pass"
    );
    assert!(
        engine.terminal.terminal_journal.is_some(),
        "the pending terminal journal survived the service pass"
    );
    let batch = engine
        .terminal_batch_for_test()
        .expect("the terminal batch survived the service pass");
    assert!(!batch.complete(), "the terminal batch stays incomplete");
    assert_eq!(
        batch.record_count(),
        1,
        "the terminal batch keeps its record"
    );
}
