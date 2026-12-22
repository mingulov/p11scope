
#[test]
fn probationary_constructor_refusal_does_not_run_a_deep_scan() {
    let children = e06_spawn_sleeps(1);
    let pid = children[0].pid();
    let executable = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let hint = directory.path().join("unmapped-provider.so");
    std::fs::copy(executable, &hint).unwrap();
    let mut stopped = Engine::empty();
    stopped.inputs.module_hints = vec![hint.clone()];
    stopped.budget.set_deadline(Some(0));
    let (proven_free, skipped) = stopped.probe_newcomer_provider_free(pid);
    eprintln!(
        "R56 direct expired probe: proven_free={proven_free}, scans={}, io={}, stop={:?}, skips={}",
        stopped.turnover.deep_scans,
        stopped.budget.attempted_io_bytes(),
        stopped.budget.stopped_reason(),
        skipped.len(),
    );
    assert!(!proven_free, "constructor refusal grants no absence proof");
    assert_eq!(
        stopped.turnover.deep_scans, 0,
        "the actual scan entrypoint was never reached"
    );
    assert_eq!(stopped.budget.attempted_io_bytes(), 0);
    assert_eq!(stopped.budget.stopped_reason(), Some(SCAN_DEADLINE_REASON));

    // A separate fresh capture exercises the healthy side; the stopped
    // capture above never renews its sticky allowance.
    let mut healthy = Engine::empty();
    healthy.inputs.module_hints = vec![hint];
    let (proven_free, skipped) = healthy.probe_newcomer_provider_free(pid);
    eprintln!(
        "R56 direct healthy probe: proven_free={proven_free}, scans={}, io={}, stop={:?}, skips={}",
        healthy.turnover.deep_scans,
        healthy.budget.attempted_io_bytes(),
        healthy.budget.stopped_reason(),
        skipped.len(),
    );
    assert!(proven_free, "the actual healthy sleep scan proves absence");
    assert_eq!(healthy.turnover.deep_scans, 1);
    assert!(healthy.budget.attempted_io_bytes() > 0);
}

/// H5 zero-quantum: a service pass that cannot attempt any scan defers
/// every request with serials and ages intact and refuses the head once;
/// a later pass with a working clock services it.
#[test]
fn pressure_zero_quantum_service_defers_and_refuses_once() {
    let mut fixture = RefreshFairnessFixture::new();
    let retained_pid = fixture.engine.view_table.views[0].pid();
    fixture.engine.frame.frame_work_budget_ns = u64::MAX;
    fixture.engine.scheduler.set_tick_quantum_ns_for_test(0);
    assert!(
        fixture
            .engine
            .request_refresh_consumed(retained_pid, Some(1_000))
    );
    for offset in 0..255u32 {
        assert!(
            fixture
                .engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(fixture.engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let real_before = fixture.engine.refresh_queue[&retained_pid].clone();
    let scans_before = fixture.engine.turnover.deep_scans;
    let ticks_before = fixture.engine.scheduler.under_cap_ticks_for_test();
    let head_pid = 6_000_000u32;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(head_pid)
        .chain((0..255u32).map(|offset| FAKE_PID_FLOOR + offset))
        .map(refresh_exec)
        .collect();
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
        .expect("a deferred service pass keeps the batch alive");
    assert_eq!(
        fixture.engine.pressure.pressure_service_passes, 1,
        "one head episode runs exactly one service pass"
    );
    assert_eq!(
        fixture.engine.pressure.pressure_attempts, 0,
        "a zero quantum advances no attempt"
    );
    assert_eq!(
        fixture.engine.scheduler.under_cap_ticks_for_test(),
        ticks_before,
        "the service pass leaves H1 fairness accounting untouched"
    );
    assert_eq!(
        fixture.engine.turnover.deep_scans, scans_before,
        "a zero quantum attempts no scan"
    );
    assert_eq!(fixture.engine.intake.discovery_truncated, 1);
    assert_eq!(
        fixture
            .engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON)
            .count(),
        1,
        "the unserviceable head refuses into one dropped row"
    );
    assert!(
        !fixture.engine.refresh_queue.contains_key(&head_pid),
        "a refused head leaves no request behind"
    );
    assert_eq!(
        fixture.engine.refresh_queue.get(&retained_pid),
        Some(&real_before),
        "the deferred live request keeps its serial and age"
    );
    fixture
        .engine
        .scheduler
        .set_tick_quantum_ns_for_test(u64::MAX);
    let mut dequeues = vec![exec_record_for(6_000_001u32)];
    let mut session = ScriptedSession::with_records(std::mem::take(&mut dequeues), 0);
    fixture
        .engine
        .drain_discovery_from(&mut session)
        .expect("a later pass with a working clock services the head");
    assert_eq!(
        fixture.engine.intake.discovery_truncated, 1,
        "later service never erases the dropped row"
    );
    assert!(
        fixture.engine.refresh_queue.is_empty(),
        "the working-clock pass drains every request"
    );
}

/// H5 guards: pause-owned batches, a tick's own leftover passes and spent
/// frames never run a service pass. They keep bounded timing and honest
/// refusal; a deferred prefix keeps its full service opportunity.
#[test]
fn pressure_guards_skip_service_for_pause_refresh_and_spent_frames() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = u64::MAX;
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(1_000 + u64::from(offset)))
        );
    }
    engine.set_pause_owned_batch(true);
    let ticks_before = engine.scheduler.under_cap_ticks_for_test();
    let mut records: Vec<QueuedDiscoveryRecord> =
        vec![refresh_exec(6_000_000u32), refresh_exec(FAKE_PID_FLOOR)];
    let mut session = ScriptedSession::with_records([], 0);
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
        .expect("a pause-owned batch keeps its bounded timing");
    assert_eq!(
        engine.scheduler.under_cap_ticks_for_test() - ticks_before,
        0,
        "pause-owned batches run no service pass"
    );
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON),
        "a pause-owned head keeps honest immediate refusal"
    );
    engine.set_pause_owned_batch(false);

    let (_fixture, mut tick_engine, _armed, _record, mut tick_session) = armed_seed_route(1);
    tick_engine.frame.frame_work_budget_ns = u64::MAX;
    let tick_pid = tick_engine.view_table.views[0].pid();
    assert!(tick_engine.request_refresh_consumed(tick_pid, Some(1_000)));
    for offset in 0..255u32 {
        assert!(
            tick_engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    let mut records = vec![refresh_exec(6_000_001u32)];
    let ticks_before = tick_engine.scheduler.under_cap_ticks_for_test();
    let mut closure = PauseClosure::new(true);
    let mut tick_now = crate::attach::monotonic_ns;
    let mut collect = Engine::collect_discovery_records;
    tick_engine
        .refresh_inventory(
            &mut tick_session,
            &mut true,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut collect,
            &mut closure,
            &mut tick_now,
        )
        .expect("a tick dispatches its own leftovers");
    assert_eq!(
        tick_engine.scheduler.under_cap_ticks_for_test() - ticks_before,
        1,
        "a tick runs no nested service pass for its leftovers"
    );
    assert_eq!(tick_engine.intake.discovery_truncated, 1);
    assert!(
        tick_engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON),
        "a tick leftover keeps honest immediate refusal"
    );
    assert!(
        !tick_engine.refresh_queue.contains_key(&6_000_001u32),
        "a refused leftover leaves no request behind"
    );

    engine.frame.frame_work_budget_ns = 0;
    let ticks_before = engine.scheduler.under_cap_ticks_for_test();
    let mut dequeues = vec![
        exec_record_for(6_000_002u32),
        exec_record_for(FAKE_PID_FLOOR + 1),
    ];
    let mut session = ScriptedSession::with_records(std::mem::take(&mut dequeues), 0);
    engine
        .drain_discovery_from(&mut session)
        .expect("a spent frame defers its records");
    assert_eq!(
        engine.scheduler.under_cap_ticks_for_test() - ticks_before,
        0,
        "a spent frame runs no tick at all"
    );
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        2,
        "a spent frame parks the whole prefix untouched"
    );
    assert_eq!(
        engine.intake.pending_discovery_records[0].record.pid_tgid >> 32,
        6_000_002u32 as u64
    );
    assert_eq!(
        engine.intake.pending_discovery_records[1].record.pid_tgid >> 32,
        (FAKE_PID_FLOOR + 1) as u64
    );
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "only the earlier refusal's loss; the deferral refuses nothing new"
    );
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine
        .drain_discovery_from(&mut session)
        .expect("the next frame dispatches the deferred prefix");
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "the deferred prefix dispatched in order"
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "the deferred prefix was serviced, not dropped"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "deferral kept the full service opportunity"
    );
}

/// H5 ordering vs the ordinary oracle: the same live batch — a fresh head,
/// an armed loader record with its EXECs, an unrelated renewal and a pending
/// terminal selection batch — dispatches identically whether the request map
/// starts full (pressure service frees the slot) or one short of full (no
/// pressure trips). Order within the batch is pinned by the shop test; here
/// every accepted/rejected outcome, context id, rescan count and the terminal
/// resolution must match.
#[test]
fn pressure_preserves_loader_exec_and_terminal_order() {
    fn run_side(pressure: bool) -> (Engine, ScriptedSession) {
        let (_fixture, mut engine, _armed, loader_record, mut session) = armed_seed_route(1);
        engine.frame.frame_work_budget_ns = u64::MAX;
        let pid = engine.view_table.views[0].pid();
        let journal_owner = LoaderContextId::from_case_id(250);
        engine
            .open_terminal_journal(journal_owner, Vec::new())
            .unwrap();
        engine
            .retain_terminal_batch([successful_selection_record(pid, 9999, 0)], false, 0)
            .unwrap();
        assert!(engine.request_refresh_consumed(pid, Some(1_000)));
        for offset in 0..254u32 {
            assert!(engine.request_refresh_consumed(
                FAKE_PID_FLOOR + offset,
                Some(2_000 + u64::from(offset))
            ));
        }
        if pressure {
            assert!(engine.request_refresh_consumed(FAKE_PID_FLOOR + 255, Some(3_000)));
            assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
        } else {
            assert_eq!(
                engine.refresh_queue.len(),
                MAX_PENDING_REFRESH - 1,
                "the oracle side never trips pressure"
            );
        }
        // A drain would snapshot the session's loader-hit counter.
        engine.publish.counter_snapshot.loader_hits = 1;
        let mut records = vec![
            exec_record_for(6_000_000u32),
            loader_record,
            exec_record_for(pid),
            exec_record_for(pid),
            exec_record_for(FAKE_PID_FLOOR),
        ];
        for record in records.iter_mut().filter(|record| {
            record.kind == DISCOVERY_KIND_EXEC && (record.pid_tgid >> 32) as u32 == 6_000_000u32
        }) {
            record.hook_ts_ns = u64::MAX;
        }
        apply_ordinary_batch(&mut engine, &mut session, records).unwrap();
        (engine, session)
    }
    let (pressured, pressured_session) = run_side(true);
    let (oracle, oracle_session) = run_side(false);
    assert_eq!(
        pressured.intake.discovery_truncated, oracle.intake.discovery_truncated,
        "pressure and oracle agree on loss"
    );
    assert_eq!(
        pressured.intake.discovery_truncated, 0,
        "the serviceable batch drops nothing on either side"
    );
    assert_eq!(
        pressured.loader.loader_records_accepted, oracle.loader.loader_records_accepted,
        "the parked loader is accepted on both sides"
    );
    assert_eq!(
        pressured.loader.loader_records_accepted, 1,
        "the armed context validates the parked loader"
    );
    assert_eq!(
        pressured.turnover.deep_scans, oracle.turnover.deep_scans,
        "both sides rescan exactly once"
    );
    assert_eq!(
        pressured.loader_arms(),
        oracle.loader_arms(),
        "both sides rearm exactly once"
    );
    assert_eq!(
        pressured
            .loader_registry
            .ids_for_view(pressured.view_table.views[0].id()),
        oracle.loader_registry.ids_for_view(oracle.view_table.views[0].id()),
        "both sides retire and rearm the same context sequence"
    );
    // Both sides continue the synthetic journal, dispatch its selection
    // record and then fail its registry removal identically; the journal
    // stays pending with no batch on either side. Genuine terminal
    // resolution is covered by the divert test's second act.
    let pressured_journal = pressured
        .terminal.terminal_journal
        .expect("pressure leaves the synthetic journal pending");
    let oracle_journal = oracle
        .terminal.terminal_journal
        .expect("the oracle leaves the synthetic journal pending");
    assert_eq!(
        (
            pressured_journal.owner,
            pressured_journal.dispatch_started,
            pressured_journal.retry_used,
        ),
        (
            oracle_journal.owner,
            oracle_journal.dispatch_started,
            oracle_journal.retry_used,
        ),
        "both sides resolve the terminal journal identically"
    );
    assert!(
        pressured.terminal_batch_for_test().is_none() && oracle.terminal_batch_for_test().is_none(),
        "the terminal batch dispatches on both sides"
    );
    // The synthetic journal blocks the live view's retirement on both sides,
    // so both retain exactly the live request with identical renewal serials
    // — which itself proves the EXECs dispatched in the same order — while
    // every stale request drains.
    for (engine, label) in [(&pressured, "pressure"), (&oracle, "oracle")] {
        assert_eq!(
            engine.refresh_queue.len(),
            1,
            "{label} retains exactly the live request"
        );
        assert!(
            engine.refresh_queue.contains_key(&engine.view_table.views[0].pid()),
            "{label} retains the live view's request"
        );
    }
    // Both sides renew the live request twice after the head, in order; the
    // absolute serials differ by the one extra request the pressure side
    // seeds (the unprotected entry its service pass completes).
    let pressured_live = &pressured.refresh_queue[&pressured.view_table.views[0].pid()];
    let oracle_live = &oracle.refresh_queue[&oracle.view_table.views[0].pid()];
    assert_eq!(
        (pressured_live.serial, pressured_live.first_seen_ns),
        (259, Some(1_000)),
        "pressure renews the live request twice after the head"
    );
    assert_eq!(
        (oracle_live.serial, oracle_live.first_seen_ns),
        (258, Some(1_000)),
        "the oracle renews the live request twice after the head"
    );
    assert_eq!(
        pressured_session.attached_slots.len(),
        oracle_session.attached_slots.len(),
        "both sides publish the same provider attach"
    );
    // Each side builds its fixture in its own tempdir; normalize those
    // paths so the comparison covers subjects and reasons, not temp names.
    // The no-table reason quotes the module's own path in its discover hint.
    fn normalized(skips: &[Skipped]) -> Vec<(String, String)> {
        skips
            .iter()
            .map(|skip| {
                let subject = skip
                    .subject
                    .split('/')
                    .next_back()
                    .unwrap_or(&skip.subject)
                    .to_string();
                let reason = skip.reason.replace(skip.subject.as_str(), &subject);
                (subject, reason)
            })
            .collect()
    }
    assert_eq!(
        normalized(&pressured.publish.counters.object_skips),
        normalized(&oracle.publish.counters.object_skips),
        "every rejection is identical on both sides"
    );
}

/// H5 storage, retained prefix first: one 4,096-record allowance holds the
/// retained prefix plus the fresh suffix; the prefix dispatches first and
/// the last serviced block proves it.
#[test]
fn discovery_retained_prefix_dispatches_before_fresh_within_one_allowance() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut records: Vec<QueuedDiscoveryRecord> = (0..4000u32)
        .map(|offset| {
            let mut head = exec_record_for(1_000_000 + offset);
            head.hook_ts_ns = u64::MAX;
            QueuedDiscoveryRecord {
                record: head,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }
        })
        .chain((0..96u32).map(|offset| {
            let mut head = exec_record_for(2_000_000 + offset);
            head.hook_ts_ns = u64::MAX;
            QueuedDiscoveryRecord {
                record: head,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }
        }))
        .collect();
    let mut session = ScriptedSession::with_records([], 0);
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
        .expect("a full allowance still advances");
    assert!(records.is_empty());
    assert_eq!(engine.intake.discovery_truncated, 0);
    assert_eq!(
        engine.pressure.pressure_service_passes,
        4096 - 256,
        "every head past the first block frees exactly one selected slot"
    );
    assert_eq!(
        engine.scheduler.under_cap_ticks_for_test(),
        0,
        "service passes never consume H1 under-cap ticks"
    );
    assert_eq!(
        engine.discovery_held_high_water_for_test(),
        4096,
        "one full allowance is the most the Engine ever holds"
    );
    let remaining: BTreeSet<u32> = engine.refresh_queue.keys().copied().collect();
    let expected: BTreeSet<u32> = (3840..4000u32)
        .map(|offset| 1_000_000 + offset)
        .chain((0..96u32).map(|offset| 2_000_000 + offset))
        .collect();
    assert_eq!(
        remaining, expected,
        "the retained prefix dispatched before the fresh suffix"
    );
}

/// H5 storage, shared allowance: a frame whose Engine already holds 4,000
/// retained records pulls only 96 fresh ones; the excess stays unread in
/// ring order and the whole allowance advances without loss.
#[test]
fn discovery_frame_collects_fresh_only_within_shared_allowance() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine
        .intake.pending_discovery_records
        .extend((0..4000u32).map(|offset| {
            let mut head = exec_record_for(1_000_000 + offset);
            head.hook_ts_ns = u64::MAX;
            QueuedDiscoveryRecord {
                record: head,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }
        }));
    let mut session = ScriptedSession::with_records(
        (0..4096u32)
            .map(|offset| exec_record_for(2_000_000 + offset))
            .collect::<Vec<_>>(),
        0,
    );
    let dequeues_before = session.dequeues.len();
    assert_eq!(dequeues_before, 4096);
    engine
        .drain_discovery_from(&mut session)
        .expect("a capped frame still advances");
    assert_eq!(
        session.dequeues.len(),
        dequeues_before - 96,
        "excess stays unread past the shared allowance"
    );
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "the whole allowance dispatched"
    );
    assert_eq!(engine.intake.discovery_truncated, 0);
    assert!(
        engine.refresh_queue.is_empty(),
        "service plus the ordinary tick drains every request"
    );
    assert_eq!(
        engine.pressure.pressure_service_passes,
        4096 - 256,
        "every head past the first block frees exactly one selected slot"
    );
    assert_eq!(
        engine.scheduler.under_cap_ticks_for_test(),
        1,
        "only the ordinary tick consumes an H1 under-cap tick"
    );
    assert_eq!(
        engine.discovery_held_high_water_for_test(),
        4096,
        "one full allowance is the most the Engine ever holds"
    );
}

/// H5 storage, blocked is not empty: a frame stopped by the shared allowance
/// reports capacity-blocked even with records or malformed items still
/// queued, and reports unblocked only after an observed empty read.
#[test]
fn discovery_frame_reports_capacity_blocked_not_empty() {
    // Full Engine, ten fresh records waiting: nothing is pulled and the
    // frame reports blocked, never empty.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine
        .intake.pending_discovery_records
        .extend((0..4096u32).map(|offset| QueuedDiscoveryRecord {
            record: exec_record_for(1_000_000 + offset),
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }));
    let mut session =
        ScriptedSession::with_records((0..10u32).map(exec_record_for).collect::<Vec<_>>(), 0);
    let (records, malformed, blocked) = engine.collect_frame_discovery(&mut session).unwrap();
    assert!(records.is_empty() && malformed == 0 && blocked);
    assert_eq!(session.dequeues.len(), 10, "a blocked frame pulls nothing");
    // Empty Engine, empty session: the observed empty read is genuine.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::with_records([], 0);
    let (records, malformed, blocked) = engine.collect_frame_discovery(&mut session).unwrap();
    assert!(records.is_empty() && malformed == 0 && !blocked);
    // Ninety-six missing to a full allowance with exactly ninety-six
    // waiting: the frame pulls them all but cannot claim empty, because it
    // stopped at the allowance without observing the empty read.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine
        .intake.pending_discovery_records
        .extend((0..4000u32).map(|offset| QueuedDiscoveryRecord {
            record: exec_record_for(1_000_000 + offset),
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }));
    let mut session =
        ScriptedSession::with_records((0..96u32).map(exec_record_for).collect::<Vec<_>>(), 0);
    let (records, malformed, blocked) = engine.collect_frame_discovery(&mut session).unwrap();
    assert_eq!(records.len(), 96);
    assert_eq!(malformed, 0);
    assert!(
        blocked,
        "stopping at the allowance proves nothing about empty"
    );
    assert!(session.dequeues.is_empty());
    // Room to spare with one hundred waiting: the frame drains the queue
    // and the observed empty read clears the flag.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session =
        ScriptedSession::with_records((0..100u32).map(exec_record_for).collect::<Vec<_>>(), 0);
    let (records, malformed, blocked) = engine.collect_frame_discovery(&mut session).unwrap();
    assert_eq!(records.len(), 100);
    assert_eq!(malformed, 0);
    assert!(!blocked);
    assert!(session.dequeues.is_empty());
    // Malformed items count as transport evidence, never as held records.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend([
        Ok(Some(crate::events::DiscoveryItem::Malformed)),
        Ok(Some(crate::events::DiscoveryItem::Malformed)),
        Ok(Some(crate::events::DiscoveryItem::Malformed)),
        Ok(None),
    ]);
    let (records, malformed, blocked) = engine.collect_frame_discovery(&mut session).unwrap();
    assert!(records.is_empty() && !blocked);
    assert_eq!(malformed, 3);
}

/// H5 storage, terminal liveness: a bounded frame never strands terminal
/// completion. A pending journal with its persisted retirement intent is not
/// idle, so the shallow frame still runs the full pass and the continuation
/// observes the empty ring directly.
#[test]
fn discovery_terminal_progress_survives_bounded_frames() {
    let (_fixture, mut engine, armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let view = engine.view_table.views[0].id();
    engine
        .begin_terminal_drain(armed, Vec::new(), || {
            Err::<(), _>(anyhow::anyhow!("deferred"))
        })
        .unwrap()
        .unwrap_err();
    engine.queue_retirement(
        view,
        RetirementCause::ExecRefresh,
        &mut PendingViewRetirements::new(),
    );
    assert!(
        !engine.discovery_shallow_idle(),
        "a pending journal with its intent is not idle"
    );
    session.dequeues = [].into();
    engine
        .drain_discovery_shallow_from(&mut session, false)
        .expect("the shallow frame still runs the full pass");
    assert!(
        engine.terminal.terminal_journal.is_none(),
        "the continuation observes the empty ring and resolves"
    );
    assert!(engine.terminal_batch_for_test().is_none());
}

/// H5 storage, terminal N+1: quiescence staging that hits the shared
/// allowance with records still unread publishes explicit unfinished work
/// and fails the strict lossless verdict.
#[test]
fn quiesced_discovery_overflow_publishes_unfinished_terminal_work() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    assert_eq!(engine.intake.discovery_truncated, 0);
    engine.note_quiesced_discovery_overflow();
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "unfinished terminal work fails strict lossless"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "terminal discovery quiescence"
                && skip.reason.contains("at least one record still unread")),
        "the overflow publishes explicit unfinished evidence: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A terminal discovery drain that fails at any stop files
/// the same unfinished-work shape: the seal proceeds from partial
/// state with a named gap instead of suppressing the report.
#[test]
fn terminal_discovery_failure_publishes_unfinished_terminal_work() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    assert_eq!(engine.intake.discovery_truncated, 0);
    engine.note_terminal_discovery_failure();
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "unfinished terminal work fails strict lossless"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "terminal discovery drain"
                && skip
                    .reason
                    .contains("terminal discovery batch could not be published")),
        "the failure publishes explicit unfinished evidence: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A terminal events drain that failed at any stop files unfinished
/// work as a live loss: the named gap is published, causal timing is
/// invalidated (no causal claim spans the failure), and the seal
/// proceeds from partial state.
#[test]
fn terminal_events_drain_failure_files_live_loss_without_causal_timing() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let timing = timing_key(0);
    engine.timings.observe(&timing, 10);
    engine.timings.complete(&timing, 20);
    assert_eq!(engine.timings.gap_ns(&timing), Some(10));
    engine.note_terminal_events_drain_failure();
    let gaps: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "terminal events drain")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the failure publishes its named gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        gaps[0].reason,
        "the terminal events drain failed; the report holds what was captured up to the failure"
    );
    assert_eq!(
        engine.timings.gap_ns(&timing),
        None,
        "a failed terminal drain invalidates causal timing"
    );
}

/// A terminal original-root tail drain that failed at any stop files
/// unfinished work as a live loss: the named gap is published, causal
/// timing is invalidated, and the seal proceeds with no completed tail.
#[test]
fn terminal_original_root_drain_failure_files_live_loss_without_causal_timing() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let timing = timing_key(0);
    engine.timings.observe(&timing, 10);
    engine.timings.complete(&timing, 20);
    assert_eq!(engine.timings.gap_ns(&timing), Some(10));
    engine.note_terminal_original_root_drain_failure();
    let gaps: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "terminal original-root drain")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the failure publishes its named gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        gaps[0].reason,
        "the terminal original-root tail drain failed; the report holds what was captured up to the failure"
    );
    assert_eq!(
        engine.timings.gap_ns(&timing),
        None,
        "a failed root tail drain invalidates causal timing"
    );
}

/// An unusable capture stdout the run degraded around files a
/// transport-only gap: the named gap is published, but no observation
/// is lost, so causal timing stands.
#[test]
fn stdout_unavailable_files_partial_gap_with_causal_timing_intact() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let timing = timing_key(0);
    engine.timings.observe(&timing, 10);
    engine.timings.complete(&timing, 20);
    assert_eq!(engine.timings.gap_ns(&timing), Some(10));
    engine.note_stdout_unavailable();
    let gaps: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "capture stdout")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the degradation publishes its named gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        gaps[0].reason,
        "capture stdout was unusable; the run continued without it and the report holds what the other transports published"
    );
    assert_eq!(
        engine.timings.gap_ns(&timing),
        Some(10),
        "a transport-only gap leaves causal timing standing"
    );
}

/// A terminal provider-identity revalidation whose `fstat` itself
/// failed latches fail closed: the provider counts as changed (the
/// report must not read clean on unproven identity), the named gap is
/// published, and a second failure files no duplicate gap. The
/// revalidation is unfinished work, not lost observation, so causal
/// timing stands.
#[test]
fn terminal_identity_check_failed_latches_provider_changed_with_one_gap() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let timing = timing_key(0);
    engine.timings.observe(&timing, 10);
    engine.timings.complete(&timing, 20);
    assert_eq!(engine.timings.gap_ns(&timing), Some(10));
    assert!(
        !engine.pinned().provider_changed(),
        "identity starts unproven-clean"
    );
    engine.note_terminal_identity_check_failed();
    assert!(
        engine.pinned().provider_changed(),
        "a failed revalidation latches the provider as changed"
    );
    engine.note_terminal_identity_check_failed();
    let gaps: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "provider identity revalidation")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "a repeated failure files no duplicate gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        gaps[0].reason,
        "the terminal held-fd identity check failed; the provider is treated as changed"
    );
    assert_eq!(
        engine.timings.gap_ns(&timing),
        Some(10),
        "an unfinished revalidation leaves causal timing standing"
    );
}
