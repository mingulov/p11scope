
/// A capture loop that failed before its stop still seals its report:
/// the failure is a named live loss, never a silent clean window.
#[test]
fn capture_loop_failure_names_its_gap() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine.note_capture_loop_failure();
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "capture loop"
                && skip.reason.contains("failed before the stop")),
        "the failure publishes a named gap: {:?}",
        engine.publish.counters.object_skips
    );
}

/// An owned startup step that failed after probes attached records the
/// seal's sentence verbatim under the failed step: the caller owns the
/// profile/trace wording, the engine only files it.
#[test]
fn handoff_failure_records_the_passed_sentence() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    engine.note_handoff_failure(
        "exec handoff",
        "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure",
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| skip.subject
            == "exec handoff"
            && skip.reason
                == "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure"),
        "the failure publishes the seal's sentence verbatim: {:?}",
        engine.publish.counters.object_skips
    );
}

/// H5 combined-cap scenario: 4,096 live credits divided among the session
/// FIFO (1,500 staged), engine pending (2,000 deferred), an active batch
/// tail (500 pulled) and a nested collection (96), with the 4,097th raw
/// read refused and every owner settled through production backlog
/// service. `precharge` seeds the capture budget so the caller probes
/// exact work charges; every other assertion lives here. Renewals cycle
/// 200 pids, staying under the request map so no pressure episode can
/// start: this is pure storage accounting.
fn combined_cap_scenario(precharge: u64) -> (Engine, tempfile::TempDir) {
    const SCRIPTED: usize = 6_000;
    const STAGED: usize = 1_500;
    const PENDING: usize = 2_000;
    const TAIL: usize = 500;
    const NESTED: usize = 96;
    const ACQUIRED: usize = STAGED + PENDING + TAIL + NESTED;
    assert_eq!(ACQUIRED, DISCOVERY_HELD_CAP);

    let (mut engine, dir) = engine_over_cgroup_naming(&[]);
    assert!(engine.budget.charge(precharge));
    let script = |base: u32| {
        (0..base).map(|index| {
            let mut record = exec_record_for(FAKE_PID_FLOOR + index % 200);
            record.hook_ts_ns = u64::MAX;
            Ok(Some(crate::events::DiscoveryItem::Record(record)))
        })
    };
    let mut session = ScriptedSession::default();
    // Test-side peak over every owned location, engine and local alike.
    let mut peak = 0usize;
    let mut note_peak = |engine: &Engine, session: &ScriptedSession, local: usize| {
        peak = peak.max(
            session
                .staged_discovery_len()
                .saturating_add(engine.intake.pending_discovery_records.len())
                .saturating_add(engine.terminal.terminal_batch.as_ref().map_or(0, TerminalBatch::len))
                .saturating_add(local),
        );
    };

    // Pending first: an exhausted frame defers exactly its 2,000-record
    // script into the pending queue, charged once at its entry boundary.
    session.dequeues.extend(script(PENDING as u32));
    engine.frame.frame_work_budget_ns = 0;
    engine.drain_discovery_from(&mut session).unwrap();
    engine.frame.frame_work_budget_ns = u64::MAX;
    assert_eq!(engine.intake.pending_discovery_records.len(), PENDING);
    assert!(
        session.dequeues.is_empty(),
        "the deferring pull consumed its script"
    );
    note_peak(&engine, &session, 0);

    // Active tail: 500 fresh beside the 2,000 pending, through the
    // production budgeted collector. The tail pulls before staging so it
    // reads fresh ring records (the collector serves staged first).
    session.dequeues.extend(script(TAIL as u32));
    let budget = Cell::new(engine.shared_allowance_remaining(&session, 0));
    assert_eq!(budget.get(), DISCOVERY_HELD_CAP - PENDING);
    let (tail, tail_malformed, tail_empty) =
        Engine::collect_discovery_records_budgeted(&mut session, &budget, TAIL).unwrap();
    assert_eq!((tail.len(), tail_malformed, tail_empty), (TAIL, 0, false));
    assert_eq!(budget.get(), DISCOVERY_HELD_CAP - PENDING - TAIL);
    assert!(session.dequeues.is_empty());
    note_peak(&engine, &session, tail.len());

    // Staged: 1,500 more off the ring into the session FIFO, uncharged
    // until an apply accounts them.
    session.dequeues.extend(script(STAGED as u32));
    let staged = session
        .stage_discovery(STAGED, engine.discovery_held_len())
        .unwrap();
    assert_eq!((staged.staged, staged.capacity_blocked), (STAGED, false));
    assert_eq!(session.staged_discovery_len(), STAGED);
    assert!(session.dequeues.is_empty());
    note_peak(&engine, &session, tail.len());
    session
        .dequeues
        .extend(script((SCRIPTED - STAGED - PENDING - TAIL) as u32));

    // Staged transfers move permits without reserving: all 1,500 shift to
    // a local with a zero budget while the total stays 4,000.
    let xfer_budget = Cell::new(0);
    let (xfer, xfer_malformed, xfer_empty) =
        Engine::collect_discovery_records_budgeted(&mut session, &xfer_budget, STAGED + TAIL)
            .unwrap();
    assert_eq!((xfer.len(), xfer_malformed, xfer_empty), (STAGED, 0, false));
    assert_eq!(session.staged_discovery_len(), 0);
    note_peak(&engine, &session, tail.len() + xfer.len());

    // Nested collection at the boundary: 96 fresh complete exactly 4,096.
    // The queue is not observed empty, so the typed outcome is
    // capacity-blocked — never empty — with the exact 96-prefix.
    let nested_budget =
        Cell::new(engine.shared_allowance_remaining(&session, tail.len() + xfer.len()));
    assert_eq!(nested_budget.get(), NESTED);
    let deque_before = session.dequeues.len();
    let nested_error = Engine::nested_pull_capped(&mut session, &nested_budget)
        .err()
        .expect("expected typed failure");
    let nested = nested_error.downcast::<IncompleteTerminalDrain>().unwrap();
    assert!(nested.capacity_blocked && !nested.backlog);
    assert_eq!((nested.records.len(), nested.malformed), (NESTED, 0));
    assert_eq!(session.dequeues.len(), deque_before - NESTED);
    let total =
        engine.intake.pending_discovery_records.len() + tail.len() + xfer.len() + nested.records.len();
    assert_eq!(
        total, DISCOVERY_HELD_CAP,
        "the division reaches exactly 4,096"
    );
    note_peak(
        &engine,
        &session,
        tail.len() + xfer.len() + nested.records.len(),
    );

    // The 4,097th raw read is refused without touching the ring: spare
    // records wait and the typed outcome carries an empty prefix.
    assert!(!session.dequeues.is_empty(), "spare ring records wait");
    let spare_before = session.dequeues.len();
    let blocked = Engine::nested_pull_capped(&mut session, &Cell::new(0))
        .err()
        .expect("expected typed failure");
    let blocked = blocked.downcast::<IncompleteTerminalDrain>().unwrap();
    assert!(blocked.capacity_blocked && !blocked.backlog);
    assert!(blocked.records.is_empty() && blocked.malformed == 0);
    assert_eq!(
        session.dequeues.len(),
        spare_before,
        "a blocked pull never dequeues"
    );
    let (stopped, stopped_malformed, stopped_empty) =
        Engine::collect_discovery_records_budgeted(&mut session, &Cell::new(0), 256).unwrap();
    assert!(
        stopped.is_empty() && stopped_malformed == 0 && !stopped_empty,
        "an allowance stop is never an empty observation"
    );

    // Settle through production backlog service: stash the never-acquired
    // spare aside, refeed the retained locals in order, stage them, and
    // drain pending first, then staged, one bounded quantum per pass.
    let spare = std::mem::take(&mut session.dequeues);
    assert_eq!(
        spare.len(),
        SCRIPTED - ACQUIRED,
        "spare reconciles the script"
    );
    let refeed: Vec<DiscoveryRecord> = xfer.into_iter().chain(tail).chain(nested.records).collect();
    assert_eq!(refeed.len(), STAGED + TAIL + NESTED);
    session.dequeues.extend(
        refeed
            .into_iter()
            .map(|record| Ok(Some(crate::events::DiscoveryItem::Record(record)))),
    );
    let staged = session
        .stage_discovery(STAGED + TAIL + NESTED, engine.discovery_held_len())
        .unwrap();
    assert_eq!(session.staged_discovery_len(), STAGED + TAIL + NESTED);
    assert!(!staged.capacity_blocked);
    let mut passes = 0u32;
    while engine.discovery_backlog_pending(session.staged_discovery_len()) {
        let outcome = engine.service_backlog_quantum(&mut session).unwrap();
        assert!(outcome.progressed, "settle pass {} moves work", passes + 1);
        passes += 1;
        assert!(passes < 100, "settle finishes in bounded passes");
        note_peak(&engine, &session, 0);
    }
    // Pending drains first in whole quanta, then staged: 8 + 9 passes.
    let quanta = |items: usize| items.div_ceil(LIVE_DISCOVERY_DRAIN_QUANTUM);
    assert_eq!(
        passes,
        (quanta(PENDING) + quanta(STAGED + TAIL + NESTED)) as u32,
        "one 256-item quantum per settle pass"
    );
    let quiet = engine.service_backlog_quantum(&mut session).unwrap();
    assert_eq!(
        (quiet.changed, quiet.progressed, quiet.pending),
        (false, false, false)
    );

    // Exact FIFO once: every acquired record renewed exactly once, and the
    // per-pid last renewals keep ring order.
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        ACQUIRED as u64,
        "4,096 renewals consumed exactly 4,096 serials"
    );
    assert_eq!(engine.refresh_queue.len(), 200);
    // Dispatch order is the layout order: pending's 2,000 in script order,
    // then the restaged block (xfer 1,500, tail 500, nested 96), each
    // in its own script order. Every script round-robins the same 200
    // pids, so rebuild that exact sequence and read last occurrences.
    let dispatch_order: Vec<u32> = (0..PENDING)
        .chain(0..STAGED)
        .chain(0..TAIL)
        .chain(0..NESTED)
        .map(|index| FAKE_PID_FLOOR + (index % 200) as u32)
        .collect();
    assert_eq!(dispatch_order.len(), ACQUIRED);
    let mut lasts: Vec<(usize, u32)> = (0..200u32)
        .map(|pid| {
            let last = dispatch_order
                .iter()
                .rposition(|owner| *owner == FAKE_PID_FLOOR + pid)
                .unwrap();
            (last, FAKE_PID_FLOOR + pid)
        })
        .collect();
    lasts.sort();
    let mut previous = 0u64;
    for (_, pid) in lasts {
        let serial = engine.refresh_queue[&pid].serial;
        assert!(serial > previous, "last renewals keep ring order");
        previous = serial;
    }

    // Zero credits everywhere, nothing lost, peak exact.
    assert_eq!(session.staged_discovery_len(), 0);
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(
        session.dequeues.is_empty(),
        "the restaged ring fully drained"
    );
    assert_eq!(engine.discovery_held_len(), 0);
    assert_eq!(engine.intake.discovery_truncated, 0);
    assert_eq!(
        peak, DISCOVERY_HELD_CAP,
        "peak reaches exactly 4,096, never past it"
    );
    assert!(
        engine.discovery_held_high_water_for_test() <= DISCOVERY_HELD_CAP,
        "engine high-water stays within the allowance"
    );
    (engine, dir)
}

/// H5 storage: one 4,096-item owner across session FIFO, engine pending,
/// an active batch tail and a nested collection. The division reaches
/// exactly 4,096 and the 4,097th raw read is refused without touching
/// the ring; moves and replays allocate no new credit; settle proves
/// exact FIFO once, exact work charges and zero credits. Repeated around
/// the 4,095/4,096 boundary with malformed and error-prefix ownership.
/// Work charges are observed exactly through the ceiling itself (the
/// budget has no unit accessor).
#[test]
fn discovery_backlog_combined_cap_survives_nested_collection() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    const ACQUIRED: u64 = DISCOVERY_HELD_CAP as u64;

    // Exact charges: 4,096 acquisitions consume exactly 4,096 units —
    // replays, transfers and the nested prefix never recharge.
    let (mut engine, _dir) = combined_cap_scenario(WORK_CEILING - ACQUIRED);
    assert!(
        !engine.budget.charge(1),
        "4,096 acquisitions consumed the last 4,096 work units"
    );
    let (mut twin, _twin_dir) = combined_cap_scenario(WORK_CEILING - ACQUIRED - 1);
    assert!(
        twin.budget.charge(1),
        "exactly one unit per acquisition, none for replay"
    );
    assert!(!twin.budget.charge(1));

    // The 4,095 boundary admits exactly one fresh unit, then refuses.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend((0..2_000).map(|index| {
        let mut record = exec_record_for(FAKE_PID_FLOOR + index % 200);
        record.hook_ts_ns = u64::MAX;
        Ok(Some(crate::events::DiscoveryItem::Record(record)))
    }));
    engine.frame.frame_work_budget_ns = 0;
    engine.drain_discovery_from(&mut session).unwrap();
    engine.frame.frame_work_budget_ns = u64::MAX;
    session.dequeues.extend((0..595).map(|index| {
        let mut record = exec_record_for(FAKE_PID_FLOOR + index % 200);
        record.hook_ts_ns = u64::MAX;
        Ok(Some(crate::events::DiscoveryItem::Record(record)))
    }));
    let budget = Cell::new(engine.shared_allowance_remaining(&session, 0));
    let (tail, _, _) =
        Engine::collect_discovery_records_budgeted(&mut session, &budget, 595).unwrap();
    assert_eq!(tail.len(), 595, "the tail reads fresh before staging");
    session.dequeues.extend((0..1_500).map(|index| {
        let mut record = exec_record_for(FAKE_PID_FLOOR + index % 200);
        record.hook_ts_ns = u64::MAX;
        Ok(Some(crate::events::DiscoveryItem::Record(record)))
    }));
    session
        .stage_discovery(1_500, engine.discovery_held_len())
        .unwrap();
    session.dequeues.extend((0..1_000).map(|index| {
        let mut record = exec_record_for(FAKE_PID_FLOOR + index % 200);
        record.hook_ts_ns = u64::MAX;
        Ok(Some(crate::events::DiscoveryItem::Record(record)))
    }));
    let (xfer, _, _) =
        Engine::collect_discovery_records_budgeted(&mut session, &Cell::new(0), 2_000).unwrap();
    assert_eq!(xfer.len(), 1_500, "staged transfers move at zero budget");
    assert_eq!(session.staged_discovery_len(), 0);
    // Held: 2,000 pending + 595 tail + 1,500 transferred = 4,095.
    let one = Cell::new(engine.shared_allowance_remaining(&session, tail.len() + xfer.len()));
    assert_eq!(one.get(), 1);
    let deque_before = session.dequeues.len();
    let admitted = Engine::nested_pull_capped(&mut session, &one)
        .err()
        .expect("expected typed failure");
    let admitted = admitted.downcast::<IncompleteTerminalDrain>().unwrap();
    assert_eq!(admitted.records.len(), 1, "4,095 admits exactly one unit");
    assert_eq!(session.dequeues.len(), deque_before - 1);
    let refused = Engine::nested_pull_capped(&mut session, &Cell::new(0))
        .err()
        .expect("expected typed failure");
    let refused = refused.downcast::<IncompleteTerminalDrain>().unwrap();
    assert!(refused.capacity_blocked && refused.records.is_empty());
    assert_eq!(
        session.dequeues.len(),
        deque_before - 1,
        "4,096 admits zero"
    );
    drop(tail);
    drop(xfer);

    // Malformed items hold credits like records: they consume budget and
    // quantum units, including the last unit at the boundary.
    let (engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend((0..200).map(|index| {
        Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
            FAKE_PID_FLOOR + index,
        ))))
    }));
    session.dequeues.extend(malformed_dequeues(100));
    session.dequeues.extend((0..200).map(|index| {
        Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
            5_100_000 + index,
        ))))
    }));
    let budget = Cell::new(engine.shared_allowance_remaining(&session, 0));
    let (first, first_malformed, _) =
        Engine::collect_discovery_records_budgeted(&mut session, &budget, 256).unwrap();
    assert_eq!((first.len(), first_malformed), (200, 56));
    assert_eq!(budget.get(), DISCOVERY_HELD_CAP - 256);
    let (second, second_malformed, second_empty) =
        Engine::collect_discovery_records_budgeted(&mut session, &budget, 256).unwrap();
    assert_eq!(
        (second.len(), second_malformed, second_empty),
        (200, 44, true)
    );
    assert_eq!(budget.get(), DISCOVERY_HELD_CAP - 500);
    let last_unit = Cell::new(1);
    let mut session = ScriptedSession::default();
    session.dequeues.extend(malformed_dequeues(1));
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(
            exec_record_for(5_200_000),
        ))));
    let (records, malformed, empty) =
        Engine::collect_discovery_records_budgeted(&mut session, &last_unit, 256).unwrap();
    assert!(
        records.is_empty() && malformed == 1 && !empty,
        "malformed consumes the last unit without observing empty"
    );
    assert_eq!(last_unit.get(), 0);
    assert_eq!(session.dequeues.len(), 1, "the record behind stays unread");
    drop(engine);

    // An error prefix travels with its failure: the exact records and
    // malformed counts are preserved, the rest stays unread, and the
    // nested collector propagates the same typed error.
    let (engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend((0..100).map(|index| {
        Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
            FAKE_PID_FLOOR + index,
        ))))
    }));
    session.dequeues.extend(malformed_dequeues(7));
    session
        .dequeues
        .push_back(Err(anyhow::anyhow!("ring read failed")));
    session.dequeues.extend((0..50).map(|index| {
        Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
            5_100_000 + index,
        ))))
    }));
    let failed_budget = Cell::new(engine.shared_allowance_remaining(&session, 0));
    let failed = Engine::collect_discovery_records_budgeted(&mut session, &failed_budget, 256)
        .err()
        .expect("expected typed failure");
    let failed = failed.downcast::<IncompleteTerminalDrain>().unwrap();
    assert_eq!((failed.records.len(), failed.malformed), (100, 7));
    assert!(!failed.backlog && !failed.capacity_blocked);
    assert_eq!(
        session.dequeues.len(),
        50,
        "the failure keeps its exact prefix"
    );
    let mut session = ScriptedSession::default();
    session.dequeues.extend((0..10).map(|index| {
        Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
            FAKE_PID_FLOOR + index,
        ))))
    }));
    session
        .dequeues
        .push_back(Err(anyhow::anyhow!("ring read failed")));
    let nested_failed = Engine::nested_pull_capped(&mut session, &Cell::new(4_096))
        .err()
        .expect("expected typed failure");
    let nested_failed = nested_failed.downcast::<IncompleteTerminalDrain>().unwrap();
    assert_eq!(nested_failed.records.len(), 10);
    drop(engine);

    // Pulls and collects alone charge nothing: only an apply accounts.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    assert!(
        engine.budget.charge(WORK_CEILING),
        "a collection-only engine spent no work units"
    );
}

/// H5 storage: capacity-blocked is never terminal empty. Full shared
/// occupancy with an unread suffix notes explicit unfinished backlog and
/// returns without settling: no empty observation, no terminal batch
/// completion, no final-drain settle claim, no serial completion, and the
/// unread suffix is never touched. Twin: exactly 4,096 acquired items
/// with an independently empty transport drain to completion with no
/// failure and no 4,097th allocation. (Q-position and BUSY-head
/// transport semantics stay covered by the events-level controls; the
/// Q-bounded engine drain needs a real session ring.)
#[test]
fn discovery_capacity_block_is_not_terminal_empty() {
    // Blocked: 4,096 deferred records fill the allowance while 500 spare
    // ring records wait unread.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session
        .dequeues
        .extend((0..DISCOVERY_HELD_CAP).map(|index| {
            let mut record = exec_record_for(FAKE_PID_FLOOR + (index % 200) as u32);
            record.hook_ts_ns = u64::MAX;
            Ok(Some(crate::events::DiscoveryItem::Record(record)))
        }));
    engine.frame.frame_work_budget_ns = 0;
    engine.drain_discovery_from(&mut session).unwrap();
    engine.frame.frame_work_budget_ns = u64::MAX;
    assert_eq!(engine.intake.pending_discovery_records.len(), DISCOVERY_HELD_CAP);
    session.dequeues.extend((0..500).map(|index| {
        let mut record = exec_record_for(6_000_000 + index);
        record.hook_ts_ns = u64::MAX;
        Ok(Some(crate::events::DiscoveryItem::Record(record)))
    }));
    let changed = engine.drain_discovery_terminal_from(&mut session).unwrap();
    assert!(!changed, "a blocked drain applies nothing");
    assert_eq!(
        engine.terminal_capacity_backlog_for_test(),
        1,
        "the stuck state records explicit unfinished backlog"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 1,
        "unfinished terminal work fails strict lossless"
    );
    assert_eq!(
        session.dequeues.len(),
        500,
        "the unread suffix is never touched: no 4,097th read"
    );
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        DISCOVERY_HELD_CAP,
        "the held prefix stays queued and unsettled"
    );
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        0,
        "no serial completion"
    );
    assert!(engine.refresh_queue.is_empty());
    assert!(
        engine.terminal_batch_for_test().is_none(),
        "no terminal batch completes from a capacity stop"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "terminal discovery drain"
                && skip.reason.contains("never observed empty")),
        "the stop publishes never-empty evidence: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.reason != UNFINISHED_DEFERRAL_LOSS),
        "no final-drain settle claim on a blocked drain: {:?}",
        engine.publish.counters.object_skips
    );

    // Twin: exactly 4,096 scripted records and an independently empty
    // transport drain to completion with no failure.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session
        .dequeues
        .extend((0..DISCOVERY_HELD_CAP).map(|index| {
            let mut record = exec_record_for(FAKE_PID_FLOOR + (index % 200) as u32);
            record.hook_ts_ns = u64::MAX;
            Ok(Some(crate::events::DiscoveryItem::Record(record)))
        }));
    engine.drain_discovery_terminal_from(&mut session).unwrap();
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert!(session.dequeues.is_empty(), "the ring drained exactly");
    assert_eq!(
        engine.refresh_queue.last_serial_for_test(),
        DISCOVERY_HELD_CAP as u64,
        "every acquired record dispatched exactly once"
    );
    assert_eq!(engine.terminal_capacity_backlog_for_test(), 0);
    assert_eq!(engine.intake.discovery_truncated, 0);
    assert!(
        engine.terminal_batch_for_test().is_none(),
        "completion needs no terminal batch here"
    );
}

/// One retained live view for `pid` plus one attached loader context,
/// without queueing any retirement: the state an all-blocked or terminal
/// test starts from. Unlike `Engine::retiring_loader_context`, ordinary
/// passes never retire this view behind the test.
fn attach_live_loader_context(engine: &mut Engine, pid: u32) -> (ProcessViewId, LoaderContextId) {
    use scopekit_elf::SymbolFact;

    let id = ProcessViewId::for_test(engine.view_table.ids.next());
    let view = ProcessView::open(id, pid).expect("a live process view");
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(engine.view_table.ids.next() + 1);
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: id,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("a preflighted loader context");
    let context = engine
        .loader_registry
        .prepare(prepared)
        .expect("a prepared loader context");
    engine
        .loader_registry
        .mark_attached(context)
        .expect("an attached loader context");
    (id, context)
}

/// H5 storage: an authority batch that needs N+1 before settlement fails
/// bounded and stays visible. At full occupancy the terminal drain notes
/// unfinished backlog and returns without dispatching or settling: the
/// batch stays incomplete with its exact moved prefix (no second copy),
/// the journal stays pending, the unread suffix is untouched, and the
/// strict verdict fails. A counter-snapshot failure retains the same
/// batch for exactly the existing one retry without double charge; the
/// second failure cleans without replay, and later cleanup cannot erase
/// the sticky evidence. No credits, loader links or contexts leak.
#[test]
fn discovery_terminal_capacity_failure_is_visible_and_finite() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    let pid = std::process::id();

    // N+1 at full occupancy: a 256-record authority prefix plus 3,840
    // deferred records fill the allowance while spare ring records wait.
    // The context attaches live (no retirement intent), so the deferring
    // drain cannot retire it behind the test.
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    assert!(
        engine
            .budget
            .charge(WORK_CEILING - DISCOVERY_HELD_CAP as u64)
    );
    let (_view, owner) = attach_live_loader_context(&mut engine, pid);
    let mut session = ScriptedSession::default();
    session.dequeues.extend((0..3_840).map(|index| {
        let mut record = exec_record_for(FAKE_PID_FLOOR + (index % 200) as u32);
        record.hook_ts_ns = u64::MAX;
        Ok(Some(crate::events::DiscoveryItem::Record(record)))
    }));
    engine.frame.frame_work_budget_ns = 0;
    engine.drain_discovery_from(&mut session).unwrap();
    engine.frame.frame_work_budget_ns = u64::MAX;
    assert_eq!(engine.intake.pending_discovery_records.len(), 3_840);
    assert_eq!(
        engine.loader_registry.ids_for_view(engine.view_table.views[0].id()),
        [owner],
        "the deferring drain retires nothing unasked"
    );
    engine
        .begin_terminal_drain(owner, Vec::new(), || Ok::<(), anyhow::Error>(()))
        .unwrap()
        .unwrap();
    assert_eq!(
        engine.terminal_journal_for_test(),
        Some((owner, false, false))
    );
    session.dequeues.extend((0..1_000).map(|_| {
        Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(owner, pid),
        )))
    }));
    // Honest seeding: only the 256 remaining units are pullable, and the
    // queue behind them is not observed empty — a capacity stop.
    let nested_budget = Cell::new(engine.shared_allowance_remaining(&session, 0));
    assert_eq!(nested_budget.get(), 256);
    let mut nested =
        |session: &mut dyn EngineSession| Engine::nested_pull_capped(session, &nested_budget);
    let incomplete = engine
        .collect_terminal_batch(&mut session, &mut nested)
        .unwrap()
        .expect_err("the N+1 prefix stays incomplete");
    let incomplete = incomplete.downcast::<IncompleteTerminalDrain>().unwrap();
    assert!(incomplete.capacity_blocked && !incomplete.backlog);
    assert!(
        incomplete.records.is_empty(),
        "the prefix moved to the batch exactly once"
    );
    assert_eq!(incomplete.moved_to_batch, 256);
    let batch = engine.terminal_batch_for_test().expect("batch retained");
    assert_eq!((batch.record_count(), batch.complete()), (256, false));
    assert_eq!(
        engine.terminal_journal_for_test(),
        Some((owner, false, false)),
        "the journal still owes the retry"
    );
    assert_eq!(engine.discovery_held_len(), DISCOVERY_HELD_CAP);
    let spare_before = session.dequeues.len();
    assert_eq!(spare_before, 744, "256 of 1,000 loader records pulled");
    let changed = engine.drain_discovery_terminal_from(&mut session).unwrap();
    assert!(!changed, "the stuck drain applies nothing");
    assert_eq!(engine.terminal_capacity_backlog_for_test(), 1);
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert_eq!(
        session.dequeues.len(),
        spare_before,
        "the unread suffix is never touched"
    );
    assert_eq!(engine.dispatched_loader_records(), 0, "no accepted replay");
    assert_eq!(engine.refresh_queue.last_serial_for_test(), 0);
    let batch = engine.terminal_batch_for_test().expect("batch still held");
    assert_eq!((batch.record_count(), batch.complete()), (256, false));
    assert_eq!(
        engine.terminal_journal_for_test(),
        Some((owner, false, false))
    );
    assert!(
        !engine.budget.charge(1),
        "3,840 deferred plus 256 retained consumed exactly 4,096 units"
    );

    // Counter-snapshot failure: the same batch is retained for exactly one
    // retry without double charge, then cleaned without replay.
    let (mut engine, _dir) = Engine::retiring_loader_context(pid);
    assert!(engine.budget.charge(WORK_CEILING - 256));
    let mut session = ScriptedSession::default();
    let owner = engine.loader_registry.ids_for_view(engine.view_table.views[0].id())[0];
    let view = engine.view_table.views[0].id();
    engine
        .begin_terminal_drain(owner, Vec::new(), || Ok::<(), anyhow::Error>(()))
        .unwrap()
        .unwrap();
    session.dequeues.extend((0..300).map(|_| {
        Ok(Some(crate::events::DiscoveryItem::Record(
            loader_record_for(owner, pid),
        )))
    }));
    let nested_budget = Cell::new(300);
    let mut nested =
        |session: &mut dyn EngineSession| Engine::nested_pull_capped(session, &nested_budget);
    let incomplete = engine
        .collect_terminal_batch(&mut session, &mut nested)
        .unwrap()
        .expect_err("the quantum prefix stays incomplete");
    let incomplete = incomplete.downcast::<IncompleteTerminalDrain>().unwrap();
    assert!(incomplete.backlog && !incomplete.capacity_blocked);
    assert_eq!(incomplete.moved_to_batch, 256);
    let batch = engine.terminal_batch_for_test().expect("batch retained");
    assert_eq!((batch.record_count(), batch.complete()), (256, false));

    session.fail_counter_reads([true, true]);
    let mut nested =
        |session: &mut dyn EngineSession| Engine::nested_pull_capped(session, &Cell::new(0));
    engine
        .apply_discovery_batch_with(&mut session, Vec::new(), 0, false, true, &mut nested, None)
        .expect_err("the first predispatch failure errors");
    assert_eq!(
        engine.terminal_journal_for_test(),
        Some((owner, false, true)),
        "one retry is owed"
    );
    let batch = engine
        .terminal_batch_for_test()
        .expect("same batch retained");
    assert_eq!((batch.record_count(), batch.complete()), (256, false));
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("remains queued")),
        "the retry announces its retained batch: {:?}",
        engine.publish.counters.object_skips
    );
    engine
        .apply_discovery_batch_with(&mut session, Vec::new(), 0, false, true, &mut nested, None)
        .expect_err("the second predispatch failure errors");
    assert!(
        engine.terminal_batch_for_test().is_none(),
        "the exhausted retry cleans the batch without replay"
    );
    assert_eq!(
        engine.terminal_journal_for_test(),
        None,
        "the cleaned owner leaves no journal"
    );
    assert_eq!(engine.loader_context_state_for_test(owner), None);
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "no loader links leak"
    );
    assert_eq!(engine.dispatched_loader_records(), 0);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("cleaned without replay")),
        "the cleanup publishes its own loss: {:?}",
        engine.publish.counters.object_skips
    );
    let truncated_after_cleanup = engine.intake.discovery_truncated;
    assert!(
        !engine.budget.charge(1),
        "the retained 256 charged exactly once across the retry"
    );

    // Later cleanup cannot erase the failure: settling keeps every sticky
    // count and keeps every location empty.
    engine.settle_terminal_drain();
    assert_eq!(engine.intake.discovery_truncated, truncated_after_cleanup);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("cleaned without replay")),
        "settling keeps the cleanup loss: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(engine.discovery_held_len(), 0);
    assert_eq!(session.staged_discovery_len(), 0);
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert_eq!(engine.loader_context_state_for_test(owner), None);
}

fn continuity_route() -> (TabledSeedProvider, Engine, ScriptedSession) {
    let (fixture, engine, mut session) = exec_rearm_pid_route();
    let mut continuity = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
    continuity
        .attach(&engine.publish.plan.slots, &engine.publish.pinned)
        .unwrap();
    assert_eq!(continuity.identities().len(), engine.publish.plan.slots.len());
    session.pid_continuity = Some(std::cell::RefCell::new(continuity));
    (fixture, engine, session)
}

fn assert_proven_named_exit_has_no_new_physical_gap(queued_exit: bool) {
    let (mut fixture, mut engine, mut session) = continuity_route();
    let pid = engine.view_table.views[0].pid();
    let historical_slots = engine.publish.plan.slots.len();
    let historical_entries = engine.publish.plan.entries_seen;
    assert!(historical_slots > 0);
    assert_eq!(engine.publish.plan.active_slot_count(), historical_slots);
    assert_eq!(session.physical_gap_summary().episodes, 0);

    let mut leader: DiscoveryRecord = unsafe { std::mem::zeroed() };
    leader.kind = DISCOVERY_KIND_LEADER_EXIT;
    leader.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    leader.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    assert!(valid_discovery_record(&leader));
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert_eq!(
        engine.view_table.views[0].original_generation_state().unwrap(),
        crate::process::OriginalGenerationState::Exited,
        "the retained original group ended before the retirement"
    );

    let records = if queued_exit {
        session
            .pid_continuity
            .as_mut()
            .unwrap()
            .borrow_mut()
            .observe(leader);
        vec![leader]
    } else {
        Vec::new()
    };
    apply_ordinary_batch(&mut engine, &mut session, records).unwrap();
    assert!(engine.expected_target_exit());
    assert!(engine.view_table.views.is_empty());
    assert!(engine.retire.pending_retirements.is_empty());
    assert!(engine.retire.retirement_intents.is_empty());
    assert_eq!(engine.publish.plan.active_slot_count(), 0);
    assert_eq!(engine.publish.plan.slots.len(), historical_slots);
    assert_eq!(engine.publish.plan.entries_seen, historical_entries);
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .is_empty(),
        "static handles are eagerly retired after proved original-group exit"
    );
    assert_eq!(
        session.physical_gap_summary().episodes,
        0,
        "retiring a proved ended original group cannot open a new live coverage interval"
    );
    assert_physical_gap_public_categories(&engine, &[]);
}
