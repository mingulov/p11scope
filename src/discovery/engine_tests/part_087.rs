
/// H5 divert: a selected transaction whose retirement advances a pending
/// foreign terminal journal pulls fresh session records and stashes them
/// behind the parked prefix instead of dispatching them first. The
/// diverting selection cannot complete — its retirement stays incomplete
/// for the episode — so the episode rotates: a later opportunity frees
/// the slot from a stale entry while the diverted loader keeps its
/// terminal validation and still applies after the parked prefix.
#[test]
fn pressure_service_diverts_nested_terminal_pulls_behind_parked() {
    let (mut fixture, mut engine, armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = engine.view_table.views[0].pid();
    // A second live provider view with no loader contexts: the episode's
    // first selection. Its retirement advances the foreign journal below.
    let pid2 = fixture.spawn_peer();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), pid2).unwrap());
    engine.view_table.ids.set_next(2);
    // The foreign journal pends with an incomplete batch before the head
    // parks; the nested pull it triggers must divert, never dispatch.
    engine
        .begin_terminal_drain(armed, Vec::new(), || {
            Err::<(), _>(anyhow::anyhow!("deferred"))
        })
        .unwrap()
        .unwrap_err();
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    assert!(engine.request_refresh_consumed(pid2, Some(1_500)));
    for offset in 0..253u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert!(engine.request_refresh_consumed(FAKE_PID_FLOOR + 255, Some(3_000)));
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let pid_before = engine.refresh_queue[&pid].clone();
    let pid2_before = engine.refresh_queue[&pid2].clone();
    let terminal_loader = loader_record_for(armed, pid);
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(
        terminal_loader,
    )))]
    .into();
    let head_pid = 6_000_000u32;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(head_pid)
        .chain((0..253u32).map(|offset| FAKE_PID_FLOOR + offset))
        .map(refresh_exec)
        .collect();
    let parked_len = records.len();
    let mut collect = Engine::collect_discovery_records;
    // First opportunity: the live selection diverts the nested pull, stays
    // incomplete, and the episode re-parks for rotation.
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
    assert!(records.is_empty(), "the first opportunity parks everything");
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "the first opportunity runs one selected transaction"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the live selection rescans: a real attempt"
    );
    assert_eq!(engine.intake.discovery_truncated, 0, "rotation refuses nothing");
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "the head waits parked while rotation continues"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid2),
        Some(&pid2_before),
        "the diverted selection keeps its serial and age"
    );
    assert!(
        engine.refresh_queue.contains_key(&(FAKE_PID_FLOOR + 255)),
        "the stale entry waits for the next opportunity"
    );
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        parked_len + 1,
        "the parked prefix waits with the nested pull behind it"
    );
    assert_eq!(
        engine.intake.pending_discovery_records[0].record.pid_tgid >> 32,
        head_pid as u64,
        "the head still leads the parked prefix"
    );
    let diverted = engine.intake.pending_discovery_records.last().unwrap();
    assert_eq!(diverted.record.case_id, terminal_loader.case_id);
    assert_eq!(
        diverted.terminal_owner,
        Some(armed),
        "the diverted loader keeps its terminal validation"
    );
    assert!(
        engine.terminal.terminal_journal.is_some(),
        "the blocked terminal journal stays pending"
    );
    assert!(
        engine.loader_registry.is_tombstoned(armed),
        "the retiring context stays tombstoned, not removed"
    );
    // Second opportunity: the stale selection frees the slot and the whole
    // prefix — parked head first, diverted pull last — dispatches in order.
    // The test drives the re-parked prefix the way the batch route does. A
    // drain would snapshot the session's loader-hit counter; the direct
    // pass sets the same authority explicitly.
    engine.publish.counter_snapshot.loader_hits = 1;
    let mut records = std::mem::take(&mut engine.intake.pending_discovery_records);
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("the next opportunity continues the rotation");
    assert_eq!(
        engine.pressure.pressure_service_passes, 2,
        "rotation runs one transaction per opportunity"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 2,
        "the stale completion is the second real attempt"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "the parked head was serviced, not dropped"
    );
    assert!(
        engine.refresh_queue.contains_key(&head_pid),
        "the original head dispatched into the freed slot"
    );
    assert!(
        !engine.refresh_queue.contains_key(&(FAKE_PID_FLOOR + 255)),
        "the stale selection freed the slot"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid),
        Some(&pid_before),
        "the armed request was never selected"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid2),
        Some(&pid2_before),
        "the diverted selection keeps its serial and age"
    );
    assert!(
        engine.intake.pending_discovery_records.is_empty(),
        "the prefix and the diverted pull both dispatched"
    );
    assert_eq!(
        engine.loader.loader_records_accepted, 1,
        "the diverted terminal loader still applied"
    );
    engine
        .drain_discovery_from(&mut session)
        .expect("the next frame resolves the continued journal");
    assert!(
        engine.terminal.terminal_journal.is_none(),
        "the continued journal genuinely resolves"
    );
    assert!(
        engine.terminal_batch_for_test().is_none(),
        "the continued batch genuinely dispatches"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 0,
        "diverting never drops the pulled records"
    );
}

/// F1: a nested pull that carries the parked head's exit seeds the order
/// ledger before the head is refused. The head exec parks for pressure;
/// the eligible selection's service pass pulls the head's exit, diverts
/// it behind the parked prefix, and stays incomplete; the rotation then
/// rules every entry out (the rest are parked-protected) and the head is
/// refused in the same pass. The proving exit was already in hand, so
/// the refusal must file the R2 loss, never the unfinished row.
#[test]
fn pressure_diverted_exit_for_parked_head_files_the_refresh_loss() {
    let (mut fixture, mut engine, armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let proc_root = tempfile::tempdir().expect("hermetic proc root");
    engine.inputs.proc_root = proc_root.path().to_path_buf();
    let pid = engine.view_table.views[0].pid();
    let pid2 = fixture.spawn_peer();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), pid2).unwrap());
    engine.view_table.ids.set_next(2);
    engine
        .begin_terminal_drain(armed, Vec::new(), || {
            Err::<(), _>(anyhow::anyhow!("deferred"))
        })
        .unwrap()
        .unwrap_err();
    // The head: a live viewless pid (a reused pid's successor).
    let sleeper = spawn_execed_sleep();
    let head = sleeper.pid();
    // Full queue: pid (terminal-protected), pid2 (the eligible
    // selection), 254 parked-protected fakes. The fakes carry dead
    // owners (relief only evicts ownerless entries), and every
    // preloaded pid reads live, so relief finds no departed victim
    // for the head. (relieve_one reads real /proc, not the hermetic
    // root — a pre-existing test-only divergence; production agrees.)
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    assert!(engine.request_refresh_consumed(pid2, Some(1_500)));
    for offset in 0..254u32 {
        assert!(engine.request_refresh_consumed_for_view(
            FAKE_PID_FLOOR + offset,
            Some(2_000 + u64::from(offset)),
            ProcessViewId::for_test(1000 + offset),
        ));
        std::fs::create_dir(proc_root.path().join((FAKE_PID_FLOOR + offset).to_string())).unwrap();
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    for live in [pid, pid2, head] {
        std::fs::create_dir(proc_root.path().join(live.to_string())).unwrap();
    }
    let pid2_before = engine.refresh_queue[&pid2].clone();
    // The nested pull carries the head's exit at/after the head hook.
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(head) << 32;
    exit.hook_ts_ns = 3_000_000;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(exit)))].into();
    // The parked prefix: the head exec plus one suffix exec per
    // protected preload pid, so the rotation has exactly one
    // selectable entry (pid2) and exhausts in a single opportunity.
    let mut head_exec = exec_record_for(head);
    head_exec.hook_ts_ns = 2_000_000;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(head_exec)
        .chain((0..254u32).map(|offset| {
            let mut exec = exec_record_for(FAKE_PID_FLOOR + offset);
            exec.hook_ts_ns = u64::MAX;
            exec
        }))
        .map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        })
        .collect();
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
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "one opportunity runs one selected transaction"
    );
    assert_eq!(
        engine.pressure.pressure_attempts, 1,
        "the live selection rescans: a real attempt"
    );
    assert_eq!(
        engine.refresh_queue.get(&pid2),
        Some(&pid2_before),
        "the diverting selection keeps its serial and age"
    );
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "no slot freed: the rotation exhausted"
    );
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        1,
        "the diverted exit waits behind the dispatched prefix"
    );
    let diverted = &engine.intake.pending_discovery_records[0].record;
    assert_eq!(diverted.kind, DISCOVERY_KIND_LEADER_EXIT);
    assert_eq!((diverted.pid_tgid >> 32) as u32, head);
}

/// F1 healthy twin: a diverted exit BEFORE the head hook is stale (an
/// older generation died before the head's clock), so it proves nothing
/// and the exhausted-rotation refusal still defers.
#[test]
fn pressure_diverted_stale_exit_for_parked_head_still_defers_unfinished() {
    let (mut fixture, mut engine, armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let proc_root = tempfile::tempdir().expect("hermetic proc root");
    engine.inputs.proc_root = proc_root.path().to_path_buf();
    let pid = engine.view_table.views[0].pid();
    let pid2 = fixture.spawn_peer();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), pid2).unwrap());
    engine.view_table.ids.set_next(2);
    engine
        .begin_terminal_drain(armed, Vec::new(), || {
            Err::<(), _>(anyhow::anyhow!("deferred"))
        })
        .unwrap()
        .unwrap_err();
    let sleeper = spawn_execed_sleep();
    let head = sleeper.pid();
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    assert!(engine.request_refresh_consumed(pid2, Some(1_500)));
    for offset in 0..254u32 {
        assert!(engine.request_refresh_consumed_for_view(
            FAKE_PID_FLOOR + offset,
            Some(2_000 + u64::from(offset)),
            ProcessViewId::for_test(1000 + offset),
        ));
        std::fs::create_dir(proc_root.path().join((FAKE_PID_FLOOR + offset).to_string())).unwrap();
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    for live in [pid, pid2, head] {
        std::fs::create_dir(proc_root.path().join(live.to_string())).unwrap();
    }
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(head) << 32;
    exit.hook_ts_ns = 1_000_000;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(exit)))].into();
    let mut head_exec = exec_record_for(head);
    head_exec.hook_ts_ns = 2_000_000;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(head_exec)
        .chain((0..254u32).map(|offset| {
            let mut exec = exec_record_for(FAKE_PID_FLOOR + offset);
            exec.hook_ts_ns = u64::MAX;
            exec
        }))
        .map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        })
        .collect();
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
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "one opportunity runs one selected transaction"
    );
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "no slot freed: the rotation exhausted"
    );
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![R2_UNFINISHED.to_string()],
        }
    );
}

/// F1 terminal-hold twin: an exit retained in an incomplete terminal
/// batch is in hand across passes, so it seeds the ledger at retain
/// time. A later batch's refusal of the same pid must file the R2 loss
/// even though the exit never dispatched. The batch still holds the
/// exit afterwards, proving the seed came from the retain, not the tap.
#[test]
fn terminal_retained_exit_for_later_refusal_files_the_refresh_loss() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_010;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.terminal.terminal_batch = Some(TerminalBatch::empty(TerminalAuthority {
        owner: LoaderContextId::from_case_id(0),
        exports: Vec::new(),
    }));
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 3_000_000;
    engine
        .retain_terminal_batch(vec![exit], false, 0)
        .expect("the incomplete batch retains");
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 3_000_000)),
        "the retain seeds the ledger before anything dispatches"
    );
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 2_000_000;
    apply_ordinary_batch(&mut engine, &mut ScriptedSession::default(), vec![exec]).unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    assert_eq!(
        engine
            .terminal.terminal_batch
            .as_ref()
            .expect("the incomplete batch survives the batch")
            .len(),
        1,
        "the exit is still held: the loss came from the retain seed"
    );
}

/// F1 terminal-hold healthy twin: a retained stale exit (before the
/// record hook) proves nothing, so the later refusal still defers.
#[test]
fn terminal_retained_stale_exit_for_later_refusal_still_defers_unfinished() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_011;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.terminal.terminal_batch = Some(TerminalBatch::empty(TerminalAuthority {
        owner: LoaderContextId::from_case_id(0),
        exports: Vec::new(),
    }));
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 1_000_000;
    engine
        .retain_terminal_batch(vec![exit], false, 0)
        .expect("the incomplete batch retains");
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 2_000_000;
    apply_ordinary_batch(&mut engine, &mut ScriptedSession::default(), vec![exec]).unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![R2_UNFINISHED.to_string()],
        }
    );
}

/// Restore twin: coordinator-held records reinstalled through
/// `install_terminal_batch` seed the order ledger at install time,
/// like retained records do at retain time. Without the seed the
/// restored exit is invisible to a refusal judged before terminal
/// dispatch, and the original refresh loss goes uncounted.
#[test]
fn terminal_restored_exit_for_later_refusal_files_the_refresh_loss() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_012;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let owner = LoaderContextId::from_case_id(0);
    engine.terminal.terminal_journal = Some(TerminalJournal {
        owner,
        dispatch_started: false,
        retry_used: false,
    });
    let batch = TerminalBatch::empty(TerminalAuthority {
        owner,
        exports: Vec::new(),
    });
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 3_000_000;
    engine
        .install_terminal_batch(batch, vec![exit])
        .expect("the restore installs");
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 3_000_000)),
        "the install seeds the ledger before anything dispatches"
    );
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 2_000_000;
    apply_ordinary_batch(&mut engine, &mut ScriptedSession::default(), vec![exec]).unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    assert_eq!(
        engine
            .terminal.terminal_batch
            .as_ref()
            .expect("the installed batch survives the batch")
            .len(),
        1,
        "the exit is still held: the loss came from the install seed"
    );
}

/// Restore healthy twin: a restored stale exit (before the record
/// hook) proves nothing, so the later refusal still defers.
#[test]
fn terminal_restored_stale_exit_for_later_refusal_still_defers_unfinished() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 40_013;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let owner = LoaderContextId::from_case_id(0);
    engine.terminal.terminal_journal = Some(TerminalJournal {
        owner,
        dispatch_started: false,
        retry_used: false,
    });
    let batch = TerminalBatch::empty(TerminalAuthority {
        owner,
        exports: Vec::new(),
    });
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 1_000_000;
    engine
        .install_terminal_batch(batch, vec![exit])
        .expect("the restore installs");
    let mut exec = exec_record_for(pid);
    exec.hook_ts_ns = 2_000_000;
    apply_ordinary_batch(&mut engine, &mut ScriptedSession::default(), vec![exec]).unwrap();
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![R2_UNFINISHED.to_string()],
        }
    );
}
