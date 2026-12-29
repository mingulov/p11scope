
/// hy4f F6: under collected finish the queue consumes no waiter proof
/// (`RefreshQueue::request` returns before relief) and the refusal arm
/// short-circuits to loss, so computing the proof spends its liveness
/// reads for nothing. The gate must skip it: zero generation probes, and
/// the loss verdict is unchanged.
#[test]
fn collected_finish_refusal_computes_no_waiter_proof() {
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let child = spawn_execed_sleep();
    let pid = child.pid();
    let view = ProcessViewId::for_test(6_041);
    engine
        .view_table.views
        .push(ProcessView::open(view, pid).expect("live view"));
    engine.view_table.ids.set_next(6_042);
    engine.graph.collected_finish_actions = Some(1);
    let before = crate::process::generation_probe_test::count();
    let accepted = engine.request_refresh_consumed_for_matched(pid, Some(4_000_000), view, 5_000);
    assert!(!accepted, "the full queue refuses");
    assert_eq!(
        crate::process::generation_probe_test::count() - before,
        0,
        "no waiter proof is computed when nothing consumes it"
    );
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// hg#2 fixture: a full refresh queue the batch cannot drain before the
/// head refuses. The preloaded entries name live pids (their /proc dirs
/// exist in the hermetic root), so relief finds no departed victim; the
/// batch runs with pressure episodes held off (`in_refresh_tick`, whose
/// only reader is the pressure gate), so no service pass frees a slot
/// before the head dispatches. The exit deferral, the refusal arm, the
/// order ledger and the end-of-batch tick all run unmodified.
fn hg2_full_queue_engine() -> (Engine, tempfile::TempDir) {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        let dir = proc_root.path().join((FAKE_PID_FLOOR + offset).to_string());
        if !dir.exists() {
            std::fs::create_dir(dir).unwrap();
        }
    }
    engine.tick.in_refresh_tick = true;
    (engine, proc_root)
}

#[test]
fn refresh_queue_full_consumed_live_member_defers_unfinished() {
    // The healthy twin: a refused consumed request whose member a later
    // pass re-lists (its /proc entry exists) defers as unfinished work.
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let live = FAKE_PID_FLOOR + 20_000;
    std::fs::create_dir(proc_root.path().join(live.to_string())).unwrap();
    engine.unseen.arrived(live, Some(1_000_000), None);
    let accepted = engine.request_refresh_consumed(live, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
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

#[test]
fn refresh_queue_full_consumed_retained_view_defers_unfinished() {
    // A retained view keeps its owed refresh even with no /proc entry in
    // the (hermetic) proc root: the owner re-requests it on a later pass
    // (pinned end to end by
    // overflowing_retained_exec_refresh_rearms_after_queue_capacity_returns).
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let me = std::process::id();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(5_000), me).unwrap());
    let accepted = engine.request_refresh_consumed(me, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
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

/// Fail-closed twin: a retained view whose generation died is dropped
/// work even when the pid lives again — a dead original under a reused
/// pid never retries (its owed refresh belongs to the dead generation).
#[test]
fn refresh_queue_full_consumed_reused_pid_with_dead_view_files_live_loss() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let mut command = std::process::Command::new("sleep");
    command.arg("600");
    let child = ParkedSleep::spawn_unparked(&mut command);
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(5_001), pid).unwrap());
    assert!(
        engine.view_table.views[0].still_the_same(),
        "fixture precondition: the retained view is live"
    );
    child.close();
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "fixture precondition: the retained generation died"
    );
    // The pid is reused: a live successor answers under the same number.
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let accepted = engine.request_refresh_consumed(pid, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// A recorded exit at or after a viewless record's hook proves the
/// record's generation ended, so the live pid is a successor and its
/// refused refresh is dropped work. An exit that predates the hook, or
/// an unknown hook, proves nothing and still defers.
#[test]
fn refresh_queue_full_consumed_record_exit_orders_reuse() {
    for (label, hook, exit, loss) in [
        ("exit after hook", Some(1_000u64), 2_000u64, true),
        ("exit at hook", Some(2_000u64), 2_000u64, true),
        ("exit before hook", Some(3_000u64), 2_000u64, false),
        ("unknown hook", None, 2_000u64, false),
        ("zero hook", Some(0u64), 2_000u64, false),
    ] {
        let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
        let pid = FAKE_PID_FLOOR + 30_000;
        // A live successor answers under the pid.
        std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
        engine.leader_exit.order.exits.insert((pid, exit));
        assert!(
            engine.leader_exit.order.exits.contains(&(pid, exit)),
            "{label}: fixture precondition: the exit is recorded"
        );
        let accepted = match hook {
            Some(hook) => engine.request_refresh_consumed_for_record(pid, Some(4_000_000), hook),
            None => engine.request_refresh_consumed(pid, Some(4_000_000)),
        };
        let expected = if loss {
            R2Refusal {
                accepted: false,
                truncated: 1,
                dropped: 0,
                dropped_unknown: 1,
                max_dropped_age_ms: None,
                refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
            }
        } else {
            R2Refusal {
                accepted: false,
                truncated: 0,
                dropped: 0,
                dropped_unknown: 0,
                max_dropped_age_ms: None,
                refresh_rows: vec![R2_UNFINISHED.to_string()],
            }
        };
        assert_eq!(r2_refusal(&engine, accepted), expected, "{label}");
    }
}

/// Caller-level twin (export intake): an export record whose hook
/// predates a recorded exit belongs to a dead generation — at a full
/// queue its refresh is dropped with the R2 loss, never deferred.
#[test]
fn refresh_queue_full_consumed_export_record_with_exit_files_live_loss() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let pid = FAKE_PID_FLOOR + 10_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.leader_exit.order.exits.insert((pid, 6_000));
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.symbol_id = HookRegistry::builtin().id("C_GetFunctionList").unwrap();
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = 5_000;
    let outcome = engine
        .process_export_record(
            &record,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::Rejected(RecordRejection::ExportNoRetainedView)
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
}

/// Caller-level twin (selection intake): a selection result whose hook
/// predates a recorded exit belongs to a dead generation — at a full
/// queue its refresh is dropped with the R2 loss, never deferred.
#[test]
fn refresh_queue_full_consumed_selection_record_with_exit_files_live_loss() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let pid = FAKE_PID_FLOOR + 10_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.leader_exit.order.exits.insert((pid, 6_000));
    engine.selection.selection_bindings.insert(
        7,
        SelectionBindingFact {
            id: 7,
            context: LoaderContextId::from_case_id(1),
            view: ProcessViewId::for_test(999),
            object: PinnedObjectId(1),
            file_offset: 0,
            hook_id: HookRegistry::builtin().id("C_GetInterface").unwrap(),
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: plan::ModuleId(0),
            observed: false,
            answers: 0,
            coverage: SelectionCoverageState::OwnedOpen(NonZeroU64::new(1).unwrap()),
        },
    );
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(pid) << 32;
    record.binding_id = 7;
    record.hook_ts_ns = 5_000;
    let outcome = engine
        .process_selection_lowering(
            &record,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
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
}

/// Caller-level twin (loader intake): a loader hit whose hook predates
/// a recorded exit belongs to a dead generation — at a full queue its
/// refresh is dropped with the R2 loss, never deferred.
#[test]
fn refresh_queue_full_consumed_loader_record_with_exit_files_live_loss() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let pid = FAKE_PID_FLOOR + 10_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.leader_exit.order.exits.insert((pid, 6_000));
    engine.publish.counter_snapshot.loader_hits = 1;
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LOADER;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = 5_000;
    let outcome = engine
        .process_loader_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(
        outcome,
        DiscoveryRecordOutcome::Rejected(RecordRejection::LoaderNoRetainedView)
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
}

/// Caller-level twin (exec intake): an unmatched exec whose hook
/// predates a recorded exit belongs to a dead generation — at a full
/// queue its refresh is dropped with the R2 loss, never deferred.
#[test]
fn refresh_queue_full_consumed_exec_record_with_exit_files_live_loss() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let pid = FAKE_PID_FLOOR + 10_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.leader_exit.order.exits.insert((pid, 6_000));
    let mut record = exec_record_for(pid);
    record.hook_ts_ns = 5_000;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &record,
        &mut PendingViewRetirements::new(),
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
}

#[test]
fn refresh_queue_full_consumed_under_collected_finish_files_live_loss() {
    // The collected finish runs no service pass: even a live member's
    // refused consumed request can never be retried, so it is dropped.
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let live = FAKE_PID_FLOOR + 20_000;
    std::fs::create_dir(proc_root.path().join(live.to_string())).unwrap();
    engine.graph.collected_finish_actions = Some(64);
    let accepted = engine.request_refresh_consumed(live, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

#[test]
fn refresh_queue_full_retry_of_a_gone_member_stays_unfinished() {
    // Twin: a non-consumed retry carries no record, so it never counts
    // loss whatever its member's state; it stays an unfinished row.
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let gone = FAKE_PID_FLOOR + 10_000;
    let accepted = engine.request_refresh(gone, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![R2_RETRY_UNFINISHED.to_string()],
        }
    );
}

/// Waits until `pid` reads as a zombie (an unreaped dead generation),
/// or fails past a bounded deadline. Kill delivery is asynchronous;
/// an immediate read would race it.
fn wait_sleep_child_zombie(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !crate::process::main_thread_finished(pid) {
        assert!(
            std::time::Instant::now() < deadline,
            "the waiter must zombify within the deadline"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// An engine whose refresh queue is full of ownerless departed entries
/// (fake pids, never alive), so every one is a relief victim and the
/// next new request exercises the relief decision.
fn relief_full_queue_engine() -> (Engine, tempfile::TempDir) {
    let proc_root = tempfile::tempdir().expect("hermetic proc root");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.inputs.proc_root = proc_root.path().to_path_buf();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(engine.request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(1_000)));
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    (engine, proc_root)
}

/// Fail-closed twin: a dead retained view is not a waiter — relief
/// must not admit its refresh for a later pass that can never service
/// the dead generation. The refusal files the R2 loss instead.
#[test]
fn relief_refuses_a_dead_view_waiter_and_files_loss() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId::for_test(5_001);
    engine.view_table.views.push(ProcessView::open(view, pid).unwrap());
    assert!(
        engine.view_table.views[0].still_the_same(),
        "fixture precondition: the retained view is live"
    );
    child.close();
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "fixture precondition: the retained generation died"
    );
    let accepted = engine.request_refresh_consumed_for_view(pid, Some(4_000_000), view);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// Fail-closed twin: a reused pid is not the waiter's generation — a
/// recorded exit at the record's hook proves the waiter's generation
/// ended, so relief must refuse and the refusal files the R2 loss.
/// The waiter is a genuinely live process (so current relief engages
/// through real `/proc`) with a scripted older-generation exit.
#[test]
fn relief_refuses_a_reused_pid_waiter_and_files_loss() {
    let (mut engine, proc_root) = relief_full_queue_engine();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.leader_exit.order.exits.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    child.close();
}

/// Healthy twin: a live retained view is a waiter — relief evicts a
/// departed victim and admits the refresh.
#[test]
fn relief_admits_a_live_view_waiter() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let me = std::process::id();
    let view = ProcessViewId::for_test(5_000);
    engine.view_table.views.push(ProcessView::open(view, me).unwrap());
    let victim = FAKE_PID_FLOOR;
    assert!(
        engine.refresh_queue.contains_key(&victim),
        "fixture precondition: the lowest fake pid is queued"
    );
    let accepted = engine.request_refresh_consumed_for_view(me, Some(4_000_000), view);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: true,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![],
        }
    );
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert!(
        !engine.refresh_queue.contains_key(&victim),
        "relief evicted the departed victim"
    );
    assert!(
        engine.refresh_queue.contains_key(&me),
        "relief admitted the live waiter's refresh"
    );
}

/// Healthy twin: a live viewless pid with no exit against its record
/// is a waiter — relief evicts a departed victim and admits it.
#[test]
fn relief_admits_a_live_newcomer_waiter() {
    let (mut engine, proc_root) = relief_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 30_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let victim = FAKE_PID_FLOOR;
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: true,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![],
        }
    );
    assert!(
        !engine.refresh_queue.contains_key(&victim),
        "relief evicted the departed victim"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "relief admitted the live newcomer's refresh"
    );
}

/// Healthy twin across the liveness-source change: a genuinely live
/// newcomer is admitted by relief both through real `/proc` (current)
/// and through the hermetic root (fixed).
#[test]
fn relief_admits_a_live_newcomer_waiter_on_either_proc_root() {
    let (mut engine, proc_root) = relief_full_queue_engine();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let victim = FAKE_PID_FLOOR;
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: true,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![],
        }
    );
    assert!(
        !engine.refresh_queue.contains_key(&victim),
        "relief evicted the departed victim"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "relief admitted the live newcomer's refresh"
    );
    child.close();
}

/// A gone waiter is not a waiter even with a victim present: relief
/// skips it and the refusal files the R2 loss.
#[test]
fn relief_skips_a_gone_waiter_and_files_loss() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 30_000;
    let victim = FAKE_PID_FLOOR;
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    assert!(
        engine.refresh_queue.contains_key(&victim),
        "no relief for a gone waiter: the victim stays queued"
    );
}

/// Without a victim no relief grants: a live waiter's refused refresh
/// still defers as unfinished work (the victim scan is preserved).
#[test]
fn relief_without_victim_defers_a_live_waiter() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    let pid = FAKE_PID_FLOOR + 20_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    assert_eq!(
        r2_refusal(&engine, accepted),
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

/// An unknown hook proves nothing: a live waiter's refresh still
/// relieves (fail-open, as before).
#[test]
fn relief_admits_unknown_hook_waiter() {
    let (mut engine, proc_root) = relief_full_queue_engine();
    let pid = FAKE_PID_FLOOR + 30_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let accepted = engine.request_refresh_consumed(pid, Some(4_000_000));
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: true,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![],
        }
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "relief admitted the unknown-hook waiter's refresh"
    );
}

/// A zombie generation whose exit is recorded is dead work: relief
/// refuses it and the refusal files the R2 loss (zombies count as
/// gone, like everywhere else).
#[test]
fn relief_refuses_a_recorded_zombie_waiter_and_files_loss() {
    let (mut engine, _proc) = relief_full_queue_engine();
    engine.inputs.proc_root = std::path::PathBuf::from("/proc");
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    child
        .inner_mut()
        .kill()
        .expect("kill the waiter without reaping it");
    wait_sleep_child_zombie(pid);
    engine.leader_exit.order.exits.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// A zombie without a recorded exit proves nothing either way: relief
/// still admits it (fail-open, as before).
#[test]
fn relief_admits_an_unrecorded_zombie_waiter() {
    let (mut engine, _proc) = relief_full_queue_engine();
    engine.inputs.proc_root = std::path::PathBuf::from("/proc");
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    child
        .inner_mut()
        .kill()
        .expect("kill the waiter without reaping it");
    wait_sleep_child_zombie(pid);
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: true,
            truncated: 0,
            dropped: 0,
            dropped_unknown: 0,
            max_dropped_age_ms: None,
            refresh_rows: vec![],
        }
    );
}

/// Caller-level twin (exec intake): an exec matched to a dead retained
/// view is not a waiter — relief refuses it and the R2 loss files.
#[test]
fn relief_matched_exec_of_a_dead_view_files_loss() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(5_001), pid).unwrap());
    child.close();
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "fixture precondition: the retained generation died"
    );
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(pid),
        &mut PendingViewRetirements::new(),
    );
    // The consumed exec refresh drops with its loss; the retirement
    // path's own re-request carries no record, so it stays an
    // unfinished retry row rather than a second loss.
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![
                super::REFRESH_QUEUE_DROPPED_REASON.to_string(),
                R2_RETRY_UNFINISHED.to_string(),
            ],
        }
    );
}

/// A live process with mixed-generation retained views: the first
/// names the dead original generation (scripted pin), the second the
/// live successor (real pin), both under one pid. Models pid reuse
/// without recycling real pids.
fn mixed_generation_views() -> (ParkedSleep, ProcessView, ProcessView) {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let dead = crate::process::reused_process_view_for_test(ProcessViewId::for_test(6_011), pid).unwrap();
    assert!(
        !dead.still_the_same(),
        "fixture precondition: the original view is dead"
    );
    let live = ProcessView::open(ProcessViewId::for_test(6_012), pid).unwrap();
    assert!(
        live.still_the_same(),
        "fixture precondition: the successor view is live"
    );
    (child, dead, live)
}

/// Killing twin: a refresh owned by the dead original is not rescued
/// by its live successor sibling — the exact owner is pin-checked, so
/// the refusal files the R2 loss (victimless queue).
#[test]
fn mixed_dead_owner_is_not_rescued_by_live_sibling() {
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let (child, dead, live) = mixed_generation_views();
    let pid = live.pid();
    engine.view_table.views.push(dead);
    engine.view_table.views.push(live);
    let accepted =
        engine.request_refresh_consumed_for_view(pid, Some(4_000_000), ProcessViewId::for_test(6_011));
    child.close();
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// Killing twin: same, with relief victims available — relief skips
/// the dead owner (the victim stays queued) and the loss files.
#[test]
fn mixed_dead_owner_skips_relief_despite_victims() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let (child, dead, live) = mixed_generation_views();
    let pid = live.pid();
    engine.view_table.views.push(dead);
    engine.view_table.views.push(live);
    let victim = FAKE_PID_FLOOR;
    let accepted =
        engine.request_refresh_consumed_for_view(pid, Some(4_000_000), ProcessViewId::for_test(6_011));
    child.close();
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    assert!(
        engine.refresh_queue.contains_key(&victim),
        "relief skipped the dead owner: the victim stays queued"
    );
}

/// Killing twin: a viewless record ordered before the old generation's
/// exit is not rescued by a live same-pid view — the exit-order check
/// runs alongside view liveness, so the refusal files the R2 loss
/// (victimless queue).
#[test]
fn mixed_viewless_hook_ordered_loss_despite_live_sibling() {
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let (child, dead, live) = mixed_generation_views();
    let pid = live.pid();
    engine.view_table.views.push(dead);
    engine.view_table.views.push(live);
    engine.leader_exit.order.exits.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    child.close();
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// Killing twin: same, with relief victims available — relief skips
/// the ordered-dead record (the victim stays queued).
#[test]
fn mixed_viewless_hook_ordered_skips_relief_despite_victims() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let (child, dead, live) = mixed_generation_views();
    let pid = live.pid();
    engine.view_table.views.push(dead);
    engine.view_table.views.push(live);
    let victim = FAKE_PID_FLOOR;
    engine.leader_exit.order.exits.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 5_000);
    child.close();
    assert_eq!(
        r2_refusal(&engine, accepted),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
    assert!(
        engine.refresh_queue.contains_key(&victim),
        "relief skipped the ordered-dead record: the victim stays queued"
    );
}
