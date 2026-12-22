
/// Healthy twin: the live successor owner still relieves even beside
/// a recorded exit for the pid — a pin-live exact owner wins over a
/// contradictory exit (the exit cannot belong to the live generation).
#[test]
fn mixed_live_owner_with_proving_exit_still_admits() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let (child, dead, live) = mixed_generation_views();
    let pid = live.pid();
    engine.views.push(dead);
    engine.views.push(live);
    let victim = FAKE_PID_FLOOR;
    engine.leader_exit.all_leader_exit_events.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_matched(
        pid,
        Some(4_000_000),
        ProcessViewId(6_012),
        5_000,
    );
    child.close();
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
        "relief admitted the live owner's refresh"
    );
}

/// Healthy twin: a viewless record the exit does not order (hook past
/// the exit) still relieves beside mixed views.
#[test]
fn mixed_viewless_unordered_still_admits() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let (child, dead, live) = mixed_generation_views();
    let pid = live.pid();
    engine.views.push(dead);
    engine.views.push(live);
    engine.leader_exit.all_leader_exit_events.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 7_000);
    child.close();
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

/// Healthy twin: same, victimless — the unordered record defers as
/// unfinished work.
#[test]
fn mixed_viewless_unordered_defers_without_victim() {
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let (child, dead, live) = mixed_generation_views();
    let pid = live.pid();
    engine.views.push(dead);
    engine.views.push(live);
    engine.leader_exit.all_leader_exit_events.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_record(pid, Some(4_000_000), 7_000);
    child.close();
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

/// A missing owner degrades to the pid-wide proof: ordered before an
/// exit it files loss; unordered (or hook-unknown) it relieves like
/// any live pid.
#[test]
fn mixed_missing_owner_falls_back_to_pid_proof() {
    for (hook, loss) in [(5_000u64, true), (7_000u64, false), (0u64, false)] {
        let (mut engine, _proc) = relief_full_queue_engine();
        let (child, dead, live) = mixed_generation_views();
        let pid = live.pid();
        engine.views.push(dead);
        engine.views.push(live);
        engine.leader_exit.all_leader_exit_events.insert((pid, 6_000));
        let accepted = engine.request_refresh_consumed_for_matched(
            pid,
            Some(4_000_000),
            ProcessViewId(9_999),
            hook,
        );
        child.close();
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
                accepted: true,
                truncated: 0,
                dropped: 0,
                dropped_unknown: 0,
                max_dropped_age_ms: None,
                refresh_rows: vec![],
            }
        };
        assert_eq!(r2_refusal(&engine, accepted), expected, "hook {hook}");
    }
}

/// Killing twin: a fallback-pinned (start-time-only) owner that is
/// an unreaped zombie still matches its weak pin, but its recorded
/// exit always wins — relief skips it (the victim stays queued) and
/// the refusal files the R2 loss instead of attributing dead work to
/// a live generation.
#[test]
fn mixed_weak_owned_zombie_with_exit_files_loss() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId(6_021);
    let weak =
        crate::process::start_time_pinned_process_view_for_test(view, pid).expect("weak view");
    assert!(
        !weak.retained_pin().has_pidfd(),
        "fixture precondition: the owner pin is a weak fallback"
    );
    engine.views.push(weak);
    child
        .inner_mut()
        .kill()
        .expect("kill the owner without reaping it");
    wait_sleep_child_zombie(pid);
    assert!(
        engine.views[0].still_the_same(),
        "fixture precondition: the weak pin still matches the zombie"
    );
    let victim = FAKE_PID_FLOOR;
    engine.leader_exit.all_leader_exit_events.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_matched(pid, Some(4_000_000), view, 5_000);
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
        "relief skipped the weak dead owner: the victim stays queued"
    );
}

/// Killing twin, victimless: same weak-zombie owner without relief
/// victims — the refusal files the R2 loss instead of deferring.
#[test]
fn mixed_weak_owned_zombie_without_victim_files_loss() {
    let (mut engine, _proc) = r2_full_queue_engine(Scope::System);
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId(6_021);
    engine.views.push(
        crate::process::start_time_pinned_process_view_for_test(view, pid).expect("weak view"),
    );
    child
        .inner_mut()
        .kill()
        .expect("kill the owner without reaping it");
    wait_sleep_child_zombie(pid);
    engine.leader_exit.all_leader_exit_events.insert((pid, 6_000));
    let accepted = engine.request_refresh_consumed_for_matched(pid, Some(4_000_000), view, 5_000);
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

/// Healthy twin: a weak-pinned LIVE owner with no ordering exit still
/// relieves — the strength gate only yields to a recorded exit, it
/// never demotes live weak work by itself.
#[test]
fn mixed_weak_live_owner_without_exit_still_admits() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId(6_021);
    engine.views.push(
        crate::process::start_time_pinned_process_view_for_test(view, pid).expect("weak view"),
    );
    assert!(
        !engine.views[0].retained_pin().has_pidfd(),
        "fixture precondition: the owner pin is a weak fallback"
    );
    let victim = FAKE_PID_FLOOR;
    let accepted = engine.request_refresh_consumed_for_matched(pid, Some(4_000_000), view, 5_000);
    child.close();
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
        "relief admitted the live weak owner's refresh"
    );
}

/// A mismatched owner id (naming a view of another pid) is not the
/// waiter's generation: the proof degrades to the pid-wide verdict
/// instead of borrowing a foreign pin.
#[test]
fn mismatched_owner_id_falls_back_to_pid_proof() {
    let (mut engine, _proc) = relief_full_queue_engine();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    engine
        .views
        .push(ProcessView::open(ProcessViewId(6_022), pid).unwrap());
    // A gone pid validated against another pid's live view: without
    // the pid check the foreign pin would wrongly prove it live.
    let gone = FAKE_PID_FLOOR + 30_000;
    let victim = FAKE_PID_FLOOR;
    let accepted = engine.request_refresh_consumed_for_matched(
        gone,
        Some(4_000_000),
        ProcessViewId(6_022),
        5_000,
    );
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
        "relief skipped the mismatched owner: the victim stays queued"
    );
}

/// Pid-wide proof with all dead views and a live pid: no live
/// sibling exists to satisfy the work, so the dead views read dead
/// and the refusal files the R2 loss.
#[test]
fn pid_wide_all_dead_views_read_dead() {
    let (mut engine, proc_root) = relief_full_queue_engine();
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let dead = crate::process::reused_process_view_for_test(ProcessViewId(6_013), pid).unwrap();
    engine.views.push(dead);
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let victim = FAKE_PID_FLOOR;
    let accepted = engine.request_refresh_consumed(pid, Some(4_000_000));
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
        "relief skipped the dead views: the victim stays queued"
    );
}

/// An engine past a matched exit, ready for a reuse refusal: a live
/// view admitted with a cgroup admission, a matched leader exit
/// dispatched through the real funnel (closing the admission and
/// landing in the order ledger, but not in the unmatched ledger),
/// the view retired (the closed admission survives the removal), the
/// pid live again under a successor, and a full queue (with relief
/// victims when `victims`, fully owned otherwise). Returns the
/// engine, its proc root, the pid, and the exit hook.
fn matched_exit_reused_state(victims: bool) -> (Engine, tempfile::TempDir, u32, u64) {
    let (mut engine, proc) = if victims {
        relief_full_queue_engine()
    } else {
        r2_full_queue_engine(Scope::System)
    };
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId(6_001);
    engine.views.push(ProcessView::open(view, pid).unwrap());
    let exit_hook = engine.views[0].admitted_ns();
    engine.cgroup.admitted_cgroup_views.insert(
        view,
        CgroupAdmission {
            pid,
            admitted_ns: 1,
            closed_ns: None,
        },
    );
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = exit_hook;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exit,
        &mut PendingViewRetirements::new(),
    );
    assert_eq!(
        engine
            .cgroup.admitted_cgroup_views
            .get(&view)
            .and_then(|admission| admission.closed_ns),
        Some(exit_hook),
        "fixture precondition: the exit matched and closed the admission"
    );
    assert!(
        engine.leader_exit.all_leader_exit_events.contains(&(pid, exit_hook)),
        "fixture precondition: the matched exit lands in the order ledger"
    );
    assert!(
        !engine
            .leader_exit.unmatched_leader_exit_events
            .contains(&(pid, exit_hook)),
        "fixture precondition: the matched exit stays out of the unmatched ledger"
    );
    // The view retires; the closed admission survives the removal.
    engine.views.retain(|candidate| candidate.id() != view);
    // The original died; a successor answers under the pid.
    child.close();
    std::fs::create_dir(proc.path().join(pid.to_string())).unwrap();
    (engine, proc, pid, exit_hook)
}

/// Admitted-then-retired twin (export intake): the record predates a
/// matched exit, so the live pid is a successor and the refused
/// refresh drops with the R2 loss.
#[test]
fn matched_exit_orders_export_reuse_loss() {
    let (mut engine, _proc, pid, exit_hook) = matched_exit_reused_state(false);
    let hook = exit_hook.saturating_sub(1_000);
    assert!(hook < exit_hook, "the record predates the exit");
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.symbol_id = HookRegistry::builtin().id("C_GetFunctionList").unwrap();
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = hook;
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

/// Admitted-then-retired twin (selection intake): same ordering
/// through the selection lowering seam.
#[test]
fn matched_exit_orders_selection_reuse_loss() {
    let (mut engine, _proc, pid, exit_hook) = matched_exit_reused_state(false);
    let hook = exit_hook.saturating_sub(1_000);
    assert!(hook < exit_hook, "the record predates the exit");
    engine.selection.selection_bindings.insert(
        7,
        SelectionBindingFact {
            id: 7,
            context: LoaderContextId::from_case_id(1),
            view: ProcessViewId(999),
            object: PinnedObjectId(1),
            file_offset: 0,
            hook_id: HookRegistry::builtin().id("C_GetInterface").unwrap(),
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: plan::ModuleId(0),
            observed: false,
            coverage: SelectionCoverageState::OwnedOpen(NonZeroU64::new(1).unwrap()),
        },
    );
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(pid) << 32;
    record.binding_id = 7;
    record.hook_ts_ns = hook;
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

/// Admitted-then-retired twin (loader intake): same ordering through
/// the loader seam.
#[test]
fn matched_exit_orders_loader_reuse_loss() {
    let (mut engine, _proc, pid, exit_hook) = matched_exit_reused_state(false);
    let hook = exit_hook.saturating_sub(1_000);
    assert!(hook < exit_hook, "the record predates the exit");
    engine.publish.counter_snapshot.loader_hits = 1;
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LOADER;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = hook;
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

/// Admitted-then-retired twin (exec intake): same ordering through
/// the unmatched exec seam (the view is gone, so no owner matches).
#[test]
fn matched_exit_orders_exec_reuse_loss() {
    let (mut engine, _proc, pid, exit_hook) = matched_exit_reused_state(false);
    let hook = exit_hook.saturating_sub(1_000);
    assert!(hook < exit_hook, "the record predates the exit");
    let mut record = exec_record_for(pid);
    record.hook_ts_ns = hook;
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

/// Integrated twin: even with relief victims available, a record
/// that predates a matched exit is not a waiter — relief skips it
/// (the victim stays queued) and the refusal files the R2 loss.
#[test]
fn matched_exit_reuse_skips_relief_despite_victims() {
    let (mut engine, _proc, pid, exit_hook) = matched_exit_reused_state(true);
    let hook = exit_hook.saturating_sub(1_000);
    assert!(hook < exit_hook, "the record predates the exit");
    let victim = FAKE_PID_FLOOR;
    assert!(
        engine.refresh_queue.contains_key(&victim),
        "fixture precondition: a relief victim is queued"
    );
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.symbol_id = HookRegistry::builtin().id("C_GetFunctionList").unwrap();
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = hook;
    engine
        .process_export_record(
            &record,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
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
    assert!(
        engine.refresh_queue.contains_key(&victim),
        "relief skipped the dead waiter: the victim stays queued"
    );
}

/// The order ledger splits from gap attribution: a matched exit lands
/// in the order ledger while the unmatched ledger stays empty.
#[test]
fn matched_exit_lands_only_in_the_order_ledger() {
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    wait_sleep_child_settled(pid);
    let view = ProcessViewId(6_002);
    engine.views.push(ProcessView::open(view, pid).unwrap());
    let hook = engine.views[0].admitted_ns();
    engine.cgroup.admitted_cgroup_views.insert(
        view,
        CgroupAdmission {
            pid,
            admitted_ns: 1,
            closed_ns: None,
        },
    );
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = hook;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exit,
        &mut PendingViewRetirements::new(),
    );
    child.close();
    assert!(
        engine.leader_exit.all_leader_exit_events.contains(&(pid, hook)),
        "a matched exit lands in the order ledger"
    );
    assert!(
        engine.leader_exit.unmatched_leader_exit_events.is_empty(),
        "a matched exit stays out of gap attribution"
    );
}

/// An unmatched exit lands in both ledgers: ordering and gap
/// attribution share the fact.
#[test]
fn unmatched_exit_lands_in_both_ledgers() {
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    let pid = FAKE_PID_FLOOR + 40_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 6_000;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exit,
        &mut PendingViewRetirements::new(),
    );
    assert!(
        engine.leader_exit.all_leader_exit_events.contains(&(pid, 6_000)),
        "an unmatched exit lands in the order ledger"
    );
    assert!(
        engine.leader_exit.unmatched_leader_exit_events.contains(&(pid, 6_000)),
        "an unmatched exit lands in gap attribution"
    );
}

/// A covered-but-viewless exit (the view retired before the ring exit
/// arrived) still lands in the order ledger; gap attribution skips it
/// because the admission already covers the generation.
#[test]
fn covered_exit_lands_only_in_the_order_ledger() {
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    let pid = FAKE_PID_FLOOR + 40_000;
    engine.cgroup.admitted_cgroup_views.insert(
        ProcessViewId(6_003),
        CgroupAdmission {
            pid,
            admitted_ns: 1,
            closed_ns: None,
        },
    );
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 6_000;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exit,
        &mut PendingViewRetirements::new(),
    );
    assert!(
        engine.leader_exit.all_leader_exit_events.contains(&(pid, 6_000)),
        "a covered exit lands in the order ledger"
    );
    assert!(
        engine.leader_exit.unmatched_leader_exit_events.is_empty(),
        "a covered exit stays out of gap attribution"
    );
}

/// A proved-kthread exit lands in the order ledger (the death fact is
/// real) while gap attribution skips kthreads.
#[test]
fn kthread_exit_lands_only_in_the_order_ledger() {
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    let pid = FAKE_PID_FLOOR + 40_000;
    engine.newcomer.known_kernel_threads.insert(pid, 0);
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 6_000;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exit,
        &mut PendingViewRetirements::new(),
    );
    assert!(
        engine.leader_exit.all_leader_exit_events.contains(&(pid, 6_000)),
        "a kthread exit lands in the order ledger"
    );
    assert!(
        engine.leader_exit.unmatched_leader_exit_events.is_empty(),
        "a kthread exit stays out of gap attribution"
    );
}

/// A redelivered exit records once: the second delivery changes
/// nothing and files nothing new.
#[test]
fn redelivered_exit_records_once_in_the_order_ledger() {
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    let pid = FAKE_PID_FLOOR + 40_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 6_000;
    for _ in 0..2 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exit,
            &mut PendingViewRetirements::new(),
        );
    }
    assert_eq!(engine.leader_exit.all_leader_exit_events.len(), 1);
    assert!(engine.leader_exit.all_leader_exit_events.contains(&(pid, 6_000)));
}

/// A hook-unknown exit proves no ordering and stays out of the order
/// ledger.
#[test]
fn hook_unknown_exit_stays_out_of_the_order_ledger() {
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    let pid = FAKE_PID_FLOOR + 40_000;
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 0;
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exit,
        &mut PendingViewRetirements::new(),
    );
    assert!(
        engine.leader_exit.all_leader_exit_events.is_empty(),
        "a hook-unknown exit records nothing"
    );
}

/// Past the bound further exits drop with one honest PARTIAL; earlier
/// entries keep proving order.
#[test]
fn order_ledger_overflow_files_once_and_keeps_earlier_proofs() {
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    for offset in 0..MAX_SCAN_PIDS as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    assert_eq!(engine.leader_exit.all_leader_exit_events.len(), MAX_SCAN_PIDS);
    assert!(
        !engine
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("exit-order ledger overflowed")),
        "no overflow PARTIAL at the bound"
    );
    engine.record_all_leader_exit(FAKE_PID_FLOOR + 50_000, 9_000);
    engine.record_all_leader_exit(FAKE_PID_FLOOR + 50_001, 9_001);
    assert_eq!(engine.leader_exit.all_leader_exit_events.len(), MAX_SCAN_PIDS);
    let overflows: Vec<_> = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.contains("exit-order ledger overflowed"))
        .collect();
    assert_eq!(overflows.len(), 1, "overflow files exactly once");
    assert_eq!(
        overflows[0].subject, "live discovery refresh",
        "the overflow files under its consuming subsystem, leaving ingress counts stable"
    );
    assert!(
        engine
            .leader_exit.all_leader_exit_events
            .contains(&(FAKE_PID_FLOOR, 1_000)),
        "earlier entries keep proving order past the overflow"
    );
}

fn polling_engine_with_full_exec_queue(
    count: usize,
) -> (Vec<SystemScopeChildGuard>, Engine, Vec<u32>) {
    let children = e06_spawn_sleeps(count);
    let mut pids: Vec<_> = children.iter().map(SystemScopeChildGuard::pid).collect();
    pids.sort_unstable();
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    for (index, pid) in pids.iter().copied().enumerate() {
        engine
            .views
            .push(ProcessView::open(ProcessViewId(index as u32), pid).unwrap());
    }
    let mut pending = PendingViewRetirements::new();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(FAKE_PID_FLOOR + offset),
            &mut pending,
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert_eq!(engine.discovery_truncated, 0);
    (children, engine, pids)
}

/// F1: a polled view whose rescan fails is already published by the
/// refresh-failure path, so the settle forgets its poll instead of
/// publishing `POLLED_PROVIDER_LOSS` on top of the failure. A sibling poll
/// still waiting for its retry stays pending: only the failed one is
/// forgotten.
#[test]
fn a_failed_polling_rescan_publishes_only_through_the_failure_path() {
    let sleeps = e06_spawn_sleeps(2);
    let mut pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    pids.sort_unstable();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    assert_eq!(engine.views.len(), 2);

    engine.queue_polling_rescans(&pids);
    assert_eq!(engine.turnover.polled_pids.len(), 2, "both views poll");

    // The first view's rescan fails — the scan path publishes that failure
    // — while the second view's rescan is still outstanding.
    engine.settle_polling_rescans(&[], &BTreeSet::from([pids[0]]), &BTreeSet::new());
    assert!(
        !engine.turnover.polled_pids.contains(&pids[0]),
        "a failed poll is forgotten, never published twice"
    );
    assert!(
        engine.turnover.polled_pids.contains(&pids[1]),
        "the outstanding poll stays pending for its retry"
    );
    assert!(
        engine
            .counters
            .object_skips
            .iter()
            .all(|skip| { skip.reason != POLLED_PROVIDER_LOSS }),
        "no gained provider, no POLLED_PROVIDER_LOSS: {:?}",
        engine.counters.object_skips
    );

    // The retry finds the survivor still provider-free: the poll settles
    // with nothing published and nothing left pending.
    let survivor = engine
        .views
        .iter()
        .find(|view| view.pid() == pids[1])
        .expect("the survivor is still retained")
        .id();
    engine.settle_polling_rescans(
        &[(survivor, Vec::new(), PinnedObjects::empty())],
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
    assert!(
        engine.turnover.polled_pids.is_empty(),
        "settled polls leave nothing pending: {:?}",
        engine.turnover.polled_pids
    );
    assert!(
        engine
            .counters
            .object_skips
            .iter()
            .all(|skip| { skip.reason != POLLED_PROVIDER_LOSS }),
        "a fruitless retry publishes nothing: {:?}",
        engine.counters.object_skips
    );
}
