
#[test]
fn terminal_drain_keeps_a_counted_loss_whose_group_lives() {
    // The other direction, so the withdrawal cannot become "stop
    // counting": a counted loss whose group is still live at capture end
    // keeps its gap.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(62), child.pid()).unwrap();
    let view_exit_ns = view.admitted_ns();
    let mut engine = wide_system_engine();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(62), Some(view_exit_ns));
    let polled = engine.view_table.views[0].original_exited();
    assert_eq!(polled, Ok(false));
    let assessment = settle_leader_exit_view(
        &mut engine.leader_exit.pending_leader_exit_views,
        &mut engine.leader_exit.counted_leader_exit_views,
        &mut engine.leader_exit.task_uprobe_link_losses,
        ProcessViewId::for_test(62),
        polled,
    );
    assert_eq!(assessment, LeaderExitAssessment::LinkLoss);
    engine.settle_terminal_drain();
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 1,
        "a group still live at capture end keeps its counted loss"
    );
    assert!(
        engine
            .leader_exit.counted_leader_exit_views
            .contains(&ProcessViewId::for_test(62)),
        "a surviving group keeps its counted view"
    );
    child.close();
}

/// An engine whose leader-exit losses may be withdrawn: system scope, and
/// every session so far attached its static probes process-wide.
fn wide_system_engine() -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.leader_exit.static_probes_process_wide = Some(true);
    engine
}

/// A scripted session whose static probes are process-wide.
fn wide_session() -> ScriptedSession {
    let mut session = ScriptedSession::default();
    session.probes_process_wide = true;
    session
}

/// A record of `kind` from `pid`'s thread group at kernel time `hook_ts_ns`.
fn group_record_at(kind: u8, pid: u32, hook_ts_ns: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = kind;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = hook_ts_ns;
    record
}

/// One counted leader-exit loss for a live `sleep`, with the exit hook at
/// the view's admission time. Returns the engine, the child and that time.
fn counted_leader_exit_loss(id: u32) -> (Engine, ParkedSleep, u64) {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(id), child.pid()).unwrap();
    let exit_ns = view.admitted_ns();
    let mut engine = wide_system_engine();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(id), Some(exit_ns));
    let polled = engine.view_table.views[0].original_exited();
    assert_eq!(polled, Ok(false));
    assert_eq!(
        settle_leader_exit_view(
            &mut engine.leader_exit.pending_leader_exit_views,
            &mut engine.leader_exit.counted_leader_exit_views,
            &mut engine.leader_exit.task_uprobe_link_losses,
            ProcessViewId::for_test(id),
            polled,
        ),
        LeaderExitAssessment::LinkLoss
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    (engine, child, exit_ns)
}

#[test]
fn terminal_drain_keeps_a_loss_whose_group_was_observed_after_the_leader_exit() {
    // A leader that left by pthread_exit while its members kept running:
    // a record from the group after the exit hook proves a member ran
    // userspace while the pid-bound links were dead, so a later whole-group
    // exit cannot withdraw that loss.
    let (mut engine, child, exit_ns) = counted_leader_exit_loss(63);
    let pid = engine.view_table.views[0].pid();
    engine
        .apply_discovery_batch(
            &mut wide_session(),
            vec![group_record_at(
                DISCOVERY_KIND_FUNCTION_LIST_RETURN,
                pid,
                exit_ns + 1,
            )],
            0,
        )
        .unwrap();
    child.close();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    engine.settle_terminal_drain();
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 1,
        "a member observed after the leader exit keeps the loss"
    );
    assert!(
        engine
            .leader_exit.counted_leader_exit_views
            .contains(&ProcessViewId::for_test(63))
    );
}

#[test]
fn terminal_drain_withdraws_a_loss_whose_group_was_only_observed_before_the_exit() {
    // The healthy twin: records that precede the exit hook (even when
    // dispatched after it) say nothing about survivors.
    let (mut engine, child, exit_ns) = counted_leader_exit_loss(64);
    let pid = engine.view_table.views[0].pid();
    engine
        .apply_discovery_batch(
            &mut wide_session(),
            vec![group_record_at(
                DISCOVERY_KIND_FUNCTION_LIST_RETURN,
                pid,
                exit_ns - 1,
            )],
            0,
        )
        .unwrap();
    child.close();
    engine.settle_terminal_drain();
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert!(engine.leader_exit.counted_leader_exit_views.is_empty());
}

#[test]
fn terminal_drain_keeps_a_pending_assessment_observed_after_the_exit() {
    // The pending path takes the same gate: an unanswerable assessment
    // whose group ran after the exit hook still counts at capture end.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(65), child.pid()).unwrap();
    let exit_ns = view.admitted_ns();
    let pid = view.pid();
    let mut engine = wide_system_engine();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(65), Some(exit_ns));
    engine.note_group_record(&group_record_at(DISCOVERY_KIND_EXEC, pid, exit_ns + 5));
    child.close();
    engine.settle_terminal_drain();
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn terminal_drain_keeps_a_loss_whose_exit_order_is_unknown() {
    // Without a known exit hook time nothing can bound the survivor
    // window, so the count stays.
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(66), child.pid()).unwrap();
    let mut engine = wide_system_engine();
    engine.view_table.views.push(view);
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(66), None);
    let polled = engine.view_table.views[0].original_exited();
    settle_leader_exit_view(
        &mut engine.leader_exit.pending_leader_exit_views,
        &mut engine.leader_exit.counted_leader_exit_views,
        &mut engine.leader_exit.task_uprobe_link_losses,
        ProcessViewId::for_test(66),
        polled,
    );
    child.close();
    engine.settle_terminal_drain();
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

/// Drops `view` the way every engine removal site does: settle at
/// removal, drop the retained view, release its id.
fn remove_view_like_retirement(engine: &mut Engine, view: ProcessViewId) {
    let _ = engine.settle_leader_exits_at_removal([view]);
    engine.view_table.views.retain(|candidate| candidate.id() != view);
    engine.release_view_id(view);
}

#[test]
fn terminal_drain_withdraws_a_loss_whose_exited_view_was_removed() {
    // A counted view is often retired before capture end once its group
    // is gone; the proof taken at removal still lets capture end
    // withdraw the transient.
    let (mut engine, child, _) = counted_leader_exit_loss(67);
    child.close();
    remove_view_like_retirement(&mut engine, ProcessViewId::for_test(67));
    assert!(engine.view_table.views.is_empty());
    engine.settle_terminal_drain();
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert!(engine.leader_exit.counted_leader_exit_views.is_empty());
}

#[test]
fn terminal_drain_keeps_a_removed_loss_whose_group_ran_after_the_exit() {
    // Records still in flight when the view was dropped count too.
    let (mut engine, child, exit_ns) = counted_leader_exit_loss(68);
    let pid = engine.view_table.views[0].pid();
    child.close();
    remove_view_like_retirement(&mut engine, ProcessViewId::for_test(68));
    engine.note_group_record(&group_record_at(
        DISCOVERY_KIND_FUNCTION_LIST_RETURN,
        pid,
        exit_ns + 1,
    ));
    // Each batch prunes stamps to retained pids; the pid of a removed
    // view awaiting judgment must survive that prune.
    engine.prune_group_last_records(&BTreeSet::new());
    assert!(engine.leader_exit.group_last_record_ns.contains_key(&pid));
    engine.settle_terminal_drain();
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn terminal_drain_keeps_a_loss_whose_view_was_removed_while_live() {
    // Removal of a still-live group proves nothing about exit.
    let (mut engine, child, _) = counted_leader_exit_loss(69);
    remove_view_like_retirement(&mut engine, ProcessViewId::for_test(69));
    child.close();
    engine.settle_terminal_drain();
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

/// A second `sleep` opened under `id` after the first process's id was
/// released, with its own leader exit queued at `exit_ns`.
fn reuse_id_for_new_process(engine: &mut Engine, id: u32, exit_ns: u64) -> ParkedSleep {
    assert_eq!(engine.allocate_view_id().unwrap(), ProcessViewId::for_test(id));
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(id), child.pid()).unwrap());
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(id), Some(exit_ns));
    child
}

#[test]
fn a_later_process_on_a_reused_id_cannot_withdraw_an_earlier_real_loss() {
    // The first process ran after its leader exit (a real loss); its id
    // goes back to the free list. A second process on the same id exits
    // cleanly. Its clean exit must not take back the first process's count.
    let (mut engine, first, exit_ns) = counted_leader_exit_loss(71);
    let first_pid = engine.view_table.views[0].pid();
    engine.note_group_record(&group_record_at(
        DISCOVERY_KIND_FUNCTION_LIST_RETURN,
        first_pid,
        exit_ns + 1,
    ));
    first.close();
    remove_view_like_retirement(&mut engine, ProcessViewId::for_test(71));
    let second = reuse_id_for_new_process(&mut engine, 71, exit_ns + 100);
    second.close();
    let polled = engine.view_table.views[0].original_exited();
    assert_eq!(polled, Ok(true));
    settle_leader_exit_view(
        &mut engine.leader_exit.pending_leader_exit_views,
        &mut engine.leader_exit.counted_leader_exit_views,
        &mut engine.leader_exit.task_uprobe_link_losses,
        ProcessViewId::for_test(71),
        polled,
    );
    remove_view_like_retirement(&mut engine, ProcessViewId::for_test(71));
    engine.settle_terminal_drain();
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 1,
        "the first process's real loss stays"
    );
}

#[test]
fn a_reused_id_keeps_each_process_judged_on_its_own_proof() {
    // The forward direction: the first process's transient is withdrawn
    // from its own released proof, while the second process on the reused
    // id, still live at capture end, keeps its own loss.
    let (mut engine, first, exit_ns) = counted_leader_exit_loss(72);
    first.close();
    remove_view_like_retirement(&mut engine, ProcessViewId::for_test(72));
    assert_eq!(engine.leader_exit.released_leader_exit_proofs.len(), 1);
    assert!(engine.leader_exit.counted_leader_exit_views.is_empty());

    let second = reuse_id_for_new_process(&mut engine, 72, exit_ns + 100);
    let polled = engine.view_table.views[0].original_exited();
    assert_eq!(polled, Ok(false));
    settle_leader_exit_view(
        &mut engine.leader_exit.pending_leader_exit_views,
        &mut engine.leader_exit.counted_leader_exit_views,
        &mut engine.leader_exit.task_uprobe_link_losses,
        ProcessViewId::for_test(72),
        polled,
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 2);

    engine.settle_terminal_drain();

    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    second.close();
}

/// Twin (V3/V4 release path): releasing a view ID clears both pin
/// records for the ID — scan custody and refusal marks — so a later
/// reuse starts clean even on paths that release without retiring
/// the committed pins first.
#[test]
fn release_view_id_clears_the_released_views_pin_records() {
    use crate::discovery::identity::test_fixture;
    let mut engine = Engine::empty();
    let view = ProcessViewId::for_test(7);
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 56_317_450,
    };
    let mut module_v = test_fixture::module(key);
    module_v.view = view;
    // Committed live pins for the view, plus a refused mark under a
    // second key from the view's own unfiled raw.
    let filed = test_fixture::view_pin(&module_v, 1, test_fixture::SHA, 1, false);
    assert!(engine.publish.pinned.absorb(filed).is_empty());
    test_fixture::record_scan_ownership(&mut engine.publish.pinned, view, key, test_fixture::PATH);
    let key2 = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 2 },
        inode: 56_317_451,
    };
    let mut module2 = test_fixture::module(key2);
    module2.view = view;
    test_fixture::record_refusal(
        &mut engine.publish.pinned,
        view,
        &module2,
        key2,
        "/v/other.so",
        "TEST refused",
    );
    assert!(
        engine.publish.pinned.raw_ownership_views_for_test().contains(&view),
        "scan custody is staged"
    );
    assert!(
        engine.publish.pinned.refused_views_for_test().contains(&view),
        "the refusal mark is staged"
    );
    engine.release_view_id(view);
    assert!(
        !engine.publish.pinned.raw_ownership_views_for_test().contains(&view),
        "release clears scan custody"
    );
    assert!(
        !engine.publish.pinned.refused_views_for_test().contains(&view),
        "release clears refusal marks"
    );
}

#[test]
fn a_pending_assessment_is_written_off_when_its_id_is_released() {
    // An unanswerable assessment must not be inherited by the next
    // process on the id: it is counted when the id is freed.
    let mut engine = wide_system_engine();
    engine.queue_leader_exit_assessment(ProcessViewId::for_test(73), Some(10));
    engine.release_view_id(ProcessViewId::for_test(73));
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.leader_exit.counted_leader_exit_views.is_empty());
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn pid_scope_never_withdraws_a_leader_exit_loss() {
    // Under --pid and run every probe is bound to the leader's task, so
    // surviving threads leave no record the gate could see.
    let (mut engine, child, _) = counted_leader_exit_loss(74);
    engine.inputs.scope = Scope::Pid(engine.view_table.views[0].pid());
    child.close();

    engine.settle_terminal_drain();

    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn a_pid_bound_session_under_system_scope_never_withdraws() {
    // A selected-endpoint session binds its probes to one pid even under
    // system scope; one such batch disables withdrawal for the capture.
    let (mut engine, child, _) = counted_leader_exit_loss(75);
    engine.note_session_probe_scope(&ScriptedSession::default());
    engine.note_session_probe_scope(&wide_session());
    assert_eq!(engine.leader_exit.static_probes_process_wide, Some(false));
    child.close();

    engine.settle_terminal_drain();

    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn lost_discovery_records_never_let_a_leader_exit_loss_be_withdrawn() {
    // "No later record" proves nothing when records were dropped.
    let (mut engine, child, _) = counted_leader_exit_loss(76);
    engine.account_unvalidated_discovery(1);
    child.close();

    engine.settle_terminal_drain();

    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn a_system_batch_record_after_removal_keeps_the_removed_loss() {
    // Through the real batch path under system scope: a group record
    // stamped after the exit arrives once the view was already dropped.
    let (mut engine, child, exit_ns) = counted_leader_exit_loss(77);
    let pid = engine.view_table.views[0].pid();
    child.close();

    remove_view_like_retirement(&mut engine, ProcessViewId::for_test(77));
    engine
        .apply_discovery_batch(
            &mut wide_session(),
            vec![group_record_at(
                DISCOVERY_KIND_FUNCTION_LIST_RETURN,
                pid,
                exit_ns + 1,
            )],
            0,
        )
        .unwrap();
    assert!(engine.leader_exit.group_last_record_ns.contains_key(&pid));
    // A later batch prunes stamps to retained pids; the released proof's
    // pid must keep its stamp through it.
    engine
        .apply_discovery_batch(&mut wide_session(), Vec::new(), 0)
        .unwrap();
    assert!(engine.leader_exit.group_last_record_ns.contains_key(&pid));

    engine.settle_terminal_drain();

    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}

#[test]
fn dropped_function_list_records_never_let_a_leader_exit_loss_be_withdrawn() {
    // A BPF-side drop (state failure, bounded read failure, ABI refusal)
    // can hide a survivor's record just like ring loss.
    for drop in 0..3u32 {
        let (mut engine, child, _) = counted_leader_exit_loss(78 + drop);
        match drop {
            0 => engine.publish.counter_snapshot.export_state_failures = 1,
            1 => engine.publish.counter_snapshot.export_bounded_read_failures = 1,
            _ => engine.publish.counter_snapshot.abi_refusals = 1,
        }
        child.close();

        engine.settle_terminal_drain();

        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1, "drop kind {drop}");
    }
}

#[test]
fn leader_exit_records_never_count_as_group_observations() {
    // The exit hooks themselves (kinds 6 and 7) are not member activity.
    let mut engine = Engine::empty();
    engine.note_group_record(&group_record_at(DISCOVERY_KIND_LEADER_EXIT, 7, 100));
    engine.note_group_record(&group_record_at(
        DISCOVERY_KIND_LEADER_EXIT_MAPPINGS,
        7,
        100,
    ));
    assert!(engine.leader_exit.group_last_record_ns.is_empty());
    engine.note_group_record(&group_record_at(DISCOVERY_KIND_LOADER, 7, 0));
    assert_eq!(
        engine.leader_exit.group_last_record_ns.get(&7),
        Some(&u64::MAX),
        "an unstamped record has unknown order and counts as latest"
    );
}

#[test]
fn cgroup_exec_rejects_a_stale_retained_generation() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(35), child.pid()).unwrap();
    let admitted = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(view);
    engine.seed_initial_cgroup_views();
    engine.close_cgroup_admission(ProcessViewId::for_test(35), admitted);
    let pid = child.pid();
    child.close();

    let mut exec: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exec.kind = DISCOVERY_KIND_EXEC;
    exec.pid_tgid = u64::from(pid) << 32;
    exec.hook_ts_ns = admitted.saturating_add(1);
    let mut pending = PendingViewRetirements::new();

    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exec, &mut pending);

    assert!(pending.is_empty());
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(
        engine.cgroup.admitted_cgroup_views[&ProcessViewId::for_test(35)]
            .closed_ns
            .is_some(),
        "a stale reused generation cannot reopen historical admission"
    );
}

/// Mutation caught: returning early when the removal clock is unavailable
/// retains an unauthenticated open interval and rebuild erases its PARTIAL.
#[test]
fn missing_removal_clock_drops_open_admission_and_latches_one_gap() {
    let view = ProcessView::open(ProcessViewId::for_test(36), std::process::id()).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(view);
    engine.seed_initial_cgroup_views();
    let removed = [ProcessViewId::for_test(36)].into_iter().collect();

    engine.update_cgroup_admissions_at_removal(&removed, None);
    engine.update_cgroup_admissions_at_removal(&removed, None);

    assert!(
        !engine
            .cgroup.admitted_cgroup_views
            .contains_key(&ProcessViewId::for_test(36))
    );
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(
        engine
            .cgroup.base_counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "cgroup admission removal")
            .count(),
        1
    );
    rebuild_discovered(&mut engine).unwrap();
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "cgroup admission removal")
            .count(),
        1
    );
    assert_eq!(
        evidence_verdict(&engine.publish.plan, &engine.publish.pinned, &engine.publish.counters).completeness,
        "PARTIAL"
    );
}

/// Mutation caught: deleting a pre-attach stale view before closing its
/// admission makes delayed exits indistinguishable from post-close exits.
#[test]
fn preattach_stale_removal_closes_admission_before_view_deletion() {
    let view = ProcessView::open(ProcessViewId::for_test(37), std::process::id()).unwrap();
    let pid = view.pid();
    let admitted = view.admitted_ns();
    let mut engine = lifecycle_discovered(vec![view]);
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.seed_initial_cgroup_views();

    remove_stale_views(&mut engine, &[ProcessViewId::for_test(37)]).unwrap();

    let closed = engine.cgroup.admitted_cgroup_views[&ProcessViewId::for_test(37)]
        .closed_ns
        .unwrap();
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = admitted;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 0);

    exit.hook_ts_ns = closed.saturating_add(1);
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
}

#[test]
fn outer_batch_coalesces_pre_admission_exit_into_the_admission_gap() {
    let pid = std::process::id();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    let before_the_view = crate::attach::monotonic_ns().unwrap();
    exit.hook_ts_ns = before_the_view;
    let mut session = ScriptedSession::with_records([], 0);

    apply_ordinary_batch(&mut engine, &mut session, vec![exit])
        .expect("accepted admission and deferred exit remain processable");

    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(!engine.unseen.has_unread_end(pid, Some(before_the_view)));
}

#[test]
fn outer_batch_counts_deferred_exit_once_when_no_view_is_admitted() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    child.close();

    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 1;
    let mut session = ScriptedSession::with_records([], 0);

    apply_ordinary_batch(&mut engine, &mut session, vec![exit])
        .expect("a vanished candidate leaves its deferred exit processable");

    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unseen.has_unread_end(pid, Some(1)));
}

/// The end of a program that was read needs no room in a full ledger.
#[test]
fn an_admitted_exit_adds_no_gap_when_the_ledger_is_full() {
    let pid = std::process::id();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    // Later than the tick's walk: a mark of the next one can claim them.
    for index in 0..p11scope_unseen::MAX_UNSEEN as u64 {
        engine.unseen.ended(index as u32 + 1, u64::MAX - index, BTreeSet::new);
    }
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    let mut session = ScriptedSession::default();

    apply_ordinary_batch(&mut engine, &mut session, vec![exit])
        .expect("the accepted admission coalesces despite a full replay ledger");

    // The ends that fill the ledger, and the late admission.
    let filled = p11scope_unseen::MAX_UNSEEN as u64;
    assert_eq!(engine.pid_descendant_gaps(), filled + 1);
    assert!(!engine.unseen.overflowed());
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "cgroup ingress tracking")
            .count(),
        0
    );
}

#[test]
fn cgroup_exits_without_room_are_counted_and_named_once() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    let mut pending = PendingViewRetirements::new();
    for index in 0..=p11scope_unseen::MAX_UNSEEN {
        let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
        exit.kind = DISCOVERY_KIND_LEADER_EXIT;
        exit.pid_tgid = (index as u64 + 1) << 32;
        exit.hook_ts_ns = index as u64 + 1;
        engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    }
    let after_overflow = engine.pid_descendant_gaps();
    let mut replay: DiscoveryRecord = unsafe { std::mem::zeroed() };
    replay.kind = DISCOVERY_KIND_LEADER_EXIT;
    replay.pid_tgid = (p11scope_unseen::MAX_UNSEEN as u64 + 1) << 32;
    replay.hook_ts_ns = p11scope_unseen::MAX_UNSEEN as u64 + 1;
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &replay, &mut pending);
    let mut further: DiscoveryRecord = unsafe { std::mem::zeroed() };
    further.kind = DISCOVERY_KIND_LEADER_EXIT;
    further.pid_tgid = (p11scope_unseen::MAX_UNSEEN as u64 + 2) << 32;
    further.hook_ts_ns = p11scope_unseen::MAX_UNSEEN as u64 + 2;
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &further, &mut pending);
    assert_eq!(after_overflow, p11scope_unseen::MAX_UNSEEN as u64 + 1);
    assert_eq!(engine.pid_descendant_gaps(), after_overflow + 2);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "cgroup ingress tracking")
            .count(),
        1
    );
}

// Packet 6.14 phase 1 (Option A RED): kind-7 leader-exit-mapping summaries.
// A4 engine wiring is deferred, so these dispatch through the existing
// lifecycle path and assert the gap the summary must eventually feed.
// The kind-7 payload shapes below are inert today and lock in each case's
// intent; the mapped/unknown split assertions land with A4's ledger API.
// R57: an exit record is never a completed-observation receipt. Each case
// owns its completed-call ledger (empty: the process exited before its
// first binding) and asserts gap/ledger effects only, never a call join.
const KIND7_EXIT_MAPPINGS: u8 = 7;

fn kind7_exit(pid: u32, hook_ts_ns: u64) -> DiscoveryRecord {
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = KIND7_EXIT_MAPPINGS;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = hook_ts_ns;
    exit
}

fn cgroup_generation_engine() -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine
}

/// 6.14 Option A: an armed cgroup engine classifies kind-7 exit
/// summaries without test-process views.
fn armed_cgroup_engine() -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.arm_extensive(true, CapturePolicy::Allowlisted, None);
    engine
}

/// RED: a kind-7 summary naming one watched slot must count its exit gap
/// (A4 classifies this shape `mapped`).
#[test]
fn leader_exit_mappings_single_slot_marks_gap_mapped() {
    let completed_calls: std::collections::BTreeSet<(u32, u64)> = std::collections::BTreeSet::new();
    let mut engine = cgroup_generation_engine();
    let mut exit = kind7_exit(7101, 11);
    exit.pointers[0] = 3;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(7101, 11));
    assert!(
        completed_calls.is_empty(),
        "R57: no completed call is joined"
    );
}

/// RED: a kind-7 summary with the hooks-refused flag must count its exit
/// gap as `unknown`, never `mapped` (A4).
#[test]
fn leader_exit_mappings_refused_flag_marks_gap_unknown() {
    let completed_calls: std::collections::BTreeSet<(u32, u64)> = std::collections::BTreeSet::new();
    let mut engine = cgroup_generation_engine();
    let mut exit = kind7_exit(7102, 12);
    exit.status_flags = 0x40; // DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED (A3)
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(7102, 12));
    assert!(
        completed_calls.is_empty(),
        "R57: no completed call is joined"
    );
}

/// RED: a kind-7 summary with SHARED_MM and empty slots must count its
/// exit gap as `unknown` (A4).
#[test]
fn leader_exit_mappings_shared_mm_marks_gap_unknown() {
    let completed_calls: std::collections::BTreeSet<(u32, u64)> = std::collections::BTreeSet::new();
    let mut engine = cgroup_generation_engine();
    let mut exit = kind7_exit(7103, 13);
    exit.status_flags = 0x08; // DISCOVERY_STATUS_EXIT_MAP_SHARED_MM (A3)
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(7103, 13));
    assert!(
        completed_calls.is_empty(),
        "R57: no completed call is joined"
    );
}

/// RED: a kind-7 summary with OVERFLOW plus named slots must count its
/// exit gap (A4 still classifies this shape `mapped`: slots win).
#[test]
fn leader_exit_mappings_overflow_with_slots_still_mapped() {
    let completed_calls: std::collections::BTreeSet<(u32, u64)> = std::collections::BTreeSet::new();
    let mut engine = cgroup_generation_engine();
    let mut exit = kind7_exit(7104, 14);
    exit.pointers[0] = 3;
    exit.status_flags = 0x10; // DISCOVERY_STATUS_EXIT_MAP_OVERFLOW (A3)
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(7104, 14));
    assert!(
        completed_calls.is_empty(),
        "R57: no completed call is joined"
    );
}

/// RED: a kind-7 negative whose watch inserted between exec and exit must
/// count its exit gap as `unknown`, failing closed (A4 downgrades it).
#[test]
fn leader_exit_mappings_late_watch_downgrades_negative_to_unknown() {
    let completed_calls: std::collections::BTreeSet<(u32, u64)> = std::collections::BTreeSet::new();
    let mut engine = cgroup_generation_engine();
    let exit = kind7_exit(7105, 15);
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(7105, 15));
    assert!(
        completed_calls.is_empty(),
        "R57: no completed call is joined"
    );
}

/// Guard: the kind-6 inventory build keeps counting its gap unchanged,
/// before and after the kind-7 work.
#[test]
fn leader_exit_mappings_kind6_inventory_build_still_counts_gap() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    child.close();

    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = 1;
    let mut session = ScriptedSession::with_records([], 0);

    apply_ordinary_batch(&mut engine, &mut session, vec![exit])
        .expect("a vanished candidate leaves its deferred exit processable");

    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert!(engine.unmatched_finish_exit_for_test(pid, 1));
}

fn exit_mappings_record(pid: u32, hook_ts_ns: u64) -> DiscoveryRecord {
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT_MAPPINGS;
    exit.pid_tgid = u64::from(pid) << 32;
    exit.hook_ts_ns = hook_ts_ns;
    exit
}

fn observed_exec_record(pid: u32, hook_ts_ns: u64) -> DiscoveryRecord {
    let mut exec: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exec.kind = DISCOVERY_KIND_EXEC;
    exec.pid_tgid = u64::from(pid) << 32;
    exec.hook_ts_ns = hook_ts_ns;
    exec
}
