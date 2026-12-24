
#[test]
fn automatic_exec_physical_gap_public_terminal_only_cannot_publish_recovered_history() {
    let (_fixture, mut engine, mut session) = continuity_route();
    let record = continuity_exec_class(&engine, &mut session, 2);
    let native_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .stop_word = p11scope_ebpf_common::STOP_GATE_STOP;
    session.pid_continuity.as_ref().unwrap().borrow().terminal();
    let mut collect = |_: &mut dyn EngineSession| Ok((Vec::new(), 0));
    engine
        .apply_discovery_batch_with(
            &mut session,
            vec![record],
            0,
            false,
            true,
            &mut collect,
            None,
        )
        .unwrap();
    assert_eq!(session.physical_gap_summary().episodes, 0);
    assert_physical_gap_public_categories(&engine, &[]);

    // Cleanup can detach original registered pairs, but cannot attach/seal
    // fresh pairs. Even projecting that real cleanup summary cannot claim recovery.
    let slots = engine.publish.plan.slots.clone();
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .detach(&slots);
    assert!(session.physical_gap_summary().open);
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls,
        native_before
    );
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .is_empty()
    );
    engine.sync_physical_gap(&session);
    record_object_skips(
        &mut engine.publish.plan,
        &engine.publish.counters.object_skips,
        &mut engine
            .publish.capture_facts
            .visible_history_mut()
            .scan_gap_tombstones,
    );
    assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);
}

fn settle_cold_leader_exit(engine: &mut Engine) {
    let mut additions = true;
    let mut closure = PauseClosure::new(true);
    engine.settle_leader_exit_assessments(
        &engine.leader_exit.pending_leader_exit_views.clone(),
        &mut PendingViewRetirements::new(),
        &mut additions,
        &mut closure,
    );
    assert!(
        !additions,
        "loss or unresolved identity closes this opportunity"
    );
    assert!(!closure.required_complete());
}

#[test]
fn automatic_exec_cold_leader_exit_unknown_equal_later_order_refuses() {
    for condition in 0..5 {
        let (_fixture, mut engine, session, exec) = cold_leader_exit_bound_route();
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        let extra = match condition {
            0 => None,
            1 => Some(0),
            2 => Some(exec.hook_ts_ns),
            3 => Some(exec.hook_ts_ns + 1),
            _ => Some(exec.hook_ts_ns - 1),
        };
        if condition == 4 {
            engine.queue_leader_exit_assessment(view, None);
        }
        engine.queue_leader_exit_assessment(view, extra);
        let order = engine.leader_exit.pending_leader_exit_order[&view];
        assert!(!engine.pid_exec_after_leader_exit(view, pid, order));
        let before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        settle_cold_leader_exit(&mut engine);
        assert!(
            !engine.refresh_queue.contains_key(&pid),
            "ordering case {condition}"
        );
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
        assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            before
        );
    }
}

#[test]
fn automatic_exec_cold_leader_exit_changed_request_refuses() {
    for condition in 0..9 {
        let (_fixture, mut engine, mut session, exec) = cold_leader_exit_bound_route();
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        let original = engine.refresh_queue[&pid].clone();
        match condition {
            0 => engine.refresh_queue.get_mut(&pid).unwrap().exec_binding = None,
            1 => engine.refresh_queue.get_mut(&pid).unwrap().exec_hook_ts_ns = None,
            2 => engine.refresh_queue.get_mut(&pid).unwrap().serial += 1,
            3 => {
                engine.refresh_queue.get_mut(&pid).unwrap().owner = Some(ProcessViewId::for_test(view.get() + 1))
            }
            4 => {
                engine.view_table.exec_rearm_views.remove(&view);
            }
            5 => {
                engine.view_table.exec_rearm_views.insert(view, None);
            }
            6 => {
                assert!(engine.request_refresh_consumed(pid, Some(u64::MAX)));
            }
            7 => {
                engine.refresh_queue.remove_for_test(&pid);
                assert!(engine.request_refresh(pid, None));
            }
            _ => {
                // Actual unclassified adapter: the next consumed record cannot
                // bind to a PID Session, and carries no positive clock proof.
                session.pid_continuity = None;
                let mut unknown = exec;
                unknown.case_id = p11scope_ebpf_common::DISCOVERY_EXEC_UNKNOWN;
                unknown.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
                assert!(valid_discovery_record(&unknown));
                engine.dispatch_lifecycle_record(
                    &mut session,
                    &unknown,
                    &mut PendingViewRetirements::new(),
                );
                assert!(engine.refresh_queue[&pid].exec_binding.is_none());
                assert!(engine.refresh_queue[&pid].exec_hook_ts_ns.is_none());
            }
        }
        let changed = engine.refresh_queue[&pid].clone();
        assert!(!engine.pid_exec_after_leader_exit(
            view,
            pid,
            engine.leader_exit.pending_leader_exit_order[&view]
        ));
        let native_before = session
            .pid_continuity
            .as_ref()
            .map(|s| s.borrow().native_attach_calls);
        settle_cold_leader_exit(&mut engine);
        if condition == 3 {
            assert_eq!(
                engine.refresh_queue[&pid], changed,
                "another owner's request is never removed"
            );
        } else {
            assert!(
                !engine.refresh_queue.contains_key(&pid),
                "request case {condition}"
            );
        }
        if condition == 6 {
            assert!(changed.serial > original.serial);
            assert_eq!(changed.first_seen_ns, original.first_seen_ns);
        }
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .map(|s| s.borrow().native_attach_calls),
            native_before
        );
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
        assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
    }
}

#[test]
fn automatic_exec_cold_leader_exit_all_older_exits_recover_once() {
    let (_fixture, mut engine, mut session, exec) = cold_leader_exit_bound_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let original = engine.refresh_queue[&pid].clone();
    let first_exit = engine.leader_exit.pending_leader_exit_order[&view].unwrap();
    assert!(first_exit < exec.hook_ts_ns - 1);
    engine.queue_leader_exit_assessment(view, Some(exec.hook_ts_ns - 1));
    engine.queue_leader_exit_assessment(view, Some(first_exit));
    assert_eq!(
        engine.leader_exit.pending_leader_exit_order[&view],
        Some(exec.hook_ts_ns - 1)
    );
    settle_cold_leader_exit(&mut engine);
    assert_eq!(engine.refresh_queue[&pid], original);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    let detaches = session
        .detached_slot_indices
        .iter()
        .filter(|s| !s.is_empty())
        .count();
    assert_eq!(
        detaches, 1,
        "all older EXITs still owe one physical recovery"
    );
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(!engine.view_table.exec_rearm_views.contains_key(&view));
    engine.queue_leader_exit_assessment(view, Some(first_exit));
    settle_cold_leader_exit(&mut engine);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert_eq!(
        session
            .detached_slot_indices
            .iter()
            .filter(|s| !s.is_empty())
            .count(),
        detaches
    );
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 1,
        "the same view's loss is counted once"
    );
}

#[test]
fn automatic_exec_cold_leader_exit_stop_terminal_cancel_never_mutates() {
    for condition in 0..4 {
        let (_fixture, mut engine, mut session, _exec) = cold_leader_exit_bound_route();
        match condition {
            0 => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .stop_word = p11scope_ebpf_common::STOP_GATE_STOP
            }
            1 => session
                .pid_continuity
                .as_mut()
                .unwrap()
                .borrow_mut()
                .terminal(),
            2 => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .producers_detached = true
            }
            _ => {
                engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
            }
        }
        let before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        let native_before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls;
        let maps_before = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .target_map_prepares;
        for _ in 0..2 {
            let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
            assert!(!outcome.required_complete, "stopped case {condition}");
        }
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            before
        );
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .native_attach_calls,
            native_before
        );
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .target_map_prepares,
            maps_before
        );
        assert!(!session.detached_slot_indices.iter().any(|s| !s.is_empty()));
    }
}

#[test]
fn automatic_exec_cold_leader_exit_ended_original_prunes_order() {
    let (mut fixture, mut engine, mut session, _exec) = cold_leader_exit_bound_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let native_before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(engine.view_table.views.is_empty());
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert!(!engine.view_table.exec_rearm_views.contains_key(&view));
    assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
    assert_eq!(
        engine.leader_exit.task_uprobe_link_losses, 0,
        "proven whole-group exit stays expected"
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls,
        native_before
    );
}

#[test]
fn automatic_exec_cold_leader_exit_unavailable_view_defers_and_terminal_prunes() {
    let (_fixture, mut engine, session, _exec) = cold_leader_exit_bound_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let request = engine.refresh_queue[&pid].clone();
    let order = engine.leader_exit.pending_leader_exit_order[&view];
    let retained = std::mem::take(&mut engine.view_table.views);
    settle_cold_leader_exit(&mut engine);
    assert_eq!(engine.refresh_queue[&pid], request);
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&view));
    assert_eq!(engine.leader_exit.pending_leader_exit_order[&view], order);
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    engine.view_table.views = retained;
    assert!(engine.view_table.views[0].still_the_same());
    engine.settle_terminal_drain();
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    engine.settle_terminal_drain();
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    assert!(!session.detached_slot_indices.iter().any(|s| !s.is_empty()));
}

#[test]
fn automatic_exec_cold_leader_exit_system_cgroup_keep_prior_policy() {
    for system in [true, false] {
        let (_fixture, mut engine, session, _exec) = cold_leader_exit_bound_route();
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        let (cgroup, _dir) = engine_over_cgroup_naming(&[pid]);
        engine.inputs.scope = if system { Scope::System } else { cgroup.inputs.scope };
        assert!(!engine.pid_exec_after_leader_exit(
            view,
            pid,
            engine.leader_exit.pending_leader_exit_order[&view]
        ));
        settle_cold_leader_exit(&mut engine);
        assert!(!engine.refresh_queue.contains_key(&pid));
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
        assert!(!session.detached_slot_indices.iter().any(|s| !s.is_empty()));
    }
}

fn observed_candidate_exec(engine: &Engine, session: &mut ScriptedSession) -> DiscoveryRecord {
    let mut record = exec_record_for(engine.view_table.views[0].pid());
    record.case_id = p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE;
    record.pid_tgid |= u64::from(engine.view_table.views[0].pid());
    assert!(valid_discovery_record(&record));
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .observe(record);
    record
}

#[test]
fn automatic_exec_provider_mapped_before_loader_rearm_is_caught_without_loader_hit() {
    use std::cell::RefCell;
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::rc::Rc;

    let (mut fixture, mut engine, mut session) = continuity_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let original_admission = engine.view_table.views[0].view_admission();
    let additional = compile_tabled_provider(fixture.dir.path(), "tabled-replacement");
    engine.inputs.module_hints.push(additional.clone());
    fixture.reexec(false);
    let exec = observed_candidate_exec(&engine, &mut session);
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.path != additional)
    );

    // Keep the child's pipe ends alive outside the one-shot callback. The
    // additional provider maps after the full rescan and before the loader's
    // first link is installed, so no observed loader event can request it.
    let input = Rc::new(RefCell::new(fixture.child.stdin.take().unwrap()));
    let output = Rc::new(RefCell::new(fixture.child.stdout.take().unwrap()));
    let load_input = Rc::clone(&input);
    let load_output = Rc::clone(&output);
    let mapped_provider = additional.clone();
    session.before_dynamic_loader_attach = Some(Box::new(move || {
        load_input.borrow_mut().write_all(b"a").unwrap();
        let mut output = load_output.borrow_mut();
        assert!(
            system_scope_poll_fd(output.as_raw_fd(), std::time::Duration::from_secs(5)).unwrap()
        );
        let mut ack = [0];
        output.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *b"A");
        wait_tabled_mapping(pid, &mapped_provider);
    }));

    let refreshed = engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, vec![exec]))
        .unwrap();
    assert!(refreshed.required_complete);
    assert!(session.before_dynamic_loader_attach.is_none());
    let armed = engine.loader_registry.ids_for_view(view);
    assert_eq!(armed.len(), 1);
    assert_eq!(engine.capture_facts().loader_discovery.hits, 0);
    assert!(engine.refresh_queue.is_empty());
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.path != additional)
    );
    let loader_attaches = session.dynamic_loader_attach_calls;
    let retired_contexts = session.detached.clone();

    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    let provider = engine
        .publish.modules
        .iter()
        .find(|module| module.scanned.view == view && module.scanned.path == additional)
        .expect(
            "the first eligible empty frame must catch the provider mapped during loader rearm",
        );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| { slot.object == provider.object && engine.publish.plan.is_active(slot.index) })
    );
    assert_eq!(engine.loader_registry.ids_for_view(view), armed);
    assert_eq!(session.dynamic_loader_attach_calls, loader_attaches);
    assert_eq!(session.detached, retired_contexts);
    assert_eq!(engine.capture_facts().loader_discovery.hits, 0);
    assert!(
        engine.view_table.views[0]
            .view_admission()
            .same_allocation(&original_admission)
    );
    assert!(engine.view_table.views[0].still_the_same());
    assert_eq!(engine.capture_facts().attach_gap_ms, None);
    assert_eq!(engine.publish.counters.object_skips.iter().filter(|skip| skip.reason == "a provider was first observed after loader rearm; calls across the unarmed window and before attachment are unknown").count(), 1);
    let scans = engine.loader.loader_memory_scan_attempts;
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    assert_eq!(engine.loader.loader_memory_scan_attempts, scans);
    assert_eq!(engine.capture_facts().loader_discovery.hits, 0);
}

fn loader_arm_catchup_route() -> (
    TabledSeedProvider,
    Engine,
    ScriptedSession,
    PendingLoaderScanKey,
) {
    let (mut fixture, mut engine, mut session) = continuity_route();
    fixture.reexec(false);
    let exec = observed_candidate_exec(&engine, &mut session);
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, vec![exec]))
        .unwrap();
    assert_eq!(engine.loader.pending_loader_arm_scans.len(), 1);
    let key = *engine.loader.pending_loader_arm_scans.iter().next().unwrap();
    (fixture, engine, session, key)
}

fn service_arm_catchup_only(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    additions: bool,
    records_pending: bool,
) -> DiscoveryRecordOutcome {
    engine
        .with_live_frame(|engine| {
            engine
                .service_loader_arm_scans(
                    engine.loader.pending_loader_arm_scans.clone(),
                    session,
                    &mut { additions },
                    &mut PendingViewRetirements::new(),
                    records_pending,
                )
                .map_err(anyhow::Error::from)
        })
        .unwrap()
}

/// Every scope owes one look after a hook came back: the process may have
/// loaded a library in between. A look that never ran is named at the end.
#[test]
fn a_returned_loader_hook_owes_one_look_under_system_scope() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let mut pending = PendingViewRetirements::new();
    engine.inputs.scope = Scope::System;
    engine
        .with_live_frame(|engine| {
            engine.retire_loader_contexts(
                key.view,
                &mut TerminalSelectionHandoffs::new(),
                &mut session,
                &mut true,
                &mut pending,
                &mut |_: &mut dyn EngineSession| Ok((Vec::new(), 0)),
                &mut PauseClosure::new(true),
            )?;
            assert!(engine.loader.pending_loader_arm_scans.is_empty());
            engine
                .arm_loader_for_view(0, &mut session, &mut true, &mut pending)
                .map_err(|error| anyhow!("{error:?}"))?;
            Ok(())
        })
        .unwrap();
    let owed: Vec<_> = engine.loader.pending_loader_arm_scans.iter().collect();
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].view, key.view);
    assert_ne!(owed[0].context, key.context);

    engine.name_owed_arm_scans();
    engine.name_owed_arm_scans();
    let named = |skip: &&Skipped| {
        skip.reason == "the capture ended before the one-shot loader-arm catch-up scan"
    };
    assert_eq!(engine.publish.counters.object_skips.iter().filter(named).count(), 1);
}

#[test]
fn automatic_exec_loader_arm_catchup_empty_scan_preserves_timing_and_never_churns() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let timing = engine.timings.clone();
    let gap = engine.capture_facts().attach_gap_ms;
    let native_calls = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .native_attach_calls;
    let dynamic_calls = session.dynamic_attach_calls.clone();
    let retired = session.detached.clone();
    let before = engine.loader.loader_memory_scan_attempts;
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(outcome.required_complete());
    assert_eq!(engine.loader.loader_memory_scan_attempts, before + 1);
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(engine.timings, timing);
    assert_eq!(engine.capture_facts().attach_gap_ms, gap);
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .native_attach_calls,
        native_calls
    );
    assert_eq!(session.dynamic_attach_calls, dynamic_calls);
    assert_eq!(session.detached, retired);
    assert_eq!(engine.loader_registry.ids_for_view(key.view), [key.context]);
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert_eq!(engine.loader.loader_memory_scan_attempts, before + 1);
    assert_eq!(engine.capture_facts().loader_discovery.hits, 0);
}

/// Catch-up re-pin race (fix2, Devin #1; fix5 exit-wins): the member
/// exits after the revalidation check passes (live) but before the re-pin
/// runs. The pin fails after a proven exit, so the service stays silent
/// (no fabricated live-loss gap) and returns Ok (never fatal); a later
/// live catch-up still succeeds.
#[test]
fn loader_arm_catchup_repin_race_exit_between_revalidate_and_repin_is_silent_not_fatal() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let pid = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == key.view)
        .expect("key view")
        .pid();
    // Kill lands after revalidation (which sees the live target) and
    // before the re-pin (which meets the reaped pid).
    engine.loader.kill_pid_between_revalidate_and_repin_for_test = Some(pid);
    // The completed scan's evidence seals at the re-pin failure (kept
    // evidence); only the catch-up gap stays silent on proven exit.
    engine.loader.inject_loader_scan_counters_for_test = Some(DiscoveryCounters {
        scan_ms: 9,
        object_skips: vec![Skipped {
            subject: "live loader memory discovery".into(),
            reason: "repin race marker row".into(),
        }],
        ..DiscoveryCounters::default()
    });
    let ms_before = engine.publish.counters.scan_ms;
    let outcome = engine
        .with_live_frame(|engine| {
            engine
                .service_loader_arm_scans(
                    engine.loader.pending_loader_arm_scans.clone(),
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    false,
                )
                .map_err(anyhow::Error::from)
        })
        .expect("a re-pin race against a proven exit stays silent, never fatal");
    let _ = fixture.child.wait();
    assert!(outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        0,
        "no live-loss gap for a proven exit"
    );
    assert_eq!(
        engine.publish.counters.scan_ms,
        ms_before.saturating_add(9),
        "the completed scan's telemetry seals before the silent settle"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| { skip.reason == "repin race marker row" })
            .count(),
        1,
        "the completed scan's rows seal before the silent settle: {:?}",
        engine.publish.counters.object_skips
    );
    // Production retires the reaped victim before later work proceeds;
    // drive that here so the peer arm meets a clean candidate.
    engine.queue_retirement(
        key.view,
        RetirementCause::ExpectedRemoval,
        &mut PendingViewRetirements::new(),
    );
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    // Later live catch-up still attaches and counts.
    let (peer_pid, _) = fixture.spawn_peer("tabled-sibling");
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap());
    let peer_position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == ProcessViewId::for_test(1))
        .expect("peer view index");
    engine
        .arm_loader_for_view(
            peer_position,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let peer_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    let peer_key = PendingLoaderScanKey {
        view: ProcessViewId::for_test(1),
        context: peer_context,
    };
    engine.loader.pending_loader_arm_scans.insert(peer_key);
    let gaps_before = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
        .count();
    let outcome = engine
        .with_live_frame(|engine| {
            engine
                .service_loader_arm_scans(
                    engine.loader.pending_loader_arm_scans.clone(),
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    false,
                )
                .map_err(anyhow::Error::from)
        })
        .unwrap();
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        gaps_before,
        "the later live catch-up files no gap"
    );
    assert!(outcome.required_complete());
}

/// Catch-up scan kill (fix2, item 5): the member exits after its arm
/// validated but before the catch-up scan runs (kill hook at scan start).
/// The scan meets the reaped pid and succeeds vacuously (empty); like the
/// pre-scan exit check, a death before any scan work is the ordinary silent
/// end — Ok, no gap, never fatal. A later live catch-up still succeeds.
#[test]
fn loader_arm_catchup_scan_kill_is_silent_not_fatal() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let pid = engine
        .view_table.views
        .iter()
        .find(|view| view.id() == key.view)
        .expect("key view")
        .pid();
    engine.loader.kill_pid_before_loader_scan_for_test = Some(pid);
    let outcome = engine
        .with_live_frame(|engine| {
            engine
                .service_loader_arm_scans(
                    engine.loader.pending_loader_arm_scans.clone(),
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    false,
                )
                .map_err(anyhow::Error::from)
        })
        .expect("a catch-up scan kill never fails the capture");
    let _ = fixture.child.wait();
    assert!(outcome.required_complete());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        0,
        "a death before scan work stays silent (ordinary end)"
    );
    // Production retires the reaped victim before later work proceeds.
    engine.queue_retirement(
        key.view,
        RetirementCause::ExpectedRemoval,
        &mut PendingViewRetirements::new(),
    );
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    let (peer_pid, _) = fixture.spawn_peer("tabled-sibling");
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap());
    let peer_position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == ProcessViewId::for_test(1))
        .expect("peer view index");
    engine
        .arm_loader_for_view(
            peer_position,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    let peer_context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    let peer_key = PendingLoaderScanKey {
        view: ProcessViewId::for_test(1),
        context: peer_context,
    };
    engine.loader.pending_loader_arm_scans.insert(peer_key);
    let gaps_before = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
        .count();
    let outcome = engine
        .with_live_frame(|engine| {
            engine
                .service_loader_arm_scans(
                    engine.loader.pending_loader_arm_scans.clone(),
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    false,
                )
                .map_err(anyhow::Error::from)
        })
        .unwrap();
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
            .count(),
        gaps_before,
        "the later live catch-up files no gap"
    );
    assert!(outcome.required_complete());
}
