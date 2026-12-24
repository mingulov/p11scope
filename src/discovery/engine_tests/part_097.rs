
/// Absent-files twin: a kernel without time namespaces exposes none
/// of the three files, so the completed re-arm's final clock check
/// compares and the re-arm is accepted (v0.7.1 bound these rows).
#[test]
fn automatic_exec_completed_rearm_final_clock_absent_files_accepts() {
    let (_fixture, mut engine, mut session, _record) =
        completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
    let candidate = carried_completed_rearm(&mut engine, &mut session);
    let (identities, calls, frontier) = {
        let mut pairs = session.pid_continuity.as_ref().unwrap().borrow_mut();
        pairs.script_completed_clock_origins(None, None, None);
        (
            pairs.identities(),
            pairs.native_attach_calls,
            pairs.completed_frontier(),
        )
    };
    let detach_calls = session
        .detached_slot_indices
        .iter()
        .filter(|slots| !slots.is_empty())
        .count();
    let gap = session.physical_gap_summary();
    assert!(
        engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap()
            .accepted(),
        "absent time-namespace files compare, so the re-arm is accepted"
    );
    let pairs = session.pid_continuity.as_ref().unwrap().borrow();
    assert_eq!(pairs.completed_clock_frontiers, [frontier]);
    assert_eq!(pairs.completed_health_frontiers, [frontier]);
    assert_eq!(pairs.native_attach_calls, calls);
    assert_eq!(pairs.identities(), identities);
    assert_eq!(
        session
            .detached_slot_indices
            .iter()
            .filter(|slots| !slots.is_empty())
            .count(),
        detach_calls
    );
    assert_eq!(session.physical_gap_summary(), gap);
}

/// Unreadable-files twin: files that exist but cannot be read are an
/// unknown offset, never comparable, so the completed re-arm's final
/// clock check refuses exactly like a mismatched or unparseable one.
#[test]
fn automatic_exec_completed_rearm_final_clock_unreadable_refuses() {
    use crate::attach::TimeNsRead::{Present, Unreadable};

    for (label, active, children, offsets) in [
        (
            "unreadable links",
            Unreadable,
            Unreadable,
            Present("monotonic 0 0"),
        ),
        (
            "unreadable offsets",
            Present("time:[7]"),
            Present("time:[7]"),
            Unreadable,
        ),
        ("all unreadable", Unreadable, Unreadable, Unreadable),
    ] {
        let (_fixture, mut engine, mut session, _record) =
            completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
        let candidate = carried_completed_rearm(&mut engine, &mut session);
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        let request = engine.refresh_queue[&pid].clone();
        let (identities, calls) = {
            let mut pairs = session.pid_continuity.as_ref().unwrap().borrow_mut();
            pairs.script_completed_clock_reads(active, children, offsets);
            (pairs.identities(), pairs.native_attach_calls)
        };
        let detach_calls = session
            .detached_slot_indices
            .iter()
            .filter(|slots| !slots.is_empty())
            .count();
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap();
        assert!(outcome.refused(), "{label}: unreadable files refuse");
        assert_eq!(engine.refresh_queue[&pid], request);
        assert_eq!(engine.view_table.exec_rearm_views[&view], Some(request.serial));
        let pairs = session.pid_continuity.as_ref().unwrap().borrow();
        assert_eq!(pairs.completed_clock_frontiers.len(), 1);
        assert_eq!(pairs.native_attach_calls, calls);
        assert_eq!(pairs.identities(), identities);
        assert_eq!(
            session
                .detached_slot_indices
                .iter()
                .filter(|slots| !slots.is_empty())
                .count(),
            detach_calls
        );
    }
}

#[test]
fn automatic_exec_completed_rearm_final_clock_healthy_origin_keeps_current_pairs() {
    let (_fixture, mut engine, mut session, _record) =
        completed_rearm_route(DISCOVERY_EXEC_SAME_TASK_CANDIDATE);
    let candidate = carried_completed_rearm(&mut engine, &mut session);
    let (identities, calls, frontier) = {
        let pairs = session.pid_continuity.as_ref().unwrap().borrow();
        (
            pairs.identities(),
            pairs.native_attach_calls,
            pairs.completed_frontier(),
        )
    };
    let detach_calls = session
        .detached_slot_indices
        .iter()
        .filter(|slots| !slots.is_empty())
        .count();
    let gap = session.physical_gap_summary();
    assert!(
        engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap()
            .accepted()
    );
    let pairs = session.pid_continuity.as_ref().unwrap().borrow();
    assert_eq!(pairs.completed_clock_frontiers, [frontier]);
    assert_eq!(pairs.completed_health_frontiers, [frontier]);
    assert_eq!(pairs.native_attach_calls, calls);
    assert_eq!(pairs.identities(), identities);
    assert_eq!(
        session
            .detached_slot_indices
            .iter()
            .filter(|slots| !slots.is_empty())
            .count(),
        detach_calls
    );
    assert_eq!(session.physical_gap_summary(), gap);
}

#[test]
fn automatic_exec_pid_continuity_same_file_keeps_registered_pairs() {
    for policy in [CapturePolicy::Allowlisted, CapturePolicy::AggregateOnly] {
        let (mut fixture, mut engine, mut session) = continuity_route();
        session.capture_policy = Some(policy);
        let old = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        let admission = engine.view_table.views[0].view_admission();
        let history = engine.publish.capture_facts.history.clone();
        fixture.reexec(false);
        let record = observed_candidate_exec(&engine, &mut session);
        let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        assert!(outcome.required_complete);
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            old,
            "healthy same-file EXEC must retain both exact registered sides"
        );
        assert!(session.detached_slot_indices.iter().all(Vec::is_empty));
        assert!(admission.same_allocation(&engine.view_table.views[0].view_admission()));
        assert_eq!(engine.publish.capture_facts.history.modules, history.modules);
        assert_eq!(engine.publish.capture_facts.history.decoded, history.decoded);
    }
}

#[test]
fn automatic_exec_pid_continuity_different_executable_keeps_unchanged_pairs() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    let old = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    fixture.reexec(true);
    let record = observed_candidate_exec(&engine, &mut session);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities(),
        old,
        "a different executable retaining the held provider must preserve its exact pairs"
    );
    let replacement = fixture.replace_mapped_provider();
    engine.inputs.module_hints.push(replacement);
    let record = observed_candidate_exec(&engine, &mut session);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    let new = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    assert_eq!(new.len(), engine.publish.plan.active_slot_count());
    assert!(
        old.iter()
            .all(|(slot, _, _)| !new.iter().any(|(current, _, _)| current == slot)),
        "a changed real held provider follows its ordinary new/retire delta"
    );
}

/// The `d` reexec execs a copy of the runner; when that exec fails the child
/// exits before the `E` ack. The parent must report the exec failure itself,
/// not a bare EOF at the ack read. Holding the copy open for writing makes
/// the exec deterministically fail with ETXTBSY.
#[test]
#[should_panic(expected = "tabled-runner failed to exec")]
fn reexec_reports_child_exec_failure_instead_of_eof() {
    let (mut fixture, _view, _library) = loaded_tabled_provider();
    fixture.reexec_with_held_copy();
}

fn continuity_exec_class(
    engine: &Engine,
    session: &mut ScriptedSession,
    class: u8,
) -> DiscoveryRecord {
    let mut record = exec_record_for(engine.view_table.views[0].pid());
    record.pid_tgid |= u64::from(engine.view_table.views[0].pid());
    record.case_id = class;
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
fn automatic_exec_pid_continuity_cold_replaced_unknown_rearm() {
    for class in [0, 1, 2] {
        let (_fixture, mut engine, mut session) = continuity_route();
        let old = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        if class == 1 {
            session
                .pid_continuity
                .as_mut()
                .unwrap()
                .borrow_mut()
                .invalidate_generations();
        }
        let record = continuity_exec_class(&engine, &mut session, class);
        assert!(
            apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
        let new = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        assert_ne!(new, old);
        assert_eq!(new.len(), engine.publish.plan.active_slot_count());
        assert!(!engine.view_table.exec_rearm_views.contains_key(&ProcessViewId::for_test(0)));
    }
}

#[test]
fn automatic_exec_pid_continuity_completed_recovery_allows_next_leader() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    fixture.reexec(false);
    let record = continuity_exec_class(&engine, &mut session, 2);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    let recovered = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    let history = engine.publish.capture_facts.history.clone();
    fixture.reexec(false);
    let record = observed_candidate_exec(&engine, &mut session);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities(),
        recovered
    );
    assert_eq!(engine.publish.capture_facts.history.modules, history.modules);
    assert_eq!(engine.publish.capture_facts.history.decoded, history.decoded);
}

#[test]
fn automatic_exec_pid_continuity_dropped_or_secure_exec_cannot_borrow_generation() {
    for lost in [false, true] {
        let (_fixture, mut engine, mut session) = continuity_route();
        let old = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        if lost {
            session.pid_continuity.as_mut().unwrap().borrow_mut().loss = Ok(vec![1]);
            session.counters.ring_loss = 1;
        } else {
            // A secure/unknown EXEC observed first but never dispatched still
            // breaks the old generation; a later ordinary EXEC cannot hide it.
            continuity_exec_class(&engine, &mut session, 0);
        }
        let record = observed_candidate_exec(&engine, &mut session);
        assert!(
            apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
        let recovered = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        assert_ne!(recovered, old);
        let record = observed_candidate_exec(&engine, &mut session);
        assert!(
            apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            recovered
        );
        if lost {
            assert_eq!(engine.capture_facts().discovery_ring_loss, 1);
        }
    }
}

#[test]
fn automatic_exec_pid_continuity_held_exec_requires_exact_first_cursor_key() {
    for condition in 0..10 {
        let (_fixture, mut engine, mut session) = continuity_route();
        let old = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        let mut record = exec_record_for(engine.view_table.views[0].pid());
        record.pid_tgid |= u64::from(engine.view_table.views[0].pid());
        record.case_id = 1;
        match condition {
            0 => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
                let later = observed_candidate_exec(&engine, &mut session);
                assert!(later.hook_ts_ns > record.hook_ts_ns);
            }
            1 => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
            }
            2 => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
                engine.dispatch_lifecycle_record(
                    &mut session,
                    &record,
                    &mut PendingViewRetirements::new(),
                );
                record.hook_ts_ns = 0;
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
            }
            3 => {
                record.hook_ts_ns = session
                    .pid_continuity
                    .as_ref()
                    .unwrap()
                    .borrow()
                    .pair_times(0)
                    .1;
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
            }
            4 => {
                session
                    .pid_continuity
                    .as_ref()
                    .unwrap()
                    .borrow()
                    .scripted_read_clocks([Some(record.hook_ts_ns), Some(record.hook_ts_ns)]);
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
            }
            5 => {
                let mut breaking = record;
                breaking.case_id = 2;
                breaking.hook_ts_ns = session
                    .pid_continuity
                    .as_ref()
                    .unwrap()
                    .borrow()
                    .pair_times(0)
                    .0;
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(breaking);
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
            }
            6 => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .preflight_change = Some(crate::attach::PreflightChange::Observation);
            }
            7 => {
                let mut later = record;
                later.hook_ts_ns += 1;
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(later);
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
            }
            8 => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .raw_fault();
            }
            _ => {
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .observe(record);
                session
                    .pid_continuity
                    .as_mut()
                    .unwrap()
                    .borrow_mut()
                    .busy_frontier();
            }
        }
        let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        let new = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        assert!(
            new != old || !outcome.required_complete,
            "ambiguous/held/strict-equality input {condition} cannot complete by preservation"
        );
    }
}

#[test]
fn automatic_exec_pid_continuity_renewal_and_settlement_keep_serviced_serial() {
    let (_fixture, mut engine, mut session) = continuity_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    let record = observed_candidate_exec(&engine, &mut session);
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut session, &record, &mut pending);
    let first = engine.refresh_queue[&pid].clone();
    assert!(first.exec_binding.is_some());
    assert!(engine.request_refresh(pid, Some(u64::MAX)));
    assert_eq!(engine.refresh_queue[&pid], first);
    assert!(engine.request_refresh_consumed(pid, Some(u64::MAX)));
    let second = engine.refresh_queue[&pid].clone();
    assert!(second.serial > first.serial);
    assert!(second.exec_binding.is_none());
    assert_eq!(second.first_seen_ns, first.first_seen_ns);
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(second.serial));
    engine.complete_refresh_requests(&BTreeMap::from([(pid, first.serial)]), &BTreeSet::new());
    assert_eq!(engine.refresh_queue[&pid], second);
    let record = observed_candidate_exec(&engine, &mut session);
    engine.dispatch_lifecycle_record(&mut session, &record, &mut pending);
    let bound = engine.refresh_queue[&pid].clone();
    assert!(bound.exec_binding.is_some());
    let mut wrong = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
    wrong.attach(&engine.publish.plan.slots, &engine.publish.pinned).unwrap();
    let record = observed_candidate_exec(&engine, &mut session);
    engine.dispatch_lifecycle_record(&mut session, &record, &mut pending);
    let bound = engine.refresh_queue[&pid].clone();
    wrong.observe(record);
    assert!(
        wrong
            .bind(&engine.view_table.views[0], bound.serial, &record)
            .is_some(),
        "the wrong Session has its own otherwise valid observed key"
    );
    assert!(
        wrong
            .prepare(
                bound.exec_binding.as_ref().unwrap(),
                &engine.view_table.views[0],
                bound.serial,
                &engine.publish.plan.slots,
                &[],
                &engine.publish.pinned
            )
            .is_none(),
        "reused numeric domain must not borrow another observer allocation"
    );
    let fresh_view = ProcessView::open(view, pid).unwrap();
    let candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine.publish.modules.iter().map(|m| m.scanned.clone()).collect(),
            Vec::new(),
        )
        .unwrap();
    assert!(
        session
            .prepare_preservation(
                bound.exec_binding.as_ref().unwrap(),
                &fresh_view,
                bound.serial,
                &candidate.plan.slots,
                &[],
                &candidate.pinned
            )
            .is_none(),
        "new admission allocation cannot borrow custody"
    );
    let prepared = engine
        .prepare_exec_rearm(&mut session, view, bound.serial, &candidate)
        .unwrap();
    assert!(prepared.preservation.is_some());
    assert!(engine.request_refresh_consumed(pid, Some(u64::MAX)));
    let renewed = engine.refresh_queue[&pid].clone();
    let mut candidate = candidate;
    assert!(!engine.consume_exec_rearm(&mut candidate, prepared));
    assert!(candidate.delta.replace.is_empty());
    engine.settle_exec_rearms([(view, bound.serial)]);
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(renewed.serial));
    let mut moot = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine.publish.modules.iter().map(|m| m.scanned.clone()).collect(),
            Vec::new(),
        )
        .unwrap();
    moot.delta.replace = moot.plan.slots.clone();
    assert!(
        engine
            .lower_exec_rearms(
                &mut session,
                &mut moot,
                &BTreeSet::from([view]),
                &BTreeMap::from([(pid, bound.serial)])
            )
            .is_empty(),
        "an old serviced serial cannot settle the ordinary-delta moot branch"
    );
    let current_record = observed_candidate_exec(&engine, &mut session);
    engine.dispatch_lifecycle_record(&mut session, &current_record, &mut pending);
    let serial = engine.refresh_queue[&pid].serial;
    let mut carried = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine.publish.modules.iter().map(|m| m.scanned.clone()).collect(),
            Vec::new(),
        )
        .unwrap();
    let prepared = engine
        .prepare_exec_rearm(&mut session, view, serial, &carried)
        .unwrap();
    assert!(prepared.preservation.is_some());
    assert!(engine.consume_exec_rearm(&mut carried, prepared));
    let newer = observed_candidate_exec(&engine, &mut session);
    engine.dispatch_lifecycle_record(&mut session, &newer, &mut pending);
    let newest = engine.refresh_queue[&pid].clone();
    let old_pairs = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    let outcome = engine
        .apply_candidate(&mut session, carried, &mut true, false, &[])
        .unwrap();
    assert!(outcome.refused());
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities(),
        old_pairs
    );
    engine.settle_exec_rearms([(view, serial)]);
    assert_eq!(engine.view_table.exec_rearm_views[&view], Some(newest.serial));
    assert_eq!(engine.refresh_queue[&pid], newest);
    engine.refresh_queue.set_last_serial_for_test(u64::MAX);
    let refused = observed_candidate_exec(&engine, &mut session);
    engine.dispatch_lifecycle_record(&mut session, &refused, &mut pending);
    assert!(engine.refresh_queue[&pid].exec_binding.is_none());
    assert_eq!(engine.view_table.exec_rearm_views[&view], None);
    let (_fixture, mut engine, mut session) = continuity_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    // Pinned pressure: the pending-refresh relief evicts only ownerless
    // departed entries, so pin every filled request to a foreign owner no
    // view carries. The live EXEC below must still be refused by a
    // genuinely full queue; departed-fill admission is pinned separately
    // by late_holder_refresh_queues_past_departed_pending.
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(engine.request_refresh_consumed_for_view(
            FAKE_PID_FLOOR + offset,
            Some(1),
            ProcessViewId::for_test(u32::MAX)
        ));
    }
    let record = observed_candidate_exec(&engine, &mut session);
    engine.dispatch_lifecycle_record(&mut session, &record, &mut PendingViewRetirements::new());
    assert!(!engine.refresh_queue.contains_key(&pid));
    assert_eq!(
        engine.view_table.exec_rearm_views[&view], None,
        "full queue grants no previous positive binding"
    );
    engine.refresh_queue.clear_for_test();
    assert!(engine.request_refresh(pid, Some(2)));
    assert!(engine.refresh_queue[&pid].exec_binding.is_none());
    assert_eq!(
        engine.view_table.exec_rearm_views[&view],
        Some(engine.refresh_queue[&pid].serial)
    );
}

#[test]
fn automatic_exec_pid_continuity_apply_recheck_refuses_before_mutation() {
    for condition in 0..8 {
        let (_fixture, mut engine, mut session) = continuity_route();
        let token = crate::run::mint_test_stop_token(false);
        let cancel = token.clone_inner();
        engine.set_cancel_flag(token);
        let change = match condition {
            0 => crate::attach::PreflightChange::Producer,
            1 => crate::attach::PreflightChange::Observation,
            2 => crate::attach::PreflightChange::Health,
            3 => crate::attach::PreflightChange::Registration,
            4 => crate::attach::PreflightChange::Stop,
            5 => crate::attach::PreflightChange::Clock,
            6 => crate::attach::PreflightChange::Exit(engine.view_table.views[0].pid()),
            _ => crate::attach::PreflightChange::Cancel(cancel),
        };
        let old = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        let detach_count = session.detached_slot_indices.len();
        let replacement_count = session.replaced_slot_indices.len();
        let record = observed_candidate_exec(&engine, &mut session);
        session
            .pid_continuity
            .as_mut()
            .unwrap()
            .borrow_mut()
            .preflight_change = Some(change);
        let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        assert!(!outcome.required_complete, "late proof failure must defer");
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            old
        );
        assert_eq!(
            session.detached_slot_indices.len(),
            detach_count,
            "final recheck precedes any static detach call"
        );
        assert_eq!(session.replaced_slot_indices.len(), replacement_count);
        assert!(engine.refresh_queue.contains_key(&engine.view_table.views[0].pid()));
        assert!(engine.view_table.exec_rearm_views.contains_key(&engine.view_table.views[0].id()));
        if condition == 0 {
            session
                .pid_continuity
                .as_mut()
                .unwrap()
                .borrow_mut()
                .raw_fault();
            assert!(
                apply_ordinary_batch(&mut engine, &mut session, Vec::new())
                    .unwrap()
                    .required_complete
            );
            assert_ne!(
                session
                    .pid_continuity
                    .as_ref()
                    .unwrap()
                    .borrow()
                    .identities(),
                old,
                "a later batch performs fresh conservative lowering after frontier refusal"
            );
            assert!(engine.refresh_queue.is_empty());
        }
    }
}
