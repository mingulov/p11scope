
/// T4 helper (G23): `count` accepted providers, generalizing
/// `engine_with_one_accepted_provider`. Each child is accepted under its own
/// PID scope exactly like the single helper; the engine ends in System scope.
fn engine_with_accepted_providers(count: usize) -> (Vec<SystemScopeChildGuard>, Engine) {
    let mut guards = Vec::new();
    let mut engine = Engine::empty();
    for index in 0..count {
        // Custody before readiness: the spawn is constructed inside
        // the guard, so a fallible step never precedes custody.
        let guard = SystemScopeChildGuard::new(
            std::process::Command::new("sleep")
                .arg("600")
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        wait_sleep_child_settled(guard.pid());
        engine.inputs.scope = Scope::Pid(guard.pid());
        let view = ProcessView::open(ProcessViewId::for_test(3 + index as u32), guard.pid()).unwrap();
        let modules = child_provider_modules(&view);
        engine.view_table.views.push(view);
        let pins = pin_test_modules(&engine.view_table.views[index], &modules[..1]);
        let candidate = engine
            .live_candidate(pins, vec![modules[0].clone()], Vec::new())
            .unwrap();
        let mut session = ScriptedSession::default();
        let mut additions = true;
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut additions, false, &[])
            .unwrap();
        assert!(outcome.accepted(), "provider {index} is accepted whole");
        guards.push(guard);
    }
    engine.view_table.ids.set_next(engine.view_table.ids.next().max(3 + count as u32));
    engine.inputs.scope = Scope::System;
    assert_eq!(engine.view_table.views.len(), count);
    (guards, engine)
}

#[test]
fn collected_graph_barrier_fences_records_and_assessments() {
    // First half: a live graph fences a queued record and a pending
    // assessment; both advance in original order after Done.
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let mut session = ScriptedSession::default();
    // T4b real native transfer needs a carrier: without one the graph
    // refuses before mutation and stays pending per §1.9 (it only
    // reached Done under T4's vacuous advance). Setup only; every
    // assertion below is unchanged.
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    assert!(
        engine
            .retire.retirement_intents
            .insert(view, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    assert!(engine.retire.ready_expected_removals.insert(view));
    // Credit 1: the named intent requests the graph.
    let first = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(first.pending);
    assert!(engine.graph.collected_graph_requested);
    assert_eq!(engine.graph.collected_graphs_created, 0);
    // Drive until the graph reaches Pins.
    for _ in 0..8 {
        if engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Pins)
        {
            break;
        }
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
    }
    assert!(
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Pins),
        "the graph must reach Pins"
    );
    assert_eq!(engine.graph.collected_graphs_created, 1);
    // Two unnamed views: W's exit is already a pending assessment, U's exit
    // arrives as a record while the graph lives.
    // Custody before readiness: each spawn is constructed inside its
    // guard, so custody precedes the fallible settle wait below.
    let mut w_guard = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(w_guard.pid());
    let mut u_guard = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(u_guard.pid());
    let w = ProcessView::open(ProcessViewId::for_test(4), w_guard.pid()).unwrap();
    let u = ProcessView::open(ProcessViewId::for_test(5), u_guard.pid()).unwrap();
    let (w_id, u_id) = (w.id(), u.id());
    engine.view_table.views.push(w);
    engine.view_table.views.push(u);
    assert!(
        engine
            .dispatch_lifecycle_record(
                &mut session,
                &collected_finish_leader_exit(w_guard.pid()),
                &mut PendingViewRetirements::new()
            )
            .is_none()
    );
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&w_id));
    w_guard.reap().unwrap();
    u_guard.reap().unwrap();
    // The record queues behind the live graph instead of dispatching.
    engine
        .service_collected_finish_records(
            &mut session,
            vec![collected_finish_leader_exit(u_guard.pid())],
            0,
            1,
        )
        .unwrap();
    assert_eq!(engine.intake.pending_discovery_records.len(), 1);
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&w_id));
    assert!(!engine.leader_exit.pending_leader_exit_views.contains(&u_id));
    // Neither advances until Done. The drive waits on the async worker
    // close instead of racing it with a fixed count (256 flaked once in
    // a 39-test battery, solo green); every assertion is unchanged.
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        if engine.graph.collected_graph.is_none() {
            return true;
        }
        assert_eq!(engine.intake.pending_discovery_records.len(), 1);
        assert!(engine.leader_exit.pending_leader_exit_views.contains(&w_id));
        assert!(!engine.leader_exit.pending_leader_exit_views.contains(&u_id));
        assert_eq!(engine.graph.collected_graphs_created, 1);
        false
    });
    assert_eq!(engine.intake.pending_discovery_records.len(), 1);
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&w_id));
    // After Done the record dispatches first, queueing U's assessment behind W's.
    engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&w_id));
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&u_id));
    assert_eq!(engine.graph.collected_graphs_created, 1);
    // Then the assessments settle in original order: W before U.
    engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert_eq!(engine.graph.collected_finish_assessment_after, Some(w_id));
    assert!(!engine.leader_exit.pending_leader_exit_views.contains(&w_id));
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&u_id));
    assert!(engine.retire.retirement_intents.contains_key(&w_id));
    engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(!engine.leader_exit.pending_leader_exit_views.contains(&u_id));
    assert!(engine.retire.retirement_intents.contains_key(&u_id));
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert_eq!(engine.graph.collected_graphs_created, 1);

    // Second half: a requested-but-uncreated graph lets a queued record
    // dispatch first and is created on the first credit with an empty queue,
    // no pending assessment and no open journal/batch.
    // Custody before readiness: each spawn is constructed inside its
    // guard, so custody precedes the fallible settle wait below.
    let w_guard = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(w_guard.pid());
    let u_guard = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(u_guard.pid());
    let w_pid = w_guard.pid();
    let u_pid = u_guard.pid();
    let mut second = lifecycle_discovered(vec![
        ProcessView::open(ProcessViewId::for_test(4), w_pid).unwrap(),
        ProcessView::open(ProcessViewId::for_test(5), u_pid).unwrap(),
    ]);
    second.inputs.scope = Scope::System;
    let mut guards = vec![w_guard, u_guard];
    let mut session = ScriptedSession::default();
    assert!(
        second
            .dispatch_lifecycle_record(
                &mut session,
                &collected_finish_leader_exit(w_pid),
                &mut PendingViewRetirements::new()
            )
            .is_none()
    );
    second
        .intake.pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record: collected_finish_leader_exit(u_pid),
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    second.graph.collected_graph_requested = true;
    for guard in &mut guards {
        guard.reap().unwrap();
    }
    // Credit 1: the queued record dispatches; no creation with work queued.
    second
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(second.intake.pending_discovery_records.is_empty());
    assert_eq!(second.leader_exit.pending_leader_exit_views.len(), 2);
    assert_eq!(second.graph.collected_graphs_created, 0);
    // Credits 2-3: the assessments settle; intents do not block creation,
    // but pending assessments do.
    second
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert_eq!(second.leader_exit.pending_leader_exit_views.len(), 1);
    assert_eq!(second.graph.collected_graphs_created, 0);
    second
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(second.leader_exit.pending_leader_exit_views.is_empty());
    assert!(!second.retire.retirement_intents.is_empty());
    assert_eq!(second.graph.collected_graphs_created, 0);
    // Credit 4: the first all-clear credit creates the graph.
    assert!(second.terminal.terminal_journal.is_none());
    assert!(second.terminal.terminal_batch.is_none());
    second
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert_eq!(second.graph.collected_graphs_created, 1);
    assert!(
        second
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Intake)
    );
}

#[test]
fn collected_graph_intake_selects_ready_intent_only() {
    let mut case = CollectedFinishGraphCase::new(false);
    assert!(
        case.engine
            .retire.retirement_intents
            .insert(case.view, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    assert!(case.engine.retire.ready_expected_removals.insert(case.view));
    let first = case.service(1);
    assert!(first.pending);
    assert!(case.engine.graph.collected_graph_requested);
    assert_eq!(case.engine.graph.collected_graphs_created, 0);
    let second = case.service(1);
    assert!(second.pending);
    assert_eq!(case.engine.graph.collected_graphs_created, 1);
    assert!(
        case.engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Intake)
    );
    assert!(case.engine.retire.pending_retirements.contains(&case.view));
    assert!(case.engine.retire.retirement_intents.contains_key(&case.view));
    case.assert_original_pending();
    let third = case.service(1);
    assert!(third.pending);
    assert!(case.engine.retire.pending_retirements.contains(&case.view));
    assert!(case.engine.retire.retirement_intents.contains_key(&case.view));
    case.assert_original_pending();
}

#[test]
fn collected_graph_native_error_is_contained() {
    // No-carrier prepare: the error is contained as RefusedUntouched with one
    // disclosure; later credits stay Ok and pending.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let storage = engine
        .graph.collected_test_pool
        .reserve(
            std::mem::size_of::<CollectedGraph>()
                + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING,
        )
        .unwrap();
    let input = RetainedRetirementInput::from_reserved_removed(
        Vec::new(),
        engine.graph.collected_test_pool.reserve(64).unwrap(),
    )
    .unwrap();
    let mut graph = CollectedGraph::new(storage);
    graph.phase = GraphPhase::NativePrepare;
    graph.removed = Some(input);
    engine.graph.collected_graph = Some(Box::new(graph));
    let mut session = ScriptedSession::default();
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(outcome.pending);
    assert_eq!(
        engine
            .graph.collected_graph
            .as_ref()
            .expect("refused graph stays boxed")
            .verdict,
        Some(Verdict::RefusedUntouched)
    );
    assert_eq!(
        engine.collected_graph_refused(),
        Some("terminal graph refused before native mutation")
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "collected native retirement"
            && skip.reason
                == "the original removal was refused before native mutation; originals remain owned"
    }));
    let again = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(again.pending);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "collected native retirement")
            .count(),
        1
    );

    // Post-mutation poll error: RefusedRetained with the G4 disclosure. The
    // ticket comes from a real fixture preparation; the staged session has no
    // carrier, so the poll fails after the mutation was recorded.
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let mut fixture = crate::attach::RetirementFixture::new_collected(
        &engine.publish.plan.slots,
        &engine.publish.pinned,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let reserve = engine.graph.collected_test_pool.reserver();
    // A working preparation, not a measure test: real slots carry links and
    // backing the static measure undercounts, so pay headroom.
    let mut input = Some(
        RetainedRetirementInput::from_reserved_removed(
            engine.publish.plan.slots.clone(),
            reserve.reserve(1024 * 1024).unwrap(),
        )
        .unwrap(),
    );
    let mut ticket = None;
    for _ in 0..64 {
        let progress = fixture.collected_prepare(&mut input, &reserve, 1).unwrap();
        match progress.state {
            crate::attach::CollectedRetirementState::Preparing => {}
            crate::attach::CollectedRetirementState::Prepared(ready) => {
                ticket = Some(ready);
                break;
            }
            _ => panic!("unexpected preparation phase"),
        }
    }
    let ticket = ticket.expect("fixture preparation must reach Prepared");
    drop(fixture);
    let storage = engine
        .graph.collected_test_pool
        .reserve(
            std::mem::size_of::<CollectedGraph>()
                + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING,
        )
        .unwrap();
    let mut graph = CollectedGraph::new(storage);
    graph.phase = GraphPhase::NativePoll;
    graph.ticket = Some(ticket);
    graph.mutated = true;
    engine.graph.collected_graph = Some(Box::new(graph));
    let mut session = ScriptedSession::default();
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(outcome.pending);
    assert_eq!(
        engine
            .graph.collected_graph
            .as_ref()
            .expect("refused graph stays boxed")
            .verdict,
        Some(Verdict::RefusedRetained)
    );
    assert_eq!(
        engine.collected_graph_refused(),
        Some("native ownership uncertain")
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "global native retirement"
            && skip.reason
                == "original static ownership remains uncertain; replacement admission is blocked"
    }));
    let again = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(again.pending);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "global native retirement")
            .count(),
        1
    );
}

#[test]
fn collected_graph_exec_refresh_is_disposed_once() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let mut session = ScriptedSession::default();
    assert!(
        engine
            .retire.retirement_intents
            .insert(view, RetirementCause::ExecRefresh)
            .is_none()
    );
    assert!(engine.refresh_queue.is_empty());
    let first = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(first.pending);
    assert!(engine.graph.collected_graph_requested);
    let second = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(second.pending);
    assert!(!engine.retire.retirement_intents.contains_key(&view));
    assert!(engine.view_table.views.iter().any(|owner| owner.id() == view));
    assert!(!engine.retire.pending_retirements.contains(&view));
    assert!(engine.refresh_queue.is_empty());
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live discovery lifecycle"
            && skip.reason == "an exec refresh observed before the terminal stop was not rescanned"
    }));
    // Exactly one disclosure even after more credits.
    for _ in 0..4 {
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
    }
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live discovery lifecycle"
                    && skip.reason
                        == "an exec refresh observed before the terminal stop was not rescanned"
            })
            .count(),
        1
    );
}

#[test]
fn exec_refresh_outside_finish_still_requests_refresh() {
    // The G15 twin: outside collected Finish the same EXEC queues a refresh
    // for its pid (mirrors `collected_finish_incomplete_terminal_route`'s
    // EXEC dispatch). Pinning twin: the ordinary path is untouched by T4.
    let pid = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    let (view, _owner) = attach_live_loader_context(&mut engine, pid);
    let mut session = ScriptedSession::default();
    let mut pending = PendingViewRetirements::new();
    assert_eq!(
        engine.dispatch_lifecycle_record(&mut session, &exec_record_for(pid), &mut pending),
        Some(view)
    );
    assert_eq!(
        engine.retire.retirement_intents.get(&view),
        Some(&RetirementCause::ExecRefresh)
    );
    assert!(engine.refresh_queue.contains_key(&pid));
}

#[test]
fn collected_graph_rejection_only_requests_graph() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let object = engine.publish.plan.slots[0].object;
    let key = engine.publish.pinned.summary(object).unwrap().key;
    assert!(engine.retire.pending_rejected_keys.insert(key));
    let mut session = ScriptedSession::default();
    // First credit: only rejected keys set the request and report progress.
    let first = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(first.pending);
    assert!(first.progressed);
    assert!(engine.graph.collected_graph_requested);
    assert_eq!(engine.graph.collected_graphs_created, 0);
    // Next credit: the barrier creates the graph.
    let second = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(second.pending);
    assert_eq!(engine.graph.collected_graphs_created, 1);
    assert!(
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Freeze)
    );
    assert!(engine.retire.pending_rejected_keys.contains(&key));
}

#[test]
fn collected_graph_unready_intent_is_disposed_once_at_q() {
    // Ok(false): a live (unexited) named view is disposed once with the OD-7
    // count, and Finish drains afterwards.
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(false));
    let mut session = ScriptedSession::default();
    assert!(
        engine
            .retire.retirement_intents
            .insert(view, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(engine.graph.collected_graph_requested);
    engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(!engine.retire.retirement_intents.contains_key(&view));
    assert!(engine.view_table.views.iter().any(|owner| owner.id() == view));
    assert!(!engine.retire.pending_retirements.contains(&view));
    let mut saw_skip = false;
    let mut drained = false;
    for _ in 0..64 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        if engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery lifecycle"
                && skip.reason.starts_with("1 retirements not proven")
        }) {
            saw_skip = true;
        }
        if !outcome.pending {
            drained = true;
            break;
        }
    }
    assert!(saw_skip, "OD-7 must disclose the unproven count once");
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live discovery lifecycle"
                    && skip.reason.starts_with("1 retirements not proven")
            })
            .count(),
        1
    );
    assert!(drained, "Finish drains after the unproven disposal");

    // Err: no live pin can stage a failing exit read, so the factored Intake
    // readiness arm runs with an injected failure; the loss text, the count
    // disclosure and the drain stay on the real path.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let probe = ProcessView::open(ProcessViewId::for_test(3), std::process::id()).unwrap();
    let probe_id = probe.id();
    engine.view_table.views.push(probe);
    assert!(
        engine
            .retire.retirement_intents
            .insert(probe_id, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    let storage = engine
        .graph.collected_test_pool
        .reserve(
            std::mem::size_of::<CollectedGraph>()
                + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING,
        )
        .unwrap();
    let mut graph = CollectedGraph::new(storage);
    graph.phase = GraphPhase::Intake;
    engine.graph.collected_graph = Some(Box::new(graph));
    let mut graph = engine.graph.collected_graph.take().expect("staged graph");
    engine.settle_intake_ready(
        &mut graph,
        probe_id,
        Err("injected pin failure".to_string()),
    );
    engine.graph.collected_graph = Some(graph);
    assert!(!engine.retire.retirement_intents.contains_key(&probe_id));
    assert!(engine.view_table.views.iter().any(|owner| owner.id() == probe_id));
    assert!(!engine.retire.pending_retirements.contains(&probe_id));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery lifecycle"
                && skip.reason
                    == "the original process pin could not prove expected exit; retirement remains queued: injected pin failure"
        })
    );
    let mut session = ScriptedSession::default();
    let mut saw_skip = false;
    let mut drained = false;
    for _ in 0..64 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        if engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery lifecycle"
                && skip.reason.starts_with("1 retirements not proven")
        }) {
            saw_skip = true;
        }
        if !outcome.pending {
            drained = true;
            break;
        }
    }
    assert!(saw_skip, "OD-7 must disclose the unproven count once");
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live discovery lifecycle"
                    && skip.reason.starts_with("1 retirements not proven")
            })
            .count(),
        1
    );
    assert!(drained, "Finish drains after the unproven disposal");
}

#[test]
fn collected_graph_empty_selection_finishes_without_copy() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let revision = engine.publish.pinned.revision();
    let publishes = engine.publish.tail_publishes;
    engine.graph.collected_graph_requested = true;
    let mut session = ScriptedSession::default();
    let mut done_changed = None;
    for _ in 0..32 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        if engine.graph.collected_graph.is_none() && engine.graph.collected_graphs_created == 1 {
            done_changed = Some(outcome.changed);
            break;
        }
    }
    assert_eq!(
        done_changed,
        Some(false),
        "Done reports changed only after Install"
    );
    assert_eq!(engine.graph.collected_graphs_created, 1);
    assert_eq!(engine.publish.pinned.revision(), revision);
    assert_eq!(engine.publish.tail_publishes, publishes);
}

#[test]
fn collected_graph_one_graph_for_many_exit_records() {
    let (mut guards, mut engine) = engine_with_accepted_providers(64);
    // Identical test binaries dedup to one module, so only the last view
    // would stay named; stand every view's provider diversity in with a
    // keyed scan input each (a real system-scale Finish names every view).
    for index in 0..64u32 {
        assert!(
            engine
                .view_table.scan_inputs
                .insert(
                    ProcessViewId::for_test(3 + index),
                    ScanInput {
                        modules: Vec::new(),
                        pins: PinnedObjects::empty(),
                        counters: DiscoveryCounters::default(),
                    },
                )
                .is_none()
        );
    }
    let mut session = ScriptedSession::default();
    // T4b real native transfer needs a carrier: without one the graph
    // refuses before mutation and stays pending per §1.9 (G23 only
    // reached the drain under T4's vacuous advance). Setup only; every
    // assertion below is unchanged.
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    engine.update_counter_snapshot(&session).unwrap();
    for guard in &guards {
        assert!(
            engine
                .dispatch_lifecycle_record(
                    &mut session,
                    &collected_finish_leader_exit(guard.pid()),
                    &mut PendingViewRetirements::new()
                )
                .is_none()
        );
    }
    assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 64);
    for guard in &mut guards {
        guard.reap().unwrap();
    }
    // The drain waits on the worker (64 native retirements cross it);
    // the helper's 30 s guard replaces the fixed 1024-credit bound.
    drive_graph_until(&mut engine, &mut session, |_, _, outcome| !outcome.pending);
    eprintln!(
        "g23 interim: drained=true graphs={} intake={} views={} intents={}",
        engine.graph.collected_graphs_created,
        engine.graph.collected_intake_intents,
        engine.view_table.views.len(),
        engine.retire.retirement_intents.len()
    );
    assert_eq!(engine.graph.collected_graphs_created, 1);
    assert!(engine.view_table.views.is_empty());
    assert_eq!(engine.graph.collected_intake_intents, 64);
}

#[test]
fn collected_finish_unproven_leader_exit_is_written_off_after_two_clean_passes() {
    let guards = e06_spawn_sleeps(2);
    let originals: Vec<_> = guards
        .iter()
        .enumerate()
        .map(|(index, guard)| ProcessView::open(ProcessViewId::for_test(index as u32), guard.pid()).unwrap())
        .collect();
    let views: Vec<_> = originals.iter().map(ProcessView::id).collect();
    let mut engine = lifecycle_discovered(originals);
    engine.inputs.scope = Scope::System;
    let mut session = ScriptedSession::default();
    engine.update_counter_snapshot(&session).unwrap();
    for guard in &guards {
        assert!(
            engine
                .dispatch_lifecycle_record(
                    &mut session,
                    &collected_finish_leader_exit(guard.pid()),
                    &mut PendingViewRetirements::new()
                )
                .is_none()
        );
    }
    assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 2);
    let retained = std::mem::take(&mut engine.view_table.views);
    // Pass 1: both views stay pending without loss.
    for _ in 0..2 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(outcome.pending);
        assert!(outcome.progressed);
        assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 2);
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    }
    // First clean pass completes: still pending, still no loss.
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(outcome.pending);
    assert_eq!(engine.graph.collected_assessment_lap.clean, 1);
    assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 2);
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    // Second pass in progress: still no write-off.
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(outcome.pending);
    assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 2);
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    // Second clean pass completes: one view per credit is written off.
    let first = views[0];
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(outcome.pending);
    assert_eq!(engine.graph.collected_assessment_lap.clean, 2);
    assert!(!engine.leader_exit.pending_leader_exit_views.contains(&first));
    assert!(!engine.leader_exit.pending_leader_exit_order.contains_key(&first));
    assert!(!engine.retire.retirement_intents.contains_key(&first));
    assert!(engine.leader_exit.counted_leader_exit_views.contains(&first));
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(!outcome.pending);
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
    assert!(engine.retire.retirement_intents.is_empty());
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 2);
    // The write-off never touches the views themselves.
    engine.view_table.views = retained;
    assert_eq!(engine.view_table.views.len(), 2);

    // Third check: with transport blocked no pass is clean.
    let guards = e06_spawn_sleeps(1);
    let view = ProcessView::open(ProcessViewId::for_test(0), guards[0].pid()).unwrap();
    let mut engine = lifecycle_discovered(vec![view]);
    engine.inputs.scope = Scope::System;
    let mut session = ScriptedSession::default();
    engine.update_counter_snapshot(&session).unwrap();
    assert!(
        engine
            .dispatch_lifecycle_record(
                &mut session,
                &collected_finish_leader_exit(guards[0].pid()),
                &mut PendingViewRetirements::new()
            )
            .is_none()
    );
    let _hidden = std::mem::take(&mut engine.view_table.views);
    engine.graph.collected_test_transport_pending = true;
    for _ in 0..8 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(outcome.pending);
    }
    assert_eq!(engine.graph.collected_assessment_lap.clean, 0);
    assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 1);
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert!(
        engine.graph.collected_finish_assessment_after.is_some(),
        "laps ran but never cleaned"
    );
}
