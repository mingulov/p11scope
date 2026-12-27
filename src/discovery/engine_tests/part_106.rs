
#[test]
fn collected_graph_wedged_owed_cancel_reaches_finite_incomplete_stop() {
    // The owed ticket cancel under a hostile closer: the closer stalls then
    // fails if it ever ran, but the cancel's release carries no links, so
    // the worker is never engaged on this path (no submit precedes an owed
    // cancel: a begin-Submit implies mutation, which precludes owed). The
    // twin pins the contract instead: every interim cancel claims no
    // progress, and the cancel settles promptly to the existing untouched
    // incomplete stop with its existing disclosure and no trip.
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let mut child = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let admission = engine.view_table.views[0].view_admission();
    let original_slot = engine.publish.plan.slots[0].clone();
    let original_owner = engine.publish.plan.module_of_slot(original_slot.index).unwrap();
    let retirement = crate::attach::RetirementFixture::new_collected(
        &engine.publish.plan.slots,
        &engine.publish.pinned,
        Box::new(move |owned, producer| {
            if producer == crate::attach::ProducerProgram::UProbe("p11_return") {
                // Hostile closer: stall, then fail loudly if ever engaged.
                // Any engagement breaks the untouched settle below.
                std::thread::sleep(std::time::Duration::from_secs(10));
                return Err("wedged owed-cancel closer engaged".into());
            }
            drop(owned);
            Ok(())
        }),
    );
    let mut session = ScriptedSession::default();
    session.global_retirement = Some(std::cell::RefCell::new(retirement));
    child.reap().unwrap();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    engine.update_counter_snapshot(&session).unwrap();
    engine.dispatch_lifecycle_record(
        &mut session,
        &collected_finish_leader_exit(child.pid()),
        &mut PendingViewRetirements::new(),
    );
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&view));
    let service = |engine: &mut Engine, session: &mut ScriptedSession| {
        engine
            .service_collected_finish_records(session, Vec::new(), 0, 1)
            .unwrap()
    };
    // Reach NativeBegin before mutation, then fail the begin: the graph
    // owes the ticket cancel instead of mutating.
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::NativeBegin && !graph.mutated)
    });
    session.fail_collected_begin.set(true);
    let outcome = service(&mut engine, &mut session);
    assert!(outcome.pending, "the owed cancel keeps Finish pending");
    session.fail_collected_begin.set(false);
    assert!(
        engine.graph.collected_graph.as_ref().is_some_and(|graph| {
            graph.phase == GraphPhase::NativeBegin
                && graph.native_cancel_owed
                && graph.verdict.is_none()
        }),
        "the failed begin owes the ticket cancel"
    );
    // Interim cancels claim no progress while the cancel stays owed; only
    // the settle credit claims it. The wall guard covers a stuck wait, not
    // the credit count.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut credits = 0u32;
    loop {
        let outcome = service(&mut engine, &mut session);
        credits += 1;
        assert!(outcome.pending, "the owed debt keeps Finish pending");
        if engine
            .graph.collected_graph
            .as_ref()
            .and_then(|graph| graph.verdict)
            .is_some()
        {
            assert!(outcome.progressed, "only the settle credit claims progress");
            break;
        }
        assert!(
            !outcome.progressed,
            "interim cancel {credits} claims no progress"
        );
        assert!(
            engine
                .graph.collected_graph
                .as_ref()
                .is_some_and(|graph| graph.native_cancel_owed),
            "still owed with no verdict at interim cancel {credits}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the owed cancel did not settle"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    eprintln!("wedged-owed-cancel: settled in {credits} credits under a hostile closer");
    assert!(
        credits <= 4096,
        "the owed cancel settles within bounded credits ({credits})"
    );
    let graph = engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedUntouched));
    assert!(
        !graph.native_cancel_owed,
        "the settled cancel clears the owed flag"
    );
    assert!(graph.removed.is_some(), "the owed cancel returns the input");
    assert_eq!(
        engine.collected_graph_refused(),
        Some("terminal graph refused before native mutation")
    );
    assert!(
        graph.first_error.is_none(),
        "no trip means no kept first error: {:?}",
        graph.first_error
    );
    assert!(
        !session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the owed cancel drains the native cursor"
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "collected native retirement")
            .count(),
        1,
        "the untouched disclosure ships exactly once"
    );
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "global native retirement"
                && skip.reason
                    == "original static ownership remains uncertain; replacement admission is blocked"
        }),
        "a settled cancel carries no retained disclosure"
    );
    CollectedFinishGraphCase::assert_original_pending_in(
        &mut engine,
        &session,
        view,
        &admission,
        &original_slot,
        original_owner,
    );
}

#[test]
fn collected_graph_slow_owed_cancel_returns_input_without_trip() {
    // Twin: the standard owed-cancel case. Interim cancels claim no
    // progress while the cancel stays owed; the cancel settles untouched
    // with no trip and no retained disclosure. The settle needs no worker
    // release: the cancel's release carries no links, so the closer never
    // runs on this path.
    let mut case = graph_case_with_exit(false);
    drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::NativeBegin && !graph.mutated)
    });
    case.session.fail_collected_begin.set(true);
    let outcome = case.service(1);
    assert!(outcome.pending, "the owed cancel keeps Finish pending");
    case.session.fail_collected_begin.set(false);
    assert!(
        case.engine.graph.collected_graph.as_ref().is_some_and(|graph| {
            graph.phase == GraphPhase::NativeBegin
                && graph.native_cancel_owed
                && graph.verdict.is_none()
        }),
        "the failed begin owes the ticket cancel"
    );
    // Interim cancels claim no progress while the cancel stays owed; only
    // the settle credit claims it. The wall guard covers a stuck wait, not
    // the credit count.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut credits = 0u32;
    loop {
        let outcome = case.service(1);
        credits += 1;
        assert!(outcome.pending, "the owed debt keeps Finish pending");
        if case
            .engine
            .graph.collected_graph
            .as_ref()
            .and_then(|graph| graph.verdict)
            .is_some()
        {
            assert!(outcome.progressed, "only the settle credit claims progress");
            break;
        }
        assert!(
            !outcome.progressed,
            "interim cancel {credits} claims no progress"
        );
        assert!(
            case.engine
                .graph.collected_graph
                .as_ref()
                .is_some_and(|graph| { graph.native_cancel_owed }),
            "still owed with no verdict at interim cancel {credits}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the owed cancel did not settle"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    eprintln!("slow-owed-cancel: settled in {credits} credits with no trip");
    assert!(
        credits <= 4096,
        "the owed cancel settles within bounded credits ({credits})"
    );
    assert_eq!(
        case.entered.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty),
        "the closer never runs on the owed-cancel path"
    );
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedUntouched));
    assert!(
        !graph.native_cancel_owed,
        "the settled cancel clears the owed flag"
    );
    assert!(graph.removed.is_some(), "the owed cancel returns the input");
    assert_eq!(
        case.engine.collected_graph_refused(),
        Some("terminal graph refused before native mutation")
    );
    assert!(
        graph.first_error.is_none(),
        "no trip means no kept first error: {:?}",
        graph.first_error
    );
    assert!(
        !case
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the owed cancel drains the native cursor"
    );
    assert_eq!(
        case.engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "collected native retirement")
            .count(),
        1,
        "the untouched disclosure ships exactly once"
    );
    assert!(
        !case.engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "global native retirement"
                && skip.reason
                    == "original static ownership remains uncertain; replacement admission is blocked"
        }),
        "a slow worker settles with no retained disclosure"
    );
}

#[test]
fn collected_graph_closed_never_owes_recovery_frame() {
    let mut case = graph_case_with_exit(true);
    assert!(case.engine.refresh_queue.is_empty());
    drive_graph_case_to_drained(&mut case);
    assert!(
        !case.engine.retire.global_retirement_frame_owed,
        "a closed graph owes no global retirement frame"
    );
    assert!(
        !case.engine.leader_exit.immediate_exec_recovery_frame,
        "a closed graph owes no exec recovery frame"
    );
    assert!(
        case.engine.refresh_queue.is_empty(),
        "a closed graph requests no refresh"
    );
}

#[test]
fn collected_graph_consume_disposes_every_view_owner() {
    use scopekit_elf::SymbolFact;

    let mut case = graph_case_with_exit(true);
    let view = case.view;
    // An attached loader context owned by the retiring view.
    let prepared = case
        .engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("a preflighted loader context");
    let context = case
        .engine
        .loader_registry
        .prepare(prepared)
        .expect("a prepared loader context");
    case.engine
        .loader_registry
        .mark_attached(context)
        .expect("an attached loader context");
    assert_eq!(case.engine.loader_registry.ids_for_view(view).len(), 1);
    // A selection binding on that context, a claim and a table, scan
    // inputs, and an exec rearm marker, all for the retiring view.
    let generation = std::num::NonZeroU64::new(1).unwrap();
    case.engine.selection.selection_bindings.insert(
        1,
        SelectionBindingFact {
            id: 1,
            context,
            view,
            object: case.original_slot.object,
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: plan::ModuleId(0),
            observed: false,
            coverage: SelectionCoverageState::OwnedOpen(generation),
        },
    );
    let provider = case
        .engine
        .publish.pinned
        .owned_timing_key(case.original_slot.object)
        .expect("the retired object has a timing key");
    case.engine.selection.selection_claims.insert(
        SelectionClaimKey {
            binding_id: 1,
            view,
            context: 0,
            hook_owner: PinnedObjectId(9),
            provider: provider.clone(),
            selected_object: case.original_slot.object,
            table_file_offset: 0,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            name: "C_Initialize",
            file_offset: 0,
        },
        SelectionClaim {
            target: plan::AttachKey {
                object: case.original_slot.object,
                file_offset: 0,
            },
            object_path: case.original_slot.object_path.clone(),
        },
    );
    case.engine.selection.selection_tables.insert(
        SelectionTableKey {
            view,
            provider,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        SelectionTableFact {
            object: case.original_slot.object,
            file_offset: 0,
            targets: Vec::new(),
        },
    );
    case.engine.view_table.scan_inputs.insert(
        view,
        ScanInput {
            modules: Vec::new(),
            pins: PinnedObjects::empty(),
            counters: DiscoveryCounters::default(),
        },
    );
    case.engine.view_table.exec_rearm_views.insert(view, None);
    drive_graph_case_to_drained(&mut case);
    assert!(
        case.engine.view_table.views.iter().all(|owner| owner.id() != view),
        "the retired view is gone"
    );
    assert!(
        !case.engine.view_table.scan_inputs.contains_key(&view),
        "scan inputs are gone"
    );
    assert!(
        case.engine
            .selection.selection_claims
            .keys()
            .all(|key| key.view != view),
        "claims are gone"
    );
    assert!(
        case.engine
            .selection.selection_tables
            .keys()
            .all(|key| key.view != view),
        "tables are gone"
    );
    let binding = case
        .engine
        .selection.selection_bindings
        .get(&1)
        .expect("legacy keeps the retired binding row");
    assert!(binding.retired, "the binding is retired");
    assert!(
        matches!(binding.coverage, SelectionCoverageState::OwnedClosed(_)),
        "the binding coverage is closed"
    );
    assert!(
        case.engine.loader_registry.ids_for_view(view).is_empty(),
        "loader contexts are gone"
    );
    assert!(
        case.session.detached.contains(&context),
        "the attached context was detached"
    );
    assert!(
        !case.engine.view_table.exec_rearm_views.contains_key(&view),
        "exec rearm markers are gone"
    );
    assert!(
        !case.engine.retire.pending_retirements.contains(&view),
        "pending retirements are gone"
    );
    let probe = case.engine.allocate_view_id().unwrap();
    assert_ne!(probe, view, "the ID stays allocated, not recycled");
    case.engine.release_view_id(probe);
}

#[test]
fn collected_graph_pid_scope_matches_legacy_physical_gap_summary() {
    // Twins: the established System behavior and the PID scope that
    // skips the ended-PID proof at Q (OQ-4).
    let mut system = CollectedFinishGraphCase::new(false);
    system.child.reap().unwrap();
    system
        .engine
        .update_counter_snapshot(&system.session)
        .unwrap();
    system.engine.dispatch_lifecycle_record(
        &mut system.session,
        &collected_finish_leader_exit(system.child.pid()),
        &mut PendingViewRetirements::new(),
    );
    system.release();
    let mut pid = CollectedFinishGraphCase::new(false);
    pid.engine.inputs.scope = Scope::Pid(pid.child.pid());
    pid.child.reap().unwrap();
    pid.engine.update_counter_snapshot(&pid.session).unwrap();
    pid.engine.dispatch_lifecycle_record(
        &mut pid.session,
        &collected_finish_leader_exit(pid.child.pid()),
        &mut PendingViewRetirements::new(),
    );
    pid.release();
    let system_before = system.session.physical_gap_summary();
    let pid_before = pid.session.physical_gap_summary();
    drive_graph_case_to_drained(&mut system);
    drive_graph_case_to_drained(&mut pid);
    assert!(
        system
            .engine
            .view_table.views
            .iter()
            .all(|owner| owner.id() != system.view)
    );
    assert!(pid.engine.view_table.views.iter().all(|owner| owner.id() != pid.view));
    assert!(
        pid.engine.retire.ended_pid_retirement.is_none(),
        "no ended-PID proof is taken at Q"
    );
    let system_after = system.session.physical_gap_summary();
    let pid_after = pid.session.physical_gap_summary();
    assert_eq!(system_after, system_before, "no new physical gap");
    assert_eq!(pid_after, pid_before, "no new physical gap");
    assert_eq!(
        pid_after, system_after,
        "PID scope matches the established summary"
    );
    assert_eq!(pid_after.episodes, 0);
    assert!(!pid_after.open);
}

#[test]
fn collected_graph_retired_pin_file_stays_open_until_handoff_close() {
    let mut case = graph_case_with_exit(true);
    // A Weak to the retired pin's file; every strong holder here is
    // dropped immediately so the count observes live owners only.
    let weak = {
        let held = case
            .engine
            .publish.pinned
            .retain_inventory_target(case.original_slot.object)
            .expect("the retired object retains");
        let file = held.retirement_lease();
        std::sync::Arc::downgrade(&file)
    };
    let baseline = case.engine.graph.collected_test_pool.snapshot().charged_bytes;
    drive_graph_case_to_drained(&mut case);
    assert_eq!(
        weak.strong_count(),
        1,
        "only the handoff holds the retired file"
    );
    assert!(weak.upgrade().is_some());
    // Close one file per call until the chain reports empty.
    let mut closes = 0;
    for _ in 0..16 {
        closes += 1;
        if case.engine.close_retired_files(1) {
            break;
        }
    }
    let charged_at_done = case.engine.graph.collected_test_pool.snapshot().charged_bytes;
    assert!(
        weak.upgrade().is_none(),
        "the handoff close drops the last file"
    );
    assert_eq!(closes, 1, "exactly one retired file");
    // Files carry no pool charge: the close drops the last Arc while
    // the pool keeps the baseline plus the live backing.
    assert_eq!(
        case.engine.graph.collected_test_pool.snapshot().charged_bytes,
        charged_at_done,
        "closing files moves no pool charge"
    );
    // Exact release: the installed backing and the retired-file handoff
    // are Engine-owned live graph state; dropping both returns the pool
    // to its baseline (§1.6 Done chains the handoff with a live lease).
    drop(case.engine.graph.graph_backing.take());
    drop(case.engine.graph.retired_files.take());
    assert_eq!(
        case.engine.graph.collected_test_pool.snapshot().charged_bytes,
        baseline,
        "the graph releases to baseline"
    );
}

#[test]
fn collected_graph_reclaim_refusal_retains_and_finishes() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let mut session = ScriptedSession::default();
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    assert!(
        engine
            .retire.retirement_intents
            .insert(view, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    assert!(engine.retire.ready_expected_removals.insert(view));
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Reclaim);
    // Finish plan reclaim first: the pins fence the clone breaks runs
    // at reclaim stage 1, so one credit after the clone refuses.
    for _ in 0..64 {
        if engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.reclaim_step == 1)
        {
            break;
        }
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
    }
    assert_eq!(
        engine
            .graph.collected_graph
            .as_ref()
            .map(|graph| graph.reclaim_step),
        Some(1)
    );
    // A live pins clone between Reclaim credits mints a fresh copy
    // source, so the installed fence no longer matches.
    engine.publish.pinned = engine.publish.pinned.clone();
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(
        !outcome.pending,
        "Finish continues after a forgotten reclaim"
    );
    assert!(engine.graph.collected_graph.is_none());
    assert_eq!(engine.graph.collected_graph_reclaim_forgotten, 1);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "collected graph reclamation")
            .count(),
        1
    );
    assert!(
        engine.view_table.views.iter().all(|owner| owner.id() != view),
        "Consume still retired the view"
    );
    assert!(
        !engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap()
            .pending
    );
    // Twin: a second refused graph in the same capture counts 2 with
    // still one disclosure. The bare view names itself through scan
    // inputs so the refusal site requests the graph.
    // Custody before readiness: the spawn is constructed inside the
    // guard, so custody precedes the fallible settle wait below.
    let _spare = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("a spare child"),
    );
    wait_sleep_child_settled(_spare.pid());
    let bare = ProcessViewId::for_test(engine.view_table.ids.next());
    engine
        .view_table.views
        .push(ProcessView::open(bare, _spare.pid()).expect("a live process view"));
    engine.view_table.ids.set_next(engine.view_table.ids.next() + 1);
    engine.view_table.scan_inputs.insert(
        bare,
        ScanInput {
            modules: Vec::new(),
            pins: PinnedObjects::empty(),
            counters: DiscoveryCounters::default(),
        },
    );
    assert!(
        engine
            .retire.retirement_intents
            .insert(bare, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    assert!(engine.retire.ready_expected_removals.insert(bare));
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Reclaim);
    for _ in 0..64 {
        if engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.reclaim_step == 1)
        {
            break;
        }
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
    }
    assert_eq!(
        engine
            .graph.collected_graph
            .as_ref()
            .map(|graph| graph.reclaim_step),
        Some(1)
    );
    engine.publish.pinned = engine.publish.pinned.clone();
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(!outcome.pending);
    assert!(engine.graph.collected_graph.is_none());
    assert_eq!(engine.graph.collected_graph_reclaim_forgotten, 2);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "collected graph reclamation")
            .count(),
        1,
        "one disclosure for both refusals"
    );
    assert!(
        engine.view_table.views.iter().all(|owner| owner.id() != bare),
        "Consume still retired the bare view"
    );
}

#[test]
fn collected_graph_install_checks_every_sink_before_swapping() {
    // A later sink refusal must not half-swap: every sink is checked
    // before the first swap, so the pins stay canonical.
    let mut case = graph_case_with_exit(true);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut reached = false;
    while std::time::Instant::now() < deadline {
        if case
            .engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Install && graph.install_step == 0)
        {
            reached = true;
            break;
        }
        case.service(1);
        std::thread::yield_now();
    }
    assert!(reached, "Install before its first credit");
    let view = case.view;
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retiring view is claimed before install"
    );
    assert!(
        case.engine
            .graph.collected_graph
            .as_ref()
            .expect("boxed")
            .pins
            .loaned_output()
            .is_some(),
        "the pins loan is outstanding before install"
    );
    let revision = case.engine.publish.pinned.revision();
    let modules = case.engine.publish.modules.clone();
    let slots = case.engine.publish.plan.slots.clone();
    // Test-only seam: the plan sink refuses at install.
    case.engine
        .graph.collected_graph
        .as_mut()
        .expect("boxed")
        .plan
        .cancel();
    assert!(case.service(1).pending);
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedRetained));
    assert!(!graph.installed);
    // No half-swap: the pins loan is untouched and every canonical
    // (pins, modules, plan) is unchanged.
    assert!(
        graph.pins.loaned_output().is_some(),
        "the pins never swapped"
    );
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retired view stays claimed"
    );
    assert_eq!(case.engine.publish.pinned.revision(), revision);
    assert_eq!(case.engine.publish.modules, modules);
    assert_eq!(case.engine.publish.plan.slots, slots);
}

/// No-half-swap helper: drive a graph case to Install before its first
/// credit. Check-before-service: Install step 0 advances in a single
/// credit, so a service-then-check drive would miss it.
fn drive_graph_case_to_install_step0(case: &mut CollectedFinishGraphCase) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut reached = false;
    while std::time::Instant::now() < deadline {
        if case
            .engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Install && graph.install_step == 0)
        {
            reached = true;
            break;
        }
        case.service(1);
        std::thread::yield_now();
    }
    assert!(reached, "Install before its first credit");
}

#[test]
fn collected_graph_install_pins_refusal_swaps_nothing() {
    // The pins sink never became ready (a fresh cursor answers no
    // retired entry count): the step-0 precheck refuses before the
    // first swap, so every canonical stays put.
    let mut case = graph_case_with_exit(true);
    drive_graph_case_to_install_step0(&mut case);
    let view = case.view;
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retiring view is claimed before install"
    );
    assert!(
        case.engine
            .graph.collected_graph
            .as_ref()
            .expect("boxed")
            .pins
            .loaned_output()
            .is_some(),
        "the pins loan is outstanding before install"
    );
    let revision = case.engine.publish.pinned.revision();
    let modules = case.engine.publish.modules.clone();
    let slots = case.engine.publish.plan.slots.clone();
    // Test-only seam: the pins sink is not ready at install.
    case.engine.graph.collected_graph.as_mut().expect("boxed").pins = PinnedConservativeCursor::new();
    assert!(case.service(1).pending);
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedRetained));
    assert!(!graph.installed);
    // No half-swap: the pins sink is first, so its refusal swaps
    // nothing and every canonical (pins, modules, plan) is unchanged.
    // (No loan assert: the surgery replaced the loaning cursor.)
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retired view stays claimed"
    );
    assert_eq!(case.engine.publish.pinned.revision(), revision);
    assert_eq!(case.engine.publish.modules, modules);
    assert_eq!(case.engine.publish.plan.slots, slots);
}

#[test]
fn collected_graph_install_rebind_refusal_swaps_nothing() {
    // The rebind sink never became ready (a fresh cursor answers no
    // modules): the step-0 precheck refuses before the first swap, so
    // the pins stay canonical.
    let mut case = graph_case_with_exit(true);
    drive_graph_case_to_install_step0(&mut case);
    let view = case.view;
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retiring view is claimed before install"
    );
    assert!(
        case.engine
            .graph.collected_graph
            .as_ref()
            .expect("boxed")
            .pins
            .loaned_output()
            .is_some(),
        "the pins loan is outstanding before install"
    );
    let revision = case.engine.publish.pinned.revision();
    let modules = case.engine.publish.modules.clone();
    let slots = case.engine.publish.plan.slots.clone();
    // Test-only seam: the rebind sink is not ready at install.
    case.engine.graph.collected_graph.as_mut().expect("boxed").rebind = ScannedRebindCursor::new();
    assert!(case.service(1).pending);
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedRetained));
    assert!(!graph.installed);
    // No half-swap: the pins loan is untouched and every canonical
    // (pins, modules, plan) is unchanged.
    assert!(
        graph.pins.loaned_output().is_some(),
        "the pins never swapped"
    );
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retired view stays claimed"
    );
    assert_eq!(case.engine.publish.pinned.revision(), revision);
    assert_eq!(case.engine.publish.modules, modules);
    assert_eq!(case.engine.publish.plan.slots, slots);
}

/// One credit of a leaf step frees one stride and no more, and the step
/// moves on only when its collection is empty.
#[test]
fn collected_graph_reclaim_drops_one_stride_of_leaves_per_credit() {
    const STRIDE: usize = crate::discovery::engine::GRAPH_STRIDE;
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let mut session = ScriptedSession::default();
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    assert!(
        engine
            .retire
            .retirement_intents
            .insert(view, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    assert!(engine.retire.ready_expected_removals.insert(view));
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Reclaim);
    let graph = engine.graph.collected_graph.as_mut().expect("a graph");
    graph.reclaim_step = 7;
    graph.old_corroboration = (0..STRIDE + 1)
        .map(|_| (std::collections::BTreeSet::new(), "leaf"))
        .collect();
    let mut left = Vec::new();
    for _ in 0..2 {
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        let graph = engine.graph.collected_graph.as_ref().expect("a graph");
        left.push((graph.old_corroboration.len(), graph.reclaim_step));
    }
    assert_eq!(left, [(1, 7), (0, 8)]);
}
