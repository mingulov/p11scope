
#[test]
fn collected_finish_second_clean_pass_retires_restored_leader_exit() {
    // The G25 twin: the control's pattern
    // (`collected_finish_services_matched_leader_exit_assessments`), hidden
    // for the first pass, restored and reaped before the second.
    let mut guards = e06_spawn_sleeps(2);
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
    for _ in 0..2 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(outcome.pending);
        assert_eq!(engine.leader_exit.pending_leader_exit_views.len(), 2);
        assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    }
    engine.view_table.views = retained;
    for guard in &mut guards {
        guard.reap().unwrap();
    }
    assert!(
        engine
            .view_table.views
            .iter()
            .all(|view| view.original_exited() == Ok(true))
    );
    let scans = engine.turnover.deep_scans;
    let mut completed = false;
    for _ in 0..32 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        if !outcome.pending {
            completed = true;
            break;
        }
    }
    assert!(
        completed,
        "the restored exits must retire on the second pass"
    );
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.leader_exit.pending_leader_exit_order.is_empty());
    assert!(
        engine
            .view_table.views
            .iter()
            .all(|owner| !views.contains(&owner.id()))
    );
    assert!(!engine.expected_target_exit());
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert_eq!(engine.turnover.deep_scans, scans);
    assert!(session.attached_slots.is_empty() && session.dynamic_attach_calls.is_empty());
    assert!(
        engine.view_table.ids.retired().is_empty(),
        "no ID returns to the free list at Q"
    );
    let quiet = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(!quiet.pending && !quiet.progressed);
}

#[test]
fn collected_finish_sticky_counters_invalidate_once() {
    let mut engine = Engine::empty();
    let mut session = ScriptedSession::default();
    session.counters.ring_loss = 1;
    let before = engine.publish.facts_revision;
    for _ in 0..8 {
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
    }
    assert_eq!(engine.publish.facts_revision, before + 1);
    assert_eq!(engine.publish.counter_snapshot.ring_loss, 1);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery transport")
            .count(),
        1
    );
}

#[test]
fn collected_finish_names_check_is_bounded() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let view = ProcessViewId::for_test(7);
    let other = ProcessViewId::for_test(9);
    let generation = std::num::NonZeroU64::new(1).unwrap();
    for id in 1u64..=130 {
        assert!(
            engine
                .selection.selection_bindings
                .insert(
                    id,
                    SelectionBindingFact {
                        id,
                        context: LoaderContextId::from_case_id(1),
                        view: other,
                        object: PinnedObjectId(1),
                        file_offset: 0,
                        hook_id: 0,
                        abi: HookAbi::Interface,
                        attached: true,
                        retired: false,
                        provider: plan::ModuleId(0),
                        observed: false,
                        answers: 0,
                        coverage: SelectionCoverageState::OwnedOpen(generation),
                    },
                )
                .is_none()
        );
    }
    assert!(engine.retire.pending_retirements.insert(view));
    let mut session = ScriptedSession::default();
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(outcome.pending);
    assert!(outcome.progressed);
    assert!(engine.graph.collected_graph_requested);
    assert_eq!(engine.graph.collected_graphs_created, 0);
    assert!(engine.names_inspected_for_test() <= GRAPH_STRIDE);
}

#[test]
fn collected_finish_names_check_small_world_settles_without_graph() {
    // The names twin: with three bindings the check scans them all, finds the
    // retirement unreferenced, and settles it in one credit with no graph.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let view = ProcessViewId::for_test(7);
    let other = ProcessViewId::for_test(9);
    let generation = std::num::NonZeroU64::new(1).unwrap();
    for id in 1u64..=3 {
        assert!(
            engine
                .selection.selection_bindings
                .insert(
                    id,
                    SelectionBindingFact {
                        id,
                        context: LoaderContextId::from_case_id(1),
                        view: other,
                        object: PinnedObjectId(1),
                        file_offset: 0,
                        hook_id: 0,
                        abi: HookAbi::Interface,
                        attached: true,
                        retired: false,
                        provider: plan::ModuleId(0),
                        observed: false,
                        answers: 0,
                        coverage: SelectionCoverageState::OwnedOpen(generation),
                    },
                )
                .is_none()
        );
    }
    assert!(engine.retire.pending_retirements.insert(view));
    let mut session = ScriptedSession::default();
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(!outcome.pending);
    assert!(outcome.progressed);
    assert!(!engine.graph.collected_graph_requested);
    assert!(engine.retire.pending_retirements.is_empty());
    assert_eq!(engine.graph.collected_graphs_created, 0);
    assert_eq!(engine.names_inspected_for_test(), 3);
}

#[test]
fn graph_inputs_epoch_bumps_on_mutating_entry_points() {
    use crate::attach::detailed_identity::{
        CgroupCandidate, ProofSession, TraceIo, TraceSeed, TraceWorkError, TraceWorkTicket,
    };

    struct NoProofTrace;
    impl TraceIo for NoProofTrace {
        fn proof(&self) -> Option<&ProofSession> {
            None
        }
        fn cookie(
            &self,
            _pin: &crate::process::PidPin,
            _work: &mut TraceWorkTicket,
        ) -> Result<u64, TraceWorkError> {
            unreachable!("no-proof trace stub never reads cookies")
        }
        fn refresh_health(&self, _work: &mut TraceWorkTicket) -> Result<(), TraceWorkError> {
            unreachable!("no-proof trace stub never refreshes health")
        }
        fn sample(
            &self,
            _view: &crate::process::ProcessView,
            _work: &mut TraceWorkTicket,
        ) -> Result<TraceSeed, TraceWorkError> {
            unreachable!("no-proof trace stub never samples")
        }
        fn sample_cgroup(
            &self,
            _candidate: &mut CgroupCandidate,
            _view: &crate::process::ProcessView,
            _work: &mut TraceWorkTicket,
        ) -> Result<(), TraceWorkError> {
            unreachable!("no-proof trace stub never samples cgroups")
        }
        fn confirm_cgroup(
            &self,
            _candidate: &mut CgroupCandidate,
            _view: &crate::process::ProcessView,
            _work: &mut TraceWorkTicket,
        ) -> Result<(), TraceWorkError> {
            unreachable!("no-proof trace stub never confirms cgroups")
        }
    }

    // Extra T4 pin (no §1.10 name): each covered mutating entry bumps the
    // graph-input generation exactly once per level (nested entries bump per
    // level; deltas documented below), and each covered non-mutating entry
    // leaves it alone. Not covered here (mechanical first statements kept
    // under review): the scan/commit inventory entries (their lease types
    // are not test-constructible), the real-Session drains, and session
    // creation/revalidation (real session work).
    let mut engine = Engine::empty();
    let mut session = ScriptedSession::default();
    let mut epoch = engine.graph_inputs_epoch_for_test();
    engine.settle_frame_deferrals_at_capture_end();
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.settle_terminal_drain();
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.begin_trace_terminal_work(std::time::Duration::from_secs(1));
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let mut trace = NoProofTrace;
    engine
        .with_trace_frame(&mut trace, |_, _, _| Ok::<(), anyhow::Error>(()))
        .unwrap();
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let mut ticket = TraceWorkTicket::default();
    engine.service_trace_images(&trace, &mut ticket, |_| {});
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let mut guard = super::inventory::UnavailableImageGuard;
    let refused = crate::discovery::native_binding::BoundImage::scripted(
        crate::attach::capture::NativeDomainId::mint(),
        42,
        0,
    )
    .unwrap();
    assert!(
        engine
            .open_inventory_owner(std::process::id(), refused, &mut guard)
            .is_err()
    );
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    assert!(
        engine
            .request_inventory_refresh(ProcessViewId::for_test(0), super::inventory::RefreshCause::Periodic)
            .is_err()
    );
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    // Nested entries bump per level: drain -> batch -> batch_with (3),
    // quiesced -> batch_with (2), batch -> batch_with (2).
    let _drained = engine.drain_discovery_from(&mut session);
    epoch += 3;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let _quiesced = engine.apply_quiesced_discovery(&mut session, Vec::new(), 0);
    epoch += 2;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let _quantum = engine.service_backlog_quantum(&mut session);
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let _batch = engine.apply_discovery_batch(&mut session, Vec::new(), 0);
    epoch += 2;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let mut collect = |_: &mut dyn EngineSession| {
        Ok::<(Vec<DiscoveryRecord>, u64), anyhow::Error>((Vec::new(), 0))
    };
    let _batch_with = engine.apply_discovery_batch_with(
        &mut session,
        Vec::new(),
        0,
        true,
        false,
        &mut collect,
        None,
    );
    epoch += 1;
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);

    // Non-mutating entries leave the generation alone.
    engine.note_owned_pause_gap("epoch probe");
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.set_pause_owned_batch(true);
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.note_unprotected_owned(std::process::id());
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.set_cancel_flag(crate::run::mint_test_stop_token(false));
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.account_unvalidated_discovery(1);
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.finish_owned_selection_coverage(true);
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.note_owned_target_reaped();
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let _immediate = engine.take_immediate_exec_recovery_frame();
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let _blocked = engine.take_frame_fresh_blocked();
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.note_quiesced_discovery_overflow();
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    let _hooks = engine.active_loader_hook_count(&session);
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
    engine.report_discovery_noise();
    assert_eq!(engine.graph_inputs_epoch_for_test(), epoch);
}

/// Retry breakdown: the report's per-class counts survive the
/// end-of-capture noise flush — the flush merges into the cumulative
/// totals before clearing, so initial + live stays complete.
#[test]
fn retry_breakdown_survives_the_end_of_capture_noise_flush() {
    let mut engine = Engine::empty();
    engine.publish.counters.noise.note_skip(
        "process view",
        "the process generation could not be retained: gone",
    );
    engine.publish.counters.noise.note_skip(
        "process view",
        "the process generation could not be scanned: gone",
    );
    engine.publish.counters.noise.note_skip(
        "live discovery generation",
        "candidate generation exited before mutation; canonical identity, plan, and links were unchanged",
    );
    engine.report_discovery_noise();
    assert!(
        engine.publish.counters.noise.is_empty(),
        "the flush still clears the live accumulator"
    );
    let classes = engine.discovery_retry_classes();
    assert_eq!(classes.get("process-view"), Some(&2));
    assert_eq!(classes.get("process-ended"), Some(&1));
    assert_eq!(classes.len(), 2, "only nonzero classes appear: {classes:?}");
}

/// Retry breakdown, cross-flush summation: consecutive end-of-capture
/// flushes accumulate — each flush merges into the cumulative totals
/// before clearing, and reading the breakdown between flushes drains
/// nothing.
#[test]
fn retry_breakdown_sums_across_consecutive_noise_flushes() {
    let mut engine = Engine::empty();
    engine.publish.counters.noise.note_skip(
        "process view",
        "the process generation could not be retained: gone",
    );
    engine.report_discovery_noise();
    let classes = engine.discovery_retry_classes();
    assert_eq!(classes.get("process-view"), Some(&1));
    assert_eq!(classes.len(), 1, "only nonzero classes appear: {classes:?}");
    engine.publish.counters.noise.note_skip(
        "process view",
        "the process generation could not be scanned: gone",
    );
    engine.publish.counters.noise.note_skip(
        "live discovery generation",
        "candidate generation exited before mutation; canonical identity, plan, and links were unchanged",
    );
    engine.report_discovery_noise();
    let classes = engine.discovery_retry_classes();
    assert_eq!(classes.get("process-view"), Some(&2));
    assert_eq!(classes.get("process-ended"), Some(&1));
    assert_eq!(classes.len(), 2, "only nonzero classes appear: {classes:?}");
}

/// Retry breakdown, all flush sites: base, scan-input and stale-view noise
/// survive the stale-view flush with no loss and no double-count, and the
/// end-of-capture flush sums on top — the initial-discovery flush shares
/// the same merge-then-clear helper, so one site pins both.
#[test]
fn retry_breakdown_sums_across_stale_view_and_end_of_capture_flushes() {
    let stale = ProcessView::open(ProcessViewId::for_test(90), std::process::id()).unwrap();
    let survivor = ProcessView::open(ProcessViewId::for_test(91), std::process::id()).unwrap();
    let mut engine = lifecycle_discovered(vec![stale, survivor]);
    engine.cgroup.base_counters.noise.note_skip(
        "process view",
        "the process generation could not be retained: gone",
    );
    let mut scan_counters = DiscoveryCounters::default();
    scan_counters.noise.note_skip(
        "memory scan",
        "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot",
    );
    scan_counters.noise.note_skip(
        "memory scan",
        "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot",
    );
    engine.view_table.scan_inputs.insert(
        ProcessViewId::for_test(91),
        ScanInput {
            modules: Vec::new(),
            pins: PinnedObjects::empty(),
            counters: scan_counters,
        },
    );
    remove_stale_views(&mut engine, &[ProcessViewId::for_test(90)]).unwrap();
    let classes = engine.discovery_retry_classes();
    assert_eq!(classes.get("process-view"), Some(&1));
    assert_eq!(classes.get("maps-snapshot"), Some(&2));
    assert_eq!(classes.get("stale-view"), Some(&1));
    assert_eq!(classes.len(), 3, "no loss, no double-count: {classes:?}");
    assert!(
        engine.publish.counters.noise.is_empty(),
        "the stale flush clears the live accumulator"
    );
    assert!(
        engine.cgroup.base_counters.noise.is_empty(),
        "the stale flush clears the base accumulator"
    );
    engine.publish.counters.noise.note_skip(
        "process view",
        "the process generation could not be scanned: gone",
    );
    engine.publish.counters.noise.note_skip(
        "live discovery generation",
        "candidate generation exited before mutation; canonical identity, plan, and links were unchanged",
    );
    engine.report_discovery_noise();
    let classes = engine.discovery_retry_classes();
    assert_eq!(classes.get("process-view"), Some(&2));
    assert_eq!(classes.get("maps-snapshot"), Some(&2));
    assert_eq!(classes.get("stale-view"), Some(&1));
    assert_eq!(classes.get("process-ended"), Some(&1));
    assert_eq!(classes.len(), 4, "cross-flush summation: {classes:?}");
}

/// T4a helper: service collected Finish until the boxed graph reaches
/// `phase`. Panics on the 30 s guard when the phase never arrives.
fn drive_engine_graph_to_phase(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    phase: GraphPhase,
) {
    // Check-before-service: the graph may already sit at the phase,
    // and one more credit would move it past.
    if engine
        .graph.collected_graph
        .as_ref()
        .is_some_and(|graph| graph.phase == phase)
    {
        return;
    }
    drive_graph_until(engine, session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == phase)
    });
}

/// T4a helper: one accepted provider with a ready retirement intent, the
/// graph requested on the first credit like `collected_graph_intake_selects_ready_intent_only`.
fn engine_with_ready_graph_intent() -> (
    SystemScopeChildGuard,
    Engine,
    ScriptedSession,
    ProcessViewId,
) {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let guard = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let mut session = ScriptedSession::default();
    assert!(
        engine
            .retire.retirement_intents
            .insert(view, RetirementCause::ExpectedRemoval)
            .is_none()
    );
    assert!(engine.retire.ready_expected_removals.insert(view));
    let first = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(first.pending);
    assert!(engine.graph.collected_graph_requested);
    (guard, engine, session, view)
}

#[test]
fn collected_graph_storage_refusal_keeps_originals() {
    let (_guard, mut engine, mut session, view) = engine_with_ready_graph_intent();
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Pins);
    let revision = engine.publish.pinned.revision();
    let slots = engine.publish.plan.slots.clone();
    let views: Vec<ProcessViewId> = engine.view_table.views.iter().map(|owner| owner.id()).collect();
    let modules = engine.publish.modules.clone();
    let charged = engine.graph.collected_test_pool.snapshot().charged_bytes;
    let refused_before = engine.graph.collected_test_pool.snapshot().refused;
    // One-short: the pool pays nothing beyond its current charge, so the
    // pins copy's first reservation refuses.
    engine.graph.collected_test_pool.reference_set_limit(charged);
    let mut verdict = None;
    let mut last_pending = false;
    for _ in 0..64 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        last_pending = outcome.pending;
        verdict = engine
            .graph.collected_graph
            .as_ref()
            .and_then(|graph| graph.verdict);
        if verdict.is_some() {
            break;
        }
    }
    assert_eq!(verdict, Some(Verdict::RefusedUntouched));
    assert_eq!(
        engine.collected_graph_refused(),
        Some("terminal graph refused before native mutation")
    );
    assert!(last_pending);
    let graph = engine
        .graph.collected_graph
        .as_ref()
        .expect("refused graph stays boxed");
    assert!(
        graph.pins.pinned().is_none() && graph.pins.loaned_output().is_none(),
        "a refused pins copy keeps no output"
    );
    assert_eq!(engine.publish.pinned.revision(), revision);
    assert_eq!(engine.publish.plan.slots, slots);
    assert_eq!(
        engine
            .view_table.views
            .iter()
            .map(|owner| owner.id())
            .collect::<Vec<_>>(),
        views
    );
    assert_eq!(engine.publish.modules, modules);
    assert!(engine.retire.pending_retirements.contains(&view));
    let probe = engine.allocate_view_id().unwrap();
    assert_ne!(probe, view, "the original ID stays held");
    engine.release_view_id(probe);
    assert!(
        engine.graph.collected_test_pool.snapshot().refused > refused_before,
        "the one-short pool must record the refusal"
    );
    for _ in 0..4 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(outcome.pending);
    }
    assert_eq!(
        engine
            .graph.collected_graph
            .as_ref()
            .and_then(|graph| graph.verdict),
        Some(Verdict::RefusedUntouched)
    );
}

/// T4a helper: a collected retirement case driven to its first native
/// Pending, with an optional exact pool limit. Returns
/// `(begins, peak_charged_bytes)`.
fn graph_case_to_native_pending(limit: Option<usize>) -> (usize, usize) {
    let mut case = CollectedFinishGraphCase::new(false);
    case.child.reap().unwrap();
    assert_eq!(case.engine.view_table.views[0].original_exited(), Ok(true));
    case.engine.update_counter_snapshot(&case.session).unwrap();
    case.engine.dispatch_lifecycle_record(
        &mut case.session,
        &collected_finish_leader_exit(case.child.pid()),
        &mut PendingViewRetirements::new(),
    );
    assert!(case.engine.leader_exit.pending_leader_exit_views.contains(&case.view));
    // Released up front: the closer never blocks the drive to Pending.
    case.release();
    if let Some(limit) = limit {
        case.engine.graph.collected_test_pool.reference_set_limit(limit);
    }
    drive_graph_until(&mut case.engine, &mut case.session, |_, session, _| {
        session.global_retirement.as_ref().unwrap().borrow().begins == 1
    });
    let begins = case
        .session
        .global_retirement
        .as_ref()
        .unwrap()
        .borrow()
        .begins;
    let peak = case
        .engine
        .graph.collected_test_pool
        .snapshot()
        .peak_charged_bytes;
    (begins, peak)
}

#[test]
fn collected_graph_exact_fit_reaches_native() {
    // Calibration on an identical setup with the default pool.
    let (calibration_begins, peak) = graph_case_to_native_pending(None);
    assert_eq!(
        calibration_begins, 1,
        "calibration must reach native Pending"
    );
    assert!(peak > 0);
    // Exact fit: the limit equals the calibration peak.
    let (begins, exact_peak) = graph_case_to_native_pending(Some(peak));
    assert_eq!(begins, 1, "exact fit reaches native Pending");
    assert!(
        exact_peak <= peak,
        "the exact-fit run must not exceed its limit"
    );
}

#[test]
fn collected_graph_selection_reserves_before_inserting() {
    // Count through the after-cursors, reserve, then insert: the
    // reservation precedes every selection insert.
    let (_guard, mut engine, mut session, view) = engine_with_ready_graph_intent();
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Selection);
    // Step to the reservation: at that moment nothing is inserted yet.
    let mut reserved = false;
    for _ in 0..64 {
        engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        let graph = engine.graph.collected_graph.as_ref().expect("boxed");
        if graph.phase != GraphPhase::Selection {
            break;
        }
        assert!(graph.verdict.is_none());
        if graph.sel_storage.is_some() {
            assert!(
                graph.sel_retired.is_empty() && graph.sel_rejected.is_empty(),
                "the reservation precedes every insert"
            );
            assert_eq!(graph.sel_count, (1, 0));
            reserved = true;
            break;
        }
    }
    assert!(reserved, "Selection reserves before inserting");
    // The sealed selection still carries the retirement to Pins.
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Pins);
    let graph = engine.graph.collected_graph.as_ref().expect("boxed");
    assert!(
        graph
            .selection
            .as_ref()
            .expect("sealed")
            .retired()
            .contains(&view)
    );
}

#[test]
fn collected_graph_selection_reserve_refusal_inserts_nothing() {
    // Twin: when the selection reservation refuses, the sets stay
    // unchanged (nothing was inserted before the reserve).
    let (_guard, mut engine, mut session, view) = engine_with_ready_graph_intent();
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Selection);
    let charged = engine.graph.collected_test_pool.snapshot().charged_bytes;
    engine.graph.collected_test_pool.reference_set_limit(charged);
    let mut verdict = None;
    for _ in 0..64 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(outcome.pending);
        verdict = engine
            .graph.collected_graph
            .as_ref()
            .and_then(|graph| graph.verdict);
        if verdict.is_some() {
            break;
        }
    }
    assert_eq!(verdict, Some(Verdict::RefusedUntouched));
    let graph = engine.graph.collected_graph.as_ref().expect("boxed");
    assert!(
        graph.sel_retired.is_empty() && graph.sel_rejected.is_empty(),
        "a refused reservation inserts nothing"
    );
    assert!(graph.selection.is_none());
    assert!(engine.retire.pending_retirements.contains(&view));
}

#[test]
fn collected_graph_source_change_before_native_is_refused_untouched() {
    let (_guard, mut engine, mut session, view) = engine_with_ready_graph_intent();
    drive_engine_graph_to_phase(&mut engine, &mut session, GraphPhase::Pins);
    // The §1.3 real mutation: unconditionally bumps the graph-input epoch.
    engine.settle_frame_deferrals_at_capture_end();
    let revision = engine.publish.pinned.revision();
    let slots = engine.publish.plan.slots.clone();
    let outcome = engine
        .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
        .unwrap();
    assert!(outcome.pending);
    let graph = engine
        .graph.collected_graph
        .as_ref()
        .expect("refused graph stays boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedUntouched));
    assert_eq!(graph.phase, GraphPhase::Pins);
    assert_eq!(
        engine.collected_graph_refused(),
        Some("terminal graph refused before native mutation")
    );
    assert_eq!(engine.publish.pinned.revision(), revision);
    assert_eq!(engine.publish.plan.slots, slots);
    assert!(engine.view_table.views.iter().any(|owner| owner.id() == view));
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view)
    );
    assert!(engine.retire.pending_retirements.contains(&view));
    let probe = engine.allocate_view_id().unwrap();
    assert_ne!(probe, view, "the original ID stays held");
    engine.release_view_id(probe);
    for _ in 0..4 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(outcome.pending);
    }
}

#[test]
fn collected_graph_disclosure_only_mark_partial_is_not_refused() {
    let mut case = CollectedFinishGraphCase::new(false);
    case.child.reap().unwrap();
    assert_eq!(case.engine.view_table.views[0].original_exited(), Ok(true));
    case.engine.update_counter_snapshot(&case.session).unwrap();
    case.engine.dispatch_lifecycle_record(
        &mut case.session,
        &collected_finish_leader_exit(case.child.pid()),
        &mut PendingViewRetirements::new(),
    );
    case.release();
    // The §1.3 disclosure twin: a sticky counter dirties facts, never the
    // graph-input epoch, so the graph closes and installs.
    case.session.counters.ring_loss = 1;
    // Disclosure alone must not refuse the graph: the drive waits on the
    // worker instead of racing it with a fixed count.
    drive_graph_until(&mut case.engine, &mut case.session, |_, _, outcome| {
        !outcome.pending
    });
    assert_eq!(case.engine.collected_graph_refused(), None);
    assert!(
        case.engine
            .view_table.views
            .iter()
            .all(|owner| owner.id() != case.view),
        "the retired view is gone"
    );
    assert!(
        !case.engine.publish.plan.is_active(case.original_slot.index),
        "the retired slot is inactive"
    );
    assert!(case.engine.publish.pinned.view_claims(case.view).is_none());
}

/// T4a helper: every owned string and vector of the copy holds exactly its
/// length, and the rows compare equal to the source clone.
fn assert_scanned_module_copy_is_exact(copy: &ScannedModule, source: &ScannedModule) {
    assert_eq!(copy, &source.clone());
    assert_eq!(copy.path.capacity(), copy.path.len());
    assert_eq!(copy.exports.capacity(), copy.exports.len());
    for (copied, original) in copy.exports.iter().zip(source.exports.iter()) {
        assert_eq!(copied, original);
        assert_eq!(copied.capacity(), copied.len());
    }
    assert_eq!(copy.tables.capacity(), copy.tables.len());
    for (copied, original) in copy.tables.iter().zip(source.tables.iter()) {
        // `PartialEq` ignores the monotonic observation flags (unioned by
        // `merge_scanned_module`, not identity), so a dropped flag copy
        // would pass the equality above: compare them explicitly.
        assert_eq!(copied.live_return, original.live_return);
        assert_eq!(copied.manifest_supported, original.manifest_supported);
        assert_eq!(
            copied.extension_impossible, original.extension_impossible,
            "the copy must carry the extension proof flag"
        );
        assert_eq!(copied.entries.capacity(), copied.entries.len());
        assert_eq!(copied.null_entries.capacity(), copied.null_entries.len());
        assert_eq!(copied.unpinned.capacity(), copied.unpinned.len());
        for (copied_entry, original_entry) in copied.entries.iter().zip(original.entries.iter()) {
            assert_eq!(copied_entry, original_entry);
            assert_eq!(
                copied_entry.object_path.capacity(),
                copied_entry.object_path.len()
            );
        }
        assert_eq!(copied.null_entries, original.null_entries);
        for (copied_skip, original_skip) in copied.unpinned.iter().zip(original.unpinned.iter()) {
            assert_eq!(copied_skip, original_skip);
            assert_eq!(copied_skip.subject.capacity(), copied_skip.subject.len());
            assert_eq!(copied_skip.reason.capacity(), copied_skip.reason.len());
        }
    }
    assert_eq!(copy.interfaces.capacity(), copy.interfaces.len());
    for (copied, original) in copy.interfaces.iter().zip(source.interfaces.iter()) {
        assert_eq!(copied, original);
        if let Some(name) = copied.name_lossy.as_ref() {
            assert_eq!(name.capacity(), name.len());
        }
        if let Some(bytes) = copied.name_private.as_ref() {
            assert_eq!(bytes.capacity(), bytes.len());
        }
    }
}
