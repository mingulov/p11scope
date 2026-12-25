
impl InitialTimingAfterPhysicalEpisode {
    fn new() -> Self {
        let (prior_provider, mut engine, mut session) = continuity_route();
        let record = continuity_exec_class(&engine, &mut session, 2);
        assert!(
            apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
        assert_eq!(engine.intake.physical_gap.episodes, 1);
        assert!(!engine.intake.physical_gap.open);
        let (new_provider, new_engine, _) = exec_rearm_pid_route();
        let slots = new_engine.publish.plan.slots[..2].to_vec();
        let owners = rebuild_timing_owners(&new_engine.publish.pinned, &new_engine.publish.plan);
        let new_owner = owners[&slots[0].module_ids[0]].clone();
        assert!(
            slots
                .iter()
                .all(|slot| slot_timing_keys(slot, &owners) == vec![new_owner.clone()])
        );
        assert!(
            !engine.timings.modules.contains_key(&new_owner),
            "the held provider has a new timing owner"
        );
        engine.observe_causal_timing(&BTreeSet::from([new_owner.clone()]), 10_000_000);
        Self {
            _prior_provider: prior_provider,
            _new_provider: new_provider,
            engine,
            session,
            slots,
            owners,
            new_owner,
        }
    }

    fn completions(&self, timestamps: [Option<u64>; 2]) -> ApplyOutcome {
        let mut outcome = ApplyOutcome::default();
        outcome.record_completions(
            &self.slots,
            &self.owners,
            self.slots
                .iter()
                .zip(timestamps)
                .map(|(slot, timestamp)| (slot.index, timestamp))
                .collect(),
        );
        assert_eq!(
            outcome.static_completions.len(),
            2,
            "one real completion per slot"
        );
        outcome
    }
}

#[test]
fn automatic_exec_pid_continuity_new_owner_initial_gap_uses_every_slot_after_an_episode() {
    let mut case = InitialTimingAfterPhysicalEpisode::new();
    let outcome = case.completions([Some(20_000_000), Some(80_000_000)]);
    case.engine.record_apply_timing(&outcome);
    assert_eq!(
        case.engine.timings.gap_ns(&case.new_owner),
        Some(70_000_000)
    );
    assert_eq!(
        case.engine.timings.modules[&case.new_owner].attach_complete_ns,
        Some(80_000_000)
    );
}

#[test]
fn automatic_exec_pid_continuity_new_owner_later_missing_completion_stays_lost() {
    let mut case = InitialTimingAfterPhysicalEpisode::new();
    let outcome = case.completions([Some(20_000_000), None]);
    case.engine.record_apply_timing(&outcome);
    assert!(case.engine.timings.modules[&case.new_owner].lost);
    assert_eq!(case.engine.timings.gap_ns(&case.new_owner), None);
    let later = case.completions([Some(80_000_000), Some(90_000_000)]);
    case.engine.record_apply_timing(&later);
    assert!(case.engine.timings.modules[&case.new_owner].lost);
    assert_eq!(case.engine.timings.gap_ns(&case.new_owner), None);
}

#[test]
fn automatic_exec_pid_continuity_completed_owner_keeps_initial_gap_across_later_recovery() {
    let mut case = InitialTimingAfterPhysicalEpisode::new();
    let owner = BTreeSet::from([case.new_owner.clone()]);
    case.engine.complete_causal_timing(&owner, Some(20_000_000));
    case.engine.complete_causal_timing(&owner, Some(80_000_000));
    let initial = case.engine.timings.modules[&case.new_owner];
    let record = continuity_exec_class(&case.engine, &mut case.session, 2);
    assert!(
        apply_ordinary_batch(&mut case.engine, &mut case.session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(case.engine.intake.physical_gap.episodes, 2);
    let recovery = case.completions([Some(500_000_000), Some(900_000_000)]);
    case.engine.record_apply_timing(&recovery);
    assert_eq!(case.engine.timings.modules[&case.new_owner], initial);
    assert_eq!(
        case.engine.timings.gap_ns(&case.new_owner),
        Some(70_000_000)
    );
}

#[test]
fn global_retirement_unknown_without_count_remains_concrete_partial_in_public_output() {
    for (open, unknown) in [(false, true), (true, false)] {
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.sync_physical_gap_summary(crate::attach::PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open,
            unknown,
        });
        record_object_skips(
            &mut engine.publish.plan,
            &engine.publish.counters.object_skips,
            &mut engine
                .publish.capture_facts
                .visible_history_mut()
                .scan_gap_tombstones,
        );
        assert_eq!(engine.capture_facts().attach_gap_ms(), None);
        assert_physical_gap_public_categories(&engine, &["static probe coverage gap incomplete"]);
    }
}

#[test]
fn global_retirement_failed_cleanup_preserves_detach_error_and_exact_slots() {
    let slots = plan_with(2, 0).slots;
    let mut session = ScriptedSession::default();
    session.fail_slot_detaches([true, false]);
    assert!(session.detach_failed_slots(&slots).is_err());
    assert!(session.detach_failed_slots(&slots).is_ok());
    assert_eq!(session.detached_slot_indices, vec![vec![0, 1], vec![0, 1]]);
    assert_eq!(
        session.failed_cleanup_slot_indices,
        session.detached_slot_indices
    );
    assert!(session.detach_slots(&slots).is_ok());
    assert_eq!(
        session.failed_cleanup_slot_indices,
        vec![vec![0, 1], vec![0, 1]]
    );
}

/// E17 4M-file-midfinal: a live named generation whose pin observation is
/// merely unprovable must never be declared lost. The 09fb cell reached
/// all 4096 calls with the caller alive, then bailed the terminal drain
/// with "the named process generation changed during live discovery" and
/// emitted zero terminal COUNT/EVIDENCE records (observer rc 1).
#[test]
fn midfinal_unprovable_live_pin_is_not_generation_loss() {
    let (fixture, mut engine, mut session) = continuity_route();
    assert!(
        engine.view_table.views[0].still_the_same(),
        "precondition: the fixture child is a live current generation"
    );
    let pid = fixture.child.id();
    let view = engine.view_table.views[0].id();
    engine.view_table.views[0] = crate::process::unprovable_process_view_for_test(view, pid)
        .expect("an unprovable pin over the live child");
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "precondition: the pin reads stale while the child lives"
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("an unproven identity must not abort the batch");
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "a live generation is never loss: {:?}",
        engine.retire.retirement_intents
    );
    assert_eq!(engine.view_table.views.len(), 1, "the live view stays retained");
}

/// Guard: a genuinely reused pid still ends the named capture gracefully
/// (expected removal), never as fatal generation loss.
#[test]
fn midfinal_reused_pid_ends_capture_without_generation_loss() {
    let (_fixture, mut engine, mut session) = continuity_route();
    let pid = engine.view_table.views[0].pid();
    let view = engine.view_table.views[0].id();
    engine.view_table.views[0] = crate::process::reused_process_view_for_test(view, pid)
        .expect("a deterministic reused-pid view");
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "precondition: the reused start time reads stale"
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a reused pid ends the capture gracefully, not fatally");
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "reuse is an expected end, never loss: {:?}",
        engine.retire.retirement_intents
    );
}

/// Midfinal residual P1: a positive exit proof must survive a later pin
/// observation failure. Scripted `Ok(true) → Err`: the first observation
/// proves exit, the second read fails. The retirement must stay
/// `ExpectedRemoval` — never recorded as fatal loss — and the failed
/// re-read must never be consulted.
#[test]
fn midfinal_residual_first_exit_proof_survives_later_probe_failure() {
    let (_fixture, mut engine, _session) = continuity_route();
    let view = engine.view_table.views[0].id();
    engine.loader.pin_probe_script.borrow_mut().extend([
        PinProbeAnswer::Exited(Ok(true)),
        PinProbeAnswer::Exited(Err("simulated stat failure after exit proof".to_string())),
    ]);
    let mut pending = PendingViewRetirements::new();
    engine.queue_retirement(view, RetirementCause::GenerationLost, &mut pending);
    assert_eq!(
        pending.get(&view),
        Some(&RetirementCause::ExpectedRemoval),
        "the proven exit retires as an expected end: {pending:?}"
    );
    assert_eq!(
        engine.retire.retirement_intents.get(&view),
        Some(&RetirementCause::ExpectedRemoval),
        "the proven exit records no loss: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "no loss is invented: {:?}",
        engine.retire.retirement_intents
    );
    assert_eq!(
        engine.loader.pin_probe_script.borrow().len(),
        1,
        "the failed re-read is never consulted: {:?}",
        engine.loader.pin_probe_script.borrow()
    );
}

/// Midfinal residual P2: a late proven exit must settle before an empty
/// terminal batch returns. The exit lands after the initial expected-exit
/// check, so the stale block maps it to `ExpectedRemoval`; with no refresh
/// request and no records, the batch must still process the accepted
/// removal instead of finishing with the retirement queued.
#[test]
fn midfinal_residual_late_proven_exit_settles_in_empty_terminal_batch() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    let view = engine.view_table.views[0].id();
    let historical_slots = engine.publish.plan.active_slot_count();
    assert!(historical_slots > 0);
    // The child exits after this pass starts observing: the initial
    // expected-exit check still misses it, the queue recheck proves it,
    // and the settle re-read (a persistent exit) confirms it.
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "precondition: the reaped child reads stale"
    );
    engine.loader.pin_probe_script.borrow_mut().extend([
        PinProbeAnswer::Exited(Ok(false)),
        PinProbeAnswer::Exited(Ok(false)),
        PinProbeAnswer::State(Some(crate::process::Life::Ended(
            crate::process::EndProof::for_test(1, false),
        ))),
    ]);
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a late proven exit settles without failing the batch");
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the scripted race fired in order: {:?}",
        engine.loader.pin_probe_script.borrow()
    );
    assert!(
        engine.expected_target_exit(),
        "the late exit finalized: views={:?} intents={:?}",
        engine.view_table.views.iter().map(ProcessView::id).collect::<Vec<_>>(),
        engine.retire.retirement_intents
    );
    assert!(
        engine.view_table.views.iter().all(|retained| retained.id() != view),
        "the retired view is gone"
    );
    assert!(
        engine.retire.retirement_intents.is_empty(),
        "no retirement stays queued: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        engine.retire.pending_retirements.is_empty(),
        "no retirement stays pending: {:?}",
        engine.retire.pending_retirements
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        0,
        "the ended target retired its slots"
    );
}

/// Midfinal residual P1: a declined loss report must govern the inventory
/// removal sets. Named capture with a pending refresh and a live but
/// unprovable pin: the deferral keeps the view, its claims, contexts and
/// slots, and completes the request; a later proven exit retires exactly
/// once.
#[test]
fn midfinal_residual_deferred_inventory_keeps_named_view_until_proven_exit() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    let pid = fixture.child.id();
    let view = engine.view_table.views[0].id();
    let claims_before = engine
        .publish.pinned
        .view_claims(view)
        .expect("the attached view owns pinned claims")
        .clone();
    assert!(
        !claims_before.pins.is_empty(),
        "precondition: the claims pin objects"
    );
    let contexts_before = engine.loader_registry.ids_for_view(view);
    assert!(
        !contexts_before.is_empty(),
        "precondition: the attached view owns loader contexts"
    );
    let slots_before = engine.publish.plan.active_slot_count();
    assert!(slots_before > 0, "precondition: the target holds slots");
    engine.view_table.views[0] = crate::process::unprovable_process_view_for_test(view, pid)
        .expect("an unprovable pin over the live child");
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "precondition: the pin reads stale while the child lives"
    );
    assert!(
        engine.request_refresh(pid, None),
        "the refresh request is accepted"
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a deferred inventory tick never fails the capture");
    assert!(
        engine.view_table.views.iter().any(|retained| retained.id() == view),
        "the deferred view stays retained"
    );
    // Coverage, not multiplicity: every applied rebind restores the
    // scan-owned pin layer and appends one fresh module/entry pin layer,
    // so pin multiplicity stays stable while the covered objects stay
    // identical.
    let claims_after = engine
        .publish.pinned
        .view_claims(view)
        .expect("the deferred view keeps its claims")
        .clone();
    assert_eq!(
        claims_after.tables, claims_before.tables,
        "the deferred view keeps its table claims"
    );
    assert_eq!(
        claims_after.targets, claims_before.targets,
        "the deferred view keeps its target claims"
    );
    assert_eq!(
        claims_after.pins.iter().collect::<BTreeSet<_>>(),
        claims_before.pins.iter().collect::<BTreeSet<_>>(),
        "the deferred view keeps its pin coverage"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(view),
        contexts_before,
        "the deferred view keeps its loader contexts"
    );
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        slots_before,
        "the deferred view keeps its slots"
    );
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "a live generation is never loss: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the deferral is marked: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "the serviced request completes instead of sticking: {:?}",
        engine.refresh_queue
    );

    // A later proven exit retires exactly once, then the capture is quiet.
    // The swap models transient recovery: production pins always carry a
    // pidfd or a start time (`PidPin::open` refuses a doubly degraded
    // pin), so a recovered pin proves the exit. The fully unprovable test
    // pin cannot observe exit-after-reap (`None == None` reads current)
    // and is only meaningful while the child lives; the same view ID
    // keeps its claims and contexts across the swap.
    engine.view_table.views[0] = ProcessView::open(view, pid).expect("the live child re-pins provably");
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("a proven exit after deferral ends gracefully");
    assert!(
        engine.expected_target_exit(),
        "the exit finalized: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        engine.view_table.views.iter().all(|retained| retained.id() != view),
        "the exited view is gone"
    );
    assert!(
        engine.publish.pinned.view_claims(view).is_none(),
        "the exited view released its claims"
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "the exited view released its loader contexts"
    );
    assert!(
        engine.retire.retirement_intents.is_empty(),
        "no retirement stays queued: {:?}",
        engine.retire.retirement_intents
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new())
        .expect("the settled capture stays quiet");
    assert!(
        engine.retire.retirement_intents.is_empty(),
        "nothing re-queues after the single retirement: {:?}",
        engine.retire.retirement_intents
    );
}

/// Live rebinds must restore the scan-owned pin layer before appending the
/// fresh module/entry pins (like the inventory path's
/// `reset_scan_pin_claims`) instead of stacking a new pin layer per tick:
/// the stacked duplicates are the rc-8 release RSS growth.
#[test]
fn live_rebind_restores_scan_pin_layer_instead_of_stacking() {
    let (_fixture, mut engine, _session) = continuity_route();
    let view = engine.view_table.views[0].id();
    // Drive the per-tick commit path directly (clone, rebind, commit): a
    // settled capture skips the rebind, so plain batches cannot observe
    // the stacking.
    let raw_modules: Vec<_> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    assert!(
        !raw_modules.is_empty(),
        "precondition: the attached view owns scanned modules"
    );
    let first = engine
        .live_candidate(engine.publish.pinned.clone(), raw_modules.clone(), Vec::new())
        .expect("a repeated inventory tick never fails the capture");
    engine.publish.pinned = first.pinned;
    let pins_after_first = engine
        .publish.pinned
        .view_claims(view)
        .expect("the view keeps its claims across a tick")
        .pins
        .len();
    let second = engine
        .live_candidate(engine.publish.pinned.clone(), raw_modules, Vec::new())
        .expect("a second repeated inventory tick never fails the capture");
    engine.publish.pinned = second.pinned;
    let pins_after_second = engine
        .publish.pinned
        .view_claims(view)
        .expect("the view keeps its claims across two ticks")
        .pins
        .len();
    assert_eq!(
        pins_after_first, pins_after_second,
        "a repeated rebind restores the scan pin layer instead of stacking: \
         first={pins_after_first} second={pins_after_second}"
    );
}

/// Midfinal residual P1, multi-process scope: a declined loss report must
/// govern the inventory removal sets. A live system-scope view whose pin
/// is unprovable keeps its view ID, claims, contexts and slots through
/// the deferral tick (with no duplicate newcomer for its pid); a later
/// proven exit retires exactly once.
#[test]
fn midfinal_residual_deferred_inventory_keeps_system_view_until_proven_exit() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "defer-first");
    let driver = system_scope_build_driver(dir.path());
    let cap = system_scope_live_process_count() + 256;

    let mut child_a = system_scope_spawn_loaded(&driver, &first);
    let pid_a = child_a.pid();
    let mut engine = Engine::discover(
        &system_args(vec![first.clone()], Some(cap)),
        &Scope::System,
        None,
    )
    .expect("system scope discovers the first child");
    let id_a = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == pid_a)
        .expect("the first child is admitted")
        .id();
    let claims_before = engine
        .publish.pinned
        .view_claims(id_a)
        .expect("the first child owns pinned claims")
        .clone();
    assert!(
        !claims_before.pins.is_empty(),
        "precondition: the claims pin objects"
    );
    let contexts_before = engine.loader_registry.ids_for_view(id_a);
    let slots_before = system_scope_slots_for(&engine, "defer-first.so");
    assert!(
        !slots_before.is_empty(),
        "precondition: the provider contributes slots"
    );
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == id_a)
        .expect("the first child's retained position");
    engine.view_table.views[position] = crate::process::unprovable_process_view_for_test(id_a, pid_a)
        .expect("an unprovable pin over the live child");
    assert!(
        !engine.view_table.views[position].still_the_same(),
        "precondition: the pin reads stale while the child lives"
    );

    // A foreign process that exits mid-preflight makes a tick report `Ok`
    // without queueing anything, so retry for the deferring tick like the
    // capped-selection siblings do. A deterministically broken deferral
    // never marks and still fails the assertions below. Request
    // completion is asserted by the quiet-cgroup sibling: under parallel
    // churn most system ticks bail to an early return before servicing
    // requests, which would starve this loop regardless of the fix.
    let mut session = ScriptedSession::with_records([], 0);
    for _ in 0..25 {
        let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
        let mut tick_now = crate::attach::monotonic_ns;
        engine
            .refresh_inventory(
                &mut session,
                &mut true,
                &mut Vec::new(),
                &mut PendingViewRetirements::new(),
                &mut *collect,
                &mut PauseClosure::new(true),
                &mut tick_now,
            )
            .expect("the deferring tick applies");
        let marked = engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")
        });
        if marked {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the deferral is marked: {:?}",
        engine.publish.counters.object_skips
    );
    let views_a: Vec<_> = engine
        .view_table.views
        .iter()
        .filter(|view| view.pid() == pid_a)
        .collect();
    assert_eq!(
        views_a.len(),
        1,
        "no duplicate newcomer shadows the deferred view"
    );
    assert_eq!(
        views_a[0].id(),
        id_a,
        "the deferred view keeps its original view ID"
    );
    // Coverage, not multiplicity: every applied rebind restores the
    // scan-owned pin layer and appends one fresh module/entry pin layer,
    // so pin multiplicity stays stable while the covered objects stay
    // identical.
    let claims_after = engine
        .publish.pinned
        .view_claims(id_a)
        .expect("the deferred view keeps its claims")
        .clone();
    assert_eq!(
        claims_after.tables, claims_before.tables,
        "the deferred view keeps its table claims"
    );
    assert_eq!(
        claims_after.targets, claims_before.targets,
        "the deferred view keeps its target claims"
    );
    assert_eq!(
        claims_after.pins.iter().collect::<BTreeSet<_>>(),
        claims_before.pins.iter().collect::<BTreeSet<_>>(),
        "the deferred view keeps its pin coverage"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(id_a),
        contexts_before,
        "the deferred view keeps its loader contexts"
    );
    assert_eq!(
        system_scope_slots_for(&engine, "defer-first.so"),
        slots_before,
        "the deferred view keeps its attributed slots"
    );
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "a live generation is never loss: {:?}",
        engine.retire.retirement_intents
    );

    // A later proven exit retires exactly once, then the capture is quiet.
    child_a.reap().expect("reap the first child");
    for _ in 0..25 {
        if engine.view_table.views.iter().all(|view| view.id() != id_a) {
            break;
        }
        let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
        let mut tick_now = crate::attach::monotonic_ns;
        engine
            .refresh_inventory(
                &mut session,
                &mut true,
                &mut Vec::new(),
                &mut PendingViewRetirements::new(),
                &mut *collect,
                &mut PauseClosure::new(true),
                &mut tick_now,
            )
            .expect("the retiring tick applies");
    }
    assert!(
        engine.view_table.views.iter().all(|view| view.id() != id_a),
        "the exited view is gone"
    );
    assert!(
        engine.publish.pinned.view_claims(id_a).is_none(),
        "the exited view released its claims"
    );
    assert!(
        engine.loader_registry.ids_for_view(id_a).is_empty(),
        "the exited view released its loader contexts"
    );
    assert!(
        !engine.retire.retirement_intents.contains_key(&id_a),
        "no retirement stays queued for the exited view: {:?}",
        engine.retire.retirement_intents
    );
}

/// Midfinal residual P1, quiet cgroup scope: the same deferral contract
/// as the system sibling, but deterministic. The cgroup lists only the
/// fixture child, so no foreign churn can starve the tick: one tick
/// defers, keeps everything, and completes the serviced request; after
/// the child exits and the listing drops it (what the kernel does to
/// `cgroup.procs`), the next tick retires it exactly once.
#[test]
fn midfinal_residual_deferred_inventory_keeps_cgroup_view_until_proven_exit() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "defer-cgroup");
    let driver = system_scope_build_driver(dir.path());
    let mut child_a = system_scope_spawn_loaded(&driver, &first);
    let pid_a = child_a.pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[pid_a]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let mut engine = Engine::discover(
        &e06_cgroup_args(scope_dir.path(), vec![first.clone()], Some(16)),
        &scope,
        None,
    )
    .expect("cgroup scope discovers the child");
    let id_a = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == pid_a)
        .expect("the child is admitted")
        .id();
    let claims_before = engine
        .publish.pinned
        .view_claims(id_a)
        .expect("the child owns pinned claims")
        .clone();
    assert!(
        !claims_before.pins.is_empty(),
        "precondition: the claims pin objects"
    );
    let contexts_before = engine.loader_registry.ids_for_view(id_a);
    let slots_before = system_scope_slots_for(&engine, "defer-cgroup.so");
    assert!(
        !slots_before.is_empty(),
        "precondition: the provider contributes slots"
    );
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == id_a)
        .expect("the child's retained position");
    engine.view_table.views[position] = crate::process::unprovable_process_view_for_test(id_a, pid_a)
        .expect("an unprovable pin over the live child");
    assert!(
        !engine.view_table.views[position].still_the_same(),
        "precondition: the pin reads stale while the child lives"
    );
    assert!(
        engine.request_refresh(pid_a, None),
        "the refresh request is accepted"
    );

    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            &mut session,
            &mut true,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("the deferring tick applies");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the deferral is marked: {:?}",
        engine.publish.counters.object_skips
    );
    let views_a: Vec<_> = engine
        .view_table.views
        .iter()
        .filter(|view| view.pid() == pid_a)
        .collect();
    assert_eq!(
        views_a.len(),
        1,
        "no duplicate newcomer shadows the deferred view"
    );
    assert_eq!(
        views_a[0].id(),
        id_a,
        "the deferred view keeps its original view ID"
    );
    // Coverage, not multiplicity: see the named sibling.
    let claims_after = engine
        .publish.pinned
        .view_claims(id_a)
        .expect("the deferred view keeps its claims")
        .clone();
    assert_eq!(
        claims_after.tables, claims_before.tables,
        "the deferred view keeps its table claims"
    );
    assert_eq!(
        claims_after.targets, claims_before.targets,
        "the deferred view keeps its target claims"
    );
    assert_eq!(
        claims_after.pins.iter().collect::<BTreeSet<_>>(),
        claims_before.pins.iter().collect::<BTreeSet<_>>(),
        "the deferred view keeps its pin coverage"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(id_a),
        contexts_before,
        "the deferred view keeps its loader contexts"
    );
    assert_eq!(
        system_scope_slots_for(&engine, "defer-cgroup.so"),
        slots_before,
        "the deferred view keeps its attributed slots"
    );
    assert!(
        !engine
            .retire.retirement_intents
            .values()
            .any(|cause| *cause == RetirementCause::GenerationLost),
        "a live generation is never loss: {:?}",
        engine.retire.retirement_intents
    );
    assert!(
        !engine.refresh_queue.contains_key(&pid_a),
        "the serviced request completes instead of sticking: {:?}",
        engine.refresh_queue
    );

    // The child exits and the kernel drops it from the listing; the next
    // tick observes the authoritative absence and retires it exactly once.
    // The four midfinal round-2 residual regressions follow this test.
    child_a.reap().expect("reap the child");
    e06_write_listing(scope_dir.path(), &[]);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            &mut session,
            &mut true,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(true),
            &mut tick_now,
        )
        .expect("the retiring tick applies");
    assert!(
        engine.view_table.views.iter().all(|view| view.id() != id_a),
        "the exited view is gone"
    );
    assert!(
        engine.publish.pinned.view_claims(id_a).is_none(),
        "the exited view released its claims"
    );
    assert!(
        engine.loader_registry.ids_for_view(id_a).is_empty(),
        "the exited view released its loader contexts"
    );
    assert!(
        !engine.retire.retirement_intents.contains_key(&id_a),
        "no retirement stays queued for the exited view: {:?}",
        engine.retire.retirement_intents
    );
}
