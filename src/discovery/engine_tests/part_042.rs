
/// Route 2 predicate pin (T-1): `process_loader_record` settles a
/// failed RT_ADD/RT_DELETE export-hook scan with
/// `ended = exit_proven(view)`. Only the settle helper is
/// behavior-tested, so replacing the predicate with `true` would
/// stay green. Pin the predicate and its order: the exit check
/// precedes the settle, and the first settle passes `ended`.
/// (Ruling 23:52 extension): the failed announced scan also files its
/// typed loss gap (exit unproven), keeps coverage partial, and a later
/// live process is still attached and counted; the batch absorbs the
/// record failure (never fatal).
#[test]
fn rt_add_settle_consults_the_exit_predicate_in_order() {
    let route = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::process_loader_record",
    );
    // Scope to the announced per-process arm (fix2 match shape): from its
    // `Err(per_process @ ...` to its fatal arm. Budget settles in
    // the Ok arms must not satisfy this pin.
    let arm_start = route
        .find("Err(per_process @ LoaderStepError::PerProcess(_)) => {")
        .expect("route 2 has a per-process arm");
    let arm_end = route[arm_start..]
        .find("Err(fatal @ LoaderStepError::Fatal(_)) => Err(fatal),")
        .expect("route 2 has a fatal arm")
        + arm_start;
    let arm = &route[arm_start..arm_end];
    let predicate = arm
        .find("let ended = self.exit_proven(view_id)")
        .expect("route 2 checks the exit predicate");
    let settle = arm
        .find("self.settle_pending_loader_scan(")
        .expect("route 2 settles the scan");
    assert!(predicate < settle, "the exit check precedes the settle");
    // The settle passes `ended`, not a literal: kills `ended = true`.
    let call = &arm[settle..];
    let end = call.find(");").expect("settle call end");
    let call = &call[..end];
    assert!(call.contains("ended"), "the settle passes the predicate");
    assert!(
        !call.contains("true") && !call.contains("false"),
        "the settle passes no literal: {call}"
    );
    // Behavioral (ruling 23:52 (2)): view-to-scan race (hook kills after
    // validation, scan meets the reaped pid) with exit unproven (scripted
    // pin false) files the typed loss gap; a later live process succeeds.
    let (mut fixture, mut engine, _context, mut record, mut session) = armed_seed_route(2);
    record.announced_count = 1;
    engine.loader.kill_pid_before_loader_scan_for_test = Some(fixture.child.id());
    engine
        .loader.pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(false))]);
    let before = engine.capture_facts().discovery_losses()[3];
    let exit_before = engine.capture_facts().exit_ended_truncations();
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("a failed announced scan degrades to a loss gap, never fatal");
    let _ = fixture.child.wait();
    assert!(!outcome.required_complete);
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        exit_before,
        "unproven stays loss, never exit-only"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader memory discovery"
                && skip.reason
                    == "a deferred loader memory scan failed during export-hook preparation"
        }),
        "the typed loss gap record (exact equality)"
    );
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the settle consumed its scripted exit probe"
    );
    // Later live process still attached and counted.
    let peer_pid = fixture.spawn_peer();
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
    let context1 = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    let spec1 = engine
        .loader_registry
        .context(context1)
        .unwrap()
        .spec
        .clone();
    let mapping1 = spec1.mapping.as_ref().unwrap();
    let mut record1 = loader_record_for(context1, peer_pid);
    record1.table_ptr = mapping1.start + (spec1.hook.file_offset - mapping1.file_offset);
    record1.hook_ts_ns = engine.view_table.views[peer_position].admitted_ns();
    record1.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record1]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    let losses_before = engine.capture_facts().discovery_losses()[3];
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(
        engine.capture_facts().discovery_losses()[3],
        losses_before,
        "the later live scan files no loss"
    );
    assert!(
        engine.loader_registry.context(context1).is_some(),
        "the later process keeps its loader context"
    );
    assert!(
        outcome.required_complete,
        "the later batch completes (capture continued)"
    );
}

/// The exit-only split counts nothing on the loss routes: an
/// exec-refresh retirement, capture shutdown, and a full scan
/// ledger all grow the existing total without touching the
/// exit-only count. Budget exhaustion renews next interval
/// (controller ruling 11:38), so its pending scan retries and
/// counts neither loss nor exit-only.
#[test]
fn loader_scan_loss_routes_do_not_count_exit_only() {
    // Exec-refresh retirement settles the pending scan as loss.
    {
        let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
        record.announced_count = 2;
        apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        let mut pending_views = PendingViewRetirements::new();
        let before = engine.capture_facts().discovery_losses()[3];
        engine.queue_retirement(
            ProcessViewId::for_test(0),
            RetirementCause::ExecRefresh,
            &mut pending_views,
        );
        assert!(engine.loader.pending_loader_scans.is_empty());
        assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
        assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
    }
    // Budget exhaustion renews next interval: the pending scan is
    // retried, counting neither loss nor exit-only.
    {
        let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
        record.announced_count = 1;
        apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        assert!(!engine.budget.charge(u64::MAX));
        let before = engine.capture_facts().discovery_losses()[3];
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert!(engine.loader.pending_loader_scans.is_empty());
        assert_eq!(engine.loader.loader_memory_scan_attempts, 1);
        assert_eq!(engine.capture_facts().discovery_losses()[3], before);
        assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
    }
    // Capture shutdown settles every pending scan as loss.
    {
        let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
        record.announced_count = 1;
        apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        let before = engine.capture_facts().discovery_losses()[3];
        engine.settle_terminal_drain();
        assert!(engine.loader.pending_loader_scans.is_empty());
        assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
        assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
    }
    // A full scan ledger refuses the deferral as loss.
    {
        let mut engine = Engine::empty();
        for case in 0..crate::discovery::loader::MAX_LOADER_CONTEXTS {
            engine.loader.pending_loader_scans.insert(
                PendingLoaderScanKey {
                    view: ProcessViewId::for_test(0),
                    context: LoaderContextId::from_case_id(case as u8),
                },
                (0, 0),
            );
        }
        let before = engine.capture_facts().discovery_losses()[3];
        engine.defer_loader_memory_scan(
            PendingLoaderScanKey {
                view: ProcessViewId::for_test(1),
                context: LoaderContextId::from_case_id(0),
            },
            0,
            0,
        );
        assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
        assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
    }
}

/// R-1 missing-mapping positive: a loader hook address that no longer
/// resolves, with its process proven exited (scripted), counts
/// exit-only: the registry's `context_failures` and the exit-only
/// count grow in the same step, with the live loss kept.
#[test]
fn missing_mapping_reject_counts_exit_only_when_proven_exited() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    record.table_ptr = 0;
    record.announced_count = 0;
    engine
        .loader.pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(true))]);

    assert!(
        !engine.timings.invalidated,
        "causal timing starts proven for the reject"
    );
    let before = engine.capture_facts().discovery_losses()[3];
    let before_exit = engine.capture_facts().exit_ended_truncations();
    let before_failures = engine.loader_registry.context_failures();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

    assert!(
        engine.timings.invalidated,
        "the exit-only reject keeps its live loss"
    );
    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        before_exit + 1
    );
    assert_eq!(
        engine.loader_registry.context_failures(),
        before_failures + 1,
        "exit-only grows with its context-failure total"
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live loader discovery"
            && skip.reason.contains("no longer resolved to a mapping")
    }));
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the reject consumed its scripted exit probe: {:?}",
        engine.loader.pin_probe_script.borrow()
    );
}

/// R-1 missing-mapping negative: without exit proof the same reject
/// stays a real loss with no exit-only growth.
#[test]
fn missing_mapping_reject_stays_loss_without_exit_proof() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    record.table_ptr = 0;
    record.announced_count = 0;
    engine
        .loader.pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(false))]);

    let before = engine.capture_facts().discovery_losses()[3];
    let before_failures = engine.loader_registry.context_failures();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
    assert_eq!(
        engine.loader_registry.context_failures(),
        before_failures + 1
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live loader discovery"
                    && skip.reason == "a loader hook address no longer resolved to a mapping"
            })
            .count(),
        1,
        "the typed reject gap record (exact subject, reason, and cardinality)"
    );
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the reject consumed its scripted exit probe: {:?}",
        engine.loader.pin_probe_script.borrow()
    );
}

/// R-1 no-retained-view positive: a loader record arriving after its
/// view retired, bound to a recorded proven-ended original by pid
/// and `hook_ts_ns >= admitted_ns`, counts exit-only.
#[test]
fn no_retained_view_reject_counts_exit_only_for_ended_origin() {
    let (mut fixture, mut engine, context, _record, mut session) = armed_seed_route(1);
    let pid = engine.view_table.views[0].pid();
    let admitted_ns = engine.view_table.views[0].admitted_ns();
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let view = engine.view_table.views.remove(0);
    engine.note_ended_loader_origin(&view);
    // Settled removal: the empty view set is the expected end, so the
    // batch processes the late record instead of bailing.
    engine.expected_exit.expected_target_exit_pending = Some(view.id());
    assert_eq!(engine.retire.ended_loader_origins.len(), 1);

    let mut late = loader_record_for(context, pid);
    late.hook_ts_ns = admitted_ns;
    late.announced_count = 0;
    assert!(
        !engine.timings.invalidated,
        "causal timing starts proven for the reject"
    );
    let before = engine.capture_facts().discovery_losses()[3];
    let before_exit = engine.capture_facts().exit_ended_truncations();
    let before_failures = engine.loader_registry.context_failures();
    apply_ordinary_batch(&mut engine, &mut session, vec![late]).unwrap();

    assert!(
        engine.timings.invalidated,
        "the exit-only reject keeps its live loss"
    );
    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        before_exit + 1
    );
    assert_eq!(
        engine.loader_registry.context_failures(),
        before_failures + 1,
        "exit-only grows with its context-failure total"
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live loader discovery"
            && skip.reason.contains("no retained process generation")
    }));
}

/// R-1 no-retained-view negative: with no recorded origin (the live
/// view was removed without exit proof) the same reject stays loss.
#[test]
fn no_retained_view_reject_stays_loss_without_recorded_origin() {
    let (_fixture, mut engine, context, _record, mut session) = armed_seed_route(1);
    let pid = engine.view_table.views[0].pid();
    let admitted_ns = engine.view_table.views[0].admitted_ns();
    let view = engine.view_table.views.remove(0);
    engine.note_ended_loader_origin(&view);
    engine.expected_exit.expected_target_exit_pending = Some(view.id());
    assert!(
        engine.retire.ended_loader_origins.is_empty(),
        "a live view records no ended origin"
    );

    let mut late = loader_record_for(context, pid);
    late.hook_ts_ns = admitted_ns;
    late.announced_count = 0;
    let before = engine.capture_facts().discovery_losses()[3];
    apply_ordinary_batch(&mut engine, &mut session, vec![late]).unwrap();

    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
}

/// R-1 pid-reuse negative: same pid as a recorded ended origin, but
/// the hook predates admission (a stale record from an older
/// generation that used the number first), so it stays loss. Never
/// pid alone.
#[test]
fn no_retained_view_reject_stays_loss_when_hook_predates_admission() {
    let (mut fixture, mut engine, context, _record, mut session) = armed_seed_route(1);
    let pid = engine.view_table.views[0].pid();
    let admitted_ns = engine.view_table.views[0].admitted_ns();
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let view = engine.view_table.views.remove(0);
    engine.note_ended_loader_origin(&view);
    engine.expected_exit.expected_target_exit_pending = Some(view.id());
    assert_eq!(engine.retire.ended_loader_origins.len(), 1);

    let mut stale = loader_record_for(context, pid);
    stale.hook_ts_ns = admitted_ns.saturating_sub(1);
    stale.announced_count = 0;
    let before = engine.capture_facts().discovery_losses()[3];
    apply_ordinary_batch(&mut engine, &mut session, vec![stale]).unwrap();

    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
}

/// R-1 scope gate: outside `Scope::Pid` no ended origin is recorded,
/// even with exit proof — a later process reusing the pid with a
/// later hook time would still match the ledger's own test, and only
/// Pid scope binds the hooks to the process. Nothing reads the count
/// there (K0 refuses those scopes by name), so late records stay loss.
#[test]
fn ended_loader_origins_record_only_in_pid_scope() {
    let (mut fixture, mut engine, _context, _record, _session) = armed_seed_route(1);
    engine.inputs.scope = Scope::System;
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let view = engine.view_table.views.remove(0);
    engine.note_ended_loader_origin(&view);
    assert!(
        engine.retire.ended_loader_origins.is_empty(),
        "system scope records no ended origin"
    );
    assert!(
        !engine.late_loader_record_ended(view.pid(), view.admitted_ns()),
        "no origin, no exit-only binding"
    );
}

/// R-1 ledger source pin: both production ExpectedRemoval removal
/// sites retain the removed view's ended origin. The twins drive the
/// helper by hand, so deleting a call site would fail closed without
/// failing them — this pin keeps the wiring.
#[test]
fn ended_loader_origin_production_calls_stay_wired() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    assert_eq!(
        source
            .matches("self.note_ended_loader_origin(&owner);")
            .count(),
        2,
        "both ExpectedRemoval removal sites retain the ended origin"
    );
}

/// R-1 no-retained-view negative: a different pid than any recorded
/// origin stays loss.
#[test]
fn no_retained_view_reject_stays_loss_for_unknown_pid() {
    let (mut fixture, mut engine, context, _record, mut session) = armed_seed_route(1);
    let admitted_ns = engine.view_table.views[0].admitted_ns();
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let view = engine.view_table.views.remove(0);
    engine.note_ended_loader_origin(&view);
    engine.expected_exit.expected_target_exit_pending = Some(view.id());
    assert_eq!(engine.retire.ended_loader_origins.len(), 1);

    let foreign_pid = view.pid().wrapping_add(1);
    let mut late = loader_record_for(context, foreign_pid);
    late.hook_ts_ns = admitted_ns;
    late.announced_count = 0;
    let before = engine.capture_facts().discovery_losses()[3];
    apply_ordinary_batch(&mut engine, &mut session, vec![late]).unwrap();

    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
}

/// R-1 zero-state positive (direct): an exit-ended zero-state
/// settlement grows the total and the exit-only count together and
/// keeps the live loss (causal timing stays unproven).
#[test]
fn zero_state_settlement_with_exit_proof_counts_exit_only_and_keeps_loss() {
    let mut engine = Engine::empty();
    assert!(!engine.timings.invalidated);
    let before = engine.capture_facts().discovery_losses()[3];

    engine.record_pending_loader_scan_end_with_live_loss("test zero-state exit");

    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(engine.capture_facts().exit_ended_truncations(), 1);
    assert!(
        engine.timings.invalidated,
        "the exit-only zero-state keeps its live loss"
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live loader memory discovery"
            && skip.reason.contains("test zero-state exit")
    }));
}

/// m6 per-route breakdown: each exit-only helper grows the total and
/// its own bucket — [deferred-scan ends, loader rejects, zero-state
/// ends] — so the K0 debug line separates Part B's share from the
/// deferred-scan split. The snapshot asserts the buckets sum.
#[test]
fn exit_only_routes_split_scan_end_reject_and_zero_state() {
    let mut engine = Engine::empty();

    engine.record_pending_loader_scan_end("test scan end");
    engine.reject_loader_record_exit_ended("test reject");
    engine.record_pending_loader_scan_end_with_live_loss("test zero-state end");

    let facts = engine.capture_facts();
    assert_eq!(facts.exit_ended_truncations(), 3);
    assert_eq!(facts.exit_ended_by_route(), [1, 1, 1]);
}

/// R-1 zero-state negative (end to end): a resolving scan that fails
/// without exit proof settles as plain loss with no exit-only growth.
/// Drives the real zero-state path: one deferred record, then a
/// resolving record whose memory scan fails, with the exit probe
/// scripted false. (The failure itself is the test-only one-shot — a
/// dead child fails earlier at maps validation — but the branch, the
/// predicate and the settlement are all production.) Kills the
/// always-exit-only mutants through the exit count, the reason text
/// and the consumed probe.
#[test]
fn zero_state_settlement_without_exit_proof_stays_loss() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(2);
    record.announced_count = 1;
    let mut resolving = record;
    resolving.announced_count = 0;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);

    engine.loader.fail_next_loader_memory_scan = true;
    engine
        .loader.pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(false))]);
    let before = engine.capture_facts().discovery_losses()[3];
    let scans_before = engine.loader.loader_memory_scan_attempts;
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![resolving])
        .expect("the batch absorbs the record failure into its outcome");
    assert!(
        !outcome.required_complete,
        "the failing resolving scan stays unresolved"
    );
    assert_eq!(
        engine.loader.loader_memory_scan_attempts,
        scans_before + 1,
        "the resolving record attempted its memory scan"
    );
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(engine.capture_facts().exit_ended_truncations(), 0);
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live loader memory discovery"
                    && skip.reason
                        == "a zero-state opportunity did not complete its deferred loader memory scan"
            })
            .count(),
        1,
        "the typed zero-state gap record (exact subject, reason, and cardinality)"
    );
    assert!(
        engine.timings.invalidated,
        "the zero-state loss keeps its live loss"
    );
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the zero-state branch consumed its scripted exit probe: {:?}",
        engine.loader.pin_probe_script.borrow()
    );
}

/// R-1 zero-state predicate pin: the zero-state settlement checks
/// `exit_proven(view)` and settles exit-only on proof, loss
/// otherwise. Anchored on the zero-state block itself — from
/// `if resolving_pending {` (the consistent per-process arm) to the arm's
/// fatal re-raise — so a mutant here cannot hide behind the announced
/// arm's same-text predicate above. Inside the block the order is pinned:
/// the exit check, the exit arm, the else, the loss arm.
/// (Ruling 23:52 extension): the failed resolving scan with exit
/// unproven also files its typed loss gap, keeps coverage partial, and
/// a later live process is still attached and counted; the batch absorbs
/// the record failure (never fatal).
#[test]
fn zero_state_settlement_consults_the_exit_predicate() {
    let route = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::process_loader_record",
    );
    // Fix2 match shape: the zero-state settle lives in the consistent
    // per-process arm under `if resolving_pending {`, ending at the arm's
    // fatal re-raise. Scoped so the announced arm above cannot satisfy it.
    let start = route
        .find("if resolving_pending {")
        .expect("the zero-state branch exists");
    let end = route[start..]
        .find("Err(fatal @ LoaderStepError::Fatal(_)) => Err(fatal),")
        .expect("the zero-state branch ends")
        + start;
    let block = &route[start..end];
    let predicate = block
        .find("if self.exit_proven(view_id) {")
        .expect("the zero-state checks the exit predicate");
    let exit_arm = block
        .find("record_pending_loader_scan_end_with_live_loss(")
        .expect("the zero-state settles exit-only on proof");
    let else_arm = block
        .find("} else {")
        .expect("the zero-state has a loss arm");
    let loss_arm = block
        .find("record_pending_loader_scan_loss(")
        .expect("the zero-state settles loss otherwise");
    assert!(
        predicate < exit_arm && exit_arm < else_arm && else_arm < loss_arm,
        "the exit check precedes the exit arm, which precedes the loss arm"
    );
    // Behavioral (ruling 23:52 (2)): resolving scan meets the reaped pid
    // (hook kill after validation) with exit unproven (scripted pin false)
    // files the typed loss gap; a later live process succeeds.
    let (mut fixture, mut engine, _context, mut record, mut session) = armed_seed_route(3);
    record.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    engine.loader.kill_pid_before_loader_scan_for_test = Some(fixture.child.id());
    engine
        .loader.pin_probe_script
        .borrow_mut()
        .extend([PinProbeAnswer::Exited(Ok(false))]);
    let mut resolving = record;
    resolving.announced_count = 0;
    let before = engine.capture_facts().discovery_losses()[3];
    let exit_before = engine.capture_facts().exit_ended_truncations();
    let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![resolving])
        .expect("a failed resolving scan degrades to a loss gap, never fatal");
    let _ = fixture.child.wait();
    assert!(!outcome.required_complete);
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 1);
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        exit_before,
        "unproven stays loss, never exit-only"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader memory discovery"
                && skip.reason
                    == "a zero-state opportunity did not complete its deferred loader memory scan"
        }),
        "the typed loss gap record (exact equality)"
    );
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "the zero-state branch consumed its scripted exit probe"
    );
    // Later live process still attached and counted.
    let peer_pid = fixture.spawn_peer();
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
    let context1 = engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0];
    let spec1 = engine
        .loader_registry
        .context(context1)
        .unwrap()
        .spec
        .clone();
    let mapping1 = spec1.mapping.as_ref().unwrap();
    let mut record1 = loader_record_for(context1, peer_pid);
    record1.table_ptr = mapping1.start + (spec1.hook.file_offset - mapping1.file_offset);
    record1.hook_ts_ns = engine.view_table.views[peer_position].admitted_ns();
    record1.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record1]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    let losses_before = engine.capture_facts().discovery_losses()[3];
    let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert_eq!(
        engine.capture_facts().discovery_losses()[3],
        losses_before,
        "the later live scan files no loss"
    );
    assert!(
        engine.loader_registry.context(context1).is_some(),
        "the later process keeps its loader context"
    );
    assert!(
        outcome.required_complete,
        "the later batch completes (capture continued)"
    );
}

/// Per-stage newcomer (ruling 22:15): two newcomers arrive together, one
/// already reaped and one live. The dead member earns silence (proven
/// gone, existing exited path), the live member is admitted with its
/// view retained, and the tick completes (never fatal). Guards the
/// before-view-creation stage.
#[test]
fn newcomer_dead_and_live_arrive_together_dead_silent_live_admitted() {
    struct ChildrenGuard(Vec<std::process::Child>);
    impl Drop for ChildrenGuard {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut children = ChildrenGuard(
        (0..2)
            .map(|_| {
                std::process::Command::new("sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            })
            .collect(),
    );
    let pids: Vec<_> = children.0.iter().map(|child| child.id()).collect();
    for pid in &pids {
        wait_sleep_child_parked(*pid);
    }
    // First member reaped before the tick lists it.
    children.0[0].kill().unwrap();
    children.0[0].wait().unwrap();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let mut engine = Engine::discover(&args, &scope, None).expect("a cgroup captures");
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    assert!(
        engine.request_refresh(pids[0], None),
        "the dead newcomer queues"
    );
    assert!(
        engine.request_refresh(pids[1], None),
        "the live newcomer queues"
    );
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == UNREADABLE_MEMBER_SUBJECT && skip.reason == UNREADABLE_MEMBER_REASON
        }),
        "a reaped newcomer earns silence, not an unreadable-member skip: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == pids[1]),
        "the live newcomer is admitted with its view retained"
    );
}

/// R-1 mixed: one exit-only reject plus one real loss grow the total
/// by two and exit-only by one, so the comparable growth is one and
/// K0 still voids (per the driver's mixed-growth twin).
#[test]
fn mixed_exit_only_and_real_rejects_leave_comparable_growth() {
    let (_fixture, mut engine, _context, record, mut session) = armed_seed_route(2);
    let mut exited = record;
    exited.table_ptr = 0;
    exited.announced_count = 0;
    let mut live = record;
    live.table_ptr = 0;
    live.announced_count = 0;
    live.hook_ts_ns += 1;
    engine.loader.pin_probe_script.borrow_mut().extend([
        PinProbeAnswer::Exited(Ok(true)),
        PinProbeAnswer::Exited(Ok(false)),
    ]);

    let before = engine.capture_facts().discovery_losses()[3];
    let before_exit = engine.capture_facts().exit_ended_truncations();
    apply_ordinary_batch(&mut engine, &mut session, vec![exited, live]).unwrap();

    assert_eq!(engine.capture_facts().discovery_losses()[3], before + 2);
    assert_eq!(
        engine.capture_facts().exit_ended_truncations(),
        before_exit + 1
    );
    let comparable_before = before.saturating_sub(before_exit);
    let comparable_after = engine.capture_facts().discovery_losses()[3]
        .saturating_sub(engine.capture_facts().exit_ended_truncations());
    assert_eq!(
        comparable_after,
        comparable_before + 1,
        "one real loss still voids"
    );
    assert!(
        engine.loader.pin_probe_script.borrow().is_empty(),
        "both rejects consumed their probes: {:?}",
        engine.loader.pin_probe_script.borrow()
    );
}

#[test]
fn loader_batch_route_adds_one_count_only_seed_without_table_surface() {
    let (_dir, mut engine, _context, record, mut session) = armed_seed_route(2);
    engine.publish.capture_facts.next_module_id = 7;
    let first = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

    assert!(first.required_complete);
    assert_eq!(
        session
            .attached_slots
            .iter()
            .filter(|count| **count > 0)
            .count(),
        1
    );
    assert_eq!(engine.publish.plan.entries_seen, 0);
    assert!(engine.publish.plan.surfaces.is_empty());
    let binding = engine
        .selection.selection_bindings
        .values()
        .next()
        .expect("the newly loader-discovered provider has a selection binding");
    let provider = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == binding.object)
        .expect("the selection hook owner has a committed provider module");
    assert_eq!(binding.provider, provider.id);
    assert_eq!(binding.provider, plan::ModuleId(7));
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| engine.publish.plan.is_active(slot.index))
            .count(),
        1
    );
    assert_eq!(
        engine.publish.plan.slots[0].names,
        ["C_GetFunctionList"],
        "the seed owns descriptor zero"
    );

    let second = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(second.required_complete);
    assert_eq!(
        session
            .attached_slots
            .iter()
            .filter(|count| **count > 0)
            .count(),
        1,
        "an exact repeated loader record does not reattach the seed"
    );
    assert_eq!(
        session.dynamic_attach_calls.len(),
        3,
        "an exact repeated loader record does not reattach the exports"
    );
    assert_eq!(
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| engine.publish.plan.is_active(slot.index))
            .count(),
        1
    );
}
