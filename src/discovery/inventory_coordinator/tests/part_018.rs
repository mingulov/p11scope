
/// Purge twin: a Dropped pair past the grace with a stalled
/// recovery sharing the key. Pruning aggregates the base exactly
/// into the tombstone and leaves the recovery for servicing, which
/// then discloses the exact typed gap. Prune never touches
/// recoveries; servicing owns the settle.
#[test]
fn purge_keeps_recovery_for_servicing_settle() {
    use crate::discovery::caller_registry::{DEMOTED_COUNT_REJECTED, RegistryGap};
    let (mut native, live) = NativeScene::new();
    let domain = native.domain;
    let key = PairKey::scripted(domain, 600, 0, 0);
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 10,
            base_since: 0,
            pid: 0,
            owner_start: None,
        },
    );
    let mut recovery = PairRecovery::scripted(live, 0, ModuleId(3));
    recovery.watermark = 10;
    recovery.withheld_through = 16;
    recovery.discarded_through = 10;
    native.scene.coordinator.recovery.recoveries.insert(key, recovery);
    native.scene.coordinator.recovery.recovery_order.push(key);
    let mut gone_memo = std::collections::HashMap::new();
    let mut start_memo = std::collections::HashMap::new();
    native.scene.coordinator.prune_dropped_pair_targets(
        EXEC_STATE_GRACE_NS + 1000,
        &mut gone_memo,
        &mut start_memo,
    );
    assert!(
        !native.scene.coordinator.pairs.pair_targets.contains_key(&key),
        "the due Dropped row leaves the live map"
    );
    let tomb = native
        .scene
        .coordinator
        .pruned_pairs.pair_dropped_tombstones
        .get(&key)
        .expect("the exact base survives in a tombstone");
    assert_eq!((tomb.base, tomb.base_since), (10, 0));
    assert!(
        native.scene.coordinator.recovery.recoveries.contains_key(&key),
        "the recovery stays for servicing"
    );
    native
        .scene
        .coordinator
        .reconcile_count_eligibility(&mut native.cookies, &mut RecoveryWorkBudget::new());
    native.scene.coordinator.registry.publish();
    let expected = RegistryGap {
        caller: Some(live),
        module: None,
        pid: None,
        subject: DEMOTED_COUNT_REJECTED.into(),
        reason: "the current physical owner is not proven for absolute count range (10, 16] (6 unattributed calls); historical counts remain and no witness or module-level use is recorded".into(),
        budget: None,
        units: Some(6),
    };
    let gaps: Vec<RegistryGap> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == DEMOTED_COUNT_REJECTED && gap.caller == Some(live))
        .cloned()
        .map(|gap| RegistryGap { pid: None, ..gap })
        .collect();
    assert_eq!(gaps, vec![expected], "servicing discloses exactly");
    assert!(
        native.scene.coordinator.recovery.recoveries.is_empty(),
        "the settled recovery leaves the map"
    );
    assert!(
        native.scene.coordinator.recovery.recovery_order.is_empty(),
        "the service order is exact"
    );
}

/// Stop twin: stopping the coordinator never clears recoveries or
/// their order slots, and a stopped retirement folds nothing — the
/// withheld prefix stays intact for the resume. Kills a stop that
/// drops recovery state.
#[test]
fn stop_keeps_recoveries_for_later_settle() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let id = stage_exited_caller(&mut native, 5080, 100);
    let key = PairKey::scripted(domain, 610, 0, 0);
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Suspended {
            caller: id,
            endpoint: EndpointId(0),
            base: 10,
            base_since: 0,
        },
    );
    let mut recovery = PairRecovery::scripted(id, 0, ModuleId(3));
    recovery.watermark = 10;
    recovery.withheld_through = 16;
    recovery.discarded_through = 10;
    native.scene.coordinator.recovery.recoveries.insert(key, recovery);
    native.scene.coordinator.recovery.recovery_order.push(key);
    native.scene.coordinator.stop();
    native.scene.coordinator.note_rendered_callers(&[id]);
    let receipt = native.scene.coordinator.retire_rendered_callers(300, None);
    assert_eq!(receipt.retired, 0, "a stopped retirement folds nothing");
    let kept = native
        .scene
        .coordinator
        .recovery.recoveries
        .get(&key)
        .expect("the recovery survives stop");
    assert_eq!(
        (
            kept.caller,
            kept.watermark,
            kept.withheld_through,
            kept.discarded_through
        ),
        (id, 10, 16, 10),
        "the withheld prefix stays intact"
    );
    assert_eq!(
        native.scene.coordinator.recovery.recovery_order,
        vec![key],
        "its order slot survives exactly"
    );
}

/// F5 pending twin: a pending binder row — by sighting or by
/// retained fallback — pins its caller through the fold; draining
/// it through the production decide path lets the next pass fold.
#[test]
fn fold_defers_while_binder_row_pends_then_folds_after_drain() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let id = stage_exited_caller(&mut native, 5010, 100);
    native
        .scene
        .coordinator
        .binder
        .stage_pending_sighting_for_test(domain, id, 9100);
    native
        .scene
        .coordinator
        .binder
        .stage_pending_retained_for_test(domain, id, 9101);
    native.scene.coordinator.note_rendered_callers(&[id]);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        0,
        "pending rows pin their caller"
    );
    assert!(
        native.scene.coordinator.adapter.record(id).is_some(),
        "the pinned row keeps its facts"
    );
    native
        .scene
        .coordinator
        .binder
        .drain_pending_for_test(domain);
    native.scene.coordinator.note_rendered_callers(&[id]);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the drained row folds next pass"
    );
    assert!(
        native.scene.coordinator.adapter.record(id).is_none(),
        "the folded row leaves the adapter"
    );
}

/// F5 stop twin: a stop requested mid-retirement folds nothing
/// more and keeps every row; clearing it resumes without a
/// re-note.
#[test]
fn stopped_retirement_folds_nothing_and_resumes() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    for caller in 0..8u32 {
        let id = stage_exited_caller(&mut native, 5020 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    native.scene.coordinator.note_rendered_callers(&ids);
    native.scene.coordinator.stop.stopped = true;
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        0,
        "a stopped retirement folds nothing"
    );
    for id in &ids {
        assert!(
            native.scene.coordinator.adapter.record(*id).is_some(),
            "every row waits out the stop"
        );
    }
    // The stop gate is pure: no re-queued row loses its binder
    // evidence before its own fold runs.
    let mut owners = native
        .scene
        .coordinator
        .binder
        .cookie_bound_owners_for_test();
    owners.sort();
    let mut waiting = ids.clone();
    waiting.sort();
    assert_eq!(
        owners, waiting,
        "every waiting row keeps its cookie binding"
    );
    native.scene.coordinator.stop.stopped = false;
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        8,
        "clearing the stop resumes without a re-note"
    );
    assert!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test()
            .is_empty(),
        "the resumed fold clears every cookie exactly once"
    );
}

/// F5 credit twin: the fold carries bounded credits per
/// publication (past the real cap) and resumes the remainder
/// next pass without a re-note.
#[test]
fn fold_credit_cap_resumes_across_publications() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    for caller in 0..1100u32 {
        let id = stage_exited_caller(&mut native, 5030 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    native.scene.coordinator.note_rendered_callers(&ids);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1024,
        "the first publication folds its credits"
    );
    // The credit gate is pure: the re-queued remainder keeps its
    // binder evidence until its own fold runs, including the
    // boundary caller that straddles the cap.
    let mut remainder: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| native.scene.coordinator.adapter.record(*id).is_some())
        .collect();
    remainder.sort();
    assert_eq!(remainder.len(), 76, "the cap leaves 76 rows waiting");
    let mut owners = native
        .scene
        .coordinator
        .binder
        .cookie_bound_owners_for_test();
    owners.sort();
    assert_eq!(
        owners, remainder,
        "every waiting row keeps its cookie binding"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        76,
        "the remainder resumes without a re-note"
    );
    for id in &ids {
        assert!(
            native.scene.coordinator.adapter.record(*id).is_none(),
            "every row eventually folds"
        );
    }
    assert!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test()
            .is_empty(),
        "the resumed fold clears every cookie exactly once"
    );
}

/// F4 entry twin: a stop requested before retirement skips every
/// planning scan — references, candidates, the binder plan and
/// the pair and fold indexes — and folds nothing; clearing the
/// stop resumes without a re-note.
#[test]
fn stopped_retirement_skips_all_planning_before_folding_nothing() {
    let (mut native, live) = NativeScene::new();
    let domain = native.domain;
    for row in 0..8u64 {
        native
            .scene
            .coordinator
            .binder
            .stage_pending_sighting_for_test(domain, live, 9000 + row);
    }
    let mut ids = Vec::new();
    for caller in 0..8u32 {
        let id = stage_exited_caller(&mut native, 5020 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    native.scene.coordinator.note_rendered_callers(&ids);
    native.scene.coordinator.stop.stopped = true;
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        0,
        "a stopped retirement folds nothing"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .release_pending_visits_for_test(),
        0,
        "no pending row is scanned while stopped"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .release_cookie_visits_for_test(),
        0,
        "no cookie sequence is scanned while stopped"
    );
    assert_eq!(
        native.scene.coordinator.fold_pair_target_visits_for_test(),
        0,
        "no pair target is indexed while stopped"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_pair_recovery_visits_for_test(),
        0,
        "no pair recovery is indexed while stopped"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .recovery_order_search_visits_for_test(),
        0,
        "no order position is indexed while stopped"
    );
    assert_eq!(
        native.scene.coordinator.fold.rendered_callers.len(),
        8,
        "every row waits out the stop in the carry"
    );
    native.scene.coordinator.stop.stopped = false;
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        8,
        "clearing the stop resumes without a re-note"
    );
}

/// F4 fanout twin: one caller with 200 cookie sequences plus a
/// bound pair and a stalled recovery spans multiple credits (one
/// per 64 member units past the base), so 1,021 of 1,022 rows
/// fold in the first publication and the remainder resumes next
/// pass with every count exact and no late row attributable to a
/// folded caller.
#[test]
fn fold_high_fanout_caller_consumes_extra_credits_and_resumes() {
    const SEQUENCES: u64 = 200;
    const SIBLINGS: u32 = 1021;
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    // The high-fanout caller sorts first, so its cost lands on
    // the first publication: 200 sequences + 1 target + 1
    // recovery = 202 units = 3 extra credits past the base.
    let heavy = stage_exited_caller(&mut native, 5029, 100);
    for sequence in 0..SEQUENCES {
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + sequence,
            sequence,
            Some(heavy),
        );
    }
    let target = PairKey::scripted(domain, 500, 0, 0);
    native.scene.coordinator.pairs.pair_targets.insert(
        target,
        PairTarget::scripted_bound(
            heavy,
            ModuleKey::physical(8, 1, 7000, None, "/fold/pair.so"),
            0,
            10,
            10,
        ),
    );
    let stalled = PairKey::scripted(domain, 1500, 0, 0);
    native
        .scene
        .coordinator
        .recovery.recoveries
        .insert(stalled, PairRecovery::scripted(heavy, 0, ModuleId(3)));
    native.scene.coordinator.recovery.recovery_order.push(target);
    native.scene.coordinator.recovery.recovery_order.push(stalled);
    let mut ids = vec![heavy];
    for caller in 0..SIBLINGS {
        let id = stage_exited_caller(&mut native, 5030 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            10_000 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    native.scene.coordinator.note_rendered_callers(&ids);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1021,
        "the fanout caller's 4 credits leave one sibling waiting"
    );
    let remainder: Vec<_> = ids
        .iter()
        .copied()
        .filter(|id| native.scene.coordinator.adapter.record(*id).is_some())
        .collect();
    assert_eq!(remainder.len(), 1, "exactly one row waits past the cap");
    assert_ne!(remainder[0], heavy, "the fanout caller folds first");
    let mut owners = native
        .scene
        .coordinator
        .binder
        .cookie_bound_owners_for_test();
    owners.sort();
    assert_eq!(
        owners, remainder,
        "the waiting row keeps its cookie binding"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the remainder resumes without a re-note"
    );
    for id in &ids {
        assert!(
            native.scene.coordinator.adapter.record(*id).is_none(),
            "every row eventually folds"
        );
    }
    // Publication safety: the heavy pair's staged base lands in
    // the dropped-pair machinery exactly once, and no late row
    // names a folded caller.
    let dropped_base: u64 = native
        .scene
        .coordinator
        .pairs.pair_targets
        .values()
        .map(|target| match target {
            PairTarget::Dropped { base, .. } => *base,
            PairTarget::Bound { .. }
            | PairTarget::Pending { .. }
            | PairTarget::Suspended { .. } => 0,
        })
        .sum();
    assert_eq!(dropped_base, 10, "the staged base lands exactly once");
    assert!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test()
            .is_empty(),
        "no cookie names a folded caller"
    );
    assert!(
        native.scene.coordinator.recovery.recoveries.is_empty(),
        "no stalled recovery survives its caller"
    );
}

/// F4 stride twin: a stop delivered one stride into planning
/// aborts the pure plan mid-scan — nothing folds, the carry stays
/// whole — and the next pass rebuilds the plan and folds every
/// row exactly once.
#[test]
fn fold_plan_aborts_mid_stride_on_stop_and_resumes_exact() {
    let (mut native, live) = NativeScene::new();
    let domain = native.domain;
    for row in 0..8u64 {
        native
            .scene
            .coordinator
            .binder
            .stage_pending_sighting_for_test(domain, live, 9000 + row);
    }
    let mut ids = Vec::new();
    for caller in 0..8u32 {
        let id = stage_exited_caller(&mut native, 5020 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    // Far more sequences than one stride: the abort must land
    // mid-scan, with most of the table unexamined.
    for sequence in 0..300u64 {
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            50_000 + sequence,
            sequence,
            Some(ids[0]),
        );
    }
    // One foreign row in adjudication (fires the referenced
    // scan), one noted-but-missing row (fires the drops scan) and
    // one bound pair (fires the pair scan): every fold pacing
    // point fires at least once across the two passes.
    native
        .scene
        .coordinator
        .semantic_tail.pending_adjudication
        .insert(CallerId(999_998), 5020);
    let target = PairKey::scripted(domain, 500, 0, 0);
    native.scene.coordinator.pairs.pair_targets.insert(
        target,
        PairTarget::scripted_bound(
            ids[0],
            ModuleKey::physical(8, 1, 7000, None, "/fold/pair.so"),
            0,
            10,
            10,
        ),
    );
    let mut noted = ids.clone();
    noted.push(CallerId(999_999));
    native.scene.coordinator.note_rendered_callers(&noted);
    // Quiet at the entry gate, tripped at the first stride check:
    // the abort lands exactly one nonzero stride in.
    let checks = std::cell::Cell::new(0u64);
    let stop = || {
        checks.set(checks.get() + 1);
        checks.get() > 1
    };
    // One hook across both passes: the aborted pass counts one
    // stride, the resumed pass restarts its own cursor, and nothing
    // fires between them.
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let probe = std::rc::Rc::clone(&seen);
    let _hook = scopekit_credit::test_hook::hold(move |units| {
        probe.borrow_mut().push(units);
    });
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers_with_stop(300, None, &stop)
            .retired,
        0,
        "a mid-stride stop folds nothing"
    );
    assert_eq!(
        checks.get(),
        2,
        "the entry gate plus exactly one stride check ran"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .release_pending_visits_for_test(),
        8,
        "the small pending table scans whole before the trip"
    );
    let cookies = native
        .scene
        .coordinator
        .binder
        .release_cookie_visits_for_test();
    assert_eq!(
        cookies, 36,
        "the cookie scan aborts at the exact strided position: {cookies} of 308"
    );
    assert_eq!(
        native.scene.coordinator.fold.rendered_callers.len(),
        8,
        "every row waits out the stop in the carry"
    );
    for id in &ids {
        assert!(
            native.scene.coordinator.adapter.record(*id).is_some(),
            "no row folds on the aborted pass"
        );
    }
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        8,
        "the next pass rebuilds the plan and folds every row"
    );
    assert!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test()
            .is_empty(),
        "the resumed fold clears every cookie exactly once"
    );
    drop(_hook);
    let mut visits: Vec<u64> = (1..=64).collect();
    visits.extend(1..=348);
    assert_eq!(
        *seen.borrow(),
        visits,
        "the aborted pass counts one stride, the resumed pass counts \
             every paced unit exactly once, nothing fires between them"
    );
}

/// F4 wiring twin: the fold honors the wired operator signal
/// counter — quiet folds normally, set stops the pass, cleared
/// resumes — through the same query the run setup wires.
#[test]
fn fold_stop_query_observes_the_wired_signal_counter() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut first = Vec::new();
    let mut second = Vec::new();
    for caller in 0..4u32 {
        let id = stage_exited_caller(&mut native, 5040 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            100 + u64::from(caller),
            0,
            Some(id),
        );
        if caller < 2 {
            first.push(id);
        } else {
            second.push(id);
        }
    }
    let signals = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    native
        .scene
        .coordinator
        .set_stop_source(std::sync::Arc::clone(&signals));
    native.scene.coordinator.note_rendered_callers(&first);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        2,
        "a quiet counter folds normally"
    );
    signals.store(1, std::sync::atomic::Ordering::SeqCst);
    native.scene.coordinator.note_rendered_callers(&second);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        0,
        "a set counter stops the pass"
    );
    assert_eq!(
        native.scene.coordinator.fold.rendered_callers.len(),
        2,
        "every row waits out the stop in the carry"
    );
    signals.store(0, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(500, None)
            .retired,
        2,
        "clearing the counter resumes without a re-note"
    );
}

/// F4 handoff twin: a stop delivered after the lazy index build
/// but before the first binder mutation aborts the fold —
/// nothing folds, the row keeps its evidence and waits in the
/// carry — and the next pass folds it exactly once.
#[test]
fn fold_plan_checks_stop_between_index_build_and_first_mutation() {
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let id = stage_exited_caller(&mut native, 5020, 100);
    native
        .scene
        .coordinator
        .binder
        .stage_cookie_for_test(domain, 100, 0, Some(id));
    native.scene.coordinator.note_rendered_callers(&[id]);
    // Quiet at the entry gate and the per-row gate, tripped at
    // the plan-to-mutation handoff: the scene stays far below one
    // stride, so no stride check fires first.
    let checks = std::cell::Cell::new(0u64);
    let stop = || {
        checks.set(checks.get() + 1);
        checks.get() > 2
    };
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers_with_stop(300, None, &stop)
            .retired,
        0,
        "a stop at the mutation handoff folds nothing"
    );
    assert_eq!(
        checks.get(),
        3,
        "the entry gate, the row gate, then the handoff check ran"
    );
    assert!(
        native.scene.coordinator.adapter.record(id).is_some(),
        "no row folds on the aborted pass"
    );
    assert_eq!(
        native.scene.coordinator.fold.rendered_callers.len(),
        1,
        "the row waits out the stop in the carry"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test(),
        vec![id],
        "the waiting row keeps its cookie binding"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the next pass folds the waiting row"
    );
    assert!(
        native
            .scene
            .coordinator
            .binder
            .cookie_bound_owners_for_test()
            .is_empty(),
        "the resumed fold clears the cookie exactly once"
    );
}
