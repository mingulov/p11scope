
#[test]
fn selected_detail_taken_active_window_blocks_second_reserve() {
    // An Active window taken for install still occupies admission
    // until its terminal close: a second reserve refuses WindowActive
    // with the first charge intact, and reselect succeeds after the
    // close.
    let pool = test_pool();
    let scene = stage_single_provider(pool, 513);
    let convert = convert_tail(&scene.plan, scene.object, 13);
    let first = promotion_scene(
        convert.clone(),
        scene.objects.clone(),
        scene.object,
        Some(0x80 + 512 * 0x10),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let before = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &first.request,
        &first.bundle,
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("first reserves");
    let reservation = custody.take_reserved().expect("placed");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    custody
        .place_bound(BoundWindow::Active(window))
        .expect("FORGED-ACTIVE parks (CAS is live-only)");
    let taken = custody.take_bound().expect("Install takes Active");
    let BoundWindow::Active(active) = taken else {
        panic!("a CAS-won window installs Active, never Unactivated");
    };
    // A second request while the first Active window is still open.
    let second = promotion_scene(
        convert,
        scene.objects.clone(),
        scene.object,
        Some(0x80 + 511 * 0x10),
        0xC00,
        0xE9E,
    );
    let before2 = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
    );
    let charged_before_second = scene.pool.snapshot().charged_bytes;
    assert_eq!(
        reserve_detail_window_on_banks(
            &scene.banks,
            broad_facts(BROAD_GENERATION, false),
            &scene.plan,
            &scene.objects,
            &second.request,
            &second.bundle,
            &before2,
            SEQ_BEFORE + 1,
            &scene.pool.reserver(),
            &custody,
        )
        .unwrap_err(),
        SelectedDetailRefusal::WindowActive,
        "a taken Active window still occupies admission"
    );
    assert_eq!(
        scene.pool.snapshot().charged_bytes,
        charged_before_second,
        "a refused reserve charges nothing"
    );
    // The terminal close releases admission; reselect then succeeds.
    let after = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 12),
        window_of(40, 50),
    );
    let bracket = CloseBracket::new(
        SEQ_AFTER,
        CounterMode::Counts,
        Some(&after),
        KernelEvidence::default(),
    );
    let report = close_detail_window_on_banks(
        active,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("ordered close delivers");
    assert_eq!(report.bracket, CloseBracketVerdict::Matched);
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &second.request,
        &second.bundle,
        &before2,
        SEQ_BEFORE + 1,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("reselect reserves after close");
    let reselect = custody.take_reserved().expect("reselect placed");
    assert_eq!(reselect.selected(), 511);
    reselect.abandon();
    assert!(!custody.is_occupied());
}

#[test]
fn selected_detail_bracket_acceptance_assigns_seq_on_observe_only() {
    use super::super::counter_collector::ReadStage;
    // The session path's shared orchestration: seqs assign only on
    // actual collector acceptance of the exact acquisition. Failed
    // and foreign acquisitions leave the collector baseline and
    // the seq untouched (the next healthy acceptance still
    // advances); same-generation unhealthy acquisitions latch the
    // collector's sticky loss (the next healthy same-generation
    // read stays unavailable) with the seq still untouched; only
    // a fresh generation recovers.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    // Positive control: the accepted read assigns seq 1 and
    // retains its real acquisition window and identity.
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    let receipt = accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("healthy acquisition accepts");
    assert_eq!(seq, 1);
    assert_eq!(receipt.seq, 1);
    assert_eq!(receipt.generation, brgen);
    assert_eq!(receipt.mode, CounterMode::Counts);
    assert_eq!(receipt.window, Some((10, 20)));
    assert_eq!(receipt.rows, 4);
    // A failed acquisition refuses with seq and baseline untouched.
    assert_eq!(
        accept_before_bracket(
            &mut brackets,
            Err(ReadStage::Budget),
            &scene.plan,
            brgen,
            &mut seq
        )
        .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology
    );
    assert_eq!(seq, 1, "a failed acquisition assigns no seq");
    // A foreign generation refuses without observing (no pollution).
    let foreign = scripted_read(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION + 1).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    assert_eq!(
        accept_before_bracket(&mut brackets, Ok(foreign), &scene.plan, brgen, &mut seq)
            .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology
    );
    assert_eq!(seq, 1, "a foreign acquisition assigns no seq");
    // A same-generation unhealthy acquisition refuses (seq
    // untouched) but latches the collector's sticky loss: the
    // failed and foreign rejections above left the baseline
    // pristine, this one does not.
    let saturated = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
        CounterHealth {
            saturated: true,
            contended: false,
        },
        KernelEvidence::default(),
    );
    assert_eq!(
        accept_before_bracket(&mut brackets, Ok(saturated), &scene.plan, brgen, &mut seq)
            .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology
    );
    assert_eq!(seq, 1, "an unhealthy acquisition assigns no seq");
    // Sticky loss: the next healthy same-generation acquisition
    // stays unavailable (it must not erase the observed loss).
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    assert_eq!(
        accept_before_bracket(&mut brackets, Ok(r1), &scene.plan, brgen, &mut seq).unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology,
        "healthy after unhealthy in one generation stays unavailable"
    );
    assert_eq!(seq, 1, "a latched-out acquisition assigns no seq");
    // A shape-correct acquisition the collector rejects (failed
    // differences: fewer rows than the baseline) refuses with the
    // seq untouched. Fresh collector, so the sticky latch above
    // cannot satisfy this case for it.
    let mut diff_brackets =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut diff_seq = 0;
    let diff_r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    accept_before_bracket(
        &mut diff_brackets,
        Ok(diff_r0),
        &scene.plan,
        brgen,
        &mut diff_seq,
    )
    .expect("diff collector accepts its baseline");
    assert_eq!(diff_seq, 1);
    let short_plan = AttachPlan::from_slots(scene.plan.slots[..2].to_vec());
    let short = scripted_read(
        &scene.pool,
        &short_plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&short_plan, 9, 9),
        window_of(30, 40),
    );
    assert_eq!(
        accept_before_bracket(
            &mut diff_brackets,
            Ok(short),
            &scene.plan,
            brgen,
            &mut diff_seq
        )
        .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology
    );
    assert_eq!(
        diff_seq, 1,
        "a collector-rejected acquisition assigns no seq"
    );
    // A restarted broad capture adopts cleanly: the collector moves
    // to the fresh generation (superseding the latched one) and the
    // bracket assigns.
    let brgen8 = NonZeroU64::new(BROAD_GENERATION + 1).unwrap();
    let r8 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen8,
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(40, 50),
    );
    let receipt = accept_before_bracket(&mut brackets, Ok(r8), &scene.plan, brgen8, &mut seq)
        .expect("the fresh generation adopts");
    assert_eq!((seq, receipt.seq), (2, 2));
    assert_eq!(receipt.generation, brgen8);
    // A shape-correct acquisition refused by pre-latched collector
    // state assigns nothing and installs nothing.
    let mut stuck =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut stuck_seq = 0;
    let bad = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
        CounterHealth {
            saturated: true,
            contended: false,
        },
        KernelEvidence::default(),
    );
    assert!(
        matches!(
            stuck.observe_for_test(Ok(bad)),
            CounterObservation::Unavailable(_)
        ),
        "the premise: the collector latches on the bad read"
    );
    let good = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    assert_eq!(
        accept_before_bracket(&mut stuck, Ok(good), &scene.plan, brgen, &mut stuck_seq)
            .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology
    );
    assert_eq!(stuck_seq, 0, "a latched-out acquisition assigns no seq");
}

#[test]
fn selected_detail_bracket_deltas_conserve_across_accepts() {
    // Before/inside/after nonzero conservation through the actual
    // accept functions: each accepted `Advanced` interval carries
    // its exact nonzero deltas once (100→110 and 110→120 emit 10
    // each, never 0/0, never a 20 cumulative), `Initial` carries
    // none, and the close mapping preserves the fresh interval
    // for aggregate rendering without summing detail into broad.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let before = accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("before accepts");
    assert_eq!((seq, before.seq), (1, 1));
    assert_eq!(before.window, Some((10, 20)));
    assert_eq!(before.rows, 4);
    assert!(
        before.deltas().is_none(),
        "Initial installs the baseline with no interval"
    );
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    let inside = accept_before_bracket(&mut brackets, Ok(r1), &scene.plan, brgen, &mut seq)
        .expect("inside accepts");
    assert_eq!((seq, inside.seq), (2, 2));
    assert_eq!(inside.window, Some((20, 30)));
    let span10 = inside
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((span10[0].entered, span10[0].returned), (10, 10));
    assert_eq!((span10[3].entered, span10[3].returned), (10, 10));
    let aggregate10 =
        render_aggregate_bracket(span10, CounterMode::Counts, before.seq, inside.seq);
    assert_eq!(aggregate10["rows"][0]["entered"], serde_json::json!(10));
    assert_eq!(aggregate10["rows"][0]["returned"], serde_json::json!(10));
    assert_eq!(aggregate10["mode_mixed"], serde_json::json!(false));
    assert!(aggregate10.get("total").is_none());
    let r2 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 120, 120),
        window_of(30, 40),
    );
    let fresh = accept_after_bracket(
        &mut brackets,
        Ok(r2),
        &scene.plan,
        CounterMode::Counts,
        brgen,
        &mut seq,
    );
    let AfterBracketAcceptance::Fresh(after) = fresh else {
        panic!("a fresh acquisition accepts: {fresh:?}");
    };
    assert_eq!((seq, after.seq), (3, 3));
    assert_eq!(after.window, Some((30, 40)));
    let span20 = after
        .deltas()
        .expect("the 110->120 interval carries its deltas");
    assert_eq!((span20[0].entered, span20[0].returned), (10, 10));
    let aggregate20 =
        render_aggregate_bracket(span20, CounterMode::Counts, inside.seq, after.seq);
    assert_eq!(aggregate20["rows"][0]["entered"], serde_json::json!(10));
    assert!(aggregate20.get("total").is_none());
    let (verdict, preserved) = map_after_acceptance(AfterBracketAcceptance::Fresh(after));
    assert_eq!(verdict, CloseBracketVerdict::Matched);
    let kept = preserved.expect("the close preserves its fresh interval");
    assert_eq!(kept.seq, 3);
    let kept_span = kept.deltas().expect("the preserved receipt keeps deltas");
    assert_eq!((kept_span[0].entered, kept_span[0].returned), (10, 10));
}

#[test]
fn selected_detail_bracket_deltas_emit_nothing_on_failure() {
    // Failed observations emit no fabricated delta: refused
    // before brackets mint no receipt, `Initial` and
    // `GenerationChanged` carry `None` (never zeros), failed and
    // mismatched after brackets carry no receipt, and the close
    // mapping preserves nothing for them.
    use super::super::counter_collector::ReadStage;
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    let before = accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("before accepts");
    assert_eq!(seq, 1);
    assert!(
        before.deltas().is_none(),
        "Initial carries no interval, never zeros"
    );
    let saturated = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
        CounterHealth {
            saturated: true,
            contended: false,
        },
        KernelEvidence::default(),
    );
    assert_eq!(
        accept_before_bracket(&mut brackets, Ok(saturated), &scene.plan, brgen, &mut seq)
            .unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology,
        "an unhealthy acquisition mints no receipt"
    );
    assert_eq!(seq, 1);
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    assert_eq!(
        accept_before_bracket(&mut brackets, Ok(r1), &scene.plan, brgen, &mut seq).unwrap_err(),
        SelectedDetailRefusal::BroadPlanTopology,
        "a latched-out acquisition mints no receipt"
    );
    assert_eq!(seq, 1);
    let brgen8 = NonZeroU64::new(BROAD_GENERATION + 1).unwrap();
    let r8 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen8,
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(40, 50),
    );
    let jumped = accept_before_bracket(&mut brackets, Ok(r8), &scene.plan, brgen8, &mut seq)
        .expect("the fresh generation adopts");
    assert_eq!((seq, jumped.seq), (2, 2));
    assert!(
        jumped.deltas().is_none(),
        "GenerationChanged carries no interval across generations"
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Err(ReadStage::Budget),
            &scene.plan,
            CounterMode::Counts,
            brgen8,
            &mut seq
        ),
        AfterBracketAcceptance::Unavailable,
        "a failed acquisition carries no receipt"
    );
    assert_eq!(seq, 2);
    let bad = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen8,
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(40, 50),
        CounterHealth {
            saturated: true,
            contended: false,
        },
        KernelEvidence::default(),
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(bad),
            &scene.plan,
            CounterMode::Counts,
            brgen8,
            &mut seq
        ),
        AfterBracketAcceptance::Mismatched("health"),
        "an unhealthy after bracket carries no receipt"
    );
    assert_eq!(seq, 2);
    let (verdict, preserved) = map_after_acceptance(AfterBracketAcceptance::Unavailable);
    assert_eq!(verdict, CloseBracketVerdict::AfterUnavailable);
    assert!(preserved.is_none(), "no receipt is fabricated for loss");
    let (verdict, preserved) =
        map_after_acceptance(AfterBracketAcceptance::Mismatched("rejected"));
    assert_eq!(verdict, CloseBracketVerdict::Mismatched("rejected"));
    assert!(
        preserved.is_none(),
        "no receipt is fabricated for rejection"
    );
}

#[test]
fn selected_detail_reserve_budget_refusal_publishes_accepted_deltas() {
    // Accepted-read-then-refusal (gate Budget): the before
    // acquisition accepts through the collector (100→110,
    // nonzero deltas, seq 2), then the gate refuses Budget; the
    // refusal must publish the accepted receipt with its exact
    // interval for aggregate rendering — never None, never
    // silent zeros.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let before = accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("baseline accepts");
    assert_eq!((seq, before.seq), (1, 1));
    assert!(
        before.deltas().is_none(),
        "Initial installs the baseline with no interval"
    );
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let proved = promotion_scene(
        convert_a,
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    // Exactly the permanent scratch charge, so zero usable
    // headroom remains and the gate's multi-MiB child charge
    // refuses Budget after the collector already advanced.
    let tiny = SemanticResourcePool::reference_limit(1024 * 1024);
    let err = reserve_detail_window_on_banks_collecting(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &mut brackets,
        &mut seq,
        Ok(r1),
        &tiny.reserver(),
        &custody,
    )
    .unwrap_err();
    assert_eq!(
        err.refusal,
        SelectedDetailRefusal::Gate(DetailToggleRefusal::Budget),
        "the exhausted pool refuses at the gate"
    );
    assert_eq!(
        seq, 2,
        "the accepted read advanced the collector before the gate refused"
    );
    let bracket = err
        .bracket
        .expect("the Budget refusal publishes its accepted bracket");
    assert_eq!(bracket.seq, 2);
    assert_eq!(bracket.window, Some((20, 30)));
    let deltas = bracket
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    assert_eq!((deltas[3].entered, deltas[3].returned), (10, 10));
    let aggregate =
        render_aggregate_bracket(deltas, CounterMode::Counts, before.seq, bracket.seq);
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(10));
    assert_eq!(aggregate["rows"][0]["returned"], serde_json::json!(10));
    assert!(aggregate.get("total").is_none());
    assert!(
        custody.take_reserved().is_none(),
        "a refused reserve queues nothing"
    );
}

#[test]
fn selected_detail_close_quarantined_refusal_publishes_accepted_after_deltas() {
    // Accepted-after-then-refusal (close Quarantined): the after
    // acquisition accepts through the collector (100→110,
    // nonzero deltas, seq 2), then the close refuses
    // Quarantined; the refusal must publish the after receipt
    // with its exact interval — never None, never silent zeros.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let before = accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("baseline accepts");
    assert_eq!((seq, before.seq), (1, 1));
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let proved = promotion_scene(
        convert_a,
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let before_read = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    reserve_detail_window_on_banks(
        &scene.banks,
        broad_facts(BROAD_GENERATION, false),
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &before_read,
        seq,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("proved request reserves");
    let reservation = custody.take_reserved().expect("placed");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    scene.banks.poison_directory_for_test();
    let err = close_detail_window_on_banks_collecting(
        window,
        &scene.banks,
        &scene.plan,
        &mut brackets,
        &mut seq,
        Ok(r1),
        CounterMode::Counts,
        brgen,
    )
    .unwrap_err();
    assert_eq!(
        err.refusal,
        DetailToggleRefusal::Quarantined,
        "the poisoned close refuses Quarantined"
    );
    assert_eq!(err.bracket, CloseBracketVerdict::Matched);
    assert_eq!((err.seq_before, err.seq_after), (1, 2));
    assert_eq!(
        seq, 2,
        "the accepted after read advanced the collector before the close refused"
    );
    let after = err
        .after_receipt
        .expect("the Quarantined refusal publishes its after receipt");
    assert_eq!(after.seq, 2);
    assert_eq!(after.window, Some((20, 30)));
    let deltas = after
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    let aggregate =
        render_aggregate_bracket(deltas, CounterMode::Counts, before.seq, after.seq);
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(10));
    assert!(aggregate.get("total").is_none());
}

#[test]
fn selected_detail_session_reserve_budget_refusal_publishes_accepted_deltas() {
    // Session-path accepted-read-then-refusal (gate Budget): the
    // before acquisition accepts through the collector (100→110,
    // nonzero deltas, seq 2), then the Session gate refuses
    // Budget; the refusal must publish the accepted receipt with
    // its exact interval — never None, never silent zeros.
    // Through [`reserve_detail_window`] with [`BanksBroad`], not
    // the banks helper.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets =
        BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
    );
    let before = accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("baseline accepts");
    assert_eq!((seq, before.seq), (1, 1));
    assert!(
        before.deltas().is_none(),
        "Initial installs the baseline with no interval"
    );
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let proved = promotion_scene(
        convert_a,
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let tiny = SemanticResourcePool::reference_limit(1024 * 1024);
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, false),
    };
    let err = reserve_detail_window(
        &broad,
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &mut brackets,
        &mut seq,
        Ok(r1),
        &tiny.reserver(),
        &custody,
    )
    .unwrap_err();
    assert_eq!(
        err.refusal,
        SelectedDetailRefusal::Gate(DetailToggleRefusal::Budget),
        "the exhausted pool refuses at the Session gate"
    );
    assert_eq!(
        seq, 2,
        "the accepted read advanced the collector before the Session gate refused"
    );
    let bracket = err
        .bracket
        .expect("the Session Budget refusal publishes its accepted bracket");
    assert_eq!(bracket.seq, 2);
    assert_eq!(bracket.window, Some((20, 30)));
    let deltas = bracket
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    assert_eq!((deltas[3].entered, deltas[3].returned), (10, 10));
    let aggregate =
        render_aggregate_bracket(deltas, CounterMode::Counts, before.seq, bracket.seq);
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(10));
    assert_eq!(aggregate["rows"][0]["returned"], serde_json::json!(10));
    assert!(aggregate.get("total").is_none());
    assert!(
        custody.take_reserved().is_none(),
        "a refused reserve queues nothing"
    );
}
