
#[test]
fn selected_detail_session_close_quarantined_refusal_publishes_accepted_after_deltas() {
    // Session-path accepted-after-then-refusal (close Quarantined):
    // the after acquisition accepts through the collector
    // (100→110, nonzero deltas, seq 2), then the Session close
    // refuses Quarantined; the refusal must publish the after
    // receipt with its exact interval — never None, never silent
    // zeros. Through [`close_detail_window`] with [`BanksBroad`],
    // not the banks helper.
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
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, false),
    };
    let err = close_detail_window(
        window,
        &broad,
        &scene.plan,
        CounterMode::Counts,
        &mut brackets,
        &mut seq,
        Ok(r1),
    )
    .unwrap_err();
    assert_eq!(
        err.refusal,
        DetailToggleRefusal::Quarantined,
        "the poisoned Session close refuses Quarantined"
    );
    assert_eq!(err.bracket, CloseBracketVerdict::Matched);
    assert_eq!((err.seq_before, err.seq_after), (1, 2));
    assert_eq!(
        seq, 2,
        "the accepted after read advanced the collector before the Session close refused"
    );
    let after = err
        .after_receipt
        .expect("the Session Quarantined refusal publishes its after receipt");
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

/// Broad that occupies custody during the gate: the unit seam for
/// post-acceptance custody placement refusal (the impossible
/// occupied race). The outer reserve verifies vacant, accepts
/// (seq advances), then the gate occupies with a dummy
/// reservation before returning the real one; the outer placement
/// then fails with the accepted receipt, abandoning the real
/// reservation while the dummy stays placed.
struct OccupyingBroad<'a> {
    inner: BanksBroad<'a>,
    custody: DetailWindowCustody,
    bundle: &'a crate::inventory_promotion::lifecycle::PreparationBundle,
}

impl BroadSession for OccupyingBroad<'_> {
    fn generation(&self) -> NonZeroU64 {
        self.inner.generation()
    }
    fn reserve_gate(
        &self,
        broad_plan: &AttachPlan,
        child_objects: &PinnedObjects,
        selected: u32,
        child_slots: &[Slot],
        read_seq_before: u64,
        reserve: &SemanticResourceReserver,
    ) -> Result<DetailWindowReservation, DetailToggleRefusal> {
        let real = self.inner.reserve_gate(
            broad_plan,
            child_objects,
            selected,
            child_slots,
            read_seq_before,
            reserve,
        )?;
        let dummy = self.inner.reserve_gate(
            broad_plan,
            child_objects,
            selected,
            child_slots,
            read_seq_before,
            reserve,
        )?;
        let receipt =
            PreparedChildReceipt::of_bundle(self.bundle).expect("bundle seals dummy receipt");
        self.custody
            .place_reserved(ReservedDetailWindow::new(dummy, receipt))
            .expect("dummy occupies vacant custody during gate");
        Ok(real)
    }
    fn close_window(
        &self,
        window: CounterDetailWindow,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal>
    {
        self.inner.close_window(window, read_seq_after)
    }
}

#[test]
fn selected_detail_session_reserve_custody_refusal_publishes_accepted_deltas() {
    // Post-acceptance custody placement refusal (impossible
    // occupied race): verify passes vacant, the before acquisition
    // accepts (100→110, seq 2), the gate succeeds, then placement
    // fails occupied; the refusal must publish the accepted
    // receipt and abandon the real reservation (dummy stays).
    // The pool fits two detail-child envelopes at the release
    // profile; the 64 MiB staging pool only fits two at 512 slots.
    let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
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
    let occupying = OccupyingBroad {
        inner: BanksBroad {
            banks: Some(&scene.banks),
            facts: broad_facts(BROAD_GENERATION, false),
        },
        custody: custody.clone(),
        bundle: &proved.bundle,
    };
    let err = reserve_detail_window(
        &occupying,
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &mut brackets,
        &mut seq,
        Ok(r1),
        &scene.pool.reserver(),
        &custody,
    )
    .unwrap_err();
    assert_eq!(
        err.refusal,
        SelectedDetailRefusal::WindowActive,
        "the occupied race refuses at custody placement"
    );
    assert_eq!(seq, 2, "the accepted read advanced before custody refused");
    let bracket = err
        .bracket
        .expect("the custody refusal publishes its accepted bracket");
    assert_eq!(bracket.seq, 2);
    assert_eq!(bracket.window, Some((20, 30)));
    let deltas = bracket
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    let aggregate =
        render_aggregate_bracket(deltas, CounterMode::Counts, before.seq, bracket.seq);
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(10));
    assert!(aggregate.get("total").is_none());
    let charged_after_reserve = scene.pool.snapshot().charged_bytes;
    assert!(
        custody.is_occupied(),
        "the dummy holds custody after the real abandons"
    );
    let dummy = custody.take_reserved().expect("dummy placed during gate");
    assert_eq!(dummy.selected(), 0);
    dummy.abandon();
    let charged_after_cleanup = scene.pool.snapshot().charged_bytes;
    assert!(
        charged_after_cleanup < charged_after_reserve,
        "abandoning the dummy releases its charge (real already released)"
    );
    assert!(!custody.is_occupied());
}

#[test]
fn selected_detail_session_reserve_broad_stopping_refusal_publishes_accepted_deltas() {
    // Non-Budget gate refusal (BroadStopping) through the same
    // generic post-acceptance arm: the before acquisition accepts
    // (100→110, seq 2), then the stopped gate refuses; the
    // refusal must publish the accepted receipt.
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
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, true),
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
        &scene.pool.reserver(),
        &custody,
    )
    .unwrap_err();
    assert_eq!(
        err.refusal,
        SelectedDetailRefusal::Gate(DetailToggleRefusal::BroadStopping),
        "the stopped gate refuses after acceptance"
    );
    assert_eq!(seq, 2);
    let bracket = err
        .bracket
        .expect("the BroadStopping refusal publishes its accepted bracket");
    assert_eq!(bracket.seq, 2);
    let deltas = bracket
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    let aggregate =
        render_aggregate_bracket(deltas, CounterMode::Counts, before.seq, bracket.seq);
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(10));
    assert!(aggregate.get("total").is_none());
    assert!(custody.take_reserved().is_none());
}

#[test]
fn selected_detail_session_reserve_window_active_preacceptance_carries_no_receipt() {
    // Pre-acceptance WindowActive (occupied custody): verify fails
    // before any observation, so no receipt is minted and `seq`
    // stays untouched.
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
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("baseline accepts");
    assert_eq!(seq, 1);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let first = promotion_scene(
        convert_a.clone(),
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
        &first.request,
        &first.bundle,
        &before_read,
        seq,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("first reserve places");
    assert!(custody.is_occupied());
    let second = promotion_scene(
        convert_a,
        scene.objects.clone(),
        scene.id_a,
        Some(0x90),
        0xC00,
        0xE9E,
    );
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, false),
    };
    let err = reserve_detail_window(
        &broad,
        &scene.plan,
        &scene.objects,
        &second.request,
        &second.bundle,
        &mut brackets,
        &mut seq,
        Ok(r1),
        &scene.pool.reserver(),
        &custody,
    )
    .unwrap_err();
    assert_eq!(err.refusal, SelectedDetailRefusal::WindowActive);
    assert!(
        err.bracket.is_none(),
        "pre-acceptance refusal mints no receipt"
    );
    assert_eq!(seq, 1, "pre-acceptance refusal leaves seq untouched");
    assert!(custody.is_occupied(), "the first window still holds");
    custody.take_reserved().expect("first survives").abandon();
    assert!(!custody.is_occupied());
}

#[test]
fn selected_detail_session_reserve_foreign_generation_preacceptance_carries_no_receipt() {
    // Pre-acceptance foreign generation: the offered read is not
    // this broad capture, so acceptance refuses without observing,
    // with no receipt and `seq` untouched (and no sticky poisoning).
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
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("baseline accepts");
    assert_eq!(seq, 1);
    let foreign_gen = NonZeroU64::new(999).unwrap();
    let r_foreign = scripted_read(
        &scene.pool,
        &scene.plan,
        foreign_gen,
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
        Ok(r_foreign),
        &scene.pool.reserver(),
        &custody,
    )
    .unwrap_err();
    assert_eq!(err.refusal, SelectedDetailRefusal::BroadPlanTopology);
    assert!(err.bracket.is_none(), "foreign read mints no receipt");
    assert_eq!(seq, 1, "foreign refusal leaves seq untouched");
    assert!(custody.take_reserved().is_none());
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    let bracket = accept_before_bracket(&mut brackets, Ok(r1), &scene.plan, brgen, &mut seq)
        .expect("healthy read still accepts after foreign refusal");
    assert_eq!((seq, bracket.seq), (2, 2));
}

#[test]
fn selected_detail_session_close_unavailable_refusal_carries_no_receipt() {
    // Close refusal with unavailable after acquisition: the failed
    // final scrape assigns no seq, so the refused close carries no
    // fabricated receipt, with truthful AfterUnavailable verdict
    // and last-accepted seq boundaries.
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
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("baseline accepts");
    assert_eq!(seq, 1);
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
    scene.banks.poison_directory_for_test();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, false),
    };
    let err = close_detail_window(
        window,
        &broad,
        &scene.plan,
        CounterMode::Counts,
        &mut brackets,
        &mut seq,
        Err(ReadStage::BankRouting),
    )
    .unwrap_err();
    assert_eq!(err.refusal, DetailToggleRefusal::Quarantined);
    assert_eq!(err.bracket, CloseBracketVerdict::AfterUnavailable);
    assert_eq!((err.seq_before, err.seq_after), (1, 1));
    assert_eq!(seq, 1, "unavailable after read leaves seq untouched");
    assert!(
        err.after_receipt.is_none(),
        "no receipt is fabricated for loss"
    );
}

#[test]
fn selected_detail_session_close_mismatched_refusal_carries_no_receipt() {
    // Close refusal with mismatched after acquisition (wrong
    // generation): the defective read assigns no seq, so the
    // refused close carries no fabricated receipt, with truthful
    // Mismatched verdict and last-accepted seq boundaries.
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
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("baseline accepts");
    assert_eq!(seq, 1);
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
    let wrong_gen = NonZeroU64::new(999).unwrap();
    let r_bad = scripted_read(
        &scene.pool,
        &scene.plan,
        wrong_gen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
    );
    scene.banks.poison_directory_for_test();
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, false),
    };
    let err = close_detail_window(
        window,
        &broad,
        &scene.plan,
        CounterMode::Counts,
        &mut brackets,
        &mut seq,
        Ok(r_bad),
    )
    .unwrap_err();
    assert_eq!(err.refusal, DetailToggleRefusal::Quarantined);
    assert_eq!(err.bracket, CloseBracketVerdict::Mismatched("generation"));
    assert_eq!((err.seq_before, err.seq_after), (1, 1));
    assert_eq!(seq, 1, "mismatched after read leaves seq untouched");
    assert!(
        err.after_receipt.is_none(),
        "no receipt is fabricated for mismatch"
    );
}

#[test]
fn selected_detail_session_reserve_success_publishes_accepted_deltas() {
    // Healthy Session reserve success control: the before
    // acquisition accepts (100→110, seq 2), the gate charges and
    // custody places; the Ok receipt carries the exact interval.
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
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, false),
    };
    let bracket = reserve_detail_window(
        &broad,
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &mut brackets,
        &mut seq,
        Ok(r1),
        &scene.pool.reserver(),
        &custody,
    )
    .expect("healthy Session reserve succeeds");
    assert_eq!((seq, bracket.seq), (2, 2));
    assert_eq!(bracket.window, Some((20, 30)));
    let deltas = bracket
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    let aggregate =
        render_aggregate_bracket(deltas, CounterMode::Counts, before.seq, bracket.seq);
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(10));
    assert!(aggregate.get("total").is_none());
    assert!(custody.is_occupied(), "success places the reservation");
    let placed = custody.take_reserved().expect("placed");
    assert_eq!(placed.selected(), 0);
    placed.abandon();
    assert!(!custody.is_occupied());
}

#[test]
fn selected_detail_session_close_success_delivers_lineage_and_after_receipt() {
    // Healthy Session close success control: the after acquisition
    // accepts (100→110, seq 2) and the close delivers lineage with
    // the exact after interval (no combined totals).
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
    let broad = BanksBroad {
        banks: Some(&scene.banks),
        facts: broad_facts(BROAD_GENERATION, false),
    };
    let report = close_detail_window(
        window,
        &broad,
        &scene.plan,
        CounterMode::Counts,
        &mut brackets,
        &mut seq,
        Ok(r1),
    )
    .expect("healthy Session close succeeds");
    assert_eq!((report.seq_before, report.seq_after), (1, 2));
    assert_eq!(report.bracket, CloseBracketVerdict::Matched);
    assert_eq!(seq, 2);
    assert_eq!(report.lineage.broad_read_seq_before, 1);
    assert_eq!(report.lineage.broad_read_seq_after, 2);
    let after = report
        .after_receipt
        .as_ref()
        .expect("the Matched close carries its after receipt");
    assert_eq!(after.seq, 2);
    let deltas = after
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    let aggregate =
        render_aggregate_bracket(deltas, CounterMode::Counts, before.seq, after.seq);
    assert_eq!(aggregate["rows"][0]["entered"], serde_json::json!(10));
    assert!(aggregate.get("total").is_none());
}
