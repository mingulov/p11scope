
#[test]
fn selected_detail_session_refused_interval_conserved_through_next_acquisition() {
    // Conservation across the refusal boundary: the refused
    // 100→110 interval (Budget, seq 2) and the next successful
    // 110→120 interval (seq 3) are each available exactly once,
    // with no dropped or duplicated counts. Ties the error
    // receipt to the collector's continuing baseline.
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
    let tiny = SemanticResourcePool::reference_limit(1024 * 1024);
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
    let refused = reserve_detail_window(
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
        refused.refusal,
        SelectedDetailRefusal::Gate(DetailToggleRefusal::Budget)
    );
    assert_eq!(seq, 2);
    let first = refused
        .bracket
        .expect("the refused 100->110 interval publishes its receipt");
    assert_eq!(first.seq, 2);
    assert_eq!(first.window, Some((20, 30)));
    let first_deltas = first
        .deltas()
        .expect("the refused interval carries its deltas");
    assert_eq!(
        (first_deltas[0].entered, first_deltas[0].returned),
        (10, 10)
    );
    assert!(custody.take_reserved().is_none());
    let r2 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 120, 120),
        window_of(30, 40),
    );
    let second = reserve_detail_window(
        &broad,
        &scene.plan,
        &scene.objects,
        &proved.request,
        &proved.bundle,
        &mut brackets,
        &mut seq,
        Ok(r2),
        &scene.pool.reserver(),
        &custody,
    )
    .expect("the next 110->120 acquisition succeeds");
    assert_eq!((seq, second.seq), (3, 3));
    assert_eq!(second.window, Some((30, 40)));
    let second_deltas = second
        .deltas()
        .expect("the next interval carries its deltas");
    assert_eq!(
        (second_deltas[0].entered, second_deltas[0].returned),
        (10, 10)
    );
    let first_rendered =
        render_aggregate_bracket(first_deltas, CounterMode::Counts, before.seq, first.seq);
    let second_rendered =
        render_aggregate_bracket(second_deltas, CounterMode::Counts, first.seq, second.seq);
    assert_eq!(first_rendered["rows"][0]["entered"], serde_json::json!(10));
    assert_eq!(second_rendered["rows"][0]["entered"], serde_json::json!(10));
    assert!(first_rendered.get("total").is_none());
    assert!(second_rendered.get("total").is_none());
    assert!(custody.is_occupied());
    custody.take_reserved().expect("second placed").abandon();
    assert!(!custody.is_occupied());
}
