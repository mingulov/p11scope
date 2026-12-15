//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Collecting-close bracket tests (split from bracket_tests.rs).

use super::*;

#[test]
fn selected_detail_collecting_close_matches_identical_cumulative_loss() {
    // Unchanged cumulative loss brackets cleanly on the collecting
    // path: the before read opens with cumulative counts, the
    // identical after read compares against the installed
    // baseline's vector and matches, collecting the same rows.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let kernel = KernelEvidence {
        ring_loss: 7,
        start_insert_failures: 3,
        ..Default::default()
    };
    let r0 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
        CounterHealth::default(),
        kernel,
    );
    let before = accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("cumulative before accepts");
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
    let before_read = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
        CounterHealth::default(),
        kernel,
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
    .expect("cumulative before reserves");
    let reservation = custody.take_reserved().expect("placed");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    let r1 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(20, 30),
        CounterHealth::default(),
        kernel,
    );
    let report = close_detail_window_on_banks_collecting(
        window,
        &scene.banks,
        &scene.plan,
        &mut brackets,
        &mut seq,
        Ok(r1),
        CounterMode::Counts,
        brgen,
    )
    .expect("close delivers its true marks");
    assert_eq!(report.bracket, CloseBracketVerdict::Matched);
    assert_eq!((report.seq_before, report.seq_after), (1, 2));
    assert_eq!(seq, 2);
    let after = report
        .after_receipt
        .expect("a matched close carries its after receipt");
    assert_eq!(after.seq, 2);
    let deltas = after
        .deltas()
        .expect("the identical interval carries zero deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (0, 0));
    assert_eq!((deltas[3].entered, deltas[3].returned), (0, 0));
}

#[test]
fn selected_detail_collecting_close_discloses_grown_loss_without_receipt() {
    // Grown loss cells disclose as a kernel mismatch with no
    // receipt and the seq untouched: the after read's vector
    // differs from the installed baseline's, so the interval is
    // unusable — but the close still delivers its true marks.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let r0 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
        CounterHealth::default(),
        KernelEvidence {
            ring_loss: 7,
            start_insert_failures: 3,
            ..Default::default()
        },
    );
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("cumulative before accepts");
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
    let r1 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
        CounterHealth::default(),
        KernelEvidence {
            ring_loss: 7,
            start_insert_failures: 4,
            ..Default::default()
        },
    );
    let report = close_detail_window_on_banks_collecting(
        window,
        &scene.banks,
        &scene.plan,
        &mut brackets,
        &mut seq,
        Ok(r1),
        CounterMode::Counts,
        brgen,
    )
    .expect("close delivers its true marks");
    assert_eq!(
        report.bracket,
        CloseBracketVerdict::Mismatched("kernel"),
        "grown loss names its mismatch"
    );
    assert!(
        report.after_receipt.is_none(),
        "a mismatched close carries no receipt"
    );
    assert_eq!(
        (report.seq_before, report.seq_after),
        (1, 1),
        "the close still delivers its true seqs"
    );
    assert_eq!(seq, 1, "a mismatched after assigns no seq");
}

#[test]
fn selected_detail_collecting_close_keeps_exact_deltas_under_unchanged_loss() {
    // Unchanged cumulative loss keeps the interval exact: the
    // after read matches against the installed baseline's vector
    // and the receipt carries the exact row deltas.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let kernel = KernelEvidence {
        ring_loss: 7,
        start_insert_failures: 3,
        ..Default::default()
    };
    let r0 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
        CounterHealth::default(),
        kernel,
    );
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("cumulative before accepts");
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
    let before_read = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 100, 100),
        window_of(10, 20),
        CounterHealth::default(),
        kernel,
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
    .expect("cumulative before reserves");
    let reservation = custody.take_reserved().expect("placed");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    let r1 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 110, 110),
        window_of(20, 30),
        CounterHealth::default(),
        kernel,
    );
    let report = close_detail_window_on_banks_collecting(
        window,
        &scene.banks,
        &scene.plan,
        &mut brackets,
        &mut seq,
        Ok(r1),
        CounterMode::Counts,
        brgen,
    )
    .expect("close delivers its true marks");
    assert_eq!(report.bracket, CloseBracketVerdict::Matched);
    assert_eq!((report.seq_before, report.seq_after), (1, 2));
    let after = report
        .after_receipt
        .expect("a matched close carries its after receipt");
    let deltas = after
        .deltas()
        .expect("the 100->110 interval carries its deltas");
    assert_eq!((deltas[0].entered, deltas[0].returned), (10, 10));
    assert_eq!((deltas[3].entered, deltas[3].returned), (10, 10));
}
