//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! After-bracket acceptance and interval-loss tests.

use super::*;

#[test]
fn selected_detail_after_bracket_matches_unchanged_cumulative_loss() {
    // Unchanged cumulative counts bracket cleanly: the after read's
    // loss cells equal the before vector, so no loss happened
    // inside the window, however large the counts.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let proved = promotion_scene(
        convert_a.clone(),
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let kernel = KernelEvidence {
        ring_loss: 7,
        start_insert_failures: 3,
        ..Default::default()
    };
    let before = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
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
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("cumulative before opens");
    let reservation = custody.take_reserved().expect("placed");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    let after = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 12),
        window_of(40, 50),
        CounterHealth::default(),
        kernel,
    );
    let bracket = CloseBracket::new(
        SEQ_AFTER,
        CounterMode::Counts,
        Some(&after),
        before.view().kernel,
    );
    let report = close_detail_window_on_banks(
        window,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("close delivers its true marks");
    assert_eq!(
        report.bracket,
        CloseBracketVerdict::Matched,
        "unchanged cumulative loss matches"
    );
    assert_eq!(
        (report.seq_before, report.seq_after),
        (SEQ_BEFORE, SEQ_AFTER),
        "the close still delivers its true seqs"
    );
}

#[test]
fn selected_detail_after_bracket_unknown_before_mismatches() {
    // Unread before evidence never compares equal as zeros: the
    // counted cells agree exactly, but the before side is unknown,
    // so the close discloses the mismatch and still delivers its
    // true live marks and seqs.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let convert_a = convert_for(&scene.plan, scene.id_a);
    let proved = promotion_scene(
        convert_a.clone(),
        scene.objects.clone(),
        scene.id_a,
        Some(0x80),
        0xC00,
        0xE9E,
    );
    let custody = DetailWindowCustody::new();
    let kernel = KernelEvidence {
        ring_loss: 7,
        start_insert_failures: 3,
        ..Default::default()
    };
    let before = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 8, 9),
        window_of(30, 40),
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
        &before,
        SEQ_BEFORE,
        &scene.pool.reserver(),
        &custody,
    )
    .expect("cumulative before opens");
    let reservation = custody.take_reserved().expect("placed");
    let window = reservation.bind_generation(DETAIL_GENERATION);
    let after = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        CounterMode::Counts,
        &counts_for(&scene.plan, 11, 12),
        window_of(40, 50),
        CounterHealth::default(),
        kernel,
    );
    let bracket = CloseBracket::new(
        SEQ_AFTER,
        CounterMode::Counts,
        Some(&after),
        KernelEvidence {
            unknown_cells: 1,
            ..before.view().kernel
        },
    );
    let report = close_detail_window_on_banks(
        window,
        &scene.banks,
        NonZeroU64::new(BROAD_GENERATION).unwrap(),
        &scene.plan,
        &bracket,
    )
    .expect("close delivers its true marks");
    assert_eq!(
        report.bracket,
        CloseBracketVerdict::Mismatched("kernel"),
        "unread before evidence mismatches, never Matched"
    );
    assert_eq!(
        (report.seq_before, report.seq_after),
        (SEQ_BEFORE, SEQ_AFTER),
        "the close still delivers its true seqs"
    );
}

#[test]
fn selected_detail_after_bracket_acceptance_discloses_without_promotion() {
    use crate::metrics::counter_collector::ReadStage;
    // accept_after_bracket: a fresh acceptance assigns; a failed
    // acquisition is explicitly unavailable; a defective or
    // collector-rejected one is mismatched — never Matched, never
    // promoted to fresh. The seq advances only on acceptance.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    // Chain a before-accept first, as the session path does.
    let r0 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("before accepts");
    assert_eq!(seq, 1);
    // Fresh final acquisition: assigns and returns its identity.
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    let fresh = accept_after_bracket(
        &mut brackets,
        Ok(r1),
        &scene.plan,
        CounterMode::Counts,
        brgen,
        &mut seq,
    );
    let AfterBracketAcceptance::Fresh(receipt) = fresh else {
        panic!("a fresh acquisition accepts: {fresh:?}");
    };
    assert_eq!((seq, receipt.seq), (2, 2));
    assert_eq!(receipt.window, Some((20, 30)));
    // Failed acquisition: explicitly unavailable with the seq
    // untouched (the preserved failed-final-acquisition boundary:
    // the last accepted seq brackets, never fresh).
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Err(ReadStage::Budget),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut seq
        ),
        AfterBracketAcceptance::Unavailable
    );
    assert_eq!(seq, 2, "a failed acquisition assigns no seq");
    // Collector-rejected acquisition: mismatched, never Matched.
    let mut stuck = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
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
    // The latched bad read installed no baseline, so there is no
    // kernel interval to compare against: mismatched on kernel
    // evidence (never a self-comparison), still never Matched.
    assert_eq!(
        accept_after_bracket(
            &mut stuck,
            Ok(good),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut stuck_seq
        ),
        AfterBracketAcceptance::Mismatched("kernel")
    );
    assert_eq!(stuck_seq, 0, "a latched-out acquisition assigns no seq");
    // Wrong-mode acquisition: mismatched without observing.
    let wrong = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(30, 40),
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(wrong),
            &scene.plan,
            CounterMode::Latency,
            brgen,
            &mut seq
        ),
        AfterBracketAcceptance::Mismatched("mode")
    );
    assert_eq!(seq, 2, "a mismatched acquisition assigns no seq");
}

#[test]
fn selected_detail_after_bracket_without_baseline_mismatches_kernel() {
    // No accepted before bracket installed a baseline: the after
    // read must not compare against itself as a clean empty
    // interval. It mismatches on kernel evidence, assigns no seq,
    // and observes nothing (the next window still opens on a fresh
    // before bracket).
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let read = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(read),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut seq,
        ),
        AfterBracketAcceptance::Mismatched("kernel")
    );
    assert_eq!(seq, 0, "a baseline-less close assigns no seq");
    assert!(brackets.collector.current().is_none());
}

#[test]
fn selected_detail_after_bracket_without_baseline_latches_sticky_loss() {
    // No-baseline twin of the latch arm: a same-generation unhealthy
    // or failed-rows after read latches the sticky loss even though
    // there is no interval to compare, so a later healthy
    // same-generation before bracket stays unavailable instead of
    // opening on a cleared collector. A foreign-generation unhealthy
    // read discloses without latching.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    {
        let mut brackets =
            BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
        let mut seq = 0;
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
        assert_eq!(
            accept_after_bracket(
                &mut brackets,
                Ok(bad),
                &scene.plan,
                CounterMode::Counts,
                brgen,
                &mut seq,
            ),
            AfterBracketAcceptance::Mismatched("kernel")
        );
        assert_eq!(seq, 0, "a latched baseline-less close assigns no seq");
        assert!(brackets.collector.current().is_none());
        let good = scripted_read(
            &scene.pool,
            &scene.plan,
            brgen,
            CounterMode::Counts,
            &counts_for(&scene.plan, 5, 7),
            window_of(20, 30),
        );
        assert_eq!(
            accept_before_bracket(&mut brackets, Ok(good), &scene.plan, brgen, &mut seq),
            Err(SelectedDetailRefusal::BroadPlanTopology),
            "the latched collector must refuse a healthy same-generation before bracket"
        );
        assert_eq!(seq, 0, "a refused before bracket assigns no seq");
        assert!(brackets.collector.current().is_none());
    }
    {
        let mut brackets =
            BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
        let mut seq = 0;
        let storage =
            ReadReservation::reserve(4, 0, &scene.pool.reserver()).expect("failed read reserves");
        let failed = CounterRead::new(
            brgen,
            CounterMode::Counts,
            window_of(10, 20),
            Err(CounterIssue::Topology),
            CounterHealth::default(),
            KernelEvidence::default(),
            storage,
        )
        .expect("failed read packs");
        assert_eq!(
            accept_after_bracket(
                &mut brackets,
                Ok(failed),
                &scene.plan,
                CounterMode::Counts,
                brgen,
                &mut seq,
            ),
            AfterBracketAcceptance::Mismatched("kernel")
        );
        assert_eq!(seq, 0, "a latched baseline-less close assigns no seq");
        assert!(brackets.collector.current().is_none());
        let good = scripted_read(
            &scene.pool,
            &scene.plan,
            brgen,
            CounterMode::Counts,
            &counts_for(&scene.plan, 5, 7),
            window_of(20, 30),
        );
        assert_eq!(
            accept_before_bracket(&mut brackets, Ok(good), &scene.plan, brgen, &mut seq),
            Err(SelectedDetailRefusal::BroadPlanTopology),
            "a failed-rows latch must refuse a healthy same-generation before bracket"
        );
        assert_eq!(seq, 0, "a refused before bracket assigns no seq");
        assert!(brackets.collector.current().is_none());
    }
    {
        let foreign = NonZeroU64::new(BROAD_GENERATION + 1).unwrap();
        let mut brackets =
            BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
        let mut seq = 0;
        let bad = scripted_read_with_signals(
            &scene.pool,
            &scene.plan,
            foreign,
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
            accept_after_bracket(
                &mut brackets,
                Ok(bad),
                &scene.plan,
                CounterMode::Counts,
                brgen,
                &mut seq,
            ),
            AfterBracketAcceptance::Mismatched("kernel")
        );
        assert_eq!(seq, 0, "a foreign baseline-less close assigns no seq");
        let good = scripted_read(
            &scene.pool,
            &scene.plan,
            brgen,
            CounterMode::Counts,
            &counts_for(&scene.plan, 5, 7),
            window_of(20, 30),
        );
        accept_before_bracket(&mut brackets, Ok(good), &scene.plan, brgen, &mut seq)
            .expect("a foreign unhealthy read must not latch the collector");
        assert_eq!(
            seq, 1,
            "the healthy before bracket opens after a foreign read"
        );
    }
}

#[test]
fn selected_detail_after_bracket_unknown_evidence_mismatches() {
    // Unread evidence on either side of the window mismatches,
    // even when the counted cells agree exactly: two
    // unread-evidence reads must not compare equal as zeros. The
    // seq advances only on acceptance.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let kernel = KernelEvidence {
        ring_loss: 7,
        start_insert_failures: 3,
        ..Default::default()
    };
    // Unknown after: the before baseline is exact, the after read
    // carries the same counts with one unread cell.
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let r0 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
        CounterHealth::default(),
        kernel,
    );
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("before accepts");
    assert_eq!(seq, 1);
    let r1 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
        CounterHealth::default(),
        KernelEvidence {
            unknown_cells: 1,
            ..kernel
        },
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(r1),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut seq
        ),
        AfterBracketAcceptance::Mismatched("kernel")
    );
    assert_eq!(seq, 1, "an unread after read assigns no seq");
    // Unknown before: the before baseline itself is unread, so a
    // later exact read with the same counts still mismatches.
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let r0 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
        CounterHealth::default(),
        KernelEvidence {
            unknown_cells: 1,
            ..kernel
        },
    );
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("an unread before still accepts");
    assert_eq!(seq, 1);
    let r1 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
        CounterHealth::default(),
        kernel,
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(r1),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut seq
        ),
        AfterBracketAcceptance::Mismatched("kernel")
    );
    assert_eq!(seq, 1, "an unread before baseline assigns no after seq");
}

#[test]
fn selected_detail_after_bracket_interval_mismatch_leaves_baseline_for_next_window() {
    // Loss inside the window mismatches with the seq untouched and
    // the collector baseline unchanged: the after read is not
    // observed. A next window over the grown counts then matches.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let brgen = NonZeroU64::new(BROAD_GENERATION).unwrap();
    let before_kernel = KernelEvidence {
        ring_loss: 7,
        start_insert_failures: 3,
        ..Default::default()
    };
    let grown_kernel = KernelEvidence {
        ring_loss: 7,
        start_insert_failures: 4,
        ..Default::default()
    };
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
    let mut seq = 0;
    let r0 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 3, 5),
        window_of(10, 20),
        CounterHealth::default(),
        before_kernel,
    );
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("before accepts");
    assert_eq!(seq, 1);
    let r1 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
        CounterHealth::default(),
        grown_kernel,
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(r1),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut seq
        ),
        AfterBracketAcceptance::Mismatched("kernel")
    );
    assert_eq!(seq, 1, "an interval mismatch assigns no seq");
    let baseline = brackets
        .collector
        .current()
        .expect("the baseline survives the mismatch");
    assert_eq!(
        counter_loss_cells(&baseline.view().kernel),
        counter_loss_cells(&before_kernel),
        "the mismatched after read is not observed"
    );
    // Next window over the grown counts: a fresh before baseline
    // and a matching after read.
    let r2 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
        CounterHealth::default(),
        grown_kernel,
    );
    accept_before_bracket(&mut brackets, Ok(r2), &scene.plan, brgen, &mut seq)
        .expect("the next before accepts");
    assert_eq!(seq, 2);
    let r3 = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 7, 9),
        window_of(30, 40),
        CounterHealth::default(),
        grown_kernel,
    );
    let AfterBracketAcceptance::Fresh(receipt) = accept_after_bracket(
        &mut brackets,
        Ok(r3),
        &scene.plan,
        CounterMode::Counts,
        brgen,
        &mut seq,
    ) else {
        panic!("the next window matches");
    };
    assert_eq!((seq, receipt.seq), (3, 3));
}

#[test]
fn selected_detail_after_bracket_sticky_loss_persists() {
    // Healthy → unhealthy → healthy in one generation: the
    // unhealthy after bracket discloses its defect (seq untouched)
    // and latches the collector's sticky loss, so the next
    // healthy same-generation after bracket stays mismatched
    // (never Fresh). Only a fresh generation recovers.
    let pool = test_pool();
    let scene = stage_two_providers(pool);
    let mut brackets = BroadBracketCollector::new(scene.plan.slots.len(), 0, scene.pool.reserver());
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
    accept_before_bracket(&mut brackets, Ok(r0), &scene.plan, brgen, &mut seq)
        .expect("before accepts");
    assert_eq!(seq, 1);
    let r1 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(20, 30),
    );
    let fresh = accept_after_bracket(
        &mut brackets,
        Ok(r1),
        &scene.plan,
        CounterMode::Counts,
        brgen,
        &mut seq,
    );
    let AfterBracketAcceptance::Fresh(receipt) = fresh else {
        panic!("a fresh acquisition accepts: {fresh:?}");
    };
    assert_eq!((seq, receipt.seq), (2, 2));
    let saturated = scripted_read_with_signals(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 5, 7),
        window_of(30, 40),
        CounterHealth {
            saturated: true,
            contended: false,
        },
        KernelEvidence::default(),
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(saturated),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut seq
        ),
        AfterBracketAcceptance::Mismatched("health"),
        "an unhealthy after bracket names its defect"
    );
    assert_eq!(seq, 2, "an unhealthy acquisition assigns no seq");
    let r2 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen,
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(30, 40),
    );
    assert_eq!(
        accept_after_bracket(
            &mut brackets,
            Ok(r2),
            &scene.plan,
            CounterMode::Counts,
            brgen,
            &mut seq
        ),
        AfterBracketAcceptance::Mismatched("rejected"),
        "healthy after unhealthy in one generation stays mismatched"
    );
    assert_eq!(seq, 2, "a latched-out acquisition assigns no seq");
    let brgen8 = NonZeroU64::new(BROAD_GENERATION + 1).unwrap();
    let r8 = scripted_read(
        &scene.pool,
        &scene.plan,
        brgen8,
        CounterMode::Counts,
        &counts_for(&scene.plan, 9, 9),
        window_of(40, 50),
    );
    let fresh = accept_after_bracket(
        &mut brackets,
        Ok(r8),
        &scene.plan,
        CounterMode::Counts,
        brgen8,
        &mut seq,
    );
    let AfterBracketAcceptance::Fresh(receipt) = fresh else {
        panic!("the fresh generation adopts: {fresh:?}");
    };
    assert_eq!((seq, receipt.seq), (3, 3));
    assert_eq!(receipt.generation, brgen8);
}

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
