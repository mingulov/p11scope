//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Loss-cell collector tests: every counted loss rides its read.

use super::*;

/// One loss-cell setter plus its position in [`counter_loss_cells`].
type LossCellSetter = (fn(&mut KernelEvidence), usize);

#[test]
fn counter_loss_cells_keep_untracked_separate_from_suppressed() {
    let kernel = KernelEvidence {
        nest_suppressed: 23,
        nest_untracked: 47,
        ..Default::default()
    };
    assert_eq!(
        counter_loss_cells(&kernel).as_slice(),
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47]
    );
}

#[test]
fn counter_health_and_fold_overflow_never_claim_exact_deltas() {
    // Unhealthy first samples must never become Initial, nor may a later
    // healthy-looking sample erase same-generation loss or failed bounds.
    // Kernel loss evidence is the exception: a counted loss rides the
    // read while its rows stay exact, so the read installs a baseline
    // and the next read advances.
    let first = slot(3, 1, 0x80);
    let healthy = read(7, vec![latency(&first, [1, 1, 0, 2, 2, 1], &[(0, 1)])]);
    for issue in [
        CounterIssue::ProducerSaturated,
        CounterIssue::Contended,
        CounterIssue::KernelEvidence,
        CounterIssue::Limits,
    ] {
        let mut bad = healthy.clone();
        match issue {
            CounterIssue::ProducerSaturated => bad.health.saturated = true,
            CounterIssue::Contended => bad.health.contended = true,
            CounterIssue::KernelEvidence => bad.kernel.rv_update_failures = 1,
            CounterIssue::Limits => bad.rows = Err(CounterIssue::Limits),
            _ => unreachable!(),
        }
        let mut collector = new_collector(LIMITS);
        if issue == CounterIssue::KernelEvidence {
            // A counted loss installs a baseline and the next read
            // advances; the generation-recovery tail below then runs
            // identically for every arm.
            assert_eq!(collector.observe(Ok(bad)), CounterObservation::Initial);
            assert!(
                matches!(
                    collector.observe(Ok(healthy.clone())),
                    CounterObservation::Advanced { .. }
                ),
                "a counted loss installs a baseline and the next read advances"
            );
        } else {
            assert_eq!(
                collector.observe(Ok(bad)),
                CounterObservation::Unavailable(issue)
            );
            assert_eq!(
                collector.observe(Ok(healthy.clone())),
                CounterObservation::Unavailable(issue)
            );
        }
        let mut replacement = healthy.clone();
        replacement.generation = NonZeroU64::new(8).unwrap();
        assert_eq!(
            collector.observe(Ok(replacement)),
            CounterObservation::GenerationChanged {
                previous: 7,
                current: 8
            }
        );
        let stale = collector.observe(Ok(healthy.clone()));
        assert_eq!(
            stale,
            CounterObservation::Unavailable(CounterIssue::GenerationRollback),
            "a clean replay must not revive generation 7's {issue:?}"
        );
        let mut continued = healthy.clone();
        continued.generation = NonZeroU64::new(8).unwrap();
        assert!(matches!(
            collector.observe(Ok(continued.clone())),
            CounterObservation::Advanced { .. }
        ));
        continued.health.saturated = true;
        assert_eq!(
            collector.observe(Ok(continued)),
            CounterObservation::Unavailable(CounterIssue::ProducerSaturated)
        );
        assert_eq!(
            collector.observe(Ok(healthy.clone())),
            CounterObservation::Unavailable(CounterIssue::GenerationRollback)
        );
        let mut current = healthy.clone();
        current.generation = NonZeroU64::new(8).unwrap();
        assert_eq!(
            collector.observe(Ok(current)),
            CounterObservation::Unavailable(CounterIssue::ProducerSaturated)
        );
    }
    let mut huge_bucket = [0; LATENCY_BUCKETS];
    huge_bucket[0] = u64::MAX;
    let mut one_bucket = [0; LATENCY_BUCKETS];
    one_bucket[0] = 1;
    let folds = [
        (
            CounterField::Entered,
            CounterRow::fold(
                &first,
                CounterMode::Counts,
                [
                    CounterCell::Counts(&CountStats {
                        entered: u64::MAX,
                        ..CountStats::default()
                    }),
                    CounterCell::Counts(&CountStats {
                        entered: 1,
                        ..CountStats::default()
                    }),
                ],
                [],
                LIMITS,
                0,
            ),
        ),
        (
            CounterField::Rv(HIGH_RV),
            CounterRow::fold(
                &first,
                CounterMode::Counts,
                [CounterCell::Counts(&CountStats::default())],
                [
                    (
                        RvKey {
                            slot: 3,
                            _pad: 0,
                            rv: HIGH_RV,
                        },
                        u64::MAX,
                    ),
                    (
                        RvKey {
                            slot: 3,
                            _pad: 0,
                            rv: HIGH_RV,
                        },
                        1,
                    ),
                ],
                LIMITS,
                0,
            ),
        ),
        (
            CounterField::Bucket(0),
            CounterRow::fold(
                &first,
                CounterMode::Latency,
                [
                    CounterCell::Latency(&SlotStats {
                        buckets: huge_bucket,
                        ..SlotStats::ZERO
                    }),
                    CounterCell::Latency(&SlotStats {
                        buckets: one_bucket,
                        ..SlotStats::ZERO
                    }),
                ],
                [],
                LIMITS,
                0,
            ),
        ),
    ];
    for (field, folded) in folds {
        assert_eq!(
            folded.as_ref().unwrap_err(),
            &CounterIssue::FoldOverflow(field)
        );
        let mut sample = healthy.clone();
        sample.rows = Err(*folded.as_ref().unwrap_err());
        let mut collector = new_collector(LIMITS);
        assert_eq!(
            collector.observe(Ok(sample)),
            CounterObservation::Unavailable(CounterIssue::FoldOverflow(field))
        );
        assert_eq!(
            collector.observe(Ok(healthy.clone())),
            CounterObservation::Unavailable(CounterIssue::FoldOverflow(field))
        );
    }
    let limited = CounterLimits {
        rows: 1,
        rv_keys: 1,
    };
    let mut collector = new_collector(limited);
    collector.observe(Ok(healthy.clone()));
    let mut too_many = healthy.clone();
    mutate_rows(&mut too_many, |rows| {
        rows.push(latency(&slot(19, 2, 0x90), [1, 1, 0, 1, 1, 1], &[(0, 1)]))
    });
    assert_eq!(
        collector.observe(Ok(too_many)),
        CounterObservation::Unavailable(CounterIssue::Limits)
    );
    assert_eq!(
        collector
            .baseline
            .as_ref()
            .unwrap()
            .rows
            .as_ref()
            .unwrap()
            .len(),
        1
    );
    let mut collector = new_collector(limited);
    let too_many_keys = read(
        7,
        vec![latency(&first, [2, 2, 0, 2, 1, 2], &[(0, 1), (HIGH_RV, 1)])],
    );
    assert_eq!(
        collector.observe(Ok(too_many_keys)),
        CounterObservation::Unavailable(CounterIssue::Limits)
    );
    assert!(collector.baseline.is_none());
    let mut collector = new_collector(CounterLimits {
        rows: 2,
        rv_keys: 1,
    });
    let keys_across_rows = read(
        7,
        vec![
            latency(&first, [1, 1, 0, 1, 1, 1], &[(0, 1)]),
            latency(&slot(19, 2, 0x90), [1, 1, 0, 1, 1, 1], &[(0, 1)]),
        ],
    );
    assert_eq!(
        collector.observe(Ok(keys_across_rows)),
        CounterObservation::Unavailable(CounterIssue::Limits)
    );
    assert!(collector.baseline.is_none());
    let mut informational = healthy;
    informational.kernel.control.identity_budget_exhausted = true;
    assert_eq!(
        new_collector(LIMITS).observe(Ok(informational)),
        CounterObservation::Initial
    );

    // Each loss cell rides its read: a first
    // read with any one of them installs a baseline instead of
    // latching, and exactly that cell stays set on the accepted
    // read for render to name.
    let failures: [LossCellSetter; COUNTER_LOSS_CELLS] = [
        (|k| k.ring_loss = 1, 0),
        (|k| k.start_insert_failures = 1, 1),
        (|k| k.unmatched_returns = 1, 2),
        (|k| k.rv_update_failures = 1, 3),
        (|k| k.cgroup_scope_failures = 1, 4),
        (|k| k.semantic_capture_failures = 1, 5),
        (|k| k.template_tail_failures = 1, 6),
        (|k| k.unregistered_mechanisms = 1, 7),
        (|k| k.abi_refusals = 1, 8),
        (|k| k.control.owner_poison = 1, 9),
        (|k| k.control.owner_admission_failures = 1, 10),
        (|k| k.control.identity_unavailable = 1, 11),
        (|k| k.control.root_failures = 1, 12),
        (|k| k.nest_untracked = 1, 13),
    ];
    for (fail, index) in failures {
        let mut sample = read(7, vec![]);
        fail(&mut sample.kernel);
        let mut collector = new_collector(LIMITS);
        assert_eq!(collector.observe(Ok(sample)), CounterObservation::Initial);
        let cells = counter_loss_cells(
            &collector
                .current()
                .expect("loss installs a baseline")
                .view()
                .kernel,
        );
        assert_eq!(cells[index], 1, "loss cell {index} rides the read");
        assert_eq!(
            cells.into_iter().sum::<u64>(),
            1,
            "only loss cell {index} is set"
        );
    }
}

/// Every loss cell rides its read with exact deltas: a clean
/// baseline followed by a loss-carrying same-generation read
/// advances, the deltas match the row differences exactly, and the
/// loss cell stays set on the accepted read. All 14 cells, one by one.
#[test]
fn counter_collector_advances_every_loss_cell_with_exact_deltas() {
    let failures: [LossCellSetter; COUNTER_LOSS_CELLS] = [
        (|k| k.ring_loss = 1, 0),
        (|k| k.start_insert_failures = 1, 1),
        (|k| k.unmatched_returns = 1, 2),
        (|k| k.rv_update_failures = 1, 3),
        (|k| k.cgroup_scope_failures = 1, 4),
        (|k| k.semantic_capture_failures = 1, 5),
        (|k| k.template_tail_failures = 1, 6),
        (|k| k.unregistered_mechanisms = 1, 7),
        (|k| k.abi_refusals = 1, 8),
        (|k| k.control.owner_poison = 1, 9),
        (|k| k.control.owner_admission_failures = 1, 10),
        (|k| k.control.identity_unavailable = 1, 11),
        (|k| k.control.root_failures = 1, 12),
        (|k| k.nest_untracked = 1, 13),
    ];
    let first = slot(3, 1, 0x80);
    for (fail, index) in failures {
        let baseline = read(7, vec![latency(&first, [1, 1, 0, 2, 2, 1], &[(0, 1)])]);
        let mut loss = read(7, vec![latency(&first, [4, 3, 1, 9, 5, 1], &[(0, 3)])]);
        fail(&mut loss.kernel);
        let mut collector = new_collector(LIMITS);
        assert_eq!(collector.observe(Ok(baseline)), CounterObservation::Initial);
        match collector.observe(Ok(loss)) {
            CounterObservation::Advanced { deltas, .. } => {
                assert_eq!(deltas.len(), 1, "loss cell {index}");
                assert_eq!(
                    (
                        deltas[0].entered,
                        deltas[0].returned,
                        deltas[0].errors,
                        deltas[0].total_ns,
                        deltas[0].max_ns
                    ),
                    // max_ns is the cumulative maximum, never an
                    // interval delta.
                    (3, 2, 1, 7, 5),
                    "loss cell {index} keeps exact count deltas"
                );
                assert_eq!(
                    deltas[0].rv_counts.get(&0),
                    Some(&2),
                    "loss cell {index} keeps exact RV deltas"
                );
            }
            other => {
                panic!("loss cell {index} must advance with exact deltas: {other:?}")
            }
        }
        let cells = counter_loss_cells(
            &collector
                .current()
                .expect("loss installs an accepted read")
                .view()
                .kernel,
        );
        assert_eq!(cells[index], 1, "loss cell {index} rides the read");
        assert_eq!(
            cells.into_iter().sum::<u64>(),
            1,
            "only loss cell {index} is set"
        );
    }
}
