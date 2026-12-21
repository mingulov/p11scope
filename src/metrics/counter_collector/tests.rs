//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_collector.rs

use super::*;
use crate::discovery::identity::PinnedObjectId;
use crate::metrics::KernelEvidence;
use crate::plan::{AttachKey, Slot};
use p11scope_ebpf_common::{
    CountStats, CounterMode, LATENCY_BUCKETS, RvKey, SlotStats, TimestampStats,
};
use std::collections::BTreeMap;
use std::num::NonZeroU64;

#[path = "tests/loss_tests.rs"]
mod loss_tests;

const LIMITS: CounterLimits = CounterLimits {
    rows: 4,
    rv_keys: 12,
};
const HIGH_RV: u64 = 0x1_0000_0001;

fn slot(index: u32, object: u32, offset: u64) -> Slot {
    Slot {
        index,
        descriptor_index: 0,
        object: PinnedObjectId(object),
        object_path: "/provider.so".into(),
        file_offset: offset,
        names: vec!["unknown".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[0],
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![],
    }
}

fn latency(slot: &Slot, values: [u64; 6], rvs: &[(u64, u64)]) -> CounterRow {
    let [entered, returned, errors, total_ns, max_ns, bucket] = values;
    let mut buckets = [0; LATENCY_BUCKETS];
    buckets[0] = bucket;
    CounterRow::fold(
        slot,
        CounterMode::Latency,
        [CounterCell::Latency(&SlotStats {
            entered,
            returned,
            errors,
            total_ns,
            max_ns,
            buckets,
        })],
        rvs.iter().map(|&(rv, value)| {
            (
                RvKey {
                    slot: slot.index,
                    _pad: 0,
                    rv,
                },
                value,
            )
        }),
        LIMITS,
        0,
    )
    .unwrap()
}

fn read(generation: u64, rows: Vec<CounterRow>) -> CounterRead {
    let pool =
        crate::semantics_edge::resources::SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let keys = rows.iter().map(|row| row.levels.rv_counts.len()).sum();
    let reservation = ReadReservation::reserve(rows.capacity(), keys, &pool.reserver()).unwrap();
    CounterRead::new(
        NonZeroU64::new(generation).unwrap(),
        CounterMode::Latency,
        ReadWindow::new(Some(10), Some(20)),
        Ok(rows),
        CounterHealth::default(),
        KernelEvidence::default(),
        reservation,
    )
    .unwrap()
}

fn new_collector(limits: CounterLimits) -> CounterCollector {
    let pool =
        crate::semantics_edge::resources::SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    CounterCollector::new(limits, pool.reserver())
}

fn mutate_rows(read: &mut CounterRead, mutate: impl FnOnce(&mut Vec<CounterRow>)) {
    let pool =
        crate::semantics_edge::resources::SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let reservation =
        ReadReservation::reserve(LIMITS.rows, LIMITS.rv_keys, &pool.reserver()).unwrap();
    let mut rows = Vec::with_capacity(LIMITS.rows);
    rows.extend(read.rows.as_ref().unwrap().iter().cloned());
    mutate(&mut rows);
    *read = CounterRead::new(
        read.generation,
        read.mode,
        read.window,
        Ok(rows),
        read.health,
        read.kernel,
        reservation,
    )
    .unwrap();
}

fn advanced(observation: CounterObservation) -> CounterDeltas {
    match observation {
        CounterObservation::Advanced { deltas, .. } => deltas,
        other => panic!("expected sampled differences, got {other:?}"),
    }
}

#[test]
fn counter_storage_ownership_covers_two_collectors_and_deltas() {
    // Sharing a charge while deep-copying rows, refunding on an early Arc
    // drop, or returning uncharged deltas breaks this actual ownership test.
    use crate::semantics_edge::resources::SemanticResourcePool;

    fn charged(pool: &SemanticResourcePool, level: u64) -> CounterRead {
        let reservation = ReadReservation::reserve(1, 1, &pool.reserver()).unwrap();
        let row = latency(
            &slot(3, 1, 0x80),
            [level, level, 0, level * 2, 2, level],
            &[(0, level)],
        );
        CounterRead::new(
            NonZeroU64::new(7).unwrap(),
            CounterMode::Latency,
            None,
            Ok(vec![row]),
            CounterHealth::default(),
            KernelEvidence::default(),
            reservation,
        )
        .unwrap()
    }

    let pool = SemanticResourcePool::reference_limit(32 * 1024 * 1024);
    let empty = pool.snapshot().charged_bytes;
    let initial = charged(&pool, 1);
    let one_read = pool.snapshot().charged_bytes;
    assert!(one_read > empty);
    let shared = initial.clone();
    assert!(
        std::ptr::eq(
            &initial.rows.as_ref().unwrap()[0],
            &shared.rows.as_ref().unwrap()[0],
        ),
        "a clone must share the actual immutable row allocation"
    );
    assert_eq!(pool.snapshot().charged_bytes, one_read);
    let mut fast = CounterCollector::new(LIMITS, pool.reserver());
    let mut slow = CounterCollector::new(LIMITS, pool.reserver());
    assert_eq!(
        fast.observe(Ok(initial.clone())),
        CounterObservation::Initial
    );
    assert_eq!(
        slow.observe(Ok(initial.clone())),
        CounterObservation::Initial
    );
    assert_eq!(pool.snapshot().charged_bytes, one_read);

    let next = charged(&pool, 5);
    let overlapping = pool.snapshot().charged_bytes;
    assert!(
        overlapping > one_read,
        "old and new physical snapshots overlap"
    );
    let fast_delta = match fast.observe(Ok(next.clone())) {
        CounterObservation::Advanced { deltas, .. } => deltas,
        other => panic!("expected first independently charged delta: {other:?}"),
    };
    let after_fast = pool.snapshot().charged_bytes;
    assert!(after_fast > overlapping);
    let slow_delta = match slow.observe(Ok(next.clone())) {
        CounterObservation::Advanced { deltas, .. } => deltas,
        other => panic!("expected second independently charged delta: {other:?}"),
    };
    assert_eq!(fast_delta[0].returned, 4);
    assert_eq!(slow_delta[0].rv_counts, BTreeMap::from([(0, 4)]));
    let after_slow = pool.snapshot().charged_bytes;
    assert!(after_slow > after_fast);
    drop(initial);
    assert_eq!(
        pool.snapshot().charged_bytes,
        after_slow,
        "shared source still owns old storage"
    );
    drop(shared);
    assert_eq!(
        pool.snapshot().charged_bytes,
        after_slow - (one_read - empty)
    );
    drop(next);
    let before_collectors_drop = pool.snapshot().charged_bytes;
    drop(fast);
    assert_eq!(pool.snapshot().charged_bytes, before_collectors_drop);
    drop(slow);
    let deltas_only = pool.snapshot().charged_bytes;
    assert!(
        deltas_only > empty,
        "returned deltas remain charged beyond both collectors"
    );
    drop(fast_delta);
    assert!(pool.snapshot().charged_bytes > empty);
    drop(slow_delta);
    assert_eq!(pool.snapshot().charged_bytes, empty);

    // Delta-allocation refusal is transactional, not a sticky producer
    // failure: releasing budget permits a complete telescoping retry.
    let mut collector = CounterCollector::new(LIMITS, pool.reserver());
    assert_eq!(
        collector.observe(Ok(charged(&pool, 1))),
        CounterObservation::Initial
    );
    let later = charged(&pool, 5);
    let held = pool.snapshot().charged_bytes;
    pool.reference_set_limit(held + tree_bytes::<AttachKey, ()>(1).unwrap());
    assert_eq!(
        collector.observe(Ok(later.clone())),
        CounterObservation::ReadFailed(ReadStage::Budget)
    );
    assert_eq!(pool.snapshot().charged_bytes, held);
    pool.reference_set_limit(32 * 1024 * 1024);
    match collector.observe(Ok(later)) {
        CounterObservation::Advanced { deltas, .. } => {
            assert_eq!((deltas[0].entered, deltas[0].returned), (4, 4));
            assert_eq!(deltas[0].rv_counts, BTreeMap::from([(0, 4)]));
        }
        other => panic!("budget failure advanced or poisoned the baseline: {other:?}"),
    }
    drop(collector);
    assert_eq!(pool.snapshot().charged_bytes, empty);
}

#[test]
fn counter_collectors_telescope_all_components_across_failure_and_generation() {
    // A collector which clears maps, drops full-width RVs/buckets, advances
    // on failure or indexes new rows by vector position breaks this ledger.
    let first = slot(3, 1, 0x80);
    let appended = slot(19, 2, 0x90);
    let initial = read(
        7,
        vec![latency(
            &first,
            [10, 8, 1, 80, 20, 8],
            &[(0, 7), (HIGH_RV, 1)],
        )],
    );
    let middle = read(
        7,
        vec![
            latency(
                &first,
                [16, 13, 2, 150, 35, 13],
                &[(0, 10), (HIGH_RV, 2), (u64::MAX, 1)],
            ),
            latency(&appended, [3, 3, 0, 12, 4, 3], &[(0, 3)]),
        ],
    );
    let final_read = read(
        7,
        vec![
            latency(
                &first,
                [30, 24, 4, 300, 40, 24],
                &[(0, 18), (HIGH_RV, 4), (u64::MAX, 2)],
            ),
            latency(&appended, [8, 8, 0, 40, 7, 8], &[(0, 8)]),
        ],
    );
    let mut fast = new_collector(LIMITS);
    let mut slow = new_collector(LIMITS);
    assert_eq!(
        fast.observe(Ok(initial.clone())),
        CounterObservation::Initial
    );
    assert_eq!(slow.observe(Ok(initial)), CounterObservation::Initial);
    let a = advanced(fast.observe(Ok(middle)));
    assert_eq!(
        slow.observe(Err(ReadStage::Stats)),
        CounterObservation::ReadFailed(ReadStage::Stats)
    );
    let b = advanced(fast.observe(Ok(final_read.clone())));
    let together = advanced(slow.observe(Ok(final_read)));
    assert_eq!(together[0].mode, CounterMode::Latency);
    assert_eq!(
        (a[0].slot, a[0].target),
        (
            3,
            AttachKey {
                object: PinnedObjectId(1),
                file_offset: 0x80
            }
        )
    );
    assert_eq!(
        (
            a[0].entered,
            a[0].returned,
            a[0].errors,
            a[0].total_ns,
            a[0].max_ns,
            a[0].buckets[0]
        ),
        (6, 5, 1, 70, 35, 5)
    );
    assert_eq!(
        a[0].rv_counts,
        BTreeMap::from([(0, 3), (HIGH_RV, 1), (u64::MAX, 1)])
    );
    assert_eq!(
        (
            b[0].entered,
            b[0].returned,
            b[0].errors,
            b[0].total_ns,
            b[0].max_ns,
            b[0].buckets[0]
        ),
        (14, 11, 2, 150, 40, 11)
    );
    assert_eq!(
        b[0].rv_counts,
        BTreeMap::from([(0, 8), (HIGH_RV, 2), (u64::MAX, 1)])
    );
    assert_eq!(
        (
            together[0].entered,
            together[0].returned,
            together[0].errors,
            together[0].total_ns,
            together[0].max_ns,
            together[0].buckets[0]
        ),
        (20, 16, 3, 220, 40, 16)
    );
    assert_eq!(
        together[0].rv_counts,
        BTreeMap::from([(0, 11), (HIGH_RV, 3), (u64::MAX, 2)])
    );
    assert_eq!(
        (
            a[1].slot,
            a[1].returned,
            b[1].returned,
            together[1].returned
        ),
        (19, 3, 5, 8)
    );
    assert_eq!(together[1].rv_counts, BTreeMap::from([(0, 8)]));
    assert_eq!(
        fast.observe(Ok(read(
            8,
            vec![latency(&first, [1, 1, 0, 2, 2, 1], &[(0, 1)])]
        ))),
        CounterObservation::GenerationChanged {
            previous: 7,
            current: 8
        }
    );
    let stale = fast.observe(Ok(read(
        7,
        vec![latency(&first, [100, 100, 0, 100, 2, 100], &[(0, 100)])],
    )));
    assert_eq!(
        stale,
        CounterObservation::Unavailable(CounterIssue::GenerationRollback)
    );
    let continuation = advanced(fast.observe(Ok(read(
        8,
        vec![latency(&first, [4, 4, 0, 8, 3, 4], &[(0, 4)])],
    ))));
    assert_eq!(
        (
            continuation[0].entered,
            continuation[0].returned,
            continuation[0].total_ns
        ),
        (3, 3, 6)
    );
    assert_eq!(continuation[0].rv_counts, BTreeMap::from([(0, 3)]));
}

#[test]
fn counter_read_failure_is_transactional_and_topology_is_append_only() {
    // Failed map components cannot advance the baseline. Same-generation
    // row substitution/reordering/removal and lost positive RV keys latch.
    let first = slot(3, 1, 0x80);
    let second = slot(19, 2, 0x90);
    let before = read(
        7,
        vec![
            latency(&first, [10, 8, 1, 80, 20, 8], &[(0, 7), (HIGH_RV, 1)]),
            latency(&second, [2, 2, 0, 4, 2, 2], &[(0, 2)]),
        ],
    );
    let after = read(
        7,
        vec![
            latency(&first, [20, 15, 2, 150, 30, 15], &[(0, 13), (HIGH_RV, 2)]),
            latency(&second, [3, 3, 0, 6, 2, 3], &[(0, 3)]),
        ],
    );
    for stage in [
        ReadStage::Stats,
        ReadStage::Rvs,
        ReadStage::Health,
        ReadStage::KernelEvidence,
    ] {
        let mut collector = new_collector(LIMITS);
        assert_eq!(
            collector.observe(Ok(before.clone())),
            CounterObservation::Initial
        );
        assert_eq!(
            collector.observe(Err(stage)),
            CounterObservation::ReadFailed(stage)
        );
        let delta = advanced(collector.observe(Ok(after.clone())));
        assert_eq!(
            (delta[0].entered, delta[0].returned, delta[0].buckets[0]),
            (10, 7, 7)
        );
        assert_eq!(delta[0].rv_counts, BTreeMap::from([(0, 6), (HIGH_RV, 1)]));
    }
    for mutation in 0..5 {
        let mut collector = new_collector(LIMITS);
        collector.observe(Ok(before.clone()));
        let mut bad = after.clone();
        mutate_rows(&mut bad, |rows| match mutation {
            0 => {
                rows.pop();
            }
            1 => rows.swap(0, 1),
            2 => rows[0].target.file_offset += 8,
            3 => {
                rows[0].levels.rv_counts.remove(&HIGH_RV);
            }
            4 => rows[0].slot = 4,
            _ => unreachable!(),
        });
        assert_eq!(
            collector.observe(Ok(bad)),
            CounterObservation::Unavailable(CounterIssue::Topology)
        );
        assert_eq!(
            collector.observe(Ok(after.clone())),
            CounterObservation::Unavailable(CounterIssue::Topology)
        );
        let mut replacement = after.clone();
        replacement.generation = NonZeroU64::new(8).unwrap();
        assert_eq!(
            collector.observe(Ok(replacement)),
            CounterObservation::GenerationChanged {
                previous: 7,
                current: 8
            }
        );
    }
    // Mutable display/attribution metadata is not physical identity.
    let mut renamed = first.clone();
    renamed.names = vec!["new alias".into()];
    renamed.object_path = "/renamed.so".into();
    renamed.module_ids = vec![crate::plan::ModuleId(3), crate::plan::ModuleId(4)];
    let mut collector = new_collector(LIMITS);
    collector.observe(Ok(read(
        1,
        vec![latency(&first, [1, 1, 0, 2, 2, 1], &[(0, 1)])],
    )));
    let delta = advanced(collector.observe(Ok(read(
        1,
        vec![latency(&renamed, [2, 2, 0, 4, 2, 2], &[(0, 2)])],
    ))));
    assert_eq!((delta[0].slot, delta[0].returned), (3, 1));
    let duplicate_target = read(
        1,
        vec![
            latency(&first, [3, 3, 0, 6, 2, 3], &[(0, 3)]),
            latency(&slot(19, 1, 0x80), [1, 1, 0, 1, 1, 1], &[(0, 1)]),
        ],
    );
    assert_eq!(
        collector.observe(Ok(duplicate_target)),
        CounterObservation::Unavailable(CounterIssue::Topology)
    );
    let mut collector = new_collector(LIMITS);
    collector.observe(Ok(before));
    let mut wrong_mode = after;
    wrong_mode.mode = CounterMode::Counts;
    assert_eq!(
        collector.observe(Ok(wrong_mode)),
        CounterObservation::Unavailable(CounterIssue::Mode)
    );

    let counts = || {
        CounterRow::fold(
            &first,
            CounterMode::Counts,
            [CounterCell::Counts(&CountStats {
                entered: 3,
                returned: 2,
                errors: 1,
            })],
            [],
            LIMITS,
            0,
        )
        .unwrap()
    };
    let mut collector = new_collector(LIMITS);
    collector.observe(Ok(read(
        7,
        vec![latency(&first, [1, 1, 0, 1, 1, 1], &[(0, 1)])],
    )));
    let replacement = CounterRead::new(
        NonZeroU64::new(7).unwrap(),
        CounterMode::Counts,
        None,
        Ok(vec![counts()]),
        CounterHealth::default(),
        KernelEvidence::default(),
        ReadReservation::reserve(
            1,
            0,
            &crate::semantics_edge::resources::SemanticResourcePool::reference_limit(
                32 * 1024 * 1024,
            )
            .reserver(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        collector.observe(Ok(replacement.clone())),
        CounterObservation::Unavailable(CounterIssue::Mode)
    );
    let mut replacement = replacement;
    replacement.generation = NonZeroU64::new(8).unwrap();
    assert_eq!(
        collector.observe(Ok(replacement)),
        CounterObservation::GenerationChanged {
            previous: 7,
            current: 8
        }
    );
}

#[test]
fn counter_read_window_does_not_assert_cross_map_atomicity() {
    // Rejecting returned>entered, RV/STATS skew or a bad clock would turn
    // non-atomic component reads into a fictitious atomicity requirement.
    let first = slot(3, 1, 0x80);
    let mut collector = new_collector(LIMITS);
    collector.observe(Ok(read(
        7,
        vec![latency(&first, [2, 3, 0, 10, 4, 6], &[(0, 8)])],
    )));
    let mut later = read(7, vec![latency(&first, [4, 7, 0, 20, 5, 10], &[(0, 9)])]);
    later.window = ReadWindow::new(Some(30), Some(40));
    match collector.observe(Ok(later)) {
        CounterObservation::Advanced {
            deltas,
            before,
            after,
        } => {
            assert_eq!(
                (deltas[0].entered, deltas[0].returned, deltas[0].buckets[0]),
                (2, 4, 4)
            );
            assert_eq!(deltas[0].rv_counts, BTreeMap::from([(0, 1)]));
            assert_eq!(
                before,
                Some(ReadWindow {
                    started_ns: 10,
                    finished_ns: 20
                })
            );
            assert_eq!(
                after,
                Some(ReadWindow {
                    started_ns: 30,
                    finished_ns: 40
                })
            );
        }
        other => panic!("component samples are usable: {other:?}"),
    }
    for bounds in [(None, Some(50)), (Some(60), Some(50))] {
        let mut next = read(7, vec![latency(&first, [5, 8, 0, 21, 5, 11], &[(0, 10)])]);
        next.window = ReadWindow::new(bounds.0, bounds.1);
        assert!(next.window.is_none());
        match collector.observe(Ok(next)) {
            CounterObservation::Advanced { after, .. } => assert_eq!(after, None),
            other => panic!("unknown clock must not fabricate a zero interval: {other:?}"),
        }
    }
    assert_eq!(
        ReadWindow::new(Some(50), Some(50)),
        Some(ReadWindow {
            started_ns: 50,
            finished_ns: 50
        })
    );
}

#[test]
fn entered_below_returned_regresses_instead_of_clamping_to_zero() {
    let first = slot(3, 1, 0x80);
    let mut collector = new_collector(LIMITS);
    collector.observe(Ok(read(
        7,
        vec![latency(&first, [10, 10, 0, 10, 1, 10], &[(0, 10)])],
    )));
    assert_eq!(
        collector.observe(Ok(read(
            7,
            vec![latency(&first, [9, 10, 0, 10, 1, 10], &[(0, 10)])]
        ))),
        CounterObservation::Unavailable(CounterIssue::Regressed {
            slot: 3,
            field: CounterField::Entered
        })
    );
    for (field, values, rv) in [
        (CounterField::Returned, [10, 9, 2, 20, 5, 10], 10),
        (CounterField::Errors, [10, 10, 1, 20, 5, 10], 10),
        (CounterField::TotalNs, [10, 10, 2, 19, 5, 10], 10),
        (CounterField::MaxNs, [10, 10, 2, 20, 4, 10], 10),
        (CounterField::Bucket(0), [10, 10, 2, 20, 5, 9], 10),
        (CounterField::Rv(HIGH_RV), [10, 10, 2, 20, 5, 10], 9),
    ] {
        let mut collector = new_collector(LIMITS);
        collector.observe(Ok(read(
            7,
            vec![latency(&first, [10, 10, 2, 20, 5, 10], &[(HIGH_RV, 10)])],
        )));
        assert_eq!(
            collector.observe(Ok(read(7, vec![latency(&first, values, &[(HIGH_RV, rv)])]))),
            CounterObservation::Unavailable(CounterIssue::Regressed { slot: 3, field })
        );
    }
}

#[test]
fn grown_rows_saturate_before_any_baseline_lookup() {
    let first = slot(3, 1, 0x80);
    let mut collector = new_collector(LIMITS);
    let old = latency(&first, [1, 1, 0, 1, 1, 1], &[(0, 1)]);
    collector.observe(Ok(read(7, vec![old.clone()])));
    assert_eq!(
        collector.observe(Ok(read(
            7,
            vec![
                old,
                latency(&slot(19, 2, 0x90), [u64::MAX, 1, 0, 1, 1, 1], &[(0, 1)])
            ]
        ))),
        CounterObservation::Unavailable(CounterIssue::Saturated {
            slot: 19,
            field: CounterField::Entered
        })
    );
    for (field, values, rv) in [
        (CounterField::Returned, [1, u64::MAX, 0, 1, 1, 1], 1),
        (CounterField::Errors, [1, 1, u64::MAX, 1, 1, 1], 1),
        (CounterField::TotalNs, [1, 1, 0, u64::MAX, 1, 1], 1),
        (CounterField::Bucket(0), [1, 1, 0, 1, 1, u64::MAX], 1),
        (CounterField::Rv(HIGH_RV), [1, 1, 0, 1, 1, 1], u64::MAX),
    ] {
        let sample = read(7, vec![latency(&first, values, &[(HIGH_RV, rv)])]);
        assert_eq!(
            new_collector(LIMITS).observe(Ok(sample)),
            CounterObservation::Unavailable(CounterIssue::Saturated { slot: 3, field })
        );
    }
}

#[test]
fn fold_carries_internal_calls_beside_app_totals() {
    let row = CounterRow::fold(
        &slot(3, 1, 0x80),
        CounterMode::Counts,
        [CounterCell::Counts(&CountStats {
            entered: 3,
            returned: 2,
            errors: 1,
        })],
        [],
        LIMITS,
        7,
    )
    .unwrap();
    assert_eq!(row.levels.internal, 7);
    assert_eq!(row.view().internal, 7);
    // The internal count rides beside the app totals, never in them.
    assert_eq!(
        (row.levels.entered, row.levels.returned, row.levels.errors),
        (3, 2, 1)
    );
}

#[test]
fn folds_use_real_mode_layouts_and_keep_cumulative_maxima() {
    let first = slot(3, 1, 0x80);
    let counts = CounterRow::fold(
        &first,
        CounterMode::Counts,
        [
            CounterCell::Counts(&CountStats {
                entered: 3,
                returned: 2,
                errors: 1,
            }),
            CounterCell::Counts(&CountStats {
                entered: 4,
                returned: 3,
                errors: 0,
            }),
        ],
        [],
        LIMITS,
        0,
    )
    .unwrap();
    assert_eq!(
        (
            counts.levels.entered,
            counts.levels.returned,
            counts.levels.errors,
            counts.levels.total_ns,
            counts.levels.max_ns,
            counts.levels.buckets
        ),
        (7, 5, 1, 0, 0, [0; LATENCY_BUCKETS])
    );
    let timed = CounterRow::fold(
        &first,
        CounterMode::Timestamps,
        [
            CounterCell::Timestamps(&TimestampStats {
                entered: 3,
                returned: 2,
                errors: 1,
                total_ns: 9,
                max_ns: 6,
            }),
            CounterCell::Timestamps(&TimestampStats {
                entered: 4,
                returned: 3,
                errors: 0,
                total_ns: 12,
                max_ns: 8,
            }),
        ],
        [],
        LIMITS,
        0,
    )
    .unwrap();
    assert_eq!(
        (
            timed.levels.entered,
            timed.levels.returned,
            timed.levels.errors,
            timed.levels.total_ns,
            timed.levels.max_ns,
            timed.levels.buckets
        ),
        (7, 5, 1, 21, 8, [0; LATENCY_BUCKETS])
    );
    // Exercise nonzero cells away from bucket zero through both the real
    // per-CPU fold and the collector's full-array difference.
    let mut early = [0; LATENCY_BUCKETS];
    early[7] = 2;
    early[LATENCY_BUCKETS - 1] = 3;
    let mut left = [0; LATENCY_BUCKETS];
    left[7] = 5;
    left[LATENCY_BUCKETS - 1] = 6;
    let mut right = [0; LATENCY_BUCKETS];
    right[7] = 7;
    right[LATENCY_BUCKETS - 1] = 8;
    let before = CounterRow::fold(
        &first,
        CounterMode::Latency,
        [CounterCell::Latency(&SlotStats {
            entered: 5,
            returned: 5,
            errors: 0,
            total_ns: 10,
            max_ns: 2,
            buckets: early,
        })],
        [(
            RvKey {
                slot: 3,
                _pad: 0,
                rv: 0,
            },
            5,
        )],
        LIMITS,
        0,
    )
    .unwrap();
    let after = CounterRow::fold(
        &first,
        CounterMode::Latency,
        [
            CounterCell::Latency(&SlotStats {
                entered: 11,
                returned: 11,
                errors: 0,
                total_ns: 22,
                max_ns: 3,
                buckets: left,
            }),
            CounterCell::Latency(&SlotStats {
                entered: 15,
                returned: 15,
                errors: 0,
                total_ns: 30,
                max_ns: 4,
                buckets: right,
            }),
        ],
        [
            (
                RvKey {
                    slot: 3,
                    _pad: 0,
                    rv: 0,
                },
                11,
            ),
            (
                RvKey {
                    slot: 3,
                    _pad: 0,
                    rv: 0,
                },
                15,
            ),
        ],
        LIMITS,
        0,
    )
    .unwrap();
    let mut collector = new_collector(LIMITS);
    assert_eq!(
        collector.observe(Ok(read(7, vec![before]))),
        CounterObservation::Initial
    );
    let delta = advanced(collector.observe(Ok(read(7, vec![after.clone()]))));
    let mut expected = [0; LATENCY_BUCKETS];
    expected[7] = 10;
    expected[LATENCY_BUCKETS - 1] = 11;
    assert_eq!(delta[0].buckets, expected);
    assert_eq!(
        (delta[0].returned, delta[0].total_ns, delta[0].max_ns),
        (21, 42, 4)
    );
    assert_eq!(delta[0].rv_counts, BTreeMap::from([(0, 21)]));
    let mut regressed = after;
    regressed.levels.buckets[LATENCY_BUCKETS - 1] = 13;
    assert_eq!(
        collector.observe(Ok(read(7, vec![regressed]))),
        CounterObservation::Unavailable(CounterIssue::Regressed {
            slot: 3,
            field: CounterField::Bucket(LATENCY_BUCKETS - 1)
        })
    );
    assert_eq!(
        CounterRow::fold(
            &first,
            CounterMode::Counts,
            [CounterCell::Timestamps(&TimestampStats::default())],
            [],
            LIMITS,
            0,
        )
        .unwrap_err(),
        CounterIssue::Mode
    );
    assert_eq!(
        CounterRow::fold(
            &first,
            CounterMode::Counts,
            [CounterCell::Counts(&CountStats::default())],
            [(
                RvKey {
                    slot: 19,
                    _pad: 0,
                    rv: HIGH_RV
                },
                1
            )],
            LIMITS,
            0,
        )
        .unwrap_err(),
        CounterIssue::Topology
    );
    assert_eq!(
        CounterRow::fold(
            &first,
            CounterMode::Counts,
            [CounterCell::Counts(&CountStats::default())],
            [(
                RvKey {
                    slot: 3,
                    _pad: 1,
                    rv: HIGH_RV
                },
                1
            )],
            LIMITS,
            0,
        )
        .unwrap_err(),
        CounterIssue::Topology
    );
    assert_eq!(
        CounterRow::fold(
            &first,
            CounterMode::Counts,
            std::iter::empty::<CounterCell<'_>>(),
            [],
            LIMITS,
            0,
        )
        .unwrap_err(),
        CounterIssue::Topology
    );
    assert_eq!(
        CounterRow::fold(
            &first,
            CounterMode::Counts,
            [CounterCell::Counts(&CountStats::default())],
            [
                (
                    RvKey {
                        slot: 3,
                        _pad: 0,
                        rv: 0
                    },
                    1
                ),
                (
                    RvKey {
                        slot: 3,
                        _pad: 0,
                        rv: HIGH_RV
                    },
                    1
                )
            ],
            CounterLimits {
                rows: 1,
                rv_keys: 1
            },
            0,
        )
        .unwrap_err(),
        CounterIssue::Limits
    );
    assert_eq!(
        CounterRow::fold(
            &first,
            CounterMode::Counts,
            [CounterCell::Counts(&CountStats::default())],
            [],
            CounterLimits {
                rows: 0,
                rv_keys: 0
            },
            0,
        )
        .unwrap_err(),
        CounterIssue::Limits
    );
}
