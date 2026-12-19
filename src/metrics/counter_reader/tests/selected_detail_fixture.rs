//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_reader.rs

use super::{CounterHealth, CounterMode, HIGH_RV, KernelEvidence, Scripted, SlotStats, key};
use std::cell::Cell;
use std::collections::BTreeMap;

/// Scripted cumulative sample with explicit row counts: the reader
/// seam for collector behavior across a detail window (cadence,
/// failure and replacement are all collector-side).
pub(super) fn toggle_scripted(
    entered: [u64; 2],
    returned: [u64; 2],
    errors: [u64; 2],
    rvs: [[u64; 3]; 2],
) -> Scripted {
    let mut stats = BTreeMap::new();
    for (slot, ((entered, returned), errors)) in
        entered.into_iter().zip(returned).zip(errors).enumerate()
    {
        stats.insert(
            slot as u32,
            vec![
                SlotStats {
                    entered,
                    returned,
                    errors,
                    total_ns: 10 * returned,
                    max_ns: if returned == 0 { 0 } else { 10 },
                    buckets: [0; 32],
                },
                SlotStats::ZERO,
            ],
        );
    }
    let mut rv_list = Vec::new();
    for (slot, counts) in rvs.into_iter().enumerate() {
        for (rv, count) in [0, HIGH_RV, u64::MAX].into_iter().zip(counts) {
            rv_list.push((key(slot as u32, rv), [count, 0]));
        }
    }
    Scripted {
        mode: CounterMode::Counts,
        cpus: 2,
        stats,
        rvs: rv_list,
        rv_lookup: None,
        published: None,
        health: CounterHealth::default(),
        kernel: KernelEvidence::default(),
        routing: None,
        fault_bits: 0,
        fail: None,
        accesses: Cell::new(0),
        rv_reads: Cell::new(0),
        clocks: [Some(10), Some(20)],
        clock_reads: Cell::new(0),
    }
}
