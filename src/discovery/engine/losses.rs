//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the capture-lifetime loss counts that only the report reads.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(in crate::discovery::engine) struct LossTallies {
    /// Fresh live tables the per-module live allowance dropped
    /// (counted overflow with a named live-loss gap, never silent).
    /// Realistic runs never touch it (~1 live table per module).
    pub(in crate::discovery::engine) merge_live_tables_dropped: u64,
    /// Cumulative discovery-noise counts across every reported-and-cleared
    /// accumulator (initial discovery, stale-view flushes, live capture):
    /// each clear site merges first, so the report's retry breakdown stays
    /// complete after the live accumulator is dropped. First samples are
    /// retained in memory only and never serialized.
    pub(in crate::discovery::engine) noise_totals: DiscoveryNoiseAggregator,
    /// Multi-group rebuild windows this capture published: one per rebuilt
    /// group per rebuild transaction. Ungated by scope — a rebuild blinds
    /// its members wherever the capture runs.
    pub(in crate::discovery::engine) multi_rebuild_gaps: u64,
}

impl LossTallies {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            merge_live_tables_dropped: 0,
            noise_totals: DiscoveryNoiseAggregator::default(),
            multi_rebuild_gaps: 0,
        }
    }
}
