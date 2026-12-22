//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the capture-lifetime loss counts that only the report reads.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct LossTallies {
        /// Fresh live tables the per-module live allowance dropped
        /// (counted overflow with a named live-loss gap, never silent).
        /// Realistic runs never touch it (~1 live table per module).
        merge_live_tables_dropped: u64,
        /// Cumulative discovery-noise counts across every reported-and-cleared
        /// accumulator (initial discovery, stale-view flushes, live capture):
        /// each clear site merges first, so the report's retry breakdown stays
        /// complete after the live accumulator is dropped. First samples are
        /// retained in memory only and never serialized.
        noise_totals: DiscoveryNoiseAggregator,
        /// Multi-group rebuild windows this capture published: one per rebuilt
        /// group per rebuild transaction. Ungated by scope — a rebuild blinds
        /// its members wherever the capture runs.
        multi_rebuild_gaps: u64,
    }
}

impl LossTallies {
    /// Live tables that did not fit a module's allowance.
    pub(in crate::discovery::engine) fn merge_live_tables_dropped(&self) -> u64 {
        self.merge_live_tables_dropped
    }

    /// Live tables were dropped; the caller names the gap.
    pub(in crate::discovery::engine) fn add_dropped_live_tables(&mut self, count: u64) {
        self.merge_live_tables_dropped = self.merge_live_tables_dropped.saturating_add(count);
    }

    /// Groups that were rebuilt, each blind for a moment.
    pub(in crate::discovery::engine) fn multi_rebuild_gaps(&self) -> u64 {
        self.multi_rebuild_gaps
    }

    /// Groups were rebuilt: each was blind for a moment.
    pub(in crate::discovery::engine) fn add_rebuild_gaps(&mut self, groups: u64) {
        self.multi_rebuild_gaps = self.multi_rebuild_gaps.saturating_add(groups);
    }

    /// Retry noise that was reported and cleared where it was counted.
    pub(in crate::discovery::engine) fn add_noise(&mut self, noise: &DiscoveryNoiseAggregator) {
        self.noise_totals.merge(noise);
    }

    /// All retry noise reported so far.
    pub(in crate::discovery::engine) fn noise(&self) -> &DiscoveryNoiseAggregator {
        &self.noise_totals
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            merge_live_tables_dropped: 0,
            noise_totals: DiscoveryNoiseAggregator::default(),
            multi_rebuild_gaps: 0,
        }
    }
}
