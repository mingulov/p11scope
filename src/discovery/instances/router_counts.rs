//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs
//!
//! What the router counted, one method per event.

use super::*;

owned_state! {
    /// The live counters; [`RouterCounters`] is the copy readers get.
    #[derive(Default)]
    pub(crate) struct RouterCounts {
        totals: RouterCounters,
    }
}

fn add(count: &mut u64, by: u64) {
    *count = count.saturating_add(by);
}

impl RouterCounts {
    pub(super) fn totals(&self) -> RouterCounters {
        self.totals
    }

    /// A call joined an instance; `tainted` when a reload before it is not
    /// excluded.
    pub(super) fn call_joined(&mut self, tainted: bool) {
        add(&mut self.totals.joined, 1);
        add(&mut self.totals.joined_across_global, u64::from(tainted));
    }

    pub(super) fn observation(&mut self) {
        add(&mut self.totals.observations, 1);
    }

    pub(super) fn continued(&mut self) {
        add(&mut self.totals.continued, 1);
    }

    pub(super) fn continued_across_global(&mut self) {
        self.continued();
        add(&mut self.totals.continued_across_global, 1);
    }

    pub(super) fn continued_across_miss_era(&mut self) {
        self.continued();
        add(&mut self.totals.continued_across_miss_era, 1);
    }

    pub(super) fn admitted_first(&mut self) {
        add(&mut self.totals.admitted_first, 1);
    }

    pub(super) fn mark_attempted(&mut self) {
        add(&mut self.totals.marks_attempted, 1);
    }

    pub(super) fn mark_refused_duplicate(&mut self) {
        add(&mut self.totals.marks_refused_dup, 1);
    }

    pub(super) fn mark_refused_at_cap(&mut self) {
        add(&mut self.totals.marks_refused_cap, 1);
    }

    pub(super) fn admissions_without_binding(&mut self, misses: u64) {
        add(&mut self.totals.admission_binding_miss, misses);
    }

    /// A hook gap was proven; `evicted` older tombstones made room for it.
    pub(super) fn coverage_fault(&mut self, evicted: u64) {
        add(&mut self.totals.coverage_faults, 1);
        add(&mut self.totals.faulted_evictions, evicted);
    }

    pub(super) fn fault_era(&mut self, for_miss: bool) {
        add(&mut self.totals.eras, 1);
        add(&mut self.totals.skip_eras, u64::from(for_miss));
    }

    pub(super) fn uncovered_miss_era(&mut self) {
        add(&mut self.totals.eras, 1);
        add(&mut self.totals.miss_eras, 1);
    }

    pub(super) fn observed_evicted(&mut self, keys: usize) {
        add(&mut self.totals.observed_evictions, keys as u64);
    }

    pub(super) fn retired_evicted(&mut self, images: u64) {
        add(&mut self.totals.retired_evictions, images);
    }

    pub(super) fn absence_dropped(&mut self) {
        add(&mut self.totals.absence_overflows, 1);
    }

    pub(super) fn retry_unarmed_at_cap(&mut self) {
        add(&mut self.totals.retry_unarmed_at_cap, 1);
    }
}
