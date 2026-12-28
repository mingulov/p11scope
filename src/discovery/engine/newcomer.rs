//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs
//! Owner of the newcomers' ages and holds and of the dropped passes. Which
//! of them wait or ended unread: [`crate::discovery::unseen`].

use super::*;

pub(super) use self::dropped_pass::*;

mod arrivals;
mod dropped;
mod dropped_pass;
mod gaps;
mod isolation;

owned_state! {
    pub(in crate::discovery::engine) struct NewcomerState {
        /// Cumulative newcomer queue-age evidence (admissions and drops sample
        /// here; pending counts fill in at snapshot time).
        newcomer_ages: crate::timing::NewcomerStats,
        /// Inventory ticks started (`refresh_inventory` entries). Names the
        /// dropped pass in the pass-containment gap; healthy ticks never read it.
        inventory_passes: u64,
        /// Dropped-pass aggregates by error text (`note_dropped_pass`): a
        /// count and first/last pass numbers per error, for diagnostics and
        /// tests only. Bounded by distinct error texts. Never published:
        /// the capture carries exactly one fixed gap (`dropped_pass_gap`).
        dropped_pass_gaps: BTreeMap<String, DroppedPassAggregate>,
        /// The one published dropped-pass gap, recorded by the first drop
        /// and never rewritten. Every publishing layer keys gaps by subject
        /// plus reason and only adds, so a rewritten reason would publish a
        /// new entry per drop.
        dropped_pass_gap: Option<Skipped>,
        /// Not-yet-admitted processes held back because their own data broke
        /// the tick candidate on its own (`isolate_broken_newcomers`): each is
        /// left out of admission until its retry pass, so it cannot block
        /// other processes. Pruned when the pid leaves the scope or is
        /// admitted; bounded by the live scope.
        held_back: BTreeMap<u32, HeldBack>,
        /// Processes held back over the capture (each counted once).
        held_back_total: u64,
        /// Forces `inventory_candidate` past the unchanged-tick fast path, so
        /// the isolation baseline takes the same full rebuild as its trials.
        force_full_candidate: bool,
        /// Consecutive dropped tick passes since the last tick that completed
        /// without dropping (batch-tail drops do not count). Past `DROPPED_PASS_RETAIN_LIMIT`, a drop
        /// completes serviced requests so a persistently poisoned tick
        /// stops blocking all later discovery.
        consecutive_dropped_passes: u64,
        /// Test-only: newcomer isolation trials allowed before the pass time
        /// budget counts as spent.
        #[cfg(test)]
        isolation_trial_budget_for_test: Option<usize>,
    }
}

impl NewcomerState {
    /// No process is held back after breaking a candidate.
    pub(in crate::discovery::engine) fn none_held_back(&self) -> bool {
        self.held_back.is_empty()
    }

    /// A new exec of `pid`: its own data may be sound now.
    pub(in crate::discovery::engine) fn release_hold(&mut self, pid: u32) {
        self.held_back.remove(&pid);
    }

    /// An inventory pass starts.
    pub(in crate::discovery::engine) fn begin_pass(&mut self) {
        self.inventory_passes = self.inventory_passes.saturating_add(1);
    }

    /// A pass committed or had nothing to do.
    pub(in crate::discovery::engine) fn note_pass_kept(&mut self) {
        self.consecutive_dropped_passes = 0;
    }

    /// Dropped passes in a row are past the retry limit.
    pub(in crate::discovery::engine) fn drops_exhausted(&self) -> bool {
        self.consecutive_dropped_passes > DROPPED_PASS_RETAIN_LIMIT
    }

    /// The next candidate must be built in full.
    pub(in crate::discovery::engine) fn full_candidate_forced(&self) -> bool {
        self.force_full_candidate
    }

    /// More processes waited at once than are remembered.
    pub(in crate::discovery::engine) fn lost_some(&self) -> bool {
        self.newcomer_ages.marks_dropped != 0
    }

    /// A newcomer's request was dropped after waiting `age_ms`.
    pub(in crate::discovery::engine) fn note_dropped_age(&mut self, age_ms: Option<u64>) {
        self.newcomer_ages.note_dropped(age_ms);
    }

    /// Holds end when `keep` says so: the process left or was admitted.
    pub(in crate::discovery::engine) fn retain_holds(
        &mut self,
        keep: impl FnMut(&u32, &mut HeldBack) -> bool,
    ) {
        self.held_back.retain(keep);
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            newcomer_ages: crate::timing::NewcomerStats::new(),
            inventory_passes: 0,
            dropped_pass_gaps: BTreeMap::new(),
            dropped_pass_gap: None,
            held_back: BTreeMap::new(),
            held_back_total: 0,
            force_full_candidate: false,
            consecutive_dropped_passes: 0,
            #[cfg(test)]
            isolation_trial_budget_for_test: None,
        }
    }
}
