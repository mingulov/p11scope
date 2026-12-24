//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Length-stash losses: the two kernel counter baselines, the disclosed
//! totals and whether they may undercount.

use crate::attach::capture::loss_rise;

owned_state! {
    #[derive(Default)]
    pub(super) struct LengthLoss {
        /// Last cumulative length-stash kernel counters read
        /// (insert failures, stash mismatches); rises disclose.
        length_stash_seen: (u64, u64),
        /// Cumulative disclosed length-stash losses; feed the summary.
        length_stash_loss: (u64, u64),
        /// Undisclosed insert-failure rise from the split poll, waiting
        /// for its mismatch half: normal resume and the terminal hold
        /// take it exactly once, so an interrupted Finish never strands
        /// it in a dropped machine phase.
        pending_stash_insert_delta: Option<u64>,
        /// A length-stash counter read failed: the summary may
        /// undercount until a later good read restores the exact
        /// cumulative totals. Latched, never cleared.
        length_loss_unknown: bool,
        /// The unknown-loss gap was already recorded.
        length_loss_unknown_reported: bool,
    }
}

impl LengthLoss {
    pub(super) fn note_disclosed(&mut self, insert: u64, mismatch: u64) {
        self.length_stash_loss.0 = self.length_stash_loss.0.saturating_add(insert);
        self.length_stash_loss.1 = self.length_stash_loss.1.saturating_add(mismatch);
    }

    pub(super) fn disclosed(&self) -> (u64, u64) {
        self.length_stash_loss
    }

    pub(super) fn note_unknown(&mut self) {
        self.length_loss_unknown = true;
    }

    pub(super) fn take_unknown(&mut self) -> bool {
        if self.length_loss_unknown && !self.length_loss_unknown_reported {
            self.length_loss_unknown_reported = true;
            return true;
        }
        false
    }

    /// Fold one read of both counters: per-counter deltas on a rise.
    pub(super) fn note_totals(&mut self, insert: u64, mismatch: u64) -> (Option<u64>, Option<u64>) {
        (
            loss_rise(&mut self.length_stash_seen.0, insert),
            loss_rise(&mut self.length_stash_seen.1, mismatch),
        )
    }

    /// Fold one insert-counter read. A rise also waits for its mismatch
    /// half in [`Self::take_pending_insert`].
    pub(super) fn note_insert_total(&mut self, insert: u64) -> Option<u64> {
        let rise = loss_rise(&mut self.length_stash_seen.0, insert)?;
        let pending = self
            .pending_stash_insert_delta
            .unwrap_or(0)
            .saturating_add(rise);
        self.pending_stash_insert_delta = Some(pending);
        Some(rise)
    }

    /// Take the undisclosed insert-failure rise once.
    pub(super) fn take_pending_insert(&mut self) -> Option<u64> {
        self.pending_stash_insert_delta.take()
    }

    /// Fold one mismatch-counter read: `Some(delta)` on a rise.
    pub(super) fn note_mismatch_total(&mut self, mismatch: u64) -> Option<u64> {
        loss_rise(&mut self.length_stash_seen.1, mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lower_reading_does_not_tell_a_loss_twice() {
        let mut loss = LengthLoss::default();
        let told = [10, 0, 10].map(|total| loss.note_totals(total, total));
        assert_eq!(told, [(Some(10), Some(10)), (None, None), (None, None)]);
        assert_eq!(loss.note_insert_total(0), None);
        assert_eq!(loss.note_mismatch_total(12), Some(2));
    }
}
