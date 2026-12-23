//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Length-stash losses: the two kernel counter baselines, the disclosed
//! totals and whether they may undercount.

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
        let insert_delta = insert.saturating_sub(self.length_stash_seen.0);
        let mismatch_delta = mismatch.saturating_sub(self.length_stash_seen.1);
        self.length_stash_seen = (insert, mismatch);
        (
            (insert_delta > 0).then_some(insert_delta),
            (mismatch_delta > 0).then_some(mismatch_delta),
        )
    }

    /// Fold one insert-counter read. A rise also waits for its mismatch
    /// half in [`Self::take_pending_insert`].
    pub(super) fn note_insert_total(&mut self, insert: u64) -> Option<u64> {
        let delta = insert.saturating_sub(self.length_stash_seen.0);
        self.length_stash_seen.0 = insert;
        if delta > 0 {
            let pending = self
                .pending_stash_insert_delta
                .unwrap_or(0)
                .saturating_add(delta);
            self.pending_stash_insert_delta = Some(pending);
            Some(delta)
        } else {
            None
        }
    }

    /// Take the undisclosed insert-failure rise once.
    pub(super) fn take_pending_insert(&mut self) -> Option<u64> {
        self.pending_stash_insert_delta.take()
    }

    /// Fold one mismatch-counter read: `Some(delta)` on a rise.
    pub(super) fn note_mismatch_total(&mut self, mismatch: u64) -> Option<u64> {
        let delta = mismatch.saturating_sub(self.length_stash_seen.1);
        self.length_stash_seen.1 = mismatch;
        (delta > 0).then_some(delta)
    }
}
