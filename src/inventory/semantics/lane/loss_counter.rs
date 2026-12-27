//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The lane's losses that the kernel counts: each counter's baseline and
//! disclosed total, and whether a total may undercount.

use crate::attach::capture::loss_rise;

owned_state! {
    /// One cumulative kernel counter.
    #[derive(Default)]
    pub(super) struct LossCounter {
        /// Highest cumulative value read; rises above it disclose.
        seen: u64,
        /// Cumulative disclosed loss.
        disclosed: u64,
    }
}

impl LossCounter {
    pub(super) fn note_disclosed(&mut self, shed: u64) {
        self.disclosed = self.disclosed.saturating_add(shed);
    }

    pub(super) fn disclosed(&self) -> u64 {
        self.disclosed
    }

    /// Fold one cumulative counter read: `Some(delta)` on a rise.
    pub(super) fn note_total(&mut self, total: u64) -> Option<u64> {
        loss_rise(&mut self.seen, total)
    }
}

owned_state! {
    /// A counter read failed: the total may undercount until a later good
    /// read restores the exact cumulative value. Latched, never cleared.
    #[derive(Default)]
    pub(super) struct Undercount {
        unknown: bool,
        /// The unknown-loss gap was already recorded.
        reported: bool,
    }
}

impl Undercount {
    /// The value of one counter read; a failed read is latched.
    pub(super) fn value_of<T, E>(&mut self, read: Result<T, E>) -> Option<T> {
        read.map_err(|_| self.unknown = true).ok()
    }

    /// True the first time a latched failure is collected for its gap.
    pub(super) fn take_unknown(&mut self) -> bool {
        if self.unknown && !self.reported {
            self.reported = true;
            return true;
        }
        false
    }
}

owned_state! {
    /// EVENTS ring loss; feeds `events_lost`.
    #[derive(Default)]
    pub(super) struct RingLoss {
        count: LossCounter,
        read: Undercount,
    }
}

impl RingLoss {
    pub(super) fn count(&mut self) -> &mut LossCounter {
        &mut self.count
    }

    pub(super) fn read(&mut self) -> &mut Undercount {
        &mut self.read
    }

    pub(super) fn disclosed(&self) -> u64 {
        self.count.disclosed()
    }
}

owned_state! {
    /// Length-stash losses: the insert failures and the stash mismatches,
    /// which share one unknown flag.
    #[derive(Default)]
    pub(super) struct LengthLoss {
        insert: LossCounter,
        mismatch: LossCounter,
        /// Undisclosed insert-failure rise from the split poll, waiting
        /// for its mismatch half: normal resume and the terminal hold
        /// take it exactly once, so an interrupted Finish never strands
        /// it in a dropped machine phase.
        pending_insert: Option<u64>,
        read: Undercount,
    }
}

impl LengthLoss {
    pub(super) fn read(&mut self) -> &mut Undercount {
        &mut self.read
    }

    pub(super) fn note_disclosed(&mut self, insert: u64, mismatch: u64) {
        self.insert.note_disclosed(insert);
        self.mismatch.note_disclosed(mismatch);
    }

    pub(super) fn disclosed(&self) -> (u64, u64) {
        (self.insert.disclosed(), self.mismatch.disclosed())
    }

    /// Fold one read of both counters: per-counter deltas on a rise.
    pub(super) fn note_totals(&mut self, insert: u64, mismatch: u64) -> (Option<u64>, Option<u64>) {
        (
            self.insert.note_total(insert),
            self.mismatch.note_total(mismatch),
        )
    }

    /// Fold one insert-counter read. A rise also waits for its mismatch
    /// half in [`Self::take_pending_insert`].
    pub(super) fn note_insert_total(&mut self, insert: u64) -> Option<u64> {
        let rise = self.insert.note_total(insert)?;
        let pending = self.pending_insert.unwrap_or(0).saturating_add(rise);
        self.pending_insert = Some(pending);
        Some(rise)
    }

    /// Take the undisclosed insert-failure rise once.
    pub(super) fn take_pending_insert(&mut self) -> Option<u64> {
        self.pending_insert.take()
    }

    /// Fold one mismatch-counter read: `Some(delta)` on a rise.
    pub(super) fn note_mismatch_total(&mut self, mismatch: u64) -> Option<u64> {
        self.mismatch.note_total(mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lower_reading_does_not_tell_a_loss_twice() {
        let mut ring = LossCounter::default();
        let told = [10, 0, 10].map(|total| ring.note_total(total));
        assert_eq!(told, [Some(10), None, None]);
        let mut length = LengthLoss::default();
        let told = [10, 0, 10].map(|total| length.note_totals(total, total));
        assert_eq!(told, [(Some(10), Some(10)), (None, None), (None, None)]);
        assert_eq!(length.note_insert_total(0), None);
        assert_eq!(length.note_mismatch_total(12), Some(2));
    }
}
