//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! EVENTS ring loss: the kernel counter baseline, the disclosed total and
//! whether it may undercount.

owned_state! {
    #[derive(Default)]
    pub(super) struct RingLoss {
        /// Last cumulative EVENTS ring-loss kernel counter read
        /// (EVIDENCE_RING_LOSS); rises disclose.
        events_ring_loss_seen: u64,
        /// Cumulative disclosed EVENTS ring loss; feeds events_lost.
        events_ring_loss: u64,
        /// An EVENTS ring-loss counter read failed: events_lost may
        /// undercount until a later good read restores the exact
        /// cumulative total. Latched, never cleared.
        events_loss_unknown: bool,
        /// The unknown-loss gap was already recorded.
        events_loss_unknown_reported: bool,
    }
}

impl RingLoss {
    pub(super) fn note_disclosed(&mut self, shed: u64) {
        self.events_ring_loss = self.events_ring_loss.saturating_add(shed);
    }

    pub(super) fn disclosed(&self) -> u64 {
        self.events_ring_loss
    }

    pub(super) fn note_unknown(&mut self) {
        self.events_loss_unknown = true;
    }

    /// True the first time a latched failure is collected for its gap.
    pub(super) fn take_unknown(&mut self) -> bool {
        if self.events_loss_unknown && !self.events_loss_unknown_reported {
            self.events_loss_unknown_reported = true;
            return true;
        }
        false
    }

    /// Fold one cumulative counter read: `Some(delta)` on a rise. The
    /// kernel counter only grows, so the last read is the next baseline.
    pub(super) fn note_total(&mut self, total: u64) -> Option<u64> {
        let delta = total.saturating_sub(self.events_ring_loss_seen);
        self.events_ring_loss_seen = total;
        (delta > 0).then_some(delta)
    }
}
