//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! EVENTS ring loss: the kernel counter baseline, the disclosed total and
//! whether it may undercount.

use crate::attach::capture::loss_rise;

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

    /// Fold one cumulative counter read: `Some(delta)` on a rise.
    pub(super) fn note_total(&mut self, total: u64) -> Option<u64> {
        loss_rise(&mut self.events_ring_loss_seen, total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lower_reading_does_not_tell_a_loss_twice() {
        let mut loss = RingLoss::default();
        let told = [10, 0, 10].map(|total| loss.note_total(total));
        assert_eq!(told, [Some(10), None, None]);
    }
}
