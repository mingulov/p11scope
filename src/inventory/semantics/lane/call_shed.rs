//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls shed without a route: the lifetime total, and the labels the next
//! finalize still has to disclose.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct CallShed {
        /// Calls shed without a route across finalizations (the aggregate
        /// unrouted gap's lifetime total), for the honest stop line.
        disclosed_calls_shed: u64,
        /// Route-labeled shed from oversized tick reports (batch construction
        /// refused): counted into the stop line at the drop, disclosed by the
        /// next finalize's unrouted gap. At most one entry per route label.
        oversized_drop_shed: BTreeMap<&'static str, u64>,
    }
}

impl CallShed {
    pub(super) fn note(&mut self, shed: u64) {
        self.disclosed_calls_shed = self.disclosed_calls_shed.saturating_add(shed);
    }

    /// Count a refused report's unjoined calls now and keep their labels
    /// for the next finalize's gap.
    pub(super) fn stash_oversized(&mut self, counted: BTreeMap<&'static str, u64>) {
        for (label, count) in counted {
            let slot = self.oversized_drop_shed.entry(label).or_default();
            *slot = slot.saturating_add(count);
            self.disclosed_calls_shed = self.disclosed_calls_shed.saturating_add(count);
        }
    }

    pub(super) fn disclosed(&self) -> u64 {
        self.disclosed_calls_shed
    }

    /// Drain the labels once.
    pub(super) fn take_oversized(&mut self) -> BTreeMap<&'static str, u64> {
        std::mem::take(&mut self.oversized_drop_shed)
    }
}
