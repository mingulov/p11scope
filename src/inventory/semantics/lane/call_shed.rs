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
        /// The calls of oversized tick reports (batch construction refused):
        /// counted and disclosed together by the next finalize.
        oversized_drop_shed: DroppedCalls,
    }
}

impl CallShed {
    pub(super) fn note(&mut self, shed: u64) {
        self.disclosed_calls_shed = self.disclosed_calls_shed.saturating_add(shed);
    }

    /// Keep a refused report's calls for the next finalize, which counts and
    /// names them in one step.
    pub(super) fn stash_oversized(&mut self, dropped: DroppedCalls) {
        self.oversized_drop_shed.add(dropped);
    }

    pub(super) fn disclosed(&self) -> u64 {
        self.disclosed_calls_shed
    }

    /// Drain the stash once.
    pub(super) fn take_oversized(&mut self) -> DroppedCalls {
        std::mem::take(&mut self.oversized_drop_shed)
    }
}
