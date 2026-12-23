//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The live lane's lifetime counts that nothing decides from, except that a
//! joint machine starts only before the first tick.

owned_state! {
    #[derive(Default)]
    pub(super) struct LiveTally {
        ticks: u64,
        /// CALL records drained across ticks and the terminal drain.
        collected_calls: u64,
        /// Diagnostic-only birth-funnel drops: birth-bearing receipts in
        /// oversized tick reports dropped at batch construction.
        /// Saturating; instrumentation only, never authority.
        oversized_birth_shed: u64,
    }
}

impl LiveTally {
    pub(super) fn note_tick(&mut self) {
        self.ticks = self.ticks.saturating_add(1);
    }

    pub(super) fn ticks(&self) -> u64 {
        self.ticks
    }

    pub(super) fn note_collected(&mut self, calls: u64) {
        self.collected_calls = self.collected_calls.saturating_add(calls);
    }

    pub(super) fn collected_calls(&self) -> u64 {
        self.collected_calls
    }

    pub(super) fn note_oversized_births(&mut self, births: u64) {
        self.oversized_birth_shed = self.oversized_birth_shed.saturating_add(births);
    }

    pub(super) fn oversized_birth_shed(&self) -> u64 {
        self.oversized_birth_shed
    }
}
