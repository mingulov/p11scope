//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether the capture stopped. The latch never clears.

owned_state! {
    pub(super) struct StopLatch {
        stopped: bool,
        /// Tests-only seal-take hold: while set, every birth-health check
        /// refuses with partition contention (retry), even after the
        /// capture stopped. The live stop cell holds a seal pending across
        /// the stop with this, then clears it so the take hits its final
        /// Stopped refusal. Memory-only flag, no budget impact.
        #[cfg(test)]
        hold_takes_for_test: bool,
    }
}

impl StopLatch {
    pub(super) fn new() -> Self {
        Self {
            stopped: false,
            #[cfg(test)]
            hold_takes_for_test: false,
        }
    }

    pub(super) fn stop(&mut self) {
        self.stopped = true;
    }

    pub(super) fn stopped(&self) -> bool {
        self.stopped
    }

    /// Tests-only seal-take hold (see the field): while set, takes
    /// hold as partition contention across the stop.
    #[cfg(test)]
    pub(super) fn hold_takes(&mut self, on: bool) {
        self.hold_takes_for_test = on;
    }

    #[cfg(test)]
    pub(super) fn takes_held(&self) -> bool {
        self.hold_takes_for_test
    }
}
