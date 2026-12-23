//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether the finished lane is held for process exit or may be handed on,
//! and what its wound-down poll has seen.

owned_state! {
    #[derive(Default)]
    pub(super) struct WindDown {
        /// Set by the I2 abandon: the lane finished without a published
        /// Finish and stays retained for process exit. Wound-down and take
        /// refuse forever; the Session never begins owned detach.
        #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
        exit_retained: bool,
        /// Set by the wound-down poll that first reports drained
        /// (§8.3): the recorded wound-down the take requires. Never
        /// cleared; abandon exit-retains past it and refuses anyway.
        wound_down_complete: bool,
        wound_down_error: Option<String>,
    }
}

impl WindDown {
    pub(super) fn retain_for_exit(&mut self) {
        self.exit_retained = true;
    }

    pub(super) fn exit_retained(&self) -> bool {
        self.exit_retained
    }

    /// Record what a wound-down poll saw of the retired-file chain, and
    /// pass it on.
    pub(super) fn note_drained(&mut self, drained: bool) -> bool {
        if drained {
            self.wound_down_complete = true;
        }
        drained
    }

    pub(super) fn complete(&self) -> bool {
        self.wound_down_complete
    }

    pub(super) fn clear_error(&mut self) {
        self.wound_down_error = None;
    }

    pub(super) fn note_error(&mut self, error: String) {
        self.wound_down_error = Some(error);
    }

    pub(super) fn take_error(&mut self) -> Option<String> {
        self.wound_down_error.take()
    }
}
