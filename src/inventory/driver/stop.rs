//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs
//!
//! What the driver knows about the end of the run: whether a stop was
//! asked for, who asked, and whether new work is still admitted.

pub(in crate::inventory) struct DriverStop<'a> {
    /// A stop was requested: nothing new starts, and a second request
    /// escalates a begun Joint finish instead of running the stop again.
    requested: bool,
    /// The retained consumer owns the driver (§6.3): native service stops,
    /// ticks serve only the display and the Joint finish, and no new work
    /// is admitted. Never cleared.
    suspended: bool,
    /// The operator-stop probe (`stop` on the classic path, `ending` on the
    /// dashboard). `None` in tests that close watches directly.
    probe: Option<&'a dyn Fn() -> bool>,
    /// The frozen probe result: `Some(true)` is an operator stop,
    /// `Some(false)` a deadline or normal end, `None` not sampled.
    operator: Option<bool>,
    /// The second operator signal: a begun but unfinished Joint finish
    /// then escalates to the typed exit instead of stepping on.
    second_signal: Option<&'a dyn Fn() -> bool>,
}

impl<'a> DriverStop<'a> {
    pub(in crate::inventory) fn new(
        probe: Option<&'a dyn Fn() -> bool>,
        second_signal: Option<&'a dyn Fn() -> bool>,
    ) -> Self {
        Self {
            requested: false,
            suspended: false,
            probe,
            operator: None,
            second_signal,
        }
    }

    pub(in crate::inventory) fn requested(&self) -> bool {
        self.requested
    }

    /// Note a stop request. True for the first one.
    pub(in crate::inventory) fn request(&mut self) -> bool {
        !std::mem::replace(&mut self.requested, true)
    }

    pub(in crate::inventory) fn suspended(&self) -> bool {
        self.suspended
    }

    pub(in crate::inventory) fn suspend(&mut self) {
        self.suspended = true;
    }

    /// Sample the operator-stop probe. The first sample stays: a Ctrl-C
    /// during detach cannot turn a deadline end into an operator stop.
    pub(in crate::inventory) fn freeze_probe(&mut self) {
        if self.operator.is_none() {
            self.operator = self.probe.map(|probe| probe());
        }
    }

    /// Whether the frozen sample says the operator stopped the run.
    pub(in crate::inventory) fn by_operator(&self) -> bool {
        self.operator.unwrap_or(false)
    }

    pub(in crate::inventory) fn second_signal_fired(&self) -> bool {
        self.second_signal.is_some_and(|signal| signal())
    }

    #[cfg(test)]
    pub(in crate::inventory) fn set_second_signal(&mut self, signal: Option<&'a dyn Fn() -> bool>) {
        self.second_signal = signal;
    }

    /// The dashboard's probe also reads its quit key, which exists only
    /// after the driver is built.
    pub(in crate::inventory) fn set_probe(&mut self, probe: Option<&'a dyn Fn() -> bool>) {
        self.probe = probe;
    }

    #[cfg(test)]
    pub(in crate::inventory) fn pose_requested(&mut self, requested: bool) {
        self.requested = requested;
    }

    #[cfg(test)]
    pub(in crate::inventory) fn pose_suspended(&mut self, suspended: bool) {
        self.suspended = suspended;
    }

    #[cfg(test)]
    pub(in crate::inventory) fn pose_frozen(&mut self, operator: Option<bool>) {
        self.operator = operator;
    }

    #[cfg(test)]
    pub(in crate::inventory) fn frozen(&self) -> Option<bool> {
        self.operator
    }
}
