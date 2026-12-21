//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

/// One shared teardown-deferral budget per window: at most 1 s of
/// teardown waiting in total across every scan sharing the window.
/// Each dispatch entry opens a fresh window through
/// `begin_teardown_pass`. When spent, remaining teardown cases skip the
/// wait and stay loud as before (their whole-group proof runs once,
/// unproven, without waiting). Busy home desktops are the target: N
/// simultaneous teardowns must not stall discovery N x 1 s.
#[derive(Debug, Clone)]
pub(crate) struct TeardownDeferralBudget {
    pub(super) remaining: std::time::Duration,
}

/// Total teardown waiting one window may spend, across all its scans.
pub(super) const TEARDOWN_DEFERRAL_BUDGET: std::time::Duration =
    std::time::Duration::from_millis(1000);

impl TeardownDeferralBudget {
    pub(super) fn new() -> Self {
        Self {
            remaining: TEARDOWN_DEFERRAL_BUDGET,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_remaining(remaining: std::time::Duration) -> Self {
        Self { remaining }
    }

    pub(super) fn remaining(&self) -> std::time::Duration {
        self.remaining
    }

    pub(super) fn consume(&mut self, elapsed: std::time::Duration) {
        self.remaining = self.remaining.saturating_sub(elapsed);
    }
}

impl Default for TeardownDeferralBudget {
    fn default() -> Self {
        Self::new()
    }
}
