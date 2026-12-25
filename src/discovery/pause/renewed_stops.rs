//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The total of the stops that renewals add to one run.

use super::CYCLE_NS;

/// At most this many stops of a run come from renewals.
pub(super) const MAX_RENEWED_STOPS: u32 = 200;
/// At most this long is the child held by them, in all.
pub(super) const MAX_RENEWED_HOLD_NS: u64 = 5_000_000_000;

/// Counts the stops past the first `MAX_SUCCESSORS_PER_ARM` of an arm. Those
/// exist only because something new was seen, and a program can go on showing
/// something new, so their number and their time have an end for the whole run.
///
/// Each stop is charged a whole cycle when it is prepared and gets back what
/// it did not use when it is confirmed. A failed one gets nothing back, so the
/// time can only be counted too high, never too low.
#[derive(Debug, Default)]
pub(super) struct RenewedStops {
    prepared: u32,
    charged_ns: u64,
    /// The stop that is prepared or served now is one of them.
    current: bool,
}

impl RenewedStops {
    pub(super) fn may_prepare(&self) -> bool {
        self.prepared < MAX_RENEWED_STOPS
            && self.charged_ns.saturating_add(CYCLE_NS) <= MAX_RENEWED_HOLD_NS
    }

    /// The next stop is prepared; `renewed` when it is past the arm's own.
    pub(super) fn prepare(&mut self, renewed: bool) {
        self.current = renewed;
        if renewed {
            self.prepared += 1;
            self.charged_ns = self.charged_ns.saturating_add(CYCLE_NS);
        }
    }

    /// Whether the stop being served is one of them.
    pub(super) fn is_current(&self) -> bool {
        self.current
    }

    /// The stop being served held the child for `held_ns`.
    pub(super) fn settle(&mut self, held_ns: u64) {
        if std::mem::take(&mut self.current) {
            self.charged_ns = (self.charged_ns - CYCLE_NS).saturating_add(held_ns);
        }
    }
}
