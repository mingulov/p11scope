//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// The seal attempt in progress: what it waits for and its barrier scan.
pub(super) struct SealProgress {
    /// The current seal attempt's wait cause (internal; never authority
    /// and never user-visible text). Reset at every seal attempt.
    pub(super) seal_wait: std::cell::Cell<SealWait>,
    /// Whether the current seal attempt's decided wait could only be
    /// grounded by a future terminal, from the same paid scan that
    /// decided it (internal; never authority). Reset with `seal_wait`.
    pub(super) seal_awaits_terminal: std::cell::Cell<bool>,
    /// The lowest begin ordinal of the current attempt's unbound
    /// barrier rows when every one of them is still in flight at the
    /// cut, from the same paid scan (internal; never authority).
    /// Reset with `seal_wait`.
    pub(super) seal_unbound_in_flight: std::cell::Cell<Option<u64>>,
    /// The frontier of the last frame an in-flight unbound barrier let
    /// advance as future input. A barrier row at or below it already
    /// had its one grace frame: if it still bars a later frame, its
    /// return never came and the frame retries toward the void shed.
    pub(super) unbound_grace_through: std::cell::Cell<u64>,
    /// Test-only count of terminal-input checks. Each check re-examines
    /// staging (a full open/refused scan when the barrier is clear), so
    /// settlement must skip it for an already-decided wait.
    #[cfg(test)]
    pub(super) awaits_terminal_checks: std::cell::Cell<usize>,
    /// Test-only count of staging rows examined by seal barrier checks.
    /// Each examined open/refused row costs one budget unit in the
    /// bounded scan, so a populated table must yield across polls
    /// instead of reading every row synchronously before charging.
    #[cfg(test)]
    pub(super) barrier_row_visits: std::cell::Cell<usize>,
    /// Test-only count of paid production-seal scan units: every row,
    /// identity and prepaid decision unit the scan debits. A one-unit
    /// poll that yields must advance this by exactly one. Never
    /// authority.
    #[cfg(test)]
    pub(super) seal_scan_units: std::cell::Cell<usize>,
    /// Test-only count of rows a decided seal's application visited
    /// after its prepay (taint drains, live-set builds, conversion and
    /// pruning passes), to prove the prepay covers them. Never
    /// authority.
    #[cfg(test)]
    pub(super) seal_apply_visits: std::cell::Cell<usize>,
    /// A barrier scan in progress (watchdog park check): resumes
    /// across ticks until it finds a barrier or clears.
    pub(super) barrier_scan: Option<BarrierScan>,
}

impl SealProgress {
    pub(super) fn new() -> Self {
        Self {
            seal_wait: std::cell::Cell::new(SealWait::None),
            seal_awaits_terminal: std::cell::Cell::new(false),
            seal_unbound_in_flight: std::cell::Cell::new(None),
            unbound_grace_through: std::cell::Cell::new(0),
            #[cfg(test)]
            awaits_terminal_checks: std::cell::Cell::new(0),
            #[cfg(test)]
            barrier_row_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_scan_units: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_apply_visits: std::cell::Cell::new(0),
            barrier_scan: None,
        }
    }
}
