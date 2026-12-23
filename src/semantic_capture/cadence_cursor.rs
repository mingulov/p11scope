//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What the take-refresh cadence holds between passes, and its counts.

use super::*;

owned_state! {
    pub(super) struct CadenceCursor {
        /// Take-refresh keys re-scanned by cadence sweeps
        /// (diagnostic only): counted under the exclusive sweep
        /// borrow; the stop disclosure reads this beside the
        /// seal-bootstrap arms.
        take_refresh_scans: u64,
        /// The cadence cursor's held interest and resume stage (`None`
        /// when idle). See [`SemanticCapture::sweep_take_refresh_with`].
        take_refresh_held: Option<HeldRefresh>,
        /// A cadence health read saw the fault, sticky or miss-raise state
        /// move (or fail): the cursor leaves applying it to the next
        /// tick's audit and does no further I/O until that audit runs.
        take_refresh_audit_deferred: bool,
        take_refresh_counts: TakeRefreshCounts,
    }
}

impl CadenceCursor {
    pub(super) fn new() -> Self {
        Self {
            take_refresh_scans: 0,
            take_refresh_held: None,
            take_refresh_audit_deferred: false,
            take_refresh_counts: TakeRefreshCounts::default(),
        }
    }

    pub(super) fn holding(&self) -> bool {
        self.take_refresh_held.is_some()
    }

    pub(super) fn hold(&mut self, held: HeldRefresh) {
        self.take_refresh_held = Some(held);
    }

    pub(super) fn take_held(&mut self) -> Option<HeldRefresh> {
        self.take_refresh_held.take()
    }

    pub(super) fn audit_deferred(&self) -> bool {
        self.take_refresh_audit_deferred
    }

    /// Work was left to the next tick's audit.
    pub(super) fn defer_audit(&mut self) {
        self.take_refresh_audit_deferred = true;
        self.take_refresh_counts.deferred = self.take_refresh_counts.deferred.saturating_add(1);
    }

    /// The tick's audit ran and applies what was deferred.
    pub(super) fn audit_ran(&mut self) {
        self.take_refresh_audit_deferred = false;
    }

    pub(super) fn note_scan(&mut self) {
        self.take_refresh_scans = self.take_refresh_scans.saturating_add(1);
    }

    pub(super) fn note_yield(&mut self) {
        self.take_refresh_counts.yields = self.take_refresh_counts.yields.saturating_add(1);
    }

    pub(super) fn note_drop(&mut self) {
        self.take_refresh_counts.dropped = self.take_refresh_counts.dropped.saturating_add(1);
    }

    pub(super) fn note_restart(&mut self) {
        self.take_refresh_counts.restarts = self.take_refresh_counts.restarts.saturating_add(1);
    }

    pub(super) fn scans(&self) -> u64 {
        self.take_refresh_scans
    }

    /// The cadence telemetry; the dropped total includes requests refused
    /// at ingress.
    pub(super) fn counts(&self, ingress_refused: u64, late_reads: u64) -> TakeRefreshCounts {
        TakeRefreshCounts {
            scans: self.take_refresh_scans,
            late_reads,
            dropped: self
                .take_refresh_counts
                .dropped
                .saturating_add(ingress_refused),
            ..self.take_refresh_counts
        }
    }
}
