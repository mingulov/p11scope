//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The lane shell's copy of the coverage cause, and whether the stop path
//! already named it.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct CoverageLatch {
        /// The stop-path owner already named this lane's latched
        /// coverage cause on stderr. Armed only by an actual emission
        /// (never by an unlatched read), so every stop-path end can call
        /// the owner and the line still prints exactly once. Never
        /// cleared; the cause itself is first-wins, so a named latch
        /// never needs a second line.
        coverage_named: bool,
        /// The lane shell's first-wins copy of the capture's latched
        /// coverage cause, synced at every H0 entry's close (see
        /// [`AttestedSemanticLane::sync_coverage_cell`]). The shell outlives
        /// the capture: takes hand the live Session away, the reap
        /// consumes the lane, and substituted test I/O drops with
        /// the take, but the cell stays, so the stop-path owner
        /// reads the cause from here, never from a carrier a take
        /// may already have destroyed. Never cleared.
        coverage_cell: Option<CoverageFailureCause>,
    }
}

impl CoverageLatch {
    /// No cause is latched yet.
    pub(super) fn unlatched(&self) -> bool {
        self.coverage_cell.is_none()
    }

    /// First wins: a filled cell never changes.
    pub(super) fn latch(&mut self, cause: Option<CoverageFailureCause>) {
        if self.coverage_cell.is_none() {
            self.coverage_cell = cause;
        }
    }

    pub(super) fn cause(&self) -> Option<CoverageFailureCause> {
        self.coverage_cell.clone()
    }

    pub(super) fn named(&self) -> bool {
        self.coverage_named
    }

    pub(super) fn mark_named(&mut self) {
        self.coverage_named = true;
    }
}
