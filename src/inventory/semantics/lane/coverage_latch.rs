//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The capture's latched coverage cause as the lane shell reads it, and
//! whether the stop path already named it.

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
        /// The cell the capture's latch writes. It was made with the
        /// capture, so takes that hand the live Session away and the reap
        /// that consumes the lane's capture cannot lose the cause.
        coverage_cell: CoverageCauseCell,
    }
}

impl CoverageLatch {
    /// The latch of a lane that drives `capture`.
    pub(super) fn of(capture: &SemanticCapture) -> Self {
        Self {
            coverage_named: false,
            coverage_cell: capture.coverage_cause_cell(),
        }
    }

    pub(super) fn cause(&self) -> Option<CoverageFailureCause> {
        self.coverage_cell.get().cloned()
    }

    #[cfg(test)]
    pub(super) fn cell(&self) -> CoverageCauseCell {
        self.coverage_cell.clone()
    }

    pub(super) fn named(&self) -> bool {
        self.coverage_named
    }

    pub(super) fn mark_named(&mut self) {
        self.coverage_named = true;
    }
}
