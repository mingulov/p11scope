//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What tells the driver when to commit: the age of the staged batch and
//! whether the last collection stopped at its quantum.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct CommitCadence {
        /// When the lane's latest batch was staged for commit: the driver
        /// stamps it on stage and clears it on publish, bounding the wait
        /// for receipt-free evidence and backing off failed commits.
        staged_at: Option<Instant>,
        /// The most recent lane tick's collection stopped at its record
        /// quantum with more possibly waiting. The driver reads this
        /// right after a successful tick and commits promptly so the
        /// next service drains again. Never on the batch: the 176 B
        /// batch size is pinned.
        last_collection_saturated: bool,
    }
}

impl CommitCadence {
    pub(super) fn note_staged(&mut self) {
        self.staged_at = Some(crate::clock::now());
    }

    pub(super) fn note_published(&mut self) {
        self.staged_at = None;
    }

    pub(super) fn staged_age(&self) -> Option<Duration> {
        self.staged_at.map(|at| crate::clock::elapsed(&at))
    }

    #[cfg(test)]
    pub(super) fn pose_staged_at_for_test(&mut self, at: Instant) {
        self.staged_at = Some(at);
    }

    pub(super) fn note_collection(&mut self, saturated: bool) {
        self.last_collection_saturated = saturated;
    }

    pub(super) fn saturated(&self) -> bool {
        self.last_collection_saturated
    }
}
