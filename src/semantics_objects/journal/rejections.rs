//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Deferred rejections: queued, running, finished, and the inline allowance.
pub(super) struct Rejections {
    /// Deferred adapter rejections (audit voids and scopes, unlocalized
    /// raw refusals, stops, seal-time dooms), in decision order: queued
    /// plans, the active cursor, and finished results awaiting the
    /// frame (or raw disposal) that holds their failure. Their O(1)
    /// refusals published when they were decided; the per-row work
    /// runs through the caller's budget, never inside the deciding call.
    pub(super) rejection_queue: VecDeque<RejectionPlan>,
    pub(super) rejection_active: Option<(u64, bool, ScopedRecovery)>,
    pub(super) rejection_done: Vec<CompletedRejection>,
    pub(super) rejection_seq: u64,
    /// The latest unlocalized raw disposal's rejection ticket, taken by
    /// the negative audit frame that carries its failure.
    pub(super) raw_rejection: Option<u64>,
    /// The inline allowance a deciding call may spend on its own
    /// rejection (at most one credit; a budgeted caller lowers it to
    /// what its service budget has left) and what the last deciding
    /// calls spent, so that caller can charge it.
    pub(super) inline_credit: usize,
    pub(super) inline_spent: usize,
    /// Test-only one-shot: the next failure delivery replays as if a
    /// head's reducer reservation had already failed (the production
    /// `resource_failed` cursor state), so its heads dispose.
    #[cfg(test)]
    pub(super) replay_resource_failure_once: bool,
}

impl Rejections {
    pub(super) fn new() -> Self {
        Self {
            rejection_queue: VecDeque::new(),
            rejection_active: None,
            rejection_done: Vec::new(),
            rejection_seq: 0,
            raw_rejection: None,
            inline_credit: SCOPED_RECOVERY_SLICE,
            inline_spent: 0,
            #[cfg(test)]
            replay_resource_failure_once: false,
        }
    }
}
