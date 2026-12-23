//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What the live lane's summary says about cuts and the terminal drain.

owned_state! {
    #[derive(Default)]
    pub(super) struct DrainAccount {
        continuity_cuts: u64,
        unrouted_returns: u64,
        drained_batches: u64,
        semantic_loss: bool,
    }
}

impl DrainAccount {
    /// The capture's cumulative cut count, as last read.
    pub(super) fn note_continuity_cuts(&mut self, cuts: u64) {
        self.continuity_cuts = cuts;
    }

    pub(super) fn continuity_cuts(&self) -> u64 {
        self.continuity_cuts
    }

    /// One terminal drain's remainder, batches and loss verdict.
    pub(super) fn note_drain(&mut self, unrouted: u64, batches: u64, semantic_loss: bool) {
        self.unrouted_returns = self.unrouted_returns.saturating_add(unrouted);
        self.drained_batches = self.drained_batches.saturating_add(batches);
        self.semantic_loss = semantic_loss;
    }

    pub(super) fn unrouted_returns(&self) -> u64 {
        self.unrouted_returns
    }

    pub(super) fn semantic_loss(&self) -> bool {
        self.semantic_loss
    }
}
