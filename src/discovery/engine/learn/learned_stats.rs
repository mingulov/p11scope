//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/learn.rs

use super::*;

impl Engine {
    /// Extensive-mode static-hint split, present only when armed. Like
    /// the gap counter it never moves calls or attribution; unlike it,
    /// the split is `None` (key omitted) unless armed.
    /// Provider files the fanotify drain staged for attachment
    /// (informational: the first-run gap row carries the verdict).
    pub(crate) fn learned_staged_files(&self) -> u64 {
        self.learn.learned_staged_files
    }

    /// Learning loss: queue overflows, lost tails, drain deaths.
    pub(crate) fn learned_event_loss(&self) -> u64 {
        self.learn.learned_event_loss
    }

    /// Learned candidates refused by the per-capture file cap.
    pub(crate) fn learned_cap_skipped(&self) -> u64 {
        self.learn.learned_cap_skipped
    }

    /// Settled proofs that stayed unproven (informational: the
    /// fixed-name gap row carries the verdict, never this count).
    pub(crate) fn learned_proof_gaps(&self) -> u64 {
        self.learn.learned_proof_gaps
    }

    /// Reserved-owner aliases refused past the 32-entry alias budget.
    /// Test-only: the harvest path names refusals on the diagnostics
    /// channel in product.
    #[cfg(test)]
    pub(crate) fn run_learned_alias_refused(&self) -> u64 {
        self.learn.run_learned_alias_refused
    }

    /// Consume the learned-staging (or owned incomplete-rescan)
    /// expedited-frame hint (scheduling only, never admission authority).
    pub(crate) fn take_learned_frame(&mut self) -> bool {
        std::mem::take(&mut self.learn.learned_frame_owed)
    }

    /// Remembers one owned-run proof's exact key as staged, settled,
    /// or refused. Bounded like [`Self::note_learned_settled`]: past
    /// the cap new keys are not retained and fall back to the
    /// stat-then-settled path under the per-apply stride. `None`
    /// (unhashed proof) records nothing: the next proof attempts
    /// again instead of consulting a proof-less key.
    pub(in crate::discovery::engine) fn note_owned_learned_staged(
        &mut self,
        key: Option<OwnedLearnedKey>,
    ) {
        const OWNED_LEARNED_KEYS_CAP: usize = 8192;
        let Some(key) = key else {
            return;
        };
        if self.learn.owned_learned_staged.len() < OWNED_LEARNED_KEYS_CAP
            || self.learn.owned_learned_staged.contains(&key)
        {
            self.learn.owned_learned_staged.insert(key);
        }
    }
}
