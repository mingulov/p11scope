//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! Which attach points failed or are left for a retry.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct AttachFailures {
        attach_failures: Vec<(u32, String)>,
        /// Publication failures, derived into `nest_untracked` at reads.
        slot_object_failures: u64,
        /// Slots the latest `attach_targets` call left unfinished by fd
        /// exhaustion (fix6 A3), overwritten per call: the engine withholds
        /// exactly these for a next-tick retry instead of deactivating them.
        /// They stay in the call's `failed` list (partial links still detach)
        /// but out of `attach_failures` evidence (they never failed).
        attach_exhausted: BTreeSet<u32>,
    }
}

impl AttachFailures {
    pub(super) fn list(&self) -> &[(u32, String)] {
        &self.attach_failures
    }

    pub(super) fn push(&mut self, slot: u32, reason: String) {
        self.attach_failures.push((slot, reason));
    }

    pub(super) fn extend(&mut self, failures: impl IntoIterator<Item = (u32, String)>) {
        self.attach_failures.extend(failures);
    }

    /// Settle one attach round: the slots it left for a retry replace the
    /// previous ones and stay out of the failure evidence.
    pub(super) fn settle_round(
        &mut self,
        exhausted: BTreeSet<u32>,
        failures: impl IntoIterator<Item = (u32, String)>,
    ) {
        self.attach_exhausted = exhausted;
        self.attach_failures.extend(
            failures
                .into_iter()
                .filter(|(slot, _)| !self.attach_exhausted.contains(slot)),
        );
    }

    pub(super) fn exhausted_slots(&self) -> BTreeSet<u32> {
        self.attach_exhausted.clone()
    }

    pub(super) fn slot_object_failures(&self) -> u64 {
        self.slot_object_failures
    }

    pub(super) fn add_slot_object_failures(&mut self, failures: u64) {
        self.slot_object_failures = self.slot_object_failures.saturating_add(failures);
    }
}
