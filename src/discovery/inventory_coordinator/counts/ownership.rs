//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What the rest of the coordinator may change in the held pair counts.

use super::*;
use crate::discovery::inventory_attach_set::AttachRevision;
use crate::inspect_system::CompleteMemberScan;

impl PairCounts {
    /// Remember the raw count a diagnostic record named last.
    pub(crate) fn note_diagnosed_count(&mut self, key: &PairKey, count: u64, observation: u64) {
        if let Some(held) = self.pair_counts.get_mut(key) {
            held.diagnostic_last_raw = Some(count);
            if count > held.count {
                held.diagnostic_observation = observation;
            }
        }
    }

    /// Remember the refusal a diagnostic record named last.
    pub(crate) fn note_diagnosed_refusal(
        &mut self,
        key: &PairKey,
        refusal: (DiagnosticReason, u64, u64),
    ) {
        if let Some(held) = self.pair_counts.get_mut(key) {
            held.diagnostic_refusal = Some(refusal);
        }
    }

    /// A pass starts to project its catalog.
    pub(crate) fn begin_catalog_pass(&mut self) {
        self.count_ownership.begin_catalog_pass();
    }

    /// Forget memberships resolved against an older attach set.
    pub(crate) fn invalidate_memberships(&mut self, revision: AttachRevision) {
        self.count_ownership.invalidate_memberships(revision);
    }

    /// The pass left the caller unread because its maps are unchanged.
    pub(crate) fn observe_unread(&mut self, caller: CallerId) {
        self.count_ownership.note_unread(caller);
    }

    /// The caller's mappings are unknown in this pass.
    pub(crate) fn observe_unknown_mappings(&mut self, caller: CallerId) {
        self.count_ownership
            .queue_observation(caller, Vec::new(), None);
    }

    /// The caller's mappings as this pass's catalog shows them. `false` when
    /// the bounded storage refused them.
    pub(crate) fn observe_projected_mappings(
        &mut self,
        caller: CallerId,
        modules: Vec<ModuleKey>,
        complete: Option<CompleteMemberScan>,
        published: u64,
    ) -> bool {
        self.count_ownership
            .queue_projected_observation(caller, modules, complete, published)
    }

    /// The caller retired: nothing new is credited to it.
    pub(crate) fn forget_live_caller(&mut self, caller: CallerId) {
        self.count_ownership.forget_live(caller);
    }

    /// The caller's row was folded away.
    pub(crate) fn forget_folded_caller(&mut self, caller: CallerId) {
        self.count_ownership.forget_caller_header(caller);
    }

    /// Drop one folded summary.
    pub(crate) fn forget_summary(&mut self, key: &(CallerId, u32)) {
        self.count_ownership.remove_summary(key);
    }
}
