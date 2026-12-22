//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs
//!
//! What keeps a feed from being selected for joint delivery again.

use super::*;

impl CallerRegistry {
    /// Whether the drain would refuse a reseed onto this key's feed
    /// as segment-unresumable for a birth carrying this proof (see
    /// the feed predicate). Unregistered keys have no feed to doom.
    pub(crate) fn joint_reselect_segment_doomed(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reselect_segment_doomed(new_proof))
    }

    /// Whether the reseed arm would refuse a birth carrying this proof
    /// as stuck-barred (see the feed predicate). Unregistered keys
    /// have no feed to bar.
    pub(crate) fn joint_reselect_stuck_barred(
        &self,
        input: &AdmittedInstanceCall,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reseed_stuck_barred(new_proof))
    }

    /// Whether a reseed onto this key's feed would wait out the
    /// unhealthy window: the feed is reseed-eligible but the session
    /// has not published a full health window since its last
    /// stuck-session abandon. Unregistered keys have no feed to gate.
    pub(crate) fn joint_reselect_unhealthy(&self, input: &AdmittedInstanceCall) -> bool {
        self.instance_state
            .by_key
            .get(&input.key)
            .and_then(|id| self.instance_state.semantics.get(id))
            .is_some_and(|record| record.feed.reseed_eligible() && !self.reseed_session_healthy())
    }
}
