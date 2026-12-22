//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the discovery records not worked off yet and of what the intake lost.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct DiscoveryIntake {
        pending_discovery_records: Vec<QueuedDiscoveryRecord>,
        malformed_discovery: u64,
        physical_gap: crate::attach::PhysicalGapSummary,
        continuity_deferred: bool,
        discovery_truncated: u64,
    }
}

impl DiscoveryIntake {
    /// Records taken off the ring and not worked off yet, oldest first.
    pub(in crate::discovery::engine) fn pending(&self) -> &[QueuedDiscoveryRecord] {
        &self.pending_discovery_records
    }

    /// Takes at most `limit` of the oldest records for one pass.
    pub(in crate::discovery::engine) fn take_front(
        &mut self,
        limit: usize,
    ) -> Vec<QueuedDiscoveryRecord> {
        let take = self.pending_discovery_records.len().min(limit);
        self.pending_discovery_records.drain(..take).collect()
    }

    /// Takes every waiting record for a full batch.
    pub(in crate::discovery::engine) fn take_all(&mut self) -> Vec<QueuedDiscoveryRecord> {
        std::mem::take(&mut self.pending_discovery_records)
    }

    /// A batch that could not start gives its records back whole.
    pub(in crate::discovery::engine) fn put_back(&mut self, records: Vec<QueuedDiscoveryRecord>) {
        self.pending_discovery_records = records;
    }

    /// A pass stopped early: its records wait ahead of younger ones, in their
    /// original order. One bulk move, not one front insertion per record.
    pub(in crate::discovery::engine) fn put_back_front(
        &mut self,
        front: Vec<QueuedDiscoveryRecord>,
    ) {
        prepend_queued_records(&mut self.pending_discovery_records, front);
    }

    /// Records wait behind the ones already waiting.
    pub(in crate::discovery::engine) fn queue(
        &mut self,
        records: impl IntoIterator<Item = QueuedDiscoveryRecord>,
    ) {
        self.pending_discovery_records.extend(records);
    }

    /// Records from position `from` on were appended although they are older:
    /// they move ahead of the rest.
    pub(in crate::discovery::engine) fn move_tail_to_front(&mut self, from: usize) {
        self.pending_discovery_records.rotate_left(from);
    }

    /// Records that were refused as malformed.
    pub(in crate::discovery::engine) fn malformed(&self) -> u64 {
        self.malformed_discovery
    }

    /// Malformed records were discarded.
    pub(in crate::discovery::engine) fn note_malformed(&mut self, count: u64) {
        self.malformed_discovery = self.malformed_discovery.saturating_add(count);
    }

    /// Pieces of discovery work that were given up.
    pub(in crate::discovery::engine) fn truncated(&self) -> u64 {
        self.discovery_truncated
    }

    /// Discovery work was given up; the caller names the gap.
    pub(in crate::discovery::engine) fn note_truncated(&mut self, count: u64) {
        self.discovery_truncated = self.discovery_truncated.saturating_add(count);
    }

    /// No record was discarded and no work was given up.
    pub(in crate::discovery::engine) fn is_lossless(&self) -> bool {
        self.malformed_discovery == 0 && self.discovery_truncated == 0
    }

    /// The periods in which physical links were missing.
    pub(in crate::discovery::engine) fn physical_gap(&self) -> &crate::attach::PhysicalGapSummary {
        &self.physical_gap
    }

    /// Takes the session's current link-gap summary; `false` when nothing
    /// changed.
    pub(in crate::discovery::engine) fn update_physical_gap(
        &mut self,
        next: crate::attach::PhysicalGapSummary,
    ) -> bool {
        if next == self.physical_gap {
            return false;
        }
        self.physical_gap = next;
        true
    }

    /// This batch put a change off to keep attached processes covered.
    pub(in crate::discovery::engine) fn continuity_deferred(&self) -> bool {
        self.continuity_deferred
    }

    /// A batch starts: nothing is put off yet.
    pub(in crate::discovery::engine) fn begin_batch(&mut self) {
        self.continuity_deferred = false;
    }

    /// A change was put off to keep attached processes covered.
    pub(in crate::discovery::engine) fn defer_for_continuity(&mut self) {
        self.continuity_deferred = true;
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            pending_discovery_records: Vec::new(),
            malformed_discovery: 0,
            physical_gap: crate::attach::PhysicalGapSummary::default(),
            continuity_deferred: false,
            // A fresh engine owes its first tail publication: the revision
            // starts dirty so the first batch tail publishes unconditionally,
            // exactly like the un-gated tail it replaces.
            discovery_truncated: 0,
        }
    }
}
