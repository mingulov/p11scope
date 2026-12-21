//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;

impl KeyUseReducer {
    pub(crate) fn new() -> Self {
        Self::with_capacity(KEY_OP_ROW_CAPACITY)
    }

    /// A reducer with an injected aggregate bound (N/N+1 twins): the
    /// production bound is [`KEY_OP_ROW_CAPACITY`].
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            open: BTreeMap::new(),
            refused: BTreeMap::new(),
            aggregates: BTreeMap::new(),
            unknown: Box::new([UnknownCounters::default(); UNKNOWN_BUCKETS]),
            unknown_ever_live: [false; UNKNOWN_BUCKETS],
            capacity,
            evidence: KeyUseEvidence::default(),
            pending_shared_releases: Vec::new(),
            inferred: BTreeMap::new(),
            type_established: BTreeSet::new(),
            parked: BTreeMap::new(),
            key_sizes: true,
            key_sizes_unavailable: false,
            #[cfg(test)]
            test_absorb_reads: std::cell::Cell::new(0),
        }
    }

    /// Test-only read of the budgeted-absorb read counter.
    #[cfg(test)]
    pub(crate) fn test_absorb_reads_for_test(&self) -> usize {
        self.test_absorb_reads.get()
    }

    /// Test-only reset of the budgeted-absorb read counter.
    #[cfg(test)]
    pub(crate) fn reset_test_absorb_reads_for_test(&self) {
        self.test_absorb_reads.set(0);
    }

    /// Test-only bump of the budgeted-absorb read counter: one per
    /// merged row plus one for the evidence fold, alongside the
    /// gate debit.
    #[cfg(test)]
    pub(crate) fn bump_absorb_read_for_test(&self) {
        self.test_absorb_reads.set(self.test_absorb_reads.get() + 1);
    }

    /// Admit (`true`) or drop (`false`, `size_inference_off`)
    /// `--key-sizes` length evidence. The run setup poses the flag
    /// through this; on-mode is the default. Even without trailers
    /// off-mode must read `size_inference_off`, never absent
    /// evidence, so the default never substitutes for the wiring.
    pub(crate) fn set_key_sizes(&mut self, key_sizes: bool) {
        self.key_sizes = key_sizes;
    }

    /// Latch the sizes-unavailable mode: the flag was on but the
    /// sizes lane failed to start, so lengths drop unclassified
    /// with `key_sizes_unavailable`, never the needs-flag reason.
    /// Stops admission like off-mode (no trailers can arrive).
    pub(crate) fn set_key_sizes_unavailable(&mut self) {
        self.key_sizes = false;
        self.key_sizes_unavailable = true;
    }

    /// Whether this reducer admits length evidence (wiring pin only).
    #[cfg(test)]
    pub(crate) fn key_sizes_enabled(&self) -> bool {
        self.key_sizes
    }

    /// Whether the sizes lane failed to start (wiring pin only).
    #[cfg(test)]
    pub(crate) fn key_sizes_unavailable(&self) -> bool {
        self.key_sizes_unavailable
    }

    /// The dropped-length size input: the unavailable reason when
    /// the sizes lane failed to start, else the needs-flag reason.
    pub(super) fn off_input(&self) -> SizeInput {
        if self.key_sizes_unavailable {
            SizeInput::SizesUnavailable
        } else {
            SizeInput::Off
        }
    }

    /// Retained per-bucket inferred keys, for the projection.
    pub(crate) fn inferred_map(&self) -> &BTreeMap<AggKey, RowInference> {
        &self.inferred
    }

    /// Whether a proved bucket's frozen evidence established a key
    /// type at use, for the projection.
    pub(crate) fn type_established_at_use(&self, bucket: &AggKey) -> bool {
        self.type_established.contains(bucket)
    }

    /// Retained key-use evidence counters, for gap publication.
    pub(crate) fn key_use_evidence(&self) -> &KeyUseEvidence {
        &self.evidence
    }

    pub(crate) fn aggregates(&self) -> &BTreeMap<AggKey, AggCounters> {
        &self.aggregates
    }

    pub(crate) fn unknown_counters(&self) -> &[UnknownCounters; UNKNOWN_BUCKETS] {
        &self.unknown
    }

    /// Fixed unknown summaries ever live, by bucket index (N9): the
    /// projection emits these even at all zeros (zero-active
    /// replacements for rows the cumulative consumer already saw).
    pub(crate) fn unknown_ever_live(&self) -> &[bool; UNKNOWN_BUCKETS] {
        &self.unknown_ever_live
    }

    /// Mark one fixed unknown summary ever-live and add a terminal
    /// outcome (N9), keeping its by-number mechanism attribution
    /// (`None` keeps no entry). Detail past
    /// [`MAX_UNKNOWN_MECHANISMS_PER_BUCKET`] refuses into
    /// [`KeyUseEvidence::unknown_mechanism_refused`] while the row
    /// counters stay exact. Allocation-free.
    pub(super) fn unknown_add(
        &mut self,
        index: usize,
        outcome: OperationOutcome,
        mechanism: Option<u64>,
    ) {
        self.unknown_ever_live[index] = true;
        self.unknown[index].add(outcome);
        let Some(id) = mechanism else {
            return;
        };
        if !self.unknown[index].keep_mechanism(id) {
            self.evidence.unknown_mechanism_refused =
                self.evidence.unknown_mechanism_refused.saturating_add(1);
        }
    }

    /// Mark one fixed unknown summary ever-live and count live
    /// activity (N9).
    pub(super) fn unknown_activate(&mut self, index: usize) {
        self.unknown_ever_live[index] = true;
        self.unknown[index].active = self.unknown[index].active.saturating_add(1);
    }

    /// Merge one preserved unknown-summary row: fixed counters add
    /// (never refuse, never re-partition), ever-live ORs (N9), and
    /// by-number detail pairs add under the same per-bucket cap
    /// (overflow terminals join the refusal count). Shared by the
    /// synchronous absorb and the resumable budgeted absorb so the
    /// two cannot drift.
    pub(super) fn absorb_bucket(&mut self, index: usize, add: &UnknownCounters, add_live: bool) {
        debug_assert_eq!(add.active, 0, "preservation closes every open");
        let slot = &mut self.unknown[index];
        slot.completed = slot.completed.saturating_add(add.completed);
        slot.failed = slot.failed.saturating_add(add.failed);
        slot.cancelled = slot.cancelled.saturating_add(add.cancelled);
        slot.unknown = slot.unknown.saturating_add(add.unknown);
        slot.active = slot.active.saturating_add(add.active);
        let len = usize::from(add.mech_len);
        for (id, terminals) in add.mechs[..len].iter() {
            if !slot.merge_mechanism(*id, *terminals) {
                self.evidence.unknown_mechanism_refused = self
                    .evidence
                    .unknown_mechanism_refused
                    .saturating_add(*terminals);
            }
        }
        self.unknown_ever_live[index] |= add_live;
    }

    /// Fold preserved evidence counts. Shared by the synchronous
    /// absorb and the resumable budgeted absorb so the two cannot
    /// drift.
    pub(super) fn absorb_evidence_counts(&mut self, theirs: &KeyUseEvidence) {
        let mine = &mut self.evidence;
        mine.unknown_key_rows = mine
            .unknown_key_rows
            .saturating_add(theirs.unknown_key_rows);
        mine.orphan_ends = mine.orphan_ends.saturating_add(theirs.orphan_ends);
        mine.unclassified_roles = mine
            .unclassified_roles
            .saturating_add(theirs.unclassified_roles);
        mine.partial |= theirs.partial;
        mine.rows_refused = mine.rows_refused.saturating_add(theirs.rows_refused);
        mine.refused_terminals = mine
            .refused_terminals
            .saturating_add(theirs.refused_terminals);
        mine.dropped_receipts = mine
            .dropped_receipts
            .saturating_add(theirs.dropped_receipts);
        mine.join_lost = mine.join_lost.saturating_add(theirs.join_lost);
        mine.duplicate_starts = mine
            .duplicate_starts
            .saturating_add(theirs.duplicate_starts);
        mine.unknown_mechanism_refused = mine
            .unknown_mechanism_refused
            .saturating_add(theirs.unknown_mechanism_refused);
    }

    /// Merge a fully-closed preservation reducer's unknown summaries
    /// and evidence (bulk-disposal preservation): fixed unknown
    /// counters add (never refuse, never re-partition), ever-live
    /// ORs (N9), by-number detail pairs add under the same
    /// per-bucket cap (overflow terminals join the refusal count),
    /// evidence counts add. The preserved reducer holds no opens,
    /// refused opens, proved aggregates (receipt-less by
    /// construction) or pended releases — anything left would be a
    /// pairing leak across the loss boundary.
    pub(crate) fn absorb_preserved(&mut self, other: KeyUseReducer) {
        debug_assert!(other.open.is_empty() && other.refused.is_empty());
        debug_assert!(other.aggregates.is_empty());
        debug_assert!(other.pending_shared_releases.is_empty());
        for (index, add) in other.unknown.iter().enumerate() {
            self.absorb_bucket(index, add, other.unknown_ever_live[index]);
        }
        self.absorb_evidence_counts(&other.evidence);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn open(&self) -> &BTreeMap<(RegistryInstanceId, OperationId), OpenKeyUse> {
        &self.open
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refused_opens(
        &self,
    ) -> &BTreeMap<(RegistryInstanceId, OperationId), RefusedOpen> {
        &self.refused
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn evidence(&self) -> KeyUseEvidence {
        self.evidence
    }

    /// Return ended associations' shared charges at ledger contact,
    /// including publications which emit no operation effects.
    pub(crate) fn flush_pending_shared_releases(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        for ticket in self.pending_shared_releases.drain(..) {
            ledger.release_keyassoc(ticket);
        }
    }

    /// Observe one operation effect from one instance: reserve
    /// aggregate buckets on start (refuse at N+1, never evict),
    /// close into the reserved buckets on end, complete atomically
    /// on direct. Terminals move within reserved buckets and fixed
    /// summaries and allocate nothing (unknown-mechanism detail is
    /// inline).
    #[cfg_attr(not(test), allow(dead_code))] // Staged aggregation path: exercised by the key-operation tests; no production feed wires it yet.
    pub(crate) fn observe_effect(
        &mut self,
        instance: RegistryInstanceId,
        effect: &OperationEffect,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        self.observe_effect_from_stage(instance, effect, shared, fallback, None);
    }
}
