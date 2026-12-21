//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_edge.rs

use super::*;

impl EdgeSemantics {
    /// Start the resumable budgeted admission for one staged PENDING
    /// head's facts. The caller drives
    /// [`Self::poll_pending_admission_step`] with the shared
    /// [`LeafBudget`] until it completes, then pops the head WITHOUT a
    /// second observe (the cursor already queued it; a second observe
    /// would double-queue).
    pub(crate) fn start_pending_admission(&self, call: SemanticCall) -> PendingAdmissionCursor {
        let _ = self.last_seen_ns;
        PendingAdmissionCursor {
            call,
            phase: PendingAdmissionPhase::Route,
            route: None,
            bits: Vec::new(),
            capture: Vec::new(),
            scan_pending_upto: None,
            scan_pending_left: 0,
            scan_detached_upto: None,
            scan_detached_left: 0,
            best: None,
            evicted: None,
            evict_done: 0,
            evict_end_pending: None,
        }
    }

    /// Drive one budgeted pending-admission step through the shared
    /// pre-debit gate. Returns whether the admission completed. On
    /// exhaustion yields WITHOUT advancing past the refused leaf (no
    /// read past the credit). Eviction terminals emit through `sink`
    /// (the disposal tees them into its preserved key-use, queuing
    /// association releases for the same budget). Matches synchronous
    /// queueing + oldest eviction exactly.
    pub(crate) fn poll_pending_admission_step<S: OperationSink>(
        &mut self,
        cursor: &mut PendingAdmissionCursor,
        sink: &mut S,
        budget: &mut LeafBudget,
    ) -> bool {
        loop {
            match cursor.phase {
                PendingAdmissionPhase::Route => {
                    if cursor.route.is_none() {
                        if !budget.try_charge() {
                            return false;
                        }
                        #[cfg(test)]
                        self.bump_edge_read_for_test();
                        cursor.route = Some(self.route_pending(&cursor.call));
                    }
                    match cursor.route.expect("route retained") {
                        PendingRoute::Unroutable => {
                            self.orphans = self.orphans.saturating_add(1);
                            cursor.phase = PendingAdmissionPhase::Done;
                        }
                        PendingRoute::Duplicate => {
                            self.evidence.async_duplicates =
                                self.evidence.async_duplicates.saturating_add(1);
                            self.orphans = self.orphans.saturating_add(1);
                            cursor.phase = PendingAdmissionPhase::Done;
                        }
                        PendingRoute::Fresh { descriptor, .. } => {
                            cursor.bits = crate::semantics::operation_bits(descriptor.operations)
                                .map(|(bit, _)| bit)
                                .collect();
                            cursor.phase = PendingAdmissionPhase::Capture;
                        }
                    }
                    continue;
                }
                PendingAdmissionPhase::Capture => {
                    if cursor.capture.len() >= cursor.bits.len() {
                        cursor.phase = PendingAdmissionPhase::Insert;
                        continue;
                    }
                    if !budget.try_charge() {
                        return false;
                    }
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    let bit = cursor.bits[cursor.capture.len()];
                    let session = cursor.call.session;
                    let generation = self
                        .active
                        .get(&(session, bit))
                        .map(|machine| machine.generation);
                    cursor.capture.push((bit, generation));
                    if budget.remaining() == 0 {
                        return false;
                    }
                }
                PendingAdmissionPhase::Insert => {
                    let PendingRoute::Fresh {
                        function, charge, ..
                    } = cursor.route.expect("fresh admission inserts")
                    else {
                        debug_assert!(false, "only fresh admissions insert");
                        return false;
                    };
                    if !budget.try_charge() {
                        return false;
                    }
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    self.sequence = self.sequence.wrapping_add(1);
                    let sequence = self.sequence;
                    let resource = self.take_resource_charge(charge);
                    let origin = CallOrigin {
                        bits: std::mem::take(&mut cursor.capture),
                    };
                    self.pending.insert(
                        (cursor.call.session, function),
                        PendingCall {
                            call: cursor.call.clone(),
                            origin,
                            origin_pos: None,
                            sequence,
                            resource,
                        },
                    );
                    cursor.scan_pending_left = self.pending.len();
                    cursor.scan_detached_left = self.detached.len();
                    cursor.phase = PendingAdmissionPhase::EvictScan;
                    continue;
                }
                PendingAdmissionPhase::EvictScan => {
                    if self.pending.len() + self.detached.len() <= MAX_EDGE_PENDING {
                        cursor.phase = PendingAdmissionPhase::Done;
                        continue;
                    }
                    if cursor.scan_pending_left > 0 {
                        if !budget.try_charge() {
                            return false;
                        }
                        #[cfg(test)]
                        self.bump_edge_read_for_test();
                        let (key, sequence) = self
                            .scan_next_pending(cursor.scan_pending_upto)
                            .expect("admission scan retained its record");
                        cursor.scan_pending_upto = Some(key);
                        cursor.scan_pending_left -= 1;
                        let better = cursor.best.is_none_or(|best| sequence < best.sequence());
                        if better {
                            cursor.best = Some(PendingAdmissionBest::Pending { key, sequence });
                        }
                        if budget.remaining() == 0 {
                            return false;
                        }
                        continue;
                    }
                    if cursor.scan_detached_left > 0 {
                        if !budget.try_charge() {
                            return false;
                        }
                        #[cfg(test)]
                        self.bump_edge_read_for_test();
                        let (key, sequence) = self
                            .scan_next_detached(cursor.scan_detached_upto)
                            .expect("admission scan retained its record");
                        cursor.scan_detached_upto = Some(key);
                        cursor.scan_detached_left -= 1;
                        // Strictly less keeps pending-wins-ties (matches
                        // the synchronous comparison).
                        let better = cursor.best.is_none_or(|best| sequence < best.sequence());
                        if better {
                            cursor.best = Some(PendingAdmissionBest::Detached { key, sequence });
                        }
                        if budget.remaining() == 0 {
                            return false;
                        }
                        continue;
                    }
                    let best = cursor.best.expect("an over-bound scan finds a record");
                    if !budget.try_charge() {
                        return false;
                    }
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    let (session, call, origin, resource) = match best {
                        PendingAdmissionBest::Pending { key, .. } => {
                            let record =
                                self.pending.remove(&key).expect("scan retained its record");
                            (key.0, record.call, record.origin, record.resource)
                        }
                        PendingAdmissionBest::Detached { key, .. } => {
                            let id = self
                                .detached
                                .remove(&key)
                                .expect("scan retained its record");
                            (id.call.session, id.call, id.origin, id.resource)
                        }
                    };
                    let effect_origin = if S::WANTS_EFFECTS {
                        EffectOrigin::from(&call)
                    } else {
                        EffectOrigin::placeholder()
                    };
                    drop(call);
                    cursor.evicted = Some(EvictedRecord {
                        session,
                        origin,
                        effect_origin,
                        resource,
                    });
                    cursor.evict_done = 0;
                    cursor.phase = PendingAdmissionPhase::EvictEnd;
                    continue;
                }
                PendingAdmissionPhase::EvictEnd => {
                    let total = cursor
                        .evicted
                        .as_ref()
                        .map_or(0, |evicted| evicted.origin.bits.len());
                    if cursor.evict_done >= total {
                        if let Some(evicted) = cursor.evicted.take() {
                            self.evidence.async_evictions =
                                self.evidence.async_evictions.saturating_add(1);
                            drop(evicted.origin);
                            drop(evicted.resource);
                        }
                        cursor.evict_end_pending = None;
                        cursor.phase = PendingAdmissionPhase::Done;
                        continue;
                    }
                    if let Some((session, bit)) = cursor.evict_end_pending {
                        if !budget.try_charge_n(2) {
                            return false;
                        }
                        #[cfg(test)]
                        {
                            self.bump_edge_read_for_test();
                            self.bump_edge_read_for_test();
                        }
                        let evicted = cursor.evicted.as_ref().expect("evicted retained");
                        let end_origin = evicted.effect_origin.clone();
                        self.end_machine(
                            session,
                            bit,
                            Self::category_name(bit),
                            EndState::Unknown,
                            &end_origin,
                            &CompletionEvidence::NONE,
                            sink,
                        );
                        cursor.evict_end_pending = None;
                        cursor.evict_done += 1;
                        if budget.remaining() == 0 {
                            return false;
                        }
                        continue;
                    }
                    if !budget.try_charge() {
                        return false;
                    }
                    #[cfg(test)]
                    self.bump_edge_read_for_test();
                    let evicted = cursor.evicted.as_ref().expect("evicted retained");
                    let (session, bound) =
                        (evicted.session, evicted.origin.bits[cursor.evict_done]);
                    let (bit, generation) = bound;
                    let live_matches = generation.is_some()
                        && self
                            .active
                            .get(&(session, bit))
                            .map(|machine| machine.generation)
                            == generation;
                    if !live_matches {
                        cursor.evict_done += 1;
                        if budget.remaining() == 0 {
                            return false;
                        }
                        continue;
                    }
                    cursor.evict_end_pending = Some((session, bit));
                    if !budget.try_charge_n(2) {
                        return false;
                    }
                    #[cfg(test)]
                    {
                        self.bump_edge_read_for_test();
                        self.bump_edge_read_for_test();
                    }
                    let evicted = cursor.evicted.as_ref().expect("evicted retained");
                    let end_origin = evicted.effect_origin.clone();
                    self.end_machine(
                        session,
                        bit,
                        Self::category_name(bit),
                        EndState::Unknown,
                        &end_origin,
                        &CompletionEvidence::NONE,
                        sink,
                    );
                    cursor.evict_end_pending = None;
                    cursor.evict_done += 1;
                    if budget.remaining() == 0 {
                        return false;
                    }
                }
                PendingAdmissionPhase::Done => {
                    return true;
                }
            }
        }
    }

    /// Next pending record for the oldest scan: key + sequence in
    /// BTree key order (one charged read at the call site).
    pub(super) fn scan_next_pending(&self, upto: Option<(u64, u32)>) -> Option<((u64, u32), u64)> {
        use std::ops::Bound::{Excluded, Unbounded};
        match upto {
            None => self
                .pending
                .iter()
                .next()
                .map(|(key, record)| (*key, record.sequence)),
            Some(done) => self
                .pending
                .range((Excluded(done), Unbounded))
                .next()
                .map(|(key, record)| (*key, record.sequence)),
        }
    }

    /// Next detached record for the oldest scan: key + sequence in
    /// BTree key order (one charged read at the call site).
    pub(super) fn scan_next_detached(
        &self,
        upto: Option<(u64, u32, crate::semantics_objects::AsyncValue)>,
    ) -> Option<((u64, u32, crate::semantics_objects::AsyncValue), u64)> {
        use std::ops::Bound::{Excluded, Unbounded};
        match upto {
            None => self
                .detached
                .iter()
                .next()
                .map(|(key, id)| (*key, id.sequence)),
            Some(done) => self
                .detached
                .range((Excluded(done), Unbounded))
                .next()
                .map(|(key, id)| (*key, id.sequence)),
        }
    }

    /// Same-file double-load detection (F7b/F7c): live operations end
    /// unknown (shared with loss — "right now" is unattributable),
    /// and the detection latch forces the label unknown from this
    /// moment on. Historical claims (mechanism rows, counters) stand
    /// — detection voids attribution, not the observed past — and
    /// the registry voids every later call at the gate.
    pub(crate) fn mark_double_load(&mut self) {
        self.invalidate();
        self.double_load_detected = true;
    }

    /// A later mapping note shows one load again: the latch clears
    /// and labeling returns to claims-or-memory. Downgrade memories
    /// (including past unattributable calls) stand as history.
    pub(crate) fn clear_double_load(&mut self) {
        self.double_load_detected = false;
    }
}
