//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

impl JournalAdapter {
    /// End Joint after a linked stream broke while ingesting (keyrows
    /// C1): preserve staged unbounded abandonments first (they refuse
    /// their incarnations permanently), then fence the consumed
    /// history on every domain, invalidate the stream, and drop staged
    /// custody — refusing no key. Later seals re-prove above the
    /// recorded fence; nothing re-covers fenced history. The
    /// all-domain scope is kept: what is left after the break is a
    /// missing stream position, which is stream-wide. Test-only
    /// synchronous form: production drives the sliced stream
    /// recovery through the machine budget and yields.
    #[cfg(test)]
    pub(crate) fn void_ingest_break_inner(
        &mut self,
        model: &mut ObjectSemantics,
        gap: JournalGap,
    ) -> SealFailure {
        let failure = self.void_ingest_break_start(model, gap);
        while !self.void_ingest_break_poll(64).0 {}
        failure
    }

    /// Start the ingest-break void: fence and invalidate at once, start
    /// the staged sweep resumably. The caller drives
    /// `void_ingest_break_poll` until it completes before collecting.
    /// The returned failure is fenced but not yet published.
    pub(crate) fn void_ingest_break_start(
        &mut self,
        model: &mut ObjectSemantics,
        gap: JournalGap,
    ) -> SealFailure {
        let upper = self.stream.consumed_through;
        let mut effects = self.preserve_abandonment_refusals(model, upper);
        effects
            .effects
            .extend(self.fence_void(model, upper).effects);
        self.stream.invalidated = true;
        self.void_staged_start();
        // Bind future births at void time, like reject_audit: births
        // naming a cut below the void refuse even when their key did
        // not exist at the void, without waiting for the re-sync.
        let fenced = (*self.stream.voided_through).max(upper);
        *self.stream.voided_through.edit() = fenced;
        SealFailure {
            take_failed: None,
            scope: self.affected_failure_scope(),
            gap,
            effects,
            h3_voided: None,
            fence: Some(upper),
        }
    }

    /// Drive the ingest-break void's reservation sweep for at most
    /// `units` leaf units. Returns whether the sweep completed and the
    /// units spent.
    pub(crate) fn void_ingest_break_poll(&mut self, units: usize) -> (bool, usize) {
        self.void_staged_poll(units)
    }

    /// Whether any live key outside the stuck set claims this staged
    /// shape: such entries belong (at least in part) to a healthy
    /// session and a scoped wipe must keep them.
    pub(in crate::semantics_objects::journal) fn has_healthy_claimant(
        &self,
        shape: &StagedShape,
        stuck: &[JournalDomainKey],
    ) -> bool {
        self.claimants_naming(shape)
            .is_some_and(|claimants| claimants.keys().any(|key| !stuck.contains(key)))
    }

    pub(in crate::semantics_objects::journal) fn has_s1only_subjects(&self) -> bool {
        !self.staged.s1only_open.is_empty()
    }

    /// Remove one open entry, keeping the S1-only subject index exact.
    pub(in crate::semantics_objects::journal) fn take_open(
        &mut self,
        native: JournalNativeKey,
    ) -> Option<OpenEntry> {
        let removed = self.staged.open.remove(&native)?;
        if removed.s1only_subject.is_some() {
            self.staged.s1only_open.remove(&native);
        }
        Some(removed)
    }

    /// Drop every open entry (a bulk free) and the S1-only subject index.
    pub(in crate::semantics_objects::journal) fn clear_open(&mut self) {
        self.staged.open.clear();
        self.staged.s1only_open.clear();
    }

    /// Whether every queued claim on this identity reports a return that
    /// leaves no lifecycle effect for `function` (the claim half of
    /// [`Self::abandonment_disposes_here`]).
    pub(in crate::semantics_objects::journal) fn queued_returns_neutral(
        &self,
        identity: &CallIdentity,
        function: u32,
    ) -> bool {
        self.claim_store
            .claims
            .get(identity)
            .is_none_or(|claimants| {
                claimants
                    .values()
                    .flat_map(|claims| claims.iter())
                    .all(|claim| {
                        super::super::state::return_leaves_no_lifecycle_effect(function, claim.rv)
                    })
            })
    }

    /// One owed taint-overflow step (paid by the caller): mark the next
    /// key of the image past the adapter cursor, or close that image when
    /// its key list is exhausted. A cursor past every pending image wraps
    /// (no read). Marks are idempotent and the refusal already published
    /// at enqueue, so yielding between steps never double-applies.
    pub(in crate::semantics_objects::journal) fn taint_overflow_step(&mut self, _paid: Paid) {
        loop {
            if self.taint.taint_overflow_pending.is_empty() {
                self.taint.taint_overflow_after = None;
                return;
            }
            let Some((image, at)) = next_after(
                &self.taint.taint_overflow_pending,
                self.taint.taint_overflow_after,
            )
            .map(|(image, at)| (image, *at)) else {
                self.taint.taint_overflow_after = None;
                continue;
            };
            let key = self
                .domains
                .image_keys
                .get(&image)
                .and_then(|listed| listed.get(at))
                .copied();
            let Some(key) = key else {
                self.taint.taint_overflow_pending.remove(&image);
                self.taint.taint_overflow_after = Some(image);
                if self.taint.taint_overflow_pending.is_empty() {
                    self.taint.taint_overflow_after = None;
                }
                return;
            };
            let lived = self.key_is_live(key);
            if let Some(state) = self.domains.keys.edit().get_mut(&key) {
                state.tainted = true;
                self.note_tainted_mark(key);
            }
            self.claim_store.claims_prune_dirty |= lived;
            self.taint.taint_overflow_pending.insert(image, at + 1);
            return;
        }
    }

    /// Dispose one exact S1-only original: its own claim (when the paid
    /// decision could check it) leaves the store, its key records the
    /// original refusal, and its custody refunds.
    pub(in crate::semantics_objects::journal) fn dispose_s1only_original(
        &mut self,
        native: JournalNativeKey,
        with_claim: bool,
    ) {
        let Some(entry) = self.take_open(native) else {
            return;
        };
        let key = entry.s1only_subject.expect("selected original subject");
        if with_claim && let Some(Some(original)) = self.s1only_original_claim(&entry, key) {
            let claim = self
                .consume_claim(&identity_of_begin(&entry.begin), key)
                .expect("retained original own claim");
            assert_eq!(claim.admission, original.admission);
            assert_eq!(claim.return_ns, original.return_ns);
        }
        if let Some(state) = self.domains.keys.edit().get_mut(&key) {
            state.s1only_original_refused = true;
        }
        self.ledger.release_h8open(entry.begin_ordinal);
    }

    #[cfg(test)]
    pub(crate) fn restrict_thread_floors_for_test(&mut self, limit: usize) {
        assert!(
            self.thread_order.floors.is_empty()
                && self.thread_order.physical_return_floors.is_empty()
        );
        assert!(limit <= self.limits.thread_floors);
        self.limits.thread_floors = limit;
    }

    #[cfg(test)]
    pub(crate) fn proof_refused_for_test(&self, proof: JournalDomainProof) -> bool {
        self.domains
            .keys
            .get(&proof.key)
            .is_some_and(|state| state.era == proof.era && state.refused)
    }

    /// A disposed/no-admission collection cannot convert an earlier terminal
    /// or release its claim. Real incomplete STARTs may await future END input;
    /// COMPLETE/ABANDON/ordinary-return and marked subjects require their
    /// original ingested or explicit loss consumer instead.
    pub(in crate::semantics_objects::journal) fn disposed_has_only_future_input(
        &self,
        frontier: ConsumptionOrdinal,
    ) -> bool {
        !self.has_s1only_subjects()
            && self.claim_store.claim_counts == 0
            && !self
                .staged
                .refused
                .iter()
                .any(|entry| entry.cut <= frontier.0)
            && self.staged.open.values().all(|entry| {
                entry.begin_ordinal <= frontier.0
                    && entry.raw_resource.as_ref().is_some_and(|resource| {
                        self.ledger.matches_unconverted_original(
                            entry.begin_ordinal,
                            resource,
                            None,
                        )
                    })
                    && entry.converted_ticket.is_none()
                    && entry.call_key.is_none()
                    && !entry.end_converted
                    && entry.end.is_none()
                    && entry.abandon.is_none()
                    && entry.corroborated_return.is_none()
            })
    }

    /// Read every marked physical owner before reserving/taking H3 or
    /// changing the model. A marker never excuses an incomplete, converted,
    /// foreign or colliding original; only its exact own claim may remain.
    pub(in crate::semantics_objects::journal) fn s1only_subjects_are_owned(
        &self,
        frontier: ConsumptionOrdinal,
    ) -> bool {
        self.s1only_subject_mismatch_detail(frontier).is_none()
    }

    /// First failing audit conjunct for a marked S1-only subject, if
    /// any: the same checks as [`Self::s1only_subjects_are_owned`], in
    /// the same order, naming the disagreement instead of refusing
    /// silently. The mark read a subset of these (no frontier bounds,
    /// the admitted reservation instead of the entry's, fingerprint
    /// shape instead of event shape), so the label tells the next
    /// soak which side's premise broke. Diagnostic only: a re-read
    /// of live state, never authority.
    pub(crate) fn s1only_subject_mismatch_detail(
        &self,
        frontier: ConsumptionOrdinal,
    ) -> Option<&'static str> {
        self.staged.open.values().find_map(|entry| {
            let key = entry.s1only_subject?;
            let (Some(end), Some(origin), Some(resource)) =
                (entry.end, entry.collected_origin, entry.raw_resource)
            else {
                return Some("end_origin_resource");
            };
            if entry.image != (key.cookie, key.exec) {
                return Some("image");
            }
            if origin.position() > frontier.0 {
                return Some("origin_frontier");
            }
            if end.ordinal > frontier.0 {
                return Some("end_frontier");
            }
            if !end_agrees_with_begin(&entry.begin, &end.end) {
                return Some("end_begin");
            }
            if !event_names_shape(&shape_of_entry(entry), &end.end.payload_base().event) {
                return Some("event_shape");
            }
            if entry.call_key.is_some() {
                return Some("call_key");
            }
            if entry.converted_ticket.is_some() {
                return Some("converted_ticket");
            }
            if entry.converted_for.is_some() {
                return Some("converted_for");
            }
            if entry.end_converted {
                return Some("end_converted");
            }
            if entry.abandon.is_some() {
                return Some("abandon");
            }
            if entry.corroborated_return.is_some() {
                return Some("corroborated_return");
            }
            if self.s1only_original_claim(entry, key).is_none() {
                return Some("claim");
            }
            if !self
                .ledger
                .matches_unconverted_original(entry.begin_ordinal, &resource, None)
            {
                return Some("ledger");
            }
            None
        })
    }

    /// One bulk original negative. A retained exact key has a durable refusal
    /// tombstone; an unbound subject still taints its image conservatively.
    /// Freeze the complete retained domain union before state/model changes.
    /// Claimed sibling rows remain H8-owned for bounded fallback; only the
    /// exact S1Only originals (with at most their own claim) are disposed here.
    pub(in crate::semantics_objects::journal) fn refuse_s1only_subjects(
        &mut self,
        model: &mut ObjectSemantics,
    ) -> Option<(SealFailure, Option<u64>)> {
        if !self.has_s1only_subjects() {
            return None;
        }
        // Audit preflight paid for at most keys.len() domains: the cursor
        // collects the union by sorted unique insertion, then refuses it,
        // then disposes the exact originals, one row per unit.
        let ticket = self.issue_rejection(RecoveryMode::S1Only, true, None);
        let mut failure = SealFailure {
            take_failed: None,
            scope: SealFailure::deferred_scope(),
            gap: JournalGap::DomainTainted,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
        };
        let pending = (!self.settle_inline(model, ticket, &mut failure)).then_some(ticket);
        Some((failure, pending))
    }

    /// Attribute one staged fingerprint under a sealing key. Every
    /// staged call converts only under its key's admission claim —
    /// including under a sole live key, which does not prove a sole
    /// provider instance. A sole live claim converts here, a sibling's
    /// claim (or solely dead claims) skips, and no claim — or a live
    /// collision — waits.
    pub(in crate::semantics_objects::journal) fn attribute_call(
        &self,
        key: JournalDomainKey,
        shape: &StagedShape,
        live: &[JournalDomainKey],
    ) -> CallAttribution {
        self.attribute_call_by(key, shape, |claimant| live.contains(claimant))
    }

    /// [`Self::attribute_call`] with the liveness test supplied (an
    /// indexed lookup in a frozen sorted live set, for the doom cursor).
    pub(in crate::semantics_objects::journal) fn attribute_call_by(
        &self,
        key: JournalDomainKey,
        shape: &StagedShape,
        is_live: impl Fn(&JournalDomainKey) -> bool,
    ) -> CallAttribution {
        let mut mine = false;
        let mut sibling = false;
        let mut dead = false;
        if let Some(claimants) = self.claimants_naming(shape) {
            for (claimant, ordinals) in claimants {
                if ordinals.is_empty() {
                    continue;
                }
                if *claimant == key {
                    mine = true;
                } else if is_live(claimant) {
                    sibling = true;
                } else {
                    dead = true;
                }
            }
        }
        match (mine, sibling, dead) {
            (true, false, _) => CallAttribution::Mine,
            (false, true, _) | (false, false, true) => CallAttribution::Sibling,
            _ => CallAttribution::Unclaimed,
        }
    }

    /// The claimants that may attribute one staged entry: its identity's
    /// claims, only when every claim there names the entry (the
    /// producer's rewrite rules against the BEGIN, exact against a staged
    /// END). A claim on the same entry-time identity that reports a return
    /// this entry cannot have made is a different call: no claimant
    /// attributes, so the entry stays Unclaimed and the seal ends
    /// `ClaimUnmatched` (a second claim on the identity would taint); it
    /// holds only while no claim sits on the identity.
    pub(in crate::semantics_objects::journal) fn claimants_naming(
        &self,
        shape: &StagedShape,
    ) -> Option<&BTreeMap<JournalDomainKey, VecDeque<AdmittedJournalClaim>>> {
        let claimants = self.claim_store.claims.get(&shape.identity)?;
        claimants
            .values()
            .flatten()
            .all(|claim| claim_names_shape(shape, claim))
            .then_some(claimants)
    }

    /// Whether any live-or-dead claim, naming the entry or not, sits on
    /// one entry-time identity: the conservative test for "unclaimed".
    pub(in crate::semantics_objects::journal) fn identity_claimed(
        &self,
        identity: &CallIdentity,
    ) -> bool {
        self.claim_store
            .claims
            .get(identity)
            .is_some_and(|claimants| claimants.values().any(|claims| !claims.is_empty()))
    }
}
