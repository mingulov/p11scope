//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/births.rs

use super::*;

impl JournalAdapter {
    /// Read the actual physical original independently of claim disposition.
    /// No scalar position, resource ID or equal-shaped sibling substitutes.
    pub(in crate::semantics_objects::journal) fn retained_admission_entry(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Option<&OpenEntry> {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return None;
        };
        let entry = self.staged.open.get(&resource.invocation())?;
        let end = entry.end?;
        (origin.position() == admitted.h0_ordinal()
            && entry.collected_origin == Some(origin)
            && entry.image == fingerprint.image
            && fingerprint_names_shape(
                &shape_of_entry(entry),
                &fingerprint,
                admitted.s1_facts().rv,
            )
            && end_agrees_with_begin(&entry.begin, &end.end)
            && admitted.journal_return_ns() == Some(end.end.payload_base().event.ts_ns)
            && fingerprint_matches_event(&fingerprint, &end.end.payload_base().event)
            && entry.converted_ticket.is_none()
            && entry.converted_for.is_none()
            && entry.call_key.is_none()
            && !entry.end_converted
            && entry.abandon.is_none()
            && entry.corroborated_return.is_none()
            && self
                .session
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers)))
        .then_some(entry)
    }

    /// The admission's open entry when it matches on everything except
    /// terminal completeness: BEGIN retained, END not yet ingested
    /// (algorithm-level late delivery), unconverted, unabandoned, and
    /// unclaimed. A corroborated ordinary return still counts: it makes
    /// the entry terminal-blocking rather than terminal-waiting, so it
    /// is the more urgent shape, never an excuse to ignore it. Unlike
    /// [`Self::retained_admission_entry`], the END-agreement checks are
    /// skipped (there is no END yet to agree with).
    pub(in crate::semantics_objects::journal) fn retained_admission_entry_pending_end(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Option<&OpenEntry> {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return None;
        };
        let entry = self.staged.open.get(&resource.invocation())?;
        if entry.end.is_some() {
            return None;
        }
        (origin.position() == admitted.h0_ordinal()
            && entry.collected_origin == Some(origin)
            && entry.image == fingerprint.image
            && fingerprint_names_shape(
                &shape_of_entry(entry),
                &fingerprint,
                admitted.s1_facts().rv,
            )
            && entry.converted_ticket.is_none()
            && entry.converted_for.is_none()
            && entry.call_key.is_none()
            && !entry.end_converted
            && entry.abandon.is_none()
            && self
                .session
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers)))
        .then_some(entry)
    }

    /// Whether a void recorded wiping this admission's exact retained H8
    /// original before its claim. The caller has already proved the
    /// admission does not match the current quantum and no retained
    /// original claims it; this reports only the exact wipe record. The
    /// H0 wire position stays in its own device domain: it is never
    /// compared with the journal consumption ordinal a fence records.
    /// Whether a void recorded wiping this admission's retained
    /// original: exact wipe evidence (the invocation left `open`
    /// under the latest void wipe), never mere absence, so
    /// not-yet-ingested admissions are unaffected.
    pub(crate) fn admission_voided(&self, admitted: &AdmittedInstanceCall) -> bool {
        self.claim_refusal_cause(admitted) == PlainS1Cause::Voided
    }

    /// Why an admission whose exact claim failed reduces as plain S1.
    /// The classification is exact about what it can observe:
    ///
    /// - `Voided`: the latest `void_staged` wiped this exact
    ///   invocation (recorded before the table cleared);
    /// - `Unretained`: the invocation is gone with no recorded
    ///   void wipe (image-taint pruning, claim-time ambiguity or the
    ///   stop path), so the reason stays cause-neutral;
    /// - `Unclaimable`: the invocation is still retained, or
    ///   the admission cannot name a consistent original (a replay, a
    ///   duplicate, a tainted present row, a foreign origin or a
    ///   resource origin whose producers do not match this adapter).
    ///
    /// The decision never depends on an unrelated earlier void: only
    /// the wipe record names a void, and that record is replaced at
    /// every void rather than accumulated.
    pub(crate) fn claim_refusal_cause(&self, admitted: &AdmittedInstanceCall) -> PlainS1Cause {
        let (Some(origin), Some(resource)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
        ) else {
            return PlainS1Cause::Unclaimable;
        };
        if origin.position() != admitted.h0_ordinal()
            || !self
                .session
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers))
        {
            return PlainS1Cause::Unclaimable;
        }
        if self.staged.open.contains_key(&resource.invocation()) {
            return PlainS1Cause::Unclaimable;
        }
        if self.voids.void_wiped.contains_key(&resource.invocation()) {
            PlainS1Cause::Voided
        } else {
            PlainS1Cause::Unretained
        }
    }

    /// Dispose one unclaimed retained original whose observed admission
    /// can never certify it (the claim step routed that call to plain S1
    /// under the cause-neutral `Unclaimable` cause). The call's lost
    /// per-key detail is counted by the caller-registry gap at its S1
    /// reduction; dropping the staged original here keeps the key's next
    /// seal from finding an unmatched entry and ending per-key tracking
    /// for the whole image. Only the exact unclaimed H8 original of an
    /// effect-neutral call, a key use or `GetAttributes` whose own
    /// observed return is `Ok`, `Partial` or a plain `Failed` is removed:
    /// other functions and handle/session/pending/ambiguous returns could
    /// later name the disposed identity (a reused handle, an unknown
    /// created key or a stale session), so they keep the named
    /// fail-closed path. The admission and the removed entry must name
    /// the same function; a disagreement refuses disposal. A claim,
    /// conversion, refusal marker, S1Only subject, mismatched collected
    /// origin or ledger mismatch also refuses disposal. A terminal that
    /// arrives after the BEGIN was disposed is recorded as an
    /// expected-absent one, so it cannot taint a stream whose original
    /// this path deliberately released.
    pub(crate) fn dispose_unclaimable_original(&mut self, admitted: &AdmittedInstanceCall) -> bool {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return false;
        };
        if !self
            .session
            .resource_producers
            .as_ref()
            .is_some_and(|producers| resource.matches_producers(producers))
        {
            return false;
        }
        let native = resource.invocation();
        let Some(entry) = self.staged.open.get(&native) else {
            return false;
        };
        if entry.function != fingerprint.function || !disposes_unclaimable_original(entry.function)
        {
            return false;
        }
        if !super::super::state::return_leaves_no_lifecycle_effect(
            entry.function,
            admitted.s1_facts().rv,
        ) {
            return false;
        }
        let (_, image, _, _) = admitted.journal_binding();
        if entry.image != (image.task_cookie, image.exec_id)
            || entry.collected_origin != Some(origin)
        {
            return false;
        }
        if entry.converted_ticket.is_some()
            || entry.converted_for.is_some()
            || entry.end_converted
            || entry.call_key.is_some()
            || entry.s1only_subject.is_some()
            || entry.abandon.is_some()
        {
            return false;
        }
        if self.identity_claimed(&identity_of_begin(&entry.begin)) {
            return false;
        }
        if !self.ledger.matches_unconverted_original(
            entry.begin_ordinal,
            resource.reservation(),
            None,
        ) {
            return false;
        }
        let missing_terminal = entry.end.is_none();
        if missing_terminal {
            self.note_derived_absence(entry.image, native, entry.function);
        }
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Continued admission authority still requires an unclaimed original.
    /// Exact own-claim disposal below grants only a negative, never a claim.
    pub(in crate::semantics_objects::journal) fn matches_retained_admission(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> bool {
        let Some(entry) = self.retained_admission_entry(admitted) else {
            return false;
        };
        !self.identity_claimed(&identity_of_begin(&entry.begin))
            && self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
    }

    /// An absent claim or exactly this original's one claim. Two same-shaped
    /// physical rows, another key, a repeated claim or another return refuses.
    pub(in crate::semantics_objects::journal) fn s1only_original_claim(
        &self,
        entry: &OpenEntry,
        key: JournalDomainKey,
    ) -> Option<Option<AdmittedJournalClaim>> {
        let end = entry.end?;
        let origin = entry.collected_origin?;
        if entry.image != (key.cookie, key.exec)
            || self
                .session
                .resource_producers
                .as_ref()?
                .native_domain()
                .journal_tag()
                != key.domain_tag
        {
            return None;
        }
        let shape = shape_of_entry(entry);
        let mut originals = self
            .claim_store
            .claims
            .get(&shape.identity)
            .into_iter()
            .flat_map(|claimants| {
                claimants
                    .iter()
                    .flat_map(|(key, claims)| claims.iter().map(move |claim| (key, claim)))
            });
        let Some((claimant, claim)) = originals.next() else {
            return Some(None);
        };
        (originals.next().is_none()
            && *claimant == key
            && claim_names_shape(&shape, claim)
            && claim.admission == origin.position()
            && claim.return_ns == end.end.payload_base().event.ts_ns)
            .then_some(Some(*claim))
    }

    /// One strict READ-ONLY validator for mint and consumption. An unused
    /// or refused bookkeeping token must leave the original unmarked so its
    /// actual registry cursor can retry it without changing custody.
    pub(in crate::semantics_objects::journal) fn preflight_s1only_subject(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainKey, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        let (native, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: native.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        // Retained incarnations only: subjects mark onto the binding's
        // current key, never a hypothetical mint.
        let key = self.binding_scoped_key(base);
        let entry = self
            .retained_admission_entry(admitted)
            .ok_or(RawQuantumRefusal::Admission)?;
        if self.s1only_original_claim(entry, key).is_none()
            || !self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
        {
            return Err(RawQuantumRefusal::Admission);
        }
        if entry.s1only_subject.is_some() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        Ok(key)
    }

    /// Commit the marker only after the exact immutable cursor input has
    /// consumed its token, while the adapter is still exclusively borrowed.
    /// No image taint, model transition or membership release occurs here.
    pub(in crate::semantics_objects::journal) fn retain_s1only_subject(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<(), joint_driver::RawQuantumRefusal> {
        let key = self.preflight_s1only_subject(admitted)?;
        let resource = admitted
            .joint_resource_origin()
            .expect("checked original END");
        let mut entry = self
            .staged
            .open
            .get_mut(&resource.invocation())
            .expect("checked physical original");
        entry.s1only_subject = Some(key);
        self.staged.s1only_open.insert(resource.invocation());
        Ok(())
    }

    /// Always-negative PRESENT state for one constructor-bound decoded
    /// original whose operation has completely left the resource table.
    /// Nothing here proves that ingest refused it, clears held custody, or
    /// permits a seal. The exact immutable admission/RV remains borrowed by
    /// the caller until the same registry stage-cursor original consumes it.
    pub(in crate::semantics_objects::journal) fn released_tainted_s1_original(
        &self,
        admitted: &AdmittedInstanceCall,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        let (native, image, _, _) = admitted.journal_binding();
        let (Some(origin), Some(resource), Some(fingerprint), Some(return_ns)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
            admitted.journal_return_ns(),
        ) else {
            return false;
        };
        if native != producers.native_domain()
            || !resource.matches_producers(producers)
            || origin.position() != admitted.h0_ordinal()
            || fingerprint.image != (image.task_cookie, image.exec_id)
            || fingerprint.pid_tgid as u32 == 0
            || fingerprint.pid_tgid >> 32 == 0
            || fingerprint.entry_ns >= return_ns
            || return_ns != admitted.s1_facts().ts_ns
            || endpoint_class(fingerprint.function) != Some(EndpointClass::ModeledAffecting)
            || !self.is_tainted(fingerprint.image)
            || !self.ledger.original_is_released(resource.reservation())
        {
            return false;
        }
        // An invocation collision, retained/converted original, marked row,
        // refused begin or claim (even an own claim) must stay on the strict
        // retained path. In particular no per-image/global empty-ledger test
        // can replace this original's complete alias/role release above.
        // Identity, not enrichment, decides "the same invocation" here:
        // any same-identity BEGIN, refused BEGIN or claim refuses.
        let identity = fingerprint.identity();
        if self.staged.open.contains_key(&resource.invocation())
            || self.staged.open.values().any(|entry| {
                entry.collected_origin == Some(origin)
                    || identity_of_begin(&entry.begin) == identity
            })
            || self
                .staged
                .refused
                .iter()
                .any(|entry| entry.identity() == identity)
            || self.claim_store.claims.iter().any(|(claimed, claimants)| {
                claimants.iter().any(|(key, claims)| {
                    !claims.is_empty()
                        && (*claimed == identity
                            || (key.domain_tag == native.journal_tag()
                                && claims
                                    .iter()
                                    .any(|claim| claim.admission == admitted.h0_ordinal())))
                })
            })
        {
            return false;
        }
        true
    }
}
