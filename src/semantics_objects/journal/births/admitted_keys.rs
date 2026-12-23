//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/births.rs

use super::*;

impl JournalAdapter {
    /// Latest retained incarnation of one admission binding for void
    /// scoping (the live one when any is live): scoped breaks name
    /// bindings, and the scope covers the binding's current key.
    pub(in crate::semantics_objects::journal) fn binding_scoped_key(
        &self,
        base: JournalDomainKey,
    ) -> JournalDomainKey {
        let (live, latest) = self.binding_incarnations(base);
        live.or(latest).unwrap_or(base)
    }

    /// Bind one H3-admitted call's incarnation to a journal key without
    /// claiming the invocation before its original START is ingested: the
    /// binding's live incarnation, or a fresh incarnation when every
    /// retained one is permanently dead and void-fenced, or when the
    /// admission ends the binding's quarantine with new post-fence
    /// object proof (the blocked incarnation retires and its image
    /// taint lifts, counted), plus the adapter-tracked era.
    /// Re-attestation after a fault-void returns the live key; a
    /// tainted image or a full key table refuses. A second live key
    /// for an image whose key already converted refuses: sole-key
    /// attributions cannot be re-examined — unless every live
    /// registered sibling's conversion is entirely fenced by a
    /// global void, in which case the new key re-enters Joint past
    /// the void (counted). Scoped fences never exempt. Birth and
    /// closure are verified on top of this binding by
    /// [`BootstrapReceipt::attest`].
    pub(crate) fn bind_admitted_key(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainProof, AttestationRefusal> {
        self.probe_admitted_key(admitted)?;
        let (_, image, _, _) = admitted.journal_binding();
        // The probe passed through any fenced quarantine: drop it
        // (counted, idempotent) so later strict reads see clean proof.
        self.lift_fenced_image_taint((image.task_cookie, image.exec_id));
        let key = self.resolve_binding_key(admitted);
        // Quarantine-end: new object proof retires the blocked
        // incarnation (when still live-flagged) and lifts its image
        // taint, so the fresh incarnation below binds clean proof.
        // The old proof keeps refusing and the voided window stays
        // fenced. Counts when quarantine mattered: the death rule
        // alone would refuse, or it could not reach past the image
        // taint. Decided before the lift clears the block.
        let quarantined = self.quarantine_end_applies(admitted);
        let quarantine_mint = quarantined.is_some_and(|last| {
            key.incarnation == last.incarnation.saturating_add(1)
                && !self.domains.keys.contains_key(&key)
        });
        let quarantine_matters = quarantine_mint
            && quarantined.is_some_and(|last| {
                let dead_alone = self
                    .domains
                    .keys
                    .get(&last)
                    .is_some_and(|state| state.refused || state.tainted || state.era_ended)
                    && self.incarnation_mint_eligible(last);
                !dead_alone
                    || self.image_taint_blocks((key.cookie, key.exec), *self.stream.voided_through)
            });
        if quarantine_mint
            && let Some(last) = quarantined
            && self
                .domains
                .keys
                .get(&last)
                .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
        {
            // A live-to-dead transition: flag the dead-claim prune
            // like every other retirement (fix2 R2 — the flag's proof
            // is that a clean flag means nothing droppable).
            let lived = self.key_is_live(last);
            self.domains
                .keys
                .edit()
                .get_mut(&last)
                .expect("quarantined key")
                .era_ended = true;
            self.note_ended_mark(last);
            self.claim_store.claims_prune_dirty |= lived;
        }
        if quarantine_mint {
            self.lift_quarantine_ended_taint((key.cookie, key.exec));
        }
        // Re-entry mints count once: a fresh incarnation of a dead
        // fenced binding, or a fresh binding beside void-fenced live
        // registered siblings (the probe already refused unfenced
        // ones).
        let fresh = !self.domains.keys.contains_key(&key);
        let minted_incarnation = fresh && key.incarnation > 0;
        let fenced_siblings = fresh
            && !minted_incarnation
            && self
                .domains
                .image_keys
                .get(&(key.cookie, key.exec))
                .is_some_and(|siblings| {
                    siblings.iter().any(|sibling| {
                        *sibling != key
                            && self.key_is_live(*sibling)
                            && self.domains.keys.get(sibling).is_some_and(|state| {
                                state.model_registered
                                    && state.void_fence > 0
                                    && state.void_fence >= state.sealed_through
                            })
                    })
                });
        if let std::collections::btree_map::Entry::Vacant(vacant) =
            self.domains.keys.edit().entry(key)
        {
            if minted_incarnation {
                self.diagnosis.reentry_incarnations =
                    self.diagnosis.reentry_incarnations.saturating_add(1);
                if quarantine_matters {
                    self.diagnosis.reentry_quarantine_ends =
                        self.diagnosis.reentry_quarantine_ends.saturating_add(1);
                }
            } else if fenced_siblings {
                self.diagnosis.reentry_sibling_binds =
                    self.diagnosis.reentry_sibling_binds.saturating_add(1);
            }
            // Newborn keys start unfenced: the death rule mints only
            // past a real void fence (one mint per void era per
            // binding — the brake that stops doom/mint cycles), and
            // quarantine-end scopes itself on the global fence plus
            // current post-fence proof instead.
            vacant.insert(JournalDomainState::default());
            self.domains
                .image_keys
                .edit()
                .entry((key.cookie, key.exec))
                .or_default()
                .push(key);
            let latest = self
                .domains
                .binding_latest
                .entry(JournalDomainKey {
                    incarnation: 0,
                    ..key
                })
                .or_insert(key);
            if key.incarnation >= latest.incarnation {
                *latest = key;
            }
            self.note_binding_domain_tag(key);
        }
        let era = self.domains.keys[&key].era;
        Ok(JournalDomainProof { key, era })
    }

    /// Whether one claim proof names a dead predecessor of its binding
    /// while a strictly later incarnation of the same binding is live:
    /// the call executed before the binding's quarantine-end proof
    /// later in the same stream, so it is the predecessor's, never the
    /// successor's. Stream order alone decides; nothing back-dates.
    /// Only a binding's latest incarnation can be live, so a strictly
    /// later live incarnation also means the claim's own key is dead.
    pub(crate) fn predecessor_claimed(&self, proof: &JournalDomainProof) -> bool {
        let base = JournalDomainKey {
            incarnation: 0,
            ..proof.key
        };
        self.binding_incarnations(base)
            .0
            .is_some_and(|live| live.incarnation > proof.key.incarnation)
    }

    /// Whether an image taint removed this admission's retained original
    /// after its claim scan: the taint blocks the image and no retained
    /// original still names the admission. Staging then reduces it as
    /// plain S1 under the cause the claim step gives a stashed admission
    /// whose original a taint removed ([`PlainS1Cause::Unretained`]),
    /// instead of refusing the whole quantum.
    pub(crate) fn original_removed_by_taint(&self, admitted: &AdmittedInstanceCall) -> bool {
        let (_, image, _, _) = admitted.journal_binding();
        self.image_taint_blocks(
            (image.task_cookie, image.exec_id),
            *self.stream.voided_through,
        ) && self.retained_admission_entry(admitted).is_none()
    }

    /// Account one predecessor-claimed original under the incarnation
    /// its claim holds: its own exact claim leaves the store and its
    /// retained original and custody release, so no successor seal
    /// waits on a call it can never attribute. The call itself reduces
    /// as plain S1 under a named counted gap (the caller retains it).
    /// Anything but a sole own claim naming this admission's retained
    /// original leaves the store unchanged and reports
    /// [`PredecessorRetireOutcome::Orphaned`]: without a predecessor
    /// relation at all the store likewise stays untouched (the release
    /// then refuses, so the caller fails the step instead of mis-filing
    /// the call under the predecessor).
    pub(crate) fn retire_predecessor_original(
        &mut self,
        admitted: &AdmittedInstanceCall,
        proof: &JournalDomainProof,
    ) -> PredecessorRetireOutcome {
        if !self.predecessor_claimed(proof) {
            return PredecessorRetireOutcome::Orphaned;
        }
        let Some(entry) = self.retained_admission_entry(admitted) else {
            // No exact original — but an open BEGIN whose END is merely
            // delayed (algorithm-level late delivery) is still retained:
            // its later terminal would meet an unclaimed entry and hold
            // the successor seal. Route it to release, like any orphan.
            if self
                .retained_admission_entry_pending_end(admitted)
                .is_some()
            {
                return PredecessorRetireOutcome::Orphaned;
            }
            return PredecessorRetireOutcome::NothingRetained;
        };
        if entry.s1only_subject.is_some()
            || !matches!(self.s1only_original_claim(entry, proof.key), Some(Some(_)))
            || !self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
        {
            return PredecessorRetireOutcome::Orphaned;
        }
        let native = admitted
            .joint_resource_origin()
            .expect("checked original")
            .invocation();
        let identity = identity_of_begin(&entry.begin);
        self.consume_claim(&identity, proof.key)
            .expect("checked sole own claim");
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(identity, RetainedMember::Open(native));
        self.ledger.release_h8open(entry.begin_ordinal);
        PredecessorRetireOutcome::Retired
    }

    /// Release one orphaned predecessor-claimed original: the exact
    /// retained original of a predecessor-claimed admission whose strict
    /// retirement refused. Takes the open entry and releases its custody
    /// exactly, so the successor's seal never waits on a call it can
    /// never attribute; the call itself reduces as plain S1 under the
    /// orphan gap (the caller retains it). Claims stay untouched: pruned
    /// claims are already gone, and ambiguous claims belong to the taint
    /// that owns them. A delayed-END entry releases the same way, plus
    /// a derived-absence note for its still-arrivable terminal; a
    /// completed END needs none (no later terminal can arrive). The
    /// proved physical return is consumed through the shared return
    /// fence. Returns false, leaving the store unchanged, unless every
    /// exactness guard holds: the predecessor relation, the exact
    /// unconverted original (END present or provably delayed), no
    /// subject mark (another admission's staging owns marked originals),
    /// matching ledger custody, a reserved return-fence namespace with
    /// an admitted return timestamp, and the disposal gates (an
    /// effect-neutral function with a return that leaves no lifecycle
    /// effect, as the unclaimable-original disposal).
    pub(crate) fn release_orphaned_predecessor_original(
        &mut self,
        admitted: &AdmittedInstanceCall,
        proof: &JournalDomainProof,
    ) -> bool {
        if !self.predecessor_claimed(proof) {
            return false;
        }
        let (entry, end_present) = match self.retained_admission_entry(admitted) {
            Some(entry) => (entry, true),
            None => match self.retained_admission_entry_pending_end(admitted) {
                Some(entry) => (entry, false),
                None => return false,
            },
        };
        if entry.s1only_subject.is_some() {
            return false;
        }
        if !self.ledger.matches_unconverted_original(
            entry.begin_ordinal,
            admitted
                .joint_resource_origin()
                .expect("checked original")
                .reservation(),
            None,
        ) {
            return false;
        }
        let fingerprint = admitted
            .journal_call_fingerprint()
            .expect("checked original");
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
        let native = admitted
            .joint_resource_origin()
            .expect("checked original")
            .invocation();
        let identity = identity_of_begin(&entry.begin);
        // Consume the proved physical return through the shared fence
        // before taking the entry: without a reserved namespace (or
        // with no admitted return to fence with) the release refuses
        // and the store is untouched.
        let Some(return_ns) = admitted.journal_return_ns() else {
            return false;
        };
        if !Self::advance_physical_return_floor(
            &mut self.thread_order.physical_return_floors,
            identity.pid_tgid,
            return_ns,
        ) {
            return false;
        }
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(identity, RetainedMember::Open(native));
        self.ledger.release_h8open(entry.begin_ordinal);
        if !end_present {
            // The delayed terminal is still arrievable: record its
            // expected absence so it disposes as fallout instead of
            // tainting or stranding a later seal.
            self.note_derived_absence(
                entry.image,
                (entry.begin.thread(), entry.begin.sequence()),
                entry.function,
            );
        }
        true
    }

    /// Preserve normal attestation semantics: bind the key, then claim this
    /// actual modeled invocation once its original raw history is ingested.
    pub(crate) fn attest_key(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainProof, AttestationRefusal> {
        let proof = self.bind_admitted_key(admitted)?;
        let key = proof.key;
        if let Some(fingerprint) = admitted.journal_call_fingerprint()
            && endpoint_class(fingerprint.function) == Some(EndpointClass::ModeledAffecting)
        {
            self.claim_fingerprint(
                key,
                AdmittedJournalClaim {
                    admission: admitted.h0_ordinal(),
                    return_ns: admitted
                        .journal_return_ns()
                        .expect("fingerprint retained its return"),
                    returned: fingerprint,
                    rv: admitted.s1_facts().rv,
                    // Stamped by `claim_fingerprint` at filing.
                    filed_pass: 0,
                },
            )?;
        }
        let era = self.domains.keys[&key].era;
        Ok(JournalDomainProof { key, era })
    }
}
