//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/births.rs

use super::*;

impl JournalAdapter {
    /// ExecMarker cut backdate for scan-delayed exec detection. The
    /// quantum birth cut is minted at the consumed frontier when the
    /// birth is attempted, but a scan-detected exec is attempted a
    /// quantum after the exec: a short-lived caller's first calls
    /// are already consumed below the cut, so novelty would falsely
    /// break. Same-image records necessarily postdate the exec in
    /// time, so the cut backdates to the cookie's mint: the earliest
    /// fork-only sighting of this cookie strictly before the image's
    /// own first sighting. A fork carries no provider history, and
    /// cookies are never reused, so history below the mint is
    /// impossible-in-time (still refused: misassignment); history at
    /// or above it is this process's own. No backdate without a
    /// strictly-earlier fork-only sighting (daemons, ring-reordered
    /// fork/call, pre-exec calls keep the quantum cut), never above
    /// the quantum cut, and never below the key fence (void-reseed
    /// keeps its NoveltyBroken path instead of a fence refusal).
    /// Other birth kinds keep their exact cut.
    pub(in crate::semantics_objects::journal) fn exec_marker_cut(
        &self,
        proof: &JournalDomainProof,
        birth: BirthKind,
        cut: u64,
        fenced_through: u64,
    ) -> u64 {
        let image = (proof.key.cookie, proof.key.exec);
        // Calls of a lifted image are known to be dropped, and all of them
        // lie below the cut its birth claims: a history that started at
        // the fork would claim to cover them.
        if birth != BirthKind::ExecMarker || self.shed_taint_lifted(image) {
            return cut;
        }
        let own_first = self
            .domains
            .sightings
            .get(&image)
            .map(|sighting| sighting.first_seen)
            .unwrap_or(u64::MAX);
        let mint = self
            .domains
            .sightings
            .range((image.0, 0)..=(image.0, u64::MAX))
            .filter(|(_, sighting)| {
                sighting.first_history.is_none() && sighting.first_seen < own_first
            })
            .map(|(_, sighting)| sighting.first_seen)
            .min();
        mint.map(|at| cut.min(at.max(fenced_through)))
            .unwrap_or(cut)
    }

    /// Verify one Session-granted birth claim: its native evidence
    /// first, then the retained sightings/audit backstop. Shared by
    /// production attestation (grant-bundled evidence) and the seal's
    /// re-verification (fresh evidence), so native truth that moved
    /// between the two still refuses. The evidence is the birth
    /// authority; the backstop only refuses grants inconsistent with
    /// retained truth — it never births on its own. `fenced_through`
    /// is the key's void fence: absence requires zero UNFENCED
    /// affecting evidence at or below the cut and a chain unbroken
    /// since the fence. Exec-marker novelty stays strict: a fenced
    /// past is still a past. `closure_generation` is the live closure
    /// the birth is claimed under: the observed attach generation —
    /// the row's `exec_attach_gen` for an exec birth, the negative
    /// scan's attach cell for absence — must equal it (the witness
    /// ran under this closure).
    pub(in crate::semantics_objects::journal) fn verify_birth(
        &self,
        proof: &JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        fenced_through: u64,
        evidence: &SessionBirthEvidence,
        closure_generation: u64,
    ) -> Result<(), BirthRefusal> {
        let image = (proof.key.cookie, proof.key.exec);
        // Native evidence first: the observed image must be this one,
        // custody must bind a live held proof, the admission latch must
        // be clean, the observed attach generation must be the live
        // closure's, and the marker word must authorize the claimed
        // kind under the real native encoding: READY naming the
        // image's full exec id for an exec birth, or the exactly
        // unmarked word for absence. Invalid or mismatched states
        // refuse; DIRTY is consistent only with attach-observed
        // (lost prefix, counted); zero custody binds nothing.
        if evidence.image != image || evidence.custody == 0 || evidence.admission_failed != 0 {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if evidence.attach_generation != closure_generation {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        let marker_ok = match birth {
            BirthKind::ExecMarker => {
                p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                    == p11scope_ebpf_common::journal_marker::MarkerRead::Ready(image.1)
            }
            BirthKind::AbsenceAppearance => evidence.marker_word == 0,
            // Attach claims no exec publication: the unmarked word,
            // this image's own READY word, or a DIRTY word are the
            // states consistent with it. DIRTY proves a lost prefix,
            // which attach-observed accounts as not-attributed; it
            // never authorizes exec or absence. Invalid or another
            // exec's READY refuse — the marker proves a different
            // story.
            BirthKind::AttachObserved => {
                evidence.marker_word == 0
                    || p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                        == p11scope_ebpf_common::journal_marker::MarkerRead::Ready(image.1)
                    || p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                        == p11scope_ebpf_common::journal_marker::MarkerRead::Dirty
            }
        };
        if !marker_ok {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if self.image_taint_blocks(image, fenced_through) {
            return Err(BirthRefusal::ImageTainted);
        }
        let Some(sighting) = self.domains.sightings.get(&image) else {
            return Err(BirthRefusal::ImageUnknown);
        };
        match birth {
            BirthKind::ExecMarker => {
                // Novelty is about provider history, not sightings: a
                // fork-sighted exec is novel when no call precedes its
                // cut. (`first_seen` would break on fork-drain order:
                // a promptly drained fork predates the cut while a
                // late one does not, for identical callers.)
                if sighting.first_history.is_some_and(|at| at <= birth_cut) {
                    return Err(BirthRefusal::NoveltyBroken);
                }
            }
            BirthKind::AbsenceAppearance => {
                if sighting.first_seen > birth_cut
                    || sighting
                        .first_affecting
                        .is_some_and(|at| at <= birth_cut && at > fenced_through)
                    || self
                        .audit
                        .last_audit_failure
                        .is_some_and(|at| at >= sighting.first_seen && at > fenced_through)
                {
                    return Err(BirthRefusal::AbsenceUnproven);
                }
            }
            BirthKind::AttachObserved => {
                // Pre-cut sightings and affecting history are the
                // point of this kind (they are disclosed as
                // first-observed / not attributed downstream); only
                // a chain break above the cut refuses.
                if self
                    .audit
                    .last_audit_failure
                    .is_some_and(|at| at > birth_cut && at > fenced_through)
                {
                    return Err(BirthRefusal::AttachHistoryBroken);
                }
            }
        }
        Ok(())
    }

    /// Install the closure generation from a Session-owned grant after
    /// an attachment change alters the retained endpoint set. Monotonic:
    /// a regression is refused and the generation stays. Existing
    /// receipts and audits under older generations refuse as stale; only
    /// fresh Session-granted attestation under the live generation
    /// seals. A supplied integer never advances the closure: production
    /// grants mint only through the H0 owner's validated association.
    pub(crate) fn install_closure_grant(&mut self, grant: &SessionClosureGrant) -> bool {
        if grant.generation < self.audit.closure_generation {
            return false;
        }
        self.audit.closure_generation = grant.generation;
        true
    }

    /// Read-only twin of the key-binding refusal checks: which refusal
    /// one admission's Joint bind would hit, without inserting a key.
    /// The pre-grant staging pass discloses through this; production
    /// binding shares it so the disclosure can never drift from the
    /// bind it names.
    pub(crate) fn probe_admitted_key(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<(), AttestationRefusal> {
        if self.stream.stopped || self.stream.invalidated {
            return Err(AttestationRefusal::Stopped);
        }
        let key = self.resolve_binding_key(admitted);
        let fresh = !self.domains.keys.contains_key(&key);
        let fenced_through = self.key_resume_fence(key);
        if self.image_taint_blocks((key.cookie, key.exec), fenced_through)
            && self.quarantine_end_applies(admitted).is_none()
        {
            return Err(AttestationRefusal::ImageTainted);
        }
        if fresh
            && let Some(siblings) = self.domains.image_keys.get(&(key.cookie, key.exec))
            && siblings.iter().any(|sibling| {
                // A second live key refuses only beside a live,
                // registered sibling whose conversion still blocks
                // rebirth (actively converting, or fenced by no
                // global void: scoped fences never exempt). Dead,
                // tainted, ended and unregistered siblings hold no
                // live conversion to re-examine, so the liveness and
                // registration gates come first; with them, this
                // covers the re-entry rule too.
                sibling != &key
                    && self.key_is_live(*sibling)
                    && self.domains.keys[sibling].model_registered
                    && self.sibling_blocks_rebirth(*sibling)
            })
        {
            return Err(AttestationRefusal::ImageSealed);
        }
        if fresh && self.domains.keys.len() >= self.limits.domain_keys {
            return Err(AttestationRefusal::KeysExhausted);
        }
        Ok(())
    }

    /// Resolve one admission binding to its effective journal key: the
    /// live incarnation when one is live; else a fresh incarnation when
    /// every retained incarnation is permanently dead
    /// (refused/tainted/ended, never merely image-quarantined) and the
    /// latest is void-fenced past everything it sealed with every
    /// recorded death inside the fence, or when the admission ends the
    /// binding's quarantine with new post-fence object proof; else the
    /// latest retained incarnation (dead: binds keep returning it and
    /// its seals keep refusing). At most one incarnation per binding
    /// is ever live.
    /// Retained incarnations of one admission binding: the live one
    /// when any is live, and the latest minted. One indexed lookup
    /// (`binding_latest`, kept at mint) finds both, since only the
    /// latest incarnation can be live; the image key list is never
    /// walked per bind (INV-2).
    pub(in crate::semantics_objects::journal) fn binding_incarnations(
        &self,
        base: JournalDomainKey,
    ) -> (Option<JournalDomainKey>, Option<JournalDomainKey>) {
        #[cfg(test)]
        self.domains
            .binding_resolutions
            .set(self.domains.binding_resolutions.get().saturating_add(1));
        let latest = self
            .domains
            .binding_latest
            .get(&JournalDomainKey {
                incarnation: 0,
                ..base
            })
            .copied();
        let live = latest.filter(|key| self.key_is_live(*key));
        #[cfg(test)]
        debug_assert_eq!(
            (live, latest),
            self.binding_incarnations_by_scan(base),
            "the binding index matches the image key list"
        );
        (live, latest)
    }

    /// Record one bound key's domain tag under its (image,
    /// router, caller) triple. Called beside both production
    /// `image_keys` appends; tests posing keys directly maintain it
    /// the same way. Ambiguity sticks: once two tags share a
    /// triple, the append-only history keeps them shared.
    pub(in crate::semantics_objects::journal) fn note_binding_domain_tag(
        &mut self,
        key: JournalDomainKey,
    ) {
        let triple = ((key.cookie, key.exec), key.router, key.caller);
        self.domains
            .binding_domain_tags
            .entry(triple)
            .and_modify(|slot| {
                if *slot != DomainTagResolution::Unique(key.domain_tag) {
                    *slot = DomainTagResolution::Ambiguous;
                }
            })
            .or_insert(DomainTagResolution::Unique(key.domain_tag));
    }

    /// Test oracle: the former full walk of the image's key list.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn binding_incarnations_by_scan(
        &self,
        base: JournalDomainKey,
    ) -> (Option<JournalDomainKey>, Option<JournalDomainKey>) {
        let mut live = None;
        let mut latest = None;
        if let Some(siblings) = self.domains.image_keys.get(&(base.cookie, base.exec)) {
            for sibling in siblings {
                if !sibling.same_binding(&base) {
                    continue;
                }
                if live.is_none() && self.key_is_live(*sibling) {
                    live = Some(*sibling);
                }
                latest = Some(*sibling);
            }
        }
        (live, latest)
    }

    /// Test oracle: the former tag-resolution scan over the image's
    /// key list. Every test mint differentially checks the tag
    /// index against this.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn resolve_binding_tag_by_scan(
        &self,
        image: (u64, u64),
        router: u64,
        caller: u32,
    ) -> Option<DomainTagResolution> {
        let mut domain_tag = None;
        let mut ambiguous = false;
        if let Some(keys) = self.domains.image_keys.get(&image) {
            for key in keys {
                if key.router == router && key.caller == caller {
                    match domain_tag {
                        None => domain_tag = Some(key.domain_tag),
                        Some(kept) if kept == key.domain_tag => {}
                        Some(_) => {
                            ambiguous = true;
                            break;
                        }
                    }
                }
            }
        }
        if ambiguous {
            Some(DomainTagResolution::Ambiguous)
        } else {
            domain_tag.map(DomainTagResolution::Unique)
        }
    }

    /// Test oracle: the former per-key orphan scan over the claim
    /// store. Every test mint differentially checks the per-key
    /// claim index against this.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn orphaned_claims_by_scan(
        &self,
        key: &JournalDomainKey,
    ) -> usize {
        self.claim_store
            .claims
            .values()
            .filter_map(|claimants| claimants.get(key))
            .map(VecDeque::len)
            .sum()
    }

    /// Test-only full differential: the whole per-key claim index
    /// matches a full claim-store scan. Twins call this after
    /// filing, pruning and volume poses.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn check_claims_by_key(&self) {
        let mut scanned: BTreeMap<JournalDomainKey, usize> = BTreeMap::new();
        for claimants in self.claim_store.claims.values() {
            for (key, mine) in claimants {
                if !mine.is_empty() {
                    *scanned.entry(*key).or_insert(0) += mine.len();
                }
            }
        }
        assert_eq!(
            self.claim_store.claims_by_key, scanned,
            "the per-key claim index matches the claim store"
        );
    }

    /// Count one filed claim under its key (fix3 B2).
    pub(in crate::semantics_objects::journal) fn index_claim(&mut self, key: JournalDomainKey) {
        *self.claim_store.claims_by_key.entry(key).or_insert(0) += 1;
    }

    /// Drop one consumed/pruned claim from its key's count (fix3
    /// B2); zero-count keys leave the map. Fail loud on drift:
    /// every test mint differentially checks this index against a
    /// full scan, so production drift is a bug, never a count.
    pub(in crate::semantics_objects::journal) fn unindex_claim(&mut self, key: JournalDomainKey) {
        let count = self
            .claim_store
            .claims_by_key
            .get_mut(&key)
            .expect("removed claim was indexed");
        *count -= 1;
        if *count == 0 {
            self.claim_store.claims_by_key.remove(&key);
        }
    }

    /// Drop several removed claims from one key's count (fix3 B2).
    pub(in crate::semantics_objects::journal) fn unindex_claims(
        &mut self,
        key: JournalDomainKey,
        removed: usize,
    ) {
        let count = self
            .claim_store
            .claims_by_key
            .get_mut(&key)
            .expect("removed claims were indexed");
        *count -= removed;
        if *count == 0 {
            self.claim_store.claims_by_key.remove(&key);
        }
    }

    pub(in crate::semantics_objects::journal) fn resolve_binding_key(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> JournalDomainKey {
        let (domain, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: domain.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        let (live, latest) = self.binding_incarnations(base);
        if let Some(key) = live {
            // A fallback-fenced live key whose backoff is served mints
            // past itself on fresh object proof (quarantine-end, decided
            // by the same mint rule as every other mint): the fence
            // disposed its unknown history with counts and the wait paced
            // it, so the halt ends instead of dooming same-proof births
            // forever. Every other live key binds directly.
            if self.successor_mint_rule(admitted, key, false) == Some(SuccessorRule::QuarantineEnd)
            {
                return JournalDomainKey {
                    incarnation: key.incarnation.saturating_add(1),
                    ..key
                };
            }
            return key;
        }
        let Some(last) = latest else {
            return base;
        };
        let permanently_dead = self
            .domains
            .keys
            .get(&last)
            .is_some_and(|state| state.refused || state.tainted || state.era_ended);
        // No live incarnation exists here, so quarantine-end needs no
        // separate liveness check: the death rule mints for recorded
        // dead-frame dooms, and quarantine-end mints for anything
        // blocked (image-tainted or dead with recorded grounding)
        // when this admission carries new post-fence object proof.
        if self
            .successor_mint_rule(admitted, last, permanently_dead)
            .is_some()
        {
            JournalDomainKey {
                incarnation: last.incarnation.saturating_add(1),
                ..last
            }
        } else {
            last
        }
    }

    /// Whether an abandonment reason proves its provider frame dead
    /// (an exec or exit teardown): only a dead frame's doom mints a
    /// fresh incarnation under the death rule. Every other unbounded
    /// reason leaves a capable frame whose unknown effects could
    /// interact with any future history, so its doom mints only on
    /// new post-fence object proof (quarantine-end).
    pub(in crate::semantics_objects::journal) fn abandon_proves_frame_dead(reason: u32) -> bool {
        reason == p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT
    }

    /// Whether a fresh incarnation may mint for a permanently dead
    /// key: some void fenced it, every death is recorded, and no
    /// refusal grounds in a capable frame. Unlike the sibling rule
    /// (a live sibling keeps sealing, so its fence must cover its
    /// sealed history), a dead key never seals again, so neither the
    /// fence position relative to its sealed history nor the death
    /// position relative to the fence matters: births cut at the
    /// current frontier and claims gate conversion.
    pub(in crate::semantics_objects::journal) fn incarnation_mint_eligible(
        &self,
        latest: JournalDomainKey,
    ) -> bool {
        self.domains.keys.get(&latest).is_some_and(|state| {
            state.void_fence > 0
                && (!state.refused
                    || self
                        .domains
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.refused_capable == Some(false)))
                && (!state.tainted
                    || self
                        .domains
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.tainted))
                && (!state.era_ended
                    || self
                        .domains
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.ended))
        })
    }

    /// The one owner of the doom/successor decision: which rule, if
    /// any, mints a fresh incarnation past the binding's latest key
    /// (no live incarnation exists, or the live one is fenced with its
    /// backoff served). The death rule mints for a fenced dead key with
    /// recorded dead-frame grounding — fenced by a void
    /// ([`Self::fence_void`]) or by a proof-destroying fallback close
    /// ([`Self::fence_destroyed_proof`]); quarantine-end mints for
    /// anything blocked (image-tainted, dead with recorded grounding,
    /// or live with a served fallback fence) when the admission carries
    /// new post-fence object proof. A key whose fallback close still serves
    /// its successor backoff mints under neither rule until the backoff
    /// ends ([`Self::tick_fallback_backoff`]). Every mint in
    /// [`Self::resolve_binding_key`] decides through this function. The
    /// other callers consult parts of it: the fallback close only sets
    /// the fence and backoff the rule reads
    /// ([`Self::fence_destroyed_proof`]); the birth probe reads the
    /// backoff clause alone ([`Self::successor_backoff_for`]); and
    /// [`Self::probe_admitted_key`]'s taint bypass reads quarantine-end
    /// eligibility without the backoff gate, so during a backoff it may
    /// bind the dead key (whose proof then refuses at birth and seal;
    /// nothing mints or lifts there).
    pub(in crate::semantics_objects::journal) fn successor_mint_rule(
        &self,
        admitted: &AdmittedInstanceCall,
        last: JournalDomainKey,
        permanently_dead: bool,
    ) -> Option<SuccessorRule> {
        if self.successor_backoff(last).is_some() {
            return None;
        }
        if permanently_dead && self.incarnation_mint_eligible(last) {
            return Some(SuccessorRule::Death);
        }
        let blocked = permanently_dead
            || self.image_taint_blocks((last.cookie, last.exec), *self.stream.voided_through)
            || self.fenced_live_quarantine_served(last);
        (blocked && self.quarantine_end_eligible(admitted, last))
            .then_some(SuccessorRule::QuarantineEnd)
    }

    /// Passes left before a successor may mint past this key's
    /// proof-destroying fallback close (`None`: no backoff stands).
    pub(in crate::semantics_objects::journal) fn successor_backoff(
        &self,
        key: JournalDomainKey,
    ) -> Option<u32> {
        self.domains
            .death_marks
            .get(&key)
            .and_then(|marks| marks.fallback)
            .map(|mark| self.fallback_wait(mark))
            .filter(|wait| *wait > 0)
    }

    /// Passes left on one stored fallback fence at the current clock.
    pub(in crate::semantics_objects::journal) fn fallback_wait(
        &self,
        mark: FallbackFenceMark,
    ) -> u32 {
        u32::try_from(mark.expires_at.saturating_sub(self.domains.fallback_pass))
            .unwrap_or(u32::MAX)
    }

    /// The birth probe's view of [`Self::successor_mint_rule`]: passes
    /// left before the dead key behind this proof may mint a successor
    /// (`None`: no backoff withholds it). A doomed same-proof birth is
    /// named as backoff while this stands.
    pub(crate) fn successor_backoff_for(&self, proof: &JournalDomainProof) -> Option<u32> {
        self.successor_backoff(proof.key)
    }

    /// The fence a key's births and seals resume at: its own fence,
    /// the global void fence, and — for a successor minted past a
    /// proof-destroying fallback close — that close's frontier, so no
    /// successor birth certifies history at or below the close.
    pub(in crate::semantics_objects::journal) fn key_resume_fence(
        &self,
        key: JournalDomainKey,
    ) -> u64 {
        let own = self
            .domains
            .keys
            .get(&key)
            .map_or(0, |state| state.void_fence);
        let inherited = self.inherited_fallback_fence(key).unwrap_or(0);
        own.max(*self.stream.voided_through).max(inherited)
    }

    /// The predecessor's fallback fence when `key` is a successor
    /// minted past a proof-destroying fallback close.
    pub(in crate::semantics_objects::journal) fn inherited_fallback_fence(
        &self,
        key: JournalDomainKey,
    ) -> Option<u64> {
        key.incarnation
            .checked_sub(1)
            .and_then(|incarnation| {
                self.domains
                    .death_marks
                    .get(&JournalDomainKey { incarnation, ..key })
            })
            .and_then(|marks| marks.fallback)
            .map(|fence| fence.fence)
    }
}
