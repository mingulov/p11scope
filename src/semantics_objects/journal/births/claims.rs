//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/births.rs

use super::*;

impl JournalAdapter {
    /// Bind the Session drain serving one attested native domain from
    /// the Session-minted association: the grant's EVENTS-map identity
    /// (minted from the Session's retained EVENTS domain) to its native
    /// domain tag (minted from the Session's admission). No drain
    /// object is read here at all — a presented drain is only ever
    /// CHECKED against the pin at collection, so a foreign drain
    /// presented first refuses instead of becoming authority. The joint
    /// seal tick calls this once per Session from its own producers
    /// before the first collection. The domain must have attested
    /// (pins stay within the key table), and the first binding wins: a
    /// conflicting rebind refuses loudly. Repeating the same grant is
    /// idempotent.
    pub(crate) fn bind_session_drain(
        &mut self,
        grant: &SessionDrainGrant,
    ) -> Result<(), DrainBindRefusal> {
        if !self
            .domains
            .keys
            .keys()
            .any(|key| key.domain_tag == grant.domain_tag)
        {
            return Err(DrainBindRefusal::DomainUnattested);
        }
        // A single adapter has one ordered EVENTS/clock namespace;
        // native domains may share that drain, never independent drains.
        if self
            .session
            .drain_pins
            .values()
            .any(|pinned| *pinned != grant.events_id)
        {
            return Err(DrainBindRefusal::DrainConflict);
        }
        match self.session.drain_pins.get(&grant.domain_tag) {
            Some(pinned) if *pinned == grant.events_id => Ok(()),
            Some(_) => Err(DrainBindRefusal::DrainConflict),
            None => {
                self.session
                    .drain_pins
                    .insert(grant.domain_tag, grant.events_id);
                Ok(())
            }
        }
    }

    /// Whether one key can still seal: bound, unrefused, untainted,
    /// unterminated, on an image whose taint (if any) quarantines only
    /// fenced history.
    pub(in crate::semantics_objects::journal) fn key_is_live(&self, key: JournalDomainKey) -> bool {
        self.domains
            .keys
            .get(&key)
            .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
            && !self.image_taint_blocks((key.cookie, key.exec), *self.stream.voided_through)
    }

    /// Whether a converted sibling still blocks a new key for its
    /// image: its conversion extends past its void fence (actively
    /// converting), or no global void fenced it. A sibling whose
    /// conversion is entirely fenced by a global void (staged claims
    /// wiped, global cut advanced past the conversion) holds nothing
    /// left to re-examine, so a post-void rebirth binds above the
    /// fence. Scoped fences never exempt: a watchdog scoped void wipes
    /// only its slice while the global cut stays put.
    pub(in crate::semantics_objects::journal) fn sibling_blocks_rebirth(
        &self,
        sibling: JournalDomainKey,
    ) -> bool {
        self.domains.keys.get(&sibling).is_none_or(|state| {
            state.void_fence == 0
                || state.sealed_through > state.void_fence
                || state.sealed_through > *self.stream.voided_through
        })
    }

    /// Live keys bound for one image: the attribution set a seal
    /// partitions staged calls over.
    pub(in crate::semantics_objects::journal) fn live_keys_for_image(
        &self,
        image: (u64, u64),
    ) -> Vec<JournalDomainKey> {
        #[cfg(test)]
        self.note_seal_apply_visits(self.domains.image_keys.get(&image).map_or(0, Vec::len));
        self.domains
            .image_keys
            .get(&image)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|key| self.key_is_live(*key))
            .collect()
    }

    /// Count one staged BEGIN into the retained census under its
    /// entry-invariant identity.
    pub(in crate::semantics_objects::journal) fn retained_member_inc(
        &mut self,
        identity: CallIdentity,
        member: RetainedMember,
    ) {
        self.staged
            .retained_counts
            .entry(identity)
            .or_default()
            .push(member);
    }

    pub(in crate::semantics_objects::journal) fn retained_refused_inc(
        &mut self,
        refused: &RefusedBegin,
    ) {
        self.retained_member_inc(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    pub(in crate::semantics_objects::journal) fn retained_refused_dec(
        &mut self,
        refused: &RefusedBegin,
    ) {
        self.retained_member_dec(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    /// Drop one staged BEGIN from the retained census: the entry left
    /// the counted set (removed or converted). Every counted entry was
    /// added exactly once, so a missing member is census drift: debug
    /// builds stop on it; release builds mark the census for a rebuild
    /// before the next claim reads it, never panicking mid-capture.
    pub(in crate::semantics_objects::journal) fn retained_member_dec(
        &mut self,
        identity: CallIdentity,
        member: RetainedMember,
    ) {
        let removed = match self.staged.retained_counts.get_mut(&identity) {
            Some(members) => match members.iter().position(|held| *held == member) {
                Some(at) => {
                    members.swap_remove(at);
                    if members.is_empty() {
                        self.staged.retained_counts.remove(&identity);
                    }
                    true
                }
                None => false,
            },
            None => false,
        };
        if !removed {
            debug_assert!(removed, "retained census drift: member never counted");
            self.staged.retained_census_drift = true;
        }
    }

    /// Rebuild the retained census from the staged entries themselves:
    /// unconverted opens plus refused begins.
    pub(in crate::semantics_objects::journal) fn rebuild_retained_census(&mut self) {
        let mut rebuilt: BTreeMap<CallIdentity, Vec<RetainedMember>> = BTreeMap::new();
        for (native, entry) in &self.staged.open {
            if entry.converted_ticket.is_none() {
                rebuilt
                    .entry(identity_of_begin(&entry.begin))
                    .or_default()
                    .push(RetainedMember::Open(*native));
            }
        }
        for refused in &self.staged.refused {
            rebuilt
                .entry(refused.identity())
                .or_default()
                .push(RetainedMember::Refused(refused.shape()));
        }
        self.staged.retained_counts = rebuilt;
        self.staged.retained_census_drift = false;
    }

    /// How many retained staged BEGINs this claim names under the exact
    /// shape rules (identity, producer rewrite rules, staged END words):
    /// the same count the per-claim scan produced, evaluated only over
    /// the claim's own identity.
    pub(in crate::semantics_objects::journal) fn retained_named(
        &mut self,
        identity: &CallIdentity,
        claim: &AdmittedJournalClaim,
    ) -> usize {
        if self.staged.retained_census_drift {
            self.rebuild_retained_census();
        }
        self.staged
            .retained_counts
            .get(identity)
            .map_or(0, |members| {
                members
                    .iter()
                    .filter(|member| match member {
                        RetainedMember::Open(native) => {
                            self.staged.open.get(native).is_some_and(|entry| {
                                entry.converted_ticket.is_none()
                                    && claim_names_shape(&shape_of_entry(entry), claim)
                            })
                        }
                        RetainedMember::Refused(shape) => claim_names_shape(shape, claim),
                    })
                    .count()
            })
    }

    /// Claim one admitted fingerprint for its key, queueing its H0
    /// admission ordinal (C2 identity). Counts stay within the
    /// staged-call bound; a full store first drops dead keys'
    /// claims, then refuses the attestation.
    pub(in crate::semantics_objects::journal) fn claim_fingerprint(
        &mut self,
        key: JournalDomainKey,
        mut claim: AdmittedJournalClaim,
    ) -> Result<(), AttestationRefusal> {
        // Stamp the filing pass first (fix2): every production claim
        // carries its taint epoch, so the expiry sweep prunes only
        // pre-expiry claims. Callers pass 0; the stamp here is truth.
        claim.filed_pass = self.domains.fallback_pass;
        let fingerprint = claim.returned;
        let identity = fingerprint.identity();
        #[cfg(test)]
        let claim_trace_start = std::time::Instant::now();
        let retained = self.retained_named(&identity, &claim);
        #[cfg(test)]
        {
            // One index probe replaces the retained scan.
            self.claim_store.test_claim_scan_visits += 1;
            self.claim_store.test_claim_calls += 1;
        }
        if self
            .thread_order
            .physical_return_floors
            .get(&fingerprint.pid_tgid)
            .is_some_and(|floor| fingerprint.entry_ns < *floor)
            && retained != 1
        {
            #[cfg(test)]
            self.record_claim_trace_for_test(claim_trace_start);
            return Err(AttestationRefusal::InvocationStale);
        }
        if !self
            .thread_order
            .physical_return_floors
            .contains_key(&fingerprint.pid_tgid)
            && self.thread_order.physical_return_floors.len() >= self.limits.thread_floors
        {
            #[cfg(test)]
            self.record_claim_trace_for_test(claim_trace_start);
            return Err(AttestationRefusal::ClaimsExhausted);
        }
        self.thread_order
            .physical_return_floors
            .entry(fingerprint.pid_tgid)
            .or_default();
        if self.claim_store.claim_counts >= self.limits.open_calls + self.limits.refused_begins {
            #[cfg(test)]
            {
                // Differential oracle: a skipped prune must drop nothing.
                // Gated behind the test-only switch: the re-scan is
                // O(claims) per claim, so only opted-in tests pay it.
                if !self.claim_store.claims_prune_dirty && self.claim_store.test_prune_oracle {
                    let doomed: usize = self
                        .claim_store
                        .claims
                        .values()
                        .flat_map(|claimants| claimants.iter())
                        .filter(|(key, _)| !self.key_is_live(**key))
                        .map(|(_, ordinals)| ordinals.len())
                        .sum();
                    debug_assert_eq!(doomed, 0, "skipped prune would drop claims");
                }
            }
            if self.claim_store.claims_prune_dirty {
                self.prune_dead_claims();
            }
            if self.claim_store.claim_counts >= self.limits.open_calls + self.limits.refused_begins
            {
                #[cfg(test)]
                self.record_claim_trace_for_test(claim_trace_start);
                return Err(AttestationRefusal::ClaimsExhausted);
            }
        }
        // Keyed by the entry-invariant identity: two admissions for one
        // physical invocation (same thread, same entry time) are an
        // ambiguity even when their returned words differ.
        //
        // r17: a dead key's claim is garbage (its seals refuse
        // anyway, so it can never convert): a filing that collides
        // with one transfers it instead of tainting. This is the
        // eager scoped form of prune_dead_claims (which runs only
        // under claim-store pressure, far too late for a re-mint).
        // Same-key double-filing still taints (genuine double-ingest,
        // pinned by the identical-begins cells): only dead olds move.
        let dead_olds: Vec<JournalDomainKey> = self
            .claim_store
            .claims
            .get(&identity)
            .map(|claimants| {
                claimants
                    .keys()
                    .filter(|old| *old != &key && !self.key_is_live(**old))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        for old in &dead_olds {
            if let Some(claimants) = self.claim_store.claims.edit().get_mut(&identity)
                && let Some(removed) = claimants.remove(old)
            {
                self.claim_store.claim_counts =
                    self.claim_store.claim_counts.saturating_sub(removed.len());
                self.unindex_claims(*old, removed.len());
            }
        }
        let mine = self
            .claim_store
            .claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default();
        // Claims file in pass order: the taint-expiry prune ends a
        // deque at its first survivor on this.
        debug_assert!(
            mine.back()
                .is_none_or(|last| last.filed_pass <= claim.filed_pass),
            "claims file in pass order"
        );
        mine.push_back(claim);
        self.claim_store.claim_counts += 1;
        self.index_claim(key);
        // A claim pushed for an already-dead key is pruneable, and no
        // liveness transition announced it: flag the prune explicitly.
        if !self.key_is_live(key) {
            self.claim_store.claims_prune_dirty = true;
        }
        if self.claim_store.claims[&identity]
            .values()
            .map(VecDeque::len)
            .sum::<usize>()
            > 1
        {
            // No ordering can select between identical physical inputs.
            // Preserve claims unconsumed and make the ambiguity sticky,
            // including across later pruning and staging voids.
            self.taint_image(fingerprint.image, TaintCause::ClaimAmbiguity);
        }
        #[cfg(test)]
        self.record_claim_trace_for_test(claim_trace_start);
        Ok(())
    }

    /// Test-only: run the dead-claim prune directly. Production runs
    /// it under claim-store pressure; the orphan twins pose its effect
    /// deterministically instead of filling the store. The prune must
    /// be dirty (a dead-key claim was pushed), exactly as production
    /// requires before pruning.
    #[cfg(test)]
    pub(crate) fn prune_dead_claims_for_test(&mut self) {
        assert!(
            self.claim_store.claims_prune_dirty,
            "the orphan pose pushes a dead-key claim before pruning"
        );
        self.prune_dead_claims();
    }

    /// Drop dead keys' claims: their seals refuse anyway, so their
    /// authority is garbage. Solely-dead-claimed staged entries keep
    /// their skip (never convert, never barrier the living).
    pub(in crate::semantics_objects::journal) fn prune_dead_claims(&mut self) {
        #[cfg(test)]
        {
            self.claim_store.test_prune_runs += 1;
        }
        let live: BTreeSet<JournalDomainKey> = self
            .domains
            .keys
            .keys()
            .copied()
            .filter(|key| self.key_is_live(*key))
            .collect();
        self.claim_store.claims.edit().retain(|_, claimants| {
            claimants.retain(|key, _| live.contains(key));
            !claimants.is_empty()
        });
        // The prune rebuilds the per-key claim index in its
        // existing recount pass (fix3 B2): no new scan.
        self.claim_store.claims_by_key.clear();
        let mut recount = 0usize;
        for claimants in self.claim_store.claims.values() {
            for (key, mine) in claimants {
                recount += mine.len();
                if !mine.is_empty() {
                    *self.claim_store.claims_by_key.entry(*key).or_insert(0) += mine.len();
                }
            }
        }
        self.claim_store.claim_counts = recount;
        self.claim_store.claims_prune_dirty = false;
    }

    /// Peek the exact invocation claim after whole-quantum uniqueness
    /// validation. Conversion mints its ticket from that H0 identity.
    pub(in crate::semantics_objects::journal) fn peek_claim(
        &self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<AdmittedJournalClaim> {
        self.claim_store
            .claims
            .get(identity)
            .and_then(|claimants| claimants.get(&key))
            .and_then(|ordinals| ordinals.front().copied())
    }
}
