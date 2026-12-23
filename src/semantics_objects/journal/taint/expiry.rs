//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/taint.rs

use super::*;

impl JournalAdapter {
    /// Mint a uses-quorum successor for a binding whose keys all died
    /// (r2-s1): uses-only bindings (pre-existing objects, never
    /// established in-run) can never satisfy the establishing-proof
    /// rules once their genesis key dies, so repeated futile
    /// re-offers mint a fresh live incarnation past the dead latest
    /// instead of wedging forever. Gated (fix2): the stuck binding
    /// resolves by (image, router, caller), never by router alone
    /// (sibling bindings never cross); its latest must exist
    /// (genesis binds healthy without this) and must be dead or
    /// fenced-doomed (a productively live key is proof AGAINST the
    /// mint, never euthanized); the image must be untainted (taints
    /// quarantine first); some void must have fenced history
    /// (post-void eras only); the domain-key budget must admit one
    /// more incarnation; at most one quorum successor mints per
    /// binding per void era. Live keys of the stuck binding retire
    /// through a counted disposal (every orphaned claim counted for
    /// the typed row, never stranded silent). The mint is a re-entry
    /// (continuity seals run; objects stay uncertified until
    /// establishing proof arrives).
    pub(crate) fn mint_uses_successor(
        &mut self,
        image: (u64, u64),
        router: u64,
        caller: Option<u32>,
    ) -> Result<UsesQuorumMint, UsesQuorumRefusal> {
        // Binding resolution (fix2 F5): the stuck binding is the one
        // whose caller files this re-offer. Zero bindings is genesis
        // (binds healthy); more than one domain tag under the same
        // (image, router, caller) refuses rather than crossing.
        let Some(caller) = caller else {
            return Err(UsesQuorumRefusal::NoBinding);
        };
        // One probe into the tag index (fix3 B2), differentially
        // checked against the former full scan on every test mint.
        let triple = (image, router, caller);
        #[cfg(test)]
        debug_assert_eq!(
            self.domains.binding_domain_tags.get(&triple).copied(),
            self.resolve_binding_tag_by_scan(image, router, caller),
            "the tag index matches the image key list"
        );
        let domain_tag = match self.domains.binding_domain_tags.get(&triple).copied() {
            None => return Err(UsesQuorumRefusal::NoBinding),
            Some(DomainTagResolution::Ambiguous) => {
                return Err(UsesQuorumRefusal::AmbiguousBinding);
            }
            Some(DomainTagResolution::Unique(tag)) => tag,
        };
        let base = JournalDomainKey {
            domain_tag,
            caller,
            cookie: image.0,
            exec: image.1,
            router,
            incarnation: 0,
        };
        let Some(latest) = self.binding_incarnations(base).1 else {
            return Err(UsesQuorumRefusal::NoBinding);
        };
        // Budget (fix2 F2): the same domain-keys ceiling as
        // attestation — the mint fails closed instead of exhausting
        // the population the normal path protects.
        if self.domains.keys.len() >= self.limits.domain_keys {
            return Err(UsesQuorumRefusal::KeysExhausted);
        }
        if self.image_taint_blocks(image, *self.stream.voided_through) {
            return Err(UsesQuorumRefusal::TaintedImage);
        }
        if *self.stream.voided_through == 0 {
            return Err(UsesQuorumRefusal::Voidless);
        }
        // Proof (fix2 F1): a capacity retry is not proof the key is
        // dead (the disclosure already withholds those); even here,
        // only a dead or fenced-doomed latest mints. A productively
        // live latest (live-flagged, no fallback fence) refuses: the
        // key survives and its claims still convert.
        let live_latest = self.key_is_live(latest);
        let fenced_doomed = live_latest
            && self
                .domains
                .death_marks
                .get(&latest)
                .is_some_and(|marks| marks.fallback.is_some());
        if live_latest && !fenced_doomed {
            return Err(UsesQuorumRefusal::HealthyLive);
        }
        // One quorum successor per binding per void era (fix2 F2):
        // while our own mint is still the live latest of this era,
        // another mint would just churn. A proven-dead prior (or a
        // new void era) re-arms.
        if live_latest
            && self
                .domains
                .quorum_mints
                .get(&base)
                .is_some_and(|(incarnation, era)| {
                    *incarnation == latest.incarnation && *era == *self.stream.voided_through
                })
        {
            return Err(UsesQuorumRefusal::AlreadyMinted);
        }
        let key = JournalDomainKey {
            incarnation: latest.incarnation.saturating_add(1),
            ..latest
        };
        // E3/QE races stay safe: the keys.contains guard lets exactly
        // one mint win.
        if self.domains.keys.contains_key(&key) {
            return Err(UsesQuorumRefusal::KeyExists);
        }
        // Counted retirement (fix2 F1): era-end every live key of
        // THIS binding only (sibling bindings keep theirs), counting
        // each retired key's unconsumed claims for the typed row.
        // Converted claims already left the store via consume_claim;
        // refused begins live in their own image-keyed population and
        // stay counted there; what the store still holds under a
        // retired key is unconverted opens plus end-awaiting calls.
        // Only the latest incarnation can be live (the binding
        // index's test oracle proves the scan equivalent on every
        // call), so the doomed set is the live latest or nothing —
        // no history walk (fix3 B2).
        let doomed: Option<JournalDomainKey> = live_latest.then_some(latest);
        let mut retired = 0usize;
        let mut orphaned_claims = 0usize;
        if let Some(old) = doomed {
            // One probe into the per-key claim index (fix3 B2),
            // differentially checked against the former full scan
            // on every test mint.
            #[cfg(test)]
            debug_assert_eq!(
                self.claim_store
                    .claims_by_key
                    .get(&old)
                    .copied()
                    .unwrap_or(0),
                self.orphaned_claims_by_scan(&old),
                "the per-key claim index matches the claim store"
            );
            orphaned_claims = orphaned_claims.saturating_add(
                self.claim_store
                    .claims_by_key
                    .get(&old)
                    .copied()
                    .unwrap_or(0),
            );
            if let Some(state) = self.domains.keys.edit().get_mut(&old) {
                state.era_ended = true;
            }
            self.note_ended_mark(old);
            retired += 1;
        }
        if retired > 0 {
            self.claim_store.claims_prune_dirty = true;
        }
        self.domains
            .keys
            .edit()
            .insert(key, JournalDomainState::default());
        self.domains
            .image_keys
            .edit()
            .entry((key.cookie, key.exec))
            .or_default()
            .push(key);
        let slot = self.domains.binding_latest.entry(base).or_insert(key);
        if key.incarnation >= slot.incarnation {
            *slot = key;
        }
        self.note_binding_domain_tag(key);
        self.domains
            .quorum_mints
            .insert(base, (key.incarnation, *self.stream.voided_through));
        self.diagnosis.reentry_uses_quorums = self.diagnosis.reentry_uses_quorums.saturating_add(1);
        Ok(UsesQuorumMint {
            key,
            retired,
            orphaned_claims,
        })
    }

    /// Drop every retained taint whose pass quarantine expired (r17),
    /// pruning its tainted era's unconsumed claims (they confused the
    /// window; their calls stay S1-counted, never double-converted)
    /// and returning one typed record per expiry for the gap row.
    /// Fix2: only claims filed while the image was still quarantined
    /// prune (filed within the TTL after the taint stamp). Fresh
    /// claims filed during the first post-expiry Claiming phase —
    /// which production runs before this Births-phase sweep — survive
    /// with their `filed_pass` at/after the expiry, so the sweep must
    /// not delete them (deleting them re-taints as a surprise and
    /// re-wedges the lane the expiry was meant to end).
    /// Fix3 B2: the sweep spends one 64-unit slice per pass
    /// (discovery, prune, purge, finalization each pay per element)
    /// and resumes across passes via ordered cursors; an image stays
    /// blocked until its drain completes and records.
    pub(crate) fn sweep_expired_taints(&mut self, budget: &mut usize) -> Vec<ExpiredImageTaint> {
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        let mut out = Vec::new();
        let fallback = self.domains.fallback_pass;
        // Discovery: due expiry rows join the pending set (one unit
        // per popped row; a pass with nothing due spends nothing).
        // Runs only while nothing pends: the drain owns the slice
        // once an expiry is found. A popped row whose image lifted
        // or never expires (shed-only) drops; a carried image
        // rejoins with its earlier drops.
        if self.taint.sweep_pending.is_empty() {
            while let Some(&(due, image)) = self.taint.taint_expiry.first() {
                if due > fallback {
                    break;
                }
                let Some(_unit) = credit.pay() else {
                    return out;
                };
                self.taint.taint_expiry.pop_first();
                if !self.taint.tainted_images.contains(&image) {
                    self.taint.sweep_carried.remove(&image);
                    continue;
                }
                if !self.taint_expired(image) {
                    continue;
                }
                let quarantined_at = self
                    .taint
                    .taint_passes
                    .get(&image)
                    .copied()
                    .unwrap_or(fallback);
                self.taint.sweep_pending.insert(
                    image,
                    SweepPendingTaint {
                        cause: self.taint.taint_causes.get(&image).copied(),
                        quarantined_at,
                        pruned: self.taint.sweep_carried.remove(&image).unwrap_or(0),
                    },
                );
            }
        }
        // Prune: one claim-store cycle serves every pending image
        // (one unit per identity, key and claim examined). Fresh
        // claims (filed at/after their image's expiry) survive;
        // tainted-era claims drop, counted per image.
        if !self.taint.sweep_pending.is_empty() && !self.taint.sweep_prune_done {
            let done = self.sweep_prune_pending_slice(&mut credit);
            if !done {
                return out;
            }
            self.taint.sweep_prune_done = true;
        }
        // Finalize: each pruned image unblocks and records with
        // its exact pruned count, once one finalization unit paid
        // and its purge completed (one unit per entry; fix3 B2:
        // co-expired images pace across slices, ≤64 records per
        // slice, resuming next pass). A restamp takes its image
        // out of the drain at stamp time (carried with its drops
        // so far, still owned, rejoining when its new expiry row
        // comes due), so the head here is always expired and
        // nothing waits behind a live quarantine; old-stamp drops
        // are a subset of new-stamp drops, so no drop ever loses
        // its row. The carry branch below is the defensive twin
        // of that stamp-time move.
        while self.taint.sweep_prune_done && !self.taint.sweep_pending.is_empty() {
            let (&image, _) = self
                .taint
                .sweep_pending
                .first_key_value()
                .expect("pending image");
            debug_assert!(
                self.taint.tainted_images.contains(&image),
                "pending images leave the tainted set only here"
            );
            if !self.taint.tainted_images.contains(&image) {
                // Lifted mid-drain: the quarantine the prune
                // served is gone, so no row is owed — drop the
                // stale entry (one paid unit) and serve next.
                let Some(_unit) = credit.pay() else {
                    return out;
                };
                self.taint.sweep_pending.remove(&image);
                if self.taint.sweep_pending.is_empty() {
                    self.reset_sweep_cursors();
                }
                continue;
            }
            let quarantined_at = self
                .taint
                .sweep_pending
                .get(&image)
                .expect("pending image")
                .quarantined_at;
            if self.taint.taint_passes.get(&image).copied() != Some(quarantined_at)
                || !self.taint_expired(image)
            {
                // A live quarantine never holds the drain: carry
                // the image (one paid unit) until its expiry row
                // comes due, and serve the next.
                let Some(_unit) = credit.pay() else {
                    return out;
                };
                let pending = self
                    .taint
                    .sweep_pending
                    .remove(&image)
                    .expect("pending image");
                *self.taint.sweep_carried.entry(image).or_insert(0) += pending.pruned;
                if self
                    .taint
                    .sweep_purge_after
                    .is_some_and(|(purging, _)| purging == image)
                {
                    self.taint.sweep_purge_after = None;
                }
                if self.taint.sweep_pending.is_empty() {
                    self.reset_sweep_cursors();
                }
                continue;
            }
            // One unit per finalized image, paid when its purge
            // starts fresh (a yielded purge resumes free, so each
            // image pays exactly once per drain).
            if self.taint.sweep_purge_after.is_none() {
                let Some(_unit) = credit.pay() else {
                    return out;
                };
            }
            if !self.sweep_purge_pending_slice(&mut credit, image) {
                return out;
            }
            // This image purged: the next image starts its range
            // fresh (a stale floor would skip its low natives).
            self.taint.sweep_purge_after = None;
            let pending = self
                .taint
                .sweep_pending
                .remove(&image)
                .expect("pending image");
            self.taint.tainted_images.edit().remove(&image);
            self.taint.taint_evidence.edit().remove(&image);
            self.taint.taint_causes.remove(&image);
            self.taint.taint_passes.remove(&image);
            self.taint.shed_only_taints.remove(&image);
            self.diagnosis.reentry_taint_lifts =
                self.diagnosis.reentry_taint_lifts.saturating_add(1);
            self.claim_store.claims_prune_dirty = true;
            out.push(ExpiredImageTaint {
                image,
                cause: pending.cause,
                pruned_claims: pending.pruned,
                pass: self.domains.fallback_pass,
            });
            if self.taint.sweep_pending.is_empty() {
                self.reset_sweep_cursors();
            }
        }
        out
    }

    /// Restart the drain's prune and purge cursors once nothing
    /// pends (the next pending set starts a fresh cycle).
    pub(super) fn reset_sweep_cursors(&mut self) {
        self.taint.sweep_claims_after = None;
        self.taint.sweep_claim_key_after = None;
        self.taint.sweep_prune_done = false;
        self.taint.sweep_purge_after = None;
    }

    /// Whether the expiry sweep owes this image a record: it pends
    /// in the drain or a restamp carried it out to wait. Reads keep
    /// such an image blocked and lifts refuse it.
    pub(in crate::semantics_objects::journal) fn sweep_owns(&self, image: (u64, u64)) -> bool {
        self.taint.sweep_pending.contains_key(&image)
            || self.taint.sweep_carried.contains_key(&image)
    }

    /// Test-only coherence of the expiry index: exactly one row per
    /// stamped taint, at its stamp plus the TTL, plus rows of lifted
    /// images not yet popped (their stamps stay until a re-taint
    /// moves them); every carried image is still tainted and never
    /// also pending.
    #[cfg(test)]
    pub(crate) fn check_taint_expiry_index(&self) {
        for (image, stamp) in &self.taint.taint_passes {
            let row = (stamp.saturating_add(TAINT_TTL_PASSES), *image);
            let rows = self
                .taint
                .taint_expiry
                .iter()
                .filter(|(_, indexed)| indexed == image)
                .count();
            assert!(
                rows <= 1 && (rows == 0 || self.taint.taint_expiry.contains(&row)),
                "image {image:?}: at most one expiry row, at its stamp"
            );
            if self.taint.tainted_images.contains(image)
                && !self.taint.sweep_pending.contains_key(image)
            {
                assert!(
                    rows == 1
                        || stamp.saturating_add(TAINT_TTL_PASSES) <= self.domains.fallback_pass,
                    "image {image:?}: a live quarantine keeps its row"
                );
            }
        }
        for (_, image) in &self.taint.taint_expiry {
            assert!(
                self.taint.taint_passes.contains_key(image),
                "row {image:?} has a stamp"
            );
        }
        for image in self.taint.sweep_carried.keys() {
            assert!(
                self.taint.tainted_images.contains(image),
                "carried {image:?} is tainted"
            );
            assert!(
                !self.taint.sweep_pending.contains_key(image),
                "carried {image:?} is not also pending"
            );
        }
    }

    /// Prune one slice of the claim store for every pending image
    /// (fix3 B2): each examined identity, claimant key and claim
    /// pays one unit, the cursors persist across yields, and a
    /// deque that exhausts the slice resumes from its front (drops
    /// already left; the deque ends at its first survivor, so a
    /// resume never re-examines a kept claim). One claimant key is
    /// read per step (D3): no per-identity key vector is ever
    /// materialized. Returns whether the cycle completed.
    pub(super) fn sweep_prune_pending_slice(&mut self, credit: &mut Credit) -> bool {
        loop {
            let Some((identity, _)) =
                next_after(&self.claim_store.claims, self.taint.sweep_claims_after)
            else {
                self.taint.sweep_claims_after = None;
                self.taint.sweep_claim_key_after = None;
                return true;
            };
            // One key at a time past the key cursor (D3): a resumed
            // identity continues after its last completed key; a
            // stale cursor (its key vacated) still orders past it.
            let after_key = self.taint.sweep_claim_key_after;
            let key =
                self.claim_store
                    .claims
                    .get(&identity)
                    .and_then(|claimants| match after_key {
                        None => claimants.keys().next().copied(),
                        Some(after) => claimants
                            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                            .next()
                            .map(|(key, _)| *key),
                    });
            let Some(key) = key else {
                // No more keys under this identity: advance past it.
                self.taint.sweep_claims_after = Some(identity);
                self.taint.sweep_claim_key_after = None;
                continue;
            };
            // The identity unit rides with its first examined
            // key: a resume that already completed a key skips it,
            // while a yield before any key completes re-pays on
            // re-entry (a re-examination, like a first visit).
            if after_key.is_none() {
                let Some(_unit) = credit.pay() else {
                    return false;
                };
            }
            let Some(_unit) = credit.pay() else {
                return false;
            };
            let Some(quarantined_at) = self
                .taint
                .sweep_pending
                .get(&identity.image)
                .map(|pending| pending.quarantined_at)
            else {
                // Another image's claims: examined, kept.
                self.taint.sweep_claim_key_after = Some(key);
                continue;
            };
            let mut dropped = 0usize;
            let exhausted =
                self.sweep_prune_deque(credit, &identity, &key, quarantined_at, &mut dropped);
            // Apply this deque's drops before any yield: counts
            // never lag the store.
            for _ in 0..dropped {
                self.claim_store.claim_counts -= 1;
                self.unindex_claim(key);
            }
            if let Some(pending) = self.taint.sweep_pending.get_mut(&identity.image) {
                pending.pruned += dropped;
            }
            if exhausted {
                return false;
            }
            self.taint.sweep_claim_key_after = Some(key);
            // Vacated deques/identities leave the store (the
            // retain's emptiness rules, one step at a time). A
            // vacated identity advances the cursors at once: the
            // next step must not read a stale key cursor under the
            // following identity.
            let vacated_key = self
                .claim_store
                .claims
                .get(&identity)
                .and_then(|claimants| claimants.get(&key))
                .is_some_and(VecDeque::is_empty);
            if vacated_key
                && let Some(claimants) = self.claim_store.claims.edit().get_mut(&identity)
            {
                claimants.remove(&key);
            }
            if self
                .claim_store
                .claims
                .get(&identity)
                .is_some_and(BTreeMap::is_empty)
            {
                self.claim_store.claims.edit().remove(&identity);
                self.taint.sweep_claims_after = Some(identity);
                self.taint.sweep_claim_key_after = None;
            }
        }
    }

    /// Examine one claimant deque front-to-back (fix3 B2): each
    /// claim pays one unit; tainted-era claims (filed before the
    /// quarantine stamp's TTL elapsed) pop into `dropped`. Claims
    /// file in pass order (the one production filing appends at the
    /// current pass, and the pass never decreases), so the first
    /// survivor ends the deque: every later claim is at least as
    /// fresh. It stays at the front, and the deque completes. The
    /// caller applies the drops. Returns whether the slice exhausted
    /// mid-deque (the unexamined claim returns to the front: only
    /// drops left before it, so the next slice examines it first).
    pub(super) fn sweep_prune_deque(
        &mut self,
        credit: &mut Credit,
        identity: &CallIdentity,
        key: &JournalDomainKey,
        quarantined_at: u64,
        dropped: &mut usize,
    ) -> bool {
        loop {
            let Some(mine) = self
                .claim_store
                .claims
                .edit()
                .get_mut(identity)
                .and_then(|claimants| claimants.get_mut(key))
            else {
                return false;
            };
            let Some(claim) = mine.pop_front() else {
                return false;
            };
            let Some(_unit) = credit.pay() else {
                mine.push_front(claim);
                return true;
            };
            if claim_survives_expiry(&claim, quarantined_at) {
                #[cfg(test)]
                assert!(
                    mine.iter()
                        .all(|later| claim_survives_expiry(later, quarantined_at)),
                    "claims file in pass order: every claim behind a survivor survives"
                );
                mine.push_front(claim);
                return false;
            }
            *dropped += 1;
        }
    }

    /// Purge one slice of one finalizing image's derived absences
    /// (fix3 B2): each entry pays one unit; neutral absences stay,
    /// state-changing ones remove. Absences inserted mid-drain
    /// describe fresh drops, so missing them is correct (they
    /// promote, never ride the lift). Returns whether the image's
    /// range completed.
    pub(super) fn sweep_purge_pending_slice(
        &mut self,
        credit: &mut Credit,
        image: (u64, u64),
    ) -> bool {
        loop {
            // A fresh range starts INCLUDED at the minimum native:
            // the default-floor form would exclude a native key of
            // exactly (0, 0) unpaid (caught by the exact-unit twin).
            let next = match self.taint.sweep_purge_after {
                None => self
                    .taint
                    .derived_absent
                    .range((
                        std::ops::Bound::Included((image, (0u64, 0u64))),
                        std::ops::Bound::Unbounded,
                    ))
                    .next()
                    .map(|(key, _)| *key),
                Some((_, floor)) => self
                    .taint
                    .derived_absent
                    .range((
                        std::ops::Bound::Excluded((image, floor)),
                        std::ops::Bound::Unbounded,
                    ))
                    .next()
                    .map(|(key, _)| *key),
            };
            let Some((entry_image, native)) = next else {
                return true;
            };
            if entry_image != image {
                return true;
            }
            let Some(_unit) = credit.pay() else {
                return false;
            };
            let removes = self
                .taint
                .derived_absent
                .get(&(image, native))
                .is_some_and(|function| !disposes_unclaimable_original(*function));
            if removes {
                self.taint.derived_absent.remove(&(image, native));
            }
            self.taint.sweep_purge_after = Some((image, native));
        }
    }

    /// Mark one slice of owed taint-overflow keys past the adapter
    /// cursor: each marked key charges one unit, the image cursor
    /// and per-image indices persist across yields, and completed
    /// images leave the pending set. Marks are idempotent (tainted
    /// sticks) and the refusal already published at enqueue, so
    /// yielding and resuming never double-applies and seals refuse
    /// throughout the drain. Returns true when nothing is owed.
    pub(crate) fn drain_taint_overflow_slice(&mut self, budget: &mut usize) -> bool {
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        while !self.taint.taint_overflow_pending.is_empty() {
            let Some(paid) = credit.pay() else {
                #[cfg(test)]
                self.harvest_recovery_units(&credit);
                return false;
            };
            self.taint_overflow_step(paid);
        }
        self.taint.taint_overflow_after = None;
        #[cfg(test)]
        self.harvest_recovery_units(&credit);
        true
    }
}
