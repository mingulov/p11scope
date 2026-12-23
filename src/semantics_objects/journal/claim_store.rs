//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

owned_state! {
    /// Admitted invocation claims, their per-key index and the prune state.
    pub(super) struct ClaimStore {
        /// Live (filed, unconverted) claims per domain key (fix3 B2):
        /// the mint counts one doomed key's orphans with one probe
        /// instead of scanning the whole claim store per doomed key
        /// (INV-2). Maintained at every claim-store mutation (file,
        /// consume, sweep prune, dead prune, void wipe); zero-count
        /// keys leave the map. Every test mint differentially checks
        /// it against a full scan.
        claims_by_key: BTreeMap<JournalDomainKey, usize>,
        /// Exact physical invocation claims, qualified by native domain,
        /// image, caller/router and era authority. A deque represents
        /// duplicate/colliding inputs only; conversion never selects a
        /// winner by FIFO rank. Counts remain bounded by unsettled work.
        claims:
            Tracked<BTreeMap<CallIdentity, BTreeMap<JournalDomainKey, VecDeque<AdmittedJournalClaim>>>>,
        claim_counts: usize,
        /// Whether a live-to-dead key transition (or a claim pushed for a
        /// dead key) happened since the last prune: the prune runs only
        /// then. Liveness is monotone-decreasing (death flags and image
        /// taints are sticky, keys are never removed, sightings never insert
        /// under overflow), so a clean flag proves the prune would drop
        /// nothing.
        claims_prune_dirty: bool,
        /// Test-only per-claim cost counters: retained-scan visits, claim
        /// calls and prune runs. Production pays nothing for these.
        #[cfg(test)]
        test_claim_scan_visits: usize,
        #[cfg(test)]
        test_claim_calls: u64,
        #[cfg(test)]
        test_prune_runs: u64,
        /// Test-only phase trace: `None` (off) by default; `Some` records
        /// one sample per claim while enabled.
        #[cfg(test)]
        test_phase_trace: Option<Vec<TestPhaseSample>>,
        /// Test-only prune-skip oracle: off by default; when on, every
        /// skipped prune re-scans all claims to prove it would drop
        /// nothing. The scan is O(claims) per claim, so it stays behind
        /// this switch instead of taxing every test and wall-time probe.
        #[cfg(test)]
        test_prune_oracle: bool,
    }
}

impl ClaimStore {
    pub(super) fn claims(
        &self,
    ) -> &Tracked<BTreeMap<CallIdentity, BTreeMap<JournalDomainKey, VecDeque<AdmittedJournalClaim>>>>
    {
        &self.claims
    }

    pub(super) fn claim_count(&self) -> usize {
        self.claim_counts
    }

    /// The per-key index of filed claims.
    pub(super) fn by_key(&self) -> &BTreeMap<JournalDomainKey, usize> {
        &self.claims_by_key
    }

    /// Whether dead keys' claims may be there to prune.
    pub(super) fn prune_due(&self) -> bool {
        self.claims_prune_dirty
    }

    pub(super) fn mark_prune_due(&mut self) {
        self.claims_prune_dirty = true;
    }

    /// A key changed state; `lived` says it could still seal before.
    pub(super) fn note_key_death(&mut self, lived: bool) {
        self.claims_prune_dirty |= lived;
    }

    /// File one claim under its identity and key.
    pub(super) fn file(
        &mut self,
        identity: CallIdentity,
        key: JournalDomainKey,
        claim: AdmittedJournalClaim,
    ) {
        let mine = self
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
        self.claim_counts += 1;
        self.index_claim(key);
    }

    /// Take the oldest claim one key filed under an identity.
    pub(super) fn pop(
        &mut self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<AdmittedJournalClaim> {
        let mut vacated = false;
        let mut popped = None;
        if let Some(claimants) = self.claims.edit().get_mut(identity) {
            if let Some(ordinals) = claimants.get_mut(&key) {
                popped = ordinals.pop_front();
                if popped.is_some() {
                    self.claim_counts -= 1;
                }
                if ordinals.is_empty() {
                    claimants.remove(&key);
                }
            }
            vacated = claimants.is_empty();
        }
        if popped.is_some() {
            self.unindex_claim(key);
        }
        if vacated {
            self.claims.edit().remove(identity);
        }
        popped
    }

    /// Drop everything one key filed under an identity, returning how many.
    pub(super) fn drop_claimant(
        &mut self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<usize> {
        let removed = self.claims.edit().get_mut(identity)?.remove(&key)?.len();
        self.claim_counts = self.claim_counts.saturating_sub(removed);
        self.unindex_claims(key, removed);
        Some(removed)
    }

    /// Drop an identity whose claimants are all gone.
    pub(super) fn drop_identity(&mut self, identity: &CallIdentity) {
        self.claims.edit().remove(identity);
    }

    /// Keep only live keys' claims and rebuild the index and count.
    pub(super) fn retain_live(&mut self, live: &BTreeSet<JournalDomainKey>) {
        self.claims.edit().retain(|_, claimants| {
            claimants.retain(|key, _| live.contains(key));
            !claimants.is_empty()
        });
        // The prune rebuilds the per-key claim index in its
        // existing recount pass (fix3 B2): no new scan.
        self.claims_by_key.clear();
        let mut recount = 0usize;
        for claimants in self.claims.values() {
            for (key, mine) in claimants {
                recount += mine.len();
                if !mine.is_empty() {
                    *self.claims_by_key.entry(*key).or_insert(0) += mine.len();
                }
            }
        }
        self.claim_counts = recount;
        self.claims_prune_dirty = false;
    }

    /// Drop every claim (bulk frees).
    pub(super) fn clear(&mut self) {
        self.claims.edit().clear();
        self.claims_by_key.clear();
        self.claim_counts = 0;
    }

    /// Account claims the expiry sweep popped from one key's deque.
    pub(super) fn note_expired(&mut self, key: JournalDomainKey, dropped: usize) {
        for _ in 0..dropped {
            self.claim_counts -= 1;
            self.unindex_claim(key);
        }
    }

    /// Remove an emptied deque, then an emptied identity (true when it left).
    pub(super) fn vacate(&mut self, identity: &CallIdentity, key: JournalDomainKey) -> bool {
        let vacated_key = self
            .claims
            .get(identity)
            .and_then(|claimants| claimants.get(&key))
            .is_some_and(VecDeque::is_empty);
        if vacated_key && let Some(claimants) = self.claims.edit().get_mut(identity) {
            claimants.remove(&key);
        }
        if self.claims.get(identity).is_some_and(BTreeMap::is_empty) {
            self.claims.edit().remove(identity);
            return true;
        }
        false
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
    pub(super) fn drop_expired_claims(
        &mut self,
        credit: &mut Credit,
        identity: &CallIdentity,
        key: &JournalDomainKey,
        quarantined_at: u64,
        dropped: &mut usize,
    ) -> bool {
        loop {
            let Some(mine) = self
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

    /// Count one filed claim under its key (fix3 B2).
    pub(super) fn index_claim(&mut self, key: JournalDomainKey) {
        *self.claims_by_key.entry(key).or_insert(0) += 1;
    }

    /// Drop one consumed/pruned claim from its key's count (fix3
    /// B2); zero-count keys leave the map. Fail loud on drift:
    /// every test mint differentially checks this index against a
    /// full scan, so production drift is a bug, never a count.
    fn unindex_claim(&mut self, key: JournalDomainKey) {
        let count = self
            .claims_by_key
            .get_mut(&key)
            .expect("removed claim was indexed");
        *count -= 1;
        if *count == 0 {
            self.claims_by_key.remove(&key);
        }
    }

    /// Drop several removed claims from one key's count (fix3 B2).
    fn unindex_claims(&mut self, key: JournalDomainKey, removed: usize) {
        let count = self
            .claims_by_key
            .get_mut(&key)
            .expect("removed claims were indexed");
        *count -= removed;
        if *count == 0 {
            self.claims_by_key.remove(&key);
        }
    }

    pub(super) fn new() -> Self {
        Self {
            claims_by_key: BTreeMap::new(),
            claims: Tracked::new(BTreeMap::new()),
            claim_counts: 0,
            claims_prune_dirty: false,
            #[cfg(test)]
            test_claim_scan_visits: 0,
            #[cfg(test)]
            test_claim_calls: 0,
            #[cfg(test)]
            test_prune_runs: 0,
            #[cfg(test)]
            test_phase_trace: None,
            #[cfg(test)]
            test_prune_oracle: false,
        }
    }
}
