//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;

owned_state! {
    /// Folded dropped pairs a late row could still revive.
    pub(crate) struct FoldedPairs {
        /// Cap-folded dropped pairs awaiting a possible revival, bounded
        /// by the tombstone bound: a revival past one of these files a
        /// disclosed gap instead of re-crediting. Gone-task folds evict
        /// first (a gone task cannot revive); a live eviction counts in
        /// `pair_fold_memory_overflow` and names the limit.
        pair_folded: HashMap<PairKey, FoldedPair>,
        /// Fold-loss latch per exact evicted pair: set when a live fold
        /// evicts past the bound. Only the evicted key's own
        /// revival-shaped staging with no fold memory files the
        /// fold-revival gap over the outer-bound window instead of
        /// re-crediting, then consumes the latch — a neighbor generation
        /// can neither take the gap nor burn it, so healthy keys stage
        /// normally. Capped at the prune bound; past the cap, evictions
        /// count on the class fallback below instead of growing this
        /// set. Cleared per domain at finish, like every other
        /// per-domain departed structure.
        pair_fold_lost: HashSet<PairKey>,
        /// Exact overflow tier for fold loss past the latch cap: keyed
        /// on the full evicted pair like the latch itself, capped at the
        /// same prune bound (reused, never raised). Only the recorded
        /// key's own revival consumes its unit; neighbors cannot take or
        /// burn it. Cleared per domain at finish.
        pair_fold_lost_overflow: HashSet<PairKey>,
        /// Fail-closed poison for fold loss past both exact tiers: a
        /// class here gaps every revival-shaped first staging without
        /// consuming anything, so uncertain pre-loss calls can never
        /// become positive attribution. Sticky until domain finish;
        /// bounded by the class key space, like the exact aggregate.
        pair_fold_lost_poisoned: HashSet<PairKeyClass>,
        /// Folded-key memory evictions past the bound (sticky,
        /// saturating; counted once). Window evictions are proven live;
        /// unvisited ones leave presumed-live without a probe. Each one
        /// latches its evicted key above.
        pair_fold_memory_overflow: u64,
        pair_fold_evict_cursor: Option<((u64, u32), usize)>,
        /// Pair targets examined by departed-caller folds (test count).
        #[cfg(test)]
        fold_pair_target_visits: u64,
        /// Pair recoveries examined by departed-caller folds (test count).
        #[cfg(test)]
        fold_pair_recovery_visits: u64,
        /// Pair targets dropped by caller folds (test count).
        #[cfg(test)]
        fold_pair_drop_visits: u64,
        /// Stranded pair recoveries settled by caller folds (test count).
        #[cfg(test)]
        fold_pair_settle_visits: u64,
    }
}

impl FoldedPairs {
    pub(crate) fn new() -> Self {
        Self {
            pair_folded: HashMap::new(),
            pair_fold_lost: HashSet::new(),
            pair_fold_lost_overflow: HashSet::new(),
            pair_fold_lost_poisoned: HashSet::new(),
            pair_fold_memory_overflow: 0,
            pair_fold_evict_cursor: None,
            #[cfg(test)]
            fold_pair_target_visits: 0,
            #[cfg(test)]
            fold_pair_recovery_visits: 0,
            #[cfg(test)]
            fold_pair_drop_visits: 0,
            #[cfg(test)]
            fold_pair_settle_visits: 0,
        }
    }

    /// The domain sends no more rows: none of its folded pairs can come
    /// back, and its latches must not hit a later domain's keys.
    pub(crate) fn domain_finished(&mut self, domain: NativeDomainId) {
        self.pair_folded
            .retain(|key, _| key.image.domain() != domain);
        self.pair_fold_lost
            .retain(|key| key.image.domain() != domain);
        self.pair_fold_lost_overflow
            .retain(|key| key.image.domain() != domain);
        self.pair_fold_lost_poisoned
            .retain(|class| class.domain != domain);
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> [crate::memory_counters::CounterRow; 4] {
        use crate::memory_counters::*;
        use std::mem::size_of;
        [
            counter_row(
                self.pair_folded.len(),
                size_of::<(PairKey, FoldedPair)>(),
                0,
            ),
            counter_row(
                self.pair_fold_lost.len(),
                size_of::<PairKey>(),
                HEAP_MAP_ENTRY,
            ),
            counter_row(
                self.pair_fold_lost_overflow.len(),
                size_of::<PairKey>(),
                HEAP_MAP_ENTRY,
            ),
            counter_row(
                self.pair_fold_lost_poisoned.len(),
                size_of::<PairKeyClass>(),
                HEAP_MAP_ENTRY,
            ),
        ]
    }

    /// A new decision for the pair makes its folded base stale.
    pub(crate) fn forget(&mut self, key: &PairKey) {
        self.pair_folded.remove(key);
    }

    /// The pair comes back and its base is known from elsewhere: neither the
    /// memory of its fold nor the loss of that memory says anything more.
    pub(crate) fn base_is_known(&mut self, key: &PairKey) {
        self.forget(key);
        self.pair_fold_lost.remove(key);
        self.pair_fold_lost_overflow.remove(key);
    }

    /// The folded base a revived pair must be disclosed past, taken once:
    /// exact while it is remembered, else 0 when the memory of this pair
    /// (or, past every bound, of its class) was lost. `advanced` marks a
    /// pair in mid-life, which is no revival.
    pub(crate) fn take_revival_base(&mut self, key: &PairKey, advanced: bool) -> Option<u64> {
        if let Some(folded) = self.pair_folded.remove(key) {
            return Some(folded.base);
        }
        if advanced {
            return None;
        }
        // Exact key first, both tiers: a neighbor generation shares the
        // image but never this latch. The class poison gaps without being
        // consumed, so one key can never burn another's protection.
        if self.pair_fold_lost.remove(key) || self.pair_fold_lost_overflow.remove(key) {
            return Some(0);
        }
        let class = PairKeyClass {
            domain: key.image.domain(),
            object: key.object,
        };
        self.pair_fold_lost_poisoned.contains(&class).then_some(0)
    }
}

/// Per-publication pair work for the departed-caller fold, indexed
/// once per retire call: live pair targets and stalled recoveries by
/// owning caller, plus recovery-order positions for O(1) removals.
/// The position map stays exact across the call's removals (every
/// swap updates the moved key), so no fold removal ever scans.
pub(in crate::discovery::engine::inventory_coordinator) struct PairFoldWork {
    pub(in crate::discovery::engine::inventory_coordinator) targets:
        HashMap<CallerId, Vec<PairKey>>,
    pub(in crate::discovery::engine::inventory_coordinator) recoveries:
        HashMap<CallerId, Vec<PairKey>>,
    pub(in crate::discovery::engine::inventory_coordinator) order_pos: HashMap<PairKey, usize>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Drop one departed caller's live pair targets (bound, pending or
    /// suspended) into the existing Dropped machinery: the staged
    /// absolute lands in the base exactly like a rejected drop, the
    /// held read and the stalled recovery leave with it, and the
    /// grace prune plus tombstones take it from there (late rows
    /// revive past the base; the tombstone names no caller). Without
    /// this a suspended pair pins its exited caller forever: nothing
    /// else resolves a dead caller's placement. Routine churn work,
    /// not a count decision, so no diagnostic record.
    pub(in crate::discovery::engine::inventory_coordinator) fn drop_caller_pairs_for_fold(
        &mut self,
        id: CallerId,
        pairs: &mut PairFoldWork,
    ) {
        let keys: Vec<PairKey> = pairs.targets.remove(&id).unwrap_or_default();
        for key in keys {
            self.drop_pair_target_for_fold(id, key, pairs);
        }
        // Dropped or pruned pairs keep their exact base for the grace
        // prune and revival, but their recoveries name this caller and
        // must settle here: left behind, per-pass servicing would cancel
        // and suspend them into live targets naming the folded caller,
        // rewriting the staged base to a watermark and clobbering any
        // revived pair. The settle discloses any withheld range and
        // removes the recovery without touching the base.
        let stranded: Vec<PairKey> = pairs.recoveries.remove(&id).unwrap_or_default();
        for key in stranded {
            self.settle_stranded_recovery_for_fold(key, pairs);
        }
    }

    /// Drop one pair target for a caller fold: its staged absolute
    /// lands in the dropped-pair machinery (revival intact), so no
    /// suspended pair pins the exited caller afterwards. A same-key
    /// recovery naming the same caller settles first (single owner:
    /// [`Self::settle_recovery_for_fold`]): suspend names the
    /// recovery's own caller, so target and recovery share the key by
    /// construction and the withheld prefix must disclose, never drop
    /// silently. A stuck recovery naming a different caller (a revival
    /// past it) stays for its own caller's fold; only its target drops
    /// here. This never touches `recoveries` or the service order
    /// directly — the settle owns both. The dropped pid names the
    /// folded caller.
    fn drop_pair_target_for_fold(
        &mut self,
        caller: CallerId,
        key: PairKey,
        pairs: &mut PairFoldWork,
    ) {
        #[cfg(test)]
        {
            self.folded_pairs.fold_pair_drop_visits =
                self.folded_pairs.fold_pair_drop_visits.saturating_add(1);
        }
        let target_caller = match self.pairs.pair_targets.get(&key) {
            Some(
                PairTarget::Bound { caller, .. }
                | PairTarget::Pending { caller, .. }
                | PairTarget::Suspended { caller, .. },
            ) => Some(*caller),
            Some(PairTarget::Dropped { .. }) | None => None,
        };
        if let Some(caller) = target_caller
            && self
                .recovery
                .recoveries
                .get(&key)
                .is_some_and(|recovery| recovery.caller() == caller)
        {
            // The held read belongs to this same caller (its live
            // target names it), so the settle gaps it with the
            // withheld prefix instead of dropping it.
            let held = self.pairs.pair_counts.get(&key).map(|held| held.read());
            self.settle_recovery_for_fold(key, held, pairs);
        }
        // Without a recovery the calls that are held and not in the row yet
        // are named here.
        let in_row = match self.pairs.pair_targets.get(&key) {
            Some(PairTarget::Bound { staged, .. } | PairTarget::Pending { staged, .. }) => {
                Some(*staged)
            }
            Some(PairTarget::Suspended { base, .. }) => Some(*base),
            Some(PairTarget::Dropped { .. }) | None => None,
        };
        let held = self.pairs.pair_counts.get(&key).map(|held| held.read());
        if let (Some(in_row), Some(held)) = (in_row, held) {
            self.name_uncounted_calls(caller, in_row, held.count, "");
        }
        let (base, base_since) = self.pair_drop_base(&key);
        let _ = self.take_pruned_pair_base(&key);
        let (pid, owner_start) = self.record_pid_and_start_or_unknown(caller);
        self.pairs.pair_targets.insert(
            key,
            PairTarget::Dropped {
                base,
                base_since,
                pid,
                owner_start,
            },
        );
        self.pairs.pair_counts.remove(&key);
        self.placement.forget(&key);
        // A reading that comes later still has an owner to be named with.
        let who = self.with_pid(caller);
        self.pairs.note_refused_pair(key, who, (base, base_since));
    }

    /// Whether an ended process may have calls that no reading brought yet:
    /// its row waits for a reading of all counters that began after the first
    /// attempt to fold it. Without one it waits no longer than the grace, and it does not
    /// wait when the callers fill half of their table, so that no new process
    /// is refused for it. What is read later is named in a gap.
    pub(in crate::discovery::engine::inventory_coordinator) fn last_calls_may_come(
        &mut self,
        id: CallerId,
        ended_ns: u64,
        now_ns: u64,
        pairs: &PairFoldWork,
    ) -> bool {
        let Some(capture) = self.coverage.capture().filter(|capture| !capture.stopped) else {
            return false;
        };
        let Some(last_ns) = capture.counters_last_ns else {
            return false;
        };
        if !pairs.targets.contains_key(&id)
            || now_ns.saturating_sub(ended_ns) >= EXEC_STATE_GRACE_NS
            || self.adapter.half_full()
        {
            return false;
        }
        let read_ns = capture.counters_read_ns;
        let seen_ns = self.fold.waits_since(id, last_ns);
        read_ns.is_none_or(|read_ns| read_ns <= seen_ns)
    }

    /// The single owner that removes a fold recovery: always settles
    /// first. Takes the recovery out of the map, discloses any
    /// withheld prefix through the retirement-count gap, drops a live
    /// same-caller target into Dropped, and leaves the service order
    /// exact. `held` is the key's held read exactly when it belongs to
    /// the recovery's caller (a live same-caller target); otherwise
    /// `None`, so a revived caller's read is never gapped here. Every
    /// fold path that ends a recovery calls this — never
    /// `recoveries.remove` directly.
    fn settle_recovery_for_fold(
        &mut self,
        key: PairKey,
        held: Option<PairCount>,
        pairs: &mut PairFoldWork,
    ) {
        let Some(recovery) = self.recovery.recoveries.remove(&key) else {
            return;
        };
        self.settle_pair_recovery(key, recovery, held, Some(pairs));
    }

    /// Settle one stranded recovery for a caller fold, disclosing any
    /// withheld range.
    fn settle_stranded_recovery_for_fold(&mut self, key: PairKey, pairs: &mut PairFoldWork) {
        #[cfg(test)]
        {
            self.folded_pairs.fold_pair_settle_visits =
                self.folded_pairs.fold_pair_settle_visits.saturating_add(1);
        }
        // Dropped pairs hold no read (the absorb path skips them);
        // a held read here belongs to a revived live caller for the
        // same key, never to this recovery, so settle does not gap it.
        self.settle_recovery_for_fold(key, None, pairs);
    }

    /// Record one live-fold eviction for its revival: the exact
    /// latch while it has room, else the exact overflow tier, else a
    /// fail-closed poison bit for the class. Callers already counted
    /// the overflow.
    pub(in crate::discovery::engine::inventory_coordinator) fn insert_fold_latch(
        &mut self,
        victim: PairKey,
    ) {
        if self.folded_pairs.pair_fold_lost.len() < self.pruned_pairs.cap() {
            self.folded_pairs.pair_fold_lost.insert(victim);
            return;
        }
        if self.folded_pairs.pair_fold_lost_overflow.len() < self.pruned_pairs.cap() {
            self.folded_pairs.pair_fold_lost_overflow.insert(victim);
            return;
        }
        self.folded_pairs
            .pair_fold_lost_poisoned
            .insert(PairKeyClass {
                domain: victim.image.domain(),
                object: victim.object,
            });
    }

    /// Pre-evict room for this pass's folded rows, once per pass: one
    /// snapshot sorted oldest-first, one rotated window of liveness
    /// probes (gone folds leave silently), then the oldest visited
    /// folds leave counted-and-latched until the shortfall is
    /// covered — all without further probes. Unvisited folds wait
    /// for the next pass's rotation; the due loop below only
    /// inserts. Quiet passes (no shortfall) skip the sweep entirely:
    /// no snapshot, no probes. The shortfall assumes every expected
    /// fold grows the map, so a pass that also tombstones rebound
    /// keys may over-evict slightly — every eviction is still
    /// counted, never silent.
    pub(in crate::discovery::engine::inventory_coordinator) fn preevict_folded_room(
        &mut self,
        folds_expected: usize,
        gone_memo: &mut HashMap<u32, bool>,
        start_memo: &mut HashMap<u32, Option<u64>>,
    ) {
        let shortfall = self
            .folded_pairs
            .pair_folded
            .len()
            .saturating_add(folds_expected)
            .saturating_sub(self.pruned_pairs.cap());
        if shortfall == 0 {
            return;
        }
        // Total order even for small maps: pops below take the oldest
        // first, and rotation windows are stamp-ordered too.
        let mut candidates: Vec<(PairKey, u64, u32)> = self
            .folded_pairs
            .pair_folded
            .iter()
            .map(|(candidate, folded)| (*candidate, folded.folded_since, folded.pid))
            .collect();
        candidates.sort_by_key(|a| (a.1, a.2));
        let (start, end) = Self::rotate_sweep_window(
            &mut candidates,
            &mut self.folded_pairs.pair_fold_evict_cursor,
        );
        let source = self.adapter.source();
        let mut gone_victims = Vec::new();
        for (candidate, _, candidate_pid) in &candidates[start..end] {
            let owner_start = self
                .folded_pairs
                .pair_folded
                .get(candidate)
                .and_then(|folded| folded.owner_start);
            if Self::tombstone_owner_gone(
                gone_memo,
                start_memo,
                source,
                *candidate_pid,
                owner_start,
            ) {
                gone_victims.push(*candidate);
            }
        }
        for victim in &gone_victims {
            self.folded_pairs.pair_folded.remove(victim);
        }
        // Silent evictions may have covered the shortfall; otherwise
        // the oldest visited folds leave counted-and-latched (an
        // impossible revival stays impossible), oldest first, without
        // new probes — then unvisited oldest-first, same counting.
        let mut shortfall = self
            .folded_pairs
            .pair_folded
            .len()
            .saturating_add(folds_expected)
            .saturating_sub(self.pruned_pairs.cap());
        for pos in (start..end).chain(0..start).chain(end..candidates.len()) {
            if shortfall == 0 {
                break;
            }
            let (victim, _, _) = candidates[pos];
            if self.folded_pairs.pair_folded.remove(&victim).is_none() {
                continue;
            }
            self.folded_pairs.pair_fold_memory_overflow = self
                .folded_pairs
                .pair_fold_memory_overflow
                .saturating_add(1);
            self.insert_fold_latch(victim);
            shortfall -= 1;
        }
    }

    /// Remember one aggregate-folded dropped pair for its revival.
    /// Room was pre-evicted once per pass before the due loop; the
    /// fallback below only fires if prediction drifted, so the map
    /// holds its bound by construction either way. Never probes: all
    /// liveness for the pass happened in the pre-eviction window.
    pub(in crate::discovery::engine::inventory_coordinator) fn remember_folded_pair(
        &mut self,
        key: PairKey,
        (pid, owner_start): (u32, Option<u64>),
        base: u64,
        now_ns: u64,
    ) {
        if self.folded_pairs.pair_folded.len() >= self.pruned_pairs.cap()
            && let Some(victim) = self.folded_pairs.pair_folded.keys().next().copied()
        {
            self.folded_pairs.pair_folded.remove(&victim);
            self.folded_pairs.pair_fold_memory_overflow = self
                .folded_pairs
                .pair_fold_memory_overflow
                .saturating_add(1);
            self.insert_fold_latch(victim);
        }
        self.folded_pairs.pair_folded.insert(
            key,
            FoldedPair {
                pid,
                folded_since: now_ns,
                base,
                owner_start,
            },
        );
    }

    /// Folded-key memory evictions past the bound (each counted once,
    /// when the memory leaves the map; unvisited evictions are
    /// presumed live).
    pub(crate) fn pair_fold_memory_overflow(&self) -> u64 {
        self.folded_pairs.pair_fold_memory_overflow
    }

    /// Test-only: folded-key memory evictions of live tasks.
    #[cfg(test)]
    pub(crate) fn pair_fold_memory_overflow_for_test(&self) -> u64 {
        self.folded_pairs.pair_fold_memory_overflow
    }

    /// Test-only: pair targets examined by departed-caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_target_visits_for_test(&self) -> u64 {
        self.folded_pairs.fold_pair_target_visits
    }

    /// Test-only: pair recoveries examined by departed-caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_recovery_visits_for_test(&self) -> u64 {
        self.folded_pairs.fold_pair_recovery_visits
    }

    /// Test-only: pair targets dropped by caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_drop_visits_for_test(&self) -> u64 {
        self.folded_pairs.fold_pair_drop_visits
    }

    /// Test-only: stranded pair recoveries settled by caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_settle_visits_for_test(&self) -> u64 {
        self.folded_pairs.fold_pair_settle_visits
    }

    /// Index one retire call's pair work by owning caller, plus
    /// recovery-order positions: one scan of each pair table per
    /// publication, never one full scan per caller. Counts every
    /// examined row through `unit` and aborts (`None`) when it asks;
    /// the index is pure, so the caller requeues and rebuilds.
    pub(in crate::discovery::engine::inventory_coordinator) fn pair_fold_work(
        &mut self,
        mut unit: impl FnMut() -> bool,
    ) -> Option<PairFoldWork> {
        let mut targets: HashMap<CallerId, Vec<PairKey>> = HashMap::new();
        for (key, target) in &self.pairs.pair_targets {
            #[cfg(test)]
            {
                self.folded_pairs.fold_pair_target_visits =
                    self.folded_pairs.fold_pair_target_visits.saturating_add(1);
            }
            if unit() {
                return None;
            }
            match target {
                PairTarget::Bound { caller, .. }
                | PairTarget::Pending { caller, .. }
                | PairTarget::Suspended { caller, .. } => {
                    targets.entry(*caller).or_default().push(*key);
                }
                PairTarget::Dropped { .. } => {}
            }
        }
        let mut recoveries: HashMap<CallerId, Vec<PairKey>> = HashMap::new();
        for (key, recovery) in &self.recovery.recoveries {
            #[cfg(test)]
            {
                self.folded_pairs.fold_pair_recovery_visits = self
                    .folded_pairs
                    .fold_pair_recovery_visits
                    .saturating_add(1);
            }
            if unit() {
                return None;
            }
            recoveries.entry(recovery.caller()).or_default().push(*key);
        }
        let mut order_pos: HashMap<PairKey, usize> = HashMap::new();
        for (pos, key) in self.recovery.recovery_order.iter().enumerate() {
            order_pos.insert(*key, pos);
            if unit() {
                return None;
            }
        }
        Some(PairFoldWork {
            targets,
            recoveries,
            order_pos,
        })
    }

    /// Remove one key from the recovery service order through the
    /// fold's position index: the same swap-remove plus cursor fixup
    /// as the linear search, at O(1).
    pub(in crate::discovery::engine::inventory_coordinator) fn remove_fold_order_key(
        &mut self,
        pairs: &mut PairFoldWork,
        key: &PairKey,
    ) {
        let Some(pos) = pairs.order_pos.remove(key) else {
            return;
        };
        if self.recovery.recovery_order.get(pos) != Some(key) {
            // Defensive: the index desynced (it never does — every
            // swap below updates the moved key); fall back to the
            // linear search to stay exact.
            let Some(pos) = self
                .recovery
                .recovery_order
                .iter()
                .position(|keyed| keyed == key)
            else {
                return;
            };
            #[cfg(test)]
            {
                self.recovery.recovery_order_search_visits = self
                    .recovery
                    .recovery_order_search_visits
                    .saturating_add(pos as u64 + 1);
            }
            self.recovery.recovery_order.swap_remove(pos);
            if self.recovery.recovery_cursor > pos {
                self.recovery.recovery_cursor -= 1;
            }
            self.recovery.recovery_cursor %= self.recovery.recovery_order.len().max(1);
            return;
        }
        self.recovery.recovery_order.swap_remove(pos);
        if let Some(moved) = self.recovery.recovery_order.get(pos) {
            pairs.order_pos.insert(*moved, pos);
        }
        if self.recovery.recovery_cursor > pos {
            self.recovery.recovery_cursor -= 1;
        }
        self.recovery.recovery_cursor %= self.recovery.recovery_order.len().max(1);
    }
}
