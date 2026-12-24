//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;

owned_state! {
    /// Exact bases of dropped pairs that left the target table.
    pub(crate) struct PrunedPairs {
        /// Dropped pair bases pruned out of `pair_targets`, bounded. A late
        /// row for one of these pairs still rebases past this exact base,
        /// so pruning never double-counts it. Past the bound a due row is
        /// folded into `pair_dropped_totals` and `pair_prune_overflow`
        /// counts it once, so neither the map nor the counters grow.
        /// Tombstones past the keep window drain on the same pass only
        /// for gone tasks whose base is past the window too (counted in
        /// the same overflow); a live task's tombstone stays for its
        /// late revival, and the stop-time domain finish stays as the
        /// backstop.
        pair_dropped_tombstones: HashMap<PairKey, PrunedPairBase>,
        /// Resume cursors for the two victim sweeps (tombstone
        /// eviction, folded-memory eviction): same
        /// `((stamp, pid), tie-skip)` rotation as the age drain, so a
        /// sweep that cannot finish in one pass resumes instead of
        /// re-scanning its head forever.
        pair_evict_cursor: Option<((u64, u32), usize)>,
        /// Exact aggregate of pruned dropped-pair bases per key class
        /// (domain and object): rows and saturating base total. Counts stay
        /// exact when the per-pair rows leave the map.
        pair_dropped_totals: HashMap<PairKeyClass, DroppedPairTotal>,
        /// Dropped rows folded into `pair_dropped_totals` because the
        /// tombstone bound was full (sticky, saturating; counted once).
        pair_prune_overflow: u64,
        pair_prune_cap: usize,
        /// Resume position of the age-drain rotation: the last drain-order
        /// position visited (`(pruned_since, pid)`) plus how many entries
        /// at that position were consumed. `None` starts (or restarts)
        /// from the oldest. Expired tombstones past the per-pass visit
        /// bound wait for later passes instead of stalling this one.
        pair_drain_cursor: Option<((u64, u32), usize)>,
    }
}

impl PrunedPairs {
    pub(crate) fn new() -> Self {
        Self {
            pair_dropped_tombstones: HashMap::new(),
            pair_evict_cursor: None,
            pair_dropped_totals: HashMap::new(),
            pair_prune_overflow: 0,
            pair_prune_cap: MAX_PRUNED_PAIR_TOMBSTONES,
            pair_drain_cursor: None,
        }
    }

    /// How many pruned pairs may be remembered.
    pub(crate) fn cap(&self) -> usize {
        self.pair_prune_cap
    }

    /// The exact base a pruned pair resumes from, if it is remembered.
    pub(crate) fn base_of(&self, key: &PairKey) -> Option<&PrunedPairBase> {
        self.pair_dropped_tombstones.get(key)
    }

    /// The domain sends no more rows: none of its pairs can come back.
    pub(crate) fn domain_finished(&mut self, domain: NativeDomainId) {
        self.pair_dropped_tombstones
            .retain(|key, _| key.image.domain() != domain);
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> [crate::memory_counters::CounterRow; 2] {
        use crate::memory_counters::*;
        use std::mem::size_of;
        [
            counter_row(
                self.pair_dropped_tombstones.len(),
                size_of::<(PairKey, PrunedPairBase)>(),
                0,
            ),
            counter_row(
                self.pair_dropped_totals.len(),
                size_of::<(PairKeyClass, DroppedPairTotal)>(),
                0,
            ),
        ]
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Take one pruned dropped-pair tombstone back into the live map
    /// (revival or re-drop): the base is about to be represented by the
    /// target row again, so folding it out of the class aggregate here
    /// keeps `sum(live targets) + aggregate` exact and lets a later
    /// re-prune count the base exactly once.
    pub(in crate::discovery::engine::inventory_coordinator) fn take_pruned_pair_base(
        &mut self,
        key: &PairKey,
    ) -> Option<PrunedPairBase> {
        // No fold-memory touch here: tombstone and fold memory are
        // mutually exclusive (tombstone insert clears the memory, a
        // fold inserts only without a tombstone), so a taken
        // tombstone implies absent memory, and an absent tombstone
        // must leave the memory for the revival staging to consume.
        let pruned = self.pruned_pairs.pair_dropped_tombstones.remove(key)?;
        let class = PairKeyClass {
            domain: key.image.domain(),
            object: key.object,
        };
        let mut empty = false;
        if let Some(total) = self.pruned_pairs.pair_dropped_totals.get_mut(&class) {
            total.rows = total.rows.saturating_sub(1);
            total.base = total.base.saturating_sub(pruned.base);
            empty = total.rows == 0;
        }
        if empty {
            self.pruned_pairs.pair_dropped_totals.remove(&class);
        }
        Some(pruned)
    }

    /// Exact aggregate of pruned dropped-pair rows and their absolute
    /// bases, folded per key class (published as evidence that pruning
    /// never forgets a base).
    pub(crate) fn pruned_pair_totals(&self) -> (u64, u64) {
        self.pruned_pairs
            .pair_dropped_totals
            .values()
            .fold((0u64, 0u64), |(rows, base), total| {
                (
                    rows.saturating_add(total.rows),
                    base.saturating_add(total.base),
                )
            })
    }

    /// Dropped pair rows folded out of the exact tombstone map —
    /// past the tombstone bound, or past the keep window for a gone
    /// task (each counted once, when it leaves the map).
    pub(crate) fn pair_prune_overflow(&self) -> u64 {
        self.pruned_pairs.pair_prune_overflow
    }

    /// Test-only: summed bases in the departed dropped-pair aggregate.
    #[cfg(test)]
    pub(crate) fn dropped_pair_base_total_for_test(&self) -> u64 {
        self.pruned_pairs
            .pair_dropped_totals
            .values()
            .map(|total| total.base)
            .sum()
    }

    /// Test-only: pruned dropped-pair tombstones remembered.
    #[cfg(test)]
    pub(crate) fn dropped_pair_tombstones_for_test(&self) -> usize {
        self.pruned_pairs.pair_dropped_tombstones.len()
    }

    /// Test-only: dropped rows the tombstone bound kept in the map.
    #[cfg(test)]
    pub(crate) fn pair_prune_overflow_for_test(&self) -> u64 {
        self.pruned_pairs.pair_prune_overflow
    }

    /// Test-only: shrink the pruned dropped-pair tombstone bound.
    #[cfg(test)]
    pub(crate) fn set_pair_prune_cap_for_test(&mut self, cap: usize) {
        self.pruned_pairs.pair_prune_cap = cap;
    }

    /// Drops one pair's counts (C7 C4): binder-unbound, or no module at
    /// all — held and later counts never publish. The drop still
    /// remembers the held absolute, so a later row rebinds past it
    /// instead of attributing pre-drop calls to a new owner (round 4,
    /// rebind).
    /// One pair's staged absolute for a drop: the held read, else a
    /// pruned tombstone, else the target itself. Shared by count
    /// rejection and the departed fold so both land the same base.
    pub(in crate::discovery::engine::inventory_coordinator) fn pair_drop_base(
        &self,
        key: &PairKey,
    ) -> (u64, u64) {
        self.pairs
            .pair_counts
            .get(key)
            .map(|count| (count.count, count.anchor_ns))
            .or_else(|| {
                self.pruned_pairs
                    .pair_dropped_tombstones
                    .get(key)
                    .map(|pruned| (pruned.base, pruned.base_since))
            })
            .or_else(|| match self.pairs.pair_targets.get(key) {
                Some(
                    PairTarget::Pending {
                        base, base_since, ..
                    }
                    | PairTarget::Bound {
                        base, base_since, ..
                    }
                    | PairTarget::Dropped {
                        base, base_since, ..
                    }
                    | PairTarget::Suspended {
                        base, base_since, ..
                    },
                ) => Some((*base, *base_since)),
                None => None,
            })
            .unwrap_or((0, 0))
    }

    pub(in crate::discovery::engine::inventory_coordinator) fn drop_pair_count(
        &mut self,
        row: &WitnessRow,
        reason: DiagnosticReason,
    ) -> u64 {
        let key = PairKey::of(row);
        let (base, base_since) = self.pair_drop_base(&key);
        if let Some(recorder) = self.diag.recorder() {
            let held = self.pairs.pair_counts.get(&key).map(|held| held.read());
            let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision)
                .with_pair(key.diagnostic_key());
            record.pid = Some(row.host_tgid);
            record.decision = Some(DiagnosticDecision::Rejected);
            record.reason = Some(reason);
            record.absolute = Some(base);
            record.through = Some(base);
            record.context_unavailable = true;
            if let Some(held) = held {
                record.pre = Some(held.anchor_ns);
                record.post = Some(held.last_ns);
                record.observation_ref = nonzero_ref(held.diagnostic_observation);
                record.transition_ref = nonzero_ref(held.diagnostic_transition);
            }
            recorder.record(record);
        }
        let _ = self.take_pruned_pair_base(&key);
        // Row-based drops name no caller (the row never bound one), so
        // the owning generation is unknown: reuse keeps today's delay.
        let pid = row.host_tgid;
        self.pairs.pair_targets.insert(
            key,
            PairTarget::Dropped {
                base,
                base_since,
                pid,
                owner_start: None,
            },
        );
        self.pairs.pair_counts.remove(&key);
        base
    }

    /// The owning pid and generation for a freshly dropped base: the
    /// named caller's record pid and admission start time, or unknown
    /// (0, `None`) when its record is already gone. A folded record
    /// names a departed task, so the age drain treats unknown like
    /// gone; every live drop resolves a real pid.
    pub(in crate::discovery::engine::inventory_coordinator) fn record_pid_and_start_or_unknown(
        &self,
        caller: CallerId,
    ) -> (u32, Option<u64>) {
        self.adapter
            .record(caller)
            .map(|record| (record.pid, record.start_time))
            .unwrap_or((0, None))
    }

    /// Whether a tombstone-owning pid is gone: pid 0 (the record was
    /// already gone when the pair dropped) reads like gone without a
    /// source read. A live pid names the owner only while its start
    /// time still matches the owner's admission start: a mismatch is
    /// pid reuse, so the owner is gone even though the pid lives.
    /// Unknown starts keep the pid verdict (fail-closed: a live owner
    /// is never evicted). The liveness half memoizes through the pass
    /// memo and the current start through the pass start memo; the
    /// reuse verdict stays out of both (a successor's own tombstone
    /// for the same pid must still read live), so callers read the
    /// return value, never a memo. Rows without an expected start read
    /// nothing. The single rule for the age drain, the gone-first
    /// eviction sweep, and folded-memory eviction alike.
    pub(in crate::discovery::engine::inventory_coordinator) fn tombstone_owner_gone(
        memo: &mut HashMap<u32, bool>,
        start_memo: &mut HashMap<u32, Option<u64>>,
        source: &Source,
        pid: u32,
        owner_start: Option<u64>,
    ) -> bool {
        if pid == 0 {
            memo.insert(0, true);
            return true;
        }
        if *memo.entry(pid).or_insert_with(|| source.gone(pid)) {
            return true;
        }
        let Some(expected) = owner_start else {
            return false;
        };
        let current = *start_memo
            .entry(pid)
            .or_insert_with(|| source.start_time(pid));
        current.is_some_and(|current| current != expected)
    }

    /// Prune dropped pair targets whose base is older than the grace
    /// into the exact per-class aggregate. A tombstone keeps the base
    /// so a late revival rebases past it; past the tombstone bound the
    /// row is folded into the same exact aggregate and the overflow
    /// counts it once, so `pair_targets` never grows without bound and
    /// no base is forgotten silently (only exact per-pair revival is
    /// lost, and the published overflow count says so). A tombstone
    /// past the keep window drains on the same pass only for a gone
    /// task whose base is past the window too (its base already
    /// joined the aggregate at prune time): the overflow counts each
    /// age fold once, so the tombstone map stays flat under churn
    /// instead of living until domain stop, while a live task's
    /// tombstone stays for its late revival.
    pub(in crate::discovery::engine::inventory_coordinator) fn prune_dropped_pair_targets(
        &mut self,
        now_ns: u64,
        gone_memo: &mut HashMap<u32, bool>,
        start_memo: &mut HashMap<u32, Option<u64>>,
    ) {
        // Gone-first room: when the tombstone map is full, evict
        // gone-task tombstones (a gone task cannot revive) so due
        // rows keep exact tombstones instead of folding. One sweep
        // bound of tombstones per pass, oldest first, resuming past
        // the cursor; each eviction counts like any fold.
        if self.pruned_pairs.pair_dropped_tombstones.len() >= self.pruned_pairs.pair_prune_cap {
            let mut candidates: Vec<(PairKey, u64, u32)> = self
                .pruned_pairs
                .pair_dropped_tombstones
                .iter()
                .map(|(key, tomb)| (*key, tomb.pruned_since, tomb.pid))
                .collect();
            let (start, end) = Self::rotate_sweep_window(
                &mut candidates,
                &mut self.pruned_pairs.pair_evict_cursor,
            );
            let source = self.adapter.source();
            let mut victims = Vec::new();
            for (key, _, pid) in &candidates[start..end] {
                let owner_start = self
                    .pruned_pairs
                    .pair_dropped_tombstones
                    .get(key)
                    .and_then(|tomb| tomb.owner_start);
                if Self::tombstone_owner_gone(gone_memo, start_memo, source, *pid, owner_start) {
                    victims.push(*key);
                }
            }
            let evicted: HashSet<PairKey> = victims.iter().copied().collect();
            if !evicted.is_empty() {
                self.name_calls_after_refusal(|key| evicted.contains(key));
            }
            for key in victims {
                self.pruned_pairs.pair_dropped_tombstones.remove(&key);
                self.pruned_pairs.pair_prune_overflow =
                    self.pruned_pairs.pair_prune_overflow.saturating_add(1);
            }
        }
        let due: Vec<PairKey> = self
            .pairs
            .pair_targets
            .iter()
            .filter_map(|(key, target)| match target {
                PairTarget::Dropped { base_since, .. }
                    if now_ns.saturating_sub(*base_since) >= EXEC_STATE_GRACE_NS =>
                {
                    Some(*key)
                }
                _ => None,
            })
            .collect();
        // Fold room, once per pass: rows that cannot tombstone will
        // fold, so pre-evict for exactly those (plus any overhang)
        // with one window of probes; the due loop then only inserts.
        let folds_expected = due.len().saturating_sub(
            self.pruned_pairs
                .pair_prune_cap
                .saturating_sub(self.pruned_pairs.pair_dropped_tombstones.len()),
        );
        self.preevict_folded_room(folds_expected, gone_memo, start_memo);
        let mut forgotten = HashSet::new();
        for key in due {
            let Some(PairTarget::Dropped {
                base,
                base_since,
                pid,
                owner_start,
            }) = self.pairs.pair_targets.get(&key)
            else {
                continue;
            };
            let (base, base_since, pid, owner_start) = (*base, *base_since, *pid, *owner_start);
            self.pairs.pair_targets.remove(&key);
            let class = PairKeyClass {
                domain: key.image.domain(),
                object: key.object,
            };
            let total = self
                .pruned_pairs
                .pair_dropped_totals
                .entry(class)
                .or_default();
            total.rows = total.rows.saturating_add(1);
            total.base = total.base.saturating_add(base);
            // One due row leaves the map here exactly once: the
            // tombstone keeps the exact base while the bound has room,
            // otherwise the row is aggregate-only and counted, and its
            // key is remembered so a later revival files a disclosed
            // gap instead of re-crediting.
            if self.pruned_pairs.pair_dropped_tombstones.len() < self.pruned_pairs.pair_prune_cap {
                self.folded_pairs.forget(&key);
                self.pruned_pairs.pair_dropped_tombstones.insert(
                    key,
                    PrunedPairBase {
                        base,
                        base_since,
                        pruned_since: now_ns,
                        pid,
                        owner_start,
                    },
                );
            } else {
                self.pruned_pairs.pair_prune_overflow =
                    self.pruned_pairs.pair_prune_overflow.saturating_add(1);
                // What is named below is told too, if the pair comes back.
                let (caller, read) = self.pairs.read_after_refusal(&key);
                let told = read.max(base);
                self.remember_folded_pair(key, caller, (pid, owner_start), told, now_ns);
                forgotten.insert(key);
            }
        }
        if !forgotten.is_empty() {
            self.name_calls_after_refusal(|key| forgotten.contains(key));
        }
        // Age drain: a tombstone past the keep window leaves the map
        // only for a gone task whose base is past the window too; the
        // base stays in the exact aggregate, and the overflow counts
        // each age fold once, like a bound fold. Liveness resolves
        // through the pass memo shared with the binder and EXEC
        // stash; rotation matches both victim sweeps.
        let mut expired: Vec<(PairKey, u64, u32)> = self
            .pruned_pairs
            .pair_dropped_tombstones
            .iter()
            .filter(|(_, tomb)| {
                now_ns.saturating_sub(tomb.pruned_since) >= PAIR_TOMBSTONE_KEEP_NS
                    && now_ns.saturating_sub(tomb.base_since) >= PAIR_TOMBSTONE_KEEP_NS
            })
            .map(|(key, tomb)| (*key, tomb.pruned_since, tomb.pid))
            .collect();
        let (start, end) =
            Self::rotate_sweep_window(&mut expired, &mut self.pruned_pairs.pair_drain_cursor);
        let source = self.adapter.source();
        let mut victims = HashSet::new();
        for (key, _, pid) in &expired[start..end] {
            let owner_start = self
                .pruned_pairs
                .pair_dropped_tombstones
                .get(key)
                .and_then(|tomb| tomb.owner_start);
            if Self::tombstone_owner_gone(gone_memo, start_memo, source, *pid, owner_start) {
                victims.insert(*key);
            }
        }
        if !victims.is_empty() {
            self.name_calls_after_refusal(|key| victims.contains(key));
        }
        let mut drained = 0u64;
        for key in victims {
            self.pruned_pairs.pair_dropped_tombstones.remove(&key);
            drained = drained.saturating_add(1);
        }
        self.pruned_pairs.pair_prune_overflow = self
            .pruned_pairs
            .pair_prune_overflow
            .saturating_add(drained);
    }

    /// One rotation step over a drain-ordered `(key, stamp, pid)`
    /// snapshot: sorts by `(stamp, pid)` when over budget or resuming,
    /// takes up to one sweep bound past the cursor (a cursor past
    /// every entry restarts from the oldest — removals since last
    /// pass can only shrink the snapshot), and advances the cursor
    /// past the taken window (ties advance by consumed count, so no
    /// position starves). Returns the taken slice bounds. Shared by
    /// the age drain and both victim sweeps so rotation, tie-advance
    /// and wrap behave identically everywhere; the rest of the
    /// snapshot waits for later passes instead of stalling this one.
    pub(in crate::discovery::engine::inventory_coordinator) fn rotate_sweep_window(
        entries: &mut [(PairKey, u64, u32)],
        cursor: &mut Option<((u64, u32), usize)>,
    ) -> (usize, usize) {
        if entries.len() > EVER_ENUMERATED_SWEEP || cursor.is_some() {
            entries.sort_by_key(|a| (a.1, a.2));
        }
        let mut start = match *cursor {
            None => 0,
            Some(((ts, pid), skipped)) => {
                let less = entries
                    .iter()
                    .take_while(|(_, t, p)| (*t, *p) < (ts, pid))
                    .count();
                let tied = entries[less..]
                    .iter()
                    .take_while(|(_, t, p)| (*t, *p) == (ts, pid))
                    .count();
                (less + skipped.min(tied)).min(entries.len())
            }
        };
        if start >= entries.len() && !entries.is_empty() {
            start = 0;
        }
        let end = (start + EVER_ENUMERATED_SWEEP).min(entries.len());
        if end >= entries.len() {
            *cursor = None;
        } else if let Some((_, ts, pid)) = entries[start..end].last() {
            let run = entries[start..end]
                .iter()
                .rev()
                .take_while(|(_, t, p)| (*t, *p) == (*ts, *pid))
                .count();
            let carry = match *cursor {
                Some(((cts, cpid), k)) if (cts, cpid) == (*ts, *pid) => k,
                _ => 0,
            };
            *cursor = Some(((*ts, *pid), carry + run));
        }
        (start, end)
    }
}
