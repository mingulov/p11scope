//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;

owned_state! {
    /// Counts staged with a publication, waiting for its decision.
    pub(crate) struct CountPlacement {
        /// Outstanding publication-time count placements (P3): each staged
        /// pending count's opaque handle back to its pair. Drained with the
        /// publication's decisions; one entry per staged pending count.
        pending_ids: HashMap<u64, PendingCountObservation>,
        /// How many counts may wait, in place of the limit.
        #[cfg(test)]
        waiting_cap_for_test: Option<usize>,
        placement_generations: HashMap<PairKey, Option<u64>>,
        /// The next pending-count handle (P3): minted in staging order.
        next_pending_id: u64,
        /// For each pair its last waiting count, and the count it starts after.
        last_pending: HashMap<PairKey, (u64, u64)>,
        /// Waiting counts whose calls a later waiting count has too: the
        /// refusal of such a count does not touch the pair.
        contained: HashSet<u64>,
        /// Counts that a row or a gap has although the pair does not know it,
        /// because their decision came too late for it. For each caller of
        /// the pair by itself, one of them forgets no other.
        told_beside: HashMap<PairKey, Vec<(CallerId, u64)>>,
        /// Where the rows of pairs end that count for nobody now, or whose
        /// later calls a gap has. Gone when the row takes later calls.
        row_ends: HashMap<PairKey, RowEnd>,
        /// Known once the counting has ended.
        said_at_end: Option<SaidAtEnd>,
    }
}

impl CountPlacement {
    pub(crate) fn new() -> Self {
        Self {
            pending_ids: HashMap::new(),
            #[cfg(test)]
            waiting_cap_for_test: None,
            placement_generations: HashMap::new(),
            next_pending_id: 0,
            last_pending: HashMap::new(),
            contained: HashSet::new(),
            told_beside: HashMap::new(),
            row_ends: HashMap::new(),
            said_at_end: None,
        }
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> [crate::memory_counters::CounterRow; 2] {
        use crate::memory_counters::*;
        use std::mem::size_of;
        let told_beside = counter_row(
            self.told_beside.len(),
            size_of::<(PairKey, Vec<(CallerId, u64)>)>(),
            HEAP_MAP_ENTRY,
        );
        // Their callers are bytes of the same entries.
        let callers = CounterRow {
            len: 0,
            bytes: self
                .told_beside
                .values()
                .map(|callers| (callers.capacity() * size_of::<(CallerId, u64)>()) as u64)
                .sum(),
        };
        [
            counter_row(
                self.pending_ids.len(),
                size_of::<(u64, PendingCountObservation)>(),
                0,
            ),
            counter_row(
                self.placement_generations.len(),
                size_of::<(PairKey, Option<u64>)>(),
                0,
            )
            .with(told_beside)
            .with(callers)
            .with(counter_row(
                self.row_ends.len(),
                size_of::<(PairKey, RowEnd)>(),
                0,
            )),
        ]
    }

    /// The pair left: a decision still under way must not place on it.
    pub(crate) fn forget(&mut self, key: &PairKey) {
        self.placement_generations.remove(key);
        self.last_pending.remove(key);
        self.told_beside.remove(key);
        self.row_ends.remove(key);
    }

    /// The row has the calls up to `count`, read at `read_ns`, and takes no
    /// later ones for now. When it ended before, it ended there.
    pub(super) fn end_row(&mut self, key: PairKey, count: u64, read_ns: u64) {
        let end = self
            .row_ends
            .entry(key)
            .or_insert(RowEnd { count, read_ns });
        end.count = end.count.min(count);
    }

    /// The row takes later calls again, or the pair is no longer known.
    pub(super) fn forget_row_end(&mut self, key: &PairKey) {
        self.row_ends.remove(key);
    }

    /// The start of the reading through which the row of a pair is complete
    /// when it ended. A count that still waits will be in the row; its
    /// refusal takes that back.
    pub(super) fn row_end(&self, key: &PairKey) -> Option<u64> {
        let end = self.row_ends.get(key)?.read_ns;
        let waiting = self.last_waiting(key);
        Some(waiting.map_or(end, |(_, last)| last.observation.anchor_ns.max(end)))
    }

    /// The same for a pair that goes on after `told` calls: its row has not
    /// ended when no gap has any of them.
    pub(super) fn row_end_before(&self, key: &PairKey, told: u64) -> Option<u64> {
        let gap = self.row_ends.get(key).is_some_and(|end| told > end.count);
        self.row_end(key).filter(|_| gap)
    }

    /// The counting has ended, and this was said of the rows.
    pub(super) fn say_at_end(&mut self, said: SaidAtEnd) {
        self.said_at_end = Some(said);
    }

    /// What the end of the counting said of the rows, once it has ended.
    pub(super) fn said_at_end(&mut self) -> Option<&mut SaidAtEnd> {
        self.said_at_end.as_mut()
    }

    /// The last count of the pair that waits, and the count it starts after.
    fn last_waiting(&self, key: &PairKey) -> Option<(u64, &PendingCountObservation)> {
        let (last, base) = self.last_pending.get(key)?;
        Some((*base, self.pending_ids.get(last)?))
    }

    /// Whether a count of the pair waits for its publication.
    pub(super) fn waits(&self, key: &PairKey) -> bool {
        self.last_pending.contains_key(key)
    }

    pub(crate) fn note_told_beside(&mut self, key: PairKey, caller: CallerId, count: u64) {
        let callers = self.told_beside.entry(key).or_default();
        match callers.iter_mut().find(|(of, _)| *of == caller) {
            Some((_, told)) => *told = (*told).max(count),
            None => callers.push((caller, count)),
        }
    }

    /// The pair knows the calls of `caller` up to `count` itself.
    fn pair_knows(&mut self, key: &PairKey, caller: CallerId, count: u64) {
        if let Some(callers) = self.told_beside.get_mut(key) {
            callers.retain(|(of, told)| *of != caller || *told > count);
            if callers.is_empty() {
                self.told_beside.remove(key);
            }
        }
    }

    pub(crate) fn told_beside(&self, key: &PairKey, caller: CallerId) -> u64 {
        let callers = self.told_beside.get(key).into_iter().flatten();
        callers
            .filter(|(of, _)| *of == caller)
            .map(|(_, told)| *told)
            .max()
            .unwrap_or(0)
    }

    /// Test-only: no further count may wait.
    #[cfg(test)]
    pub(crate) fn fill_for_test(&mut self) {
        self.waiting_cap_for_test = Some(self.pending_ids.len());
    }

    /// Test-only: back to the limit.
    #[cfg(test)]
    pub(crate) fn empty_for_test(&mut self) {
        self.waiting_cap_for_test = None;
    }

    #[cfg(test)]
    pub(crate) fn ended_rows_for_test(&self) -> usize {
        self.row_ends.len()
    }

    pub(crate) fn pending(&self) -> impl Iterator<Item = &PendingCountObservation> {
        self.pending_ids.values()
    }
}

/// How far the row of a pair has its calls.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RowEnd {
    count: u64,
    /// The start of the reading that brought the last of them.
    read_ns: u64,
}

/// One immutable publication request. A decision cannot borrow a newer held maximum.
pub(in crate::discovery::engine::inventory_coordinator) struct PendingCountObservation {
    pub(in crate::discovery::engine::inventory_coordinator) key: PairKey,
    pub(in crate::discovery::engine::inventory_coordinator) caller: CallerId,
    pub(in crate::discovery::engine::inventory_coordinator) endpoint: EndpointId,
    pub(in crate::discovery::engine::inventory_coordinator) observation: PairCount,
    /// The calls up to here were told before this count was read.
    pub(in crate::discovery::engine::inventory_coordinator) base: u64,
    pub(in crate::discovery::engine::inventory_coordinator) generation: Option<u64>,
    pub(in crate::discovery::engine::inventory_coordinator) origin: PendingCountOrigin,
    pub(in crate::discovery::engine::inventory_coordinator) diagnostic: Option<PendingDiagnostics>,
}

#[derive(Clone, Copy)]
pub(in crate::discovery::engine::inventory_coordinator) enum PendingCountOrigin {
    Untracked,
    Ordinary(u64),
    Recovered(OwnershipEpoch),
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Stages one pending pair's held count for publication-time
    /// placement (P3): the (base-rebased, growth-only past demotion —
    /// absolute for an unbased pair) count, only for counts ≥ 1 —
    /// anything else leaves the witness standing, and a later advance
    /// re-stages. `base` is the accounted absolute the count rebases
    /// past (0 for a first-sight pair): a nonzero base marks a
    /// re-resolved pair, whose rejection the publication discloses
    /// (F3-02) and whose placement accumulates by segment. `since_ns`
    /// is the PRE bound for the `base` read: a placement windows its
    /// coverage from there (round 4, window anchor). The minted handle
    /// maps the publication's decision back to the pair.
    pub(super) fn stage_pending_count(
        &mut self,
        key: PairKey,
        caller: CallerId,
        modules: &[ModuleKey],
        observation: PairCount,
        since_ns: u64,
        base: u64,
    ) -> bool {
        // A revival past a counted fold cannot rebase past the folded
        // base (it lives only in the class aggregate): disclose the
        // window past the folded base and rebase the live target past
        // the current absolute so only post-revival growth stages. A
        // revival-shaped staging with no fold memory for the exact
        // evicted key (the memory evicted that pair's live fold past
        // the bound) discloses the outer-bound window instead of
        // re-crediting, then consumes the latch so later growth
        // stages. Zero observations leave the memory for the first
        // nonzero staging. Exact memory first; the latch covers
        // forgotten folds.
        // Revival-shaped only: a target with staged progress is a mid-life
        // advance, and firing here would gap healthy counts and burn the
        // evicted key's own gap. Fresh-bind (staged == base) and absent
        // targets stage the gap once.
        let advanced = matches!(
            self.pairs.pair_targets.get(&key),
            Some(
                PairTarget::Pending { staged, base, .. }
                | PairTarget::Bound { staged, base, .. }
            ) if staged > base
        );
        if observation.count > 0
            && let Some(window_base) = self.folded_pairs.take_revival_base(&key, advanced)
        {
            let who = self.with_pid(caller);
            self.registry
                .note_fold_revival_count_gap(who, window_base, observation.count);
            if let Some(target) = self.pairs.pair_targets.get_mut(&key) {
                target.count_on_after(observation);
            }
            if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                recovery.tell(observation.count);
            }
            return false;
        }
        let count = rebased_count(observation, base);
        if count.count == 0 {
            return false;
        }
        let generation = *self
            .placement
            .placement_generations
            .entry(key)
            .or_insert(Some(0));
        let endpoint = match self.pairs.pair_targets.get(&key) {
            Some(
                PairTarget::Pending {
                    caller: bound,
                    endpoint,
                    ..
                }
                | PairTarget::Bound {
                    caller: bound,
                    endpoint,
                    ..
                }
                | PairTarget::Suspended {
                    caller: bound,
                    endpoint,
                    ..
                },
            ) if *bound == caller => *endpoint,
            _ => {
                self.diagnostic_pending_refusal(
                    key,
                    caller,
                    observation,
                    base,
                    since_ns,
                    DiagnosticReason::BindingUnproven,
                );
                return false;
            }
        };
        let next = self.placement.next_pending_id.checked_add(1);
        if next.is_none() {
            self.placement.placement_generations.insert(key, None);
        }
        let cap = self.registry.limits().max_edges;
        #[cfg(test)]
        let cap = self.placement.waiting_cap_for_test.unwrap_or(cap);
        let room = generation.is_some() && self.placement.pending_ids.len() < cap;
        let Some(next) = next.filter(|_| room) else {
            self.diagnostic_pending_refusal(
                key,
                caller,
                observation,
                base,
                since_ns,
                DiagnosticReason::BudgetRefused,
            );
            self.name_count_without_room(key, caller, observation, (base, since_ns));
            return false;
        };
        let mut work = ReceiptWork::new();
        let origin = if let Some(recovery) = self.recovery.recoveries.get(&key) {
            work.visit();
            match recovery.proof_epoch() {
                Some(epoch) => PendingCountOrigin::Recovered(epoch),
                None => PendingCountOrigin::Ordinary(recovery.ordinary_checkpoint()),
            }
        } else {
            // Registration moves before the original immutable handle. Its
            // cell/tombstone remains charged even if placement later rejects.
            work.spend(7); // bounded registration/caller barrier and three origin lookups
            // A count that came without its first record has its reading here.
            let first_call = observation.first_ns;
            let first_call = if first_call < observation.anchor_ns {
                first_call
            } else {
                0
            };
            if self
                .pairs
                .count_ownership
                .register_pair(caller, key.object, first_call)
            {
                let ownership = self.pairs.count_ownership.ordinary_view(caller, key.object);
                if ownership.initial_metadata_refused {
                    // Optional index storage failed before any accepted source
                    // or completed result. Preserve generic physical admission;
                    // this exception cannot erase established failure history.
                    PendingCountOrigin::Untracked
                } else {
                    PendingCountOrigin::Ordinary(ownership.checkpoint(observation.anchor_ns))
                }
            } else {
                PendingCountOrigin::Untracked
            }
        };
        let pending_id = self.placement.next_pending_id;
        self.placement.next_pending_id = next;
        let diagnostic = if self.diag.is_on() {
            // This is the exact rebased value queued below, not the prior
            // absolute watermark retained by PairTarget.
            let staged = count.count;
            let mut record = self
                .diagnostic_count_record(key, caller, observation, base, staged, since_ns)
                .with_private_ids(
                    None,
                    match origin {
                        PendingCountOrigin::Recovered(epoch) => Some(epoch.0),
                        _ => None,
                    },
                    Some(pending_id),
                );
            record.decision = Some(DiagnosticDecision::Staged);
            record.reason = Some(DiagnosticReason::PendingPublication);
            record.module = (modules.len() == 1)
                .then(|| {
                    self.registry
                        .module_id_for(&modules[0])
                        .map(|module| module.0)
                })
                .flatten();
            let diagnostic = PendingDiagnostics {
                base,
                staged,
                since: since_ns,
                baseline_post: record.baseline_post.unwrap_or(0),
                fence: record.fence.unwrap_or(0),
                transition_ref: record.transition_ref.unwrap_or(0),
            };
            if let Some(recorder) = self.diag.recorder() {
                recorder.record(record);
            }
            Some(diagnostic)
        } else {
            None
        };
        if let Some((earlier, earlier_base)) =
            self.placement.last_pending.insert(key, (pending_id, base))
            && earlier_base == base
        {
            self.registry.note_contained_count(earlier, pending_id);
            self.placement.contained.insert(earlier);
        }
        self.placement.pending_ids.insert(
            pending_id,
            PendingCountObservation {
                key,
                caller,
                endpoint,
                observation,
                base,
                generation,
                origin,
                diagnostic,
            },
        );
        let who = self.with_pid(caller);
        self.registry.note_pending_count(
            Some(key.counter()),
            pending_id,
            who,
            modules.to_vec(),
            count.count,
            count.first_ns,
            count.last_ns,
            since_ns,
            base,
        );
        true
    }

    /// No further count may wait: a gap has the calls of this reading that do
    /// not wait already, and the pair goes on after them. `told` is the count
    /// this reading starts after, and when that was read.
    fn name_count_without_room(
        &mut self,
        key: PairKey,
        caller: CallerId,
        observation: PairCount,
        (told, told_ns): (u64, u64),
    ) {
        let waiting = self
            .placement
            .last_waiting(&key)
            .filter(|(base, _)| *base == told)
            .map_or(told, |(_, last)| last.observation.count.max(told));
        self.placement.end_row(key, told, told_ns);
        self.name_uncounted_calls(caller, waiting, observation.count, "");
        if let Some(target) = self.pairs.pair_targets.get_mut(&key) {
            target.count_on_after(observation);
        }
        if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
            recovery.tell(observation.count);
        }
    }

    /// Whether a gap has calls of the pair that were read after `count`.
    fn told_past(&self, key: &PairKey, count: u64) -> bool {
        matches!(
            self.pairs.pair_targets.get(key),
            Some(
                PairTarget::Bound { base, .. }
                | PairTarget::Pending { base, .. }
                | PairTarget::Suspended { base, .. }
            ) if *base > count
        )
    }

    /// The row has the calls of this waiting count, also when the pair went
    /// on meanwhile and knows nothing of the decision.
    fn row_took(&mut self, pending: &PendingCountObservation, module: &ModuleKey) {
        let key = pending.key;
        let (count, read_ns) = (pending.observation.count, pending.observation.anchor_ns);
        let target = self.pairs.pair_targets.get(&key);
        if matches!(target, Some(PairTarget::Suspended { .. })) || self.told_past(&key, count) {
            if let Some(end) = self.placement.row_ends.get_mut(&key) {
                end.count = count.max(end.count);
                end.read_ns = read_ns.max(end.read_ns);
            }
        } else {
            self.placement.forget_row_end(&key);
        }
        self.note_row_took(&key, pending.caller, module, read_ns);
    }

    /// A row or a gap has the calls of this waiting count.
    fn pair_was_told(&mut self, pending: &PendingCountObservation) {
        let read = pending.observation;
        if let Some(target) = self.pairs.pair_targets.get_mut(&pending.key) {
            target.tell(read);
        }
        if let Some(recovery) = self.recovery.recoveries.get_mut(&pending.key)
            && recovery.caller() == pending.caller
        {
            recovery.tell(read.count);
        }
    }

    pub(super) fn bump_placement_generation(&mut self, key: PairKey) {
        let generation = self
            .placement
            .placement_generations
            .entry(key)
            .or_insert(Some(0));
        *generation = generation.and_then(|generation| generation.checked_add(1));
    }

    /// Finalization consumes only the immutable observation that produced the decision.
    /// Stale decisions may preserve registry history but never authorize newer growth.
    pub(in crate::discovery::engine::inventory_coordinator) fn finalize_pending_counts(&mut self) {
        for decision in self.registry.take_pending_count_decisions() {
            let Some(pending) = self.placement.pending_ids.remove(&decision.pending_id) else {
                continue;
            };
            let key = pending.key;
            if self
                .placement
                .last_pending
                .get(&key)
                .is_some_and(|(last, _)| *last == decision.pending_id)
            {
                self.placement.last_pending.remove(&key);
            }
            // The last waiting count of the same calls decides.
            let contained = self.placement.contained.remove(&decision.pending_id);
            if contained && matches!(decision.outcome, PendingCountOutcome::Rejected { .. }) {
                self.diagnostic_pending_result(decision.pending_id, &pending, None);
                continue;
            }
            // Also when this decision is stale below: the row has its calls,
            // or a gap.
            match &decision.outcome {
                PendingCountOutcome::Placed { module } => self.row_took(&pending, module),
                PendingCountOutcome::Rejected { .. } => {
                    if let Some(before) = self.counted_until_without(key, pending.caller) {
                        self.placement.end_row(key, pending.base, before);
                    }
                    self.pairs
                        .raise_refused_pair(&key, pending.caller, pending.observation.count);
                }
                // The pair would read these calls again with its next count,
                // but it goes on after later ones already.
                PendingCountOutcome::Unadmitted { .. } => {
                    let beside = self.placement.told_beside(&key, pending.caller);
                    let (told, count) = (pending.base.max(beside), pending.observation.count);
                    if !contained && self.told_past(&key, count) {
                        self.name_uncounted_calls(pending.caller, told, count, "");
                    }
                }
            }
            self.diagnostic_pending_result(decision.pending_id, &pending, Some(&decision.outcome));
            // A decision that is stale below changes the pair no more, but its
            // calls are told: the next count must not bring them again.
            if !matches!(decision.outcome, PendingCountOutcome::Unadmitted { .. }) {
                self.pair_was_told(&pending);
                self.placement
                    .note_told_beside(key, pending.caller, pending.observation.count);
            }
            if pending.generation.is_none()
                || self
                    .placement
                    .placement_generations
                    .get(&key)
                    .copied()
                    .flatten()
                    != pending.generation
            {
                self.diagnostic_pending_result(decision.pending_id, &pending, None);
                continue;
            }
            if let PendingCountOrigin::Recovered(epoch) = pending.origin {
                let valid = self.recovery_is_current(key, epoch);
                if !valid {
                    self.diagnostic_pending_result(decision.pending_id, &pending, None);
                    continue;
                }
            }
            let accounted = match self.pairs.pair_targets.get(&key) {
                Some(
                    PairTarget::Bound { base, .. }
                    | PairTarget::Suspended { base, .. }
                    | PairTarget::Pending { base, .. },
                ) => *base,
                _ => {
                    self.diagnostic_pending_result(decision.pending_id, &pending, None);
                    continue;
                }
            };
            if pending.observation.count < accounted {
                self.diagnostic_pending_result(decision.pending_id, &pending, None);
                continue;
            }
            if !matches!(decision.outcome, PendingCountOutcome::Unadmitted { .. }) {
                self.placement
                    .pair_knows(&key, pending.caller, pending.observation.count);
            }
            match decision.outcome {
                PendingCountOutcome::Placed { module } => {
                    if !self.recovery.recoveries.contains_key(&key) {
                        if self.recovery.recoveries.len() < self.registry.limits().max_edges
                            && matches!(pending.origin, PendingCountOrigin::Ordinary(_))
                        {
                            self.recovery.recoveries.insert(
                                key,
                                PairRecovery::first_placed(
                                    pending.caller,
                                    pending.endpoint,
                                    self.registry
                                        .module_id_for(&module)
                                        .expect("placed module is registered"),
                                    match pending.origin {
                                        PendingCountOrigin::Ordinary(checkpoint) => checkpoint,
                                        PendingCountOrigin::Untracked
                                        | PendingCountOrigin::Recovered(_) => {
                                            unreachable!("checked original token")
                                        }
                                    },
                                    pending.observation.count,
                                ),
                            );
                            self.recovery.recovery_order.push(key);
                        } else {
                            // Retirement metadata is optional for this ordinary
                            // successful placement, not a physical-pair admission cap.
                            self.note_retirement_metadata_refusal(pending.caller);
                        }
                    }
                    if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                        recovery.place(
                            self.registry
                                .module_id_for(&module)
                                .expect("placed module is registered"),
                            pending.observation.count,
                            matches!(pending.origin, PendingCountOrigin::Recovered(_)),
                        );
                    }
                    self.pairs.pair_targets.insert(
                        key,
                        PairTarget::Bound {
                            caller: pending.caller,
                            module,
                            endpoint: pending.endpoint,
                            base: pending.observation.count,
                            staged: pending.observation.count,
                            staged_ns: pending.observation.anchor_ns,
                            base_since: pending.observation.anchor_ns,
                        },
                    );
                }
                PendingCountOutcome::Rejected { .. } => {
                    if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                        recovery.suspend();
                        recovery.tell(pending.observation.count);
                        self.pairs.pair_targets.insert(
                            key,
                            PairTarget::Suspended {
                                caller: pending.caller,
                                endpoint: pending.endpoint,
                                base: pending.observation.count,
                                base_since: pending.observation.anchor_ns,
                            },
                        );
                    } else {
                        let (pid, owner_start) =
                            self.record_pid_and_start_or_unknown(pending.caller);
                        self.pairs.pair_targets.insert(
                            key,
                            PairTarget::Dropped {
                                base: pending.observation.count,
                                base_since: pending.observation.anchor_ns,
                                pid,
                                owner_start,
                            },
                        );
                        self.pairs.pair_counts.remove(&key);
                        let who = self.with_pid(pending.caller);
                        let read = pending.observation;
                        self.pairs
                            .note_refused_pair(key, who, (read.count, read.anchor_ns));
                    }
                }
                PendingCountOutcome::Unadmitted { .. } => {}
            }
        }
    }
}
