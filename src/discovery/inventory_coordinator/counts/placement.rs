//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/counts.rs

use super::*;

owned_state! {
    /// Counts staged with a publication, waiting for its decision.
    pub(crate) struct CountPlacement {
        /// Outstanding publication-time count placements (P3): each staged
        /// pending count's opaque handle back to its pair. Drained with the
        /// publication's decisions; one entry per staged pending count.
        pending_ids: HashMap<u64, PendingCountObservation>,
        placement_generations: HashMap<PairKey, Option<u64>>,
        /// The next pending-count handle (P3): minted in staging order.
        next_pending_id: u64,
        /// For each pair its last waiting count, and the count it starts after.
        last_pending: HashMap<PairKey, (u64, u64)>,
        /// Waiting counts whose calls a later waiting count has too: the
        /// refusal of such a count does not touch the pair.
        contained: HashSet<u64>,
        /// Counts that a row or a gap has although the pair does not know it:
        /// their decision came too late for it, or they could not wait. For
        /// each caller of the pair by itself, one of them forgets no other.
        told_beside: HashMap<PairKey, Vec<(CallerId, u64)>>,
    }
}

impl CountPlacement {
    pub(crate) fn new() -> Self {
        Self {
            pending_ids: HashMap::new(),
            placement_generations: HashMap::new(),
            next_pending_id: 0,
            last_pending: HashMap::new(),
            contained: HashSet::new(),
            told_beside: HashMap::new(),
        }
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> [crate::memory_counters::CounterRow; 2] {
        use crate::memory_counters::*;
        use std::mem::size_of;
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
            ),
        ]
    }

    /// The pair left: a decision still under way must not place on it.
    pub(crate) fn forget(&mut self, key: &PairKey) {
        self.placement_generations.remove(key);
        self.last_pending.remove(key);
        self.told_beside.remove(key);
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

    pub(crate) fn pending(&self) -> impl Iterator<Item = &PendingCountObservation> {
        self.pending_ids.values()
    }
}

/// One immutable publication request. A decision cannot borrow a newer held maximum.
pub(in crate::discovery::engine::inventory_coordinator) struct PendingCountObservation {
    pub(in crate::discovery::engine::inventory_coordinator) key: PairKey,
    pub(in crate::discovery::engine::inventory_coordinator) caller: CallerId,
    pub(in crate::discovery::engine::inventory_coordinator) endpoint: EndpointId,
    pub(in crate::discovery::engine::inventory_coordinator) observation: PairCount,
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
            if let Some(
                PairTarget::Pending {
                    base: target_base,
                    base_since: target_since,
                    ..
                }
                | PairTarget::Bound {
                    base: target_base,
                    base_since: target_since,
                    ..
                },
            ) = self.pairs.pair_targets.get_mut(&key)
            {
                *target_base = observation.count;
                *target_since = observation.anchor_ns;
            }
            if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                recovery.watermark = recovery.watermark.max(observation.count);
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
        let Some(next) = self.placement.next_pending_id.checked_add(1) else {
            self.diagnostic_pending_refusal(
                key,
                caller,
                observation,
                base,
                since_ns,
                DiagnosticReason::BudgetRefused,
            );
            self.name_uncounted_calls(caller, base, observation.count, "");
            self.placement
                .note_told_beside(key, caller, observation.count);
            if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                recovery.watermark = recovery.watermark.max(observation.count);
            }
            self.placement.placement_generations.insert(key, None);
            return false;
        };
        if generation.is_none()
            || self.placement.pending_ids.len() >= self.registry.limits().max_edges
        {
            self.diagnostic_pending_refusal(
                key,
                caller,
                observation,
                base,
                since_ns,
                DiagnosticReason::BudgetRefused,
            );
            self.name_uncounted_calls(caller, base, observation.count, "");
            self.placement
                .note_told_beside(key, caller, observation.count);
            if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                recovery.watermark = recovery.watermark.max(observation.count);
            }
            return false;
        }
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
        let mut work = ReceiptWork::new();
        let origin = if let Some(recovery) = self.recovery.recoveries.get(&key) {
            work.visit();
            match recovery.epoch.filter(|_| recovery.blocked) {
                Some(epoch) => PendingCountOrigin::Recovered(epoch),
                None => PendingCountOrigin::Ordinary(recovery.ordinary_checkpoint),
            }
        } else {
            // Registration moves before the original immutable handle. Its
            // cell/tombstone remains charged even if placement later rejects.
            work.spend(7); // bounded registration/caller barrier and three origin lookups
            if self.pairs.count_ownership.register_pair(caller, key.object) {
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
                generation,
                origin,
                diagnostic,
            },
        );
        let who = self.with_pid(caller);
        self.registry.note_pending_count(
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
            if self.placement.contained.remove(&decision.pending_id)
                && matches!(decision.outcome, PendingCountOutcome::Rejected { .. })
            {
                self.diagnostic_pending_result(decision.pending_id, &pending, None);
                continue;
            }
            // Also when this decision is stale below: its gap is written.
            if matches!(decision.outcome, PendingCountOutcome::Rejected { .. }) {
                self.pairs
                    .raise_refused_pair(&key, pending.caller, pending.observation.count);
            }
            self.diagnostic_pending_result(decision.pending_id, &pending, Some(&decision.outcome));
            // A decision that is stale below changes the pair no more.
            if !matches!(decision.outcome, PendingCountOutcome::Unadmitted { .. }) {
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
                                PairRecovery {
                                    caller: pending.caller,
                                    endpoint: pending.endpoint,
                                    carrier: self
                                        .registry
                                        .module_id_for(&module)
                                        .expect("placed module is registered"),
                                    ordinary_checkpoint: match pending.origin {
                                        PendingCountOrigin::Ordinary(checkpoint) => checkpoint,
                                        PendingCountOrigin::Untracked
                                        | PendingCountOrigin::Recovered(_) => {
                                            unreachable!("checked original token")
                                        }
                                    },
                                    epoch: None,
                                    scan: None,
                                    sighting: None,
                                    fence: None,
                                    pending_reads: [None, None, None],
                                    withheld_through: pending.observation.count,
                                    discarded_through: pending.observation.count,
                                    watermark: pending.observation.count,
                                    blocked: false,
                                    recovered: false,
                                    deferred_count: false,
                                    receipt_refused: false,
                                    counted_until_ns: 0,
                                    epoch_pending: false,
                                    diagnostic: RecoveryDiagnostics::default(),
                                },
                            );
                            self.recovery.recovery_order.push(key);
                        } else {
                            // Retirement metadata is optional for this ordinary
                            // successful placement, not a physical-pair admission cap.
                            self.note_retirement_metadata_refusal(pending.caller);
                        }
                    }
                    if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                        recovery.carrier = self
                            .registry
                            .module_id_for(&module)
                            .expect("placed module is registered");
                        recovery.watermark = recovery.watermark.max(pending.observation.count);
                        recovery.recovered |=
                            matches!(pending.origin, PendingCountOrigin::Recovered(_));
                        recovery.blocked =
                            matches!(pending.origin, PendingCountOrigin::Recovered(_));
                    }
                    self.registry.note_counted_until(
                        pending.caller,
                        &module,
                        pending.observation.anchor_ns,
                    );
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
                    let before = self.counted_until_without(key, pending.caller);
                    if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                        if let Some(until_ns) = before {
                            recovery.counted_until_ns = until_ns;
                        }
                        recovery.blocked = true;
                        recovery.recovered = false;
                        recovery.watermark = recovery.watermark.max(pending.observation.count);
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
                        self.pairs
                            .note_refused_pair(key, who, pending.observation.count);
                    }
                }
                PendingCountOutcome::Unadmitted { .. } => {}
            }
        }
    }
}
