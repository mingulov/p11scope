//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

#[path = "counts_reasons.rs"]
pub(super) mod reasons;

#[path = "counts/counted_until.rs"]
mod counted_until;
#[path = "counts/eligibility.rs"]
mod eligibility;
#[path = "counts/ended_at_stop.rs"]
mod ended_at_stop;
#[path = "counts/folded_pairs.rs"]
mod folded_pairs;
#[path = "counts/ownership.rs"]
mod ownership;
#[path = "counts/pair.rs"]
mod pair;
#[path = "counts/pair_recovery.rs"]
mod pair_recovery;
#[path = "counts/placement.rs"]
mod placement;
#[path = "counts/pruned_pairs.rs"]
mod pruned_pairs;
pub(crate) use self::pruned_pairs::PrunedPairs;
#[path = "counts/recovery.rs"]
mod recovery;

pub(in crate::discovery::engine::inventory_coordinator) use self::folded_pairs::*;
pub(in crate::discovery::engine::inventory_coordinator) use self::pair::*;
pub(in crate::discovery::engine::inventory_coordinator) use self::pair_recovery::*;
pub(in crate::discovery::engine::inventory_coordinator) use self::placement::*;

owned_state! {
    /// Counts and decisions per witnessed caller and endpoint pair.
    pub(crate) struct PairCounts {
        /// Endpoints whose plan slot names are all function-table hooks
        /// (the run's [`HookRegistry`]): a pair's first recorded entry
        /// through one of these is provably a setup call, never a counted
        /// call. Populated by [`Self::note_setup_endpoints`] at every plan
        /// absorb; a matched endpoint's membership follows its latest
        /// evidence, so a later ordinary alias removes a stale mark.
        /// Absent (unknown, unauthorized, or aliased names) means no
        /// setup evidence: counted entries are preserved.
        setup_endpoints: BTreeSet<EndpointId>,
        /// The latest known count per witnessed pair (C7 C4): first-sight
        /// and refresh counts merge here (the maximum wins, with its
        /// observing read) and stage to the edge once the pair binds. One
        /// entry per CALLER_USE row at most.
        pair_counts: HashMap<PairKey, HeldPairCount>,
        /// Decided pairs (C7 C4): bound pairs stage their counts to one
        /// edge, dropped pairs (binder-unbound, ambiguous, or edgeless)
        /// never publish — DR-C51-PREADMIT stays out. One entry per
        /// decided row at most. Departed dropped rows move to
        /// `pair_dropped_tombstones` once their base is older than the
        /// grace, keeping the exact base for a late revival.
        pair_targets: HashMap<PairKey, PairTarget>,
        count_ownership: CountOwnership,
        /// Initial-attach cutover in clock ticks since boot (`/proc/uptime`,
        /// rounded up), stamped by the lane start after the initial attach.
        /// A caller whose `/proc` start time is strictly later provably
        /// spawned after the attach, so its first observed call is its seed
        /// (same rule as the semantic lane's retention cutover). `None`
        /// (unstamped, or an unreadable clock) disables the seed base,
        /// keeping base 0.
        attach_ticks: Option<u64>,
    }
}

impl PairCounts {
    pub(crate) fn new(registry_limits: RegistryLimits) -> Self {
        Self {
            setup_endpoints: BTreeSet::new(),
            pair_counts: HashMap::new(),
            pair_targets: HashMap::new(),
            count_ownership: CountOwnership::new(registry_limits),
            attach_ticks: None,
        }
    }

    /// Which caller a count may be credited to.
    pub(crate) fn ownership(&self) -> &CountOwnership {
        &self.count_ownership
    }

    /// The latest count read for the pair.
    pub(crate) fn held(&self, key: &PairKey) -> Option<&HeldPairCount> {
        self.pair_counts.get(key)
    }

    /// Where the pair's count goes, once decided.
    pub(crate) fn target(&self, key: &PairKey) -> Option<&PairTarget> {
        self.pair_targets.get(key)
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> [crate::memory_counters::CounterRow; 2] {
        use crate::memory_counters::*;
        use std::mem::size_of;
        [
            counter_row(
                self.pair_targets.len(),
                size_of::<(PairKey, PairTarget)>(),
                HEAP_MAP_ENTRY,
            ),
            counter_row(
                self.pair_counts.len(),
                size_of::<(PairKey, HeldPairCount)>(),
                0,
            ),
        ]
    }
}

owned_state! {
    /// Pairs whose counts are being recovered, in service order.
    pub(crate) struct PairRecoveries {
        recoveries: HashMap<PairKey, PairRecovery>,
        recovery_order: Vec<PairKey>,
        recovery_cursor: usize,
        /// Recovery-order entries examined by order removals (test count;
        /// fold and servicing removals share it).
        #[cfg(test)]
        recovery_order_search_visits: u64,
    }
}

impl PairRecoveries {
    pub(crate) fn new() -> Self {
        Self {
            recoveries: HashMap::new(),
            recovery_order: Vec::new(),
            recovery_cursor: 0,
            #[cfg(test)]
            recovery_order_search_visits: 0,
        }
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> crate::memory_counters::CounterRow {
        use crate::memory_counters::*;
        use std::mem::size_of;
        counter_row(
            self.recoveries.len(),
            size_of::<(PairKey, PairRecovery)>(),
            HEAP_MAP_ENTRY,
        )
    }

    pub(crate) fn of(&self, key: &PairKey) -> Option<&PairRecovery> {
        self.recoveries.get(key)
    }
}

/// Dropped pair bases kept as exact revival tombstones. Never lowered:
/// each entry is ~56 B, so the full bound is a few MiB. Past it a due
/// row is folded into the exact class aggregate and
/// `pair_prune_overflow` counts it once; no base is ever forgotten and
/// `pair_targets` stays bounded.
pub(super) const MAX_PRUNED_PAIR_TOMBSTONES: usize = 65_536;

/// How long a pruned dropped-pair tombstone stays available to a late
/// revival: two prune graces past the prune that created it. Older
/// tombstones drain every pass only for gone tasks whose base is
/// past the window too (their bases already joined the exact class
/// aggregate at prune time) and `pair_prune_overflow` counts each
/// age fold once, like a bound fold — so the map stays flat under
/// churn instead of living until domain stop, while a live task's
/// tombstone stays for its late revival. A later revival past a
/// drained (gone-task) tombstone starts from zero, exactly like
/// past a bound-folded row.
pub(super) const PAIR_TOMBSTONE_KEEP_NS: u64 = 2 * EXEC_STATE_GRACE_NS;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Absorbs one extend receipt: attached endpoints with their instants,
    /// failed endpoints (sticky), and the scope custody.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 forwards receipts.
    /// Stamp the initial-attach tick cutover once, right after the
    /// lane's initial attach completes (the lane start calls this once;
    /// later extends must not move the cutover).
    pub(crate) fn note_attach_ticks(&mut self) {
        if self.pairs.attach_ticks.is_none() {
            self.pairs.attach_ticks = crate::semantic_capture::current_uptime_ticks();
        }
    }

    /// Records one bound row's pair target (P3): the pair always
    /// (re-)binds pending — placement resolves at publication, together
    /// with the witness, against the mappings the publication commits
    /// (including this same window's). Nothing here reads the
    /// pre-publish committed snapshot: a single committed edge proves
    /// nothing while a second mapping stages, and caching `Bound` from
    /// it would attribute the count where the witness reads ambiguous.
    /// A rebind carries the pair's attributed history: rebinding over a
    /// live or dropped target keeps its base (and staged absolute), so
    /// only a genuine advance past what is staged stages — and demoted
    /// past what the base holds (round 4, rebind). The publication's
    /// decisions finalize the target as `Bound` or `Dropped`.
    /// Records the setup-class endpoints one absorbed plan matched: an
    /// endpoint whose every matching active plan slot name is a
    /// function-table hook of the run's [`HookRegistry`]. Every plan
    /// absorb (pre-arm, live lowerings and prepared cgroup commits
    /// alike) calls this with its plan and outcome before the plan
    /// drops. Matching reuses the absorb's own identity resolution
    /// (freshly minted or reused endpoints alike), never fresh
    /// provider reads — including on the no-read cgroup commit. A
    /// matched endpoint's membership follows its latest evidence: a
    /// later ordinary alias removes a stale setup mark, preserving
    /// counted entries; unmatched endpoints keep theirs.
    pub(crate) fn note_setup_endpoints(
        &mut self,
        plan: &crate::plan::AttachPlan,
        absorbed: &AbsorbOutcome,
    ) {
        use std::collections::HashSet;
        let hooks: HashSet<String> = self
            .engine
            .inputs
            .hooks()
            .names()
            .into_iter()
            .map(str::to_string)
            .collect();
        for (endpoint, positions) in &absorbed.slot_matches {
            // Setup-class only when every name on every matching slot
            // is a function-table hook: unknown, unauthorized, empty
            // and hook-plus-ordinary aliased slots carry no setup
            // evidence, and counted entries are preserved. Only active
            // slots speak (the attach set matched those); a retired
            // slot's names are stale evidence about its key.
            let mut setup = !positions.is_empty();
            for position in positions {
                let setup_pure = plan.slots.get(*position).is_some_and(|slot| {
                    !slot.names.is_empty() && slot.names.iter().all(|name| hooks.contains(name))
                });
                if !setup_pure {
                    setup = false;
                    break;
                }
            }
            if setup {
                self.pairs.setup_endpoints.insert(*endpoint);
            } else {
                self.pairs.setup_endpoints.remove(endpoint);
            }
        }
    }

    /// Merges one witness read's counts (C7 C4): each row's first-sight
    /// `entry_count` and each refresh count join their pair by maximum
    /// (with the observing read), and bound pairs whose count advanced
    /// past the registry stage — after re-resolving their placement
    /// (F7). Counts for dropped pairs never merge: the row persists in
    /// the map, so its refresh would otherwise hold memory for a pair
    /// that never publishes. Runs after stop too: a count is a
    /// positive fact, like its witness.
    pub(super) fn absorb_pair_counts(&mut self, batch: &WitnessBatch) {
        for row in &batch.rows {
            let key = PairKey::of(row);
            let dropped = matches!(
                self.pairs.pair_targets.get(&key),
                Some(PairTarget::Dropped { .. })
            ) || self.pruned_pairs.base_of(&key).is_some();
            if !dropped {
                self.pairs
                    .pair_counts
                    .entry(key)
                    .or_insert(HeldPairCount::new(PairCount {
                        count: 0,
                        first_ns: row.recorded_at_ns,
                        anchor_ns: batch.rows_anchor_ns,
                        last_ns: batch.rows_read_ns,
                        retirement_usable: false,
                        diagnostic_observation: 0,
                        diagnostic_transition: 0,
                    }));
            }
            if self.diag.is_on() {
                self.diagnostic_raw_count(
                    key,
                    Some(row.host_tgid),
                    ReadOrigin::Initial,
                    row.entry_count,
                    (batch.rows_anchor_ns, batch.rows_read_ns),
                    row.entry_count > 0,
                );
            }
            // Copy the already acquired read before declining attribution.
            // A dropped pair gains no retained count state or placement.
            if dropped {
                continue;
            }
            let held = self
                .pairs
                .pair_counts
                .get_mut(&key)
                .expect("inserted row count");
            // The row sets its first record whatever arrived before: a
            // refresh can only precede it in a scripted batch.
            held.first_ns = row.recorded_at_ns;
            if row.entry_count > held.count {
                held.count = row.entry_count;
                held.anchor_ns = batch.rows_anchor_ns;
                held.last_ns = batch.rows_read_ns;
                held.retirement_usable = false;
            }
        }
        let mut recheck = Vec::new();
        let mut retry = Vec::new();
        for update in &batch.counts {
            let key = PairKey::of_update(batch.domain, update);
            let dropped = matches!(
                self.pairs.pair_targets.get(&key),
                Some(PairTarget::Dropped { .. })
            ) || self.pruned_pairs.base_of(&key).is_some();
            // Keep the refresh PRE bound for future base coverage and
            // the common POST bound for this count's observation. Neither
            // claims exactly when this particular pair was looked up.
            if !dropped {
                self.pairs
                    .pair_counts
                    .entry(key)
                    .or_insert(HeldPairCount::new(PairCount {
                        count: 0,
                        first_ns: batch.rows_read_ns,
                        anchor_ns: batch.counts_read_ns,
                        last_ns: batch.rows_read_ns,
                        retirement_usable: false,
                        diagnostic_observation: 0,
                        diagnostic_transition: 0,
                    }));
            }
            if self.diag.is_on() {
                self.diagnostic_raw_count(
                    key,
                    None,
                    ReadOrigin::Refresh,
                    update.count,
                    (batch.counts_read_ns, batch.rows_read_ns),
                    valid_retirement_refresh(batch, update.count),
                );
            }
            if dropped {
                continue;
            }
            let (held, advanced) = {
                let held = self
                    .pairs
                    .pair_counts
                    .get_mut(&key)
                    .expect("inserted refresh count");
                let advanced = update.count > held.count;
                if advanced {
                    held.count = update.count;
                    held.anchor_ns = batch.counts_read_ns;
                    held.last_ns = batch.rows_read_ns;
                    held.retirement_usable = valid_retirement_refresh(batch, update.count);
                }
                (held.read, advanced)
            };
            // The rotating proof service may not visit this pair before the next
            // read. Preserve its first eligible actual advance at this accounting
            // boundary, before a later held maximum can replace the read bracket.
            self.remember_retirement_advance(key, held, advanced);
            match self.pairs.pair_targets.get(&key) {
                Some(PairTarget::Bound {
                    caller,
                    module,
                    endpoint,
                    staged,
                    staged_ns,
                    ..
                }) => recheck.push((
                    key,
                    *caller,
                    module.clone(),
                    *endpoint,
                    update.object,
                    held,
                    *staged,
                    *staged_ns,
                )),
                Some(PairTarget::Pending {
                    caller,
                    modules,
                    staged,
                    base,
                    base_since,
                    ..
                }) => retry.push((
                    key,
                    *caller,
                    modules.clone(),
                    held,
                    *staged,
                    *base,
                    *base_since,
                )),
                _ => {}
            }
        }
        // Pending pairs never resolve against the pre-publish
        // committed snapshot here (P3): a mapping staged in this same
        // window is invisible to it, and a later mapping must not
        // promote a count whose witness already went module-level. An
        // advance past what is staged re-stages pending; the publication
        // decides, and its decisions finalize the target.
        for (key, caller, modules, count, staged, base, base_since) in retry {
            if self.recovery.recoveries.get(&key).is_some_and(|recovery| {
                recovery.deferred_count || (recovery.blocked && recovery.epoch.is_some())
            }) {
                continue;
            }
            if count.count > staged {
                self.stage_pending_count(key, caller, &modules, count, base_since, base);
                if let Some(PairTarget::Pending {
                    staged: was,
                    staged_ns: was_ns,
                    ..
                }) = self.pairs.pair_targets.get_mut(&key)
                {
                    *was = count.count;
                    *was_ns = count.anchor_ns;
                }
            }
        }
        // Bound pairs re-resolve (F7): sharing that appeared after the
        // pair bound makes further growth ambiguous, so the pair
        // re-resolves pending at publication instead of staging to its
        // cached edge. Staging compares against the registry, not a
        // coordinator copy: only an advance past the staged count
        // stages, so a repeated refresh is free and several reads per
        // commit stay sound.
        for (key, caller, module, endpoint, object, count, staged_abs, staged_ns) in recheck {
            let admitted = self.update_modules_for_endpoint(endpoint, object);
            let confirmed = self.sole_edge(caller, &module, &admitted);
            if confirmed {
                // Retaining a proved exit before adapter classification is
                // pending work, not permission for this earlier staging arm.
                if self
                    .coverage
                    .capture()
                    .is_some_and(|capture| capture.unproven.is_some())
                    && !self.recovery.recoveries.get(&key).is_some_and(|recovery| {
                        self.retirement_exit_clean(key, recovery)
                            && self.original_pid_exit_matches(key, recovery)
                    })
                {
                    continue;
                }
                // Once current retirement authority is involved, its exact
                // guards and immutable fence decide growth in the single
                // reconciliation slice. Sticky deferral alone is not
                // involvement — but the excuse needs the pair's own origin
                // to be current: a stale-rooted read must fence, never
                // borrow current summary state for ordinary authority. In
                // a lane whose ownership never resolves, every advance
                // defers, and that permanent deferral must not veto this
                // present-tense proof for a current pair — otherwise every
                // rowless refresh stalls and later discloses as
                // owner-unproven. A genuine block still skips.
                let held = match self.recovery.recoveries.get(&key) {
                    Some(recovery) if recovery.blocked => true,
                    // The kernel's records decide, in the reconciliation.
                    Some(recovery) if self.last_calls(key, recovery).is_some() => true,
                    Some(recovery) if !recovery.deferred_count => false,
                    Some(recovery) if self.retirement_exit_clean(key, recovery) => {
                        // A clean exit freezes the pair's history: its
                        // origin was current at death, so post-death
                        // summary churn must not veto the terminal read's
                        // present-tense proof. Carrier disagreement,
                        // blocks and armed retirement already exclude a
                        // clean exit above and keep the cancel path.
                        false
                    }
                    Some(recovery) => {
                        let ownership =
                            self.pairs.count_ownership.ordinary_view(caller, key.object);
                        let changed = matches!(
                            ownership.candidate,
                            Some(CurrentCandidates::Sole { module, .. })
                            if self.registry.module_id_for(module) != Some(recovery.carrier)
                        );
                        Self::retirement_armed(recovery)
                            || recovery.ordinary_checkpoint == 0
                            || recovery.ordinary_checkpoint != ownership.sequence
                            || changed
                    }
                    None => false,
                };
                if held {
                    continue;
                }
                // Only an advance past the absolute staged so far stages
                // (round 4, re-place): growth stages rebased past the
                // staged absolute and the publication accumulates it
                // onto the edge, so a re-place onto the history holder
                // adds instead of `max`ing growth against history. The
                // staging folds into the base (round 5, confirmed path):
                // staging past a frozen base would re-add, on every
                // later publish, growth the edge already holds.
                if count.count > staged_abs {
                    let growth = rebased_count(count, staged_abs);
                    self.stage_pair_count(
                        caller,
                        &module,
                        growth,
                        staged_ns,
                        staged_abs,
                        Some((key, count.count)),
                    );
                    if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                        recovery.watermark = recovery.watermark.max(count.count);
                    }
                    if let Some(PairTarget::Bound {
                        base,
                        staged,
                        staged_ns,
                        base_since,
                        ..
                    }) = self.pairs.pair_targets.get_mut(&key)
                    {
                        *base = count.count;
                        *staged = count.count;
                        *staged_ns = count.anchor_ns;
                        *base_since = count.anchor_ns;
                    }
                }
                continue;
            }
            // An unproven read demotes only when retirement is not
            // deferring it: an early demote would bypass the fence that
            // keeps the first advance for the transition owner.
            if self
                .recovery
                .recoveries
                .get(&key)
                .is_some_and(|recovery| recovery.blocked || recovery.deferred_count)
            {
                continue;
            }
            let modules = admitted.unwrap_or_default();
            // The demoted total stays behind (F3-03): the absolute
            // staged so far — attributed or in flight — is the new
            // base, so only post-demotion growth ever stages elsewhere;
            // the stale edge keeps exactly its history. The staged
            // growth executed after the staged read, so it windows
            // from there (round 4, window anchor).
            let new_base = staged_abs;
            if !self.recovery.recoveries.contains_key(&key) {
                // A successful ordinary placement may have no optional retirement
                // metadata. It keeps counting while confirmed above; a changed
                // carrier cannot recover without that bounded state.
                self.note_retirement_metadata_refusal(caller);
                if self.diag.is_on() {
                    let mut record = self.diagnostic_count_record(
                        key, caller, count, new_base, staged_abs, staged_ns,
                    );
                    record.decision = Some(DiagnosticDecision::Withheld);
                    record.reason = Some(DiagnosticReason::BudgetRefused);
                    if let Some(recorder) = self.diag.recorder() {
                        recorder.record(record);
                    }
                }
                self.registry
                    .note_retirement_count_gap(caller, new_base, count.count, "");
                let (pid, owner_start) = self.record_pid_and_start_or_unknown(caller);
                self.pairs.pair_targets.insert(
                    key,
                    PairTarget::Dropped {
                        base: count.count,
                        base_since: count.anchor_ns,
                        pid,
                        owner_start,
                    },
                );
                self.pairs.pair_counts.remove(&key);
                continue;
            }
            self.bump_placement_generation(key);
            if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                recovery.blocked = modules.len() != 1;
            }
            self.pairs.pair_targets.insert(
                key,
                PairTarget::Pending {
                    caller,
                    modules: modules.clone(),
                    staged: new_base,
                    staged_ns,
                    endpoint,
                    base: new_base,
                    base_since: staged_ns,
                },
            );
            if count.count > new_base {
                self.stage_pending_count(key, caller, &modules, count, staged_ns, new_base);
                if let Some(PairTarget::Pending {
                    staged: was,
                    staged_ns: was_ns,
                    ..
                }) = self.pairs.pair_targets.get_mut(&key)
                {
                    *was = count.count;
                    *was_ns = count.anchor_ns;
                }
            }
        }
    }

    /// Whether `module` is the only module the endpoint can belong to and the
    /// only one of them this caller has an edge to.
    fn sole_edge(
        &self,
        caller: CallerId,
        module: &ModuleKey,
        admitted: &Result<Vec<ModuleKey>, ()>,
    ) -> bool {
        let Ok(modules) = admitted else {
            return false;
        };
        // The admitted set itself must be exactly the cached module (round 3,
        // F3-01): an admitted-but-unpublished sharer (its mapping stages, no
        // commit yet) reads edged == [cached] against the committed snapshot,
        // and confirming there would stage up to one pass's shared growth to
        // the cached arm. Anything else re-resolves pending and lets
        // publication decide.
        if modules.len() != 1 || modules[0] != *module {
            return false;
        }
        self.registry
            .module_id_for(module)
            .is_some_and(|id| self.registry.edge(caller, id).is_some())
    }

    /// The module a bound pair counts for, while it is still the only one.
    fn sole_bound_module(&self, key: PairKey) -> Option<ModuleKey> {
        let Some(PairTarget::Bound {
            caller,
            module,
            endpoint,
            ..
        }) = self.pairs.pair_targets.get(&key)
        else {
            return None;
        };
        let object = self.attach_set.endpoint(*endpoint)?.object;
        let admitted = self.update_modules_for_endpoint(*endpoint, object);
        self.sole_edge(*caller, module, &admitted)
            .then(|| module.clone())
    }

    pub(super) fn original_pid_exit_matches(&self, key: PairKey, recovery: &PairRecovery) -> bool {
        let Some(capture) = self.coverage.capture().filter(|capture| !capture.stopped) else {
            return false;
        };
        let Some(proof) = capture.original_pid_exit else {
            return false;
        };
        if !self.binder.domain_active(key.image.domain())
            || proof.domain() != key.image.domain()
            || capture.bound != Some(recovery.caller)
        {
            return false;
        }
        let scope = proof.scope();
        if !matches!(capture.scope, CaptureScopeCoverage::Pid(held) if held == scope)
            || !self.adapter.record(recovery.caller).is_some_and(|record| {
                record.pid == scope.pid && record.start_time == scope.start_time
            })
        {
            return false;
        }
        matches!(self.pairs.pair_targets.get(&key), Some(PairTarget::Bound {
            caller, module, endpoint, ..
        }) if *caller == recovery.caller
            && self.registry.module_id_for(module) == Some(recovery.carrier)
            && *endpoint == recovery.endpoint
            && self.attach_set.endpoint(*endpoint).is_some_and(|entry| entry.object.index() == key.object
                && !capture.changed_objects.contains(&entry.object)))
    }

    /// Stages one pair's count to its edge (C7 C4): the (base-rebased,
    /// growth-only past demotion — absolute for an unbased pair) count
    /// plus the counting-feed note, so the edge reads `counted`. Only
    /// for admitted modules and counts ≥ 1 — anything else leaves the
    /// witness standing, and the staging self-heals on the next
    /// refresh after admission. `base` is the accounted absolute the
    /// count rebases past (0 installs absolute); `since_ns` is the read
    /// that observed `base`: the coverage windows from there (round 4,
    /// window anchor).
    pub(super) fn stage_pair_count(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        count: PairCount,
        since_ns: u64,
        base: u64,
        diagnostic_source: Option<(PairKey, u64)>,
    ) {
        if count.count == 0 {
            return;
        }
        let admitted = self
            .registry
            .module_id_for(module)
            .and_then(|id| self.registry.module(id))
            .is_some_and(|record| record.admission == AdmissionState::Admitted);
        if let Some(recorder) = self.diag.recorder() {
            let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision);
            record.caller = Some(caller.0);
            if let Some(caller) = self.adapter.record(caller) {
                record.pid = Some(caller.pid);
                record.incarnation = Some(u64::from(caller.incarnation));
            }
            record.module = self.registry.module_id_for(module).map(|module| module.0);
            record.base = Some(base);
            record.staged = Some(count.count);
            record.pre = Some(count.anchor_ns);
            record.post = Some(count.last_ns);
            record.baseline_pre = (base != 0).then_some(since_ns);
            record.observation_ref = nonzero_ref(count.diagnostic_observation);
            record.transition_ref = nonzero_ref(count.diagnostic_transition);
            record.context_unavailable = base != 0 || record.observation_ref.is_none();
            if let Some((key, absolute)) = diagnostic_source {
                record = record.with_pair(key.diagnostic_key());
                record.absolute = Some(absolute);
                record.after = Some(base);
                record.through = Some(absolute);
            } else {
                record.context_unavailable = true;
            }
            record.decision = Some(if admitted {
                DiagnosticDecision::Staged
            } else {
                DiagnosticDecision::Rejected
            });
            record.reason = Some(if admitted {
                DiagnosticReason::SoleOwner
            } else {
                DiagnosticReason::NotAdmitted
            });
            recorder.record(record);
        }
        if !admitted {
            return;
        }
        self.registry.note_counted_use(
            caller,
            module,
            count.count,
            count.first_ns,
            count.last_ns,
            base,
        );
        self.registry
            .note_counted_until(caller, module, count.anchor_ns);
        self.registry
            .note_coverage(caller, module, CoverageNote::Counted { since_ns });
    }

    /// Stages the counted disclosure for one weak-evidence single-call
    /// exclusion: attribution resolves at publication against the
    /// same edges the adjacent witness sees (the registry owns both
    /// the staging and the decision).
    fn note_unproven_seed_excluded(&mut self, caller: CallerId, modules: &[ModuleKey]) {
        self.registry
            .note_unproven_seed_excluded(caller, modules.to_vec());
    }

    pub(super) fn bind_pair_count(
        &mut self,
        row: &WitnessRow,
        caller: CallerId,
        modules: &[ModuleKey],
    ) {
        let key = PairKey::of(row);
        let held_first = self
            .pairs
            .pair_counts
            .get(&key)
            .map(|count| count.first_ns)
            .unwrap_or(row.recorded_at_ns);
        let (base, staged, staged_ns, base_since) = match self.pairs.pair_targets.get(&key) {
            Some(PairTarget::Pending {
                base,
                staged,
                staged_ns,
                base_since,
                ..
            }) => (*base, *staged, *staged_ns, *base_since),
            Some(PairTarget::Bound {
                base,
                staged,
                staged_ns,
                base_since,
                ..
            }) => (*base, *staged, *staged_ns, *base_since),
            Some(
                PairTarget::Dropped {
                    base, base_since, ..
                }
                | PairTarget::Suspended {
                    base, base_since, ..
                },
            ) => {
                // A re-dropped pair rebases past its exact live base;
                // any stale fold memory from an earlier fold-and-revive
                // cycle no longer describes this incarnation.
                self.folded_pairs.forget(&key);
                (*base, *base, *base_since, *base_since)
            }
            // A pruned dropped pair keeps its exact base as a tombstone:
            // the revival rebases past it exactly like an unpruned drop.
            // A late-bound row (recorded before its caller's admission)
            // bases like an on-time row: the late bind proved the same
            // task held the same image from the row's first entry to
            // the sighting, so its pre-admission calls are this
            // caller's and count from the row's first entry (data
            // always: a known count is never dropped). A row whose
            // first recorded entry passed through a plan-proven setup
            // endpoint, whose caller spawned after the initial attach
            // with the endpoint already live, observed its setup seed
            // first: it bases past exactly that one call, so only
            // counted calls stage. A setup-member first sight with
            // weak timing evidence but exactly one observed call
            // excludes that call as a possible seed and discloses it;
            // only multi-call weak sights keep base 0.
            None => {
                let seeded = self.seeded_first_sight(row, caller);
                // Ruling 12-16 (R071C is a product defect): the single
                // observed call may be the setup seed, so excluding it
                // drops at most the unproven seed and never a proven
                // call. A tombstone revival keeps its exact drop
                // lineage instead and files no exclusion.
                let unproven_single = !seeded
                    && row.entry_count == 1
                    && self.pairs.setup_endpoints.contains(&row.endpoint);
                let fresh = if seeded || unproven_single {
                    (1, 1, held_first, held_first)
                } else {
                    (0, 0, 0, held_first)
                };
                let revived = self.pruned_pairs.base_of(&key).is_some();
                if unproven_single && !revived {
                    self.note_unproven_seed_excluded(caller, modules);
                }
                self.pruned_pairs.base_of(&key).map_or(fresh, |pruned| {
                    (
                        pruned.base,
                        pruned.base,
                        pruned.base_since,
                        pruned.base_since,
                    )
                })
            }
        };
        if self.diag.is_on() {
            let mut record =
                if let Some(count) = self.pairs.pair_counts.get(&key).map(|held| held.read) {
                    self.diagnostic_count_record(key, caller, count, base, staged, base_since)
                } else {
                    let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition)
                        .with_pair(key.diagnostic_key());
                    self.diagnostic_identity(&mut record, caller);
                    record.context_unavailable = true;
                    record
                };
            record.kind = DiagnosticKind::OwnershipTransition;
            record.prior_eligibility =
                self.pairs
                    .pair_targets
                    .get(&key)
                    .map(|target| match target {
                        PairTarget::Bound { .. } => Eligibility::SoleOwner,
                        PairTarget::Pending { .. } => Eligibility::Unproven,
                        _ => Eligibility::Unknown,
                    });
            record.new_eligibility = Some(Eligibility::Unproven);
            record.reason = Some(DiagnosticReason::PendingPublication);
            record.module = (modules.len() == 1)
                .then(|| {
                    self.registry
                        .module_id_for(&modules[0])
                        .map(|module| module.0)
                })
                .flatten();
            let seq = self
                .diag
                .recorder()
                .and_then(|recorder| recorder.record(record))
                .unwrap_or(0);
            if let Some(count) = self.pairs.pair_counts.get_mut(&key) {
                count.diagnostic_transition = seq;
            }
            if let Some(recovery) = self.recovery.recoveries.get_mut(&key) {
                recovery.diagnostic.transition_ref = seq;
            }
        }
        // A new, generically bound witness still owns its ordinary publication
        // placement. It does not borrow or discharge an armed retirement proof.
        if modules.len() == 1
            && let Some(recovery) = self
                .recovery
                .recoveries
                .get_mut(&key)
                .filter(|recovery| recovery.epoch.is_none())
        {
            recovery.blocked = false;
        }
        self.bump_placement_generation(key);
        let _ = self.take_pruned_pair_base(&key);
        self.pairs.pair_targets.insert(
            key,
            PairTarget::Pending {
                caller,
                modules: modules.to_vec(),
                staged,
                staged_ns,
                endpoint: row.endpoint,
                base,
                base_since,
            },
        );
        if let Some(count) = self.pairs.pair_counts.get(&key).map(|held| held.read)
            && count.count > staged
        {
            self.stage_pending_count(key, caller, modules, count, base_since, base);
            if let Some(PairTarget::Pending {
                staged, staged_ns, ..
            }) = self.pairs.pair_targets.get_mut(&key)
            {
                *staged = count.count;
                *staged_ns = count.anchor_ns;
            }
        }
    }

    pub(super) fn generic_predecessor(&self, key: PairKey, recovery: &PairRecovery) -> bool {
        (recovery.epoch.is_none() || recovery.epoch_pending)
            && matches!(self.pairs.pair_targets.get(&key), Some(PairTarget::Pending { base, staged, .. }) if staged > base)
    }

    pub(super) fn downgrade(&mut self, caller: CallerId, module: Option<ModuleKey>, loss: bool) {
        if loss {
            self.registry
                .note_unbound_row_loss(caller, module, UNBOUND_ROW_LOSS);
        } else {
            self.registry.note_use_before_admission(caller, module);
        }
    }

    /// Whether an on-time row's first sight is the caller's setup seed
    /// (fetch the function table): the row's witness endpoint — the
    /// endpoint the pair's first recorded entry passed through — is a
    /// plan-proven setup hook, the caller provably spawned after the
    /// initial attach, and that endpoint was already live then, so the
    /// seed was observed (a seed missed before its endpoint attached
    /// keeps base 0). Ticks alone never exclude: an ordinary first
    /// entry at the same timing keeps base 0. All three stamps share
    /// the boot-time tick basis (suspend-proof). Same-tick births,
    /// unknown start times, a missing cutover, unattached endpoints
    /// and unproven endpoints all keep base 0: the seed base applies
    /// only when every proof holds.
    fn seeded_first_sight(&self, row: &WitnessRow, caller: CallerId) -> bool {
        if !self.pairs.setup_endpoints.contains(&row.endpoint) {
            return false;
        }
        let Some(attach) = self.pairs.attach_ticks else {
            return false;
        };
        let Some(started) = self
            .adapter
            .record(caller)
            .and_then(|record| record.start_time)
        else {
            return false;
        };
        if started <= attach {
            return false;
        }
        self.coverage
            .capture()
            .and_then(|capture| capture.attached_ticks.get(&row.endpoint))
            .is_some_and(|live| *live < started)
    }
}
