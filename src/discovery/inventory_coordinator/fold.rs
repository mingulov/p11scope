//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Closes up to `max` retired graph files (§1.8); `true` when the
    /// chain is empty. The lane calls this while opening the next graph
    /// batch so no synchronous close joins a graph credit.
    // consumed by T12a: called when the next graph batch opens.
    #[allow(dead_code)]
    pub(crate) fn close_retired_graph_files(&mut self, max: usize) -> bool {
        self.engine.close_retired_files(max)
    }

    /// Stop-time deferral summaries: one appended gap per key with
    /// deferrals (one per module, plus one run-wide gap for endpoints
    /// no module claims), carrying the distinct deferred total, the
    /// pass count and the stop outcome. Each summary attributes where
    /// its receipts did: the fold's own deferred ids split into
    /// attached, failed (sticky) and still deferred, never
    /// reattributed by fold-time membership, so every deferred
    /// endpoint counts exactly once under the module it deferred
    /// for, and "all attached by stop" reads only when none failed
    /// and none is still deferred. The per-receipt rows stay:
    /// gaps and the event stream stay append-only, and concise folds
    /// each module's rows under its summary at render time. Silent
    /// when no receipt ever deferred. True when anything staged, so
    /// the tail can publish it. Runs once, from
    /// [`Self::end_capture_coverage`].
    pub(super) fn fold_deferred_attach_gaps(&mut self) -> bool {
        if self.deferral_folds.is_empty() {
            return false;
        }
        let folds = std::mem::take(&mut self.deferral_folds);
        self.folded_deferral_ids.clear();
        let Some(capture) = self.capture.as_ref() else {
            return false;
        };
        let mut staged = false;
        for (key, fold) in &folds {
            // Each deferred endpoint lands in exactly one outcome:
            // failed (sticky, so it wins over any stale attach stamp),
            // else attached, else still deferred at stop.
            let (mut attached, mut failed, mut still) = (0usize, 0usize, 0usize);
            for id in &fold.deferred_ids {
                if capture.failed.contains(id) {
                    failed += 1;
                } else if capture.attached_at.contains_key(id) {
                    attached += 1;
                } else {
                    still += 1;
                }
            }
            let total = fold.deferred_ids.len();
            let scope = if key.is_some() {
                String::new()
            } else {
                " with no recorded module".to_string()
            };
            // Stop-only folds (the stop note folded ids no pass receipt
            // ever deferred) name no pass span and no per-pass peak: no
            // pass measured them.
            let span = if fold.passes == 0 {
                "deferred at stop".to_string()
            } else if fold.passes == 1 {
                "deferred over 1 pass".to_string()
            } else {
                format!("deferred over {} passes", fold.passes)
            };
            // The distinct total is exact; the per-pass peak rides
            // beside it only when it differs (non-nested patterns),
            // so the line stays truthful either way.
            let mut outcome = Vec::new();
            if fold.passes > 0 && fold.max_deferred != total {
                outcome.push(format!("peak {} in one pass", fold.max_deferred));
            }
            let finished = failed == 0 && still == 0;
            if finished {
                outcome.push("all attached by stop".to_string());
            } else {
                // Only the non-zero outcomes are named; they sum to
                // the distinct total.
                if attached > 0 {
                    outcome.push(format!("{attached} attached by stop"));
                }
                if failed > 0 {
                    outcome.push(format!("{failed} failed to attach"));
                }
                if still > 0 {
                    outcome.push(format!("{still} still deferred at stop"));
                }
            }
            let head = if finished {
                "attach finished late"
            } else {
                "attach unfinished at stop"
            };
            let reason = format!(
                "{head}: {total} endpoint(s){scope} {span} ({}); counted uses are lower bounds",
                outcome.join("; "),
            );
            match key.as_ref().map(attach_module_registry_key) {
                Some(registry_key) => self.registry.record_gap_for_key(
                    None,
                    registry_key,
                    None,
                    DEFERRED_ATTACH_SUBJECT.into(),
                    reason,
                    None,
                ),
                None => self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: DEFERRED_ATTACH_SUBJECT.into(),
                    reason,
                    budget: None,
                    units: None,
                }),
            }
            staged = true;
        }
        staged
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
    pub(super) fn prune_dropped_pair_targets(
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
        if self.pair_dropped_tombstones.len() >= self.pair_prune_cap {
            let mut candidates: Vec<(PairKey, u64, u32)> = self
                .pair_dropped_tombstones
                .iter()
                .map(|(key, tomb)| (*key, tomb.pruned_since, tomb.pid))
                .collect();
            let (start, end) =
                Self::rotate_sweep_window(&mut candidates, &mut self.pair_evict_cursor);
            let source = self.adapter.source();
            let mut victims = Vec::new();
            for (key, _, pid) in &candidates[start..end] {
                let owner_start = self
                    .pair_dropped_tombstones
                    .get(key)
                    .and_then(|tomb| tomb.owner_start);
                if Self::tombstone_owner_gone(gone_memo, start_memo, source, *pid, owner_start) {
                    victims.push(*key);
                }
            }
            for key in victims {
                self.pair_dropped_tombstones.remove(&key);
                self.pair_prune_overflow = self.pair_prune_overflow.saturating_add(1);
            }
        }
        let due: Vec<PairKey> = self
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
            self.pair_prune_cap
                .saturating_sub(self.pair_dropped_tombstones.len()),
        );
        self.preevict_folded_room(folds_expected, gone_memo, start_memo);
        for key in due {
            let Some(PairTarget::Dropped {
                base,
                base_since,
                pid,
                owner_start,
            }) = self.pair_targets.get(&key)
            else {
                continue;
            };
            let (base, base_since, pid, owner_start) = (*base, *base_since, *pid, *owner_start);
            self.pair_targets.remove(&key);
            let class = PairKeyClass {
                domain: key.image.domain(),
                object: key.object,
            };
            let total = self.pair_dropped_totals.entry(class).or_default();
            total.rows = total.rows.saturating_add(1);
            total.base = total.base.saturating_add(base);
            // One due row leaves the map here exactly once: the
            // tombstone keeps the exact base while the bound has room,
            // otherwise the row is aggregate-only and counted, and its
            // key is remembered so a later revival files a disclosed
            // gap instead of re-crediting.
            if self.pair_dropped_tombstones.len() < self.pair_prune_cap {
                self.pair_folded.remove(&key);
                self.pair_dropped_tombstones.insert(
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
                self.pair_prune_overflow = self.pair_prune_overflow.saturating_add(1);
                self.remember_folded_pair(key, pid, owner_start, base, now_ns);
            }
        }
        // Age drain: a tombstone past the keep window leaves the map
        // only for a gone task whose base is past the window too; the
        // base stays in the exact aggregate, and the overflow counts
        // each age fold once, like a bound fold. Liveness resolves
        // through the pass memo shared with the binder and EXEC
        // stash; rotation matches both victim sweeps.
        let mut expired: Vec<(PairKey, u64, u32)> = self
            .pair_dropped_tombstones
            .iter()
            .filter(|(_, tomb)| {
                now_ns.saturating_sub(tomb.pruned_since) >= PAIR_TOMBSTONE_KEEP_NS
                    && now_ns.saturating_sub(tomb.base_since) >= PAIR_TOMBSTONE_KEEP_NS
            })
            .map(|(key, tomb)| (*key, tomb.pruned_since, tomb.pid))
            .collect();
        let (start, end) = Self::rotate_sweep_window(&mut expired, &mut self.pair_drain_cursor);
        let source = self.adapter.source();
        let mut victims = Vec::new();
        for (key, _, pid) in &expired[start..end] {
            let owner_start = self
                .pair_dropped_tombstones
                .get(key)
                .and_then(|tomb| tomb.owner_start);
            if Self::tombstone_owner_gone(gone_memo, start_memo, source, *pid, owner_start) {
                victims.push(*key);
            }
        }
        let mut drained = 0u64;
        for key in victims {
            self.pair_dropped_tombstones.remove(&key);
            drained = drained.saturating_add(1);
        }
        self.pair_prune_overflow = self.pair_prune_overflow.saturating_add(drained);
    }

    /// Settle one pair recovery that can never suspend: a Dropped or
    /// pruned pair (never publishes, so no retirement proof is needed),
    /// or any pair whose caller record is gone (folded or otherwise
    /// forgotten). The withheld range discloses through the existing
    /// retirement-count gap (never silent; gaps name the folded caller
    /// by label without pinning it), the Dropped base, tombstone and
    /// aggregate stay untouched for exact pruning and revival, a live
    /// target naming the same gone caller drops into Dropped (like the
    /// fold), and the recovery leaves the map and order. A live target
    /// naming a different caller (a revival past a stuck entry) keeps
    /// its target, held read and generation — only the stuck recovery
    /// leaves, so the reviving caller can mint its own. Never suspends,
    /// never rewrites a base to a watermark, never clobbers.
    pub(super) fn settle_pair_recovery(
        &mut self,
        key: PairKey,
        mut recovery: PairRecovery,
        held: Option<PairCount>,
        fold_order: Option<&mut PairFoldWork>,
    ) {
        let live_same_caller = matches!(
            self.pair_targets.get(&key),
            Some(
                PairTarget::Bound { caller, .. }
                    | PairTarget::Pending { caller, .. }
                    | PairTarget::Suspended { caller, .. }
            ) if *caller == recovery.caller
        );
        // A held read for a different live caller belongs to that
        // caller, not to this recovery: never gap it here.
        let gap_held = if live_same_caller
            || !matches!(
                self.pair_targets.get(&key),
                Some(
                    PairTarget::Bound { .. }
                        | PairTarget::Pending { .. }
                        | PairTarget::Suspended { .. }
                )
            ) {
            held
        } else {
            None
        };
        recovery.withhold_reads();
        if let Some(read) = recovery.fence.take() {
            recovery.withheld_through = recovery.withheld_through.max(read.count);
        }
        let flushed = recovery.withheld_through.max(recovery.discarded_through);
        if let Some(held) = gap_held {
            self.diagnostic_withheld(
                key,
                &recovery,
                recovery.watermark,
                held.count,
                DiagnosticReason::IdentityChanged,
                Some(held),
            );
            self.registry.note_retirement_count_gap(
                recovery.caller,
                recovery.watermark,
                held.count,
            );
            recovery.watermark = recovery.watermark.max(held.count);
        }
        recovery.withheld_through = recovery.watermark.max(flushed);
        recovery.discarded_through = recovery.watermark;
        self.flush_withheld_prefix(key, &mut recovery, DiagnosticReason::IdentityChanged);
        if live_same_caller {
            // The Dropped base remembers attributed or disclosed
            // history: never below the flushed watermark, so a later
            // revival rebinds past the disclosed range instead of
            // attributing it again.
            let (base, base_since) = self.pair_drop_base(&key);
            let base = base.max(recovery.watermark);
            let _ = self.take_pruned_pair_base(&key);
            let (pid, owner_start) = self.record_pid_and_start_or_unknown(recovery.caller);
            self.pair_targets.insert(
                key,
                PairTarget::Dropped {
                    base,
                    base_since,
                    pid,
                    owner_start,
                },
            );
            self.pair_counts.remove(&key);
            self.placement_generations.remove(&key);
        }
        match fold_order {
            Some(pairs) => self.remove_fold_order_key(pairs, &key),
            None => {
                if let Some(pos) = self.recovery_order.iter().position(|keyed| *keyed == key) {
                    #[cfg(test)]
                    {
                        self.recovery_order_search_visits = self
                            .recovery_order_search_visits
                            .saturating_add(pos as u64 + 1);
                    }
                    self.recovery_order.swap_remove(pos);
                    if self.recovery_cursor > pos {
                        self.recovery_cursor -= 1;
                    }
                    self.recovery_cursor %= self.recovery_order.len().max(1);
                } else {
                    #[cfg(test)]
                    {
                        self.recovery_order_search_visits = self
                            .recovery_order_search_visits
                            .saturating_add(self.recovery_order.len() as u64);
                    }
                }
            }
        }
    }

    /// Drop one departed caller's live pair targets (bound, pending or
    /// suspended) into the existing Dropped machinery: the staged
    /// absolute lands in the base exactly like a rejected drop, the
    /// held read and the stalled recovery leave with it, and the
    /// grace prune plus tombstones take it from there (late rows
    /// revive past the base; the tombstone names no caller). Without
    /// this a suspended pair pins its exited caller forever: nothing
    /// else resolves a dead caller's placement. Routine churn work,
    /// not a count decision, so no diagnostic record.
    pub(super) fn drop_caller_pairs_for_fold(&mut self, id: CallerId, pairs: &mut PairFoldWork) {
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
    pub(super) fn drop_pair_target_for_fold(
        &mut self,
        caller: CallerId,
        key: PairKey,
        pairs: &mut PairFoldWork,
    ) {
        #[cfg(test)]
        {
            self.fold_pair_drop_visits = self.fold_pair_drop_visits.saturating_add(1);
        }
        let target_caller = match self.pair_targets.get(&key) {
            Some(
                PairTarget::Bound { caller, .. }
                | PairTarget::Pending { caller, .. }
                | PairTarget::Suspended { caller, .. },
            ) => Some(*caller),
            Some(PairTarget::Dropped { .. }) | None => None,
        };
        if let Some(caller) = target_caller
            && self
                .recoveries
                .get(&key)
                .is_some_and(|recovery| recovery.caller == caller)
        {
            // The held read belongs to this same caller (its live
            // target names it), so the settle gaps it with the
            // withheld prefix instead of dropping it.
            let held = self.pair_counts.get(&key).map(|held| held.read);
            self.settle_recovery_for_fold(key, held, pairs);
        }
        let (base, base_since) = self.pair_drop_base(&key);
        let _ = self.take_pruned_pair_base(&key);
        let (pid, owner_start) = self.record_pid_and_start_or_unknown(caller);
        self.pair_targets.insert(
            key,
            PairTarget::Dropped {
                base,
                base_since,
                pid,
                owner_start,
            },
        );
        self.pair_counts.remove(&key);
        self.placement_generations.remove(&key);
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
    pub(super) fn settle_recovery_for_fold(
        &mut self,
        key: PairKey,
        held: Option<PairCount>,
        pairs: &mut PairFoldWork,
    ) {
        let Some(recovery) = self.recoveries.remove(&key) else {
            return;
        };
        self.settle_pair_recovery(key, recovery, held, Some(pairs));
    }

    /// Settle one stranded recovery for a caller fold, disclosing any
    /// withheld range.
    pub(super) fn settle_stranded_recovery_for_fold(
        &mut self,
        key: PairKey,
        pairs: &mut PairFoldWork,
    ) {
        #[cfg(test)]
        {
            self.fold_pair_settle_visits = self.fold_pair_settle_visits.saturating_add(1);
        }
        // Dropped pairs hold no read (the absorb path skips them);
        // a held read here belongs to a revived live caller for the
        // same key, never to this recovery, so settle does not gap it.
        self.settle_recovery_for_fold(key, None, pairs);
    }

    /// One caller edge's fold facts through the same reads the live
    /// presentation uses — coverage, entry observation, semantic label
    /// and layer flag — so the fold judges identical facts. A missing
    /// edge has no facts.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn caller_edge_fold_facts(
        &self,
        caller: CallerId,
        module: ModuleId,
        forwarding: &BTreeSet<ModuleId>,
        claimed_children: &BTreeSet<(CallerId, ModuleId)>,
        active_set: &BTreeSet<CallerId>,
        refused_set: &BTreeSet<CallerId>,
    ) -> Option<EdgeFoldFacts> {
        let edge = self.registry.edge(caller, module)?;
        let coverage = self.presented_coverage(edge);
        let observation = self.registry.entry_observation_for(edge, &coverage);
        let semantic_label = crate::inventory_present::edge_semantic_label(
            edge.semantics.as_ref(),
            claimed_children.contains(&(caller, module)),
        );
        let forwarding = crate::inventory_present::edge_layer_is_forwarding(
            module,
            caller,
            forwarding,
            active_set,
            refused_set,
        );
        Some(EdgeFoldFacts {
            coverage,
            observation,
            semantic_label,
            forwarding,
        })
    }

    /// Fold one caller edge into its module's departed aggregate,
    /// through the same facts the live presentation reads. Returns the
    /// folded entries and whether the edge carried claims; a missing
    /// edge (already folded) contributes nothing.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fold_caller_edge_for_fold(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        forwarding: &BTreeSet<ModuleId>,
        claimed_children: &BTreeSet<(CallerId, ModuleId)>,
        active_set: &BTreeSet<CallerId>,
        refused_set: &BTreeSet<CallerId>,
        now_ns: u64,
    ) -> Option<(u64, bool)> {
        #[cfg(test)]
        {
            self.fold_edge_commit_visits = self.fold_edge_commit_visits.saturating_add(1);
        }
        let facts = self.caller_edge_fold_facts(
            caller,
            module,
            forwarding,
            claimed_children,
            active_set,
            refused_set,
        )?;
        let stats = self
            .registry
            .fold_caller_edge(caller, module, facts, now_ns);
        Some((stats.entries, stats.had_claims))
    }

    /// Fold one instance into its module's departed aggregate. Returns
    /// its module, whether it joined (any API returns), and whether it
    /// carried claims; a missing instance contributes nothing.
    pub(super) fn fold_caller_instance_for_fold(
        &mut self,
        instance: RegistryInstanceId,
        now_ns: u64,
    ) -> Option<(ModuleId, bool, bool)> {
        #[cfg(test)]
        {
            self.fold_instance_commit_visits = self.fold_instance_commit_visits.saturating_add(1);
        }
        let taken = self.registry.take_instance_for_fold(instance)?;
        let (module, joined, claims) =
            crate::discovery::caller_registry::CallerRegistry::taken_instance_marks(
                taken.record.module,
                taken.semantic.as_ref(),
            );
        // Key rows outlive their instance row: keep the join keys
        // so text and CBOM still resolve provider and program.
        self.registry
            .insert_folded_instance(taken.record.module, instance, taken.record.caller);
        self.registry.fold_taken_instance(taken, now_ns);
        Some((module, joined, claims))
    }

    /// Name one folded caller in one touched module's departed
    /// identity set, on the member traversal's first touch of that
    /// module; a row-less caller (no edges, no instances) counts on
    /// without naming anything, exactly like before. The reservation
    /// charges one unit per insert, derived from the same per-pass
    /// index the traversal folds from, so the admitted cost covers
    /// both without a separate module pass.
    pub(super) fn insert_folded_module_identity(
        &mut self,
        id: CallerId,
        record: &crate::discovery::caller_registry::CallerRecord,
        module: ModuleId,
        status: Option<crate::caller_metadata::presentation::MetadataStatus>,
    ) {
        #[cfg(test)]
        {
            self.fold_commit_identity_inserts = self.fold_commit_identity_inserts.saturating_add(1);
            self.fold_identity_insert_marks.push((
                self.fold_edge_commit_visits,
                self.fold_instance_commit_visits,
            ));
        }
        self.registry.insert_departed_identity(
            module,
            DepartedIdentity {
                caller: id,
                pid: record.pid,
                start_time: record.start_time,
                incarnation: record.incarnation,
                exe: record.exe.clone(),
                authority: record.authority,
                lifecycle: record.lifecycle,
                lifecycle_reason: record.lifecycle_reason.clone(),
                first_seen_ns: record.first_seen_ns,
                last_seen_ns: record.last_seen_ns,
                exec_observed: record.exec_observed,
                metadata_status: status,
            },
        );
    }

    /// Record one live-fold eviction for its revival: the exact
    /// latch while it has room, else the exact overflow tier, else a
    /// fail-closed poison bit for the class. Callers already counted
    /// the overflow.
    pub(super) fn insert_fold_latch(&mut self, victim: PairKey) {
        if self.pair_fold_lost.len() < self.pair_prune_cap {
            self.pair_fold_lost.insert(victim);
            return;
        }
        if self.pair_fold_lost_overflow.len() < self.pair_prune_cap {
            self.pair_fold_lost_overflow.insert(victim);
            return;
        }
        self.pair_fold_lost_poisoned.insert(PairKeyClass {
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
    pub(super) fn preevict_folded_room(
        &mut self,
        folds_expected: usize,
        gone_memo: &mut HashMap<u32, bool>,
        start_memo: &mut HashMap<u32, Option<u64>>,
    ) {
        let shortfall = self
            .pair_folded
            .len()
            .saturating_add(folds_expected)
            .saturating_sub(self.pair_prune_cap);
        if shortfall == 0 {
            return;
        }
        // Total order even for small maps: pops below take the oldest
        // first, and rotation windows are stamp-ordered too.
        let mut candidates: Vec<(PairKey, u64, u32)> = self
            .pair_folded
            .iter()
            .map(|(candidate, folded)| (*candidate, folded.folded_since, folded.pid))
            .collect();
        candidates.sort_by_key(|a| (a.1, a.2));
        let (start, end) =
            Self::rotate_sweep_window(&mut candidates, &mut self.pair_fold_evict_cursor);
        let source = self.adapter.source();
        let mut gone_victims = Vec::new();
        for (candidate, _, candidate_pid) in &candidates[start..end] {
            let owner_start = self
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
            self.pair_folded.remove(victim);
        }
        // Silent evictions may have covered the shortfall; otherwise
        // the oldest visited folds leave counted-and-latched (an
        // impossible revival stays impossible), oldest first, without
        // new probes — then unvisited oldest-first, same counting.
        let mut shortfall = self
            .pair_folded
            .len()
            .saturating_add(folds_expected)
            .saturating_sub(self.pair_prune_cap);
        for pos in (start..end).chain(0..start).chain(end..candidates.len()) {
            if shortfall == 0 {
                break;
            }
            let (victim, _, _) = candidates[pos];
            if self.pair_folded.remove(&victim).is_none() {
                continue;
            }
            self.pair_fold_memory_overflow = self.pair_fold_memory_overflow.saturating_add(1);
            self.insert_fold_latch(victim);
            shortfall -= 1;
        }
    }

    /// Remember one aggregate-folded dropped pair for its revival.
    /// Room was pre-evicted once per pass before the due loop; the
    /// fallback below only fires if prediction drifted, so the map
    /// holds its bound by construction either way. Never probes: all
    /// liveness for the pass happened in the pre-eviction window.
    pub(super) fn remember_folded_pair(
        &mut self,
        key: PairKey,
        pid: u32,
        owner_start: Option<u64>,
        base: u64,
        now_ns: u64,
    ) {
        if self.pair_folded.len() >= self.pair_prune_cap
            && let Some(victim) = self.pair_folded.keys().next().copied()
        {
            self.pair_folded.remove(&victim);
            self.pair_fold_memory_overflow = self.pair_fold_memory_overflow.saturating_add(1);
            self.insert_fold_latch(victim);
        }
        self.pair_folded.insert(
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
        self.pair_fold_memory_overflow
    }

    /// Test-only: folded-key memory evictions of live tasks.
    #[cfg(test)]
    pub(crate) fn pair_fold_memory_overflow_for_test(&self) -> u64 {
        self.pair_fold_memory_overflow
    }

    /// Test-only: edges examined while sizing fold admission.
    #[cfg(test)]
    pub(crate) fn fold_edge_sizing_visits_for_test(&self) -> u64 {
        self.fold_edge_sizing_visits.get()
    }

    /// Test-only: count-ownership summaries examined while sizing fold
    /// admission.
    #[cfg(test)]
    pub(crate) fn fold_summary_sizing_visits_for_test(&self) -> u64 {
        self.fold_summary_sizing_visits.get()
    }

    /// Test-only: departed-identity count-map entries rebuilt outside
    /// the shared stop stride.
    #[cfg(test)]
    pub(crate) fn fold_identity_unpaced_writes_for_test(&self) -> u64 {
        self.fold_identity_unpaced_writes.get()
    }

    /// Test-only: declared-layer matcher visits at the fold-planning
    /// call site.
    #[cfg(test)]
    pub(crate) fn forwarding_match_visits_for_test(&self) -> u64 {
        self.forwarding_match_visits.get()
    }

    /// Test-only: pair targets examined by departed-caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_target_visits_for_test(&self) -> u64 {
        self.fold_pair_target_visits
    }

    /// Test-only: pair recoveries examined by departed-caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_recovery_visits_for_test(&self) -> u64 {
        self.fold_pair_recovery_visits
    }

    /// Test-only: caller edges touched while folding.
    #[cfg(test)]
    pub(crate) fn fold_edge_commit_visits_for_test(&self) -> u64 {
        self.fold_edge_commit_visits
    }

    /// Test-only: caller instances touched while folding.
    #[cfg(test)]
    pub(crate) fn fold_instance_commit_visits_for_test(&self) -> u64 {
        self.fold_instance_commit_visits
    }

    /// Test-only: pair targets dropped by caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_drop_visits_for_test(&self) -> u64 {
        self.fold_pair_drop_visits
    }

    /// Test-only: stranded pair recoveries settled by caller folds.
    #[cfg(test)]
    pub(crate) fn fold_pair_settle_visits_for_test(&self) -> u64 {
        self.fold_pair_settle_visits
    }

    /// Test-only: departed identities inserted by caller folds.
    #[cfg(test)]
    pub(crate) fn fold_commit_identity_inserts_for_test(&self) -> u64 {
        self.fold_commit_identity_inserts
    }

    /// Test-only: caller rows currently carried for retirement.
    #[cfg(test)]
    pub(crate) fn rendered_len_for_test(&self) -> usize {
        self.rendered_callers.len()
    }

    /// Test-only: (edge folds, instance folds) completed at each
    /// departed-identity insert, in insertion order.
    #[cfg(test)]
    pub(crate) fn fold_identity_insert_marks_for_test(&self) -> &[(u64, u64)] {
        &self.fold_identity_insert_marks
    }

    /// Replace the carried rows with the freshly certified set. A
    /// credit-deferred row's old membership must not authorize its
    /// fold once its terminal payload changed while a revision waits
    /// in the stream FIFO (the post-fold forget would erase the
    /// digest and the queued update together). The streaming wrapper
    /// stages the set locally through the shared stride and commits
    /// it here wholesale once it is complete; rows that stay eligible
    /// are re-noted every pass, so replacing them only defers them
    /// until their revision lands.
    pub(crate) fn set_rendered_callers(&mut self, certified: BTreeSet<CallerId>) {
        self.rendered_callers = certified;
    }

    /// Retire rendered caller rows whose process is proven ended into the
    /// counted aggregates. A row referenced by a pending row, an owner,
    /// a handoff, a pending binder row or the capture target keeps its
    /// facts; edges, instances, pairs and recoveries fold instead
    /// (counts, breakdowns and identities survive in the departed
    /// aggregate, staged absolutes in the dropped-pair machinery) and
    /// gaps keep naming the folded caller by label. `subset` is the
    /// seated lane's attested subset, if any: folded callers'
    /// Joint-terminal contributions evaluate under it (it never
    /// changes afterwards). Binder and pair tables scan once per call,
    /// never once per caller; the call folds at most
    /// [`FOLD_CALLERS_PER_PUBLICATION`] rows, stops promptly on stop,
    /// and leaves whatever it did not reach carried, so the remainder
    /// resumes next pass without a re-note. Returns how many rows
    /// retired and what folded.
    ///
    /// Bounded work: the entry gate runs before any planning, every
    /// planning scan counts its units through one shared
    /// [`FOLD_PLAN_STRIDE`] cursor and aborts on stop (planning is
    /// pure, so the next pass rebuilds it), and a fresh stop check
    /// runs where the pure plan meets the first mutation. Rows
    /// leave the carry as decided — folded, vetoed, deferred or
    /// simply not a candidate — so an abort keeps the unprocessed
    /// suffix carried without rebuilding it. Each fold reserves its
    /// charge before it runs — one credit plus one per further member
    /// stride, counting one unit per touched module's departed
    /// identity alongside the member units — and a caller that does
    /// not fit the remaining credits waits for a fresh window. A
    /// caller costlier than a whole window never folds: no window can
    /// reserve it, so it remains in inventory, unfolded, with its
    /// evidence kept, under the counted
    /// [`FOLD_DEFERRED_OVERSIZED_SUBJECT`] gap, while fitting callers
    /// still fold atomically. Released pidfd custody joins a bounded
    /// close queue serviced one pin per stop check; a stop defers the
    /// remainder under coordinator custody. The stop query covers the
    /// local flag and the wired operator counter alike.
    pub(crate) fn retire_rendered_callers(
        &mut self,
        now_ns: u64,
        subset: Option<&AttestedSubset>,
    ) -> FoldReceipt {
        let query = self.stop_query();
        self.retire_rendered_callers_with_stop(now_ns, subset, query.as_ref())
    }

    /// [`Self::retire_rendered_callers`] with an explicit stop query:
    /// tests pin mid-stride aborts with a counting one. The plain
    /// entry builds the live query from the wired sources itself.
    pub(crate) fn retire_rendered_callers_with_stop(
        &mut self,
        now_ns: u64,
        subset: Option<&AttestedSubset>,
        stop: &dyn Fn() -> bool,
    ) -> FoldReceipt {
        // The entry gate runs before any planning — and before the
        // close drain: a stopped retirement plans nothing, folds
        // nothing, closes nothing, and leaves the carry intact for
        // the resume.
        if stop() {
            return FoldReceipt::default();
        }
        // Keymeta Task 7 (spec §17.5, INV-2): retire one bounded
        // slice of queued departed-INFO rows per call — even when
        // nothing new rendered — so a single caller can never stall
        // a pass. Folds complete over subsequent calls. Past the
        // stop gate above: a stopped retirement folds nothing.
        self.info_join
            .fold_step(crate::inventory_provider_info::INFO_FOLD_ROWS_PER_CALL);
        if self.rendered_callers.is_empty() {
            // No rows wait, but a stopped or credit-bounded drain may
            // have left closes queued: service one credit while quiet.
            self.drain_close_queue(stop, 0);
            return FoldReceipt::default();
        }
        // Released pidfd custody joins the bounded close queue: every
        // return path below converges on the paced drain, so no
        // last-owner close runs inside a fold credit and no release
        // strands on an abort.
        let mut handoff: Vec<Arc<PidPin>> = Vec::new();
        let mut spent = 0;
        let receipt = self.retire_inner(now_ns, subset, stop, &mut handoff, &mut spent);
        self.pending_close_queue.append(&mut handoff);
        self.drain_close_queue(stop, spent);
        receipt
    }

    /// One retirement pass under an explicit stop query, with
    /// released pidfd custody handed out for the caller's drain.
    pub(super) fn retire_inner(
        &mut self,
        now_ns: u64,
        subset: Option<&AttestedSubset>,
        stop: &dyn Fn() -> bool,
        handoff: &mut Vec<Arc<PidPin>>,
        spent: &mut usize,
    ) -> FoldReceipt {
        let mut stride = scopekit_credit::Stride::new();
        // One referenced-caller set per call, not one scan per candidate:
        // steady state can render the whole caller budget every pass.
        // The scan is pure: an abort leaves the carry untouched.
        let Some(referenced) = self.referenced_callers(|| stride.unit(stop)) else {
            return FoldReceipt::default();
        };
        // Phase 1: fold candidates through the cheap per-row checks.
        // The carry stays in place while the snapshot scans: an abort
        // returns with every row still carried, and rows the pass
        // decides leave the set as decided — the unprocessed suffix
        // is never rebuilt, it is simply never taken.
        let mut rendered = Vec::new();
        for id in self.rendered_callers.iter().copied() {
            if stride.unit(stop) {
                return FoldReceipt::default();
            }
            rendered.push(id);
        }
        let mut candidates = Vec::new();
        let mut drops = Vec::new();
        for id in rendered {
            if stride.unit(stop) {
                return FoldReceipt::default();
            }
            let Some(record) = self.adapter.record(id) else {
                drops.push(id);
                continue;
            };
            if !record.retired
                || !matches!(
                    record.lifecycle,
                    CallerLifecycle::Exited | CallerLifecycle::ExecRetired
                )
            {
                drops.push(id);
                continue;
            }
            if referenced.contains(&id) {
                drops.push(id);
                continue;
            }
            candidates.push((id, record.clone()));
        }
        // Missing, live and referenced rows drop here and re-note from
        // the view next pass, as before. Each removal counts through
        // the shared stride: an abort keeps the unreached drops
        // carried, and the next pass re-derives them from scratch, so
        // a partial removal only defers cleanup.
        for id in drops {
            if stride.unit(stop) {
                return FoldReceipt::default();
            }
            self.rendered_callers.remove(&id);
        }
        // Phase 2: the release plan, member sizes and fold indexes,
        // built once when candidates exist (skipped when empty: most
        // passes retire nothing and must not scan). Pure: an abort
        // discards them and every row stays carried for the rebuild.
        let mut release = None;
        let mut sizes = None;
        let mut folded: Option<FoldContext> = None;
        let mut pairs: Option<PairFoldWork> = None;
        if !candidates.is_empty() {
            let Some(plan) = self.binder.plan_retired_release(|| stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            let Some(member_sizes) = self.fold_member_sizes(|| stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            let Some(ctx) = self.fold_context(subset, &member_sizes, || stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            let Some(work) = self.pair_fold_work(|| stride.unit(stop)) else {
                return FoldReceipt::default();
            };
            release = Some(plan);
            sizes = Some(member_sizes);
            folded = Some(ctx);
            pairs = Some(work);
        }
        let mut receipt = FoldReceipt::default();
        let mut credits = FOLD_CALLERS_PER_PUBLICATION;
        // Phase 3: folds with bounded credits and stop checks. Vetoed
        // rows drop (the view re-notes them); stop and credit breaks
        // leave the unreached remainder carried for the next pass.
        let rest = candidates.into_iter();
        for (id, record) in rest {
            // A sealed semantic gap still awaiting its finalizer pins
            // the row; the fold defers and the next pass retries. This
            // pure check runs before any clearing, so a deferred row
            // keeps all of its evidence.
            if !self.semantic_bindings.foldable(id) {
                self.rendered_callers.remove(&id);
                continue;
            }
            // The stop and credit gate stays pure: a waiting row
            // keeps its binder evidence until its own fold runs, so
            // this check precedes the clearing below.
            if stop() || credits == 0 {
                break;
            }
            // A pending binder row still needs its incarnation snapshot;
            // keep the record until that row decides.
            let plan = release.as_ref().expect("a candidate implies a plan");
            if plan.vetoes(id) {
                self.rendered_callers.remove(&id);
                continue;
            }
            // A staged disposal in flight vetoes callers that own
            // instances: their folds would mutate the association
            // fallback under the disposal's budgeted cursors (chain
            // corruption) and drop its preserved reducer (silent row
            // loss). The row stays carried (nothing here removes it)
            // under a counted gap and retries after the disposal;
            // siblings still fold around it. Callers without instances
            // fold normally (their folds touch no fallback state).
            if self.registry.staged_disposal_pending()
                && folded.as_ref().is_some_and(|ctx| {
                    ctx.instances_by_caller
                        .get(&id)
                        .is_some_and(|v| !v.is_empty())
                })
            {
                self.registry.record_gap(RegistryGap {
                    caller: Some(id),
                    module: None,
                    pid: None,
                    subject: crate::discovery::caller_registry::instance_input::FOLD_DEFERRED_DISPOSAL_SUBJECT
                        .into(),
                    reason: crate::discovery::caller_registry::instance_input::FOLD_DEFERRED_DISPOSAL_REASON
                        .into(),
                    budget: None,
                    units: None,
                });
                continue;
            }
            // Charge the member work before running it: the pre-indexed
            // sizes make this O(1) lookups — no range scans run here —
            // covering cookies, pair targets and recoveries, edges,
            // instances, summaries, pidfd custody and one unit per
            // touched module's departed identity. A caller that does
            // not fit the remaining credits waits for a fresh window
            // instead of spending work it was never granted; a caller
            // costlier than a whole window remains in inventory,
            // unfolded, under its counted gap instead of folding
            // alone past the budget, so no row starves and no pass
            // runs unbounded work.
            let pairs_ref = pairs.as_ref().expect("indexes build before the loop");
            let ctx_ref = folded.as_ref().expect("indexes build before the loop");
            let sizes_ref = sizes.as_ref().expect("indexes build before the loop");
            let units = plan
                .owned_len(id)
                .saturating_add(pairs_ref.targets.get(&id).map_or(0, Vec::len))
                .saturating_add(pairs_ref.recoveries.get(&id).map_or(0, Vec::len))
                .saturating_add(sizes_ref.edges.get(&id).map_or(0, Vec::len))
                .saturating_add(ctx_ref.instances_by_caller.get(&id).map_or(0, Vec::len))
                .saturating_add(sizes_ref.summaries.get(&id).map_or(0, Vec::len))
                .saturating_add(self.semantic_bindings.fold_pin_count(id))
                .saturating_add(ctx_ref.identity_units.get(&id).copied().unwrap_or(0));
            let cost = 1usize.saturating_add(units / FOLD_PLAN_STRIDE as usize);
            if cost > FOLD_CALLERS_PER_PUBLICATION {
                // No window can reserve this caller, so it never folds:
                // it remains in inventory, unfolded, with its evidence
                // kept, under a counted named gap, and retries every
                // pass. The row stays carried (nothing here removes
                // it) and siblings still fold around it.
                // Evidence kept, nothing missed: a typed note, never
                // a loss row.
                self.registry.record_note(
                    RegistryGap {
                        caller: Some(id),
                        module: None,
                        pid: None,
                        subject: FOLD_DEFERRED_OVERSIZED_SUBJECT.into(),
                        reason: FOLD_DEFERRED_OVERSIZED_REASON.into(),
                        budget: None,
                        units: None,
                    },
                    crate::discovery::caller_registry::NoteKind::FoldDeferredOversized,
                );
                continue;
            }
            if cost > credits {
                break;
            }
            // The fresh stop check where the pure plan meets the first
            // mutation: sizing is O(1) lookups now, so this runs
            // immediately before the commit, and the reservation below
            // precedes the work it pays for.
            if stop() {
                break;
            }
            credits = credits.saturating_sub(cost);
            if !self.binder.apply_retired_release(plan, id) {
                self.rendered_callers.remove(&id);
                continue;
            }
            let folded_caller = self.fold_caller_rendered_state(
                id,
                &record,
                folded.as_ref(),
                pairs.as_mut(),
                sizes.as_ref(),
                now_ns,
            );
            // The row is decided: it leaves the carry whether the
            // adapter still held it or not, as before.
            self.rendered_callers.remove(&id);
            if self.adapter.forget_caller(id) {
                self.semantic_bindings.release_folded_caller(id, handoff);
                self.count_ownership.forget_caller_header(id);
                if let Some(metadata) = self.caller_metadata.as_mut() {
                    metadata.forget(id);
                }
                self.registry.compact_folded_caller(id);
                self.leader_link_loss_noted.remove(&id);
                self.leader_exit_witness.remove(&id);
                self.staged_retirements.remove(&id);
                self.retired_caller_rows = self.retired_caller_rows.saturating_add(1);
                if folded_caller.with_calls {
                    self.retired_with_calls = self.retired_with_calls.saturating_add(1);
                }
                receipt.retired += 1;
                receipt.folded_edges.extend(folded_caller.edges);
                receipt.folded_instances.extend(folded_caller.instances);
            }
        }
        // The credits this call's folds spent pay the close drain.
        *spent = FOLD_CALLERS_PER_PUBLICATION.saturating_sub(credits);
        // Every forgotten row releases its pid's incarnation counter;
        // the map then tracks only retained rows (bounded by the caller
        // budget), never every pid the capture ever met. The prune is
        // all-or-nothing: an abort skips it and the receipt stands.
        self.adapter.prune_incarnations(|| stride.unit(stop));
        receipt
    }

    /// Caller rows retired into the counted aggregates with attributed
    /// calls (folded edges with entries or claims, counted once per
    /// caller no matter how many modules its edges folded into).
    pub(crate) fn retired_with_calls(&self) -> u64 {
        self.retired_with_calls
    }

    /// Index one retire call's pair work by owning caller, plus
    /// recovery-order positions: one scan of each pair table per
    /// publication, never one full scan per caller. Counts every
    /// examined row through `unit` and aborts (`None`) when it asks;
    /// the index is pure, so the caller requeues and rebuilds.
    pub(super) fn pair_fold_work(
        &mut self,
        mut unit: impl FnMut() -> bool,
    ) -> Option<PairFoldWork> {
        let mut targets: HashMap<CallerId, Vec<PairKey>> = HashMap::new();
        for (key, target) in &self.pair_targets {
            #[cfg(test)]
            {
                self.fold_pair_target_visits = self.fold_pair_target_visits.saturating_add(1);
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
        for (key, recovery) in &self.recoveries {
            #[cfg(test)]
            {
                self.fold_pair_recovery_visits = self.fold_pair_recovery_visits.saturating_add(1);
            }
            if unit() {
                return None;
            }
            recoveries.entry(recovery.caller).or_default().push(*key);
        }
        let mut order_pos: HashMap<PairKey, usize> = HashMap::new();
        for (pos, key) in self.recovery_order.iter().enumerate() {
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

    /// Index per-caller edge and count-ownership summary keys, one
    /// scan of each table per retire call: admission costs read the
    /// lengths and the commits fold from the keys instead of scanning
    /// per-caller ranges. Counts every examined row through `unit` and
    /// aborts (`None`) when it asks; the index is pure, so the caller
    /// requeues and rebuilds.
    pub(super) fn fold_member_sizes(&self, mut unit: impl FnMut() -> bool) -> Option<MemberSizes> {
        let mut edges: HashMap<CallerId, Vec<(CallerId, ModuleId)>> = HashMap::new();
        for edge in self.registry.edges() {
            #[cfg(test)]
            {
                self.fold_edge_sizing_visits
                    .set(self.fold_edge_sizing_visits.get().saturating_add(1));
            }
            if unit() {
                return None;
            }
            edges
                .entry(edge.caller)
                .or_default()
                .push((edge.caller, edge.module));
        }
        let mut summaries: HashMap<CallerId, Vec<(CallerId, u32)>> = HashMap::new();
        for key in self.count_ownership.summary_keys() {
            #[cfg(test)]
            {
                self.fold_summary_sizing_visits
                    .set(self.fold_summary_sizing_visits.get().saturating_add(1));
            }
            if unit() {
                return None;
            }
            summaries.entry(key.0).or_default().push(*key);
        }
        Some(MemberSizes { edges, summaries })
    }

    /// Remove one key from the recovery service order through the
    /// fold's position index: the same swap-remove plus cursor fixup
    /// as the linear search, at O(1).
    pub(super) fn remove_fold_order_key(&mut self, pairs: &mut PairFoldWork, key: &PairKey) {
        let Some(pos) = pairs.order_pos.remove(key) else {
            return;
        };
        if self.recovery_order.get(pos) != Some(key) {
            // Defensive: the index desynced (it never does — every
            // swap below updates the moved key); fall back to the
            // linear search to stay exact.
            let Some(pos) = self.recovery_order.iter().position(|keyed| keyed == key) else {
                return;
            };
            #[cfg(test)]
            {
                self.recovery_order_search_visits = self
                    .recovery_order_search_visits
                    .saturating_add(pos as u64 + 1);
            }
            self.recovery_order.swap_remove(pos);
            if self.recovery_cursor > pos {
                self.recovery_cursor -= 1;
            }
            self.recovery_cursor %= self.recovery_order.len().max(1);
            return;
        }
        self.recovery_order.swap_remove(pos);
        if let Some(moved) = self.recovery_order.get(pos) {
            pairs.order_pos.insert(*moved, pos);
        }
        if self.recovery_cursor > pos {
            self.recovery_cursor -= 1;
        }
        self.recovery_cursor %= self.recovery_order.len().max(1);
    }

    /// Per-call fold indexes, built lazily on the first foldable
    /// caller: instance owners (no per-candidate scan), edges with
    /// claimed instance children (for edge labels), forwarding-layer
    /// modules (for the entries split), per-caller edge layer flags
    /// (so the commits fold from the member index without re-scanning
    /// edges), and the terminal subset modules (for carried
    /// Joint-terminal contributions, when a lane is seated). Counts
    /// every examined row through `unit` and aborts (`None`) when it
    /// asks; the index is pure, so the caller requeues and rebuilds.
    /// The forwarding match counts its stats as I/O units and its
    /// comparisons as scan units through the same cursor, and stays
    /// empty without scanning when nothing is declared.
    pub(super) fn fold_context(
        &self,
        subset: Option<&AttestedSubset>,
        sizes: &MemberSizes,
        mut unit: impl FnMut() -> bool,
    ) -> Option<FoldContext> {
        let mut instances_by_caller: HashMap<CallerId, Vec<RegistryInstanceId>> = HashMap::new();
        // Distinct touched modules per caller, for the one-unit
        // departed-identity charge: the first touch of a caller/module
        // pair reserves its unit here, inside these same stop-paced
        // scans, with no extra pass and no extra stop polling.
        let mut touched: HashMap<CallerId, BTreeSet<ModuleId>> = HashMap::new();
        let mut identity_units: HashMap<CallerId, usize> = HashMap::new();
        for record in self.registry.instances() {
            instances_by_caller
                .entry(record.caller)
                .or_default()
                .push(record.id);
            if touched
                .entry(record.caller)
                .or_default()
                .insert(record.module)
            {
                identity_units
                    .entry(record.caller)
                    .and_modify(|count| *count = count.saturating_add(1))
                    .or_insert(1);
            }
            if unit() {
                return None;
            }
        }
        let mut claimed_children: BTreeSet<(CallerId, ModuleId)> = BTreeSet::new();
        for row in self.registry.instance_semantic_edges() {
            if row
                .semantics
                .as_ref()
                .is_some_and(crate::semantics_edge::EdgeSemantics::has_claims)
            {
                claimed_children.insert((row.caller, row.module));
            }
            if unit() {
                return None;
            }
        }
        let mut module_keys: Vec<(ModuleId, String, (u64, u64), u64)> = Vec::new();
        for module in self.registry.modules() {
            let (major, minor, ino) = match &module.key {
                ModuleKey::Physical {
                    dev_major,
                    dev_minor,
                    ino,
                    ..
                } => (*dev_major, *dev_minor, *ino),
                ModuleKey::Unidentified { .. } => (0, 0, 0),
            };
            module_keys.push((
                module.id,
                module.paths.iter().next().cloned().unwrap_or_default(),
                (major, minor),
                ino,
            ));
            if unit() {
                return None;
            }
        }
        let (forwarding_declared, _) = crate::render::match_forwarding_inputs_counted(
            self.forwarding_inputs(),
            &module_keys,
            || {
                self.count_forwarding_match_visit();
                unit()
            },
        )?;
        let mut forwarding: BTreeSet<ModuleId> = forwarding_declared.into_iter().collect();
        for module in self.registry.modules() {
            if matches!(
                module.admission_class.as_deref(),
                Some("closure_array" | "closure-array")
            ) {
                forwarding.insert(module.id);
            }
            if unit() {
                return None;
            }
        }
        // Per-caller layer flags over the indexed edge keys, under the
        // final forwarding set: provider activity and refused backends
        // from each caller's own edges, exactly like the live
        // presentation reads them. The flags are order-free per-caller
        // ORs, so the index order never matters.
        let mut edge_flags: HashMap<CallerId, (bool, bool)> = HashMap::new();
        for (caller, keys) in sizes.edges.iter() {
            let mut active = false;
            let mut refused_backend = false;
            for (key_caller, module) in keys {
                // Every indexed edge key counts, exactly like the
                // admission lengths the commit folds from: the first
                // touch of a caller/module pair reserves its identity
                // unit here, inside the paced scan.
                if touched.entry(*caller).or_default().insert(*module) {
                    identity_units
                        .entry(*caller)
                        .and_modify(|count| *count = count.saturating_add(1))
                        .or_insert(1);
                }
                let Some(edge) = self.registry.edge(*key_caller, *module) else {
                    if unit() {
                        return None;
                    }
                    continue;
                };
                if !forwarding.contains(&edge.module) {
                    if edge.entry_count > 0 {
                        active = true;
                    }
                    if self
                        .registry
                        .module(edge.module)
                        .is_some_and(|module| module.admission == AdmissionState::Refused)
                    {
                        refused_backend = true;
                    }
                }
                if unit() {
                    return None;
                }
            }
            edge_flags.insert(*caller, (active, refused_backend));
        }
        let mut subset_modules = None;
        if let Some(subset) = subset {
            subset_modules = Some(self.subset_module_ids(subset, &mut unit)?);
        }
        // The distinct-module sets drop here: freeing the temporary
        // index needs no stride check, and the per-caller counts
        // above already rode the paced scans.
        drop(touched);
        Some(FoldContext {
            instances_by_caller,
            claimed_children,
            forwarding,
            edge_flags,
            identity_units,
            subset_modules,
        })
    }

    /// Fold one proven-ended caller's members into their modules'
    /// departed aggregates and carry its Joint-terminal contributions.
    /// Returns what folded (for the receipt) and whether the caller
    /// carried attributed calls (folded entries or claims). The commit
    /// folds every member exactly once from the paced per-pass
    /// indexes — no per-caller scans — and the subset flags and
    /// departed identities derive inside that same traversal, so the
    /// admitted cardinality covers the actual passes. The caller row
    /// itself is forgotten by the caller afterwards.
    pub(super) fn fold_caller_rendered_state(
        &mut self,
        id: CallerId,
        record: &crate::discovery::caller_registry::CallerRecord,
        folded: Option<&FoldContext>,
        pairs: Option<&mut PairFoldWork>,
        sizes: Option<&MemberSizes>,
        now_ns: u64,
    ) -> FoldedCaller {
        // Keymeta Task 7 (spec §17.5): a proven-ended caller queues
        // its info rows for the run-wide departed counts. Missing
        // callers fold nothing and count nothing, so this runs
        // unconditionally, ahead of the context-gated edge fold;
        // the bounded fold steps run in `retire_rendered_callers`.
        self.info_join.enqueue_fold(id);
        let (Some(ctx), Some(pairs), Some(sizes)) = (folded, pairs, sizes) else {
            return FoldedCaller::default();
        };
        // The caller's live pair targets drop first: staged absolutes
        // land in the dropped-pair machinery (revival intact), so no
        // suspended pair pins the exited caller afterwards.
        self.drop_caller_pairs_for_fold(id, pairs);
        // The layer split reads the paced per-pass index: provider
        // activity and refused backends from this caller's own edges,
        // exactly like the live presentation reads them.
        let (active, refused_backend) = ctx.edge_flags.get(&id).copied().unwrap_or((false, false));
        let active_set: BTreeSet<CallerId> = active.then_some(id).into_iter().collect();
        let refused_set: BTreeSet<CallerId> = refused_backend.then_some(id).into_iter().collect();
        let mut entries = 0u64;
        let mut had_claims = false;
        // The module work rides inside the charged member traversal:
        // subset flags derive per folded member and the departed
        // identity emits on first touch, so no separate module pass
        // runs after the traversal.
        let status = self
            .caller_metadata
            .as_ref()
            .and_then(|metadata| metadata.status(id));
        let mut seen_modules: BTreeSet<ModuleId> = BTreeSet::new();
        let mut subset_edge = false;
        let mut subset_instanced = false;
        let mut folded_edges = Vec::new();
        if let Some(edge_keys) = sizes.edges.get(&id) {
            for (caller, module) in edge_keys {
                let Some((folded, claims)) = self.fold_caller_edge_for_fold(
                    *caller,
                    *module,
                    &ctx.forwarding,
                    &ctx.claimed_children,
                    &active_set,
                    &refused_set,
                    now_ns,
                ) else {
                    continue;
                };
                entries = entries.saturating_add(folded);
                had_claims = had_claims || claims;
                folded_edges.push((*caller, *module));
                if let Some(modules) = ctx.subset_modules.as_ref() {
                    subset_edge = subset_edge || modules.contains(module);
                }
                if seen_modules.insert(*module) {
                    self.insert_folded_module_identity(id, record, *module, status);
                }
            }
        }
        let mut folded_instances = Vec::new();
        let mut joined = false;
        if let Some(instance_ids) = ctx.instances_by_caller.get(&id) {
            for instance in instance_ids {
                let Some((module, joined_row, claims)) =
                    self.fold_caller_instance_for_fold(*instance, now_ns)
                else {
                    continue;
                };
                folded_instances.push(*instance);
                joined = joined || joined_row;
                had_claims = had_claims || claims;
                if let Some(modules) = ctx.subset_modules.as_ref() {
                    subset_instanced = subset_instanced || modules.contains(&module);
                }
                if seen_modules.insert(module) {
                    self.insert_folded_module_identity(id, record, module, status);
                }
            }
        }
        // Count-ownership summaries clear from the paced index, one
        // removal per key; the caller forgets its header at the call
        // site once they are all gone.
        if let Some(summary_keys) = sizes.summaries.get(&id) {
            for key in summary_keys {
                self.count_ownership.remove_summary(key);
            }
        }
        // Joint-terminal contributions, evaluated under the seated
        // subset exactly like the terminal evaluates live rows.
        let refused_mark = self.registry.take_registration_refused(id);
        self.note_folded_terminal_contribution(
            subset_edge,
            subset_instanced,
            refused_mark,
            joined,
            ctx.subset_modules.is_some(),
        );
        FoldedCaller {
            with_calls: entries > 0 || had_claims,
            edges: folded_edges,
            instances: folded_instances,
        }
    }

    /// Callers still referenced by pending work or a capture target, in
    /// one pass over those tables. Edges, instances, pairs and
    /// recoveries fold instead of pinning (their facts move to the
    /// departed aggregate and the dropped-pair machinery); gaps name
    /// folded callers by label and never pin either. Counts every
    /// examined row through `unit` and aborts (`None`) when it asks;
    /// the scan is pure, so the caller requeues and retries.
    pub(super) fn referenced_callers(
        &self,
        mut unit: impl FnMut() -> bool,
    ) -> Option<BTreeSet<CallerId>> {
        let mut referenced = BTreeSet::new();
        if let Some(capture) = self.capture.as_ref()
            && let Some(bound) = capture.bound
        {
            referenced.insert(bound);
        }
        for id in self.owners.keys().copied() {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for id in self.pending_successors.keys().copied() {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for id in self.pending_leader_exits.keys().copied() {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for id in self.pending_adjudication.keys().copied() {
            referenced.insert(id);
            if unit() {
                return None;
            }
        }
        for pending in self.pending_ids.values() {
            referenced.insert(pending.caller);
            if unit() {
                return None;
            }
        }
        Some(referenced)
    }

    /// Caller rows retired into the counted aggregate.
    pub(crate) fn retired_callers(&self) -> u64 {
        self.retired_caller_rows
    }

    /// Test-only: caller rows retired into the counted aggregates.
    #[cfg(test)]
    pub(crate) fn retired_caller_rows_for_test(&self) -> u64 {
        self.retired_caller_rows
    }

    pub(super) fn retire_caller_in_registry(&mut self, id: CallerId, now_ns: u64) {
        self.pending_leader_exits.remove(&id);
        self.adapter.mark_leader_exit_pending(id, false);
        self.semantic_bindings.release_successor(id);
        // Each retirement stages once: held handoffs report the old
        // incarnation at mint and again at commit, and the second report
        // is a no-op here (owner binding rides the normal event path).
        if !self.staged_retirements.insert(id) {
            return;
        }
        self.count_ownership.forget_live(id);
        let reason = self
            .adapter
            .record(id)
            .and_then(|record| record.lifecycle_reason.clone())
            .unwrap_or_else(|| "caller retired".into());
        self.registry.retire_caller(id, reason, now_ns);
    }

    /// Constant indexed work for this actual update only: normalize at most
    /// three receipt tags before capturing the current receipt's first advance.
    /// A retired-with-proven-exit caller whose pair was never disowned is
    /// not a retirement boundary: its terminal growth is pre-exit history
    /// on a sole-continuous owner, and the pair stays Bound so the
    /// ordinary confirmed arm can stage it. Anything else (armed
    /// retirement, a blocked recovery, a disagreeing carrier, an unproven
    /// origin, an exec transition, reuse or loss) keeps the conservative
    /// cancel path. Sticky lifetime deferral is not consulted: in the
    /// scan lane the candidate is always Unknown, so every lifetime
    /// advance defers.
    pub(super) fn retirement_exit_clean(&self, key: PairKey, recovery: &PairRecovery) -> bool {
        // Note: deferred_count is sticky from life (in the scan lane the
        // candidate is always Unknown, so every advance defers) and must
        // not veto a clean exit. Genuine sharing still blocks through
        // `blocked`, an armed transition still cancels through `armed`,
        // a carrier disagreement still cancels below, and the terminal
        // read still needs the ordinary confirmed-arm proof (admitted ==
        // edged == cached) to place.
        if recovery.ordinary_checkpoint == 0 || recovery.blocked || Self::retirement_armed(recovery)
        {
            return false;
        }
        let ownership = self
            .count_ownership
            .ordinary_view(recovery.caller, key.object);
        let changed = matches!(
            ownership.candidate,
            Some(CurrentCandidates::Sole { module, .. })
            if self.registry.module_id_for(module) != Some(recovery.carrier)
        );
        !changed
            && self.adapter.record(recovery.caller).is_some_and(|record| {
                record.retired
                    && record.lifecycle
                        == crate::discovery::caller_registry::CallerLifecycle::Exited
            })
    }

    /// Whether the retirement authority holds live state for this pair: an
    /// epoch (armed or pending), a fence, or a refused receipt. Sticky
    /// `deferred_count` alone is not arming, nor are tagged reads (saved
    /// advances stay inert until an epoch consumes them): in a lane whose
    /// ownership never resolves, every advance defers and tags, and that
    /// permanent deferral must not veto present-tense ordinary proof.
    pub(super) fn retirement_armed(recovery: &PairRecovery) -> bool {
        recovery.epoch.is_some()
            || recovery.epoch_pending
            || recovery.fence.is_some()
            || recovery.receipt_refused
    }

    pub(super) fn remember_retirement_advance(
        &mut self,
        key: PairKey,
        count: PairCount,
        advanced: bool,
    ) {
        let Some(recovery) = self.recoveries.get(&key) else {
            return;
        };
        let ownership = self
            .count_ownership
            .ordinary_view(recovery.caller, key.object);
        let sole = match ownership.candidate {
            Some(CurrentCandidates::Sole { module, epoch, .. }) => Some((module, *epoch)),
            _ => None,
        };
        let deferred = self.count_ownership.deferred(recovery.caller, key.object);
        let changed = sole.is_some_and(|(module, _)| {
            self.registry.module_id_for(module) != Some(recovery.carrier)
        });
        let continuing = sole.is_some_and(|(_, epoch)| recovery.epoch == Some(epoch));
        let continuity = recovery.ordinary_checkpoint != 0
            && recovery.ordinary_checkpoint == ownership.sequence
            && (ownership.startup || sole.is_some() && !changed)
            && !deferred;
        let ordinary = !recovery.blocked
            && !recovery.recovered
            && continuity
            && (recovery.epoch.is_none() || recovery.epoch_pending && continuing);
        let view = self.count_ownership.receipt_view(recovery.caller);
        let scan = if continuing {
            recovery.scan.clone()
        } else {
            self.count_ownership.supporting_scan(recovery.caller)
        };
        let recovery = self.recoveries.get_mut(&key).expect("checked exact pair");
        let mut work = ReceiptWork::new();
        // Candidate lookup already visits the caller, index and summary. Charge
        // the additional failure, checkpoint and publication-interlock guards.
        work.spend(3);
        recovery.deferred_count |= deferred || changed || !continuity;
        let was_refused = recovery.receipt_refused;
        recovery.normalize_reads(&view, continuing || ordinary, &mut work);
        if !was_refused && recovery.receipt_refused {
            if let Some(recorder) = &mut self.diagnostics {
                record_recovery_refusal(
                    recorder,
                    &self.adapter,
                    key,
                    recovery,
                    DiagnosticReason::CountInvalid,
                );
            }
            self.registry.record_gap(RegistryGap {
                caller: Some(recovery.caller), module: None, pid: None,
                subject: "count retirement earlier read invariant refused".into(),
                reason: "a late earlier equivalent read contradicts a finalized boundary; history remains immutable and future retirement attribution is refused".into(), budget: None,
                units: None,
            });
        }
        if recovery.receipt_refused || ordinary {
            return;
        }
        let Some(scan) = scan else { return };
        // Historical Pending requests retain their observation and generation.
        // Deferral protects newer reads even when blocked=true and epoch=None.
        if (continuing && recovery.fence.is_some())
            || !advanced
            || !count.retirement_usable
            || count.count <= recovery.watermark
            || count.anchor_ns <= scan.finished_ns()
        {
            return;
        }
        let mut vacant = None;
        for index in 0..3 {
            work.visit();
            match &recovery.pending_reads[index] {
                Some(tag) if Arc::ptr_eq(&tag.scan, &scan) || tag.scan.equivalent(&scan) => return,
                None => vacant = Some(index),
                _ => {}
            }
        }
        work.visit();
        if let Some(index) = vacant {
            recovery.pending_reads[index] = Some(TaggedCountRead { scan, read: count });
        } else {
            // Three identities are the caller's entire retained receipt view.
            // A fourth after normalization is an invariant failure, not a spill
            // queue, an overwritten first read or a successful conservative path.
            recovery.receipt_refused = true;
            recovery.deferred_count = true;
            recovery.withhold_reads();
            recovery.discarded_through = recovery.discarded_through.max(count.count);
            if let Some(read) = recovery.fence.take() {
                recovery.withheld_through = recovery.withheld_through.max(read.count);
            }
            recovery.epoch = None;
            recovery.scan = None;
            recovery.sighting = None;
            if let Some(recorder) = &mut self.diagnostics {
                record_recovery_refusal(
                    recorder,
                    &self.adapter,
                    key,
                    recovery,
                    DiagnosticReason::BudgetRefused,
                );
            }
            self.registry.record_gap(RegistryGap {
                caller: Some(recovery.caller), module: None, pid: None,
                subject: "count retirement receipt invariant refused".into(),
                reason: "a fourth unresolved current receipt remained after fixed-slot normalization; future retirement attribution is refused".into(),
                budget: Some(BudgetRefusal { resource: "inventory_count_retirements", limit: 3, requested: 4 }),
                units: None,
            });
        }
    }

    pub(super) fn cancel_retirement_candidate(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        held: Option<PairCount>,
        reason: DiagnosticReason,
    ) {
        self.diagnostic_recovery_decision(
            key,
            recovery,
            reason,
            held,
            DiagnosticDecision::Rejected,
        );
        let predecessor = self.generic_predecessor(key, recovery);
        let protected = recovery.deferred_count
            || recovery.epoch.is_some()
            || recovery.scan.is_some()
            || recovery.pending_reads.iter().any(Option::is_some);
        recovery.withhold_reads();
        if let Some(read) = recovery.fence.take() {
            recovery.withheld_through = recovery.withheld_through.max(read.count);
        }
        recovery.epoch = None;
        recovery.epoch_pending = false;
        recovery.scan = None;
        recovery.sighting = None;
        recovery.deferred_count = predecessor && protected;
        if !predecessor {
            // No surviving allocation candidate remains after genuine revocation.
            // The held read is classified first: flushing first would fold a
            // retained read into the unknown prefix and suppress this emit.
            // The flush below then discloses only the remainder beyond held.
            let flushed = recovery.withheld_through.max(recovery.discarded_through);
            if let Some(held) = held {
                self.diagnostic_withheld(
                    key,
                    recovery,
                    recovery.watermark,
                    held.count,
                    reason,
                    Some(held),
                );
                self.registry.note_retirement_count_gap(
                    recovery.caller,
                    recovery.watermark,
                    held.count,
                );
                recovery.watermark = recovery.watermark.max(held.count);
            }
            recovery.withheld_through = recovery.watermark.max(flushed);
            recovery.discarded_through = recovery.watermark;
            self.flush_withheld_prefix(key, recovery, reason);
            self.suspend_recovery(key, recovery);
        }
    }
}
