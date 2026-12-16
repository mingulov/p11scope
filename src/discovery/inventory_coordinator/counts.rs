//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The stall-gap reason over the typed counts, with singular
    /// forms for the common single-handoff stall. The no-worker
    /// clause appears only when a spawn actually failed, so
    /// busy-only stalls keep their established wording.
    pub(super) fn reclaim_stall_reason(counts: crate::inventory::ReclaimCounts) -> String {
        let mut reason = format!(
            "{} {} found the reclaim worker busy; {} {} held (a file close is blocked, e.g. \
             on a stopped FUSE daemon)",
            counts.worker_busy,
            if counts.worker_busy == 1 {
                "handoff"
            } else {
                "handoffs"
            },
            counts.held,
            if counts.held == 1 {
                "transient"
            } else {
                "transients"
            },
        );
        if counts.unavailable > 0 {
            reason.push_str(&format!(
                "; {} {} retained custody without a running worker",
                counts.unavailable,
                if counts.unavailable == 1 {
                    "service"
                } else {
                    "services"
                },
            ));
        }
        reason
    }

    /// Test-only: recovery-order entries examined by order removals.
    #[cfg(test)]
    pub(crate) fn recovery_order_search_visits_for_test(&self) -> u64 {
        self.recovery_order_search_visits
    }

    /// The attach set absorbs one pass's Inventory lowering: its delta
    /// joins the pending targets, its gaps stage in the registry, and its
    /// verdicts return for the catalog projection. The lowering — the
    /// aggregate pins and their fds included — drops on return; the set
    /// keeps only the objects it retained.
    pub(super) fn absorb_lowering(
        &mut self,
        lowering: Option<crate::inspect_system::CatalogLowering>,
    ) -> BTreeMap<AttachModuleKey, AttachVerdict> {
        let Some(lowering) = lowering else {
            return BTreeMap::new();
        };
        let absorbed = self.attach_set.absorb(&lowering.plan, &lowering.pins);
        self.note_setup_endpoints(&lowering.plan, &absorbed);
        // DEMO-4: retain this pass's reconciled scan modules and
        // their aggregate pins for one no-manifest scan-seal
        // attempt after the pass (consumed there; never more than
        // one pass's lowering is held). Only when the run will
        // actually attempt that seal: the stash's pins would
        // otherwise outlive broad admission for providers it
        // never took.
        let crate::inspect_system::CatalogLowering {
            plan,
            pins,
            modules,
        } = lowering;
        if self.scan_mint_requested && !modules.is_empty() {
            self.stash_scan_mint_sources((modules, pins));
        } else {
            if self.scan_mint_requested {
                // A scan that reconciled no provider (complete or
                // partial) replaces the stash too: a stale stash would
                // let a provider that left count as present on the next
                // settle peek. The empty stash mints no subset, so the
                // settle takes it as a failed peek (streaks restart).
                self.stash_scan_mint_sources((
                    Vec::new(),
                    crate::discovery::identity::PinnedObjects::empty(),
                ));
            }
            // The lowering is the pass's largest transient and was built
            // on the collector thread; free it on the reclaim worker so
            // its arena pages return to the kernel instead of staying
            // resident on the main thread's heap. Its pinned module fds
            // close there too, so a close blocked on a wedged FUSE
            // daemon never stops the main loop (D3).
            self.pass_reclaim.hand_off((plan, pins, modules));
        }
        self.record_absorbed(absorbed)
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
                self.pair_targets.get(&key),
                Some(PairTarget::Dropped { .. })
            ) || self.pair_dropped_tombstones.contains_key(&key);
            if !dropped {
                self.pair_counts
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
            if self.diagnostics.is_some() {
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
            let held = self.pair_counts.get_mut(&key).expect("inserted row count");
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
                self.pair_targets.get(&key),
                Some(PairTarget::Dropped { .. })
            ) || self.pair_dropped_tombstones.contains_key(&key);
            // Keep the refresh PRE bound for future base coverage and
            // the common POST bound for this count's observation. Neither
            // claims exactly when this particular pair was looked up.
            if !dropped {
                self.pair_counts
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
            if self.diagnostics.is_some() {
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
            match self.pair_targets.get(&key) {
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
            if self.recoveries.get(&key).is_some_and(|recovery| {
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
                }) = self.pair_targets.get_mut(&key)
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
            let confirmed = match &admitted {
                Ok(modules) => {
                    // The admitted set itself must be exactly the cached
                    // module (round 3, F3-01): an admitted-but-unpublished
                    // sharer (its mapping stages, no commit yet) reads
                    // edged == [cached] against the committed snapshot,
                    // and confirming there would stage up to one pass's
                    // shared growth to the cached arm. Anything else
                    // re-resolves pending and lets publication decide.
                    if modules.len() != 1 || modules[0] != module {
                        false
                    } else {
                        let mut edged = modules.iter().filter(|key| {
                            self.registry
                                .module_id_for(key)
                                .is_some_and(|id| self.registry.edge(caller, id).is_some())
                        });
                        matches!((edged.next(), edged.next()), (Some(only), None) if *only == module)
                    }
                }
                Err(()) => false,
            };
            if confirmed {
                // Retaining a proved exit before adapter classification is
                // pending work, not permission for this earlier staging arm.
                if self
                    .capture
                    .as_ref()
                    .is_some_and(|capture| capture.unproven.is_some())
                    && !self.recoveries.get(&key).is_some_and(|recovery| {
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
                let held = match self.recoveries.get(&key) {
                    Some(recovery) if recovery.blocked => true,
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
                        let ownership = self.count_ownership.ordinary_view(caller, key.object);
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
                    if let Some(recovery) = self.recoveries.get_mut(&key) {
                        recovery.watermark = recovery.watermark.max(count.count);
                    }
                    if let Some(PairTarget::Bound {
                        base,
                        staged,
                        staged_ns,
                        base_since,
                        ..
                    }) = self.pair_targets.get_mut(&key)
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
            if !self.recoveries.contains_key(&key) {
                // A successful ordinary placement may have no optional retirement
                // metadata. It keeps counting while confirmed above; a changed
                // carrier cannot recover without that bounded state.
                self.note_retirement_metadata_refusal(caller);
                if self.diagnostics.is_some() {
                    let mut record = self.diagnostic_count_record(
                        key, caller, count, new_base, staged_abs, staged_ns,
                    );
                    record.decision = Some(DiagnosticDecision::Withheld);
                    record.reason = Some(DiagnosticReason::BudgetRefused);
                    if let Some(recorder) = &mut self.diagnostics {
                        recorder.record(record);
                    }
                }
                self.registry
                    .note_retirement_count_gap(caller, new_base, count.count);
                let (pid, owner_start) = self.record_pid_and_start_or_unknown(caller);
                self.pair_targets.insert(
                    key,
                    PairTarget::Dropped {
                        base: count.count,
                        base_since: count.anchor_ns,
                        pid,
                        owner_start,
                    },
                );
                self.pair_counts.remove(&key);
                continue;
            }
            self.bump_placement_generation(key);
            if let Some(recovery) = self.recoveries.get_mut(&key) {
                recovery.blocked = modules.len() != 1;
            }
            self.pair_targets.insert(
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
                }) = self.pair_targets.get_mut(&key)
                {
                    *was = count.count;
                    *was_ns = count.anchor_ns;
                }
            }
        }
    }

    pub(super) fn original_pid_exit_matches(&self, key: PairKey, recovery: &PairRecovery) -> bool {
        let Some(capture) = self.capture.as_ref().filter(|capture| !capture.stopped) else {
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
        matches!(self.pair_targets.get(&key), Some(PairTarget::Bound {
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
        if let Some(recorder) = &mut self.diagnostics {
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
            .note_coverage(caller, module, CoverageNote::Counted { since_ns });
    }

    /// Files the counted disclosure for one weak-evidence single-call
    /// exclusion: aggregated under the pair's first admitted module
    /// when the bind resolved modules (production always resolves at
    /// least one); an immediate module-less row when it resolved none
    /// (bind-harness callers only — never silent either way).
    fn note_unproven_seed_excluded(&mut self, modules: &[ModuleKey]) {
        match modules.first() {
            Some(key) => {
                let module = self.registry.module_id_for(key);
                self.registry.push_unproven_seed_excluded(key, module);
            }
            None => self.registry.record_unproven_seed_excluded_immediate(),
        }
    }

    pub(super) fn bind_pair_count(
        &mut self,
        row: &WitnessRow,
        caller: CallerId,
        modules: &[ModuleKey],
    ) {
        let key = PairKey::of(row);
        let held_first = self
            .pair_counts
            .get(&key)
            .map(|count| count.first_ns)
            .unwrap_or(row.recorded_at_ns);
        let (base, staged, staged_ns, base_since) = match self.pair_targets.get(&key) {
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
                self.pair_folded.remove(&key);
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
                let unproven_single =
                    !seeded && row.entry_count == 1 && self.setup_endpoints.contains(&row.endpoint);
                let fresh = if seeded || unproven_single {
                    (1, 1, held_first, held_first)
                } else {
                    (0, 0, 0, held_first)
                };
                let revived = self.pair_dropped_tombstones.contains_key(&key);
                if unproven_single && !revived {
                    self.note_unproven_seed_excluded(modules);
                }
                self.pair_dropped_tombstones
                    .get(&key)
                    .map_or(fresh, |pruned| {
                        (
                            pruned.base,
                            pruned.base,
                            pruned.base_since,
                            pruned.base_since,
                        )
                    })
            }
        };
        if self.diagnostics.is_some() {
            let mut record = if let Some(count) = self.pair_counts.get(&key).map(|held| held.read) {
                self.diagnostic_count_record(key, caller, count, base, staged, base_since)
            } else {
                let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition)
                    .with_pair(key.diagnostic_key());
                self.diagnostic_identity(&mut record, caller);
                record.context_unavailable = true;
                record
            };
            record.kind = DiagnosticKind::OwnershipTransition;
            record.prior_eligibility = self.pair_targets.get(&key).map(|target| match target {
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
                .diagnostics
                .as_mut()
                .and_then(|recorder| recorder.record(record))
                .unwrap_or(0);
            if let Some(count) = self.pair_counts.get_mut(&key) {
                count.diagnostic_transition = seq;
            }
            if let Some(recovery) = self.recoveries.get_mut(&key) {
                recovery.diagnostic.transition_ref = seq;
            }
        }
        // A new, generically bound witness still owns its ordinary publication
        // placement. It does not borrow or discharge an armed retirement proof.
        if modules.len() == 1
            && let Some(recovery) = self
                .recoveries
                .get_mut(&key)
                .filter(|recovery| recovery.epoch.is_none())
        {
            recovery.blocked = false;
        }
        self.bump_placement_generation(key);
        let _ = self.take_pruned_pair_base(&key);
        self.pair_targets.insert(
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
        if let Some(count) = self.pair_counts.get(&key).map(|held| held.read)
            && count.count > staged
        {
            self.stage_pending_count(key, caller, modules, count, base_since, base);
            if let Some(PairTarget::Pending {
                staged, staged_ns, ..
            }) = self.pair_targets.get_mut(&key)
            {
                *staged = count.count;
                *staged_ns = count.anchor_ns;
            }
        }
    }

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
        let fold_window_base = (observation.count > 0).then(|| {
            match self.pair_folded.remove(&key) {
                Some(folded) => Some(folded.base),
                None => {
                    // Revival-shaped only: a target with staged
                    // progress is a mid-life advance, not a revival —
                    // firing here would gap healthy counts and burn
                    // the evicted key's own gap. Fresh-bind (staged ==
                    // base) and absent targets stage the gap once.
                    let advanced = matches!(
                        self.pair_targets.get(&key),
                        Some(
                            PairTarget::Pending { staged, base, .. }
                            | PairTarget::Bound { staged, base, .. }
                        ) if staged > base
                    );
                    if advanced {
                        return None;
                    }
                    // Exact evicted key only, both tiers: a neighbor
                    // generation shares the image but never this
                    // latch. Past both tiers the class poison gaps
                    // without consuming, so one key can never burn
                    // another's protection.
                    if self.pair_fold_lost.remove(&key) {
                        return Some(0);
                    }
                    if self.pair_fold_lost_overflow.remove(&key) {
                        return Some(0);
                    }
                    let class = PairKeyClass {
                        domain: key.image.domain(),
                        object: key.object,
                    };
                    if self.pair_fold_lost_poisoned.contains(&class) {
                        return Some(0);
                    }
                    None
                }
            }
        });
        if let Some(Some(window_base)) = fold_window_base {
            self.registry
                .note_fold_revival_count_gap(caller, window_base, observation.count);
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
            ) = self.pair_targets.get_mut(&key)
            {
                *target_base = observation.count;
                *target_since = observation.anchor_ns;
            }
            if let Some(recovery) = self.recoveries.get_mut(&key) {
                recovery.watermark = recovery.watermark.max(observation.count);
            }
            return false;
        }
        let count = rebased_count(observation, base);
        if count.count == 0 {
            return false;
        }
        let generation = *self.placement_generations.entry(key).or_insert(Some(0));
        let Some(next) = self.next_pending_id.checked_add(1) else {
            self.diagnostic_pending_refusal(
                key,
                caller,
                observation,
                base,
                since_ns,
                DiagnosticReason::BudgetRefused,
            );
            self.registry
                .note_retirement_count_gap(caller, base, observation.count);
            if let Some(recovery) = self.recoveries.get_mut(&key) {
                recovery.watermark = recovery.watermark.max(observation.count);
            }
            self.placement_generations.insert(key, None);
            return false;
        };
        if generation.is_none() || self.pending_ids.len() >= self.registry.limits().max_edges {
            self.diagnostic_pending_refusal(
                key,
                caller,
                observation,
                base,
                since_ns,
                DiagnosticReason::BudgetRefused,
            );
            self.registry
                .note_retirement_count_gap(caller, base, observation.count);
            if let Some(recovery) = self.recoveries.get_mut(&key) {
                recovery.watermark = recovery.watermark.max(observation.count);
            }
            return false;
        }
        let endpoint = match self.pair_targets.get(&key) {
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
        let origin = if let Some(recovery) = self.recoveries.get(&key) {
            work.visit();
            match recovery.epoch.filter(|_| recovery.blocked) {
                Some(epoch) => PendingCountOrigin::Recovered(epoch),
                None => PendingCountOrigin::Ordinary(recovery.ordinary_checkpoint),
            }
        } else {
            // Registration moves before the original immutable handle. Its
            // cell/tombstone remains charged even if placement later rejects.
            work.spend(7); // bounded registration/caller barrier and three origin lookups
            if self.count_ownership.register_pair(caller, key.object) {
                let ownership = self.count_ownership.ordinary_view(caller, key.object);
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
        let pending_id = self.next_pending_id;
        self.next_pending_id = next;
        let diagnostic = if self.diagnostics.is_some() {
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
            if let Some(recorder) = &mut self.diagnostics {
                recorder.record(record);
            }
            Some(diagnostic)
        } else {
            None
        };
        self.pending_ids.insert(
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
        self.registry.note_pending_count(
            pending_id,
            caller,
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
        let generation = self.placement_generations.entry(key).or_insert(Some(0));
        *generation = generation.and_then(|generation| generation.checked_add(1));
    }

    /// Finalization consumes only the immutable observation that produced the decision.
    /// Stale decisions may preserve registry history but never authorize newer growth.
    pub(super) fn finalize_pending_counts(&mut self) {
        for decision in self.registry.take_pending_count_decisions() {
            let Some(pending) = self.pending_ids.remove(&decision.pending_id) else {
                continue;
            };
            let key = pending.key;
            self.diagnostic_pending_result(decision.pending_id, &pending, Some(&decision.outcome));
            if pending.generation.is_none()
                || self.placement_generations.get(&key).copied().flatten() != pending.generation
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
            let accounted = match self.pair_targets.get(&key) {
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
            match decision.outcome {
                PendingCountOutcome::Placed { module } => {
                    if !self.recoveries.contains_key(&key) {
                        if self.recoveries.len() < self.registry.limits().max_edges
                            && matches!(pending.origin, PendingCountOrigin::Ordinary(_))
                        {
                            self.recoveries.insert(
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
                                    epoch_pending: false,
                                    diagnostic: RecoveryDiagnostics::default(),
                                },
                            );
                            self.recovery_order.push(key);
                        } else {
                            // Retirement metadata is optional for this ordinary
                            // successful placement, not a physical-pair admission cap.
                            self.note_retirement_metadata_refusal(pending.caller);
                        }
                    }
                    if let Some(recovery) = self.recoveries.get_mut(&key) {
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
                    self.pair_targets.insert(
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
                    if let Some(recovery) = self.recoveries.get_mut(&key) {
                        recovery.blocked = true;
                        recovery.recovered = false;
                        recovery.watermark = recovery.watermark.max(pending.observation.count);
                        self.pair_targets.insert(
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
                        self.pair_targets.insert(
                            key,
                            PairTarget::Dropped {
                                base: pending.observation.count,
                                base_since: pending.observation.anchor_ns,
                                pid,
                                owner_start,
                            },
                        );
                        self.pair_counts.remove(&key);
                    }
                }
                PendingCountOutcome::Unadmitted { .. } => {}
            }
        }
    }

    pub(super) fn recovery_is_current(&self, key: PairKey, epoch: OwnershipEpoch) -> bool {
        let Some(recovery) = self.recoveries.get(&key) else {
            return false;
        };
        if recovery.epoch != Some(epoch) || recovery.epoch_pending || recovery.receipt_refused {
            return false;
        }
        let Some(record) = self.adapter.record(recovery.caller) else {
            return false;
        };
        if record.retired
            || self.adapter.live_id(record.pid) != Some(recovery.caller)
            || self
                .adapter
                .live_pin(record.pid)
                .is_none_or(|(_, pin)| !self.adapter.source().still_the_same(pin))
            || !self.binder.domain_active(key.image.domain())
        {
            return false;
        }
        let Some(scan) = recovery.scan.as_ref() else {
            return false;
        };
        if record.start_time != scan.generation().start_time
            || record.exe != scan.generation().exe
            || record.first_seen_ns > scan.started_ns()
        {
            return false;
        }
        if self.capture.as_ref().is_some_and(|capture| {
            capture.stopped
                || capture.unproven.is_some()
                || self
                    .attach_set
                    .endpoint(recovery.endpoint)
                    .is_none_or(|endpoint| {
                        endpoint.object.index() != key.object
                            || capture.changed_objects.contains(&endpoint.object)
                    })
        }) {
            return false;
        }
        matches!(self.count_ownership.candidates(recovery.caller, key.object), CurrentCandidates::Sole { epoch: current, module, .. }
            if current == epoch && self.registry.module_id_for(&module)
                .and_then(|id| self.registry.module(id).zip(self.registry.edge(recovery.caller, id)))
                .is_some_and(|(module, edge)| module.admission == AdmissionState::Admitted
                    && edge.mapping == MappingState::Mapped && !edge.double_loaded))
            && recovery.sighting.as_ref().is_some_and(|sighting| {
                matches!(
                    self.binder.check_current_binding(sighting),
                    CurrentBindingCheck::Proven
                )
            })
    }

    /// A bounded comparison resolved to the carrier that already placed this
    /// pair. Resume its full ordinary growth, with its original staged base.
    pub(super) fn resume_deferred_count(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        module: &ModuleKey,
        held: Option<PairCount>,
    ) {
        recovery.deferred_count = false;
        recovery.clear_reads();
        recovery.epoch_pending = false;
        recovery.epoch = None;
        recovery.scan = None;
        recovery.sighting = None;
        recovery.fence = None;
        let Some(PairTarget::Bound {
            staged, staged_ns, ..
        }) = self.pair_targets.get(&key)
        else {
            return;
        };
        let (staged, staged_ns) = (*staged, *staged_ns);
        let Some(count) = held.filter(|count| count.count > staged) else {
            return;
        };
        self.stage_pair_count(
            recovery.caller,
            module,
            rebased_count(count, staged),
            staged_ns,
            staged,
            Some((key, count.count)),
        );
        recovery.watermark = recovery.watermark.max(count.count);
        if let Some(PairTarget::Bound {
            base,
            staged,
            staged_ns,
            base_since,
            ..
        }) = self.pair_targets.get_mut(&key)
        {
            *base = count.count;
            *staged = count.count;
            *staged_ns = count.anchor_ns;
            *base_since = count.anchor_ns;
        }
    }

    pub(super) fn generic_predecessor(&self, key: PairKey, recovery: &PairRecovery) -> bool {
        (recovery.epoch.is_none() || recovery.epoch_pending)
            && matches!(self.pair_targets.get(&key), Some(PairTarget::Pending { base, staged, .. }) if staged > base)
    }

    /// One top-level call shares a single visit/query allowance. Reserved proof
    /// work prevents a large observation/index rebuild from starving later pairs.
    pub(super) fn reconcile_count_eligibility(
        &mut self,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        budget: &mut RecoveryWorkBudget,
    ) {
        budget.limit_visits(64);
        self.count_ownership
            .advance(&self.attach_set, &self.registry, budget);
        budget.limit_visits(128);
        let mut serviced = 0;
        while budget.remaining() >= 48 && serviced < self.recovery_order.len() {
            let key = self.recovery_order[self.recovery_cursor];
            self.recovery_cursor = (self.recovery_cursor + 1) % self.recovery_order.len();
            serviced += 1;
            // 16 existing exact target/count/caller/pin/domain guards plus 32
            // fixed receipt resolution operations, including refused branches.
            // The allowance is reserved once, never refilled for another pair.
            budget.spend(48);
            let Some(recovery) = self.recoveries.remove(&key) else {
                continue;
            };
            let held = self.pair_counts.get(&key).map(|held| held.read);
            // A recovery that can never suspend settles here instead of
            // cancelling into a live target: a Dropped or pruned pair
            // (never publishes), or any pair whose caller record is gone
            // (folded or otherwise forgotten). Suspending either would
            // rewrite the staged base to a watermark, strand a live
            // target naming a dead caller that never prunes, block a
            // fresh recovery, and clobber any revived pair every pass.
            let live = matches!(
                self.pair_targets.get(&key),
                Some(
                    PairTarget::Bound { .. }
                        | PairTarget::Pending { .. }
                        | PairTarget::Suspended { .. }
                )
            );
            if !live || self.adapter.record(recovery.caller).is_none() {
                self.settle_pair_recovery(key, recovery, held, None);
                continue;
            }
            let mut recovery = recovery;
            let ownership = self
                .count_ownership
                .ordinary_view(recovery.caller, key.object);
            let candidate = ownership
                .candidate
                .cloned()
                .unwrap_or(CurrentCandidates::Unknown);
            let continuing = matches!(&candidate, CurrentCandidates::Sole { epoch, .. } if recovery.epoch == Some(*epoch));
            let ordinary = matches!(&candidate, CurrentCandidates::Sole { module, .. }
                if !recovery.blocked && self.registry.module_id_for(module) == Some(recovery.carrier)
                    && !recovery.recovered
                    && (recovery.epoch.is_none() || recovery.epoch_pending && continuing)
                    && recovery.ordinary_checkpoint != 0
                    && recovery.ordinary_checkpoint == ownership.sequence);
            // Copied before the mutable diagnostic call below: the
            // same-carrier resume arm re-baselines to it.
            let current_sequence = ownership.sequence;
            self.diagnostic_ownership(
                key,
                &mut recovery,
                &candidate,
                ownership.revocation_cause,
                ownership.last_cause,
                ownership.raw_sequence,
            );
            let mut work = ReceiptWork::new();
            work.spend(3); // ordinary source/checkpoint guards within the fixed reservation
            let was_refused = recovery.receipt_refused;
            recovery.normalize_reads(
                &self.count_ownership.receipt_view(recovery.caller),
                continuing || ordinary,
                &mut work,
            );
            if !was_refused && recovery.receipt_refused {
                if let Some(recorder) = &mut self.diagnostics {
                    record_recovery_refusal(
                        recorder,
                        &self.adapter,
                        key,
                        &mut recovery,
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
            let live = self
                .adapter
                .record(recovery.caller)
                .filter(|record| {
                    !record.retired
                        && self.adapter.live_id(record.pid) == Some(recovery.caller)
                        && self
                            .adapter
                            .live_pin(record.pid)
                            .is_some_and(|(_, pin)| self.adapter.source().still_the_same(pin))
                })
                .cloned();
            // A clean exit excuses only the liveness leg: the caller's death
            // ends observation, it does not unprove the sole owner. Refusals,
            // domain loss and capture loss still cancel.
            let exit_clean = self.retirement_exit_clean(key, &recovery);
            // Native service ticks run between catalog reconciliations. A
            // dead original pin can therefore precede the adapter's Exited
            // classification. Keep an unarmed ordinary pair pending until
            // that classification, rather than permanently treating this
            // scheduling race as an ownership change. This stages no count
            // and grants no current-image proof. Stop and every independent
            // refusal below still cancel, even before another catalog pass.
            let classification_pending = live.is_none()
                && !self.stopped
                && recovery.ordinary_checkpoint != 0
                && !recovery.blocked
                && !Self::retirement_armed(&recovery)
                && self.adapter.record(recovery.caller).is_some_and(|record| {
                    !record.retired
                        && self.adapter.live_id(record.pid) == Some(recovery.caller)
                        && self.adapter.live_pin(record.pid).is_some()
                });
            let original_exit_history = (exit_clean || classification_pending)
                && self.original_pid_exit_matches(key, &recovery);
            let canceled = recovery.receipt_refused
                || (live.is_none() && !exit_clean && !classification_pending)
                || !self.binder.domain_active(key.image.domain())
                || self.capture.as_ref().is_some_and(|capture| {
                    capture.stopped
                        || (capture.unproven.is_some() && !original_exit_history)
                        || self
                            .attach_set
                            .endpoint(recovery.endpoint)
                            .is_none_or(|endpoint| {
                                endpoint.object.index() != key.object
                                    || capture.changed_objects.contains(&endpoint.object)
                            })
                });
            if canceled {
                let reason = if recovery.receipt_refused {
                    DiagnosticReason::CountInvalid
                } else if self.capture.as_ref().is_some_and(|capture| capture.stopped) {
                    DiagnosticReason::CaptureStopped
                } else if self
                    .capture
                    .as_ref()
                    .is_some_and(|capture| capture.unproven.is_some())
                {
                    DiagnosticReason::CaptureLoss
                } else {
                    DiagnosticReason::IdentityChanged
                };
                self.cancel_retirement_candidate(key, &mut recovery, held, reason);
                self.recoveries.insert(key, recovery);
                continue;
            }
            if classification_pending {
                self.diagnostic_recovery_wait(
                    key,
                    &mut recovery,
                    DiagnosticReason::IdentityChanged,
                    held,
                );
                self.recoveries.insert(key, recovery);
                continue;
            }
            let predecessor = self.generic_predecessor(key, &recovery);
            let CurrentCandidates::Sole {
                module,
                epoch,
                scan,
            } = candidate
            else {
                let deferred = self.count_ownership.deferred(recovery.caller, key.object);
                let reason = if deferred {
                    DiagnosticReason::ScanIncomplete
                } else if matches!(candidate, CurrentCandidates::Shared) {
                    DiagnosticReason::SharedOwner
                } else {
                    DiagnosticReason::OwnershipUnknown
                };
                // A clean exit excuses this cancel too: the caller's death
                // ends observation, it does not unprove the sole owner,
                // and the pair stays Bound so the terminal read can still
                // place through the ordinary confirmed-arm proof. Any
                // genuine recovery (epoch, block, refusal) still cancels
                // above; an unprovable terminal read simply does not place.
                if !exit_clean
                    && !self.count_ownership.deferred(recovery.caller, key.object)
                    && (recovery.blocked || recovery.deferred_count || recovery.epoch.is_some())
                {
                    self.cancel_retirement_candidate(key, &mut recovery, held, reason);
                } else {
                    self.diagnostic_recovery_wait(key, &mut recovery, reason, held);
                }
                self.recoveries.insert(key, recovery);
                continue;
            };
            if ordinary {
                if predecessor {
                    self.recoveries.insert(key, recovery);
                    continue;
                }
                if recovery.deferred_count || recovery.epoch_pending {
                    self.resume_deferred_count(key, &mut recovery, &module, held);
                } else {
                    recovery.clear_reads();
                }
                self.recoveries.insert(key, recovery);
                continue;
            }
            if recovery.epoch != Some(epoch) {
                let selected = recovery.take_read(&scan, &mut work);
                if let Some(read) = recovery.fence.take() {
                    recovery.withheld_through = recovery.withheld_through.max(read.count);
                }
                recovery.epoch = Some(epoch);
                recovery.scan = Some(
                    selected
                        .as_ref()
                        .map_or_else(|| scan.clone(), |tag| tag.scan.clone()),
                );
                recovery.fence = selected.map(|tag| tag.read);
                recovery.sighting = None;
                recovery.deferred_count = true;
                recovery.epoch_pending = true;
            } else if recovery.fence.is_none()
                && let Some(selected) = recovery.take_read(&scan, &mut work)
            {
                // The bounded current summary established this continuing
                // logical epoch, including any unrelated global revision.
                recovery.fence = Some(selected.read);
                if recovery
                    .scan
                    .as_ref()
                    .is_none_or(|old| selected.scan.started_ns() < old.started_ns())
                {
                    recovery.scan = Some(selected.scan);
                }
            }
            // Ownership selection above may coexist with old generic handles.
            // It changes neither their generation/target nor any H/D disposition.
            if predecessor {
                self.diagnostic_recovery_wait(
                    key,
                    &mut recovery,
                    DiagnosticReason::PendingPublication,
                    held,
                );
                self.diagnostic_recovery_selection(key, &mut recovery, false);
                self.recoveries.insert(key, recovery);
                continue;
            }
            // Same-carrier resolution with withheld growth no fence can
            // select: transient revisions churned the epoch scan (stale
            // checkpoint) but the carrier never changed and the caller
            // is live. Historical reads split by anchor order (post-scan
            // stages, predating discloses); the held cumulative read
            // stages on mapping-stability alone. Either way the window
            // resumes instead of gap-flushing whole, then the recovery
            // re-baselines so ordinary growth continues. Selectable
            // tags keep the fenced migration path (it owns reads it can
            // prove); genuine changes (other carriers, dead callers,
            // refused reads) keep the stock path below. A live fence
            // keeps it too, and so does a settled binder proof:
            // Proven stages this pass and Rejected cancels. Only a
            // pending proof resumes here.
            // Fail-closed incarnation proof (unreadable sides veto);
            // liveness, reuse (held pin), exec successors and capture
            // loss are already guarded by live/canceled.
            let live_generation = live.as_ref().is_some_and(|record| {
                scan_generation_proves_caller(
                    record.start_time,
                    record.exe.as_ref(),
                    scan.generation(),
                )
            });
            let fence_idle = recovery
                .fence
                .is_none_or(|fence| fence.count <= recovery.watermark);
            // Mirror take_read exactly: when it could select a tag for
            // this scan, the fenced migration owns the reads.
            let fenceable = recovery
                .pending_reads
                .iter()
                .flatten()
                .any(|tag| tag.scan.equivalent(&scan));
            // The binder proof is pending (or no sighting exists yet):
            // Proven means the stock path stages this pass and
            // Rejected means it cancels; only a pending proof wedges
            // while the carrier and incarnation stay live.
            let proof_pending = recovery.sighting.as_ref().is_none_or(|sighting| {
                matches!(
                    self.binder.check_current_binding(sighting),
                    CurrentBindingCheck::Pending
                )
            });
            let resumable = live_generation
                && !recovery.receipt_refused
                && fence_idle
                && !fenceable
                && proof_pending
                && self.registry.module_id_for(&module) == Some(recovery.carrier);
            if resumable {
                let base_since = match self.pair_targets.get(&key) {
                    Some(
                        PairTarget::Bound { base_since, .. }
                        | PairTarget::Pending { base_since, .. }
                        | PairTarget::Suspended { base_since, .. },
                    ) => *base_since,
                    // Live targets only reach here; settled pairs
                    // continue above.
                    _ => 0,
                };
                let tags: Vec<PairCount> = recovery
                    .pending_reads
                    .iter()
                    .flatten()
                    .map(|tag| tag.read)
                    .collect();
                let (split_base, split_since, split_top) = split_withheld_growth(
                    recovery.watermark,
                    base_since,
                    &tags,
                    held,
                    scan.finished_ns(),
                );
                if split_top.is_some_and(|top| top.count > split_base) && budget.spend(12) {
                    let top = split_top.expect("eligible growth");
                    let caller = recovery.caller;
                    let watermark = recovery.watermark;
                    self.diagnostic_withheld(
                        key,
                        &recovery,
                        watermark,
                        split_base,
                        DiagnosticReason::SoleOwner,
                        None,
                    );
                    self.registry
                        .note_retirement_count_gap(caller, watermark, split_base);
                    // Re-baseline to ordinary-pending BEFORE staging so
                    // the resumed window stages under an Ordinary origin:
                    // no binding proof is needed for same-carrier,
                    // live-caller, anchor-ordered growth.
                    recovery.ordinary_checkpoint = current_sequence;
                    recovery.deferred_count = false;
                    recovery.blocked = false;
                    recovery.epoch = None;
                    recovery.epoch_pending = false;
                    recovery.sighting = None;
                    // The fence (if any) stays: a consumed fence is
                    // inert evidence of the disclosed prefix, and a
                    // live one belongs to the migration that set it
                    // (live fences never reach here). Either way the
                    // staged window re-roots past it via the
                    // watermark, never by rewriting it. Consumed
                    // tags clear (their counts are staged or disclosed);
                    // the fence and the discarded bound stay untouched.
                    for slot in &mut recovery.pending_reads {
                        *slot = None;
                    }
                    recovery.watermark = split_base;
                    recovery.withheld_through = split_base;
                    self.bump_placement_generation(key);
                    // Only rebind when staging actually queued; on refusal
                    // the held read retries next pass. Either way the
                    // staged absolute advances past the resumed window so
                    // the ordinary arms cannot re-stage it whole (that
                    // would borrow the disclosed predating prefix); a
                    // refused rebind that skipped this would silently
                    // lose growth the staged absolute claims as covered.
                    // Suspended targets carry no staged absolute and have
                    // no restage path; the arm retries them via held.
                    if self.stage_pending_count(
                        key,
                        caller,
                        std::slice::from_ref(&module),
                        top,
                        split_since,
                        split_base,
                    ) {
                        self.pair_targets.insert(
                            key,
                            PairTarget::Pending {
                                caller,
                                modules: vec![module.clone()],
                                staged: top.count,
                                staged_ns: top.anchor_ns,
                                endpoint: recovery.endpoint,
                                base: split_base,
                                base_since: split_since,
                            },
                        );
                    } else if let Some(
                        PairTarget::Bound {
                            staged, staged_ns, ..
                        }
                        | PairTarget::Pending {
                            staged, staged_ns, ..
                        },
                    ) = self.pair_targets.get_mut(&key)
                    {
                        *staged = (*staged).max(top.count);
                        *staged_ns = top.anchor_ns;
                    }
                    self.recoveries.insert(key, recovery);
                    continue;
                }
            }
            if recovery.epoch_pending {
                self.bump_placement_generation(key);
                self.suspend_recovery(key, &mut recovery);
                recovery.epoch_pending = false;
                recovery.deferred_count = false;
            }
            // Classify surviving full current candidates BEFORE D conversion.
            // A later detached11 cannot consume valid new-epoch10 at rollover.
            if let Some(read) = recovery.fence {
                if recovery.discarded_through <= read.count {
                    // This actually saved obsolete prefix precedes the full
                    // source-validated boundary. H is independent old history.
                    recovery.withheld_through =
                        recovery.withheld_through.max(recovery.discarded_through);
                }
                // A qualifying full tag/selected epoch independently proves
                // current sampled continuation. D above it supplies no loss.
                recovery.discarded_through = recovery.watermark;
                if recovery.withheld_through > read.count
                    && recovery.withheld_through > recovery.watermark
                {
                    // Independently unknown H contradicts this candidate. All
                    // affected future claims are revoked before true loss.
                    recovery.fence = None;
                    recovery.withhold_reads();
                    recovery.withheld_through =
                        recovery.withheld_through.max(recovery.discarded_through);
                    recovery.discarded_through = recovery.watermark;
                    self.registry.record_gap(RegistryGap {
                        caller: Some(recovery.caller), module: None, pid: None,
                        subject: "count retirement candidate revoked".into(),
                        reason: "independently unknown historical coverage crosses the retained candidate after genuine revocation; future recovery needs a new actual advancing read".into(),
                        budget: None,
                        units: None,
                    });
                }
            } else {
                // All conditional tags are detached from this new current
                // authority and no full surviving candidate claims their range.
                recovery.withheld_through =
                    recovery.withheld_through.max(recovery.discarded_through);
                recovery.discarded_through = recovery.watermark;
            }
            self.flush_withheld_prefix(key, &mut recovery, DiagnosticReason::SoleOwner);
            let scan = recovery
                .scan
                .as_ref()
                .expect("epoch owns its original scan")
                .clone();
            let record = live.expect("checked live caller");
            if record.start_time != scan.generation().start_time
                || record.exe != scan.generation().exe
                || record.first_seen_ns > scan.started_ns()
            {
                self.cancel_retirement_candidate(
                    key,
                    &mut recovery,
                    held,
                    DiagnosticReason::IdentityChanged,
                );
                self.recoveries.insert(key, recovery);
                continue;
            }
            if recovery.sighting.is_none() {
                if !budget.query() {
                    self.recoveries.insert(key, recovery);
                    continue;
                }
                let request = CurrentBindingRequest {
                    caller: recovery.caller,
                    pid: record.pid,
                    image: key.image,
                    exec_id: key.exec,
                };
                match self
                    .binder
                    .sight_current_binding(request, &self.adapter, identity)
                {
                    Ok(sighting) => {
                        if sighting.sighted_ns() > scan.finished_ns() {
                            recovery.sighting = Some(sighting);
                        }
                    }
                    Err(reason) => match classify_recovery_sighting_refusal(reason) {
                        RecoverySightingRefusal::Wait => {
                            self.diagnostic_recovery_wait(
                                key,
                                &mut recovery,
                                DiagnosticReason::BindingUnproven,
                                held,
                            );
                        }
                        RecoverySightingRefusal::Cancel => {
                            // A failed completion clock also supplies no authority.
                            // Preserve history, but never retry a rejected read as
                            // though its original identity proof merely waited.
                            self.cancel_retirement_candidate(
                                key,
                                &mut recovery,
                                held,
                                diagnostic_binding_reason(reason),
                            );
                            self.recoveries.insert(key, recovery);
                            continue;
                        }
                    },
                }
            }
            // Selection above retained an unproven candidate only. A genuine
            // post-scan sighting now permits classifying the saved prefix and
            // first-read uncertainty. Allocation still waits for Proven horizons.
            if recovery.sighting.is_some()
                && let Some(read) = recovery.fence.filter(|read| {
                    read.count > recovery.watermark
                        && read.retirement_usable
                        && read.anchor_ns > scan.finished_ns()
                })
            {
                self.flush_withheld_prefix(key, &mut recovery, DiagnosticReason::SoleOwner);
                self.diagnostic_withheld(
                    key,
                    &recovery,
                    recovery.watermark,
                    read.count,
                    DiagnosticReason::AwaitingFence,
                    Some(read),
                );
                self.registry.note_retirement_count_gap(
                    recovery.caller,
                    recovery.watermark,
                    read.count,
                );
                recovery.watermark = read.count;
                recovery.withheld_through = recovery.watermark;
                self.suspend_recovery(key, &mut recovery);
            }
            let proof = recovery
                .sighting
                .as_ref()
                .map(|sighting| self.binder.check_current_binding(sighting));
            self.diagnostic_recovery_selection(
                key,
                &mut recovery,
                matches!(proof, Some(CurrentBindingCheck::Proven)),
            );
            if let Some(CurrentBindingCheck::Rejected(reason)) = proof {
                self.cancel_retirement_candidate(
                    key,
                    &mut recovery,
                    held,
                    diagnostic_binding_reason(reason),
                );
            }
            let stage = matches!(proof, Some(CurrentBindingCheck::Proven))
                && recovery.fence.is_some()
                && held
                    .is_some_and(|held| held.count > recovery.watermark && held.retirement_usable);
            if !stage && !matches!(proof, Some(CurrentBindingCheck::Rejected(_))) {
                let reason = if recovery.fence.is_none() {
                    DiagnosticReason::AwaitingFence
                } else if !matches!(proof, Some(CurrentBindingCheck::Proven)) {
                    DiagnosticReason::BindingUnproven
                } else if held.is_some_and(|held| !held.retirement_usable) {
                    DiagnosticReason::CountInvalid
                } else {
                    DiagnosticReason::AwaitingFence
                };
                self.diagnostic_recovery_wait(key, &mut recovery, reason, held);
            }
            self.recoveries.insert(key, recovery);
            if stage && self.recovery_is_current(key, epoch) {
                let held = held.expect("stage has held observation");
                let recovery = self.recoveries.get(&key).expect("retained recovery");
                let caller = recovery.caller;
                let base = recovery.watermark;
                let since = recovery.fence.expect("stage has fence").anchor_ns;
                if self.stage_pending_count(
                    key,
                    caller,
                    std::slice::from_ref(&module),
                    held,
                    since,
                    base,
                ) {
                    self.recoveries
                        .get_mut(&key)
                        .expect("retained recovery")
                        .watermark = held.count;
                }
            }
        }
    }

    pub(super) fn downgrade(&mut self, caller: CallerId, module: Option<ModuleKey>, loss: bool) {
        if loss {
            self.registry
                .note_unbound_row_loss(caller, module, UNBOUND_ROW_LOSS);
        } else {
            self.registry.note_use_before_admission(caller, module);
        }
    }

    /// Whether R-C51-1 downgrades `caller`'s edge on `key`: `Some(loss)`.
    /// An entry stashed under another process's start time does not apply
    /// (R-C51-5); liveness is not consulted here — a caller that exits
    /// right after its maps were read still owes its downgrade.
    pub(super) fn preadmission_holds(
        &self,
        caller: CallerId,
        pid: u32,
        key: &ModuleKey,
    ) -> Option<bool> {
        let stash = &self.capture.as_ref()?.preadmission;
        if stash.overflowed {
            return Some(false);
        }
        let entry = stash.entries.get(&pid)?;
        let caller_start = self
            .adapter
            .record(caller)
            .and_then(|record| record.start_time);
        if matches!(
            (entry.start_time, caller_start),
            (Some(stashed), Some(own)) if stashed != own
        ) {
            return None;
        }
        entry
            .modules
            .get(&None)
            .or_else(|| entry.modules.get(&Some(key.clone())))
            .copied()
    }
}
