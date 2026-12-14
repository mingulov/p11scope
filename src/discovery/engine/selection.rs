//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// The user processes among `pids`, with classifications cached
    /// across refreshes (§8.2): a pid whose `/proc/<pid>` directory
    /// (inode, mtime) pair is unchanged since its classification
    /// reuses it without re-reading its stat file; a changed or
    /// unreadable pair re-reads and re-classifies from the fresh
    /// stat exactly like [`user_process_pids`], never keeping the
    /// cached class. Both halves come from the same `metadata()`
    /// call, so the pair is one atomic identity. The fresh read is
    /// correct either way: `PF_KTHREAD` is immutable per task
    /// generation, and neither the coarse directory mtime nor the
    /// stat start time (10 ms jiffies) can tell same-tick or
    /// same-jiffy reuse from the same generation, so on any doubt
    /// the fresh class wins. Same fail-closed semantics as the
    /// uncached predicate: unreadable or unparsable stats stay
    /// eligible and are never cached. Prunes departed pids so the
    /// cache never outgrows the live scope.
    pub(crate) fn cached_user_process_pids(&mut self, pids: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(pids.len());
        let mut dir = self.proc_root.clone();
        for pid in pids {
            dir.push(pid.to_string());
            let guard = std::fs::metadata(&dir).ok().and_then(|metadata| {
                metadata
                    .modified()
                    .ok()
                    .map(|mtime| (metadata.ino(), mtime))
            });
            let cached_class = match (&guard, self.pid_class_cache.get(pid)) {
                (Some((ino, mtime)), Some(entry))
                    if entry.dir_ino == *ino && entry.dir_mtime == *mtime =>
                {
                    Some(entry.is_user)
                }
                _ => None,
            };
            if let Some(is_user) = cached_class {
                self.pid_cache_hits = self.pid_cache_hits.saturating_add(1);
                if is_user {
                    out.push(*pid);
                }
                dir.pop();
                continue;
            }
            self.pid_cache_misses = self.pid_cache_misses.saturating_add(1);
            // Miss or unreadable guard: one stat read classifies and
            // refreshes the cache, exactly like `user_process_pids`.
            // Always the fresh class: a changed guard pair is reuse
            // until proven otherwise, and neither the mtime nor the
            // start time can prove otherwise (same-tick reuse shares
            // the mtime, same-jiffy reuse the start time), so keeping
            // the cached class would pin a stale verdict for the new
            // generation's lifetime.
            dir.push("stat");
            match std::fs::read_to_string(&dir) {
                Ok(text) => {
                    let flags = process::stat_flags_from_stat_text(&text);
                    let is_user = !flags.is_some_and(|flags| flags & process::PF_KTHREAD != 0);
                    // Cache only parsed classes: an unparsable stat
                    // stays eligible but uncached, like an unreadable
                    // one, and is re-read on the next refresh.
                    if let Some((ino, mtime)) = guard
                        && flags.is_some()
                    {
                        self.pid_class_cache.insert(
                            *pid,
                            PidClassCacheEntry {
                                dir_ino: ino,
                                dir_mtime: mtime,
                                is_user,
                            },
                        );
                    }
                    if is_user {
                        out.push(*pid);
                    }
                }
                Err(_) => {
                    // Fail-closed and uncached: an unreadable stat stays
                    // eligible and is re-read on the next refresh.
                    out.push(*pid);
                }
            }
            dir.pop();
            dir.pop();
        }
        let live: BTreeSet<u32> = pids.iter().copied().collect();
        self.pid_class_cache.retain(|pid, _| live.contains(pid));
        out
    }

    /// Guard hits and misses, for tests.
    #[cfg(test)]
    pub(crate) fn pid_cache_stats_for_test(&self) -> (u64, u64) {
        (self.pid_cache_hits, self.pid_cache_misses)
    }

    /// `p11scope: timing: pidcache: ...` stderr line. Emitted only when
    /// `P11SCOPE_DEFER_STATS=1`; default output is unchanged.
    pub(crate) fn pid_cache_stats_line(&self) -> String {
        format!(
            "p11scope: timing: pidcache: {} hits, {} misses, {} cached",
            self.pid_cache_hits,
            self.pid_cache_misses,
            self.pid_class_cache.len(),
        )
    }

    /// Member-stop backstop coverage: provider mappers held until
    /// their probes attached, and provider mappers resumed before
    /// attach (each of which filed a first-use row). `(0, 0)` where
    /// the hook never ran. See [`member_stop::member_stop_coverage`].
    pub(crate) fn member_stop_coverage(&self) -> (u64, u64) {
        member_stop::member_stop_coverage(&self.member_stops.stats)
    }

    pub(crate) fn interface_selection(&self) -> render::InterfaceSelection {
        let history = self.capture_facts.visible_history();
        let public_modules: BTreeMap<_, _> = history
            .modules
            .keys()
            .copied()
            .enumerate()
            .map(|(index, module)| (module, index as u32))
            .collect();
        let mut selection_truncated = history.selection_truncated;
        let mut surface_indices = BTreeMap::new();
        let mut module_ordinals = BTreeMap::<u32, u16>::new();
        let mut inventory_surfaces = Vec::new();
        let mut surfaces: Vec<_> = history
            .selection_surfaces
            .iter()
            .filter_map(|surface| {
                let stable = self
                    .capture_facts
                    .module_ids
                    .get(&surface.base.provider)
                    .copied();
                let public = stable.and_then(|module| public_modules.get(&module).copied());
                selection_truncated |= public.is_none();
                public.map(|module| (module, surface))
            })
            .collect();
        surfaces.sort();
        for (module, surface) in surfaces {
            let ordinal = module_ordinals.entry(module).or_default();
            let Ok(index) = u16::try_from(inventory_surfaces.len()) else {
                selection_truncated = true;
                break;
            };
            surface_indices.insert(surface.clone(), (index, module));
            inventory_surfaces.push(render::SelectionSurface {
                module,
                ordinal: *ordinal,
                kind: match surface.base.kind {
                    InventorySurfaceKind::Legacy => "legacy",
                    InventorySurfaceKind::Interface => "interface",
                },
            });
            *ordinal = ordinal.saturating_add(1);
        }

        let mut providers: Vec<_> = self
            .selection_bindings
            .values()
            .map(|binding| binding.provider)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter_map(|stable| {
                let module = public_modules.get(&stable).copied();
                selection_truncated |= module.is_none();
                module
                    .zip(self.selection_coverage(stable))
                    .map(|(module, coverage)| render::SelectionProvider {
                        module,
                        coverage: match coverage {
                            SelectionCoverageVerdict::Observed => "observed",
                            SelectionCoverageVerdict::ObservedUncovered => "observed_uncovered",
                            SelectionCoverageVerdict::AbsentCovered => "absent_covered",
                            SelectionCoverageVerdict::AbsentUncovered => "absent_uncovered",
                        },
                    })
            })
            .collect();
        providers.sort_by_key(|provider| provider.module);
        providers.dedup_by_key(|provider| provider.module);
        if providers.len() > MAX_LIVE_SELECTION_SURFACES {
            providers.truncate(MAX_LIVE_SELECTION_SURFACES);
            selection_truncated = true;
        }

        let mut standard_exports: Vec<_> = history
            .modules
            .keys()
            .map(|stable| render::StandardExport {
                module: public_modules[stable],
                status: standard_export_status(history.standard_exports.get(stable)),
            })
            .collect();
        if standard_exports.len() > MAX_LIVE_SELECTION_SURFACES {
            standard_exports.truncate(MAX_LIVE_SELECTION_SURFACES);
            selection_truncated = true;
        }

        let mut tuples: Vec<_> = history
            .selections
            .iter()
            .filter_map(|tuple| {
                let Some(module) = public_modules.get(&tuple.module).copied() else {
                    selection_truncated = true;
                    return None;
                };
                let mut inventory_matches: Vec<_> = tuple
                    .inventory_matches
                    .iter()
                    .filter_map(|matched| {
                        let Some((surface, owner)) = surface_indices.get(&matched.surface) else {
                            selection_truncated = true;
                            return None;
                        };
                        if *owner != module {
                            selection_truncated = true;
                            return None;
                        }
                        Some(render::SelectionMatch {
                            surface: *surface,
                            name_agrees: matched.name_agrees,
                            version_agrees: matched.version_agrees,
                        })
                    })
                    .collect();
                selection_truncated |= inventory_matches.len() != tuple.inventory_matches.len();
                inventory_matches.sort_by_key(|matched| {
                    (matched.surface, matched.name_agrees, matched.version_agrees)
                });
                let mut inventory_conflict = false;
                let mut canonical_matches: Vec<render::SelectionMatch> = Vec::new();
                for matched in inventory_matches {
                    if let Some(prior) = canonical_matches
                        .last_mut()
                        .filter(|prior| prior.surface == matched.surface)
                    {
                        inventory_conflict |= prior.name_agrees != matched.name_agrees
                            || prior.version_agrees != matched.version_agrees;
                        prior.name_agrees &= matched.name_agrees;
                        prior.version_agrees &= matched.version_agrees;
                    } else {
                        canonical_matches.push(matched);
                    }
                }
                let inventory_matches = canonical_matches;
                selection_truncated |= inventory_conflict;
                let lost_inventory_authority = tuple.authority == SelectionAuthority::Inventory
                    && (inventory_matches.is_empty() || inventory_conflict);
                Some(render::SelectionTuple {
                    module,
                    request: tuple.request,
                    rv: tuple.rv,
                    result: tuple.result,
                    table_match: !inventory_matches.is_empty(),
                    inventory_matches,
                    authority: if lost_inventory_authority {
                        SelectionAuthority::None
                    } else {
                        tuple.authority
                    },
                    count: tuple.count,
                })
            })
            .collect();
        tuples.sort_by_key(|tuple| serde_json::to_string(tuple).unwrap_or_default());
        tuples.dedup();

        render::InterfaceSelection {
            providers,
            standard_exports,
            inventory_surfaces,
            tuples,
            selection_truncated,
        }
    }

    pub(crate) fn selection_coverage(
        &self,
        provider: plan::ModuleId,
    ) -> Option<SelectionCoverageVerdict> {
        let bindings: Vec<_> = self
            .selection_bindings
            .values()
            .filter(|binding| binding.provider == provider)
            .collect();
        if bindings.is_empty() {
            return None;
        }
        let observed = bindings.iter().any(|binding| binding.observed);
        let uncovered = bindings
            .iter()
            .any(|binding| !binding.observed && !binding.coverage.silently_covered());
        Some(match (observed, uncovered) {
            (true, true) => SelectionCoverageVerdict::ObservedUncovered,
            (true, false) => SelectionCoverageVerdict::Observed,
            (false, true) => SelectionCoverageVerdict::AbsentUncovered,
            (false, false) => SelectionCoverageVerdict::AbsentCovered,
        })
    }

    pub(super) fn open_owned_selection(&mut self, id: u64) {
        if let Some(binding) = self.selection_bindings.get_mut(&id)
            && binding.attached
            && !binding.retired
        {
            binding.coverage.open();
        }
    }

    #[cfg(test)]
    pub(super) fn close_owned_selection(&mut self, id: u64) {
        if let Some(binding) = self.selection_bindings.get_mut(&id) {
            binding.coverage.close_naturally();
        }
    }

    pub(super) fn close_owned_selection_for_view(&mut self, view: ProcessViewId) {
        for binding in self
            .selection_bindings
            .values_mut()
            .filter(|binding| binding.view == view)
        {
            binding.coverage.close_naturally();
        }
    }

    pub(super) fn invalidate_silent_selection_coverage(&mut self) {
        for binding in self.selection_bindings.values_mut() {
            binding.coverage.invalidate();
        }
    }

    pub(super) fn observe_selection(&mut self, id: u64) {
        if let Some(binding) = self.selection_bindings.get_mut(&id) {
            binding.observed = true;
        }
    }

    pub(super) fn invalidate_selection_coverage(&mut self, id: u64) {
        if let Some(binding) = self.selection_bindings.get_mut(&id) {
            binding.coverage.invalidate();
        }
    }

    /// One unattributed-selection rejection: loss marker, coverage
    /// invalidation, `Rejected` outcome. The binding-unknown site keeps its
    /// silent variant — there is no binding id to invalidate.
    pub(super) fn reject_unattributed_selection(
        &mut self,
        id: u64,
        reason: &str,
    ) -> DiscoveryRecordOutcome {
        self.mark_live_loss("live interface selection", reason);
        self.invalidate_selection_coverage(id);
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    }

    pub(super) fn invalidate_selection_provider_coverage(&mut self, provider: plan::ModuleId) {
        for binding in self
            .selection_bindings
            .values_mut()
            .filter(|binding| binding.provider == provider)
        {
            binding.coverage.invalidate();
        }
    }

    pub(super) fn invalidate_selection_table_coverage(&mut self, key: &SelectionTableKey) {
        let ids: Vec<_> = self
            .selection_bindings
            .values()
            .filter(|binding| {
                binding.view == key.view
                    && self
                        .pinned
                        .owned_timing_key(binding.object)
                        .is_some_and(|provider| provider == key.provider)
            })
            .map(|binding| binding.id)
            .collect();
        for id in ids {
            self.invalidate_selection_coverage(id);
        }
    }

    pub(super) fn start_publication_snapshot(&self) -> StartPublicationSnapshot {
        StartPublicationSnapshot {
            plan: self.plan.clone(),
            pinned: self.pinned.clone(),
            discovery: self.discovery.clone(),
            modules: self.modules.clone(),
            corroboration: self.counters.corroboration.clone(),
            manifest_fallbacks: self.counters.manifest_fallbacks.clone(),
            views: self.views.iter().map(ProcessView::id).collect(),
            next_selection_binding_id: self.next_selection_binding_id,
            selection_bindings: self.selection_bindings.clone(),
            selection_claims: self.selection_claims.clone(),
            selection_tables: self.selection_tables.clone(),
        }
    }

    pub(super) fn begin_start_capture_attempt(&mut self) -> Result<StartPublicationSnapshot> {
        self.capture_facts.begin_stage()?;
        let snapshot = self.start_publication_snapshot();
        if let Err(error) = self.publish_current_capture_facts() {
            self.capture_facts.rollback_stage();
            return Err(error);
        }
        self.next_selection_binding_id = Some(1);
        self.selection_bindings.clear();
        self.selection_claims.clear();
        self.selection_tables.clear();
        Ok(snapshot)
    }

    /// Puts back the publication the failed start attempt was built on. It has
    /// to be infallible: a post-link fallible rebuild here would speak over the
    /// original failure with an error about restoring from it.
    pub(super) fn restore_start_publication(&mut self, snapshot: StartPublicationSnapshot) {
        let retained_views: BTreeSet<_> = self.views.iter().map(ProcessView::id).collect();
        let removed_views: BTreeSet<_> = snapshot
            .views
            .difference(&retained_views)
            .copied()
            .collect();
        let mut pinned = snapshot.pinned;
        // Same keep rule as scoped release: objects referenced by
        // retained riding modules (including claimless carried ones)
        // must survive the removed views' retirement, or a pin the
        // rollback shares with a carried view would be purged and the
        // restored publication would lose its carried module and slot.
        let keep: BTreeSet<_> = snapshot
            .modules
            .iter()
            .filter(|module| !removed_views.contains(&module.scanned.view))
            .flat_map(|module| module.required_objects())
            .filter(|id| pinned.summary(*id).is_some())
            .collect();
        for view in &removed_views {
            // Publication restore syncs pins to surviving views; the
            // removed views are already untracked, so the prover always
            // grants management removal (re-admit re-proves).
            let proof = self
                .retirement_proof_for(*view)
                .unwrap_or(RetirementProof::OperatorRemoval);
            pinned.retire_view_except_proven(*view, proof, &keep);
        }
        pinned.debug_assert_keep_respected(&keep);
        let modules: Vec<_> = snapshot
            .modules
            .into_iter()
            .filter(|module| !removed_views.contains(&module.scanned.view))
            .collect();
        let mut plan = snapshot.plan;
        // Normal active cleanup still applies: an endpoint whose exact pinned
        // identity left with its process view stops accepting probes, and its
        // already-accepted aggregate cell stays exactly as it was.
        plan.retire_unpinned_targets(&pinned, plan.slots.len());
        record_object_skips(
            &mut plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );

        self.plan = plan;
        self.pinned = pinned;
        self.modules = modules;
        self.refresh_held_view_ids();
        self.counters.corroboration = snapshot.corroboration;
        self.counters.manifest_fallbacks = snapshot.manifest_fallbacks;
        // A restored snapshot bypasses the rebuild: committed state is no
        // longer provably what a rebuild produces.
        self.plan_rebuild_stable = false;
        self.note_facts_mutated();
        self.next_selection_binding_id = snapshot.next_selection_binding_id;
        self.selection_bindings = snapshot.selection_bindings;
        self.selection_claims = snapshot.selection_claims;
        self.selection_claims
            .retain(|claim, _| !removed_views.contains(&claim.view));
        self.selection_tables = snapshot.selection_tables;
        self.selection_tables
            .retain(|table, _| !removed_views.contains(&table.view));
        if removed_views.is_empty() {
            self.discovery = snapshot.discovery;
        } else if self.capture_facts.history.modules.is_empty()
            && self.capture_facts.history.decoded.is_empty()
        {
            let (discovery, pin_gaps) = discovery_evidence(
                &self.plan,
                &self.pinned,
                &self.counters,
                &self.prearm,
                &self.learned_notes,
            );
            self.discovery = discovery;
            for gap in pin_gaps {
                if let Some(provenance) = gap.provenance {
                    self.capture_facts.record_pin_omission(
                        &self.plan,
                        provenance,
                        &gap.skip,
                        gap.slot_baseline,
                        gap.dropped_slot,
                    );
                }
                self.capture_facts
                    .visible_history_mut()
                    .losses
                    .entry((gap.skip.subject.clone(), gap.skip.reason.clone()))
                    .or_insert(gap.skip);
            }
        } else {
            self.project_capture_facts();
        }
    }

    /// Drops the pins, modules, proofs, and live endpoints that a lost process
    /// generation, or a newcomer left unpublished, owned. Infallible on
    /// purpose: it runs after link mutation.
    pub(super) fn retire_stale_candidate_sources(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: &mut LiveCandidate,
        stale_views: &BTreeSet<ProcessViewId>,
        outcome: &mut ApplyOutcome,
    ) {
        // A binding belongs to one process view even when its physical target is
        // shared with another view. Retire the binding itself before dropping
        // this view's claims so delayed records cannot reuse its capture-local
        // ID while the surviving owner keeps the shared slot attached.
        for binding in self.selection_bindings.values_mut() {
            if stale_views.contains(&binding.view) {
                binding.retired = true;
                binding.coverage.retire();
            }
        }
        // Carried coverage survives stale retirement: ids that stay
        // resolvable without ownership claims anywhere were carried by an
        // earlier candidate for still-attached objects, so dropping them
        // here would undo the carry on the very next apply. Claimed or
        // fully dropped sources still retire (U-07's unpublished
        // newcomers are claimed, so they still drop).
        let carried = candidate.pinned.carried_ids();
        let mut cleaned_pins = candidate.pinned.clone();
        for view in stale_views {
            self.retire_view_or_keep_with_gap(&mut cleaned_pins, *view, &carried);
        }
        let cleaned_modules: Vec<_> = candidate
            .modules
            .iter()
            .filter(|module| {
                !stale_views.contains(&module.scanned.view) || carried.contains(&module.object)
            })
            .cloned()
            .collect();
        let prior_selection_keys: BTreeSet<_> =
            selection_tables_from_claims(&candidate.selection_claims)
                .values()
                .flat_map(|table| table.targets.iter())
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
        candidate
            .selection_claims
            .retain(|claim, _| !stale_views.contains(&claim.view));
        candidate
            .selection_tables
            .retain(|table, _| !stale_views.contains(&table.view));
        let surviving_selection_keys: BTreeSet<_> =
            selection_tables_from_claims(&candidate.selection_claims)
                .values()
                .flat_map(|table| table.targets.iter())
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
        let broad_admit = self.broad_admit;
        let inventory_plan = self.plan.rebuild_from_sources_broad(
            &cleaned_modules,
            &self.manifests,
            &cleaned_pins,
            broad_admit,
        );
        let inventory_keys: BTreeSet<_> = inventory_plan
            .slots
            .iter()
            .map(|slot| plan::AttachKey {
                object: slot.object,
                file_offset: slot.file_offset,
            })
            .collect();
        let orphaned_selection_keys: BTreeSet<_> = prior_selection_keys
            .difference(&surviving_selection_keys)
            .filter(|key| !inventory_keys.contains(key))
            .copied()
            .collect();
        let orphaned_selection: Vec<_> = candidate
            .plan
            .slots
            .iter()
            .filter(|slot| {
                orphaned_selection_keys.contains(&plan::AttachKey {
                    object: slot.object,
                    file_offset: slot.file_offset,
                }) && candidate.plan.is_active(slot.index)
            })
            .cloned()
            .collect();
        if !orphaned_selection.is_empty() {
            let detach_orphaned_start = crate::attach::monotonic_ns();
            let detach_orphaned_outcome = session.detach_slots(&orphaned_selection);
            self.sync_physical_gap(session);
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "detach_orphaned_selection",
                detach_orphaned_start,
                crate::attach::monotonic_ns(),
            );
            match detach_orphaned_outcome {
                Ok(report) => {
                    let owners = candidate_timing_owners(candidate);
                    self.apply_group_rebuild(&mut candidate.plan, &owners, report, &mut *outcome);
                }
                Err(_) => {
                    self.mark_partial(
                        "live discovery detach",
                        "stale selection claims lost their final owner but one link detach failed",
                    );
                }
            }
        }
        for slot in orphaned_selection {
            candidate.plan.deactivate(slot.index);
        }
        let retired = candidate
            .plan
            .retire_unpinned_targets(&cleaned_pins, self.plan.slots.len());
        let detach_retired_start = crate::attach::monotonic_ns();
        let detach_retired_outcome = session.detach_slots(&retired);
        self.sync_physical_gap(session);
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "detach_retired",
            detach_retired_start,
            crate::attach::monotonic_ns(),
        );
        match detach_retired_outcome {
            Ok(report) => {
                let owners = candidate_timing_owners(candidate);
                self.apply_group_rebuild(&mut candidate.plan, &owners, report, &mut *outcome);
            }
            Err(_) => {
                self.mark_partial(
                    "live discovery detach",
                    "generation loss cleanup had a one-shot detach failure",
                );
            }
        }
        commit_cleaned_candidate_identity(candidate, cleaned_pins, cleaned_modules, stale_views);
    }

    /// Pins one lowered publication module through the single
    /// `acquire()`: the shared pin half of every lowered-module apply.
    // `hook_ts_ns` feeds the test-only validation probe below.
    #[allow(unused_variables)]
    pub(super) fn pin_lowered_module(
        &mut self,
        lowered: &ScannedModule,
        position: usize,
        hook_ts_ns: u64,
    ) -> Result<(PinnedObjects, Vec<Skipped>)> {
        #[cfg(test)]
        crate::first_use_probe::publication_validated(&self.views[position], lowered, hook_ts_ns);
        let view = &self.views[position];
        let pin_start = crate::attach::monotonic_ns();
        let pinned = pin_scanned_view_objects_with_table(
            view,
            std::slice::from_ref(lowered),
            &mut self.budget,
            None,
            &mut self.handle_table,
            DeferredReason::Live,
        );
        self.stage_timings.span(
            crate::timing::StageKind::Pin,
            "pin_lowered_module",
            pin_start,
            crate::attach::monotonic_ns(),
        );
        pinned.map_err(anyhow::Error::msg)
    }

    /// Pins, merges and applies one lowered publication module — the
    /// shared tail of export-record and selection-result lowering, so
    /// equivalent factory forms admit through one ownership-validation
    /// path and one causal-timing observation. A budget wait defers the
    /// record whole instead of applying partial pins.
    pub(super) fn apply_lowered_module(
        &mut self,
        lowered: ScannedModule,
        position: usize,
        hook_ts_ns: u64,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        if self.collected_finish_actions.is_some() {
            self.mark_partial(
                "live export discovery",
                "a publication lowered after the terminal stop was not admitted; its objects were not pinned",
            );
            return Ok(DiscoveryRecordOutcome::applied(false, false));
        }
        let (pins, pin_skips) = self
            .pin_lowered_module(&lowered, position, hook_ts_ns)
            .map_err(|error| {
                classify_loader_step_error(
                    LoaderStep::Pin,
                    LoaderHelper::PinRevalidate,
                    format!("{error:#}"),
                )
            })?;
        if pins_waited_for_handles_budget(&pin_skips) {
            return Ok(DiscoveryRecordOutcome::HandlesDeferred);
        }
        self.apply_pinned_lowered_module(
            lowered,
            pins,
            pin_skips,
            position,
            hook_ts_ns,
            session,
            additions_allowed,
            pending_views,
        )
    }

    /// Merges and applies one lowered publication module whose pins are
    /// already held: the apply half of [`Engine::apply_lowered_module`],
    /// shared by the single-pin callers (after their wait check) and by
    /// the unowned-publication loop (after its acquire-all phase, which
    /// owns the terminal-stop check for its targets).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_pinned_lowered_module(
        &mut self,
        lowered: ScannedModule,
        pins: PinnedObjects,
        pin_skips: Vec<Skipped>,
        position: usize,
        hook_ts_ns: u64,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        let mut candidate_pins = self.pinned.clone();
        let mut skipped = pin_skips;
        skipped.extend(candidate_pins.absorb(pins));
        let mut raw_modules: Vec<_> = self
            .modules
            .iter()
            .map(|module| module.scanned.clone())
            .collect();
        let observed_module = lowered.clone();
        self.note_scan_observed(
            lowered.view,
            self.views[position].view_admission(),
            std::slice::from_ref(&lowered),
        );
        self.merge_tables_marked(&mut raw_modules, lowered);
        // The observed view is this rebuild's fresh view; committed
        // carried views ride through it. The choke authorizes the former
        // and denies the latter (spec §3). No normalize runs here: the
        // rebuild snapshots its riding carriers itself.
        let observed_view = self.views[position].id();
        let fresh = BTreeSet::from([observed_view]);
        let mut candidate = match self.live_candidate_with_events(
            candidate_pins,
            raw_modules,
            skipped,
            &BTreeSet::new(),
            &fresh,
            &BTreeSet::new(),
            None,
        ) {
            Ok(candidate) => candidate,
            Err(error) => {
                return Err(classify_loader_step_error(
                    LoaderStep::Candidate,
                    LoaderHelper::CandidateBuild,
                    format!("{error:#}"),
                ));
            }
        };
        candidate.views.insert(self.views[position].id());
        let observed = candidate_timing_keys(&candidate, std::slice::from_ref(&observed_module));
        self.observe_causal_timing(&observed, hook_ts_ns);
        let outcome = match self.apply_candidate(session, candidate, additions_allowed, false, &[])
        {
            Ok(outcome) => outcome,
            Err(error) => {
                return Err(classify_loader_step_error(
                    LoaderStep::Apply,
                    LoaderHelper::CandidateApply,
                    format!("{error:#}"),
                ));
            }
        };
        self.record_apply_timing(&outcome);
        self.queue_apply_outcome(&outcome, pending_views);
        Ok(DiscoveryRecordOutcome::applied(
            outcome.changed,
            outcome.required_complete(),
        ))
    }

    /// Lowers a supported `C_GetInterface` result through the shared
    /// export-lowering path (Package F, E08). Runs only after the
    /// selection path attributed the record: the binding supplies the
    /// hook and the exact view, so no PID-only resolution is trusted
    /// here. Decode refusals publish the same explicit omission as the
    /// equivalent list element; the selection tuple is already recorded,
    /// so a refused lowering is complete handling, not an incomplete
    /// record.
    pub(super) fn process_selection_lowering(
        &mut self,
        record: &DiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        let (binding_view, hook_name, binding_object, binding_owner) = self
            .selection_bindings
            .get(&record.binding_id)
            .and_then(|binding| {
                self.hooks
                    .by_id(binding.hook_id)
                    .filter(|(_, abi)| *abi == HookAbi::Interface)
                    .map(|(name, _)| {
                        (
                            binding.view,
                            name.to_string(),
                            binding.object,
                            self.pinned
                                .summary(binding.object)
                                .map(|owner| (owner.key, owner.path.to_string())),
                        )
                    })
            })
            .ok_or_else(|| {
                LoaderStepError::Fatal(ObserverFatal::internal(
                    "process_selection_lowering",
                    "selection lowering lost its attributed binding".to_string(),
                ))
            })?;
        let pid = (record.pid_tgid >> 32) as u32;
        let Some(position) = self.views.iter().position(|view| {
            view.id() == binding_view && view.pid() == pid && view.still_the_same()
        }) else {
            self.request_refresh_consumed_for_record(
                pid,
                crate::attach::monotonic_ns(),
                record.hook_ts_ns,
            );
            self.mark_live_loss(
                "live interface selection",
                "a selection result had no retained process generation when its table was validated",
            );
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::SelectionUnattributed,
            ));
        };
        // Selection preparation mirrors export preparation: failures
        // propagate typed to the batch record arm.
        enum SelectionPrep {
            Ready(ScannedModule, bool),
            Unowned(ScannedTable, bool),
            Refused(&'static str),
        }
        let prep: SelectionPrep = {
            let view = &self.views[position];
            (|| -> Result<SelectionPrep, LoaderStepError> {
                let maps = Self::read_maps(view, &mut self.budget).map_err(|error| {
                    classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::TargetRead,
                        format!("{error:#}"),
                    )
                })?;
                let index = index_maps_or_refuse(&maps, &mut self.budget).map_err(|error| {
                    classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::TargetParse,
                        error.to_string(),
                    )
                })?;
                let gi_hook = Some((hook_name.as_str(), HookAbi::Interface));
                match lower_publication_record(
                    view,
                    &index,
                    &self.hooks,
                    record,
                    &mut self.budget,
                    gi_hook,
                ) {
                    Err(error) => Err(classify_loader_step_error(
                        LoaderStep::Scan,
                        LoaderHelper::TargetParse,
                        error,
                    )),
                    Ok(Some((module, header_available))) => {
                        Ok(SelectionPrep::Ready(module, header_available))
                    }
                    Ok(None) => {
                        match lower_heap_publication_record(
                            view,
                            &index,
                            &self.hooks,
                            record,
                            &self.modules,
                            &mut self.budget,
                            gi_hook,
                        ) {
                            Err(error) => Err(classify_loader_step_error(
                                LoaderStep::Scan,
                                LoaderHelper::TargetParse,
                                error,
                            )),
                            Ok(HeapLowerOutcome::Admitted(module, header_available)) => {
                                Ok(SelectionPrep::Ready(module, header_available))
                            }
                            Ok(HeapLowerOutcome::Unowned(table, header_available)) => {
                                // Owner-scoped: only the binding owner's
                                // stability proves heap-table attribution.
                                if let Some((key, path)) = binding_owner.clone().filter(|_| {
                                    self.pinned
                                        .check_object_unchanged(binding_object)
                                        .unwrap_or(false)
                                }) {
                                    Ok(SelectionPrep::Ready(
                                        publication_module(
                                            view, record, &hook_name, key, path, table,
                                        ),
                                        header_available,
                                    ))
                                } else {
                                    Ok(SelectionPrep::Unowned(table, header_available))
                                }
                            }
                            Ok(HeapLowerOutcome::Refused(reason)) => {
                                Ok(SelectionPrep::Refused(reason))
                            }
                        }
                    }
                }
            })()?
        };
        let (lowered, header_available) = match prep {
            SelectionPrep::Ready(module, header_available) => (module, header_available),
            SelectionPrep::Unowned(table, header_available) => {
                return self.apply_unowned_publication(
                    table,
                    header_available,
                    position,
                    record,
                    session,
                    additions_allowed,
                    pending_views,
                    "live interface selection",
                );
            }
            SelectionPrep::Refused(reason) => {
                self.mark_live_loss("live interface selection", reason);
                return Ok(DiscoveryRecordOutcome::applied(false, true));
            }
        };
        self.note_publication_availability(
            "live interface selection",
            record,
            lowered.tables[0].version,
            header_available,
        );
        self.apply_lowered_module(
            lowered,
            position,
            record.hook_ts_ns,
            session,
            additions_allowed,
            pending_views,
        )
    }

    pub(super) fn refuse_selection_authority_for(&mut self, key: &SelectionTableKey, reason: &str) {
        {
            let history = self.capture_facts.visible_history_mut();
            history.selection_truncated = true;
            insert_selection_loss(history, reason);
        }
        self.note_facts_mutated();
        self.invalidate_selection_table_coverage(key);
    }

    pub(super) fn propose_selection_claim(
        &mut self,
        binding: &SelectionBindingFact,
        provider: PinnedTimingKey,
        table: &ScannedTable,
        result: &SelectionRequest,
    ) -> Option<ProposedSelectionClaim> {
        let table_file_offset = table.file_offset?;
        let table_key = SelectionTableKey {
            view: binding.view,
            provider: provider.clone(),
            version: result.version,
            flags: result.flags,
        };
        let targets: Vec<_> = table
            .entries
            .iter()
            .map(|entry| {
                plan::SelectionTableTarget::provider_local(
                    binding.object,
                    entry.object_path.clone(),
                    entry.file_offset,
                    entry.name,
                )
            })
            .collect();
        let previous_claims = self
            .selection_claims
            .iter()
            .filter(|(claim, _)| selection_table_key(claim) == table_key)
            .map(|(claim, value)| (claim.clone(), value.clone()))
            .collect();
        let mut tables = self.selection_tables.clone();
        if let Some(known) = tables.get(&table_key) {
            if known.object != binding.object
                || known.file_offset != table_file_offset
                || !same_selection_target_set(&known.targets, &targets)
            {
                {
                    let history = self.capture_facts.visible_history_mut();
                    history.selection_truncated = true;
                    insert_selection_loss(
                        history,
                        "conflicting selection tables shared one returned version and flags",
                    );
                }
                self.note_facts_mutated();
                self.invalidate_selection_coverage(binding.id);
                return None;
            }
        } else {
            tables.insert(
                table_key.clone(),
                SelectionTableFact {
                    object: binding.object,
                    file_offset: table_file_offset,
                    targets: targets.clone(),
                },
            );
        }
        let mut claims = self.selection_claims.clone();
        for target in targets {
            let key = SelectionClaimKey {
                binding_id: binding.id,
                view: binding.view,
                context: binding.context.get(),
                hook_owner: binding.object,
                provider: provider.clone(),
                selected_object: target.object,
                table_file_offset,
                version: result.version,
                flags: result.flags,
                name: target.name,
                file_offset: target.file_offset,
            };
            claims.insert(
                key,
                SelectionClaim {
                    target: plan::AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    },
                    object_path: target.object_path,
                },
            );
        }
        let pending = PendingSelectionAdmission {
            key: table_key,
            table: SelectionTableFact {
                object: binding.object,
                file_offset: table_file_offset,
                targets: table
                    .entries
                    .iter()
                    .map(|entry| {
                        plan::SelectionTableTarget::provider_local(
                            binding.object,
                            entry.object_path.clone(),
                            entry.file_offset,
                            entry.name,
                        )
                    })
                    .collect(),
            },
            previous_claims,
            previous_tables: self.selection_tables.clone(),
        };
        Some((claims, tables, pending))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn live_candidate_with_selection(
        &mut self,
        pinned: PinnedObjects,
        raw_modules: Vec<ScannedModule>,
        selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
        selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
        selection_admission: PendingSelectionAdmission,
        fresh: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
    ) -> Result<LiveCandidate> {
        let old_claims = std::mem::replace(&mut self.selection_claims, selection_claims);
        let old_tables = std::mem::replace(&mut self.selection_tables, selection_tables);
        let result = self.live_candidate_with_pending(
            pinned,
            raw_modules,
            Vec::new(),
            Some(&selection_admission.key),
            &BTreeSet::new(),
            fresh,
            retired,
            None,
        );
        self.selection_claims = old_claims;
        self.selection_tables = old_tables;
        result.map(|mut candidate| {
            candidate.selection_admission = Some(selection_admission);
            candidate
        })
    }

    pub(super) fn ordinary_selection_view<'a>(
        &'a self,
        record: &DiscoveryRecord,
        binding: &SelectionBindingFact,
        hook_matches: bool,
    ) -> Option<&'a ProcessView> {
        let pid = (record.pid_tgid >> 32) as u32;
        if !binding.attached
            || binding.retired
            || !hook_matches
            || !self.export_context_owns_view(binding.context, binding.view)
        {
            return None;
        }

        self.views
            .iter()
            .find(|view| view.id() == binding.view && view.pid() == pid)
    }

    pub(super) fn reject_selection_attribution(&mut self, binding_id: u64) {
        self.mark_live_loss(
            "live interface selection",
            "a selection record failed binding, context, or process-generation attribution",
        );
        self.invalidate_selection_coverage(binding_id);
    }

    #[cfg(test)]
    pub(super) fn process_selection_record(
        &mut self,
        queued: &QueuedDiscoveryRecord,
    ) -> DiscoveryRecordOutcome {
        self.process_selection_record_inner(queued, None).unwrap_or(
            DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed),
        )
    }

    pub(super) fn process_selection_record_with_session(
        &mut self,
        queued: &QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
    ) -> std::result::Result<DiscoveryRecordOutcome, LoaderStepError> {
        self.process_selection_record_inner(
            queued,
            Some((session, additions_allowed, pending_views)),
        )
    }

    /// The selection-record transaction: candidate construction and apply
    /// are loader steps with typed reasons (`Candidate`/`CandidateBuild`,
    /// `Apply`/`CandidateApply`), classified at the site. The dispatch
    /// lifts this through [`Self::lift_dispatch_outcome`]: a fatal rides
    /// as the outer `ObserverFatal` (re-raised, never a record gap) and a
    /// per-process failure settles as the counted record gap.
    pub(super) fn process_selection_record_inner(
        &mut self,
        queued: &QueuedDiscoveryRecord,
        mut transaction: Option<(
            &mut dyn EngineSession,
            &mut bool,
            &mut PendingViewRetirements,
        )>,
    ) -> std::result::Result<DiscoveryRecordOutcome, LoaderStepError> {
        self.note_getter_return((queued.record.pid_tgid >> 32) as u32);
        let transactional = transaction.is_some();
        let can_attach = transaction
            .as_ref()
            .is_some_and(|(_, additions_allowed, _)| **additions_allowed);
        let record = &queued.record;
        let Some(binding) = self.selection_bindings.get(&record.binding_id).copied() else {
            self.mark_live_loss(
                "live interface selection",
                "a selection record named an unknown capture-local binding",
            );
            self.invalidate_silent_selection_coverage();
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::SelectionUnattributed,
            ));
        };
        let hook_matches = self
            .hooks
            .by_id(binding.hook_id)
            .is_some_and(|(_, abi)| abi == binding.abi);
        let identity = DynamicExportIdentity {
            object: binding.object,
            file_offset: binding.file_offset,
            cookie: binding.id,
            abi: binding.abi,
        };
        let pid = (record.pid_tgid >> 32) as u32;
        let ordinary_generation = queued
            .terminal_owner
            .is_none()
            .then(|| self.ordinary_selection_view(record, &binding, hook_matches))
            .flatten()
            .map(|view| (view.id(), view.original_generation_state()));
        let authorized = if let Some(owner) = queued.terminal_owner {
            binding.attached
                && hook_matches
                && owner == binding.context
                && queued.terminal_exports.contains(&identity)
        } else {
            matches!(
                ordinary_generation.as_ref(),
                Some((_, Ok(OriginalGenerationState::Current)))
            )
        };
        if !authorized {
            if let Some((view, Ok(OriginalGenerationState::Exited))) = ordinary_generation {
                return Ok(DiscoveryRecordOutcome::TerminalSelectionHandoff {
                    view,
                    owner: binding.context,
                });
            }

            self.reject_selection_attribution(binding.id);
            return Ok(DiscoveryRecordOutcome::Rejected(
                RecordRejection::SelectionUnattributed,
            ));
        }

        let Some(request_name) = selection_name_class(record.case_id) else {
            return Ok(self.reject_unattributed_selection(
                binding.id,
                "a selection record carried an unknown request-name class",
            ));
        };
        let Some(request_version) = selection_version_class(record.interface_index) else {
            return Ok(self.reject_unattributed_selection(
                binding.id,
                "a selection record carried an unknown request-version class",
            ));
        };
        let request = SelectionRequest {
            name: request_name,
            version: request_version,
            flags: record.request_flags,
        };
        let module = match self
            .capture_facts
            .module_id_for_object(&self.pinned, binding.object)
        {
            Ok(module) => module,
            Err(_) => {
                return Ok(self.reject_unattributed_selection(
                    binding.id,
                    "a selection binding had no stable provider module",
                ));
            }
        };
        let mut result = None;
        let mut inventory_matches = Vec::new();
        let mut matches_truncated = false;
        let mut read_loss = false;
        let mut assessment_loss = false;
        let mut decoded_table = None;
        if record.return_rv == 0 && record.table_ptr != 0 {
            let Some(result_name) = selection_name_class(record.name_class) else {
                return Ok(self.reject_unattributed_selection(
                    binding.id,
                    "a selection record carried an unknown result-name class",
                ));
            };
            let Some(result_version) = selection_version_class(record.selection_version_class)
            else {
                return Ok(self.reject_unattributed_selection(
                    binding.id,
                    "a selection record carried an unknown result-version class",
                ));
            };
            let observed = SelectionRequest {
                name: result_name,
                version: result_version,
                flags: record.interface_flags,
            };
            self.observe_selection(binding.id);
            read_loss = matches!(result_name, SelectionNameClass::Unreadable)
                || matches!(result_version, SelectionVersionClass::Unreadable);
            let assessed = (|| -> Result<Vec<LiveInventoryMatch>, ()> {
                let position = self
                    .views
                    .iter()
                    .position(|view| {
                        view.id() == binding.view && view.pid() == pid && view.still_the_same()
                    })
                    .ok_or(())?;
                let provider = self.pinned.owned_timing_key(binding.object).ok_or(())?;
                let provider_key = self
                    .pinned
                    .summary(binding.object)
                    .map(|summary| summary.key);
                // Provider-scoped: an unrelated pinned object changing in
                // another process does not invalidate this assessment.
                if !self
                    .pinned
                    .check_object_unchanged(binding.object)
                    .unwrap_or(false)
                {
                    return Err(());
                }
                let view = &self.views[position];
                let budget = &mut self.budget;
                let (_mapping, resolved) = selection_mapping_bracket(
                    record.table_ptr,
                    || {
                        let maps = Self::read_maps(view, budget).map_err(|_| ())?;
                        index_maps_or_refuse(&maps, budget).map_err(|_| ())?;
                        Ok(maps)
                    },
                    || view.still_the_same(),
                    || {
                        self.pinned
                            .check_object_unchanged(binding.object)
                            .unwrap_or(false)
                    },
                )?;
                let mut matches = if let Resolved::File {
                    device,
                    inode,
                    file_offset,
                    ..
                } = resolved
                    && provider_key == Some(ObjectKey { device, inode })
                {
                    self.capture_facts
                        .visible_history()
                        .selection_inventory
                        .get(&ExactSelectionTable {
                            view: binding.view,
                            provider,
                            address: record.table_ptr,
                            file_offset,
                        })
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|surface| {
                            let inventory_name = surface.base.name.class();
                            LiveInventoryMatch {
                                surface: surface.clone(),
                                name_agrees: inventory_name.is_some_and(|name| {
                                    readable_name(result_name)
                                        && readable_name(name)
                                        && result_name == name
                                }),
                                version_agrees: readable_version(result_version)
                                    && readable_version(surface.base.version)
                                    && result_version == surface.base.version,
                            }
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                matches.sort();
                matches.dedup();
                Ok(matches)
            })();
            match assessed {
                Ok(matches) => inventory_matches = matches,
                Err(()) => {
                    assessment_loss = true;
                    if queued.terminal_owner.is_none() {
                        self.mark_live_loss(
                            "live interface selection",
                            "a selection result could not be bracketed by one stable live mapping",
                        );
                    }
                }
            }
            if inventory_matches.len() > MAX_LIVE_SELECTION_MATCHES {
                inventory_matches.truncate(MAX_LIVE_SELECTION_MATCHES);
                matches_truncated = true;
            }
            result = Some(observed);
        } else if record.return_rv == 0 {
            self.observe_selection(binding.id);
            read_loss = true;
        } else {
            self.observe_selection(binding.id);
        }

        let authority_shape = request.name == SelectionNameClass::ExactStandard
            && result
                .as_ref()
                .is_some_and(|result| result.name == SelectionNameClass::ExactStandard)
            && result.as_ref().is_some_and(|result| {
                matches!(
                    result.version,
                    SelectionVersionClass::V3_0
                        | SelectionVersionClass::V3_1
                        | SelectionVersionClass::V3_2
                ) && matches!(result.flags, 0 | cryptoki_sys::CKF_INTERFACE_FORK_SAFE)
            });
        if transactional
            && inventory_matches.is_empty()
            && !assessment_loss
            && !read_loss
            && authority_shape
        {
            let decoded = self
                .views
                .iter()
                .find(|view| view.id() == binding.view && view.pid() == pid)
                .ok_or(())
                .and_then(|view| {
                    // Provider-scoped decode brackets (before and after
                    // the read): only this binding's provider stability
                    // proves the decoded table's attribution.
                    if !self
                        .pinned
                        .check_object_unchanged(binding.object)
                        .unwrap_or(false)
                    {
                        return Err(());
                    }
                    let layout = self
                        .pinned
                        .abi_for(binding.object)
                        .map(target_layout)
                        .ok_or(())?;
                    let (mapping, table) = if let Some((session, _, _)) = transaction.as_mut() {
                        session.read_selection_table(
                            view,
                            record.table_ptr,
                            layout,
                            &mut self.budget,
                        )?
                    } else {
                        Self::read_selection_table(
                            view,
                            record.table_ptr,
                            layout,
                            &mut self.budget,
                        )?
                    };
                    if !self
                        .pinned
                        .check_object_unchanged(binding.object)
                        .unwrap_or(false)
                    {
                        return Err(());
                    }
                    let provider = self.pinned.summary(binding.object).ok_or(())?.key;
                    let table_owned = ObjectKey::of(&mapping) == provider
                        && table.entries.iter().all(|entry| entry.object == provider);
                    table_owned.then_some(table).ok_or(())
                });
            match decoded {
                Ok(table) => decoded_table = Some(table),
                Err(()) => assessment_loss = true,
            }
        }

        let mut tuple = LiveSelectionTuple {
            module,
            request,
            rv: record.return_rv,
            result,
            inventory_matches: inventory_matches.clone(),
            authority: if !inventory_matches.is_empty()
                && !read_loss
                && !assessment_loss
                && result.as_ref().is_some_and(|result| {
                    readable_name(result.name) && readable_version(result.version)
                }) {
                SelectionAuthority::Inventory
            } else {
                SelectionAuthority::None
            },
            count: 1,
        };
        let claim_will_truncate =
            matches_truncated || !self.capture_facts.can_record_selection_claim(&tuple);
        let unmatched = result.is_some() && inventory_matches.is_empty() && !assessment_loss;
        let mut claim_authorized = false;
        if unmatched
            && can_attach
            && queued.terminal_owner.is_none()
            && !claim_will_truncate
            && !read_loss
            && !matches_truncated
            && self.counter_snapshot.ring_loss == 0
            && self.counter_snapshot.export_state_failures == 0
            && self.counter_snapshot.export_bounded_read_failures == 0
            && self.counter_snapshot.abi_refusals == 0
            && !self.capture_facts.visible_history().selection_truncated
            && authority_shape
            && result.as_ref().is_some_and(|result| {
                decoded_table.as_ref().is_some_and(|table| {
                    table.walk == "full" && inventory_version_class(table.version) == result.version
                })
            })
            && let (Some(table), Some(result), Some(provider)) = (
                decoded_table.as_ref(),
                result.as_ref(),
                self.pinned.owned_timing_key(binding.object),
            )
            && let Some((claims, tables, pending)) =
                self.propose_selection_claim(&binding, provider, table, result)
        {
            let raw_modules: Vec<_> = self
                .modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect();
            // No tick events here: committed carried views ride through
            // this rebuild and the choke denies them (spec §3).
            let candidate = match self.live_candidate_with_selection(
                self.pinned.clone(),
                raw_modules,
                claims,
                tables,
                pending,
                &BTreeSet::new(),
                &BTreeSet::new(),
            ) {
                Ok(candidate) => candidate,
                Err(error) => {
                    return Err(classify_loader_step_error(
                        LoaderStep::Candidate,
                        LoaderHelper::CandidateBuild,
                        format!("{error:#}"),
                    ));
                }
            };
            if let Some((session, additions_allowed, pending_views)) = transaction {
                let outcome =
                    match self.apply_candidate(session, candidate, additions_allowed, false, &[]) {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            return Err(classify_loader_step_error(
                                LoaderStep::Apply,
                                LoaderHelper::CandidateApply,
                                format!("{error:#}"),
                            ));
                        }
                    };
                self.record_apply_timing(&outcome);
                self.queue_apply_outcome(&outcome, pending_views);
                claim_authorized = outcome.selection_authorized;
                if !claim_authorized {
                    self.mark_live_loss(
                        "live interface selection",
                        "an eligible selection-only table was refused by the attach transaction",
                    );
                }
                if claim_authorized
                    && let (Some(table), Some(provider)) = (
                        decoded_table.as_ref(),
                        self.pinned.owned_timing_key(binding.object),
                    )
                {
                    self.record_selection_occurrences(module, provider, table);
                }
            } else {
                self.mark_live_loss(
                    "live interface selection",
                    "an eligible selection-only table had no attach transaction",
                );
            }
        }
        if claim_authorized {
            tuple.authority = SelectionAuthority::SelectionCountOnly;
        }
        let selection_became_truncated = self
            .capture_facts
            .record_selection(tuple, matches_truncated);
        // Recording always mutates history (a re-recorded tuple still
        // bumps its count), so selection evidence dirties the inputs.
        self.note_facts_mutated();
        if selection_became_truncated {
            self.invalidate_silent_selection_coverage();
        }
        if read_loss {
            self.record_selection_loss_for(
                binding.id,
                "a successful selection result was unreadable",
            );
        }
        if assessment_loss {
            self.record_selection_loss_for(
                binding.id,
                if queued.terminal_owner.is_some() {
                    "a terminal selection result had no stable live table assessment"
                } else {
                    "a selection result had no stable live table assessment"
                },
            );
        } else if unmatched && !claim_authorized {
            self.record_selection_loss_for(
                binding.id,
                "a successful selection result matched no inventory table",
            );
        }
        if transactional {
            self.project_capture_facts();
        }
        Ok(DiscoveryRecordOutcome::applied(claim_authorized, true))
    }

    pub(super) fn read_selection_table(
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()> {
        let maps_a = Self::read_maps(view, budget).map_err(|_| ())?;
        let index_a = index_maps_or_refuse(&maps_a, budget).map_err(|_| ())?;
        Self::read_exact_table_bracketed(view, address, layout, &index_a, budget, false)
            .map(|(mapping, table, _)| (mapping, table))
            .map_err(|_| ())
    }

    /// Read the process ELF class under file and generation brackets before
    /// interpreting acquired words. Sparse or empty tables cannot prove ABI.
    pub(super) fn read_process_table_layout(
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<LinuxLayout, ExactReadRefusal> {
        if budget.stopped_now().is_some() || !budget.charge(1) {
            return Err(ExactReadRefusal::Budget);
        }
        let open = |budget: &mut CaptureWorkBudget| {
            view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_executable()))
        };
        let file = open(budget)
            .map_err(|_| ExactReadRefusal::Unstable)?
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        let before = FileSnapshot::read(&file).map_err(|_| ExactReadRefusal::Unreadable)?;
        let mut header = [0u8; 20];
        if budget.allowed_io(0, header.len()) < header.len() {
            return Err(ExactReadRefusal::Budget);
        }
        let read = file
            .read_at(&mut header, 0)
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        budget.record_io(read);
        let current = open(budget)
            .map_err(|_| ExactReadRefusal::Unstable)?
            .map_err(|_| ExactReadRefusal::Unstable)?;
        if FileSnapshot::read(&file).ok() != Some(before)
            || FileSnapshot::read(&current).ok() != Some(before)
            || !view.still_the_same()
        {
            return Err(ExactReadRefusal::Unstable);
        }
        if read != header.len() || &header[..4] != b"\x7fELF" || header[5] != 1 || header[6] != 1 {
            return Err(ExactReadRefusal::Unreadable);
        }
        match (header[4], little_u16(&header[18..20])) {
            (1, 3) => Ok(LinuxLayout::Ilp32),
            (2, 62) => Ok(LinuxLayout::Lp64),
            // EXPERIMENTAL aarch64: EM_AARCH64 is the native LP64 layout. The
            // x86-64 build keeps refusing it so its behaviour is unchanged.
            #[cfg(target_arch = "aarch64")]
            (2, 183) => Ok(LinuxLayout::Lp64),
            _ => Err(ExactReadRefusal::Unreadable),
        }
    }

    /// Bounded acquired-word validation. Only readable words enter the
    /// decoded prefix, and every read mapping and valid target is bracketed.
    pub(super) fn read_acquired_table_bracketed(
        view: &ProcessView,
        layout: LinuxLayout,
        index_a: &MapIndex,
        budget: &mut CaptureWorkBudget,
        record: &DiscoveryRecord,
    ) -> std::result::Result<(ScannedTable, Vec<u8>, bool), ExactReadRefusal> {
        let address = record.table_ptr;
        let mem = view
            .with_filesystem(budget, |filesystem, _| Ok(filesystem.open_memory()))
            .map_err(|_| ExactReadRefusal::Unstable)?
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        let width = layout.word_bytes();
        let mut span = BTreeMap::<u64, MapEntry>::new();
        if let Some(mapping) = index_a.containing(address) {
            span.insert(mapping.start, mapping.clone());
        }
        let mut operation_bytes = 0u64;
        let mut read_word =
            |at: u64, len: usize| -> std::result::Result<Option<[u8; 8]>, ExactReadRefusal> {
                if budget.check_deadline_now().is_some() {
                    return Err(ExactReadRefusal::Budget);
                }
                let Some(end) = at.checked_add(len as u64) else {
                    return Ok(None);
                };
                let mut cursor = at;
                while cursor < end {
                    let Some(mapping) = index_a.containing(cursor) else {
                        return Ok(None);
                    };
                    if mapping.permissions[0] != b'r' {
                        return Ok(None);
                    }
                    span.insert(mapping.start, mapping.clone());
                    cursor = end.min(mapping.end);
                }
                if budget.allowed_io(operation_bytes, len) < len {
                    return Err(ExactReadRefusal::Budget);
                }
                let mut bytes = [0u8; 8];
                match mem.read_at(&mut bytes[..len], at) {
                    Ok(read) => {
                        budget.record_io(read);
                        operation_bytes = operation_bytes.saturating_add(read as u64);
                        Ok((read == len).then_some(bytes))
                    }
                    Err(_) => Ok(None),
                }
            };
        // Only CK_VERSION's two bytes are metadata. Padding is never an
        // acceptance condition or an excuse to read more function positions.
        let header = read_word(address, 2)?;
        let version = header
            .map(|bytes| (bytes[0], bytes[1]))
            .or_else(|| record_prefix_version(record))
            .unwrap_or((0, 0));
        let hinted =
            p11scope_ebpf_common::discovery_table_slots(record.kind, version.0, version.1) as usize;
        let limit = if record.kind == DISCOVERY_KIND_FUNCTION_LIST_RETURN {
            68
        } else {
            hinted.max(usize::from(record.completed_prefix)).min(104)
        };
        let mut words = Vec::with_capacity(limit);
        for ordinal in 0..limit {
            let at = address
                .checked_add(((ordinal + 1) * width) as u64)
                .ok_or(ExactReadRefusal::Undecodable)?;
            let Some(bytes) = read_word(at, width)? else {
                break;
            };
            words.push(u64::from_le_bytes(bytes));
        }
        // The normalized header is metadata storage, not fabricated pointer
        // input: every appended function word was actually read above.
        let mut bytes = vec![0u8; width];
        bytes[0] = version.0;
        bytes[1] = version.1;
        for word in &words {
            bytes.extend_from_slice(&word.to_le_bytes()[..width]);
        }
        let table = decode_observed_words(
            version,
            &words,
            limit,
            address,
            index_a,
            budget,
            Some(view.id()),
        )
        .map_err(|_| ExactReadRefusal::Budget)?
        .ok_or(ExactReadRefusal::Undecodable)?;
        for target in
            decoded_table_addresses(&bytes, layout, &table).ok_or(ExactReadRefusal::Undecodable)?
        {
            let mapping = index_a
                .containing(target)
                .ok_or(ExactReadRefusal::Unstable)?;
            span.insert(mapping.start, mapping.clone());
        }
        let maps_b = Self::read_maps(view, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        let index_b =
            index_maps_or_refuse(&maps_b, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        if !view.still_the_same()
            || !span
                .values()
                .all(|mapping| index_b.containing(mapping.start) == Some(mapping))
        {
            return Err(ExactReadRefusal::Unstable);
        }
        Ok((table, bytes, header.is_some()))
    }

    /// Raw exact-address validation brackets the complete decoded extent and
    /// targets with maps A/B and the process generation. `allow_span` permits
    /// a contiguous readable run across a file-tail/anonymous-BSS split.
    pub(super) fn read_exact_table_bracketed(
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        index_a: &MapIndex,
        budget: &mut CaptureWorkBudget,
        allow_span: bool,
    ) -> std::result::Result<(MapEntry, ScannedTable, Vec<u8>), ExactReadRefusal> {
        let mapping_a = index_a
            .containing(address)
            .cloned()
            .ok_or(ExactReadRefusal::Unreadable)?;
        if mapping_a.permissions[0] != b'r' {
            return Err(ExactReadRefusal::Unreadable);
        }
        let mem = view
            .with_filesystem(budget, |filesystem, _| Ok(filesystem.open_memory()))
            .map_err(|_| ExactReadRefusal::Unreadable)?
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        let width = layout.word_bytes();
        let mut bytes = vec![0; width];
        let mut operation_bytes = 0u64;
        let mut read_exact =
            |bytes: &mut [u8], base: u64| -> std::result::Result<(), ExactReadRefusal> {
                let mut done = 0usize;
                while done < bytes.len() {
                    if budget.check_deadline_now().is_some() {
                        return Err(ExactReadRefusal::Budget);
                    }
                    let allowed = budget.allowed_io(operation_bytes, bytes.len() - done);
                    if allowed == 0 {
                        return Err(ExactReadRefusal::Budget);
                    }
                    let at = base
                        .checked_add(done as u64)
                        .ok_or(ExactReadRefusal::Unstable)?;
                    let read = mem
                        .read_at(&mut bytes[done..done + allowed], at)
                        .map_err(|_| ExactReadRefusal::Unstable)?;
                    if read == 0 {
                        return Err(ExactReadRefusal::Unstable);
                    }
                    budget.record_io(read);
                    operation_bytes = operation_bytes.saturating_add(read as u64);
                    done += read;
                }
                Ok(())
            };
        read_exact(&mut bytes, address)?;
        let table_bytes = exact_table_bytes(&bytes, layout).ok_or(ExactReadRefusal::Undecodable)?;
        // Prefer the complete declared extent when maps A proves it
        // readable under this reader's span policy. Otherwise a plausible
        // 3.x table may expose its complete legacy prefix alone. This is
        // an acquisition choice, never recovery from a failed read or a
        // budget/stability refusal. Every mapping actually read remains
        // in the maps-B bracket, including a fully read unusable tail.
        let readable_span = |len: usize| -> Option<Vec<MapEntry>> {
            let table_end = address.checked_add(len as u64)?;
            let mut span = vec![mapping_a.clone()];
            if table_end > mapping_a.end {
                if !allow_span {
                    return None;
                }
                let mut cursor = mapping_a.end;
                while cursor < table_end {
                    let next = index_a.containing(cursor)?.clone();
                    if next.start != cursor || next.permissions[0] != b'r' {
                        return None;
                    }
                    cursor = next.end;
                    span.push(next);
                    if span.len() > index_a.entries().len() {
                        return None;
                    }
                }
            }
            Some(span)
        };
        let (table_bytes, span) = if let Some(span) = readable_span(table_bytes) {
            (table_bytes, span)
        } else {
            let prefix_bytes =
                exact_legacy_prefix_bytes(&bytes, layout).ok_or(ExactReadRefusal::Undecodable)?;
            let span = readable_span(prefix_bytes).ok_or(ExactReadRefusal::Undecodable)?;
            (prefix_bytes, span)
        };
        bytes.resize(table_bytes, 0);
        if table_bytes > width {
            read_exact(
                &mut bytes[width..],
                address
                    .checked_add(width as u64)
                    .ok_or(ExactReadRefusal::Unstable)?,
            )?;
        }
        // Decode before bracketing: the decoded slot count — not the
        // declared version — bounds the stability bracket, so a
        // mislabelled table's tail words never join it.
        let table =
            match decode_exact_table(&bytes, address, layout, index_a, budget, Some(view.id())) {
                Err(()) => return Err(ExactReadRefusal::Budget),
                Ok(None) => return Err(ExactReadRefusal::Undecodable),
                Ok(Some(table)) => table,
            };
        let raw_addresses = exact_table_addresses_n(&bytes, layout, table.decoded_slot_count())
            .ok_or(ExactReadRefusal::Undecodable)?;
        let mut addresses = Vec::with_capacity(raw_addresses.len() + 1);
        addresses.push(address);
        addresses.extend(raw_addresses);
        let mappings_a: Vec<_> = addresses
            .iter()
            .map(|address| {
                index_a
                    .containing(*address)
                    .cloned()
                    .ok_or(ExactReadRefusal::Undecodable)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let maps_b = Self::read_maps(view, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        let index_b =
            index_maps_or_refuse(&maps_b, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        if !mappings_a
            .iter()
            .zip(&addresses)
            .all(|(mapping, address)| index_b.containing(*address) == Some(mapping))
            || !span
                .iter()
                .all(|mapping| index_b.containing(mapping.start) == Some(mapping))
            || !view.still_the_same()
        {
            return Err(ExactReadRefusal::Unstable);
        }
        Ok((mapping_a, table, bytes))
    }

    pub(super) fn selection_binding_candidate(
        &mut self,
        context: LoaderContextId,
        view: ProcessViewId,
        object: PinnedObjectId,
        file_offset: u64,
        hook_id: u32,
        provider: plan::ModuleId,
    ) -> Option<SelectionBindingFact> {
        if let Some(binding) = self.selection_bindings.values().find(|binding| {
            binding.context == context
                && binding.object == object
                && binding.file_offset == file_offset
                && binding.abi == HookAbi::Interface
        }) {
            return Some(*binding);
        }
        let Some(id) = self.next_selection_binding_id.take() else {
            self.mark_partial(
                "live selection hook",
                "the capture-local selection binding ID space was exhausted",
            );
            return None;
        };
        self.next_selection_binding_id = id.checked_add(1);
        Some(SelectionBindingFact {
            id,
            context,
            view,
            object,
            file_offset,
            hook_id,
            abi: HookAbi::Interface,
            attached: false,
            retired: false,
            provider,
            observed: false,
            coverage: SelectionCoverageState::Uncovered,
        })
    }

    pub(super) fn attach_export_work(
        &mut self,
        view: ProcessViewId,
        work: &[DynamicExportWork],
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let Some(pid) = self
            .views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(ProcessView::pid)
        else {
            lose_unperformed_dynamic_work(&mut self.timings, work);
            return (true, false, false, false);
        };
        let mut retire = false;
        let mut complete = true;
        let mut skipped = false;
        let mut attached = false;
        for work in work {
            if work.already_attached {
                continue;
            }
            if !*additions_allowed {
                complete = false;
                skipped = true;
                if let Some(module) = &work.module {
                    self.timings.lose(module);
                }
                continue;
            }
            let detach_failures = session.detach_failures().len();
            let attach_dynamic_export_start = crate::attach::monotonic_ns();
            let attach = generation_checked_mutation(
                || {
                    self.views
                        .iter()
                        .find(|candidate| candidate.id() == view)
                        .is_some_and(ProcessView::still_the_same)
                },
                || {
                    session.attach_dynamic_export(
                        work.context,
                        pid,
                        (work.object, work.file_offset),
                        work.cookie,
                        work.abi,
                        &self.pinned,
                    )
                },
            );
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "attach_dynamic_export",
                attach_dynamic_export_start,
                crate::attach::monotonic_ns(),
            );
            match attach {
                GenerationMutation::Committed(Ok((added, completed))) => {
                    attached |= added;
                    Self::note_dynamic_export_attached(work);
                    if let Some(mut binding) = work.selection_binding {
                        binding.attached = true;
                        self.selection_bindings.insert(binding.id, binding);
                    }
                    if added && let Some(module) = &work.module {
                        self.complete_causal_timing(
                            &[module.clone()].into_iter().collect(),
                            completed,
                        );
                    }
                }
                GenerationMutation::Committed(Err(_)) => {
                    complete = false;
                    if let Some(module) = &work.module {
                        self.timings.lose(module);
                    }
                    if session.detach_failures().len() > detach_failures {
                        *additions_allowed = false;
                    }
                    self.mark_partial(
                        "live export hook",
                        "a fixed-purpose dynamic export attachment failed",
                    );
                }
                GenerationMutation::PostcheckFailed(Ok((added, _))) => {
                    attached |= added;
                    Self::note_dynamic_export_attached(work);
                    if let Some(mut binding) = work.selection_binding {
                        binding.attached = true;
                        self.selection_bindings.insert(binding.id, binding);
                    }
                    complete = false;
                    if let Some(module) = &work.module {
                        self.timings.lose(module);
                    }
                    *additions_allowed = false;
                    retire = true;
                    self.mark_export_generation_change(view);
                }
                GenerationMutation::PrecheckFailed
                | GenerationMutation::PostcheckFailed(Err(_)) => {
                    complete = false;
                    if let Some(module) = &work.module {
                        self.timings.lose(module);
                    }
                    *additions_allowed = false;
                    retire = true;
                    self.mark_export_generation_change(view);
                }
            }
        }
        (retire, complete, skipped, attached)
    }

    /// Stateless bounded names check (§1.5): keyed O(log n) lookups first,
    /// then the unkeyed sets only when their combined length fits one
    /// stride — past that the view counts as named without scanning, so at
    /// system scale the graph handles every view at one credit per intent
    /// plus one graph. These are original inputs to the bounded graph; a
    /// numeric pending set cannot replace their ProcessView custody.
    /// (`selection_tables` joins the stride gate: no O(log n) range lower
    /// bound is constructible without touching identity.rs. The check stays
    /// one-stride bounded and conservative. See the T4 report.)
    pub(super) fn names_view_bounded(&self, view: ProcessViewId) -> bool {
        #[cfg(test)]
        self.names_inspected.set(0);
        if self.pinned.view_claims(view).is_some()
            || self.scan_inputs.contains_key(&view)
            || self
                .ended_pid_retirement
                .as_ref()
                .is_some_and(|ended| ended.owner.id() == view)
        {
            return true;
        }
        if self.modules.len()
            + self.selection_claims.len()
            + self.selection_bindings.len()
            + self.selection_tables.len()
            > GRAPH_STRIDE
        {
            return true;
        }
        let mut inspected = 0usize;
        let found = self.modules.iter().any(|module| {
            inspected += 1;
            module.scanned.view == view
        }) || self.selection_claims.keys().any(|key| {
            inspected += 1;
            key.view == view
        }) || self.selection_bindings.values().any(|binding| {
            inspected += 1;
            binding.view == view && !binding.retired
        }) || self.selection_tables.keys().any(|key| {
            inspected += 1;
            key.view == view
        });
        #[cfg(test)]
        self.names_inspected.set(inspected);
        #[cfg(not(test))]
        let _ = inspected;
        found
    }
}

/// Historical schema spelling for a proven absent optional export. Version
/// metadata never makes an observed absence a discovery failure.
pub(super) fn standard_export_status(
    exports: Option<&BTreeSet<StandardExportFact>>,
) -> &'static str {
    let Some(exports) = exports.filter(|facts| facts.len() == 1) else {
        return "unresolved";
    };
    match exports.first() {
        Some(StandardExportFact::Present) => "present",
        Some(StandardExportFact::Absent) => "legacy_absent",
        Some(StandardExportFact::Outside) => "outside_module",
        None => "unresolved",
    }
}

pub(super) const MAX_LIVE_SELECTION_MATCHES: usize = 16;

pub(super) const MAX_LIVE_SELECTION_SURFACES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum InventorySurfaceKind {
    Legacy,
    Interface,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PrivateSelectionName {
    Legacy,
    Null,
    ExactStandard,
    Other(Vec<u8>),
    OtherUnmergeable(ProcessViewId, usize),
    Unreadable(ProcessViewId, usize),
}

impl PrivateSelectionName {
    pub(super) fn class(&self) -> Option<SelectionNameClass> {
        match self {
            Self::Legacy => None,
            Self::Null => Some(SelectionNameClass::Null),
            Self::ExactStandard => Some(SelectionNameClass::ExactStandard),
            Self::Other(_) | Self::OtherUnmergeable(_, _) => Some(SelectionNameClass::Other),
            Self::Unreadable(_, _) => Some(SelectionNameClass::Unreadable),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LiveInventoryMatch {
    pub(super) surface: InventorySurfaceKey,
    pub(super) name_agrees: bool,
    pub(super) version_agrees: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ManifestSelectionAdmission {
    pub(super) source: (u32, u8),
    pub(super) targets: Vec<plan::SelectionTableTarget>,
}

pub(super) type SelectionClaims = BTreeMap<SelectionClaimKey, SelectionClaim>;

pub(super) type SelectionTables = BTreeMap<SelectionTableKey, SelectionTableFact>;

pub(super) type ProposedSelectionClaim =
    (SelectionClaims, SelectionTables, PendingSelectionAdmission);

#[derive(Debug, Clone)]
pub(super) struct PendingSelectionAdmission {
    pub(super) key: SelectionTableKey,
    pub(super) table: SelectionTableFact,
    pub(super) previous_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(super) previous_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
}

pub(super) fn selection_name_class(class: u8) -> Option<SelectionNameClass> {
    match class {
        DISCOVERY_NAME_EXACT_STANDARD => Some(SelectionNameClass::ExactStandard),
        DISCOVERY_NAME_OTHER => Some(SelectionNameClass::Other),
        DISCOVERY_NAME_NULL => Some(SelectionNameClass::Null),
        DISCOVERY_NAME_UNREADABLE => Some(SelectionNameClass::Unreadable),
        _ => None,
    }
}

pub(super) fn selection_version_class(class: u8) -> Option<SelectionVersionClass> {
    match class {
        DISCOVERY_VERSION_NULL => Some(SelectionVersionClass::Null),
        DISCOVERY_VERSION_UNREADABLE => Some(SelectionVersionClass::Unreadable),
        DISCOVERY_VERSION_V2_40 => Some(SelectionVersionClass::V2_40),
        DISCOVERY_VERSION_V3_0 => Some(SelectionVersionClass::V3_0),
        DISCOVERY_VERSION_V3_1 => Some(SelectionVersionClass::V3_1),
        DISCOVERY_VERSION_V3_2 => Some(SelectionVersionClass::V3_2),
        DISCOVERY_VERSION_OTHER => Some(SelectionVersionClass::Other),
        _ => None,
    }
}

pub(super) fn inventory_version_class(version: (u8, u8)) -> SelectionVersionClass {
    match version {
        (2, 40) => SelectionVersionClass::V2_40,
        (3, 0) => SelectionVersionClass::V3_0,
        (3, 1) => SelectionVersionClass::V3_1,
        (3, 2) => SelectionVersionClass::V3_2,
        _ => SelectionVersionClass::Other,
    }
}

pub(super) fn private_selection_name(
    interface: &ScannedInterface,
    view: ProcessViewId,
) -> PrivateSelectionName {
    match interface.name_class {
        "exact_standard" => PrivateSelectionName::ExactStandard,
        "other" => interface.name_private.clone().map_or_else(
            || PrivateSelectionName::OtherUnmergeable(view, interface.index),
            PrivateSelectionName::Other,
        ),
        "null" => PrivateSelectionName::Null,
        _ => PrivateSelectionName::Unreadable(view, interface.index),
    }
}

pub(super) fn readable_name(class: SelectionNameClass) -> bool {
    !matches!(
        class,
        SelectionNameClass::Null | SelectionNameClass::Unreadable
    )
}

pub(super) fn readable_version(class: SelectionVersionClass) -> bool {
    !matches!(
        class,
        SelectionVersionClass::Null | SelectionVersionClass::Unreadable
    )
}

pub(super) fn insert_selection_loss_for(history: &mut CaptureHistory, subject: &str, reason: &str) {
    let skipped = Skipped {
        subject: subject.into(),
        reason: reason.into(),
    };
    history
        .losses
        .entry((skipped.subject.clone(), skipped.reason.clone()))
        .or_insert(skipped);
}

pub(super) fn stable_selection_mapping(
    before: Option<&MapEntry>,
    after: Option<&MapEntry>,
) -> bool {
    before == after
}

/// Bracket one returned table address with two complete map snapshots. The
/// callbacks are deliberately tiny so tests can prove the ordering without a
/// racy live remap: the output is read from snapshot A, then snapshot B closes
/// the attempt, and only then are generation and pin stability consulted.
pub(super) fn selection_mapping_bracket(
    table_ptr: u64,
    mut read_maps: impl FnMut() -> Result<Vec<MapEntry>, ()>,
    mut view_same: impl FnMut() -> bool,
    mut pin_same: impl FnMut() -> bool,
) -> Result<(Option<MapEntry>, Resolved), ()> {
    let maps_a = read_maps()?;
    let index_a = MapIndex::new(&maps_a).map_err(|_| ())?;
    let mapping_a = index_a.containing(table_ptr).cloned();
    let resolved_a = index_a.resolve(table_ptr);
    let maps_b = read_maps()?;
    let index_b = MapIndex::new(&maps_b).map_err(|_| ())?;
    let mapping_same = stable_selection_mapping(mapping_a.as_ref(), index_b.containing(table_ptr));
    let view_same = view_same();
    let pin_same = pin_same();
    if !mapping_same || !view_same || !pin_same {
        return Err(());
    }
    Ok((mapping_a, resolved_a))
}

pub(super) fn canonical_selection_targets(
    entries: impl IntoIterator<Item = (SelectionClaimKey, SelectionClaim)>,
) -> Vec<plan::SelectionTableTarget> {
    let mut targets = BTreeMap::<(PinnedObjectId, u64, &'static str), String>::new();
    for (key, claim) in entries {
        let target = claim.target;
        let target_key = (target.object, target.file_offset, key.name);
        targets
            .entry(target_key)
            .and_modify(|path| {
                if claim.object_path < *path {
                    *path = claim.object_path.clone();
                }
            })
            .or_insert(claim.object_path);
    }
    targets
        .into_iter()
        .map(|((object, file_offset, name), object_path)| {
            plan::SelectionTableTarget::provider_local(object, object_path, file_offset, name)
        })
        .collect()
}

pub(super) fn prune_selection_inventory(
    history: &mut CaptureHistory,
    live_views: &BTreeSet<ProcessViewId>,
) {
    history
        .selection_inventory
        .retain(|table, _| live_views.contains(&table.view));
}

pub(super) fn record_selection_in(
    history: &mut CaptureHistory,
    mut tuple: LiveSelectionTuple,
    matches_truncated: bool,
) -> bool {
    let was_truncated = history.selection_truncated;
    let existing = history.selections.iter_mut().find(|known| {
        known.module == tuple.module
            && known.request == tuple.request
            && known.rv == tuple.rv
            && known.result == tuple.result
            && known.inventory_matches == tuple.inventory_matches
            && known.authority == tuple.authority
    });
    if let Some(existing) = existing {
        existing.count = existing.count.saturating_add(1);
    } else if history.selections.len() < MAX_LIVE_SELECTION_TUPLES {
        tuple.count = 1;
        history.selections.push(tuple);
    } else {
        history.selection_truncated = true;
    }
    history.selection_truncated |= matches_truncated;
    if history.selection_truncated && !was_truncated {
        insert_selection_loss(history, "the bounded selection evidence was truncated");
    }
    !was_truncated && history.selection_truncated
}

/// One active slot whose owners vanished before stable-ID binding: the
/// provider exited between the scan and the bind, so its module is gone
/// from the candidate while the slot is still active. `dropped` slots had
/// no surviving owner and were deactivated; pruned slots kept their
/// surviving owners. Retired history never reports here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SlotBindingLoss {
    pub(super) slot: u32,
    pub(super) dropped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectionCoverageVerdict {
    Observed,
    ObservedUncovered,
    AbsentCovered,
    AbsentUncovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SelectionBindingFact {
    pub(super) id: u64,
    pub(super) context: LoaderContextId,
    pub(super) view: ProcessViewId,
    pub(super) object: PinnedObjectId,
    pub(super) file_offset: u64,
    pub(super) hook_id: u32,
    pub(super) abi: HookAbi,
    pub(super) attached: bool,
    pub(super) retired: bool,
    pub(super) provider: plan::ModuleId,
    pub(super) observed: bool,
    pub(super) coverage: SelectionCoverageState,
}

/// One cached pid classification (§8.2): the `/proc/<pid>` directory
/// identity the class was read under, and whether the pid is a user
/// process. The identity is the (inode, mtime) pair from a single
/// `metadata()` call: procfs destroys and recreates the directory on
/// reuse, so a reused pid always gets a fresh inode, while the mtime
/// alone cannot confirm the generation — it is coarse (tick
/// granularity) and set when the inode is created on lookup, not at
/// fork, so two generations can share one. No start time either:
/// stat field 22 has 10 ms (jiffy) resolution, so a same-jiffy reuse
/// carries the same start time — the pair plus always-fresh
/// classification on a miss is the whole guard.
#[derive(Debug, Clone)]
pub(super) struct PidClassCacheEntry {
    pub(super) dir_ino: u64,
    pub(super) dir_mtime: std::time::SystemTime,
    pub(super) is_user: bool,
}

/// Why one bounded exact-address validation failed. The selection path
/// collapses these to its historical unit loss; heap-wrapper lowering
/// publishes each as a distinct live loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExactReadRefusal {
    /// No readable mapping contains the table address.
    Unreadable,
    /// The bytes at the address are not a function table.
    Undecodable,
    /// The mappings moved, or the generation changed, under the read.
    Unstable,
    /// A decode budget ceiling stopped the validation.
    Budget,
}

/// The shared file-backed lowering behind export records and supported
/// `C_GetInterface` results (Package F): a selection record carries no
/// symbol ID — the transport binds it to a capture-local hook instead —
/// so its caller passes that hook as `gi_hook`. Selection results lower
/// exactly like list elements, except their interface stays unlinked: a
/// selection result has no list position, so none may widen into linkage.
pub(super) fn lower_publication_record(
    view: &ProcessView,
    maps: &MapIndex<'_>,
    hooks: &HookRegistry,
    record: &DiscoveryRecord,
    budget: &mut CaptureWorkBudget,
    gi_hook: Option<(&str, HookAbi)>,
) -> Result<Option<(ScannedModule, bool)>, String> {
    if !valid_discovery_record(record) {
        return Err("malformed discovery record reached export lowering".into());
    }
    let Some(expected_abi) = export_abi(record.kind) else {
        return Err("non-export discovery record reached export lowering".into());
    };
    let (_hook_name, abi) = match record.kind {
        DISCOVERY_KIND_INTERFACE_RETURN => {
            gi_hook.ok_or("selection record reached export lowering without its bound hook")?
        }
        _ => {
            if gi_hook.is_some() {
                return Err("export record reached export lowering with a selection hook".into());
            }
            let Some(resolved) = hooks.by_id(record.symbol_id) else {
                return Err("export record names an unknown private hook ID".into());
            };
            resolved
        }
    };
    if abi != expected_abi {
        return Err("export record kind disagrees with its private hook ABI".into());
    }
    if !matches!(maps.resolve(record.table_ptr), Resolved::File { permissions, inode, path: MappedPath::Usable(_), .. } if inode != 0 && permissions[0] == b'r')
    {
        return Ok(None);
    }
    match lower_heap_publication_record(view, maps, hooks, record, &[], budget, gi_hook)? {
        HeapLowerOutcome::Admitted(mut module, header_available) => {
            if record.kind == DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
                && record.name_class == DISCOVERY_NAME_EXACT_STANDARD
                && record.usable_n > 0
            {
                module.interfaces[0].table = Some(0);
            }
            Ok(Some((module, header_available)))
        }
        HeapLowerOutcome::Refused(_) | HeapLowerOutcome::Unowned(..) => Ok(None),
    }
}

pub(super) fn publication_module(
    view: &ProcessView,
    record: &DiscoveryRecord,
    hook_name: &str,
    key: ObjectKey,
    path: String,
    mut table: ScannedTable,
) -> ScannedModule {
    // The return is an observation fact even when an opaque interface does
    // not prove a standard ordinal layout. Naming is scored separately.
    table.live_return = true;
    table.manifest_supported = false;
    let interfaces = match record.kind {
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN | DISCOVERY_KIND_INTERFACE_RETURN => {
            vec![ScannedInterface {
                index: if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
                    0
                } else {
                    usize::from(record.interface_index)
                },
                name_class: name_class(record.name_class),
                name_lossy: None,
                name_private: None,
                flags: record.interface_flags,
                // Opaque source context limits naming without conferring
                // standard linkage or a selection enumeration position.
                table: (record.name_class != DISCOVERY_NAME_EXACT_STANDARD).then_some(0),
            }]
        }
        _ => Vec::new(),
    };
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path,
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![hook_name.to_string()],
        tables: vec![table],
        interfaces,
    }
}

pub(super) fn little_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes(bytes.try_into().expect("a two-byte ELF field"))
}

pub(super) fn commit_cleaned_candidate_identity(
    candidate: &mut LiveCandidate,
    pinned: PinnedObjects,
    modules: Vec<ReconciledModule>,
    stale_views: &BTreeSet<ProcessViewId>,
) {
    candidate.pinned = pinned;
    candidate.modules = modules;
    // No release_view_id here: candidate.views is scratch; the live views stay retained by the engine.
    candidate.views.retain(|view| !stale_views.contains(view));
    let module_objects: BTreeSet<_> = candidate
        .plan
        .modules
        .iter()
        .map(|module| module.object)
        .collect();
    candidate.corroboration.retain(|(objects, _)| {
        !objects.is_empty()
            && objects.iter().all(|object| {
                module_objects.contains(object) && candidate.pinned.summary(*object).is_some()
            })
    });
    candidate.manifest_fallbacks.retain(|fallback| {
        candidate.pinned.summary(fallback.replacement).is_some()
            && fallback_proof_in_plan(&fallback.proof, &candidate.plan)
    });
}
