//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/views.rs

use super::*;

impl Engine {
    /// Applies the queued conservative retirements and rejections. That
    /// candidate only removes, so it runs with its own additions closed: a
    /// property of the candidate, not of the tick. A replay that commits
    /// cleanly leaves the caller's additions as they were. Closing the tick
    /// for it stranded every newcomer the same tick admitted, published
    /// without links, whenever an ordinary process ended (U-07). A replay
    /// that does not commit cleanly still closes the tick: one that cannot be
    /// rebuilt or applied, one that is refused or retired, and one whose
    /// failed detach leaves ownership uncertain. Either way its batch never
    /// confirms pause completeness: the caller fails the closure.
    /// Marks listing pids no view admits yet, so the conservative
    /// carry gate sees successors spawned since the last admission
    /// window (getter-debt passes replay before the window marks).
    /// Cgroup scope only (matching the gate), with the admission
    /// window's own newcomer filter: admitted pids, held-back pids, and
    /// pids with no possible arrival (zombies of tracked generations,
    /// unreadable tracked pids) are never re-marked. One listing read per
    /// replay; listing failures simply mark nothing (the gate then reads
    /// last tick's marks). The walk's completeness is stashed beside the
    /// marks for the replay's own retirement proof: a partial walk keeps
    /// every carrier, and its skips file here as the named gap (the
    /// replay builds no tick `skipped` vec to carry them).
    pub(in crate::discovery::engine) fn freshen_newcomer_marks(&mut self) {
        if self.module_only_active() {
            // Module-only never walks the scope for newcomer marks.
            return;
        }
        if !matches!(self.inputs.scope(), Scope::Cgroup { .. }) {
            return;
        }
        let admitted: BTreeSet<u32> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::pid)
            .collect();
        let (pids, skipped) = scope_pids(self.inputs.scope());
        self.carried.note_scope_walk(skipped.is_empty());
        for skip in &skipped {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let now = crate::attach::monotonic_ns();
        for pid in pids {
            if admitted.contains(&pid) {
                continue;
            }
            if self.held_back_waiting(pid) {
                continue;
            }
            if !newcomer_arrival_possible(
                self.inputs.proc_root(),
                pid,
                self.cgroup.admitted_pid_counts(),
            ) {
                continue;
            }
            self.mark_newcomer_arrival(pid, now);
        }
    }

    /// Restore a handles-deferred record plus the unprocessed rest at
    /// the head of the pending FIFO in their original order, with its
    /// one counted wait gap. The restore moves, never duplicates: the
    /// next record pass dispatches the record first.
    pub(in crate::discovery::engine) fn restore_handles_deferred(
        &mut self,
        queued: QueuedDiscoveryRecord,
        rest: Vec<QueuedDiscoveryRecord>,
    ) {
        let mut front = vec![queued];
        front.extend(rest);
        self.prepend_pending_records(front);
        self.file_handles_wait_gap();
    }

    /// Whether the report has these rows already. The kernel is asked again and
    /// again about files it gives no answer for; that alone is no new plan.
    fn all_are_told(&self, rows: &[Skipped]) -> bool {
        let told = &self.publish.scan_counters().object_skips;
        rows.iter().all(|row| told.contains(row))
    }

    /// Builds the candidate for a tick that changed nothing: no removals,
    /// rescans, admissions or declined views. The caller holds only while
    /// committed state is rebuild-stable — the last commit installed a built
    /// candidate, so rebinding the retained modules reproduces it — and the
    /// candidate carries that committed plan, modules, pins and evidence
    /// with an empty delta. The merge's real side effects run exactly as the
    /// full path runs them: skip recording, overlay invalidation, stable
    /// module-id allocation, pre-arm watches, manifest lowering and skip
    /// publication into the plan. Selection, corroboration and fallback
    /// evidence is already committed, so there is nothing to re-derive. The
    /// loader plan cache is cleared exactly as the full path clears it;
    /// the commit reseeds it when a proved transaction warrants it.
    pub(in crate::discovery::engine) fn inventory_candidate_unchanged(
        &mut self,
        candidate_pins: PinnedObjects,
        skipped: Vec<Skipped>,
    ) -> Result<LiveCandidate> {
        self.retire
            .note_rejected(candidate_pins.newly_rejected_keys(self.publish.pinned()));
        self.note_rewritten_files(&candidate_pins, &[]);
        self.publish.forget_loader_plan();
        self.note_object_skips(skipped);
        let prearm_pieces = resolve_prearm_pieces(self.inputs.prearm_input(), &candidate_pins);
        let declared =
            plan::operator_target_keys(self.inputs.manifests(), &prearm_pieces, &candidate_pins);
        self.prearm_watch
            .create_watches(&self.publish.plan().modules, &declared, &candidate_pins);
        let mut lowered = self.publish.plan().clone();
        let (manifest_selection_admissions, selection_refusals) = lower_manifest_selection_tables(
            &mut lowered,
            self.publish.plan(),
            self.inputs.manifests(),
            self.inputs.manifest_ordinals(),
            &candidate_pins,
        );
        for reason in selection_refusals {
            self.mark_partial("offline interface selection", &reason);
        }
        let mut plan = self.publish.plan().clone();
        let binding_losses = self.publish.number_committed_modules(
            &mut plan,
            self.inputs.manifests(),
            &candidate_pins,
        )?;
        for loss in &binding_losses {
            let skip = slot_binding_loss_skip(loss);
            self.mark_partial(&skip.subject, &skip.reason);
        }
        self.publish.fold_skips_into(&mut plan);
        let manifest_inventory_slots = plan
            .slots
            .iter()
            .map(|slot| {
                (
                    plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    },
                    slot.clone(),
                )
            })
            .collect();
        // Same process-generation predicate as the full builder: the
        // reserved owners name no generation and must never enter
        // currency, or preflight reports a stable reserved row as a
        // lost process generation and refuses checked-clean admissions.
        let views = self
            .publish
            .modules()
            .iter()
            .map(|module| module.scanned.view)
            .filter(|view| Self::is_process_generation_view(*view))
            .collect();
        Ok(LiveCandidate {
            pinned: candidate_pins,
            modules: self.publish.modules().to_vec(),
            plan,
            delta: plan::AttachDelta {
                new: Vec::new(),
                replace: Vec::new(),
                retire: Vec::new(),
            },
            views,
            corroboration: self.publish.scan_counters().corroboration.clone(),
            manifest_fallbacks: self.publish.scan_counters().manifest_fallbacks.clone(),
            selection_claims: self.selection.claims().clone(),
            selection_tables: self.selection.tables().clone(),
            selection_admission: None,
            manifest_selection_admissions,
            manifest_inventory_slots,
            loader_plan_proof: None,
            exec_preservations: Vec::new(),
            exec_completions: Vec::new(),
            asked_getters: BTreeSet::new(),
            // The gate holds only while committed state is rebuild output,
            // so committing this candidate preserves stability.
            built_by_full_rebuild: true,
            left_out: false,
            // Rows are cloned unchanged: the commit skips the named/held
            // rebuild (see the field doc).
            modules_unchanged: true,
        })
    }

    /// Retired IDs the free list cannot hand out: a numeric ID whose
    /// previous generation still has a committed row stays held. Carried
    /// rows no longer name numeric IDs (they ride under the reserved
    /// carrier), so this is normally zero; the scheduler still deducts
    /// it so any residual holder cannot blind admission. Maintained at
    /// the commit/release boundary; reads O(1) here.
    pub(in crate::discovery::engine) fn held_view_id_count(&self) -> usize {
        self.view_table.held()
    }

    /// Puts the pins of a new scan in the place of the old ones of a view, in
    /// a candidate. Loader hooks that stay keep the pin and the claim of their
    /// loader: a scan for providers does not bring them.
    fn replace_scanned_pins(
        &self,
        candidate: &mut PinnedObjects,
        view: ProcessViewId,
        scanned: PinnedObjects,
        preserve: &[PinnedObjectId],
    ) -> Vec<Skipped> {
        let hooks = match self.hooks_outlive_the_scan(view) {
            true => self.loader_registry.ids_for_view(view),
            false => Vec::new(),
        };
        let contexts = hooks
            .into_iter()
            .filter_map(|id| self.loader_registry.context(id));
        let loaders: Vec<_> = contexts.map(|context| context.spec.loader).collect();
        let preserve = [preserve, &loaders].concat();
        candidate.replace_view_pins_with_claims_for(view, scanned, &preserve, &loaders)
    }

    pub(in crate::discovery::engine) fn inventory_candidate(
        &mut self,
        removed: &BTreeSet<ProcessViewId>,
        refreshed: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
        new_views: &[(ProcessView, Vec<ScannedModule>, PinnedObjects)],
        mut skipped: Vec<Skipped>,
        declined: &BTreeSet<ProcessViewId>,
    ) -> Result<LiveCandidate> {
        #[cfg(test)]
        {
            self.apply_knobs.inventory_candidate_calls_for_test += 1;
            if self.apply_knobs.fail_inventory_candidate_call_for_test
                == Some(self.apply_knobs.inventory_candidate_calls_for_test)
            {
                bail!("test-forced candidate failure");
            }
            if let Some(poison) = self.apply_knobs.fail_candidate_with_pid_for_test {
                let poisoned = refreshed.iter().any(|(view, _, _)| {
                    self.view_table
                        .view(*view)
                        .is_some_and(|candidate| candidate.pid() == poison)
                }) || new_views.iter().any(|(view, _, _)| view.pid() == poison);
                if poisoned {
                    bail!("test-forced poisoned candidate failure");
                }
            }
        }
        #[cfg(not(test))]
        let fast_path_disabled = self.newcomer.full_candidate_forced();
        #[cfg(test)]
        let fast_path_disabled =
            self.newcomer.full_candidate_forced() || self.empty_tick_fast_path_disabled();
        if removed.is_empty()
            && refreshed.is_empty()
            && new_views.is_empty()
            && declined.is_empty()
            && self.publish.rebuild_is_stable()
            && !fast_path_disabled
            && !self.carried_rows_would_drop()
        {
            let mut candidate_pins = self.publish.pinned().clone();
            let (folds, lost) = fold_same_kernel_files(&mut candidate_pins);
            if folds == 0 && self.all_are_told(&lost) {
                return self.inventory_candidate_unchanged(candidate_pins, skipped);
            }
            // A fold would change the pins: fall through to the full path,
            // which canonicalizes identically.
        }
        // Empty churn: removals, refreshes and admissions that carry no
        // modules (old or new) cannot change the plan, so the tick reuses
        // the committed candidate instead of running the full O(retained)
        // rebuild (hundreds of ms on system scope that starve the EVENTS
        // drain). Pins still move exactly as the full path moves them
        // (remove/replace/absorb on a clone); only the module merge, bind,
        // plan and projection work is skipped. Declined views still rebuild.
        // Pin skips stay local until the path commits, so a fold fallthrough
        // never absorbs twice. Pin-side identity consequences (rejections,
        // claim scrubs) defer at most one tick: any real pin move fails
        // pins_match_for_stability, so committing this candidate clears
        // plan_rebuild_stable and the next tick takes the full path from
        // the committed moved pins.
        //
        // Generational carry: pins for still-attached objects survive view
        // churn on both paths below. In scopes with churn and admission gaps
        // (run/cgroup/system), unscanned successors may still map the file,
        // so dropping on view exit alone retires live attachments with no
        // removal decision and no gap. Pid scope keeps plain removal so an
        // exited target retires (U-14).
        //
        // Proof-proportionate: removed views simply vanished (exit
        // unproven), so their pins carry freely; refreshed views were
        // rescanned live. Pins without modules are inert (bind needs raw
        // modules), so refreshed pins carry in cgroup scope (a closed
        // membership: turnover, not ambient churn) or while unadmitted
        // newcomers wait anywhere. Rescanned-empty modules ride only in
        // owned runs (member turnover is expected by design there, and
        // newcomer marks race the spawn they would gate on); everywhere
        // else the rescan authoritatively dropped them. The loader
        // ownership gate reads claims (dropped either way) and closes as
        // before.
        let carry_objects: BTreeSet<PinnedObjectId> = if self.admits_generations() {
            self.publish
                .plan()
                .slots
                .iter()
                .filter(|slot| self.publish.plan().is_active(slot.index))
                .map(|slot| slot.object)
                .collect()
        } else {
            BTreeSet::new()
        };
        let preserve_refreshed: Vec<PinnedObjectId> = if matches!(
            self.inputs.scope(),
            Scope::Cgroup { .. }
        ) || !self.newcomer.no_arrivals()
        {
            carry_objects.iter().copied().collect()
        } else {
            Vec::new()
        };
        let preserve_modules_refreshed = self.owned_run.child_pid().is_some();
        if declined.is_empty()
            && self.publish.rebuild_is_stable()
            && !fast_path_disabled
            && removed.iter().all(|view| {
                !self
                    .publish
                    .modules()
                    .iter()
                    .any(|module| module.scanned.view == *view)
            })
            && refreshed.iter().all(|(view, modules, _)| {
                modules.is_empty()
                    && !self
                        .publish
                        .modules()
                        .iter()
                        .any(|module| module.scanned.view == *view)
            })
            && new_views.iter().all(|(_, modules, _)| modules.is_empty())
            && !self.carried_rows_would_drop()
        {
            let mut candidate_pins = self.publish.pinned().clone();
            for view in removed {
                self.retire_view_or_keep_with_gap(&mut candidate_pins, *view, &carry_objects);
            }
            let mut pin_skipped = Vec::new();
            for (view, _, pins) in refreshed {
                pin_skipped.extend(self.replace_scanned_pins(
                    &mut candidate_pins,
                    *view,
                    pins.clone(),
                    &preserve_refreshed,
                ));
            }
            self.leave_refused_copies_unknown();
            for (_, _, pins) in new_views {
                pin_skipped.extend(candidate_pins.absorb(pins.clone()));
            }
            self.note_users_of_refused_copies(new_views.iter().map(|(view, _, _)| view));
            let (folds, lost) = fold_same_kernel_files(&mut candidate_pins);
            if folds == 0 && self.all_are_told(&lost) {
                skipped.extend(pin_skipped);
                // The fast path skips the rebuild, so a candidate that
                // moved pins or dropped claims must not re-establish
                // rebuild stability; a pin- and ownership-identical
                // candidate changes nothing and the tick stays stable
                // tick-for-tick with a full rebuild.
                let pins_moved =
                    !Self::pins_match_for_stability(&candidate_pins, self.publish.pinned())
                        || !candidate_pins.ownership_matches(self.publish.pinned());
                let mut candidate = self.inventory_candidate_unchanged(candidate_pins, skipped)?;
                candidate.built_by_full_rebuild = !pins_moved;
                candidate
                    .views
                    .extend(new_views.iter().map(|(view, _, _)| view.id()));
                return Ok(candidate);
            }
            // A fold would change the pins: fall through to the full path.
        }
        #[cfg(test)]
        if self.apply_knobs.fail_full_candidate_rebuild_for_test {
            bail!("test-forced full rebuild failure");
        }
        let assemble_start = crate::attach::monotonic_ns();
        let refreshed_ids: BTreeSet<_> = refreshed.iter().map(|(view, _, _)| *view).collect();
        // `carry_objects` is hoisted above the fast path: both paths carry
        // pins for still-attached objects; the full path additionally carries
        // removed views' modules below.
        let mut candidate_pins = self.publish.pinned().clone();
        for view in removed {
            self.retire_view_or_keep_with_gap(&mut candidate_pins, *view, &carry_objects);
        }
        let mut raw_modules: Vec<_> = self
            .publish
            .modules()
            .iter()
            .filter(|module| {
                !removed.contains(&module.scanned.view)
                    && !refreshed_ids.contains(&module.scanned.view)
                    || (removed.contains(&module.scanned.view)
                        && carry_objects.contains(&module.object))
                    // A rescanned-empty view's modules ride only in owned
                    // runs (see `preserve_modules_refreshed` above):
                    // elsewhere the rescan authoritatively dropped them.
                    || (preserve_modules_refreshed
                        && refreshed_ids.contains(&module.scanned.view)
                        && carry_objects.contains(&module.object))
            })
            .map(|module| module.scanned.clone())
            .collect();
        for (view, modules, pins) in refreshed {
            skipped.extend(self.replace_scanned_pins(
                &mut candidate_pins,
                *view,
                pins.clone(),
                &preserve_refreshed,
            ));
            for module in modules {
                self.merge_tables_marked(&mut raw_modules, module.clone());
            }
        }
        self.leave_refused_copies_unknown();
        for (_, modules, pins) in new_views {
            skipped.extend(candidate_pins.absorb(pins.clone()));
            for module in modules {
                self.merge_tables_marked(&mut raw_modules, module.clone());
            }
        }
        self.note_users_of_refused_copies(new_views.iter().map(|(view, _, _)| view));
        // Reserved-owner carry: removed views' surviving rows are re-owned
        // by the carrier and merged by file, so the numeric IDs recycle at
        // once; riding carriers drop when redundant or proven unmapped.
        let live_past_tick: BTreeSet<ProcessViewId> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .filter(|id| !removed.contains(id))
            .chain(new_views.iter().map(|(view, _, _)| view.id()))
            .collect();
        let absence_proven = self.prove_carried_absence();
        let pre_carriers: BTreeSet<PinnedObjectId> = raw_modules
            .iter()
            .filter(|module| module.view == Self::CARRIED_VIEW_ID)
            .filter_map(|module| candidate_pins.id_for_scanned(module, module.key, &module.path))
            .collect();
        let overflow = normalize_carried_modules(
            &mut raw_modules,
            &candidate_pins,
            removed,
            &live_past_tick,
            absence_proven,
        );
        self.absorb_merge_overflow(overflow);
        self.stage_timings.span(
            crate::timing::StageKind::Merge,
            "inventory_assemble",
            assemble_start,
            crate::attach::monotonic_ns(),
        );
        // Carried views are exited: their modules ride for the still-attached
        // objects, but the views themselves must not enter currency, stale or
        // admission checks (like declined views below, which are retained but
        // never required). Claim authority comes from the choke (spec §3):
        // this tick retires `removed` and admits `new_views`, and every
        // other non-live ridden view — newly retired or previously
        // carried — is denied whether or not a live co-owner claims its
        // pins. Currency keeps the original newly-retired filter below.
        let carried: BTreeSet<ProcessViewId> = self
            .publish
            .modules()
            .iter()
            .filter(|module| {
                removed.contains(&module.scanned.view) && carry_objects.contains(&module.object)
            })
            .map(|module| module.scanned.view)
            .collect();
        let admitted: BTreeSet<ProcessViewId> =
            new_views.iter().map(|(view, _, _)| view.id()).collect();
        // The pre-normalize carrier set rides into the rebuild so
        // the post-bind prune retires normalize losses together
        // with rejection and binding losses, through one path.
        let mut candidate = self.live_candidate_with_events(
            candidate_pins,
            raw_modules,
            skipped,
            declined,
            &admitted,
            removed,
            Some(&pre_carriers),
        )?;
        // Count-only seeds a closed apply blocked return only from the debt.
        self.replay_owed_seeds_into_candidate(&mut candidate);
        #[cfg(test)]
        if let Some(poison) = self.apply_knobs.fail_candidate_with_pid_after_bind_for_test
            && new_views.iter().any(|(view, _, _)| view.pid() == poison)
        {
            bail!("test-forced post-bind candidate failure");
        }
        candidate.views.retain(|view| !carried.contains(view));
        candidate
            .views
            .extend(new_views.iter().map(|(view, _, _)| view.id()));
        Ok(candidate)
    }

    pub(in crate::discovery::engine) fn inventory_candidate_admission(
        &self,
        session: &dyn EngineSession,
        candidate: &LiveCandidate,
        removed: &BTreeSet<ProcessViewId>,
        new_views: &[(ProcessView, Vec<ScannedModule>, PinnedObjects)],
        declined: &BTreeSet<ProcessViewId>,
    ) -> CandidateAdmission {
        let targets: Vec<_> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        // Declined views are retained but known-stale: the preflight must
        // not judge them as newly stale generations, or every deferral
        // tick would trip the stale preflight below for certain. The
        // candidate still carries their pins; only the currency check
        // skips them.
        let mut required_views = candidate.views.clone();
        required_views.retain(|view| !declined.contains(view));
        required_views.extend(
            self.view_table
                .views()
                .iter()
                .filter(|view| !removed.contains(&view.id()) && !declined.contains(&view.id()))
                .map(ProcessView::id),
        );
        required_views.extend(new_views.iter().map(|(view, _, _)| view.id()));
        let extra_views: Vec<_> = new_views.iter().map(|(view, _, _)| view).collect();
        candidate_admission(
            self.view_table.views(),
            &extra_views,
            &required_views,
            &self.loader_registry,
            &candidate.pinned,
            self.publish.pinned(),
            session
                .preflight_targets(&targets, &candidate.pinned)
                .is_ok(),
        )
    }
}
