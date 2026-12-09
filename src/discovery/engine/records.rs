//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    pub fn capture_facts(&self) -> render::CaptureFacts {
        // One accumulator, each source feeding it once (design §9.1).
        let discovery_truncated = self
            .discovery_truncated
            .saturating_add(self.malformed_discovery)
            .saturating_add(self.loader_registry.discovery_truncated())
            .saturating_add(self.loader_registry.context_failures());
        let exit_ended = self.exit_ended_truncations;
        debug_assert!(
            exit_ended <= discovery_truncated,
            "exit-only stays a subset of the truncation total"
        );
        debug_assert_eq!(
            self.exit_ended_by_route.iter().sum::<u64>(),
            exit_ended,
            "the per-route exit-only buckets sum to the total"
        );
        // 6.14 Option A: stamp the exit-mapping carrier from live
        // engine state on every read, so the projection is always
        // current without depending on projection timing.
        let mut discovery = self.discovery.clone();
        // A process held for its failed memory re-scan and never proven
        // exited (or a record the full ledger refused) keeps the
        // capture-wide latch, judged at every read: it clears once the
        // view's retirement proves the exit.
        if self.budget.exit_rescans().latches() {
            discovery
                .scan_unavailable
                .get_or_insert_with(|| "gone".to_string());
        }
        discovery.gap_exit_mappings = self.gap_exit_mappings();
        // The host-sized ceiling rides every read the same way: present
        // only when the budget trimmed the compiled ceiling, absent
        // otherwise, and never wiped by a live re-projection.
        discovery.slot_sizing = self.slot_sizing.filter(|sizing| sizing.downsized());
        // View-collapse fix1: the initial deep-scan selection snapshot
        // rides every read the same way, so a live re-projection never
        // wipes the counted gap.
        discovery.deep_scan_selection = self.deep_scan_selection;
        // Coverage-retire windows ride every read the same way: each
        // record appends the windows of its own module id. Open windows
        // read open-ended at now (an unreadable clock omits them rather
        // than fabricating an end); the stored windows stay untouched so
        // repeated reads project identically. A module with a retire
        // window also publishes how many later retires folded into its
        // last window past the cap (0 when none did), so the cap never
        // hides a retire.
        if !self.coverage_retire.is_empty() {
            let now = crate::attach::monotonic_ns();
            for record in discovery.modules.iter_mut() {
                let windows = self.coverage_retire.windows_for(record.id);
                if !windows.is_empty() {
                    record.coverage_retired_folded =
                        Some(self.coverage_retire.folded_for(record.id));
                }
                let mut extra: Vec<render::UnobservedWindow> = windows
                    .iter()
                    .filter_map(|window| {
                        let end_ns = match (window.end_ns, now) {
                            (Some(end), _) => end,
                            (None, Some(now)) => now,
                            (None, None) => return None,
                        };
                        Some(render::UnobservedWindow {
                            start_ns: window.start_ns,
                            end_ns,
                            reason: render::UnobservedReason::CoverageRetired,
                        })
                    })
                    .collect();
                if !extra.is_empty() {
                    record
                        .unobserved_windows
                        .get_or_insert_with(Vec::new)
                        .append(&mut extra);
                }
            }
        }
        render::CaptureFacts {
            discovery,
            table_entries: self.plan.entries_seen,
            slots: self.plan.slots.len(),
            // U-14: mirrors how `slots` reads the plan, but counts only what
            // `plan.is_active` still has attached right now.
            active_slots: self.plan.active_slot_count(),
            attach_gap_ms: if self.physical_gap.open
                || self.physical_gap.unknown
                || self.timings.invalidated
            {
                None
            } else {
                self.timings
                    .max_gap_ms()
                    .into_iter()
                    .chain(self.physical_gap.max_gap_ns.map(|ns| ns / 1_000_000))
                    .max()
            },
            loader_discovery: self.loader_discovery(),
            discovery_ring_loss: self.counter_snapshot.ring_loss,
            discovery_state_failures: self.counter_snapshot.export_state_failures,
            discovery_read_failures: self.counter_snapshot.export_bounded_read_failures,
            ring_readings: self.stashed_ring_readings(),
            task_uprobe_link_losses: self.task_uprobe_link_losses,
            discovery_truncated,
            // The exit-ended subset of the truncation total above: K0
            // subtracts it from the total.
            exit_ended_truncations: exit_ended,
            exit_ended_by_route: self.exit_ended_by_route,
        }
    }

    pub(crate) fn account_unvalidated_discovery(&mut self, count: u64) {
        if count == 0 {
            return;
        }
        self.owned_initial_exec = None;
        self.discovery_truncated = self.discovery_truncated.saturating_add(count);
        self.invalidate_silent_selection_coverage();
        self.invalidate_causal_timing();
    }

    /// Applies one multi-group rebuild report with the existing conservative
    /// rules: recompleted survivors record fresh completions through the
    /// same records fresh attach uses, failed survivors deactivate and
    /// record failures exactly like failed fresh targets, and every rebuilt
    /// group counts a published gap window. Detach proves no callback
    /// quiescence and the task+slot pairing key carries no attachment
    /// generation, so every rebuild also publishes pairing uncertainty for
    /// calls in flight across the window; the next call on the task+slot
    /// pairs fresh once the stale start is consumed. A report member the
    /// plan cannot resolve is never applied silently.
    pub(super) fn apply_group_rebuild(
        &mut self,
        plan: &mut plan::AttachPlan,
        owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
        report: DetachOutcome,
        outcome: &mut ApplyOutcome,
    ) {
        let DetachOutcome {
            recompleted,
            rebuild_failures,
            rebuilt_groups,
            pending: _,
        } = report;
        if rebuilt_groups == 0 && recompleted.is_empty() && rebuild_failures.is_empty() {
            return;
        }
        for index in recompleted
            .iter()
            .map(|(index, _)| index)
            .chain(rebuild_failures.iter().map(|(index, _)| index))
        {
            if !plan.slots.iter().any(|slot| slot.index == *index) {
                self.mark_partial(
                    "multi group rebuild",
                    "a rebuilt slot has no plan entry; its reactivation is unrecorded",
                );
            }
        }
        outcome.record_completions(&plan.slots, owners, recompleted);
        for (index, _) in &rebuild_failures {
            if let Some(slot) = plan.slots.iter().find(|slot| slot.index == *index).cloned() {
                outcome
                    .static_failures
                    .extend(slot_timing_keys(&slot, owners));
                plan.deactivate(*index);
            }
        }
        self.multi_rebuild_gaps = self.multi_rebuild_gaps.saturating_add(rebuilt_groups);
        if !rebuild_failures.is_empty() {
            self.mark_partial(
                "multi group rebuild",
                "rebuilt-group survivors failed to reattach and were deactivated",
            );
        }
        self.mark_partial(
            "multi group rebuild",
            "one or more groups rebuilt; calls in flight across the rebuild window may pair entry and return across attachment generations",
        );
    }

    /// Takes at most `LIVE_DISCOVERY_DRAIN_QUANTUM` items off the private
    /// ring, which refills while it is read. `Ok` means the ring read empty; a
    /// quantum stop is an `IncompleteTerminalDrain` with `backlog` set, so no
    /// route can mistake it for an empty ring, and the terminal routes retain
    /// its exact prefix as an incomplete batch until a later drain reads empty.
    /// Test-only: every production pull goes through `nested_pull_capped`
    /// or a bounded frame/terminal quantum under the shared allowance.
    #[cfg(test)]
    pub(super) fn collect_discovery_records(
        session: &mut dyn EngineSession,
    ) -> Result<(Vec<DiscoveryRecord>, u64)> {
        let mut records = Vec::new();
        let mut malformed = 0u64;
        for _ in 0..LIVE_DISCOVERY_DRAIN_QUANTUM {
            match session.discovery_dequeue() {
                Ok(Some(crate::events::DiscoveryItem::Record(record))) => records.push(record),
                Ok(Some(crate::events::DiscoveryItem::Malformed)) => {
                    malformed = malformed.saturating_add(1);
                }
                Ok(None) => return Ok((records, malformed)),
                // Whatever this drain already took off the ring is gone from
                // the producer, so it travels with the failure as the retained
                // prefix, exactly as the timed terminal collector does.
                Err(error) => {
                    return Err(IncompleteTerminalDrain::new(records, malformed, 0, error).into());
                }
            }
        }
        Err(IncompleteTerminalDrain::backlog(records, malformed).into())
    }

    /// Pulls up to `quantum` items for a capacity-bounded collector
    /// quantum, consuming `budget` only for fresh ring reads. Staged pops
    /// are credit transfers — the FIFO shrinks as the batch grows — and
    /// cost nothing, so a staged backlog never under-admits fresh room.
    /// Stops at the first observed empty read, at the quantum, or at an
    /// exhausted budget with nothing staged to transfer; all three keep
    /// their exact prefix. Only an observed empty read proves the queue
    /// drained: a budget stop is never an empty observation. A real
    /// dequeue failure still carries its retained prefix with it.
    pub(super) fn collect_discovery_records_budgeted(
        session: &mut dyn EngineSession,
        budget: &Cell<usize>,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool)> {
        let mut records = Vec::new();
        let mut malformed = 0u64;
        for _ in 0..quantum {
            if budget.get() == 0 && session.staged_discovery_len() == 0 {
                return Ok((records, malformed, false));
            }
            // A dequeue never grows the FIFO: an unchanged length means
            // the item came off the ring (a fresh acquisition), a shrunk
            // one means it transferred out of the FIFO (already counted).
            let staged_before = session.staged_discovery_len();
            match session.discovery_dequeue() {
                Ok(Some(crate::events::DiscoveryItem::Record(record))) => {
                    if session.staged_discovery_len() == staged_before {
                        budget.set(budget.get().saturating_sub(1));
                    }
                    records.push(record);
                }
                Ok(Some(crate::events::DiscoveryItem::Malformed)) => {
                    if session.staged_discovery_len() == staged_before {
                        budget.set(budget.get().saturating_sub(1));
                    }
                    malformed = malformed.saturating_add(1);
                }
                Ok(None) => return Ok((records, malformed, true)),
                Err(error) => {
                    return Err(IncompleteTerminalDrain::new(records, malformed, 0, error).into());
                }
            }
        }
        Ok((records, malformed, false))
    }

    /// Every dequeue is capture-wide work, charged where the records enter the
    /// Engine. They are already off the ring, so a refused charge never drops
    /// them: the sticky stop it leaves is what the budget's other consumers
    /// refuse on and publish under its own reason.
    pub(super) fn charge_discovery_drain(&mut self, records: usize, malformed: u64) {
        let units = (records as u64).saturating_add(malformed);
        if units != 0 {
            self.budget.charge(units);
        }
        // The drain quantum returns to its caller here, so this is the live
        // collector path's one clock poll per quantum: a batch deadline that
        // expired during the drain stops the capture at this boundary instead
        // of one whole batch later. A refused charge is published exactly once,
        // under whichever ceiling actually stopped it — never mislabelled.
        if self.budget.stopped_now().is_some()
            && let Some(reason) = self.budget.take_scan_stop_reason()
        {
            self.mark_live_loss("live discovery drain", reason);
        }
    }

    pub(super) fn publish_current_capture_facts(&mut self) -> Result<()> {
        // A failed or staged publication cannot keep an earlier planning
        // proof alive. Successful stationary loader finalization may reseed.
        self.loader_plan_cache = None;
        self.record_publication_skips();
        self.merge_and_project_capture_facts()
    }

    /// Merges committed state into the capture history and projects it onto
    /// the plan and discovery evidence. Deferred publication skips this when
    /// its gate proves the merge a no-op; every other path runs it.
    pub(super) fn merge_and_project_capture_facts(&mut self) -> Result<()> {
        let merge_start = crate::attach::monotonic_ns();
        let merged = self.capture_facts.merge_current(
            &self.plan,
            &self.pinned,
            &self.modules,
            &self.manifests,
            &self.manifest_ordinals,
            &self.counters,
            &self.prearm,
            &self.learned_notes,
        );
        self.stage_timings.span(
            crate::timing::StageKind::Projection,
            "merge_facts",
            merge_start,
            crate::attach::monotonic_ns(),
        );
        merged?;
        if self.capture_facts.staged.is_some() {
            return Ok(());
        }
        self.project_capture_facts();
        self.published_facts_revision = self.facts_revision;
        Ok(())
    }

    /// Reuse a candidate's completed publication when no later input changed.
    /// The batch's `changed` flag still tells consumers to resynchronize; it
    /// does not require publishing the same revision twice. Scan time, loss
    /// markers and plan-equal pin commits dirty the revision independently.
    /// Startup staging remains ineligible for public-publication reuse.
    pub(super) fn publish_batch_tail(&mut self, _changed: bool) -> Result<()> {
        if self.facts_revision != self.published_facts_revision
            || self.capture_facts.staged.is_some()
        {
            match self.publish_current_capture_facts() {
                Ok(()) => {
                    self.tail_publishes = self.tail_publishes.saturating_add(1);
                }
                Err(error) => {
                    // Pass containment (P1-5): a tail merge failing drops
                    // with a gap like a tick candidate, keeping the previous
                    // published history. `merge_current` fails before cloning
                    // it, so nothing partial commits. Always Ok: callers keep
                    // their `?` (now infallible) to stay minimal.
                    self.note_dropped_pass(&error);
                }
            }
        } else {
            self.tail_skips = self.tail_skips.saturating_add(1);
        }
        Ok(())
    }

    pub(super) fn project_capture_facts(&mut self) {
        self.loader_plan_cache = None;
        let project_start = crate::attach::monotonic_ns();
        self.capture_facts.apply_to_plan(&mut self.plan);
        // Borrow the budget's exclusion records before the mutable plan borrow
        // ends: clone the small vecs (excluded files are few).
        let excluded_records = self.budget.excluded().to_vec();
        let excludes = self.budget.excludes().to_vec();
        let forwarding = self.budget.forwarding().to_vec();
        self.discovery =
            self.capture_facts
                .discovery(&self.plan, &excluded_records, &excludes, &forwarding);
        // The capture facts own no `--module` inputs, so the unmatched
        // narrowing disclosure matches here, against the projected
        // modules, rather than inside `discovery()`. With no hints the
        // match is empty: skip cloning every module path.
        self.discovery.unmatched_modules = if self.module_hints.is_empty() {
            Vec::new()
        } else {
            let module_keys: Vec<(plan::ModuleId, String, (u64, u64), u64)> = self
                .discovery
                .modules
                .iter()
                .map(|module| (module.id, module.path.clone(), module.dev, module.ino))
                .collect();
            render::match_module_inputs(&self.module_hints, &module_keys)
        };
        self.stage_timings.span(
            crate::timing::StageKind::Projection,
            "project_facts",
            project_start,
            crate::attach::monotonic_ns(),
        );
    }

    pub(super) fn apply_candidate(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: LiveCandidate,
        additions_allowed: &mut bool,
        preflighted: bool,
        extra_views: &[&ProcessView],
    ) -> Result<ApplyOutcome> {
        self.apply_candidate_with_ended(
            session,
            candidate,
            additions_allowed,
            preflighted,
            extra_views,
            None,
            None,
        )
    }

    /// `exit_proven`: modules whose every committed mapper the
    /// conservative replay proved exited by its original-process pin
    /// (`None` for every other apply). Only those can park a zero-mapper
    /// retire instead of opening a lossy window.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_candidate_with_ended(
        &mut self,
        session: &mut dyn EngineSession,
        candidate: LiveCandidate,
        additions_allowed: &mut bool,
        preflighted: bool,
        extra_views: &[&ProcessView],
        ended: Option<&PendingEndedPidRetirement>,
        exit_proven: Option<&BTreeSet<plan::ModuleId>>,
    ) -> Result<ApplyOutcome> {
        let outcome = self.apply_candidate_inner(
            session,
            candidate,
            additions_allowed,
            preflighted,
            extra_views,
            ended,
            exit_proven,
        );
        // Every application funnels through here, so the revival
        // clearance the next merge reads is always fresh — including
        // after a failed application, whose links may still have moved.
        self.refresh_revivable(session);
        // A parked zero-mapper retire whose provider is mapped again
        // discloses from its detach instant; the same apply's re-attach
        // (if any) closes it at once. Every application funnels here,
        // including the early returns that skip the in-apply close.
        if self.promote_remapped_coverage_retires() {
            self.close_revived_coverage_windows();
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_candidate_inner(
        &mut self,
        session: &mut dyn EngineSession,
        mut candidate: LiveCandidate,
        additions_allowed: &mut bool,
        preflighted: bool,
        extra_views: &[&ProcessView],
        ended: Option<&PendingEndedPidRetirement>,
        exit_proven: Option<&BTreeSet<plan::ModuleId>>,
    ) -> Result<ApplyOutcome> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_apply_for_test) {
            let reason = self
                .fail_next_apply_reason_for_test
                .take()
                .unwrap_or("test-forced apply failure");
            bail!("{reason}");
        }
        #[cfg(test)]
        if self.capture_candidates_for_test {
            // Pre-mutation apply seam: the exact candidate the entry
            // built, before the currency check or any mutation.
            self.captured_candidates_for_test
                .push(CapturedCandidateForTest {
                    pinned: candidate.pinned.clone(),
                    modules: candidate.modules.clone(),
                });
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        let diagnostic_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Apply,
                [
                    Some(candidate.delta.new.len() as u64),
                    Some(candidate.delta.replace.len() as u64),
                    Some(candidate.delta.retire.len() as u64),
                    Some(
                        (candidate.exec_preservations.len() + candidate.exec_completions.len())
                            as u64,
                    ),
                ],
            )
        });
        let mut outcome = ApplyOutcome::default();
        let carries_run_learned = candidate
            .modules
            .iter()
            .any(|module| module.scanned.view == Self::RUN_LEARNED_VIEW_ID);
        if crate::run::capture_diagnostics_on() && carries_run_learned {
            eprintln!(
                "p11scope: apply candidate carries run-learned tables: {} modules, delta +{}/~{}/-{}",
                candidate.modules.len(),
                candidate.delta.new.len(),
                candidate.delta.replace.len(),
                candidate.delta.retire.len(),
            );
        }
        if self.continuity_deferred || self.cancellation_requested() || session.mutation_stopped() {
            *additions_allowed = false;
            // Stop-time newcomers (item 6): the terminal drain runs after
            // the stop gate closed, so every candidate refuses here — but
            // the tick already admitted and scanned its newcomers above.
            // A scanned newcomer that mapped a provider and is dropped
            // unpublished must not vanish silently: its calls were never
            // observed. A fully scanned provider-free newcomer needs no
            // attach and leaves no mark (the live-tick `undone` predicate
            // below, reused over the refused views). Live deferrals retry
            // on a later tick, so only the stopping capture marks.
            if session.mutation_stopped()
                && extra_views.iter().any(|view| {
                    candidate
                        .modules
                        .iter()
                        .any(|module| module.scanned.view == view.id())
                })
            {
                self.mark_partial(
                    "live inventory transaction",
                    "a new process mapped a provider after the capture began stopping; its calls were not observed",
                );
            }
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused at stop gate");
            }
            return Ok(outcome);
        }
        // A pending batch owns the whole global candidate boundary, including
        // replacement-only candidates. Never replay this candidate after close.
        if self.pending_global_retirement.is_some() {
            outcome.disposition = ApplyDisposition::Deferred;
            outcome
                .unpublished_views
                .extend(extra_views.iter().map(|view| view.id()));
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!(
                    "p11scope: run-learned apply deferred behind a pending global retirement"
                );
            }
            return Ok(outcome);
        }
        if !preflighted {
            self.lower_registered_retries(session, &mut candidate);
        }
        let targets: Vec<_> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        let timing_owners = candidate_timing_owners(&candidate);
        let target_modules = delta_timing_keys(&candidate.delta, &timing_owners);
        #[cfg(feature = "h6-reexec-diagnostic")]
        let preflight_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Preflight,
                [
                    Some(targets.len() as u64),
                    Some(u64::from(preflighted)),
                    None,
                    None,
                ],
            )
        });
        let preflight_start = crate::attach::monotonic_ns();
        let targets_ok = preflighted
            || session
                .preflight_targets(&targets, &candidate.pinned)
                .is_ok();
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = preflight_span {
            span.finish(if targets_ok {
                DiagnosticOutcome::Ok
            } else {
                DiagnosticOutcome::Refused
            });
        }
        // A preflighted candidate paid nothing here: the span still records
        // (usually zero) so invocations count applications, not syscalls.
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "apply_preflight",
            preflight_start,
            crate::attach::monotonic_ns(),
        );
        let admission = candidate_admission(
            &self.views,
            extra_views,
            &candidate.views,
            &self.loader_registry,
            &candidate.pinned,
            &self.pinned,
            targets_ok,
        );
        if !candidate.has_exec_receipts() {
            outcome.changed |= self.latch_candidate_ambiguity(&candidate.plan);
        }
        let generation_stale = !admission.stale_views.is_empty();
        outcome.stale_views = admission.stale_views;
        outcome.missing_contexts = admission.missing_contexts;
        outcome.newly_rejected_keys = admission.newly_rejected_keys;
        if !outcome.missing_contexts.is_empty() {
            outcome.static_failures = target_modules;
            *additions_allowed = false;
            self.mark_partial(
                "live discovery identity",
                "candidate identity conflicted with an active loader context; the context was selected for conservative retirement before rebuild",
            );
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on loader-context conflict");
            }
            return Ok(outcome);
        }
        // Owned run-tree file learning (E1) runs before the generation
        // check below: the candidate's pins and modules are proven scan
        // facts, and a mapper that exits before mutation must still
        // teach the run its provider file (attach by file identity
        // covers every later mapper). The owned-run gate stands here,
        // before any proof work: outside owned runs this builds
        // nothing and names nothing (INV-2). Proofs build unnamed;
        // the consumer names each under its proving pidfd once a
        // stride credit is available, looking the view up in
        // committed then extra views — never a bare pid, so a
        // recycled pid is never named.
        if self.owned_run_pid.is_some() && matches!(self.scope, Scope::Cgroup { .. }) {
            let proofs: Vec<OwnedLearnProof> = candidate
                .modules
                .iter()
                .filter(|module| {
                    !module.scanned.tables.is_empty() || !module.scanned.interfaces.is_empty()
                })
                .filter_map(|module| {
                    if module.scanned.view == Self::CARRIED_VIEW_ID {
                        // Retired prover (its numeric ID already recycled): the
                        // row's tables still teach the run (E1 custody), but no
                        // pidfd survives to name the loader, so it resolves to
                        // the finite unknown exactly like an exited loader.
                        return Some(OwnedLearnProof {
                            view: Self::CARRIED_VIEW_ID,
                            path: module.scanned.path.clone(),
                            object: module.object,
                            loader_exe: None,
                            loader_unknown_reason: Some(
                                crate::fanotify::LOADER_EXE_UNREADABLE_REASON,
                            ),
                            module: module.scanned.clone(),
                        });
                    }
                    // The view must exist to prove (committed or
                    // newcomer): a module whose prover is already gone
                    // carries no pidfd to name under later, so it
                    // proves nothing this apply.
                    let proven = self
                        .views
                        .iter()
                        .any(|view| view.id() == module.scanned.view)
                        || extra_views
                            .iter()
                            .any(|view| view.id() == module.scanned.view);
                    if !proven {
                        return None;
                    }
                    Some(OwnedLearnProof {
                        view: module.scanned.view,
                        path: module.scanned.path.clone(),
                        object: module.object,
                        loader_exe: None,
                        loader_unknown_reason: None,
                        module: module.scanned.clone(),
                    })
                })
                .collect();
            #[cfg(test)]
            {
                self.owned_learn_proofs_built_for_test = self
                    .owned_learn_proofs_built_for_test
                    .saturating_add(proofs.len() as u64);
            }
            if !proofs.is_empty() {
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: live apply proved {} run-learned files",
                        proofs.len(),
                    );
                }
                self.learn_owned_proofs_with_views(
                    &mut candidate.pinned,
                    &proofs,
                    extra_views,
                    None,
                );
            }
        }
        if generation_stale {
            outcome.static_failures = target_modules;
            *additions_allowed = false;
            // An apply aborted only by proven exits is the ordinary end
            // of those processes, not a discovery loss: every call was
            // already counted exactly, and the terminal drain settles the
            // links. Loud in -v, silent in the report. Anything with a
            // live generation — including a pid reused by a new process —
            // keeps the loud mark, as does any pending attach target: the
            // abort defers every target in the delta (a live view's as much
            // as a dead one's) and loses its module from `attach_gap_ms`,
            // so a newcomer that mapped a provider must never vanish
            // silently. Only an empty delta drops nothing.
            if stale_views_all_dead(&outcome.stale_views, &self.views, extra_views)
                && candidate.delta.new.is_empty()
                && candidate.delta.replace.is_empty()
                && stale_views_own_no_delta_target(&outcome.stale_views, &candidate)
            {
                // The mark stays silent but the publication inputs still
                // changed (the abort drops this candidate's mutations), so
                // the loader-plan cache goes, exactly as on the loud path.
                // The refusal disclosed nothing and mutated nothing.
                outcome.silent_proven_exit_abort = true;
                self.loader_plan_cache = None;
                self.counters.noise.note_skip(
                    "live discovery generation",
                    "candidate generation exited before mutation; canonical identity, plan, and links were unchanged",
                );
            } else {
                self.mark_partial(
                    "live discovery generation",
                    "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
                );
            }
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on stale generation");
            }
            return Ok(outcome);
        }
        if !admission.targets_ok {
            outcome.static_failures = target_modules;
            self.mark_partial(
                "live discovery transaction",
                "candidate preflight failed; canonical identity, plan, and links were unchanged",
            );
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on target preflight");
            }
            return Ok(outcome);
        }
        // The last fallible preparation this candidate needs. Past the first
        // link mutation below there is no rollback and no early return, so
        // identity, planner, and history work all has to be proven here.
        self.preflight_candidate_publication(&candidate)?;
        let preservation_ok = !self.cancellation_requested()
            && !session.mutation_stopped()
            && candidate.exec_preservations.iter().all(|prepared| {
                self.views
                    .iter()
                    .find(|view| view.id() == prepared.view)
                    .is_some_and(|view| {
                        self.refresh_queue.get(&view.pid()).is_some_and(|request| {
                            request.owner == Some(prepared.view)
                                && request.serial == prepared.serial
                                && request.exec_binding.as_ref().is_some_and(|binding| {
                                    session.validate_preservation(
                                        &prepared.receipt,
                                        binding,
                                        view,
                                        prepared.serial,
                                        &candidate.pinned,
                                    )
                                })
                        })
                    })
            })
            && candidate.exec_completions.iter().all(|prepared| {
                self.views
                    .iter()
                    .find(|view| view.id() == prepared.view)
                    .is_some_and(|view| {
                        self.refresh_queue.get(&view.pid()).is_some_and(|request| {
                            request.owner == Some(prepared.view)
                                && request.serial == prepared.serial
                                && request.exec_binding.as_ref().is_some_and(|binding| {
                                    session.validate_completed_rearm(
                                        &prepared.receipt,
                                        binding,
                                        view,
                                        prepared.serial,
                                        &candidate.pinned,
                                    )
                                })
                        })
                    })
            })
            && !self.cancellation_requested()
            && !session.mutation_stopped();
        if !preservation_ok {
            self.continuity_deferred = true;
            *additions_allowed = false;
            self.mark_partial("live exec continuity", "current Session/request/target/health/frontier refused preservation before mutation; refresh remains pending");
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!("p11scope: run-learned apply refused on exec preservation");
            }
            return Ok(outcome);
        }
        if candidate.has_exec_receipts() {
            outcome.changed |= self.latch_candidate_ambiguity(&candidate.plan);
        }

        let selected: Vec<_> = candidate
            .delta
            .retire
            .iter()
            .chain(&candidate.delta.replace)
            .cloned()
            .collect();
        // An owned-run ExecRefresh retires only the owned child's own
        // stale entry slots: detaching them synchronously (exactly as an
        // exact-PID capture always did) lets the refresh tick complete
        // inside the pause deadline, so the loader re-arm corroborates
        // the new generation before release. The async worker round-trip
        // would park the tick incomplete and release the pause first,
        // losing the new generation's startup records.
        let owned_only = !selected.is_empty()
            && selected
                .iter()
                .all(|slot| self.slot_owned_by_run(slot, &candidate));
        // A pure owned retire (no same-apply reattach planned) has no
        // replacement cover by construction: the running owned child
        // loses live calls exactly like an unowned retire, so it fires.
        // An owned retire composed with same-apply reattach stays
        // silent — the paused ExecRefresh/static-to-exact generation
        // turnover, whose reattach carries the new generation.
        let live_global = ended.is_none()
            && (!owned_only
                || (candidate.delta.new.is_empty() && candidate.delta.replace.is_empty()));
        let detach_slots_start = crate::attach::monotonic_ns();
        // Coverage-retire witness: snapshot the live attached cover this
        // apply may detach, before any arm mutates the plan. Opened below
        // only when a pure-live global detach commits.
        let retire_snapshot = self.coverage_retire_snapshot(
            &*session,
            &candidate,
            &selected,
            live_global,
            detach_slots_start,
            exit_proven,
        );
        #[cfg(feature = "h6-reexec-diagnostic")]
        let detach_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::DetachSlots,
                [Some(selected.len() as u64), None, None, None],
            )
        });
        // Plan slots the ended original's whole-proof retirement detaches
        // although the candidate keeps them; deactivated once it succeeds.
        let mut ended_kept: Vec<u32> = Vec::new();
        let detach_slots_outcome = match ended.filter(|_| {
            candidate.delta.new.is_empty()
                && candidate.delta.replace.is_empty()
                && candidate.views.is_empty()
        }) {
            // The proof was minted for every linked slot when the view ended.
            // A plan that keeps some of those slots (a getter hook pinned by a
            // manifest outlives the view whose published table it attached)
            // retires a subset; mint the same proof for exactly that subset
            // from the retained owner, so its exit does not open a phantom
            // physical gap. Session revalidates the original group's end.
            // A kept slot that shares an attach group with retired ones (a
            // getter slot a scanned table of the same object also holds)
            // cannot detach alone without a group rebuild, and the ended
            // original can run none of them: the retired slots' whole
            // groups retire, and only those kept group mates are
            // deactivated with them. A kept slot in no retiring group stays.
            Some(ended) if !ended.proof.covers_exactly(&selected) => {
                match session.prepare_ended_pid_retirement(&ended.owner, &selected) {
                    Some(narrowed) => {
                        session.detach_ended_pid_slots(&selected, &ended.owner, &narrowed)
                    }
                    None => match ended.proof.group_closure(&selected) {
                        Some(linked) => {
                            ended_kept = linked
                                .iter()
                                .map(|slot| slot.index)
                                .filter(|index| !selected.iter().any(|slot| slot.index == *index))
                                .collect();
                            match session.prepare_ended_pid_retirement(&ended.owner, &linked) {
                                Some(closed) => {
                                    session.detach_ended_pid_slots(&linked, &ended.owner, &closed)
                                }
                                None => session.detach_ended_pid_slots(
                                    &linked,
                                    &ended.owner,
                                    &ended.proof,
                                ),
                            }
                        }
                        // Nothing retires (a pre-arm watch keeps every
                        // slot), or a selected slot is outside the proof:
                        // the kept slots stay linked and active.
                        None => {
                            session.detach_ended_pid_slots(&selected, &ended.owner, &ended.proof)
                        }
                    },
                }
            }
            Some(ended) => session.detach_ended_pid_slots(&selected, &ended.owner, &ended.proof),
            // Live/stop and publication checks already passed above. A
            // removal-only conservative candidate closes additions without
            // changing eligibility to retire its actually owned global links.
            // Session still rejects PID, stopped or ineligible ownership.
            None if ended.is_none() && owned_only && !session.global_retirement_blocking() => {
                session.detach_slots(&selected)
            }
            None if ended.is_none() => match session.begin_global_static_retirement(&selected) {
                Ok(Some(ticket)) => Ok(crate::attach::DetachOutcome {
                    pending: Some(ticket),
                    ..Default::default()
                }),
                Ok(None) => session.detach_slots(&selected),
                Err(error) => Err(error),
            },
            None => session.detach_slots(&selected),
        };
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = detach_span {
            span.finish_result(&detach_slots_outcome);
        }
        // Coverage-retire witness: a committed pure-live global detach
        // opens its window here, before any later early return can skip
        // it. The pending path voids its planned reattach by construction
        // (the apply returns Deferred without attaching it), so it files
        // for every attached selected slot; the synchronous path excludes
        // the planned reattach here and files the stranded remainder
        // after the replace phase judges the outcome. Revivals close at
        // the end of their own apply; anything still open reads
        // open-ended at capture end.
        if detach_slots_outcome.is_ok()
            && let Some(snapshot) = &retire_snapshot
        {
            if matches!(&detach_slots_outcome, Ok(report) if report.pending.is_some()) {
                self.file_coverage_retire(snapshot, snapshot.cover(|_, _| true));
            } else {
                let planned = Self::planned_new_keys(&candidate);
                self.file_coverage_retire(
                    snapshot,
                    snapshot.cover(|index, key| {
                        !planned.contains(key) && !snapshot.replace_attempts.contains(&index)
                    }),
                );
            }
        }
        self.sync_physical_gap(session);
        self.stage_timings.span(
            crate::timing::StageKind::Attach,
            "detach_slots",
            detach_slots_start,
            crate::attach::monotonic_ns(),
        );
        if let Ok(report) = &detach_slots_outcome
            && let Some(ticket) = &report.pending
        {
            // Authority comes from the Session's actual extracted original
            // registrations, never from updated replacement descriptors or
            // unaccepted candidate additions. Retain pins/modules/history.
            for index in ticket.retired_slots() {
                if !self.plan.slots.iter().any(|slot| slot.index == *index) {
                    self.mark_partial("global native retirement", "a retired original registration has no historical plan slot; its ownership cannot grant replacement authority");
                }
                if self.plan.is_active(*index) {
                    self.plan.deactivate(*index);
                    self.plan_rebuild_stable = false;
                    outcome.changed = true;
                }
            }
            // Only historical providers that owned actual retired slots, and
            // unpublished newcomers, need fresh ordinary discovery. Existing
            // requests keep their exact owner, serial and first arrival time.
            let owners: BTreeSet<_> = self
                .plan
                .slots
                .iter()
                .filter(|slot| ticket.retired_slots().contains(&slot.index))
                .flat_map(|slot| slot.module_ids.iter().copied())
                .collect();
            let objects: BTreeSet<_> = self
                .plan
                .modules
                .iter()
                .filter(|module| owners.contains(&module.id))
                .map(|module| module.object)
                .collect();
            let views: BTreeSet<_> = self
                .modules
                .iter()
                .filter(|module| objects.contains(&module.object))
                .map(|module| module.scanned.view)
                .collect();
            let pids: BTreeSet<_> = self
                .views
                .iter()
                .filter(|view| views.contains(&view.id()))
                .map(ProcessView::pid)
                .chain(extra_views.iter().map(|view| view.pid()))
                .collect();
            let arrival = crate::attach::monotonic_ns();
            for pid in pids {
                self.request_refresh(pid, arrival);
            }
            let unlinked: Vec<_> = candidate
                .plan
                .slots
                .iter()
                .skip(self.plan.slots.len())
                .map(|slot| slot.index)
                .collect();
            for index in unlinked {
                candidate.plan.deactivate(index);
            }
            candidate
                .plan
                .withdraw_unlinked_additions(self.plan.slots.len());
            if outcome.changed {
                self.note_facts_mutated();
            }
            self.pending_global_retirement = Some(ticket.clone());
            outcome.disposition = ApplyDisposition::Deferred;
            outcome
                .unpublished_views
                .extend(extra_views.iter().map(|view| view.id()));
            if crate::run::capture_diagnostics_on() && carries_run_learned {
                eprintln!(
                    "p11scope: run-learned apply deferred by a detach-pending global retirement"
                );
            }
            return Ok(outcome);
        }
        // The witness follow-up below needs the detach verdict after this
        // match moves the outcome: only a committed detach retires cover.
        let detach_committed = detach_slots_outcome.is_ok();
        let detach_failed = match detach_slots_outcome {
            Ok(report) => {
                for index in ended_kept {
                    // A pre-arm declared key keeps its real attach stamp:
                    // deactivation unresolves the key in the plan, and the
                    // ended original can run nothing after this instant,
                    // so its attach time and windows stand as they were.
                    if let Some(slot) = candidate.plan.slots.iter().find(|slot| slot.index == index)
                        && let Some(stamp) = session.slot_attached_at(index)
                    {
                        self.prearm
                            .note_ended_pid_deactivation(plan::AttachKey::of(slot), stamp);
                    }
                    candidate.plan.deactivate(index);
                }
                self.apply_group_rebuild(&mut candidate.plan, &timing_owners, report, &mut outcome);
                false
            }
            Err(_) => true,
        };
        if detach_failed {
            *additions_allowed = false;
            outcome.detach_failed = true;
            outcome
                .static_failures
                .extend(target_modules.iter().cloned());
        }
        let may_add = *additions_allowed;
        // Whether the attach mutation for `delta.new` ran. A precheck that
        // finds a candidate generation already gone skips it (U-07).
        let mut new_targets_attached = may_add;
        // Whether the attach call itself ran (a counter growth refusal
        // still ran it): that consumes the learned staging, even when its
        // targets did not attach.
        let mut attach_ran = false;
        if !may_add {
            block_unperformed_static(
                &mut candidate.plan,
                &candidate.delta,
                &timing_owners,
                &mut outcome,
            );
            if detach_failed {
                self.mark_partial(
                    "live discovery detach",
                    "a one-shot detach failed; additions and replacements were blocked for this cycle",
                );
            }
        } else {
            let candidate_views = candidate.views.clone();
            let mut generation_lost = false;
            #[cfg(feature = "h6-reexec-diagnostic")]
            let new_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
                d.begin(
                    DiagnosticPhase::NewAttach,
                    [Some(candidate.delta.new.len() as u64), None, None, None],
                )
            });
            let counter_growth = session.capture_policy().counter_mode().is_some();
            let attach_targets_start = crate::attach::monotonic_ns();
            let counter_reserve = counter_growth.then(|| self.counter_reserver());
            let attach = generation_checked_mutation(
                || process_views_are_current(&self.views, extra_views, &candidate_views),
                || {
                    if let Some(reserve) = counter_reserve.as_ref() {
                        counter_growth_attach_outcome(
                            session,
                            &mut candidate.plan,
                            &candidate.pinned,
                            reserve,
                        )
                    } else {
                        session.attach_targets(
                            &candidate.delta.new,
                            &candidate.pinned,
                            &self.prearm.ended_declared_keys(),
                        )
                    }
                },
            );
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "attach_targets",
                attach_targets_start,
                crate::attach::monotonic_ns(),
            );
            #[cfg(feature = "h6-reexec-diagnostic")]
            if let Some(span) = new_span {
                span.finish(match &attach {
                    GenerationMutation::PrecheckFailed => DiagnosticOutcome::SerialChanged,
                    GenerationMutation::PostcheckFailed(_) => DiagnosticOutcome::SerialChanged,
                    GenerationMutation::Committed(result) => {
                        if result.is_ok() {
                            DiagnosticOutcome::Ok
                        } else {
                            DiagnosticOutcome::Error
                        }
                    }
                });
            }
            let (attach, attach_stale) = match attach {
                GenerationMutation::PrecheckFailed => (None, true),
                GenerationMutation::Committed(result) => (Some(result), false),
                GenerationMutation::PostcheckFailed(result) => (Some(result), true),
            };
            generation_lost |= attach_stale;
            new_targets_attached = attach.is_some();
            attach_ran = attach.is_some();
            if counter_growth {
                // Counter growth stages the candidate plan append-only.
                // Refusals deactivate the fresh tail for withdrawal and
                // report PARTIAL with the refusal token; the published
                // prefix and its plan extent stay intact.
                match attach {
                    None => {
                        new_targets_attached = false;
                    }
                    Some(Ok((_, completed))) => {
                        outcome.record_completions(&candidate.delta.new, &timing_owners, completed);
                    }
                    Some(Err(error)) => {
                        for slot in &candidate.delta.new {
                            outcome
                                .static_failures
                                .extend(slot_timing_keys(slot, &timing_owners));
                            candidate.plan.deactivate(slot.index);
                        }
                        self.mark_partial(
                            "live counter growth",
                            &format!("counter bank growth refused: {error:#}"),
                        );
                        new_targets_attached = false;
                    }
                }
            } else if let Some(attach) = attach {
                match attach {
                    Ok((failed, completed)) => {
                        outcome.record_completions(&candidate.delta.new, &timing_owners, completed);
                        let failed_slots: Vec<_> = candidate
                            .delta
                            .new
                            .iter()
                            .filter(|slot| failed.contains(&slot.index))
                            .cloned()
                            .collect();
                        let detach_failed_slots_start = crate::attach::monotonic_ns();
                        let detach_failed_slots_outcome =
                            session.detach_failed_slots(&failed_slots);
                        self.sync_physical_gap(session);
                        self.stage_timings.span(
                            crate::timing::StageKind::Attach,
                            "detach_failed_slots",
                            detach_failed_slots_start,
                            crate::attach::monotonic_ns(),
                        );
                        let detach_clean = detach_failed_slots_outcome.is_ok();
                        match detach_failed_slots_outcome {
                            Ok(report) => self.apply_group_rebuild(
                                &mut candidate.plan,
                                &timing_owners,
                                report,
                                &mut outcome,
                            ),
                            Err(_) => {
                                *additions_allowed = false;
                                outcome.detach_failed = true;
                                self.mark_partial(
                                    "live discovery detach",
                                    "a partial new-slot detach failed once and was not retried",
                                );
                            }
                        }
                        // Fix6 A3: fd exhaustion waits, real
                        // failures die. Exhaustion-unfinished slots are
                        // withheld for a next-tick retry — deactivated,
                        // then excised so their keys leave the index and
                        // the next proven tick re-derives them through the
                        // ordinary path (the withhold vehicle) — instead
                        // of recording static failures. Withholding needs
                        // clean partial-link detach (a leftover link must
                        // never strand). Fix8 F1: excision must never
                        // shift a linked registration — cookies, Session
                        // links and stamps already froze the submitted
                        // indices — so only withheld cells strictly above
                        // the highest surviving active cell are
                        // reclaimed; the rest stay deactivated in place
                        // and retry there, never terminally failed.
                        let exhausted = session.attach_exhausted_slots();
                        let mut withheld = BTreeSet::new();
                        for slot in &failed_slots {
                            if detach_clean && exhausted.contains(&slot.index) {
                                withheld.insert(slot.index);
                                continue;
                            }
                            outcome
                                .static_failures
                                .extend(slot_timing_keys(slot, &timing_owners));
                            candidate.plan.deactivate(slot.index);
                        }
                        if !withheld.is_empty() {
                            // Withheld slots leave the delta, so committing
                            // this candidate no longer installs their cells:
                            // the next proven tick re-derives them as fresh
                            // delta entries through the ordinary path.
                            candidate
                                .delta
                                .new
                                .retain(|slot| !withheld.contains(&slot.index));
                            for index in &withheld {
                                candidate.plan.deactivate(*index);
                            }
                            // Only cells whose removal cannot shift a
                            // linked registration may go: strictly above
                            // the highest surviving active cell. Active
                            // here means possibly linked (completed this
                            // attach or earlier); every inactive survivor
                            // below was detached clean or never linked.
                            let highest_active = (0..candidate.plan.slots.len())
                                .rfind(|position| candidate.plan.is_active(*position as u32));
                            let safe: BTreeSet<u32> = withheld
                                .iter()
                                .copied()
                                .filter(|index| {
                                    highest_active.is_none_or(|top| (*index as usize) > top)
                                })
                                .collect();
                            let old_to_new = candidate
                                .plan
                                .excise_unlinked_tail_cells(self.plan.slots.len(), &safe);
                            for slot in candidate
                                .delta
                                .new
                                .iter_mut()
                                .chain(&mut candidate.delta.replace)
                                .chain(&mut candidate.delta.retire)
                            {
                                let new = old_to_new
                                    .get(slot.index as usize)
                                    .copied()
                                    .unwrap_or(u32::MAX);
                                debug_assert!(
                                    new != u32::MAX,
                                    "a surviving delta slot is never an excised cell"
                                );
                                if new != u32::MAX {
                                    slot.index = new;
                                }
                            }
                            // Cells the excise did not take stay
                            // deactivated in place and retry THERE: each
                            // is cleared for same-target revival on its
                            // own index, so the next rebuild re-derives
                            // the key into its own hole instead of
                            // burning a fresh cell per attempt. The key
                            // reoccupies its own retired index after
                            // clean detach — and withholding needed
                            // clean detach — so the clearance is sound
                            // without the two-tick proof. No static
                            // failure: every withheld slot pends.
                            let stuck: Vec<u32> = withheld
                                .iter()
                                .copied()
                                .filter(|index| {
                                    old_to_new.get(*index as usize).copied().unwrap_or(u32::MAX)
                                        != u32::MAX
                                })
                                .collect();
                            for index in &stuck {
                                let position =
                                    old_to_new.get(*index as usize).copied().unwrap_or(u32::MAX);
                                if position == u32::MAX {
                                    continue;
                                }
                                if let Some(slot) = candidate.plan.slots.get(position as usize) {
                                    // Remembered by key, not stamped on the
                                    // candidate: the post-apply revival
                                    // refresh re-derives the clearance from
                                    // the committed retired state plus this
                                    // map, so it survives every refresh and
                                    // needs no candidate-carried duplicate.
                                    let key = plan::AttachKey::of(slot);
                                    self.withheld_revivable.insert(key, position as usize);
                                }
                            }
                            self.plan_rebuild_stable = false;
                            self.mark_partial(
                                "live discovery attach",
                                "fd table exhausted attaching new slots; they wait for the next tick",
                            );
                        }
                    }
                    Err(_) => {
                        for slot in &candidate.delta.new {
                            outcome
                                .static_failures
                                .extend(slot_timing_keys(slot, &timing_owners));
                            candidate.plan.deactivate(slot.index);
                        }
                        self.mark_partial(
                            "live discovery attach",
                            "one or more new exact targets could not be attached",
                        );
                    }
                }
            }
            // Counter growth is append-only: replacements never run here
            // (the bank guard would refuse the empty attach). Non-empty
            // counter replacements keep flowing below and refuse honestly.
            if *additions_allowed
                && !generation_lost
                && (!counter_growth || !candidate.delta.replace.is_empty())
            {
                let detach_failures = session.detach_failures().len();
                #[cfg(feature = "h6-reexec-diagnostic")]
                let replace_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
                    d.begin(
                        DiagnosticPhase::ReplaceAttach,
                        [Some(candidate.delta.replace.len() as u64), None, None, None],
                    )
                });
                let replace_targets_start = crate::attach::monotonic_ns();
                let replacement = generation_checked_mutation(
                    || process_views_are_current(&self.views, extra_views, &candidate_views),
                    || {
                        session.replace_targets(
                            &mut candidate.plan,
                            &candidate.delta.replace,
                            &candidate.pinned,
                        )
                    },
                );
                self.stage_timings.span(
                    crate::timing::StageKind::Attach,
                    "replace_targets",
                    replace_targets_start,
                    crate::attach::monotonic_ns(),
                );
                #[cfg(feature = "h6-reexec-diagnostic")]
                if let Some(span) = replace_span {
                    span.finish(match &replacement {
                        GenerationMutation::PrecheckFailed => DiagnosticOutcome::SerialChanged,
                        GenerationMutation::PostcheckFailed(_) => DiagnosticOutcome::SerialChanged,
                        GenerationMutation::Committed(result) => {
                            if result.is_ok() {
                                DiagnosticOutcome::Ok
                            } else {
                                DiagnosticOutcome::Error
                            }
                        }
                    });
                }
                let (replacement, replacement_stale) = match replacement {
                    GenerationMutation::PrecheckFailed => (None, true),
                    GenerationMutation::Committed(result) => (Some(result), false),
                    GenerationMutation::PostcheckFailed(result) => (Some(result), true),
                };
                generation_lost |= replacement_stale;
                match replacement {
                    Some(Ok(replacement)) => {
                        let ReplacementOutcome {
                            completed,
                            failed_detach,
                            rebuild,
                        } = replacement;
                        outcome.record_completions(
                            &candidate.delta.replace,
                            &timing_owners,
                            completed,
                        );
                        self.apply_group_rebuild(
                            &mut candidate.plan,
                            &timing_owners,
                            rebuild,
                            &mut outcome,
                        );
                        if failed_detach {
                            *additions_allowed = false;
                            outcome.detach_failed = true;
                            self.mark_partial(
                                "live discovery replacement",
                                "a partial replacement detach failed once and additions were blocked",
                            );
                        }
                        for slot in &candidate.delta.replace {
                            if !candidate.plan.is_active(slot.index) {
                                outcome
                                    .static_failures
                                    .extend(slot_timing_keys(slot, &timing_owners));
                            }
                        }
                    }
                    Some(Err(_)) => {
                        outcome.static_failures.extend(
                            candidate
                                .delta
                                .replace
                                .iter()
                                .flat_map(|slot| slot_timing_keys(slot, &timing_owners)),
                        );
                        if session.detach_failures().len() > detach_failures {
                            *additions_allowed = false;
                            outcome.detach_failed = true;
                        }
                        self.mark_partial(
                            "live discovery replacement",
                            "one or more downgraded exact targets could not be replaced",
                        );
                    }
                    None => {
                        // The replacement precheck found a candidate generation
                        // gone. The old links went with `selected` above and
                        // nothing replaced them, so the targets must not stay
                        // active without a link (U-07). They are cells already
                        // accepted, so no ownership needs relabelling.
                        for slot in &candidate.delta.replace {
                            outcome
                                .static_failures
                                .extend(slot_timing_keys(slot, &timing_owners));
                            candidate.plan.deactivate(slot.index);
                        }
                        if !candidate.delta.replace.is_empty() {
                            self.mark_partial(
                                "live discovery replacement",
                                "a process generation changed before downgraded exact targets were replaced; they were deactivated",
                            );
                        }
                        // The deactivated slots' surviving owners are refreshed
                        // later (A1), through the helper shared with the
                        // `else` branch below.
                        self.request_replaced_owner_refresh(&candidate);
                    }
                }
            } else {
                for slot in &candidate.delta.replace {
                    outcome
                        .static_failures
                        .extend(slot_timing_keys(slot, &timing_owners));
                    candidate.plan.deactivate(slot.index);
                }
                if !candidate.delta.replace.is_empty() {
                    self.mark_partial(
                        "live discovery replacement",
                        "additions had already closed or a generation was lost before downgraded exact targets were replaced; they were deactivated",
                    );
                }
                // Same stranded-owner shape as the precheck `None` arm
                // above (#1): additions already closed, or the attach phase
                // lost a generation before the replacement precheck ran. A
                // retained owner that is neither stale nor newcomer would
                // otherwise never be rescanned.
                self.request_replaced_owner_refresh(&candidate);
            }
            if generation_lost {
                *additions_allowed = false;
            }
        }
        // Coverage-retire witness (follow-up): a replace attempt that ended
        // deactivated has no cover — its old links detached with `selected`
        // above and nothing replaced them — so the outcome files for the
        // original endpoint although intent excluded it early. The stranded
        // attempt matches its original endpoint by index; the window
        // attributes to the committed owner. Only when the detach
        // committed (a failed detach retires nothing). Replace slots only:
        // new-attach failures keep their existing accounting.
        if detach_committed && let Some(snapshot) = &retire_snapshot {
            let stranded: BTreeSet<u32> = candidate
                .delta
                .replace
                .iter()
                .filter(|slot| !candidate.plan.is_active(slot.index))
                .map(|slot| slot.index)
                .collect();
            if !stranded.is_empty() {
                self.file_coverage_retire(
                    snapshot,
                    snapshot.cover(|index, _| stranded.contains(&index)),
                );
            }
        }
        if new_targets_attached && !self.pause_owned_batch && !candidate.delta.new.is_empty() {
            // Provider slots attached while the child ran: whatever it
            // called before this attach went unobserved.
            let objects: BTreeSet<_> = candidate
                .delta
                .new
                .iter()
                .flat_map(|slot| slot.module_ids.iter())
                .filter_map(|id| {
                    candidate
                        .plan
                        .modules
                        .iter()
                        .find(|module| module.id == *id)
                        .map(|module| module.object)
                })
                .collect();
            let views: Vec<_> = candidate
                .modules
                .iter()
                .filter(|module| objects.contains(&module.object))
                .map(|module| module.scanned.view)
                .collect();
            self.unpaused_loader_views.extend(views);
        }
        self.sync_physical_gap(session);
        self.finalize_candidate(
            session,
            candidate,
            extra_views,
            target_modules,
            new_targets_attached,
            attach_ran,
            additions_allowed,
            &mut outcome,
        );
        self.sync_physical_gap(session);
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::Apply,
                if outcome.accepted() {
                    DiagnosticOutcome::Accepted
                } else {
                    DiagnosticOutcome::Rejected
                },
                [
                    Some(
                        self.plan
                            .slots
                            .iter()
                            .filter(|s| self.plan.is_active(s.index))
                            .count() as u64,
                    ),
                    Some(self.plan.slots.len() as u64),
                    Some(outcome.static_failures.len() as u64),
                    Some(u64::from(outcome.detach_failed)),
                ],
            );
        });
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = diagnostic_span {
            span.finish(if outcome.accepted() {
                DiagnosticOutcome::Accepted
            } else {
                DiagnosticOutcome::Rejected
            });
        }
        if crate::run::capture_diagnostics_on() && carries_run_learned {
            eprintln!(
                "p11scope: apply outcome for run-learned tables: accepted={} disposition={:?} \
                 static_failures={} detach_failed={} changed={}",
                outcome.accepted(),
                outcome.disposition,
                outcome.static_failures.len(),
                outcome.detach_failed,
                outcome.changed,
            );
        }
        self.close_revived_coverage_windows();
        Ok(outcome)
    }

    /// The one complete finalization for a candidate whose links were already
    /// mutated. It never short-circuits and never returns: a lost generation
    /// downgrades the disposition and cleans up, it does not unwind.
    ///
    /// An inventory newcomer (`extra_views`) is published whole or not at all
    /// (U-07). Its links attach only in this apply and only when the attach
    /// mutation ran (`new_targets_attached`), and only an Accepted candidate
    /// retains its view. A candidate that lost a generation, or never ran
    /// that mutation, would otherwise publish the newcomer without links or
    /// commit pins and modules naming a view that nothing retains. Instead
    /// it commits none of the newcomer's sources, detaches any link it
    /// attached, and reports it in `unpublished_views` so the caller
    /// requests it again.
    ///
    /// Any other new target the mutation never attached is left inactive,
    /// never published as a live link: an active slot is keyed, so no later
    /// candidate would re-add it. That runs after the lost and unpublished
    /// sources are dropped, so a cell this candidate allocated for them keeps
    /// no owner, and before the selection checks, so no table counts it as
    /// attached.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finalize_candidate(
        &mut self,
        session: &mut dyn EngineSession,
        mut candidate: LiveCandidate,
        extra_views: &[&ProcessView],
        target_modules: BTreeSet<PinnedTimingKey>,
        new_targets_attached: bool,
        attach_ran: bool,
        additions_allowed: &mut bool,
        outcome: &mut ApplyOutcome,
    ) {
        let loader_plan = candidate
            .loader_plan_proof
            .take()
            .map(|proof| (proof, candidate.plan.clone()));
        // Publication-deferral leg 1: nothing dirtied the merge inputs
        // between the last merge and this commit. Every merge-input
        // mutation (scans, loss markers, evictions, selection recording,
        // counter pushes, snapshot restores) bumps the revision, so
        // equality with the last published revision proves the inputs
        // below are still what that merge folded. Snapshotted at entry:
        // this commit's own dirty must not satisfy its own gate.
        let revision_before_commit = self.facts_revision;
        let selection_pending = candidate.selection_admission.take();
        outcome.stale_views = stale_process_views(&self.views, extra_views, &candidate.views);
        let retired = !outcome.stale_views.is_empty();
        if retired || !new_targets_attached {
            outcome.unpublished_views = extra_views
                .iter()
                .map(|view| view.id())
                .filter(|view| !outcome.stale_views.contains(view))
                .collect();
        }
        if retired {
            *additions_allowed = false;
            outcome.static_failures.extend(target_modules);
            let dropped: BTreeSet<_> = outcome
                .stale_views
                .union(&outcome.unpublished_views)
                .copied()
                .collect();
            self.retire_stale_candidate_sources(session, &mut candidate, &dropped, &mut *outcome);
            self.mark_partial(
                "live discovery generation",
                "a process generation changed after link mutation; its targets were retired before context cleanup",
            );
        } else if !outcome.unpublished_views.is_empty() {
            let unpublished = outcome.unpublished_views.clone();
            // A checked-clean newcomer (fully scanned, no reconciled
            // modules) carries no pins, modules or links, so leaving it
            // unpublished undoes no attach or publish work; only views with
            // reconciled modules still have work outstanding. Their own scan
            // skips, if any, already cover unverified content. Read before
            // retire drops the unpublished views' modules below.
            let undone = unpublished.iter().any(|view| {
                candidate
                    .modules
                    .iter()
                    .any(|module| module.scanned.view == *view)
            });
            self.retire_stale_candidate_sources(
                session,
                &mut candidate,
                &unpublished,
                &mut *outcome,
            );
            if undone {
                self.mark_partial(
                    "live inventory transaction",
                    "additions were blocked; newly observed process generations were left unpublished for a later tick",
                );
            }
        }
        if !new_targets_attached {
            let owners = candidate_timing_owners(&candidate);
            let unattached: Vec<_> = candidate
                .delta
                .new
                .iter()
                .filter(|slot| candidate.plan.is_active(slot.index))
                .cloned()
                .collect();
            for slot in &unattached {
                outcome
                    .static_failures
                    .extend(slot_timing_keys(slot, &owners));
                candidate.plan.deactivate(slot.index);
            }
            if !unattached.is_empty() {
                self.mark_partial(
                    "live discovery attach",
                    "a process generation changed before new exact targets were attached; they were deactivated for a later attempt",
                );
            }
        }
        if let Some(pending) = selection_pending {
            let target_keys: BTreeSet<_> = pending
                .table
                .targets
                .iter()
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
            let table_survives =
                candidate
                    .selection_tables
                    .get(&pending.key)
                    .is_some_and(|table| {
                        table.object == pending.table.object
                            && table.file_offset == pending.table.file_offset
                            && same_selection_target_set(&table.targets, &pending.table.targets)
                    });
            let targets_survive = pending.table.targets.iter().all(|target| {
                let key = plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                };
                candidate
                    .plan
                    .slots
                    .iter()
                    .find(|slot| slot.object == key.object && slot.file_offset == key.file_offset)
                    .is_some_and(|slot| candidate.plan.is_active(slot.index))
            });
            if table_survives && targets_survive {
                outcome.selection_authorized = true;
            } else {
                let inventory_keys: BTreeSet<_> = self
                    .plan
                    .slots
                    .iter()
                    .filter(|slot| self.plan.is_active(slot.index))
                    .map(|slot| plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    })
                    .collect();
                for slot in &mut candidate.plan.slots {
                    let key = plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    };
                    if target_keys.contains(&key)
                        && inventory_keys.contains(&key)
                        && let Some(previous) = self.plan.slots.iter().find(|previous| {
                            previous.object == key.object && previous.file_offset == key.file_offset
                        })
                    {
                        *slot = previous.clone();
                    }
                }
                let detach: Vec<_> = candidate
                    .delta
                    .new
                    .iter()
                    .filter(|slot| {
                        let key = plan::AttachKey {
                            object: slot.object,
                            file_offset: slot.file_offset,
                        };
                        target_keys.contains(&key)
                            && !inventory_keys.contains(&key)
                            && candidate.plan.is_active(slot.index)
                    })
                    .cloned()
                    .collect();
                let detach_selection_start = crate::attach::monotonic_ns();
                let detach_selection_outcome = session.detach_failed_slots(&detach);
                self.sync_physical_gap(session);
                self.stage_timings.span(
                    crate::timing::StageKind::Attach,
                    "detach_selection",
                    detach_selection_start,
                    crate::attach::monotonic_ns(),
                );
                match detach_selection_outcome {
                    Ok(report) => {
                        let owners = candidate_timing_owners(&candidate);
                        self.apply_group_rebuild(
                            &mut candidate.plan,
                            &owners,
                            report,
                            &mut *outcome,
                        );
                    }
                    Err(_) => {
                        self.mark_partial(
                            "live interface selection",
                            "a refused selection table could not detach one-shot additions",
                        );
                    }
                }
                for slot in detach {
                    candidate.plan.deactivate(slot.index);
                }
                candidate.selection_claims.retain(|claim, value| {
                    selection_table_key(claim) != pending.key
                        || pending.previous_claims.get(claim) == Some(value)
                });
                if candidate.selection_tables.contains_key(&pending.key) {
                    if let Some(previous) = pending.previous_tables.get(&pending.key) {
                        candidate
                            .selection_tables
                            .insert(pending.key.clone(), previous.clone());
                    } else {
                        candidate.selection_tables.remove(&pending.key);
                    }
                }
                self.refuse_selection_authority_for(
                    &pending.key,
                    "a selection table did not survive exact admission and attachment",
                );
            }
        }
        let failed_manifest_tables: Vec<_> = candidate
            .manifest_selection_admissions
            .iter()
            .filter(|table| {
                table.targets.iter().any(|target| {
                    candidate
                        .plan
                        .slots
                        .iter()
                        .find(|slot| {
                            slot.object == target.object && slot.file_offset == target.file_offset
                        })
                        .is_none_or(|slot| !candidate.plan.is_active(slot.index))
                })
            })
            .cloned()
            .collect();
        if !failed_manifest_tables.is_empty() {
            let failed_sources: BTreeSet<_> = failed_manifest_tables
                .iter()
                .map(|table| table.source)
                .collect();
            let live_tables = selection_tables_from_claims(&candidate.selection_claims);
            let mut surviving_names = BTreeMap::<plan::AttachKey, BTreeSet<&'static str>>::new();
            for target in candidate
                .manifest_selection_admissions
                .iter()
                .filter(|table| !failed_sources.contains(&table.source))
                .flat_map(|table| &table.targets)
                .chain(live_tables.values().flat_map(|table| &table.targets))
            {
                surviving_names
                    .entry(plan::AttachKey {
                        object: target.object,
                        file_offset: target.file_offset,
                    })
                    .or_default()
                    .insert(target.name);
            }
            let affected_keys: BTreeSet<_> = failed_manifest_tables
                .iter()
                .flat_map(|table| &table.targets)
                .map(|target| plan::AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
            let mut rollback_keys = BTreeSet::new();
            for key in affected_keys {
                let names = surviving_names.get(&key);
                let inventory = candidate.manifest_inventory_slots.get(&key);
                if inventory.is_none() && names.is_none_or(BTreeSet::is_empty) {
                    rollback_keys.insert(key);
                    continue;
                }
                let Some(slot) =
                    candidate.plan.slots.iter_mut().find(|slot| {
                        slot.object == key.object && slot.file_offset == key.file_offset
                    })
                else {
                    continue;
                };
                if let Some(inventory) = inventory {
                    slot.names.clone_from(&inventory.names);
                    slot.aliased = inventory.aliased;
                } else {
                    slot.names.clear();
                    slot.aliased = false;
                }
                if let Some(names) = names {
                    slot.names.extend(names.iter().copied().map(str::to_string));
                    slot.names.sort();
                    slot.names.dedup();
                    slot.aliased = slot.names.len() >= 2;
                }
            }
            let rollback: Vec<_> = candidate
                .plan
                .slots
                .iter()
                .filter(|slot| {
                    rollback_keys.contains(&plan::AttachKey {
                        object: slot.object,
                        file_offset: slot.file_offset,
                    }) && candidate.plan.is_active(slot.index)
                })
                .cloned()
                .collect();
            let detach_rollback_start = crate::attach::monotonic_ns();
            let detach_rollback_outcome = session.detach_failed_slots(&rollback);
            self.sync_physical_gap(session);
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "detach_rollback",
                detach_rollback_start,
                crate::attach::monotonic_ns(),
            );
            match detach_rollback_outcome {
                Ok(report) => {
                    let owners = candidate_timing_owners(&candidate);
                    self.apply_group_rebuild(&mut candidate.plan, &owners, report, &mut *outcome);
                }
                Err(_) => {
                    self.mark_partial(
                        "offline interface selection",
                        "a failed manifest selection table could not detach its successful prefix",
                    );
                }
            }
            for slot in rollback {
                candidate.plan.deactivate(slot.index);
            }
            self.mark_partial(
                "offline interface selection",
                "a manifest selection table failed indivisible attachment and was rolled back",
            );
        }
        // PC-1: a candidate whose additions never ran — a closed tick, a
        // conservative replay, a generation lost before the attach — gives
        // back the cells it allocated for them. No link ever pointed at them,
        // so no count can be in them. Kept, they burned the capture-lifetime
        // budget: every conservative replay after an ordinary process exit
        // allocated one more cell per listed-but-inactive endpoint.
        let slots_before_withdraw = candidate.plan.slots.len();
        if !new_targets_attached {
            candidate
                .plan
                .withdraw_unlinked_additions(self.plan.slots.len());
        }
        let withdrew = candidate.plan.slots.len() != slots_before_withdraw;
        record_object_skips(
            &mut candidate.plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
        let plan_reproduced = candidate.plan == self.plan;
        outcome.changed |= !plan_reproduced;
        // Publication-deferral leg 2: this commit reproduces every merge
        // input it installs, compared after all finalize mutations
        // (retirement, selection, manifest rollback, withdrawal and the
        // counter fold above) so none of them can escape the gate. The
        // plan comparison is full equality, synced fields included.
        // The deep comparisons are shared with the stability check
        // below; each side's provenance short-circuits first so plain
        // inventory candidates skip them entirely.
        let stabilizes_provenance = candidate.built_by_full_rebuild
            && !withdrew
            && candidate.plan.matches_for_stability(&self.plan);
        let commit_provenance = loader_plan.is_some();
        let (
            modules_reproduced,
            corroboration_reproduced,
            fallbacks_reproduced,
            claims_reproduced,
            tables_reproduced,
        ) = if stabilizes_provenance || commit_provenance {
            (
                candidate.modules == self.modules,
                candidate.corroboration == self.counters.corroboration,
                candidate.manifest_fallbacks == self.counters.manifest_fallbacks,
                candidate.selection_claims == self.selection_claims,
                candidate.selection_tables == self.selection_tables,
            )
        } else {
            (false, false, false, false, false)
        };
        // The pin walks differ: stability needs the whole store to
        // match, deferral only the committed pins (the derivation
        // retains merge-invisible extras). Each runs under its own
        // provenance so neither side pays for the other.
        let pins_reproduced =
            commit_provenance && Self::pins_match_for_deferral(&candidate.pinned, &self.pinned);
        let table_flags_reproduced = commit_provenance
            && Self::table_flags_match_for_deferral(&candidate.modules, &self.modules);
        let commit_reproduced = commit_provenance
            && plan_reproduced
            && modules_reproduced
            && corroboration_reproduced
            && fallbacks_reproduced
            && claims_reproduced
            && tables_reproduced
            && pins_reproduced
            && table_flags_reproduced;
        // Committing a full rebuild with no post-build withdrawal installs
        // rebuild output only when the candidate actually converged: the
        // rebuild reads committed-plan reuse state, so a commit can move it
        // (surfaces, ordinals) and the next rebuild may differ. Verify by
        // comparison instead of assuming a fixpoint.
        let stabilizes = stabilizes_provenance
            && modules_reproduced
            && corroboration_reproduced
            && fallbacks_reproduced
            && claims_reproduced
            && tables_reproduced
            && Self::pins_match_for_stability(&candidate.pinned, &self.pinned);
        if crate::run::capture_diagnostics_on()
            && candidate
                .modules
                .iter()
                .any(|module| module.scanned.view == Self::RUN_LEARNED_VIEW_ID)
        {
            eprintln!(
                "p11scope: committing candidate with run-learned tables: {} plan slots",
                candidate.plan.slots.len(),
            );
        }
        // Cached commits clone the rows unchanged: row naming is
        // identical and releases/allocations maintain the held set
        // incrementally, so the O(M+R) rebuild is skipped (INV-2) and
        // the carrier-drop cache stays qualified. Any full rebuild
        // refreshes both sets as before.
        let modules_unchanged = candidate.modules_unchanged;
        self.pinned = candidate.pinned;
        self.modules = candidate.modules;
        if modules_unchanged {
            #[cfg(test)]
            {
                self.held_refresh_skipped_for_test =
                    self.held_refresh_skipped_for_test.saturating_add(1);
            }
        } else {
            self.refresh_held_view_ids();
        }
        self.plan = candidate.plan;
        // The commit replaces the whole publication input set (plan, pins,
        // modules, and below corroboration and fallbacks) even when the plan
        // compares equal, so it dirties the inputs unconditionally.
        self.note_facts_mutated();
        // Commit point for positive rejoin proof: canonical pins/plan now
        // hold exactly what this candidate installed (post-retirement),
        // so a sweep here observes committed truth. Every refusal path
        // returns before `finalize_candidate`, and trial/isolation
        // candidates never reach it, so an uncommitted rejoin can never
        // be recorded.
        self.capture_facts
            .observe_pin_rejoins(&self.plan, &self.pinned);
        for binding in self.selection_bindings.values_mut() {
            if let Some(module) = self
                .plan
                .modules
                .iter()
                .find(|module| module.object == binding.object)
            {
                binding.provider = module.id;
            }
        }
        self.counters.corroboration = candidate.corroboration;
        self.counters.manifest_fallbacks = candidate.manifest_fallbacks;
        self.selection_claims = candidate.selection_claims;
        self.selection_tables = candidate.selection_tables;
        self.plan_rebuild_stable = stabilizes;
        // Publication deferral: a proved loader transaction whose commit
        // reproduces every merge input it installs (leg 2 above), with
        // nothing else dirtied since the last merge (leg 1: the revision
        // is still what that merge published), leaves the post-commit
        // merge inputs identical to the last merge's. The merge folds are
        // idempotent on identical inputs, so the merge and projection are
        // redundant with the batch tail's. With nothing retired or
        // unpublished, its links attached, merge inputs resolvable and no
        // newly recorded loss, invalidate the planning proof and mark the
        // revision published exactly as a no-op merge would. Anything else
        // publishes per commit, and skip recording runs on both paths.
        let skips_changed = self.record_publication_skips();
        #[cfg(not(test))]
        let deferral_disabled = false;
        #[cfg(test)]
        let deferral_disabled = self.publish_deferral_disabled();
        let defer_publication = commit_reproduced
            && revision_before_commit == self.published_facts_revision
            && self.capture_facts.staged.is_none()
            && outcome.stale_views.is_empty()
            && outcome.unpublished_views.is_empty()
            && new_targets_attached
            && !skips_changed
            && self
                .capture_facts
                .resolve_merge_inputs(
                    &self.plan,
                    &self.pinned,
                    &self.modules,
                    &self.manifests,
                    &self.manifest_ordinals,
                )
                .is_ok()
            && !deferral_disabled;
        // A failed or staged publication cannot keep an earlier planning
        // proof alive. Successful stationary loader finalization may reseed.
        self.loader_plan_cache = None;
        let publication = if defer_publication {
            // Tripwire: the only revision bump between the leg-1 snapshot
            // and this gate is the commit's own install, so a future bump
            // inserted in between fails loudly instead of deferring over
            // dirtied inputs.
            debug_assert_eq!(self.facts_revision, revision_before_commit + 1);
            self.published_facts_revision = self.facts_revision;
            Ok(())
        } else {
            self.merge_and_project_capture_facts()
        };
        outcome.disposition = candidate_publication_disposition(retired, &publication);
        // Only an accepted candidate whose attach call ran consumed the
        // learned staging: it was built from the current pins (staging
        // never runs inside a tick or an apply), so the latch clears here
        // and nowhere else. Refused, deferred and early-returning
        // refreshes, and an accept with additions blocked, leave it set.
        // A counter growth refusal ran the call: the latch clears, and the
        // unattached provider stays covered per file by the hold's
        // `provider_object_attached` and the watchdog-loss row.
        if outcome.disposition == ApplyDisposition::Accepted && attach_ran {
            self.learned_unapplied = false;
        }
        if publication.is_err() {
            // The preflight proved this for the whole candidate, so only the
            // cleaned subset can still refuse. Keep the committed state and
            // drop to conservative authority rather than unwinding.
            self.mark_partial(
                "live discovery evidence",
                "the retired candidate's provider history could not be published",
            );
        }
        if let Some((proof, plan)) = loader_plan
            && outcome.disposition == ApplyDisposition::Accepted
            && new_targets_attached
            && extra_views.is_empty()
            && self.capture_facts.staged.is_none()
            && self.facts_revision == self.published_facts_revision
            && self.facts_revision == proof.revision.saturating_add(1)
            && self.plan == proof.published_plan
            && self.discovery == proof.discovery
        {
            // Publication invalidates first. Only this proved unchanged
            // accepted transaction can carry the exact raw plan forward.
            self.loader_plan_cache = Some(LoaderPlanCache {
                revision: self.published_facts_revision,
                broad_admit: self.broad_admit,
                counter_hint: self.counter_hint,
                plan,
            });
        }
        outcome.selection_authorized &= outcome.disposition == ApplyDisposition::Accepted;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_unowned_publication(
        &mut self,
        table: ScannedTable,
        header_available: bool,
        position: usize,
        record: &DiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        subject: &str,
    ) -> Result<DiscoveryRecordOutcome, LoaderStepError> {
        self.note_publication_availability(subject, record, table.version, header_available);
        self.note_unowned_publication(subject, &table);
        if self.collected_finish_actions.is_some() {
            self.mark_partial(
                "live export discovery",
                "a publication lowered after the terminal stop was not admitted; its objects were not pinned",
            );
            return Ok(DiscoveryRecordOutcome::applied(false, false));
        }
        let mut targets = BTreeMap::<ObjectKey, String>::new();
        for entry in &table.entries {
            targets
                .entry(entry.object)
                .or_insert_with(|| entry.object_path.clone());
        }
        let mut lowered = Vec::new();
        for (key, path) in targets {
            let mut observed = table.clone();
            observed.entries.retain(|entry| entry.object == key);
            observed.unpinned.extend(table.entries.iter().filter(|entry| entry.object != key).map(|entry| Skipped {
                subject: entry.name.to_string(),
                reason: "target belongs to another observed code object; provider ownership is uncertain".to_string(),
            }));
            observed.file_offset = None;
            observed.live_return = false;
            observed.manifest_supported = false;
            observed.walk = "known_prefix";
            let view = &self.views[position];
            lowered.push(ScannedModule {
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
                exports: Vec::new(),
                tables: vec![observed],
                interfaces: Vec::new(),
            });
        }
        // Acquire-all-then-apply: every target's handle before any
        // application. On a budget wait the collected pins drop, nothing
        // applies, and the record restores for the next pass — never a
        // partial apply, never a double apply.
        let mut pinned = Vec::new();
        for module in &lowered {
            let (pins, pin_skips) = self
                .pin_lowered_module(module, position, record.hook_ts_ns)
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
            pinned.push((pins, pin_skips));
        }
        let mut changed = false;
        let mut complete = true;
        for (module, (pins, pin_skips)) in lowered.into_iter().zip(pinned) {
            let outcome = self.apply_pinned_lowered_module(
                module,
                pins,
                pin_skips,
                position,
                record.hook_ts_ns,
                session,
                additions_allowed,
                pending_views,
            )?;
            changed |= outcome.changed();
            complete &= outcome.required_complete();
        }
        Ok(DiscoveryRecordOutcome::applied(changed, complete))
    }

    /// Folds one owned record's requirements into the protection: its pid,
    /// plus the owner view of any loader context, terminal owner or
    /// selection binding it names. Unresolvable ownership sets `block_all`.
    pub(super) fn protect_queued_record(
        &self,
        queued: &QueuedDiscoveryRecord,
        protection: &mut PressureProtection,
    ) {
        let record = &queued.record;
        protection.pids.insert((record.pid_tgid >> 32) as u32);
        if record.kind == DISCOVERY_KIND_LOADER
            && !self.protect_loader_owner(
                LoaderContextId::from_case_id(record.case_id),
                &mut protection.pids,
            )
        {
            protection.block_all = true;
        }
        if let Some(owner) = queued.terminal_owner
            && !self.protect_loader_owner(owner, &mut protection.pids)
        {
            protection.block_all = true;
        }
        if record.kind == DISCOVERY_KIND_INTERFACE_RETURN {
            let narrowed = self
                .selection_bindings
                .get(&record.binding_id)
                .and_then(|binding| self.views.iter().find(|view| view.id() == binding.view))
                .is_some_and(|view| {
                    protection.pids.insert(view.pid());
                    true
                });
            if !narrowed {
                protection.block_all = true;
            }
        }
    }

    /// The lifecycle generation a record resolves against, after the scope
    /// admission check. Only cgroup scope filters through the admission
    /// ledger: system scope admits every pid without a membership check
    /// (the whole machine is in scope), while the ledger still counts
    /// unmatched exits as descendant gaps below. Shared by dispatch and by
    /// the pressure lookahead so both resolve the same owner.
    pub(super) fn admitted_lifecycle_match(
        &self,
        record: &DiscoveryRecord,
    ) -> Option<(ProcessViewId, RetirementCause)> {
        let pid = (record.pid_tgid >> 32) as u32;
        lifecycle_retirement(&self.views, pid, record.hook_ts_ns, record.kind).filter(
            |(view, _)| {
                !matches!(self.scope, Scope::Cgroup { .. })
                    || self
                        .admitted_cgroup_views
                        .get(view)
                        .is_some_and(|admission| {
                            if matches!(
                                record.kind,
                                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
                            ) {
                                admission.covers(record.hook_ts_ns, pid)
                            } else {
                                admission.pid == pid
                                    && self
                                        .views
                                        .iter()
                                        .find(|candidate| candidate.id() == *view)
                                        .is_some_and(ProcessView::still_the_same)
                            }
                        })
            },
        )
    }

    pub(super) fn dispatch_lifecycle_record(
        &mut self,
        session: &mut dyn EngineSession,
        record: &DiscoveryRecord,
        pending_views: &mut PendingViewRetirements,
    ) -> Option<ProcessViewId> {
        let pid = (record.pid_tgid >> 32) as u32;
        // Exit tap ahead of view/ledger routing: every leader exit is
        // observed even for viewless pids (--pid captures included),
        // so the tracker can free the process's semantic rows once
        // the EVENTS drain reads past the tap-time producer position.
        if matches!(
            record.kind,
            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        ) {
            self.record_all_leader_exit(pid, record.hook_ts_ns);
            self.note_exit_tap(pid, record.hook_ts_ns);
        }
        // 6.14 Option B: seed the exe-identity stash from every EXEC,
        // matched or not; a gap exit may consume it later. Disabled
        // captures ignore the record's exe words entirely.
        if record.kind == DISCOVERY_KIND_EXEC {
            self.extensive.note_exec_record(record);
            // 6.14 Option A: seed the exec timing behind the
            // late-watch rule from the same EXEC.
            self.exit_map.note_exec(pid, record.hook_ts_ns);
        }
        if let Some((view, cause)) = self.admitted_lifecycle_match(record) {
            // 7.10b: validate a target EXEC under exact-PID scope
            // before any other handling (including the owned-initial
            // acknowledgment below, which returns early).
            if record.kind == DISCOVERY_KIND_EXEC {
                self.classify_pid_target_exec(record, view);
            }
            if record.kind == DISCOVERY_KIND_EXEC && self.acknowledge_owned_initial_exec(view) {
                // The validated prearm now also serves ordinary live loader
                // discovery. Keep the existing per-load-kind classification;
                // no new link, hit, scan or timing proof is manufactured.
                self.record_loader_arm(view, false);
                // In particular, do not request inventory retirement or put
                // this acknowledgment in exec_refresh_views: it cannot excuse
                // a mismatched loader record elsewhere in this batch.
                return None;
            }
            #[cfg(feature = "h6-reexec-diagnostic")]
            if record.kind == DISCOVERY_KIND_EXEC
                && cause == RetirementCause::ExecRefresh
                && let Some(diag) = session.reexec_diagnostic()
            {
                diag.matched_exec();
                diag.note(DiagnosticPhase::Exec, DiagnosticOutcome::Begin, [None; 4]);
            }
            if matches!(
                record.kind,
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            ) {
                self.close_cgroup_admission(view, record.hook_ts_ns);
                if !self.admitted_cgroup_views.contains_key(&view) {
                    self.record_unmatched_cgroup_leader_exit(
                        record,
                        session.instance_hooks_refused(),
                    );
                }
            }
            let mut refreshed_serial = None;
            if cause == RetirementCause::ExpectedRemoval {
                // A matched leader exit ends its generation: the PID's
                // pending exe identity and exec timing are dead, so drop
                // them before a reused PID can consume them as a gap.
                self.extensive.drop_stash_for_pid(pid);
                self.exit_map.drop_exec_for_pid(pid);
                self.queue_leader_exit_assessment(view, Some(record.hook_ts_ns));
            } else {
                if let Some(admission) = self.admitted_cgroup_views.get_mut(&view) {
                    admission.closed_ns = None;
                }
                let accepted = self.request_refresh_consumed_for_matched(
                    pid,
                    crate::attach::monotonic_ns(),
                    view,
                    record.hook_ts_ns,
                );
                if record.kind == DISCOVERY_KIND_EXEC {
                    if accepted {
                        let request = self
                            .refresh_queue
                            .get_mut(&pid)
                            .expect("accepted refresh request");
                        refreshed_serial = Some(request.serial);
                        request.exec_binding = self
                            .views
                            .iter()
                            .find(|retained| retained.id() == view)
                            .and_then(|retained| {
                                session.bind_exec(retained, request.serial, record)
                            });
                        request.exec_hook_ts_ns = request
                            .exec_binding
                            .as_ref()
                            .map(|_| record.hook_ts_ns)
                            .filter(|timestamp| *timestamp != 0);
                    } else if let Some(request) = self.refresh_queue.get_mut(&pid) {
                        request.exec_binding = None;
                        request.exec_hook_ts_ns = None;
                    }
                }
                self.queue_retirement(view, cause, pending_views);
            }
            if record.kind == DISCOVERY_KIND_EXEC && cause == RetirementCause::ExecRefresh {
                // A matched EXEC may have killed this view's PID-bound static
                // links. The refresh rearms them even when the rescan
                // re-accepts the same targets; removal prunes the marker.
                self.exec_rearm_views.insert(view, refreshed_serial);
                crate::attach::reexec_diagnostic::observe!(session, |diag| {
                    diag.serial(refreshed_serial);
                    let request = self.refresh_queue.get(&pid);
                    diag.note(
                        DiagnosticPhase::Request,
                        if refreshed_serial.is_some() {
                            DiagnosticOutcome::Queued
                        } else {
                            DiagnosticOutcome::Refused
                        },
                        [
                            Some(self.refresh_queue.len() as u64),
                            Some(u64::from(request.is_some_and(|r| r.owner == Some(view)))),
                            Some(u64::from(request.is_some_and(|r| r.exec_binding.is_some()))),
                            None,
                        ],
                    );
                });
            }
            (cause == RetirementCause::ExecRefresh).then_some(view)
        } else if record.kind == DISCOVERY_KIND_EXEC
            && unmatched_exec_requests_refresh(&self.views, pid)
        {
            // An exec replaces the image whose data broke the pass.
            self.held_back.remove(&pid);
            self.request_refresh_consumed_for_record(
                pid,
                crate::attach::monotonic_ns(),
                record.hook_ts_ns,
            );
            None
        } else {
            if matches!(
                record.kind,
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            ) {
                self.record_unmatched_cgroup_leader_exit(record, session.instance_hooks_refused());
            }
            None
        }
    }

    /// Lifts a typed per-process dispatch result into the batch anyhow
    /// channel: a fatal rides through as itself (the record arm re-raises
    /// it via downcast); a per-process failure becomes a plain error the
    /// record arm settles with its existing fail + generation check +
    /// counted gap. No `.context(...)` on either: only the outermost error
    /// downcasts.
    pub(super) fn lift_dispatch_outcome(
        result: Result<DiscoveryRecordOutcome, LoaderStepError>,
    ) -> Result<DiscoveryRecordOutcome> {
        result.map_err(|error| match error {
            LoaderStepError::Fatal(fatal) => anyhow::Error::from(fatal),
            per_process => anyhow::Error::msg(per_process),
        })
    }

    pub(super) fn dispatch_discovery_record(
        &mut self,
        queued: QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        exec_refresh_views: &mut BTreeSet<ProcessViewId>,
        deferred_mismatches: &mut Vec<ProcessViewId>,
    ) -> Result<DiscoveryRecordOutcome> {
        let record = queued.record;
        self.note_group_record(&record);
        match record.kind {
            DISCOVERY_KIND_FUNCTION_LIST_RETURN | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => {
                Self::lift_dispatch_outcome(self.process_export_record(
                    &record,
                    session,
                    additions_allowed,
                    pending_views,
                ))
            }
            DISCOVERY_KIND_INTERFACE_RETURN => {
                let outcome =
                    Self::lift_dispatch_outcome(self.process_selection_record_with_session(
                        &queued,
                        session,
                        additions_allowed,
                        pending_views,
                    ))?;
                // Package F: an attributed live result also lowers through
                // the shared publication path, so equivalent factory forms
                // admit the same endpoint set. Selection runs first and
                // unchanged: its attribution decides whether lowering may
                // trust this record at all, and terminal (post-exit)
                // records never validate live memory.
                let lower = matches!(outcome, DiscoveryRecordOutcome::Applied { .. })
                    && queued.terminal_owner.is_none()
                    && queued.record.return_rv == 0
                    && queued.record.table_ptr != 0;
                let lowering = if lower {
                    Some(Self::lift_dispatch_outcome(
                        self.process_selection_lowering(
                            &queued.record,
                            session,
                            additions_allowed,
                            pending_views,
                        ),
                    )?)
                } else {
                    None
                };
                Ok(match (outcome, lowering) {
                    (
                        DiscoveryRecordOutcome::Applied {
                            changed: first,
                            required_complete: first_complete,
                        },
                        Some(DiscoveryRecordOutcome::Applied {
                            changed: second,
                            required_complete: second_complete,
                        }),
                    ) => DiscoveryRecordOutcome::applied(
                        first || second,
                        first_complete && second_complete,
                    ),
                    (DiscoveryRecordOutcome::Applied { changed, .. }, Some(_)) => {
                        DiscoveryRecordOutcome::applied(changed, false)
                    }
                    (outcome, _) => outcome,
                })
            }
            DISCOVERY_KIND_LOADER => Self::lift_dispatch_outcome(self.process_loader_record(
                queued,
                session,
                additions_allowed,
                pending_views,
                deferred_mismatches,
            )),
            DISCOVERY_KIND_EXEC
            | DISCOVERY_KIND_LEADER_EXIT
            | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
                if let Some(view) = self.dispatch_lifecycle_record(session, &record, pending_views)
                {
                    exec_refresh_views.insert(view);
                }
                Ok(DiscoveryRecordOutcome::applied(false, true))
            }
            _ => {
                self.mark_live_loss(
                    "live discovery record",
                    "a private record carried an unknown discovery kind",
                );
                Ok(DiscoveryRecordOutcome::Rejected(
                    RecordRejection::UnknownKind,
                ))
            }
        }
    }

    /// Dispatches one queued record with the batch's exact outcome
    /// accounting. Shared by the ordinary loop and by the pressure path's
    /// explicit head refusal, so a refused head keeps the honest accounting
    /// ordinary dispatch would have recorded for it.
    #[allow(clippy::too_many_arguments)]
    /// Dispatch one queued record. Returns the untouched record when a
    /// live publication waited for library handles: the caller restores
    /// it plus the unprocessed rest at the head of the pending FIFO and
    /// ends the pass.
    pub(super) fn dispatch_one_queued_record(
        &mut self,
        queued: QueuedDiscoveryRecord,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        exec_refresh_views: &mut BTreeSet<ProcessViewId>,
        deferred_mismatches: &mut Vec<ProcessViewId>,
        terminal_selection_handoffs: &mut TerminalSelectionHandoffs,
        closure: &mut PauseClosure,
        changed: &mut bool,
    ) -> Result<Option<QueuedDiscoveryRecord>> {
        self.note_record_protection(&queued.record);
        let record = queued.record;
        let origin = (queued.record.pid_tgid >> 32) as u32;
        // The restore header for a handles deferral: the record is
        // untouched, so it rides back verbatim. Cloned per dispatch;
        // the exports vec is empty on the live path, so no heap moves.
        let restore = queued.clone();
        Ok(
            match self.dispatch_discovery_record(
                queued,
                session,
                additions_allowed,
                pending_views,
                exec_refresh_views,
                deferred_mismatches,
            ) {
                Ok(DiscoveryRecordOutcome::TerminalSelectionHandoff { view, owner }) => {
                    terminal_selection_handoffs
                        .entry(owner.get())
                        .or_default()
                        .push(record);
                    self.queue_retirement(view, RetirementCause::GenerationLost, pending_views);
                    None
                }
                Ok(DiscoveryRecordOutcome::HandlesDeferred) => Some(restore),
                Ok(outcome) => {
                    *changed |= outcome.changed();
                    if !outcome.required_complete() {
                        closure.fail();
                    }
                    None
                }
                // A typed observer-fatal is never a per-record gap: re-raise it
                // so the batch aborts and the capture ends loudly. Every other
                // dispatch error settles below exactly as before.
                Err(error) if error.is::<ObserverFatal>() => return Err(error),
                Err(error) => {
                    closure.fail();
                    // The lifted per-process step rides on diagnostics (step,
                    // helper, detail); the sealed row keeps the fixed record
                    // vocabulary.
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: discovery record failed exact live resolution: {error:#}"
                        );
                    }
                    if self.record_generation_ended(origin) {
                        if record_could_publish_callable_code(&record) {
                            self.invalidate_causal_timing();
                        }
                    } else {
                        self.mark_live_loss(
                            "live discovery record",
                            "a structurally valid private record failed exact live resolution",
                        );
                    }
                    None
                }
            },
        )
    }

    pub(super) fn process_discovery_records(
        &mut self,
        session: &mut dyn EngineSession,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        additions_allowed: &mut bool,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<bool> {
        self.note_discovery_held_high_water(records.len());
        if self.pending_global_retirement.is_some() {
            // Re-park before H5 selects or rules out any pressure request.
            self.pending_discovery_records.append(records);
            closure.fail();
            return Ok(false);
        }
        // hg#2/F1: no seed at pass entry. The extraction sites that
        // own these vecs (ordinary batch, backlog quantum) seed every
        // exit in hand — including inline retained-pid exits — before
        // records dispatch, so a pass only ever re-sees seeded exits.
        // Records pulled mid-pass seed where they land instead: nested
        // diverts at the end of each pressure service pass, terminal
        // retains in `retain_terminal_batch`. The other callers cannot
        // meet a refusal with a same-pass exit (collected-finish
        // singles carry no pair, session-startup vecs meet an empty
        // queue, tick re-dispatches share the owned vec).
        // A re-parked rotation never leaks across record passes: this pass
        // sets it again only if it re-parks a head itself.
        self.pressure_rotation_pending = false;
        let mut changed = false;
        let mut named_generation_lost = false;
        let mut conservative_replay_attempted = false;
        let mut terminal_selection_handoffs = TerminalSelectionHandoffs::new();
        // Set once a service pass concludes without freeing a request slot:
        // later heads in this pass dispatch normally instead of repeating a
        // service attempt the same state just proved fruitless.
        let mut pressure_quiet = false;
        // Fresh session records diverted by service passes, oldest first.
        // They rejoin the pending queue behind every parked record.
        let mut diverted_fresh: Vec<QueuedDiscoveryRecord> = Vec::new();
        let intents = if self.collected_finish_actions.is_some() {
            // The persistent map remains the owner of the other intents.
            self.retirement_intents
                .first_key_value()
                .map(|(view, cause)| (*view, *cause))
                .into_iter()
                .collect()
        } else {
            self.retirement_intents.clone()
        };
        for (view, cause) in intents {
            pending_views
                .entry(view)
                .and_modify(|current| *current = current.merge(cause))
                .or_insert(cause);
        }
        loop {
            let mut exec_refresh_views = BTreeSet::new();
            let mut deferred_mismatches = Vec::new();
            let mut batch = std::mem::take(records).into_iter();
            while let Some(queued) = batch.next() {
                if !self.take_collected_finish_action() {
                    self.pending_discovery_records
                        .extend(std::iter::once(queued).chain(batch));
                    break;
                }
                if self.pending_global_retirement.is_some() {
                    self.pending_discovery_records
                        .extend(std::iter::once(queued).chain(batch));
                    closure.fail();
                    break;
                }
                // H-1: a spent live frame dispatches nothing more. The rest
                // waits, in ring order, at the head of the next batch. Only
                // where that cannot change a verdict: no loader mismatch
                // awaits an exec later in this vector, and no record carries
                // terminal authority.
                if deferred_mismatches.is_empty()
                    && queued.terminal_owner.is_none()
                    && self.frame_work_exhausted()
                    && batch
                        .as_slice()
                        .iter()
                        .all(|rest| rest.terminal_owner.is_none())
                {
                    self.note_frame_deferral();
                    self.pending_discovery_records
                        .extend(std::iter::once(queued).chain(batch));
                    break;
                }
                // H5 pressure: at a full request map, a head that would need
                // a new entry parks with its whole suffix in original order
                // while its episode runs one selected-request service
                // transaction per opportunity. The transaction shields every
                // view the owned records name and serves only its selected
                // request; if it frees a slot the parked prefix resumes in
                // order, otherwise the episode rotates to its next eligible
                // snapshot entry on a later opportunity. When one bounded
                // rotation rules every entry out, the head is refused exactly
                // once through ordinary dispatch and the suffix advances.
                // Never a frame deferral: deferral would suppress the
                // inventory work that frees capacity.
                if !pressure_quiet && self.pressure_head_pending(&queued) {
                    if self.collected_finish_actions.is_some() {
                        // The terminal stop takes the "rotation ruled every
                        // entry out" route: no service pass, scan, admit,
                        // evict or refresh runs here. The head is refused
                        // exactly once through ordinary dispatch with
                        // additions closed, and the suffix keeps ring order.
                        pressure_quiet = true;
                        *additions_allowed = false;
                        if let Some(deferred) = self.dispatch_one_queued_record(
                            queued,
                            session,
                            additions_allowed,
                            pending_views,
                            &mut exec_refresh_views,
                            &mut deferred_mismatches,
                            &mut terminal_selection_handoffs,
                            closure,
                            &mut changed,
                        )? {
                            // Unreachable today (publication paths check
                            // the terminal stop before pinning), but a
                            // deferral here must restore like any other.
                            let rest: Vec<QueuedDiscoveryRecord> = batch.by_ref().collect();
                            self.restore_handles_deferred(deferred, rest);
                            break;
                        }
                        self.pressure_episode_clear();
                        continue;
                    }
                    if self.frame_work_exhausted() {
                        self.note_frame_deferral();
                        self.pending_discovery_records
                            .extend(std::iter::once(queued).chain(batch));
                        break;
                    }
                    let parked: Vec<QueuedDiscoveryRecord> =
                        std::iter::once(queued).chain(batch).collect();
                    self.pressure_episode_begin(&parked[0]);
                    let protection = self.pressure_protection_for(&parked, &diverted_fresh);
                    // A failed clock is a deferral condition, never a
                    // refusal: the episode waits untouched for the next
                    // opportunity instead of manufacturing queue overflow.
                    let clock_ok = crate::attach::monotonic_ns().is_some();
                    if clock_ok && let Some(selection) = self.pressure_select_next(&protection) {
                        match self.pressure_service_pass(
                            session,
                            additions_allowed,
                            pending_views,
                            collect,
                            closure,
                            &protection,
                            selection,
                            parked.len(),
                            &mut diverted_fresh,
                        ) {
                            Ok(outcome) => {
                                changed |= outcome.changed;
                                if self.pending_global_retirement.is_none()
                                    && let Some(episode) = self.pressure_episode.as_mut()
                                {
                                    episode.ruled_out.insert(selection.pid);
                                }
                                if outcome.attempted {
                                    self.pressure_attempts =
                                        self.pressure_attempts.saturating_add(1);
                                }
                            }
                            Err(error) => {
                                // A fatal service failure keeps every
                                // undispatched record queued in ring order.
                                // The fatal entry is ruled out so a later
                                // retry never reselects it; the episode
                                // otherwise survives for that retry.
                                if let Some(episode) = self.pressure_episode.as_mut() {
                                    episode.ruled_out.insert(selection.pid);
                                }
                                self.pending_discovery_records.extend(parked);
                                self.pending_discovery_records.append(&mut diverted_fresh);
                                return Err(error);
                            }
                        }
                    }
                    self.note_discovery_held_high_water(
                        parked.len().saturating_add(diverted_fresh.len()),
                    );
                    if self.pending_global_retirement.is_some() {
                        self.pending_discovery_records.extend(parked);
                        self.pressure_rotation_pending = true;
                        closure.fail();
                        break;
                    }
                    // A service pass may have spent the frame: defer the
                    // parked prefix untouched rather than refusing work the
                    // next frame can still service.
                    if self.frame_work_exhausted() {
                        self.note_frame_deferral();
                        self.pending_discovery_records.extend(parked);
                        break;
                    }
                    if self.refresh_queue.len() < MAX_PENDING_REFRESH {
                        batch = parked.into_iter();
                        self.pressure_episode_clear();
                        continue;
                    }
                    // Rotation continues while the snapshot holds another
                    // selectable entry: the parked prefix waits in ring order
                    // for the next opportunity, with no ordinary tick behind
                    // it and retirement still shielded. A failed clock
                    // always re-parks, even with nothing selectable.
                    let protection = self.pressure_protection_for(&parked, &diverted_fresh);
                    if !clock_ok || self.pressure_select_next(&protection).is_some() {
                        self.pending_discovery_records.extend(parked);
                        self.pressure_rotation_pending = true;
                        break;
                    }
                    // One bounded rotation ruled every entry out: refuse the
                    // head exactly once. Later heads in this pass dispatch
                    // normally instead of repeating service the same state
                    // just proved fruitless.
                    pressure_quiet = true;
                    let mut parked = parked.into_iter();
                    let head = parked
                        .next()
                        .expect("a parked prefix always holds its head");
                    batch = parked;
                    if let Some(deferred) = self.dispatch_one_queued_record(
                        head,
                        session,
                        additions_allowed,
                        pending_views,
                        &mut exec_refresh_views,
                        &mut deferred_mismatches,
                        &mut terminal_selection_handoffs,
                        closure,
                        &mut changed,
                    )? {
                        let rest: Vec<QueuedDiscoveryRecord> = batch.by_ref().collect();
                        self.restore_handles_deferred(deferred, rest);
                        break;
                    }
                    self.pressure_episode_clear();
                    continue;
                }
                if let Some(deferred) = self.dispatch_one_queued_record(
                    queued,
                    session,
                    additions_allowed,
                    pending_views,
                    &mut exec_refresh_views,
                    &mut deferred_mismatches,
                    &mut terminal_selection_handoffs,
                    closure,
                    &mut changed,
                )? {
                    // A live publication waited for library handles: the
                    // untouched record plus the unprocessed rest restore
                    // at the head of the pending FIFO with one wait gap,
                    // and the pass ends for the next record pass.
                    let rest: Vec<QueuedDiscoveryRecord> = batch.by_ref().collect();
                    self.restore_handles_deferred(deferred, rest);
                    break;
                }
            }
            // Diverted fresh records join the pending queue behind anything
            // the frame deferred: they are newer than every parked record.
            self.pending_discovery_records.append(&mut diverted_fresh);
            self.settle_deferred_loader_mismatches(deferred_mismatches, &exec_refresh_views);
            if self.pending_global_retirement.is_some() {
                closure.fail();
                break;
            }
            // A terminal opportunity never turns a single dispatched original
            // into an unbounded retirement pass. Its persistent intents remain
            // beside the same Engine for a later opportunity.
            if self.collected_finish_actions == Some(0) {
                for (view, cause) in std::mem::take(pending_views) {
                    self.retirement_intents
                        .entry(view)
                        .and_modify(|old| *old = old.merge(cause))
                        .or_insert(cause);
                }
                break;
            }
            self.promote_stale_execs(pending_views);
            if pending_views.is_empty() {
                if self.collected_finish_actions.is_some() {
                    // Rejections or a named first retirement ask the barrier
                    // for one bounded graph; anything else settles here (§1.4).
                    if self.take_collected_finish_action() {
                        if !self.pending_rejected_keys.is_empty()
                            || self
                                .pending_retirements
                                .first()
                                .is_some_and(|view| self.names_view_bounded(*view))
                        {
                            // Reported as progressed (item 15).
                            self.collected_graph_requested = true;
                        } else {
                            changed |= self.settle_unreferenced_collected_retirement();
                        }
                    }
                    break;
                }
                if (self.pending_rejected_keys.is_empty() && self.pending_retirements.is_empty())
                    || conservative_replay_attempted
                {
                    break;
                }
                conservative_replay_attempted = true;
                if !self.take_collected_finish_action() {
                    break;
                }
                let outcome =
                    self.replay_pending_conservative(session, additions_allowed, pending_views);
                closure.observe_apply(&outcome);
                // A batch that replays a retirement or a rejection never
                // confirms pause completeness. That verdict is the closure's
                // alone: the tick's additions stay open for unrelated
                // generations (U-07).
                closure.fail();
                changed |= outcome.changed;
                if outcome.retains_intent() && pending_views.is_empty() {
                    break;
                }
            }
            for (view, mut cause) in std::mem::take(pending_views) {
                if !self.take_collected_finish_action() {
                    self.retirement_intents
                        .entry(view)
                        .and_modify(|old| *old = old.merge(cause))
                        .or_insert(cause);
                    continue;
                }
                if let Some(next) = pending_views.remove(&view) {
                    cause = cause.merge(next);
                }
                if let Some(persistent) = self.retirement_intents.get(&view).copied() {
                    cause = cause.merge(persistent);
                }
                if self.collected_finish_actions.is_some() && self.names_view_bounded(view) {
                    // Until the actual conservative graph/native continuation
                    // can dispose these inputs, refuse BEFORE context mutation,
                    // ProcessView removal, scan-input pruning or ID release.
                    // The request asks the barrier for one bounded graph (§1.4).
                    self.collected_graph_requested = true;
                    self.retirement_intents
                        .entry(view)
                        .and_modify(|old| *old = old.merge(cause))
                        .or_insert(cause);
                    continue;
                }
                let Some(retained) = self.views.iter().find(|candidate| candidate.id() == view)
                else {
                    self.retirement_intents.remove(&view);
                    self.ready_expected_removals.remove(&view);
                    // Deferred reclamation: the intent was the reason this ID
                    // stayed allocated past the tick that dropped its view
                    // (`release_unadmitted_views`). With the intent settled,
                    // the ID returns to the pool when modules and pin claims
                    // do not name it — the `still_named` check minus the
                    // intent — instead of leaking one per such event. A
                    // double release is a silent no-op.
                    let still_named = self
                        .modules
                        .iter()
                        .any(|module| module.scanned.view == view)
                        || self.pinned.view_claims(view).is_some();
                    if !still_named {
                        self.release_view_id(view);
                    }
                    continue;
                };
                let retained_pid = retained.pid();
                // H5 pressure: a service pass never refreshes or retires a
                // view whose old contexts an undispatched parked record may
                // still need. The persistent intent survives this deferral
                // and retries after the parked prefix is dispatched.
                if self.pressure_view_shielded(retained_pid) {
                    continue;
                }
                // H5 pressure: a selected transaction retires only the
                // selected pid's views. Unrelated persistent intents are
                // not whole-scope work for this pass; they retry after
                // the parked prefix is dispatched.
                if self
                    .pressure_selected
                    .is_some_and(|selected| retained_pid != selected.pid)
                {
                    continue;
                }
                // A frame-budget deferral must not let EXEC refresh retire
                // a context still needed by this view's collected records.
                // The persistent intent is retried after their dispatch.
                // Exit/generation-loss retirement keeps its terminal handoff
                // path; unrelated views remain eligible for retirement.
                if cause == RetirementCause::ExecRefresh
                    && self
                        .pending_discovery_records
                        .iter()
                        .any(|queued| (queued.record.pid_tgid >> 32) as u32 == retained.pid())
                {
                    continue;
                }
                let ready = if self.ready_expected_removals.contains(&view)
                    && cause == RetirementCause::ExpectedRemoval
                {
                    Ok(true)
                } else {
                    retirement_ready(cause, retained)
                };
                match ready {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        closure.fail();
                        *additions_allowed = false;
                        self.mark_live_loss(
                            "live discovery lifecycle",
                            &format!(
                                "the original process pin could not prove expected exit; retirement remains queued: {error}"
                            ),
                        );
                        continue;
                    }
                }
                if cause == RetirementCause::ExpectedRemoval {
                    self.close_owned_selection_for_view(view);
                }
                let (retirement_changed, complete) = self.retire_loader_contexts(
                    view,
                    &mut terminal_selection_handoffs,
                    session,
                    additions_allowed,
                    pending_views,
                    collect,
                    closure,
                )?;
                if let Some(next) = pending_views.remove(&view) {
                    cause = cause.merge(next);
                }
                if let Some(persistent) = self.retirement_intents.get(&view).copied() {
                    cause = cause.merge(persistent);
                }
                named_generation_lost |=
                    cause == RetirementCause::GenerationLost && matches!(self.scope, Scope::Pid(_));
                changed |= retirement_changed;
                if !complete {
                    continue;
                }
                // Retirement can finish after a consumed EXEC failed to queue
                // its rescan. Keep that intent until a retry fits; no new
                // producer record was lost by this retry. Leave inventory
                // running so it can free capacity instead of deferring the
                // whole frame behind the full queue.
                if cause == RetirementCause::ExecRefresh
                    && !self.refresh_queue.contains_key(&retained_pid)
                {
                    if self.refresh_queue.len() >= MAX_PENDING_REFRESH {
                        continue;
                    }
                    if !self.request_refresh(retained_pid, crate::attach::monotonic_ns()) {
                        continue;
                    }
                }
                // The conservative replay this queues drops every pin the view
                // owns. That is right for a generation that is gone, and wrong
                // for an `ExecRefresh`, which keeps its view and rescans the
                // same live generation: dropping its pins re-pins the same
                // provider under a fresh ID, so a second full slot set is
                // allocated for targets that already have one.
                let ended = if cause == RetirementCause::ExpectedRemoval
                    && matches!(self.scope, Scope::Pid(pid) if pid == retained_pid)
                    && self.ended_pid_retirement.is_none()
                {
                    let slots: Vec<_> = self
                        .plan
                        .slots
                        .iter()
                        .filter(|slot| session.has_slot_link(slot.index))
                        .cloned()
                        .collect();
                    self.views
                        .iter()
                        .find(|owner| owner.id() == view)
                        .and_then(|owner| session.prepare_ended_pid_retirement(owner, &slots))
                } else {
                    None
                };
                if cause != RetirementCause::ExecRefresh {
                    self.pending_retirements.insert(view);
                }
                self.retirement_intents.remove(&view);
                self.ready_expected_removals.remove(&view);
                if cause == RetirementCause::ExpectedRemoval {
                    self.close_cgroup_admission_at_removal(view);
                    self.settle_leader_exits_at_removal([view]);
                    if let Some(index) = self.views.iter().position(|owner| owner.id() == view) {
                        let owner = self.views.remove(index);
                        self.settle_exit_rescan_at_removal(&owner);
                        // Ready ExpectedRemoval: every scanned mapper
                        // exited or provably left the scope — the pin
                        // proved the exit, or a complete walk proved the
                        // departure (the ready bypass above).
                        self.exit_proven_views.insert(view);
                        self.note_ended_loader_origin(&owner);
                        if let Some(proof) = ended {
                            self.ended_pid_retirement =
                                Some(PendingEndedPidRetirement { owner, proof });
                        }
                        self.release_view_id(view);
                    }
                    self.scan_inputs.remove(&view);
                    self.arm_expected_target_exit(view);
                }
                conservative_replay_attempted = false;
            }
        }
        let refused_handoffs = std::mem::take(&mut terminal_selection_handoffs)
            .into_values()
            .flatten()
            .collect::<Vec<_>>();
        self.reject_terminal_selection_handoffs(refused_handoffs, closure);
        self.finalize_expected_target_exit();
        if named_generation_lost {
            let witness = self
                .counters
                .object_skips
                .iter()
                .find(|skip| {
                    skip.subject == "live discovery generation"
                        && skip.reason.starts_with("a retained process generation changed and was scheduled for conservative cleanup;")
                })
                .map_or("enqueue witness unavailable", |skip| skip.reason.as_str());
            bail!(
                "the named process generation changed during live discovery; {witness}; cancel_now={} mutation_stopped={}",
                self.cancellation_requested(),
                session.mutation_stopped(),
            );
        }
        Ok(changed)
    }

    /// Whether per-commit publication deferral is disabled. Tests only:
    /// production always defers proved-unchanged loader transactions. The
    /// per-engine flag drives the equivalence twin; the process-wide
    /// environment variable reruns whole suites against full publication.
    #[cfg(test)]
    pub(super) fn publish_deferral_disabled(&self) -> bool {
        static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *DISABLED.get_or_init(|| std::env::var_os("P11SCOPE_DISABLE_PUBLISH_DEFERRAL").is_some())
            || self.disable_publish_deferral_for_test
    }

    #[cfg(test)]
    pub(crate) fn set_disable_publish_deferral_for_test(&mut self, disabled: bool) {
        self.disable_publish_deferral_for_test = disabled;
    }

    /// Whether the Final candidate may reuse the tick's First build when
    /// every input and state fence still matches. Tests only as a gate:
    /// production always reuses. The per-engine flag drives the
    /// equivalence twins; the process-wide environment variable reruns
    /// whole suites against the reuse path.
    #[cfg(test)]
    pub(super) fn candidate_reuse_enabled(&self) -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        self.candidate_reuse_for_test.unwrap_or_else(|| {
            *ENABLED.get_or_init(|| std::env::var_os("P11SCOPE_ENABLE_CANDIDATE_REUSE").is_some())
        })
    }

    #[cfg(test)]
    pub(crate) fn set_enable_candidate_reuse_for_test(&mut self, enabled: bool) {
        self.candidate_reuse_for_test = Some(enabled);
    }

    /// Drains private discovery records into owned storage, drops the map
    /// borrow, then applies identity/link transactions. Callers synchronize
    /// semantic consumers immediately when this reports a plan change, before
    /// draining the ordinary event ring.
    pub fn drain_discovery(&mut self, session: &mut Session) -> Result<bool> {
        self.note_graph_inputs_mutated();
        self.drain_discovery_from(session)
    }

    /// A framed discovery pass: the ring always drains, and any records,
    /// malformed items, queued work, or pid scope upgrades to the full
    /// pass same-frame — loader events are never delayed. Only a quiet
    /// sweep-driven frame skips the inventory, unless `force_full`
    /// (the run loop's periodic full frame) says otherwise.
    pub fn drain_discovery_shallow(
        &mut self,
        session: &mut Session,
        force_full: bool,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        self.drain_discovery_shallow_from(session, force_full)
    }

    pub(crate) fn drain_discovery_shallow_from(
        &mut self,
        session: &mut dyn EngineSession,
        force_full: bool,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let (records, malformed, _fresh_blocked) = self.collect_frame_discovery(session)?;
        if force_full || !records.is_empty() || malformed != 0 || !self.discovery_shallow_idle() {
            return self.with_live_frame(|engine| {
                engine.apply_discovery_batch(session, records, malformed)
            });
        }
        Ok(false)
    }

    /// Applies discovery records staged during stop-gate quiescence: the
    /// exact prefix, without admitting new producers. Follow-up collects
    /// drain the ring as today; anything they take is pre-Q (or the
    /// terminal Q-drain flags it).
    pub(crate) fn apply_quiesced_discovery(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
    ) -> Result<bool> {
        self.apply_quiesced_discovery_observed(
            session,
            records,
            malformed,
            &mut |_: &DiscoveryRecord| {},
            &mut |_: u64| {},
        )
    }

    /// The quiesced apply with K0 tail observation: the follow-up
    /// nested pulls ride to the observer (the staged prefix is the
    /// caller's — it already holds those records).
    pub(crate) fn apply_quiesced_discovery_observed<F, G>(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        mut observe_record: F,
        mut observe_malformed: G,
    ) -> Result<bool>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        self.note_graph_inputs_mutated();
        let nested_budget =
            Cell::new(self.shared_allowance_remaining(
                session,
                records.len().saturating_add(malformed as usize),
            ));
        let mut collect = |session: &mut dyn EngineSession| {
            Self::nested_pull_capped_observed(
                session,
                &nested_budget,
                &mut observe_record,
                &mut observe_malformed,
            )
        };
        Ok(self
            .apply_discovery_batch_with(
                session,
                records,
                malformed,
                false,
                false,
                &mut collect,
                None,
            )?
            .changed)
    }

    /// A quantum stop is backlog, not failure: the exact prefix is applied now
    /// and the rest stays on the ring for the next tick, which the run loop's
    /// duration/signal checks precede. Overflow in between is the producer's
    /// `ring_loss`, read with every batch.
    pub(crate) fn drain_discovery_from(&mut self, session: &mut dyn EngineSession) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let (records, malformed, _fresh_blocked) = self.collect_frame_discovery(session)?;
        self.with_live_frame(|engine| engine.apply_discovery_batch(session, records, malformed))
    }

    /// One nested pull through the shared allowance: at most one work
    /// quantum and never past `budget`, which the caller seeds from
    /// `shared_allowance_remaining` and every nested pull consumes from.
    /// An empty observation is genuine (the pull reached the queue end);
    /// a quantum stop with allowance left is backlog; an allowance stop
    /// is capacity-blocked. All three keep their exact prefix; none is
    /// ever complete evidence.
    pub(super) fn nested_pull_capped(
        session: &mut dyn EngineSession,
        budget: &Cell<usize>,
    ) -> Result<(Vec<DiscoveryRecord>, u64)> {
        match Self::collect_discovery_records_budgeted(
            session,
            budget,
            LIVE_DISCOVERY_DRAIN_QUANTUM,
        ) {
            Ok((records, malformed, true)) => Ok((records, malformed)),
            Ok((records, malformed, false)) => {
                // A full quantum with more pullable (budget or staged
                // transfers left) is backlog; anything else stopped at
                // the allowance with the queue not observed empty.
                let pulled_full_quantum = records.len().saturating_add(malformed as usize)
                    >= LIVE_DISCOVERY_DRAIN_QUANTUM;
                if pulled_full_quantum && (budget.get() > 0 || session.staged_discovery_len() > 0) {
                    Err(IncompleteTerminalDrain::backlog(records, malformed).into())
                } else {
                    Err(IncompleteTerminalDrain::capacity_blocked(records, malformed, 0).into())
                }
            }
            Err(error) => Err(error),
        }
    }

    /// One nested pull with K0 tail observation: the pulled records and
    /// malformed count ride to the observer before the caller sees them.
    /// Err prefixes (backlog/capacity/failure) are observed too — they
    /// are already off the ring — then re-wrapped unchanged.
    pub(super) fn nested_pull_capped_observed<F, G>(
        session: &mut dyn EngineSession,
        budget: &Cell<usize>,
        observe_record: &mut F,
        observe_malformed: &mut G,
    ) -> Result<(Vec<DiscoveryRecord>, u64)>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        match Self::nested_pull_capped(session, budget) {
            Ok((records, malformed)) => {
                for record in &records {
                    observe_record(record);
                }
                if malformed > 0 {
                    observe_malformed(malformed);
                }
                Ok((records, malformed))
            }
            Err(error) => match error.downcast::<IncompleteTerminalDrain>() {
                Ok(incomplete) => {
                    for record in &incomplete.records {
                        observe_record(record);
                    }
                    if incomplete.malformed > 0 {
                        observe_malformed(incomplete.malformed);
                    }
                    Err(anyhow::Error::new(incomplete))
                }
                Err(error) => Err(error),
            },
        }
    }

    /// One between-frames backlog opportunity: at most one 256-item
    /// ordinary dispatch quantum from the retained FIFO (pending first,
    /// then staged transfers plus fresh room) or one selected
    /// pressure-service transaction. A backlog pass never rearms or
    /// claims an owned pause, never touches the frame clock or counter,
    /// never reads aggregate maps or renders, and never runs an ordinary
    /// whole-scope tick. It reuses the frame's 200 ms work budget and
    /// checkpoints, scoped to the opportunity.
    /// Restore records at the head of the pending FIFO in their original
    /// order with one bulk move instead of one front insertion per record
    /// (each insertion memmoves the whole queue).
    pub(super) fn prepend_pending_records(&mut self, front: Vec<QueuedDiscoveryRecord>) {
        prepend_queued_records(&mut self.pending_discovery_records, front);
    }

    pub(crate) fn apply_discovery_batch(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        // Every nested pull in this batch shares one budget seeded from
        // the shared allowance beside the batch-local records.
        let nested_budget =
            Cell::new(self.shared_allowance_remaining(
                session,
                records.len().saturating_add(malformed as usize),
            ));
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        self.apply_discovery_batch_with(
            session,
            records,
            malformed,
            true,
            false,
            &mut collect,
            None,
        )
        .map(|outcome| outcome.changed)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_discovery_batch_with(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        additions_allowed: bool,
        terminal_dispatch: bool,
        collect: &mut DiscoveryCollector<'_>,
        deadline: Option<u64>,
    ) -> Result<DiscoveryBatchOutcome> {
        self.note_graph_inputs_mutated();
        self.continuity_deferred = false;
        // A new pass restores the refresh relief sweep.
        self.refresh_queue.begin_pass();
        // Renew the capture work interval at this batch boundary
        // (controller ruling 11:38): the work ceiling is a renewing
        // budget, never a capture-lifetime sticky stop. When the
        // previous interval exhausted it, file the one deduped named
        // gap; the new interval retries with a fresh allowance.
        if self.budget.pass_owner().end_pass().is_some() {
            self.note_object_skips(vec![Skipped {
                subject: WORK_INTERVAL_GAP_SUBJECT.into(),
                reason: WORK_INTERVAL_GAP_REASON.into(),
            }]);
        }
        self.budget.set_deadline(deadline);
        let result = self.apply_discovery_batch_inner(
            session,
            records,
            malformed,
            additions_allowed,
            terminal_dispatch,
            collect,
        );
        self.budget.set_deadline(None);
        result
    }

    pub(super) fn apply_discovery_batch_inner(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        additions_allowed: bool,
        terminal_dispatch: bool,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<DiscoveryBatchOutcome> {
        // One shared teardown-deferral budget for this batch: the record
        // and loader phases below scan before the inventory tick's own
        // window (which is also conditional on the tick running), so the
        // pass owns its budget here or loader scans inherit the previous
        // tick's spent budget and file false loud gaps on busy hosts.
        self.begin_teardown_pass();
        self.charge_discovery_drain(records.len(), malformed);
        self.held_records = if self.pause_owned_batch {
            records.iter().map(held_record_key).collect()
        } else {
            BTreeSet::new()
        };
        let mut queued = std::mem::take(&mut self.pending_discovery_records);
        queued.extend(records.into_iter().map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }));
        self.record_malformed_discovery(malformed);
        let queued = match begin_discovery_batch(queued, self.update_counter_snapshot(session)) {
            Ok(records) => records,
            Err((error, records)) => {
                self.pending_discovery_records = records;
                if terminal_dispatch {
                    let mut no_additions = false;
                    let mut terminal_closure = PauseClosure::new(false);
                    self.retry_terminal_predispatch_failure(
                        &mut no_additions,
                        &mut terminal_closure,
                    );
                }
                return Err(error);
            }
        };
        if self.poll_global_retirement_barrier(session).is_some() {
            self.pending_discovery_records = queued;
            self.held_records.clear();
            self.publish_batch_tail(false)?;
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: false,
            });
        }
        // Only an actual ordinary frame can discharge the owed frame; a
        // backlog poll and consuming the run hint cannot make it disappear.
        self.global_retirement_frame_owed = false;
        let fallback_due: BTreeSet<_> = self.pending_loader_scans.keys().copied().collect();
        let loader_arm_due = self.pending_loader_arm_scans.clone();
        let mut records = queued;

        let retained_pids: BTreeSet<_> = self.views.iter().map(ProcessView::pid).collect();
        self.prune_group_last_records(&retained_pids);
        self.note_session_probe_scope(session);
        // hg#2: seed the full in-hand vec before the extraction below
        // splits it; inline retained-pid exits never join the deferred
        // subset, so seeding after the split would miss them.
        self.preseed_exit_order_ledger(&records);
        let mut deferred_exits = Vec::new();
        if self.admits_generations() {
            // Move-only: the deferred exits move out in encounter order;
            // both sides keep their original relative order.
            // 6.14 Option A: kind 7 defers like kind 6, so admission
            // and coalescing see it in the same pass.
            deferred_exits.extend(records.extract_if(.., |queued| {
                let record = &queued.record;
                matches!(
                    record.kind,
                    DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
                ) && !retained_pids.contains(&((record.pid_tgid >> 32) as u32))
            }));
        }

        let mut additions_allowed = additions_allowed;
        let mut closure = PauseClosure::new(additions_allowed && malformed == 0);
        let mut pending_views = PendingViewRetirements::new();
        let leader_exit_assessments = self.pending_leader_exit_views.clone();
        self.settle_leader_exit_assessments(
            &leader_exit_assessments,
            &mut pending_views,
            &mut additions_allowed,
            &mut closure,
        );
        let mut changed = self.process_discovery_records(
            session,
            &mut records,
            &mut pending_views,
            &mut additions_allowed,
            collect,
            &mut closure,
        )?;
        records.extend(deferred_exits);
        if self.pending_global_retirement.is_some() {
            self.pending_discovery_records.append(&mut records);
            self.publish_batch_tail(changed)?;
            return Ok(DiscoveryBatchOutcome {
                changed,
                required_complete: false,
            });
        }
        if terminal_dispatch
            && let Some(terminal_changed) = self.continue_terminal_batch(
                session,
                &mut additions_allowed,
                &mut pending_views,
                collect,
                &mut closure,
            )?
        {
            changed |= terminal_changed;
        }
        // Typed choke (fix2): per-process failures gap inside the service;
        // only a typed observer-fatal `?`s into the batch channel (no
        // `.context(...)`: the loop boundary downcasts it back).
        let fallback = self.service_pending_loader_scans(
            fallback_due,
            session,
            &mut additions_allowed,
            &mut pending_views,
        )?;
        changed |= fallback.changed();
        if !fallback.required_complete() {
            closure.fail();
        }
        if !pending_views.is_empty() {
            changed |= self.process_discovery_records(
                session,
                &mut Vec::new(),
                &mut pending_views,
                &mut additions_allowed,
                collect,
                &mut closure,
            )?;
        }
        if self.frame_deadline_ns.is_some()
            && !terminal_dispatch
            && !self.pause_owned_batch
            && matches!(self.scope, Scope::Pid(_))
        {
            let catchup = self.service_loader_arm_scans(
                loader_arm_due,
                session,
                &mut additions_allowed,
                &mut pending_views,
                !records.is_empty(),
            )?;
            changed |= catchup.changed();
            if !catchup.required_complete() {
                closure.fail();
            }
        }
        // A frame that deferred records runs no inventory pass: the next
        // frame dispatches them first, then refreshes (H-1). A head
        // episode awaiting another rotation opportunity likewise runs no
        // ordinary whole-scope tick behind its parked prefix: the next
        // opportunity services the next snapshot entry first.
        // Starvation bound: after `MAX_DEFERRED_LIVE_FRAMES` consecutive
        // deferring live frames (deferred records, or a tick that deferred
        // its own arming or export attach), this frame's tick runs anyway
        // and to completion, past the spent frame budget (its own deep-scan
        // quantum and admission bound still apply), with every view a
        // queued record names shielded. Queued records keep their ring
        // order for the next frame.
        let live_frame = self.frame_deadline_ns.is_some()
            && !terminal_dispatch
            && !self.pause_owned_batch
            && self.collected_finish_actions.is_none();
        let tick_blocked = self.frame_deferred || self.pressure_rotation_pending;
        let starved = live_frame && self.deferred_live_frames >= MAX_DEFERRED_LIVE_FRAMES;
        if self.pending_retirements.is_empty()
            && self.pending_rejected_keys.is_empty()
            && (!tick_blocked || starved)
        {
            let mut tick_now = crate::attach::monotonic_ns;
            if starved {
                self.starvation_ticks = self.starvation_ticks.saturating_add(1);
                let saved_deadline = self.frame_deadline_ns;
                let saved_protection = self.pressure_protection.clone();
                let mut protection = self.pressure_protection_for(&records, &[]);
                protection
                    .pids
                    .extend(saved_protection.pids.iter().copied());
                protection.block_all |= saved_protection.block_all;
                self.pressure_protection = protection;
                self.starvation_tick_active = true;
                // Keep the operator-stop check; lift only the time budget.
                self.frame_deadline_ns = Some(u64::MAX);
                let result = self.refresh_inventory(
                    session,
                    &mut additions_allowed,
                    &mut records,
                    &mut pending_views,
                    collect,
                    &mut closure,
                    &mut tick_now,
                );
                self.frame_deadline_ns = saved_deadline;
                self.starvation_tick_active = false;
                self.pressure_protection = saved_protection;
                self.deferred_live_frames = 0;
                changed |= result?;
            } else {
                changed |= self.refresh_inventory(
                    session,
                    &mut additions_allowed,
                    &mut records,
                    &mut pending_views,
                    collect,
                    &mut closure,
                    &mut tick_now,
                )?;
            }
        }
        if !records.is_empty() {
            changed |= self.process_discovery_records(
                session,
                &mut records,
                &mut pending_views,
                &mut additions_allowed,
                collect,
                &mut closure,
            )?;
        }
        if live_frame && !starved {
            // Count the block this frame actually suffered, not only the
            // state the tail record pass leaves behind: that pass resets
            // `pressure_rotation_pending` at its start, so a small batch
            // whose first pass parked a head (blocking the tick) and
            // whose tail pass then ran clean would otherwise reset the
            // starvation counter every frame and the bound would never
            // fire — under sustained churn the inventory tick then runs
            // ~never while newcomers wait unboundedly.
            self.deferred_live_frames =
                if tick_blocked || self.frame_deferred || self.pressure_rotation_pending {
                    self.deferred_live_frames.saturating_add(1)
                } else {
                    0
                };
        }
        self.publish_batch_tail(changed)?;
        Ok(DiscoveryBatchOutcome {
            changed,
            required_complete: closure.required_complete() && additions_allowed,
        })
    }
}

#[cfg(test)]
impl Engine {
    /// The deadline most recently installed into the capture work budget by a
    /// batch apply; the end-of-batch clear does not erase it.
    pub(crate) fn installed_budget_deadline_for_test(&self) -> Option<u64> {
        self.budget.pass_owner_ref().installed_deadline_for_test()
    }

    #[cfg(test)]
    pub(crate) fn malformed_discovery_for_test(&self) -> u64 {
        self.malformed_discovery
    }

    pub(crate) fn unvalidated_discovery_for_test(&self) -> u64 {
        self.discovery_truncated
    }

    pub(crate) fn pending_discovery_records_for_test(&self) -> usize {
        self.pending_discovery_records.len()
    }

    /// Feed the same decoded fixture original through actual H-1 ingestion.
    /// Exhausting this frame parks its record before dispatch; no test helper
    /// writes the retained queue or the lifecycle processing result directly.
    pub(crate) fn defer_finish_discovery_for_test(
        &mut self,
        record: DiscoveryRecord,
    ) -> Result<()> {
        let previous_budget = self.frame_work_budget_ns;
        self.frame_work_budget_ns = 0;
        let mut session = session_fixture::ScriptedSession::with_records([record], 0);
        let result = self.drain_discovery_from(&mut session);
        self.frame_work_budget_ns = previous_budget;
        result.map(|_| ())
    }
}

pub(super) fn extend_occurrences<T: Clone + PartialEq>(retained: &mut Vec<T>, incoming: Vec<T>) {
    let mut seen = Vec::new();
    for item in incoming {
        let occurrence = seen.iter().filter(|known| *known == &item).count();
        if retained.iter().filter(|known| *known == &item).count() <= occurrence {
            retained.push(item.clone());
        }
        seen.push(item);
    }
}

/// The union of two source sets in the one order the schema allows:
/// `scan`, `manifest`, `prearm` subsets in that canonical order
/// (docs/schema/observed-profile-v2.md, "in that canonical order",
/// extended by packet 6.13). This is the order `PinnedObjects::sources`
/// already emits; a union that appends in arrival order does not, and a
/// manifest-first module the scan only reaches later renders the illegal
/// `["manifest", "scan"]`.
pub(super) fn canonical_sources(
    retained: &[&'static str],
    incoming: &[&'static str],
) -> Vec<&'static str> {
    ["scan", "manifest", "prearm"]
        .into_iter()
        .filter(|source| retained.contains(source) || incoming.contains(source))
        .collect()
}

/// Merges one snapshot's `objects[]` into the retained set. `objects[]` is
/// "every object this module's planned slots attach into" — one entry per
/// object — and each snapshot already holds one entry per object. A later
/// snapshot of the *same* object with a grown source set is that object
/// described better, not a second object, so it coalesces rather than
/// accumulating. Entries that differ in anything but `sources` are left
/// distinct: this merge unions ownership, it never discards an identity fact.
pub(super) fn merge_object_summaries(
    retained: &mut Vec<render::ObjectSummary>,
    incoming: Vec<render::ObjectSummary>,
) {
    let identity = |object: &render::ObjectSummary| render::ObjectSummary {
        sources: Vec::new(),
        ..object.clone()
    };
    for object in incoming {
        match retained
            .iter_mut()
            .find(|known| identity(known) == identity(&object))
        {
            Some(known) => known.sources = canonical_sources(&known.sources, &object.sources),
            None => retained.push(object),
        }
    }
}

pub(super) fn merge_discovered_module(
    retained: &mut render::DiscoveredModule,
    incoming: render::DiscoveredModule,
) {
    merge_object_summaries(&mut retained.objects, incoming.objects);
    extend_occurrences(&mut retained.tables, incoming.tables);
    extend_occurrences(&mut retained.skipped, incoming.skipped);
    retained.interfaces = retained.interfaces.max(incoming.interfaces);
    retained.corroborated |= incoming.corroborated;
    retained.sources = canonical_sources(&retained.sources, &incoming.sources);
    for outcome in incoming.corroboration {
        if !retained.corroboration.contains(&outcome) {
            retained.corroboration.push(outcome);
        }
    }
    // The incoming snapshot's interval state supersedes: a module that lost
    // its pre-arm source is genuinely unwatched, and a live watch's current
    // state is always fresher than the retained one. The deciding admission
    // class likewise supersedes when present: early evidence may show a
    // closure array as heuristic/corroborated before all its lookalike
    // tables decode, and the retained record must end at the deciding
    // class, never the first impression. Attach keys only move
    // forward into set, never back to unset: assembly runs once at capture
    // end, and a later snapshot must not clobber assembled keys with `None`.
    if incoming.admission_class.is_some() {
        retained.admission_class = incoming.admission_class;
    }
    retained.watch = incoming.watch;
    if incoming.attached_at_ns.is_some() {
        retained.attached_at_ns = incoming.attached_at_ns;
    }
    if incoming.unobserved_windows.is_some() {
        retained.unobserved_windows = incoming.unobserved_windows;
    }
    if incoming.first_attached_at_ns.is_some() {
        retained.first_attached_at_ns = incoming.first_attached_at_ns;
    }
    if incoming.first_attach_points.is_some() {
        retained.first_attach_points = incoming.first_attach_points;
    }
    // The loader note only moves forward into set, like the attach keys:
    // a learned module stays learned however many snapshots merge.
    if incoming.first_loaded_by.is_some() {
        retained.first_loaded_by = incoming.first_loaded_by;
    }
}

pub(super) struct PendingEndedPidRetirement {
    pub(super) owner: ProcessView,
    pub(super) proof: crate::attach::EndedPidRetirement,
}

/// Test-only clone of one pre-mutation candidate: the pins and modules an
/// entry built, as `apply_candidate` received them.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct CapturedCandidateForTest {
    pub(crate) pinned: PinnedObjects,
    pub(crate) modules: Vec<ReconciledModule>,
}

pub(super) struct LoaderPlanCache {
    pub(super) revision: u64,
    pub(super) broad_admit: bool,
    pub(super) counter_hint: bool,
    pub(super) plan: plan::AttachPlan,
}

pub(super) fn candidate_publication_disposition(
    retired: bool,
    publication: &Result<()>,
) -> ApplyDisposition {
    if retired || publication.is_err() {
        ApplyDisposition::ConservativeRetirement
    } else {
        ApplyDisposition::Accepted
    }
}

/// Corroboration facts staged across the Facts phase (§1.8). Every
/// buffer is measured, reserved and filled strided; `storage` holds one
/// lease per reservation. Index buffers (`module_by_object`,
/// `module_objects`, `live_views`, `module_provider_objects`,
/// `slot_index`) keep per-entry work logarithmic.
pub(super) struct CollectedFacts {
    pub(super) step: FactsStep,
    pub(super) substep: u8,
    pub(super) index: usize,
    pub(super) measured: bool,
    pub(super) measure_bytes: usize,
    pub(super) skips: VecDeque<Skipped>,
    pub(super) table_skips: VecDeque<Skipped>,
    pub(super) plan_skipped: VecDeque<Skipped>,
    pub(super) corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    pub(super) fallbacks: Vec<ManifestFallback>,
    pub(super) invalidated_modules: BTreeSet<plan::ModuleId>,
    pub(super) invalidated_fallbacks: BTreeSet<(u32, u32)>,
    pub(super) claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(super) tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    pub(super) drop_tables: BTreeSet<SelectionTableKey>,
    pub(super) active_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    pub(super) drop_claims: Vec<SelectionClaimKey>,
    pub(super) drop_cursor: Option<SelectionClaimKey>,
    pub(super) claims_cursor: Option<SelectionClaimKey>,
    pub(super) tables_cursor: Option<SelectionTableKey>,
    pub(super) dedup: BTreeSet<(String, String)>,
    pub(super) plan_dedup: BTreeSet<(String, String)>,
    pub(super) module_by_object: BTreeMap<PinnedObjectId, (usize, u8)>,
    pub(super) module_objects: BTreeSet<PinnedObjectId>,
    pub(super) live_views: BTreeSet<ProcessViewId>,
    pub(super) module_provider_objects: BTreeMap<(ProcessViewId, PinnedTimingKey), PinnedObjectId>,
    pub(super) slot_index: BTreeMap<plan::AttachKey, usize>,
    pub(super) active_keys: BTreeSet<plan::AttachKey>,
    pub(super) scratch: Option<plan::AttachPlan>,
    pub(super) scratch_manifest: usize,
    pub(super) scratch_table: usize,
    pub(super) scratch_storage: Option<ResourceLease>,
    pub(super) storage: Vec<ResourceLease>,
    /// Leases paying for buffers Install makes live (claims, tables,
    /// corroboration, fallbacks, skips). They move into the installed
    /// backing at Install step 4; `storage` keeps the graph-private
    /// index leases until their Reclaim step drains them.
    pub(super) live_storage: Vec<ResourceLease>,
}

impl CollectedFacts {
    pub(super) fn new() -> Self {
        Self {
            step: FactsStep::Overlay,
            substep: 0,
            index: 0,
            measured: false,
            measure_bytes: 0,
            skips: VecDeque::new(),
            table_skips: VecDeque::new(),
            plan_skipped: VecDeque::new(),
            corroboration: Vec::new(),
            fallbacks: Vec::new(),
            invalidated_modules: BTreeSet::new(),
            invalidated_fallbacks: BTreeSet::new(),
            claims: BTreeMap::new(),
            tables: BTreeMap::new(),
            drop_tables: BTreeSet::new(),
            active_tables: BTreeMap::new(),
            drop_claims: Vec::new(),
            drop_cursor: None,
            claims_cursor: None,
            tables_cursor: None,
            dedup: BTreeSet::new(),
            plan_dedup: BTreeSet::new(),
            module_by_object: BTreeMap::new(),
            module_objects: BTreeSet::new(),
            live_views: BTreeSet::new(),
            module_provider_objects: BTreeMap::new(),
            slot_index: BTreeMap::new(),
            active_keys: BTreeSet::new(),
            scratch: None,
            scratch_manifest: 0,
            scratch_table: 0,
            scratch_storage: None,
            storage: Vec::new(),
            live_storage: Vec::new(),
        }
    }

    /// Advance to the next row with a fresh measure/fill cursor.
    pub(super) fn advance(&mut self, step: FactsStep) {
        self.step = step;
        self.substep = 0;
        self.index = 0;
        self.measured = false;
        self.measure_bytes = 0;
        self.drop_cursor = None;
        self.claims_cursor = None;
        self.tables_cursor = None;
    }
}

/// Restore `front` at the head of `queue` in its original order with
/// one bulk move instead of one front insertion per record (each
/// insertion memmoves the whole queue).
pub(super) fn prepend_queued_records(
    queue: &mut Vec<QueuedDiscoveryRecord>,
    mut front: Vec<QueuedDiscoveryRecord>,
) {
    if front.is_empty() {
        return;
    }
    front.append(queue);
    *queue = front;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SurfaceRequirement {
    pub(super) version: (u8, u8),
    pub(super) all_names: BTreeMap<String, usize>,
    pub(super) resolved_names: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TableClaims {
    pub(super) all_names: BTreeMap<String, usize>,
    pub(super) resolved_names: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BoundTableProof {
    pub(super) address: u64,
    pub(super) version: (u8, u8),
    pub(super) entries: usize,
}

/// Pure so all four cases are testable without a live target. `identity` is `None`
/// when the object is not mapped in scope (or was not pinnable), `Some(false)` when
/// the object is mapped but its SHA-256 is not the one the manifest recorded.
pub(super) fn corroborate(
    scan_unavailable: bool,
    identity: Option<bool>,
    targets_agree: bool,
    scan_empty: bool,
) -> Corroboration {
    match identity {
        // A scan that could not read memory found no tables to compare against;
        // that is not evidence against the manifest.
        _ if scan_unavailable => Corroboration::Uncorroborated,
        None => Corroboration::Uncorroborated,
        Some(false) => Corroboration::IdentityMismatch,
        Some(true) if targets_agree => Corroboration::Agreed,
        // Nothing decoded is not a contradiction: the manifest is the only
        // source that ever had offsets here.
        Some(true) if scan_empty => Corroboration::ScanEmpty,
        Some(true) => Corroboration::Conflict,
    }
}

/// Re-derives the §4.12 outcome for every manifest the attach-time
/// reconciliation had to judge blind.
///
/// Corroboration is judged **by capture end**: the design says the observer
/// "corroborates automatically whenever the object is mapped in scope (scan or
/// a live export record)" (spec §4.12), and the schema says `uncorroborated`
/// means "not mapped in scope, or no scan"
/// (`docs/schema/observed-profile-v2.md`). But `rebuild_discovered` — the only
/// caller of `corroborate` — runs once, at attach. A target held on a barrier
/// maps its provider afterwards: the reconciliation sees nothing, records
/// `uncorroborated`, and the live path only ever retains or invalidates that
/// record. By the end the same opened object carries both a scan alias and a
/// manifest alias, and the recorded outcome is stale.
///
/// Only a recorded `uncorroborated` is revisited. Every other outcome was
/// derived with the scan already in hand, and an `identity_mismatch` or
/// `object_fallback` is a decision, not a gap waiting to be filled.
///
/// One re-derived outcome per opened object: the recorded outcome does not
/// carry which manifest produced it. Walking manifests are compared as one
/// union; each getter-only manifest is judged on its own, and the object
/// keeps the weakest reading ([`weakest_corroboration`]).
pub(super) fn recorroborate_at_capture_end(
    pinned: &PinnedObjects,
    modules: &[ReconciledModule],
    manifests: &[Manifest],
    counters: &DiscoveryCounters,
) -> BTreeMap<PinnedObjectId, Corroboration> {
    let mut derived = BTreeMap::new();
    // A scan that could not read memory found no tables to compare against;
    // that is not evidence against any manifest, at attach or at the end.
    if counters.scan_unavailable.is_some() {
        return derived;
    }
    for object in counters
        .corroboration
        .iter()
        .filter(|(_, label)| *label == "uncorroborated")
        .flat_map(|(objects, _)| objects)
    {
        // Both a scan alias and a manifest alias resolve to this one opened
        // object: it is mapped in scope, and the scan pinned it.
        if pinned.sources(*object) != ["scan", "manifest"] {
            continue;
        }
        let scanned: Vec<&ScannedModule> = modules
            .iter()
            .filter(|module| module.object == *object)
            .map(|module| &module.scanned)
            .collect();
        let Some(scan_targets) = scanned_targets_without(&scanned, pinned, &BTreeSet::new()) else {
            // An entry with no comparable pinned identity: there is no exact
            // set to compare, so the recorded outcome stands.
            continue;
        };
        let describing: Vec<&Manifest> = manifests
            .iter()
            .filter(|manifest| manifest_module_object(manifest, pinned) == Some(*object))
            .collect();
        let scan_empty = scanned
            .iter()
            .flat_map(|module| &module.tables)
            .all(|table| table.entries.is_empty());
        let (getter_only, walking): (Vec<&Manifest>, Vec<&Manifest>) = describing
            .iter()
            .partition(|manifest| crate::manifest_input::is_getter_only(manifest));
        // Walking manifests keep the exact-set rule over their union. Each
        // getter-only manifest claims only where its own getters are, so it
        // is judged on its own: a table holding a sibling's getter, or a
        // sibling's agreeing walk, never vouches for it, and a table that
        // lacks its getter says nothing against it.
        let mut outcomes = Vec::new();
        if !walking.is_empty() {
            let Some(own_targets) = walking
                .iter()
                .map(|manifest| manifest_targets(manifest, pinned))
                .collect::<Option<Vec<_>>>()
                .map(|sets| sets.into_iter().flatten().collect())
            else {
                continue;
            };
            outcomes.push((false, own_targets));
        }
        // A manifest with no comparable target set leaves the recorded
        // outcome standing for the whole object, as a walk's does.
        let Some(getter_targets) = getter_only
            .iter()
            .map(|manifest| manifest_targets(manifest, pinned))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        outcomes.extend(getter_targets.into_iter().map(|targets| (true, targets)));
        let Some(outcome) = outcomes
            .into_iter()
            .map(|(getter_only, own_targets)| {
                corroborate_manifest(
                    getter_only,
                    false,
                    // Scan and manifest resolved to one opened object, so
                    // the identity comparison already succeeded.
                    Some(true),
                    |getter_only| {
                        if getter_only {
                            pinned.shares_targets(&scan_targets, pinned, &own_targets)
                        } else {
                            pinned.exactly_same_targets(&scan_targets, pinned, &own_targets)
                        }
                    },
                    scan_empty,
                )
            })
            .reduce(weakest_corroboration)
        else {
            continue;
        };
        derived.insert(*object, outcome);
    }
    derived
}

/// The one outcome an object keeps when several manifests describe it: a
/// conflict stands; otherwise the least corroborated reading, so no
/// manifest reads agreed on another's evidence.
pub(super) fn weakest_corroboration(left: Corroboration, right: Corroboration) -> Corroboration {
    let rank = |outcome| match outcome {
        Corroboration::Conflict => 0,
        Corroboration::IdentityMismatch => 1,
        Corroboration::Uncorroborated => 2,
        Corroboration::ScanEmpty => 3,
        Corroboration::Agreed => 4,
    };
    if rank(left) <= rank(right) {
        left
    } else {
        right
    }
}

pub(super) fn corroboration_corroborates(outcome: Corroboration) -> bool {
    matches!(outcome, Corroboration::Agreed | Corroboration::Conflict)
}

/// Every §4.12 outcome recorded against this module's object — one per
/// `--manifest` that named it, plus one `agreed` when pre-arm and scan meet
/// with no manifest naming the object. Empty only when neither did, which
/// the record states as `single_source` rather than as silence.
pub(super) fn corroboration_of(
    counters: &DiscoveryCounters,
    m: &plan::ModuleSummary,
) -> Vec<&'static str> {
    let recorded: Vec<&'static str> = counters
        .corroboration
        .iter()
        .filter(|(objects, _)| objects.contains(&m.object))
        .map(|(_, label)| *label)
        .collect();
    if !recorded.is_empty() {
        return recorded;
    }
    vec![
        if !m.source.contains("manifest") && !m.source.contains("prearm") {
            "single_source"
        } else if m.corroborated {
            "agreed"
        } else {
            "uncorroborated"
        },
    ]
}

pub(super) fn resolve_outcome_owner(
    owner: &OutcomeOwner,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
) -> Option<PinnedObjectId> {
    match owner {
        OutcomeOwner::Scan(locator) => {
            let mut matching = modules.iter().filter(|module| {
                module.scanned.view == locator.view
                    && module.scanned.key == locator.key
                    && target_paths_equal(&module.scanned.path, &locator.path)
            });
            let module = matching.next()?;
            matching.next().is_none().then_some(module.object)
        }
        OutcomeOwner::Manifest(locator) => pinned.id_for_manifest(locator.key, &locator.path),
    }
}

/// Starvation bound for the H-1 frame budget: after this many consecutive
/// live frames that ended with work deferred, the next frame runs its
/// inventory tick to completion (deep-scan quantum and admission bound
/// still apply). Without it a busy host whose record inflow or candidate
/// build exceeds one frame budget never admits or arms a late provider.
pub(crate) const MAX_DEFERRED_LIVE_FRAMES: u64 = 2;

pub(super) fn claims_covered(
    needed: &BTreeMap<String, usize>,
    available: &BTreeMap<String, usize>,
) -> bool {
    needed
        .iter()
        .all(|(claim, count)| available.get(claim).is_some_and(|seen| seen >= count))
}

pub(super) fn fallback_requirements(
    manifest: &Manifest,
    stale: u32,
    is_module: bool,
) -> Option<Vec<SurfaceRequirement>> {
    let mut requirements = Vec::new();
    for surface in &manifest.surfaces {
        let mut all_names = BTreeMap::new();
        let mut resolved_names = BTreeMap::new();
        for function in &surface.functions {
            let affected = is_module
                || matches!(
                    function.resolution,
                    Resolution::Resolved { object, .. } if object == stale
                );
            if !affected {
                continue;
            }
            *all_names.entry(function.name.clone()).or_insert(0) += 1;
            if matches!(function.resolution, Resolution::Resolved { .. }) {
                *resolved_names.entry(function.name.clone()).or_insert(0) += 1;
            }
        }
        if all_names.is_empty() {
            continue;
        }
        let version = surface
            .version
            .map(|version| (version.major, version.minor))?;
        requirements.push(SurfaceRequirement {
            version,
            all_names,
            resolved_names,
        });
    }
    (!requirements.is_empty()).then_some(requirements)
}

pub(super) fn relation_matches(proof: &CandidateFallbackProof, key: ObjectKey, path: &str) -> bool {
    key == proof.recorded_key
        && (target_paths_equal(path, &proof.object_path)
            || target_paths_equal(path, &proof.provenance_path))
}

pub(super) fn raw_table_claims(
    module: &ScannedModule,
    table: &ScannedTable,
    pinned: &PinnedObjects,
    proof: &CandidateFallbackProof,
) -> TableClaims {
    let mut all_names = BTreeMap::new();
    let mut resolved_names = BTreeMap::new();
    for entry in &table.entries {
        *all_names.entry(entry.name.to_string()).or_insert(0) += 1;
        let relevant = proof.is_module
            || relation_matches(proof, entry.object, &entry.object_path)
                && pinned
                    .id_for_scanned(module, entry.object, &entry.object_path)
                    .and_then(|id| pinned.summary(id))
                    .is_some_and(|summary| summary.key == proof.recorded_key);
        if relevant
            && pinned
                .id_for_scanned(module, entry.object, &entry.object_path)
                .is_some()
        {
            *resolved_names.entry(entry.name.to_string()).or_insert(0) += 1;
        }
    }
    for name in &table.null_entries {
        *all_names.entry((*name).to_string()).or_insert(0) += 1;
    }
    for skipped in &table.unpinned {
        *all_names.entry(skipped.subject.clone()).or_insert(0) += 1;
    }
    TableClaims {
        all_names,
        resolved_names,
    }
}

pub(super) fn requirement_covered(
    requirement: &SurfaceRequirement,
    table: &ScannedTable,
    claims: &TableClaims,
) -> bool {
    table.version == requirement.version
        && claims_covered(&requirement.all_names, &claims.all_names)
        && claims_covered(&requirement.resolved_names, &claims.resolved_names)
}

pub(super) fn assign_table(
    surface: usize,
    candidates: &[Vec<usize>],
    seen: &mut [bool],
    owners: &mut [Option<usize>],
) -> bool {
    for &table in &candidates[surface] {
        if seen[table] {
            continue;
        }
        seen[table] = true;
        if owners[table].is_none() || assign_table(owners[table].unwrap(), candidates, seen, owners)
        {
            owners[table] = Some(surface);
            return true;
        }
    }
    false
}

pub(super) fn injective_table_assignment(
    requirements: &[SurfaceRequirement],
    tables: &[ScannedTable],
    claims: &[TableClaims],
) -> Option<Vec<usize>> {
    let candidates: Vec<Vec<usize>> = requirements
        .iter()
        .map(|requirement| {
            tables
                .iter()
                .zip(claims)
                .enumerate()
                .filter_map(|(index, (table, claims))| {
                    requirement_covered(requirement, table, claims).then_some(index)
                })
                .collect()
        })
        .collect();
    if candidates.iter().any(Vec::is_empty) {
        return None;
    }
    let mut owners = vec![None; tables.len()];
    for surface in 0..requirements.len() {
        if !assign_table(
            surface,
            &candidates,
            &mut vec![false; tables.len()],
            &mut owners,
        ) {
            return None;
        }
    }
    let mut selected = vec![usize::MAX; requirements.len()];
    for (table, surface) in owners.into_iter().enumerate() {
        if let Some(surface) = surface {
            selected[surface] = table;
        }
    }
    selected
        .iter()
        .all(|table| *table != usize::MAX)
        .then_some(selected)
}

pub(super) fn bound_table_claims(
    module: &ReconciledModule,
    table: usize,
    proof: &CandidateFallbackProof,
) -> TableClaims {
    let table_record = &module.scanned.tables[table];
    let mut all_names = BTreeMap::new();
    let mut resolved_names = BTreeMap::new();
    for entry in &table_record.entries {
        *all_names.entry(entry.name.to_string()).or_insert(0) += 1;
        if proof.is_module || relation_matches(proof, entry.object, &entry.object_path) {
            *resolved_names.entry(entry.name.to_string()).or_insert(0) += 1;
        }
    }
    for name in &table_record.null_entries {
        *all_names.entry((*name).to_string()).or_insert(0) += 1;
    }
    for skipped in &table_record.unpinned {
        *all_names.entry(skipped.subject.clone()).or_insert(0) += 1;
    }
    TableClaims {
        all_names,
        resolved_names,
    }
}

pub(super) const FALLBACK_UNUSABLE_REASON: &str = "superseded by exact scan fallback";

pub(super) fn name_class(class: u8) -> &'static str {
    match class {
        DISCOVERY_NAME_EXACT_STANDARD => "exact_standard",
        DISCOVERY_NAME_OTHER => "other",
        DISCOVERY_NAME_NULL => "null",
        _ => "unreadable",
    }
}

/// Maps a counter staging outcome onto the attach result shape: published
/// extents complete, refusals fail carrying their token. A plan with no
/// fresh tail is a no-op.
pub(super) fn counter_growth_attach_outcome(
    session: &mut dyn EngineSession,
    plan: &mut plan::AttachPlan,
    objects: &PinnedObjects,
    reserve: &SemanticResourceReserver,
) -> Result<TargetAttachResult> {
    if plan.counter_consumed_end() as usize == plan.slots.len() {
        return Ok((Vec::new(), Vec::new()));
    }
    match session.stage_counter_growth(plan, objects, reserve) {
        BankPublication::Published { extent, .. } => {
            let stamped = crate::attach::monotonic_ns();
            Ok((
                Vec::new(),
                (extent.first..extent.end)
                    .map(|index| (index, stamped))
                    .collect(),
            ))
        }
        publication => Err(anyhow!(
            "{}",
            counter_growth_refusal_text(&publication, session.last_counter_stage_check())
        )),
    }
}

pub(super) fn block_unperformed_static(
    candidate_plan: &mut plan::AttachPlan,
    delta: &plan::AttachDelta,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
    outcome: &mut ApplyOutcome,
) {
    for slot in delta.new.iter().chain(&delta.replace) {
        outcome.static_failures.extend(
            slot.module_ids
                .iter()
                .filter_map(|module| owners.get(module).cloned()),
        );
        candidate_plan.deactivate(slot.index);
    }
    // A failed replacement must not revive its old descriptor or reuse
    // its cookie: replacements leave no revival memory behind. Blocked
    // additions keep theirs (withdrawn with the tail, or revived on the
    // retry once the engine clears them again).
    for slot in &delta.replace {
        candidate_plan.forget_retired_key(slot.index);
    }
}

pub(super) fn delta_timing_keys(
    delta: &plan::AttachDelta,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
) -> BTreeSet<PinnedTimingKey> {
    delta
        .new
        .iter()
        .chain(&delta.replace)
        .flat_map(|slot| slot.module_ids.iter())
        .filter_map(|module| owners.get(module).cloned())
        .collect()
}

pub(super) fn slot_timing_keys(
    slot: &plan::Slot,
    owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
) -> Vec<PinnedTimingKey> {
    slot.module_ids
        .iter()
        .filter_map(|module| owners.get(module).cloned())
        .collect()
}

/// Whether an unresolvable record of an ended generation could have announced
/// code that then ran unobserved, so the capture's causal gap is unproven. A
/// loader hit in RT_ADD or RT_DELETE state cannot: dlopen relocates and
/// initializes an object only after the transaction's RT_CONSISTENT, and a
/// deletion adds nothing. Every other record (RT_CONSISTENT or an unreadable
/// state, an export return, an exec) could.
pub(super) fn record_could_publish_callable_code(record: &DiscoveryRecord) -> bool {
    const RT_ADD: u32 = 1;
    const RT_DELETE: u32 = 2;
    !(record.kind == DISCOVERY_KIND_LOADER && matches!(record.announced_count, RT_ADD | RT_DELETE))
}

pub(super) fn lifecycle_retirement(
    views: &[ProcessView],
    pid: u32,
    hook_ts_ns: u64,
    kind: u8,
) -> Option<(ProcessViewId, RetirementCause)> {
    let view = views
        .iter()
        .filter(|view| view.matches_lifecycle_event(pid, hook_ts_ns))
        .max_by_key(|view| view.admitted_ns())?;
    let cause = match kind {
        DISCOVERY_KIND_EXEC => RetirementCause::ExecRefresh,
        // 6.14 Option A: kind 7 is a leader exit plus the mapping
        // summary, so it retires exactly like kind 6.
        DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
            RetirementCause::ExpectedRemoval
        }
        _ => return None,
    };
    Some((view.id(), cause))
}

pub(super) fn process_views_are_current(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    ids: &BTreeSet<ProcessViewId>,
) -> bool {
    stale_process_views(views, extra_views, ids).is_empty()
}

pub(super) fn stale_process_views(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    ids: &BTreeSet<ProcessViewId>,
) -> BTreeSet<ProcessViewId> {
    ids.iter()
        .copied()
        // Reserved owners are their own typed identities, never process
        // generations: no `ProcessView` can satisfy them, so comparing
        // them here would report every stable reserved row as stale.
        .filter(|id| Engine::is_process_generation_view(*id))
        .filter(|id| !process_view_is_current(views, extra_views, *id))
        .collect()
}

/// True when every stale view names an original generation that is
/// provably gone two ways: the retained pin answers exited (no live
/// generation, no poll error) and the pid has no live generation right
/// now (reaped, zombie, or dead) — the ordinary end of those processes.
/// Reuse-safe: a pid reused by a live process reads live, and an
/// unreadable pid, an unanswerable pin, or an unknown view reads
/// unproven — all fail closed (loud). The caller holds a non-empty
/// stale set.
pub(super) fn stale_views_all_dead(
    stale: &BTreeSet<ProcessViewId>,
    views: &[ProcessView],
    extra_views: &[&ProcessView],
) -> bool {
    stale.iter().all(|id| {
        views
            .iter()
            .chain(extra_views.iter().copied())
            .find(|view| view.id() == *id)
            .is_some_and(|view| {
                view.original_exited() == Ok(true) && process::generation_dead(view.pid())
            })
    })
}

/// True when no stale view owns a module with a pending attach target
/// in this candidate: a newcomer that mapped a provider must never
/// vanish silently — its calls were never observed. Ownership runs from
/// the delta slots through the plan summaries to the reconciled scan
/// owner (`ScannedModule.view`). An unmapped slot fails closed (loud).
pub(super) fn stale_views_own_no_delta_target(
    stale: &BTreeSet<ProcessViewId>,
    candidate: &LiveCandidate,
) -> bool {
    candidate
        .delta
        .new
        .iter()
        .chain(&candidate.delta.replace)
        .flat_map(|slot| slot.module_ids.iter())
        .all(|module| !delta_module_owned_by_stale_view(*module, stale, candidate))
}
