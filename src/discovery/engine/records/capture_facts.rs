//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

impl Engine {
    pub fn capture_facts(&self) -> render::CaptureFacts {
        // One accumulator, each source feeding it once (design §9.1).
        let discovery_truncated = self
            .intake
            .discovery_truncated
            .saturating_add(self.intake.malformed_discovery)
            .saturating_add(self.loader_registry.discovery_truncated())
            .saturating_add(self.loader_registry.context_failures());
        let (exit_ended, exit_ended_by_route) = self.loader.exit_ended();
        debug_assert!(
            exit_ended <= discovery_truncated,
            "exit-only stays a subset of the truncation total"
        );
        debug_assert_eq!(
            exit_ended_by_route.iter().sum::<u64>(),
            exit_ended,
            "the per-route exit-only buckets sum to the total"
        );
        // 6.14 Option A: stamp the exit-mapping carrier from live
        // engine state on every read, so the projection is always
        // current without depending on projection timing.
        let mut discovery = self.publish.discovery.clone();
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
        discovery.slot_sizing = self.publish.slot_sizing.filter(|sizing| sizing.downsized());
        // View-collapse fix1: the initial deep-scan selection snapshot
        // rides every read the same way, so a live re-projection never
        // wipes the counted gap.
        discovery.deep_scan_selection = self.turnover.deep_scan_selection();
        // Coverage-retire windows ride every read the same way: each
        // record appends the windows of its own module id. Open windows
        // read open-ended at now (an unreadable clock omits them rather
        // than fabricating an end); the stored windows stay untouched so
        // repeated reads project identically. A module with a retire
        // window also publishes how many later retires folded into its
        // last window past the cap (0 when none did), so the cap never
        // hides a retire.
        if !self.retire.coverage().is_empty() {
            let now = crate::attach::monotonic_ns();
            for record in discovery.modules.iter_mut() {
                let windows = self.retire.coverage().windows_for(record.id);
                if !windows.is_empty() {
                    record.coverage_retired_folded =
                        Some(self.retire.coverage().folded_for(record.id));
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
            table_entries: self.publish.plan.entries_seen,
            slots: self.publish.plan.slots.len(),
            // U-14: mirrors how `slots` reads the plan, but counts only what
            // `plan.is_active` still has attached right now.
            active_slots: self.publish.plan.active_slot_count(),
            attach_gap_ms: if self.intake.physical_gap.open
                || self.intake.physical_gap.unknown
                || self.timings.invalidated
            {
                None
            } else {
                self.timings
                    .max_gap_ms()
                    .into_iter()
                    .chain(self.intake.physical_gap.max_gap_ns.map(|ns| ns / 1_000_000))
                    .max()
            },
            loader_discovery: self.loader_discovery(),
            discovery_ring_loss: self.publish.counters().ring_loss,
            discovery_state_failures: self.publish.counters().export_state_failures,
            discovery_read_failures: self.publish.counters().export_bounded_read_failures,
            ring_readings: self.stashed_ring_readings(),
            task_uprobe_link_losses: self.leader_exit.link_losses(),
            discovery_truncated,
            // The exit-ended subset of the truncation total above: K0
            // subtracts it from the total.
            exit_ended_truncations: exit_ended,
            exit_ended_by_route,
        }
    }
    pub(crate) fn account_unvalidated_discovery(&mut self, count: u64) {
        if count == 0 {
            return;
        }
        // They left the ring in a nested read that lost its generation, and
        // no other intake counts them.
        self.charge_discovery_drain(usize::try_from(count).unwrap_or(usize::MAX), 0);
        self.owned_run.owned_initial_exec = None;
        self.intake.discovery_truncated = self.intake.discovery_truncated.saturating_add(count);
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
    pub(in crate::discovery::engine) fn apply_group_rebuild(
        &mut self,
        plan: &mut plan::AttachPlan,
        owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
        pins: &PinnedObjects,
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
                outcome.note_blocked_slot(&slot, owners, &plan.modules, pins);
                plan.deactivate(*index);
            }
        }
        self.losses.multi_rebuild_gaps = self
            .losses
            .multi_rebuild_gaps
            .saturating_add(rebuilt_groups);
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
    pub(in crate::discovery::engine) fn collect_discovery_records(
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
    pub(in crate::discovery::engine) fn collect_discovery_records_budgeted(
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
    pub(in crate::discovery::engine) fn charge_discovery_drain(
        &mut self,
        records: usize,
        malformed: u64,
    ) {
        let units = (records as u64).saturating_add(malformed);
        self.note_discovery_received(units);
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
    /// Records were taken off the session and dropped unapplied (a
    /// promotion's bounded finish). They still left the ring.
    pub(crate) fn note_dropped_discovery_intake(&mut self, records: usize, malformed: u64) {
        self.charge_discovery_drain(records, malformed);
    }

    pub(in crate::discovery::engine) fn publish_current_capture_facts(&mut self) -> Result<()> {
        // A failed or staged publication cannot keep an earlier planning
        // proof alive. Successful stationary loader finalization may reseed.
        self.publish.forget_loader_plan();
        self.record_publication_skips();
        self.merge_and_project_capture_facts()
    }

    /// Merges committed state into the capture history and projects it onto
    /// the plan and discovery evidence. Deferred publication skips this when
    /// its gate proves the merge a no-op; every other path runs it.
    pub(in crate::discovery::engine) fn merge_and_project_capture_facts(&mut self) -> Result<()> {
        let merge_start = crate::attach::monotonic_ns();
        let merged = self.publish.capture_facts.merge_current(
            &self.publish.plan,
            &self.publish.pinned,
            &self.publish.modules,
            &self.inputs.manifests,
            &self.inputs.manifest_ordinals,
            &self.publish.counters,
            self.prearm_watch.watches(),
            self.learn.notes(),
        );
        self.stage_timings.span(
            crate::timing::StageKind::Projection,
            "merge_facts",
            merge_start,
            crate::attach::monotonic_ns(),
        );
        merged?;
        if self.publish.capture_facts.staged.is_some() {
            return Ok(());
        }
        self.project_capture_facts();
        self.publish.mark_published();
        Ok(())
    }

    /// Reuse a candidate's completed publication when no later input changed.
    /// The batch's `changed` flag still tells consumers to resynchronize; it
    /// does not require publishing the same revision twice. Scan time, loss
    /// markers and plan-equal pin commits dirty the revision independently.
    /// Startup staging remains ineligible for public-publication reuse.
    pub(in crate::discovery::engine) fn publish_batch_tail(
        &mut self,
        _changed: bool,
    ) -> Result<()> {
        // Every batch owner ends here, outside any tick: the loader-record
        // scan's closed skips are requested now (`getter/skipped_exports.rs`).
        self.request_batch_tail_skips();
        if !self.publish.is_current() || self.publish.capture_facts.staged.is_some() {
            match self.publish_current_capture_facts() {
                Ok(()) => {
                    self.publish.note_tail(true);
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
            self.publish.note_tail(false);
        }
        Ok(())
    }
    pub(in crate::discovery::engine) fn project_capture_facts(&mut self) {
        self.publish.forget_loader_plan();
        let project_start = crate::attach::monotonic_ns();
        self.publish
            .capture_facts
            .apply_to_plan(&mut self.publish.plan);
        // Borrow the budget's exclusion records before the mutable plan borrow
        // ends: clone the small vecs (excluded files are few).
        let excluded_records = self.budget.excluded().to_vec();
        let excludes = self.budget.excludes().to_vec();
        let forwarding = self.budget.forwarding().to_vec();
        self.publish.discovery = self.publish.capture_facts.discovery(
            &self.publish.plan,
            &excluded_records,
            &excludes,
            &forwarding,
        );
        // The capture facts own no `--module` inputs, so the unmatched
        // narrowing disclosure matches here, against the projected
        // modules, rather than inside `discovery()`. With no hints the
        // match is empty: skip cloning every module path.
        self.publish.discovery.unmatched_modules = if self.inputs.module_hints.is_empty() {
            Vec::new()
        } else {
            let module_keys: Vec<(plan::ModuleId, String, (u64, u64), u64)> = self
                .publish
                .discovery
                .modules
                .iter()
                .map(|module| (module.id, module.path.clone(), module.dev, module.ino))
                .collect();
            render::match_module_inputs(&self.inputs.module_hints, &module_keys)
        };
        self.publish.discovery.discovery_mode =
            self.module_only_active().then(|| "module-only".to_string());
        self.stage_timings.span(
            crate::timing::StageKind::Projection,
            "project_facts",
            project_start,
            crate::attach::monotonic_ns(),
        );
    }
}
