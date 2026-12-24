//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/refresh.rs
//! The stages of one inventory tick that stand on their own.

use super::*;

/// What retiring the loader contexts of one tick's views did.
#[derive(Default)]
pub(in crate::discovery::engine) struct TickRetirements {
    /// Views whose retirement did not finish.
    pub(super) failed: BTreeSet<ProcessViewId>,
    /// Views that held a context.
    pub(super) contexts: BTreeSet<ProcessViewId>,
    /// A retirement changed state or was attempted.
    pub(super) started: bool,
    pub(super) changed: bool,
}

impl Engine {
    /// Settles what the named process of a `--pid` capture did since the last
    /// tick. `false` when nothing is left to refresh now; an error when the
    /// named generation was lost.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn settle_named_generation(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<bool> {
        if !matches!(self.inputs.scope(), Scope::Pid(_)) {
            return Ok(true);
        }
        let mut stale: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| !view.still_the_same())
            .map(ProcessView::id)
            .collect();
        // `still_the_same()` is false for a generation that was lost and
        // for one that merely ended. An already-recorded `ExpectedRemoval`
        // intent settles it, but the `LEADER_EXIT` record that records one
        // is still in the ring while the retained pin is already readable —
        // so ask the pin too, the same stronger authority `queue_retirement`
        // uses. Loss stays loss whenever exit cannot be proven.
        let expected: Vec<_> = stale
            .iter()
            .copied()
            .filter(|view| {
                self.retire.intent(*view) == Some(RetirementCause::ExpectedRemoval)
                    || self.original_exited(*view)
            })
            .collect();
        for view in expected {
            stale.remove(&view);
            self.queue_retirement(view, RetirementCause::ExpectedRemoval, pending_views);
        }
        if !pending_views.is_empty() {
            let _ = self.process_discovery_records(
                session,
                records,
                pending_views,
                additions_allowed,
                collect,
                closure,
            )?;
        }
        // A settled expected removal whose follow-up bookkeeping
        // (ended-pid proof, loader ids, parked records) is still
        // draining: the arm proves the named exit, so the empty view
        // set is the expected end, not a vanished generation. Record
        // processing already ran this batch and runs every batch, so
        // drainage — and the latch — proceed; refresh itself has no
        // views to refresh. Without this, the first pass after the
        // settling batch bails "no longer retained", and a
        // short-lived `run` child exits 1 after writing its report.
        if self.view_table.views().is_empty() && self.expected_exit.latched_or_waiting() {
            return Ok(false);
        }
        if !stale.is_empty() {
            self.queue_stale_views(&stale, pending_views);
            // Queueing declines contradicted/unprovable reports
            // (deferred with a partial mark, never lost); only an
            // actually recorded loss fails the named capture. An exit
            // that won the race after the initial check above queues
            // an accepted expected removal here, and an empty-ring
            // batch never reaches the record tail below — so settle
            // whatever queueing accepted before returning, or a
            // terminal drain finishes with the retirement queued.
            let loss_recorded = stale
                .iter()
                .any(|view| self.retire.intent(*view) == Some(RetirementCause::GenerationLost));
            if !pending_views.is_empty() {
                let _ = self.process_discovery_records(
                    session,
                    records,
                    pending_views,
                    additions_allowed,
                    collect,
                    closure,
                )?;
            }
            if loss_recorded {
                bail!("the named process generation changed during capture");
            }
            if self.view_table.views().is_empty() {
                // Settling an accepted removal retired the last view:
                // when the exit finalized this is the ordinary end of
                // the capture, otherwise the next pass re-checks (a
                // parked record may still finalize it). Either way this
                // pass made its progress; the "no longer retained" bail
                // below stays reserved for views that vanished without
                // any retirement settling here.
                return Ok(false);
            }
        }
        if self.view_table.views().is_empty() {
            bail!("the named process generation is no longer retained");
        }
        Ok(!self.refresh_queue.is_empty() || self.publish.held_back_attempt_due())
    }

    /// Which waiting processes this tick opens, which wait for the next tick,
    /// and the classes the admission files them under.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn admission_window(
        &mut self,
        new_pids: &[u32],
        newcomers: &BTreeSet<u32>,
        serviced_requests: &BTreeMap<u32, u64>,
        reconcile_evicted: bool,
    ) -> (Vec<u32>, Vec<u32>, AdmissionLedger) {
        let max_new_views = self.scheduler.max_new_views_per_tick();
        let scarce =
            self.view_table.views().len() >= self.turnover.scan_limit() || reconcile_evicted;
        if scarce {
            let pending: BTreeSet<u32> = serviced_requests.keys().copied().collect();
            // Scarce newcomer classification reads the refresh request's
            // first-seen mark against the previous tick's start: a pid
            // first requested after the previous admission window opened
            // could not have been served then, so it is a newcomer now.
            // Unmarked requests — or none newer than a known previous
            // tick — stay backlog, exactly today's pending order.
            let prev_tick = self.scheduler.prev_tick_start_ns();
            let mut fresh = Vec::new();
            let mut backlog_pids = Vec::new();
            let mut rotation = Vec::new();
            for pid in new_pids.iter().copied() {
                if !pending.contains(&pid) {
                    rotation.push(pid);
                } else if self.refresh_queue.get(&pid).is_some_and(|request| {
                    (request.deferred_fresh && !request.fresh_carry_spent)
                        || request
                            .first_seen_ns
                            .is_some_and(|seen| prev_tick.is_some_and(|prev| seen > prev))
                }) {
                    fresh.push(pid);
                } else {
                    backlog_pids.push(pid);
                }
            }
            let (admitted, deferred) = self.scheduler.scarce_window_pending_newcomers_first(
                &fresh,
                &backlog_pids,
                &rotation,
                max_new_views,
                MAX_NEWCOMER_ADMISSIONS_PER_TICK,
            );
            // Kept-fresh priority is consumed by this classification:
            // every fresh member's carry-over is spent now, so a pid
            // still unattempted after its extra tick demotes to backlog
            // instead of bloating the fresh class. Marking below and in
            // the admission loop re-earns the flag only for requests
            // whose carry-over was not already spent (genuinely new
            // arrivals), never for this tick's carry-over spenders.
            for pid in fresh.iter() {
                self.refresh_queue.spend_fresh_carry(*pid);
            }
            // A fresh pid the window itself deferred was never attempted:
            // it keeps fresh priority next tick instead of demoting by age.
            let fresh_set: BTreeSet<u32> = fresh.iter().copied().collect();
            for pid in deferred.iter().filter(|pid| fresh_set.contains(pid)) {
                self.refresh_queue.keep_fresh(*pid);
            }
            let backlog: BTreeSet<u32> = backlog_pids.into_iter().collect();
            let rotation_set: BTreeSet<u32> = rotation.into_iter().collect();
            (
                admitted,
                deferred,
                AdmissionLedger::Scarce {
                    backlog,
                    rotation: rotation_set,
                },
            )
        } else {
            let backlog: BTreeSet<u32> = new_pids
                .iter()
                .copied()
                .filter(|pid| !newcomers.contains(pid))
                .collect();
            let (admitted, deferred) = self.scheduler.new_view_window_newcomers_first(
                new_pids,
                newcomers,
                max_new_views,
                MAX_NEWCOMER_ADMISSIONS_PER_TICK,
            );
            (admitted, deferred, AdmissionLedger::Free { backlog })
        }
    }

    /// Retires the loader contexts of `views`. Every view whose retirement did
    /// not finish keeps its refresh request.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn retire_tick_contexts(
        &mut self,
        views: &BTreeSet<ProcessViewId>,
        failed_refresh_pids: &mut BTreeSet<u32>,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<TickRetirements> {
        let mut done = TickRetirements::default();
        let mut no_terminal_selection_handoffs = TerminalSelectionHandoffs::new();
        for view in views {
            if self.hooks_outlive_the_scan(*view) {
                // The scan can find getters that are not hooked yet.
                self.getter.unsettle_sites(*view);
                continue;
            }
            // H5 pressure: a view the parked records name is never retired
            // by the direct path either; its request is retained for retry
            // after the parked prefix is dispatched.
            if let Some(pid) = self
                .view_table
                .views()
                .iter()
                .find(|candidate| candidate.id() == *view)
                .map(ProcessView::pid)
                .filter(|pid| self.pressure_view_shielded(*pid))
            {
                done.failed.insert(*view);
                self.owned_watch.forget_table_rescan(*view);
                failed_refresh_pids.insert(pid);
                self.request_refresh(pid, crate::attach::monotonic_ns());
                continue;
            }
            if !self.loader_registry.ids_for_view(*view).is_empty() {
                done.started = true;
                done.contexts.insert(*view);
            }
            #[cfg(feature = "h6-reexec-diagnostic")]
            let retirement_span = session
                .reexec_diagnostic()
                .filter(|d| d.active())
                .map(|d| d.begin(DiagnosticPhase::ContextRetire, [Some(1), None, None, None]));
            let retirement_result = self.retire_loader_contexts(
                *view,
                &mut no_terminal_selection_handoffs,
                session,
                additions_allowed,
                pending_views,
                collect,
                closure,
            );
            #[cfg(feature = "h6-reexec-diagnostic")]
            if let Some(span) = retirement_span {
                span.finish_result(&retirement_result);
            }
            let (retirement_changed, complete) = retirement_result?;
            done.changed |= retirement_changed;
            done.started |= retirement_changed;
            if !complete {
                done.failed.insert(*view);
                self.owned_watch.forget_table_rescan(*view);
                if let Some(pid) = self
                    .view_table
                    .views()
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .map(ProcessView::pid)
                {
                    failed_refresh_pids.insert(pid);
                    self.request_refresh(pid, crate::attach::monotonic_ns());
                }
            }
        }
        Ok(done)
    }

    /// The post-retirement preflight found a changed generation or a missing
    /// loader context: only the retirements stand, and lost newcomers are
    /// requested again.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn settle_lost_preflight(
        &mut self,
        admission: CandidateAdmission,
        new_views: &[InventoryNewView],
        candidate: &LiveCandidate,
        removed: &BTreeSet<ProcessViewId>,
        refreshed_ok: &BTreeSet<ProcessViewId>,
        conservative_only: bool,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<bool> {
        let retained_ids: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        let retained_stale: BTreeSet<_> = admission
            .stale_views
            .intersection(&retained_ids)
            .copied()
            .collect();
        let generation_lost = self.inventory_preflight_lost_generation(
            &retained_stale,
            &admission.stale_views,
            new_views,
            candidate,
        );
        let retained_lost = self.retained_generation_lost(&retained_stale);
        for (view, _, _) in new_views.iter() {
            if admission.stale_views.contains(&view.id()) {
                self.request_refresh(view.pid(), crate::attach::monotonic_ns());
            }
        }
        if generation_lost {
            self.mark_live_loss(
                    "live inventory generation",
                    "an exact retained or newly opened process generation changed during post-retirement preflight",
                );
        } else if !admission.stale_views.is_empty() {
            self.invalidate_causal_timing();
        }
        let outcome = ApplyOutcome {
            stale_views: retained_stale,
            missing_contexts: admission.missing_contexts,
            ..ApplyOutcome::default()
        };
        self.queue_apply_outcome(&outcome, pending_views);
        let changed = self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        )?;
        if conservative_only {
            *additions_allowed = false;
        }
        self.release_removed_views(removed, refreshed_ok);
        if matches!(self.inputs.scope(), Scope::Pid(_)) && retained_lost {
            bail!("the named process generation changed during inventory preflight");
        }
        Ok(changed)
    }

    /// Consumes the markers of the processes that were hooked anew after an
    /// exec, once the tick's apply did its work.
    pub(in crate::discovery::engine) fn settle_tick_rearms(
        &mut self,
        session: &dyn EngineSession,
        lowered: Vec<(ProcessViewId, u64)>,
        completed: &BTreeSet<(ProcessViewId, u64)>,
        outcome: &ApplyOutcome,
    ) {
        let _ = &session; // only read by the diagnostic feature
        // The apply completed: forced PID slots detached/replaced, or were
        // deactivated for a `delta.new` retry, and global markers settled
        // with the context/ordinary-delta refresh, so their markers are
        // consumed. A refusal mutated nothing — like the stale-view and
        // preflight exits above — and keeps every marker for the retry
        // the retained request owns.
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::SettleMarker,
                DiagnosticOutcome::Begin,
                [
                    Some(lowered.len() as u64),
                    Some(self.view_table.exec_rearm_views().len() as u64),
                    None,
                    None,
                ],
            );
        });
        self.settle_applied_exec_rearms(lowered, completed, outcome);
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::SettleMarker,
                DiagnosticOutcome::Ok,
                [
                    Some(self.view_table.exec_rearm_views().len() as u64),
                    Some(self.refresh_queue.len() as u64),
                    None,
                    None,
                ],
            );
        });
    }

    /// Lets go of every view this tick removed, and of the scan inputs of the
    /// removed and refreshed ones.
    pub(in crate::discovery::engine) fn release_removed_views(
        &mut self,
        removed: &BTreeSet<ProcessViewId>,
        refreshed_ok: &BTreeSet<ProcessViewId>,
    ) {
        self.close_cgroup_admissions_at_removal(removed);
        let settled = self.settle_leader_exits_at_removal(removed.iter().copied());
        for view in self.view_table.remove(&settled) {
            self.release_view_id(view.id());
        }
        for view in refreshed_ok {
            self.view_table.forget_scan(*view);
        }
    }

    /// The processes this tick wants views for, and whether room was made for
    /// them by evicting one.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn desired_tick_pids(
        &mut self,
        desired_pids: &[u32],
        max_scan_pids: usize,
    ) -> (BTreeSet<u32>, bool) {
        // Ordinary ticks never sweep maps: over the cap the scheduler serves
        // queued event-driven work plus a fairness-rotation window, and only
        // the slower reconciliation pass re-reads one bounded slice (Task
        // 3.1b). Under the cap selection is the identity, so no sweep runs
        // there; over the cap membership is not authoritative, so narrowing
        // `desired` only narrows which new pids get deep-scanned. A zero cap
        // short-circuits to empty: selection could only ever take nothing,
        // so the sweep reads are skipped outright.
        if let Some(selected) = self.pressure.selected() {
            // Selected transaction: serve only the selected pid. No polling
            // round, no over-cap reconcile turn, no sweep: the pass neither
            // reads maps beyond this enumeration nor advances any scheduler
            // cursor of its own (H1 accounting is checkpointed around it).
            // At view capacity the selected pid still makes its own room —
            // one guarded exploratory eviction, else a probationary probe —
            // both scoped to the selection inside newcomer admission. The
            // selection must survive the user-process filter: a listed
            // kernel thread stays unserved, like a selection never listed.
            if desired_pids.contains(&selected.pid) {
                (BTreeSet::from([selected.pid]), false)
            } else {
                (BTreeSet::new(), false)
            }
        } else if max_scan_pids == 0 {
            (BTreeSet::new(), false)
        } else if desired_pids.len() > max_scan_pids {
            self.select_over_cap_desired(desired_pids)
        } else {
            // Under-cap polling round, every fourth under-cap tick: retained
            // exploratory views carry no loader context, so without this a
            // process that gains a provider while the capture sits under the
            // cap would never re-scan. Queued here so the requests flow into
            // `refreshed` below and are served same-tick. The zero cap
            // short-circuits above and never polls. `scope_pids` guarantees
            // pid order for the poll cursor, and the filter preserves it.
            if self.scheduler.begin_under_cap_tick() && self.tick.polls_processes() {
                self.queue_polling_rescans(desired_pids);
            }
            (desired_pids.iter().copied().collect(), false)
        }
    }

    /// Why each retained view leaves or is scanned again in this tick, and
    /// whether that is ready to happen.
    pub(super) fn tick_retirement_causes(
        &self,
        desired: &BTreeSet<u32>,
        membership_authoritative: bool,
    ) -> BTreeMap<ProcessViewId, (RetirementCause, bool)> {
        self.view_table
            .views()
            .iter()
            .filter_map(|view| {
                // H5 pressure: a view the owned records name gets no cause
                // in a service pass — neither refreshed nor retired — and a
                // selected transaction scopes causes to the selected pid.
                if self.pressure_view_shielded(view.pid()) {
                    return None;
                }
                if self
                    .pressure
                    .selected()
                    .is_some_and(|selected| view.pid() != selected.pid)
                {
                    return None;
                }
                inventory_retirement_cause(
                    view.still_the_same(),
                    membership_authoritative,
                    desired.contains(&view.pid()),
                    self.refresh_queue.contains_key(&view.pid()),
                )
                .map(|cause| (view.id(), cause))
            })
            .collect()
    }

    /// A process generation changed before the first preflight finished: nothing
    /// was mutated, and what changed is retired or requested again.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn settle_stale_admission(
        &mut self,
        stale_views: &BTreeSet<ProcessViewId>,
        new_views: &[InventoryNewView],
        candidate: &LiveCandidate,
        failed_refresh_pids: &mut BTreeSet<u32>,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
    ) -> Result<bool> {
        let retained_ids: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        let retained_stale: BTreeSet<_> =
            stale_views.intersection(&retained_ids).copied().collect();
        let generation_lost = self.inventory_preflight_lost_generation(
            &retained_stale,
            stale_views,
            new_views,
            candidate,
        );
        self.queue_stale_views(&retained_stale, pending_views);
        for (view, _, _) in new_views.iter() {
            if stale_views.contains(&view.id()) {
                self.request_refresh(view.pid(), crate::attach::monotonic_ns());
                failed_refresh_pids.insert(view.pid());
            }
        }
        if generation_lost {
            self.mark_live_loss(
                    "live inventory generation",
                    "an exact retained or newly opened process generation changed during inventory preflight",
                );
        } else {
            self.invalidate_causal_timing();
        }
        self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        )
    }

    /// The accepted newcomers join the retained views; the others stay in
    /// `new_views` for release.
    pub(in crate::discovery::engine) fn retain_admitted_newcomers(
        &mut self,
        new_views: &mut Vec<InventoryNewView>,
        new_view_ids: &BTreeSet<ProcessViewId>,
        records: &mut Vec<QueuedDiscoveryRecord>,
    ) {
        let (admitted, unpublished): (Vec<_>, Vec<_>) = std::mem::take(new_views)
            .into_iter()
            .partition(|(view, _, _)| new_view_ids.contains(&view.id()));
        *new_views = unpublished;
        // First-observed-ready: the accepted newcomers join the retained
        // set here, so their queue ages sample now, just before the
        // tick's event drain.
        let admission_now = crate::attach::monotonic_ns();
        let admitted_any = !admitted.is_empty();
        for (view, _, _) in admitted {
            self.sample_newcomer_admission(view.pid(), admission_now);
            self.view_table.retain(view);
        }
        // Same-tick newcomers join `self.views` only here, after the
        // apply committed their scans: promote parked retires they
        // map (a short-lived mapper that exits before the next tick
        // still discloses) and close what re-attached.
        if admitted_any && self.promote_remapped_coverage_retires() {
            self.close_revived_coverage_windows();
        }
        self.record_cgroup_view_admissions(new_view_ids.iter().copied());
        self.coalesce_pre_admission_exits(records, new_view_ids);
    }

    /// The newcomers of an apply that lost another process: their function
    /// hooks are in place and committed, but the tick ends before it arms
    /// their loaders. Each one is requested again, with the mark of an arm
    /// that never ran, so that the next open tick arms it.
    pub(in crate::discovery::engine) fn retain_newcomers_to_arm(
        &mut self,
        new_views: &mut Vec<InventoryNewView>,
        published: &BTreeSet<ProcessViewId>,
        records: &mut Vec<QueuedDiscoveryRecord>,
    ) {
        let owed: Vec<_> = new_views
            .iter()
            .map(|(view, _, _)| view)
            .filter(|view| published.contains(&view.id()))
            .map(|view| (view.id(), view.pid(), view.uses_pidfd_pin()))
            .collect();
        self.retain_admitted_newcomers(new_views, published, records);
        for (_, pid, _) in &owed {
            self.request_refresh(*pid, crate::attach::monotonic_ns());
        }
        self.stamp_skipped_arm_marks(&owed, GRAPH_STRIDE);
    }

    /// A declined view stays retained, so a newcomer opened for the same process
    /// is released again.
    pub(in crate::discovery::engine) fn cull_shadowed_newcomers(
        &mut self,
        declined: &BTreeSet<ProcessViewId>,
        new_views: &mut Vec<InventoryNewView>,
        new_view_pids: &mut BTreeSet<u32>,
    ) {
        // The declined pids were excluded from `known_pids` above, so a
        // newcomer may already wait for one: cull it (its ID returns to
        // the pool) instead of shadowing the retained view with a
        // duplicate. The serviced request still completes below.
        let declined_pids: BTreeSet<u32> = declined
            .iter()
            .filter_map(|view| {
                self.view_table
                    .views()
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .map(ProcessView::pid)
            })
            .collect();
        let mut culled = Vec::new();
        new_views.retain(|(view, _, _)| {
            let shadowed = declined_pids.contains(&view.pid());
            if shadowed {
                culled.push(view.id());
            }
            !shadowed
        });
        for id in culled {
            self.release_view_id(id);
        }
        // The culled newcomers never existed: forget their pids, or
        // the tick below would defer their records and fail their
        // serviced requests as if real admissions had stalled.
        new_view_pids.retain(|pid| !declined_pids.contains(pid));
    }

    /// The tick completed without dropping: its requests are served, except the
    /// failed ones, and the chain of consecutive drops is broken.
    #[cfg_attr(not(feature = "h6-reexec-diagnostic"), allow(unused_variables))]
    pub(in crate::discovery::engine) fn finish_tick_requests(
        &mut self,
        session: &mut dyn EngineSession,
        serviced_requests: &BTreeMap<u32, u64>,
        failed_refresh_pids: &BTreeSet<u32>,
    ) {
        self.complete_refresh_requests(serviced_requests, failed_refresh_pids);
        self.settle_table_rescans();
        // A tick that completed without dropping breaks the
        // consecutive-drop chain.
        self.newcomer.note_pass_kept();
        crate::attach::reexec_diagnostic::observe!(session, |diag| {
            diag.note(
                DiagnosticPhase::SettleRequest,
                DiagnosticOutcome::Ok,
                [
                    Some(serviced_requests.len() as u64),
                    Some(failed_refresh_pids.len() as u64),
                    Some(self.refresh_queue.len() as u64),
                    Some(self.view_table.exec_rearm_views().len() as u64),
                ],
            );
        });
    }

    /// Requests again every live view whose table slots failed to attach.
    pub(in crate::discovery::engine) fn retry_failed_static_views(
        &mut self,
        outcome: &ApplyOutcome,
        failed_refresh_pids: &mut BTreeSet<u32>,
    ) {
        let failed_views: BTreeSet<_> = self
            .publish
            .modules()
            .iter()
            .filter_map(|module| {
                self.publish
                    .pinned()
                    .owned_timing_key(module.object)
                    .filter(|key| outcome.static_failures.contains(key))
                    .map(|_| module.scanned.view)
            })
            .collect();
        let retry_pids: Vec<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| failed_views.contains(&view.id()) && view.still_the_same())
            .map(ProcessView::pid)
            .collect();
        for pid in retry_pids {
            failed_refresh_pids.insert(pid);
            self.request_refresh(pid, crate::attach::monotonic_ns());
        }
    }
}
