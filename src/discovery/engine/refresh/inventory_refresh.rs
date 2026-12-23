//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/refresh.rs

use super::candidate_reuse::CandidateInputState;
use super::ended_in_tick::LeftOut;
use super::tick_stages::TickRetirements;
use super::*;

impl Engine {
    /// The tick itself. `refresh_inventory` owns `new_views` across its exits.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn refresh_inventory_inner(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        records: &mut Vec<QueuedDiscoveryRecord>,
        pending_views: &mut PendingViewRetirements,
        collect: &mut DiscoveryCollector<'_>,
        closure: &mut PauseClosure,
        new_views: &mut Vec<InventoryNewView>,
        tick_now: &mut TickClock<'_>,
        export_incomplete: &mut BTreeSet<ProcessViewId>,
        tail_settled: &mut bool,
    ) -> Result<bool> {
        self.tick.advance_serial();
        self.loader.note_tick_turn();
        self.owned_watch.prune_retries(self.view_table.views());
        if self.poll_global_retirement_barrier(session).is_some() {
            closure.fail();
            return Ok(false);
        }
        // Option 2: one bounded resume-arm stride first, so arming gets
        // its share of every pass — including passes that bail below
        // (named-pid with no request) — and the remainder resumes next
        // pass. Its skipped exports retry in `refresh_inventory`.
        let stride_changed = self.serve_resume_arm_stride(
            session,
            additions_allowed,
            pending_views,
            closure,
            export_incomplete,
        )?;
        // An owed getter pass needs no rescan, so it must not wait for one:
        // a quiet tick (no request, nothing new or removed) returns before
        // the export loop below, and a named-pid capture with no request
        // returns earlier still. Pay the debt first, every tick.
        if self.getter.owes_passes() && *additions_allowed {
            let mut getter_incomplete = BTreeSet::new();
            self.run_owed_getter_passes(
                session,
                additions_allowed,
                pending_views,
                closure,
                &mut getter_incomplete,
            );
            // A skipped pass (refused maps read, closed cycle) is requested too.
            self.request_skipped_export_views(SkipOrigin::OwedGetterPass, &getter_incomplete);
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
        }
        if !self.settle_named_generation(
            session,
            additions_allowed,
            records,
            pending_views,
            collect,
            closure,
        )? {
            return Ok(stride_changed);
        }
        let enumerate_start = crate::attach::monotonic_ns();
        let (pids, mut skipped) = scope_pids(self.inputs.scope());
        // The walk read every scope member (above the view cap too): only
        // such a walk proves a held pid left or was reused.
        let walk_complete = skipped.is_empty();
        let enumerate_end = crate::attach::monotonic_ns();
        let max_scan_pids = self.turnover.scan_limit();
        // Kernel threads never call providers: the live tick desires user
        // processes only, mirroring initial discovery (`discover_plan`). A
        // desired kthread would mark as a newcomer, defer the admission
        // window with a skip, and gap on admission — phantom loss on every
        // quiet host (public-cli metrics+system). The filter feeds the
        // desired set and the cap only: `live` below keeps the unfiltered
        // enumeration, so the scope walk still proves listed kernel threads
        // and their exits keep skipping the descendant-gap ledger. A named
        // capture still serves its exact pid. A selected transaction serves
        // its pid only while the user-process enumeration still lists it: a
        // positively identified kernel thread is never reinserted, and its
        // request resolves or stays queued through the serial/owner rules.
        let named = matches!(self.inputs.scope(), Scope::Pid(_));
        let desired_pids = if named {
            pids.clone()
        } else {
            // Cached across refreshes (§8.2): one directory mtime per
            // pid instead of a stat re-read each, re-classifying from
            // the fresh stat on any guard change, with identical
            // fail-closed semantics.
            self.cached_user_process_pids(&pids)
        };
        let membership_complete = skipped.is_empty() && desired_pids.len() <= max_scan_pids;
        let enumerated = desired_pids.len();
        let over_cap = enumerated > max_scan_pids;
        // Staleness tracks the live scope: departed pids prune every tick,
        // which is what bounds the map (a reappearing pid is PID reuse, a
        // new generation, correctly fresh).
        let live: BTreeSet<u32> = pids.iter().copied().collect();
        self.scheduler.prune_stale_to_enumerated(&live);
        // Fix7: departed handles-deferred pids owe no
        // retry — prune beside the scheduler's own stale set, so the
        // map never outgrows the live scope.
        self.handles.prune_deferred(&live);
        self.note_scope_walk(&live, enumerate_start, enumerate_end);
        let (desired, reconcile_evicted) = self.desired_tick_pids(&desired_pids, max_scan_pids);
        // The absence proof's selection arm: any enumerated member left
        // outside the desired set is unscanned with no arrival mark and no
        // queued work (cooling members are the isolated shape — admitted
        // long ago, evicted since, waiting out the cooldown unmarked and
        // unqueued). Stashed once per tick beside the selection, so all
        // four paths above maintain it with no dual bookkeeping.
        self.carried
            .note_selection(desired_pids.iter().any(|pid| !desired.contains(pid)));
        // The absence proof's walk arm: only a walk that listed every
        // member can prove an unlisted one maps nothing. Stashed beside
        // the selection bit so both retirement producers (this tick and
        // the replay freshen below) carry the same verdict; the walk's
        // own skips stay in `skipped` as the named gap.
        self.carried.note_scope_walk(walk_complete);
        // Only new candidates count: known views are retained, not selected.
        // The zero-cap short-circuit keeps its exact historical skip; the
        // scheduler publishes the ordinary/reconcile gaps itself.
        if over_cap && max_scan_pids == 0 {
            skipped.push(
                scan_cap_deferral(enumerated, 0, max_scan_pids, true)
                    .skipped(&scope_label(self.inputs.scope())),
            );
        }
        // A complete /proc sweep is authoritative membership for system scope
        // exactly as a complete cgroup walk is for cgroup scope: a retained
        // view whose pid is absent has departed. Over the cap or with skips,
        // neither scope claims authority.
        let membership_authoritative = membership_complete && self.admits_generations();
        let serviced_requests = self.refresh_request_snapshot();
        // H5 pressure: a service pass retains every request except its
        // selected one with serials and ages on every exit path, including
        // the empty-tick early return below. Only the selected request may
        // complete; unrelated requests are never cleared.
        let mut failed_refresh_pids: BTreeSet<u32> = BTreeSet::new();
        if self.pressure.in_service() {
            let selected = self.pressure.selected().map(|selection| selection.pid);
            failed_refresh_pids.extend(
                self.refresh_queue
                    .keys()
                    .filter(|pid| Some(**pid) != selected)
                    .copied(),
            );
        }
        let retirement_causes = self.tick_retirement_causes(&desired, membership_authoritative);
        let stale: BTreeSet<_> = retirement_causes
            .iter()
            .filter_map(|(view, (cause, _))| {
                (*cause == RetirementCause::GenerationLost).then_some(*view)
            })
            .collect();
        let departed: BTreeSet<_> = retirement_causes
            .iter()
            .filter_map(|(view, (cause, ready))| {
                (*cause == RetirementCause::ExpectedRemoval && *ready).then_some(*view)
            })
            .collect();
        let mut removed: BTreeSet<_> = stale.union(&departed).copied().collect();
        // Stale views whose loss report `queue_retirement` declines below:
        // no accepted decision exists for them, so they stay fully
        // retained and the final preflight does not judge them as newly
        // stale. Empty until the queue call decides.
        let mut declined: BTreeSet<ProcessViewId> = BTreeSet::new();
        let refreshed: BTreeSet<_> = retirement_causes
            .iter()
            .filter_map(|(view, (cause, _))| {
                (*cause == RetirementCause::ExecRefresh).then_some(*view)
            })
            .collect();
        let known_pids: BTreeSet<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| !removed.contains(&view.id()))
            .map(ProcessView::pid)
            .collect();
        // Held-back processes (their own data broke a candidate) wait for
        // their retry pass instead of blocking every later admission; a
        // hold ends when the pid leaves the scope or gets admitted.
        // Only a complete walk proves a pid left or was reused; a partial
        // walk keeps holds (and their backoff) as they are.
        self.newcomer.retain_holds(|pid, hold| {
            !known_pids.contains(pid)
                && (!walk_complete
                    || (live.contains(pid)
                        && hold.start_time.is_none_or(|time| {
                            crate::process::process_start_time(*pid).ok() == Some(time)
                        })))
        });
        // Admitted pids, open or closed, from the incrementally kept
        // count map: a still-listed one is the same lingering generation,
        // never a newcomer (see newcomer_arrival_possible). Closed
        // admissions stay on record after their views settle, so a readdir
        // race relisting a just-reaped pid cannot re-mark it.
        let new_pids: Vec<_> = desired
            .difference(&known_pids)
            .copied()
            .filter(|pid| !self.held_back_waiting(*pid))
            .filter(|pid| {
                newcomer_arrival_possible(
                    self.inputs.proc_root(),
                    *pid,
                    self.cgroup.admitted_pid_counts(),
                )
            })
            .collect();
        self.stage_timings.span(
            crate::timing::StageKind::Scan,
            "inventory_enumerate",
            enumerate_start,
            crate::attach::monotonic_ns(),
        );
        // Newcomer classification reads the previous tick's enumeration: a
        // candidate absent there was first observed this tick. Long runners
        // an over-cap pass deferred were enumerated before, so they are
        // backlog even though no arrival mark was ever set for them; timing
        // marks stay timing-only. Recorded every tick, even empty ones, so
        // the next tick compares against this enumeration. (A pressure
        // service pass restores this via its fairness checkpoint.)
        let newcomers: BTreeSet<u32> = self.scheduler.newcomers_in(&new_pids);
        self.scheduler.note_enumeration(&live);
        self.tick.forget_cut_scans_except(&live);
        // A droppable carried row is scheduled work like any other: the
        // tick proceeds to assembly so a proven-unmapped carrier retires
        // on the next genuinely idle pass instead of waiting for
        // unrelated activity. With no carriers the check short-circuits.
        if removed.is_empty()
            && refreshed.is_empty()
            && new_pids.is_empty()
            && !self.carried_rows_would_drop()
            && export_incomplete.is_empty()
            && !self.publish.held_back_attempt_due()
        {
            self.finish_tick_requests(session, &serviced_requests, &failed_refresh_pids);
            // No tick queued anything (a queued poll would have made a
            // retirement cause), so any pending poll is stale: forget it
            // with the requests rather than leaking it into a later tick.
            // A selected transaction never touches ordinary polls: it
            // queued none and settles none.
            if self.pressure.selected().is_none() {
                self.turnover.clear_polls();
            }
            for skip in skipped {
                self.mark_partial(&skip.subject, &skip.reason);
            }
            return Ok(stride_changed);
        }

        // The tick's deep-scan phase starts here: refreshed rescans plus
        // new-view admissions share one wall-time quantum and one admission
        // count bound. Direct scan calls outside this tick stay unbounded.
        self.scheduler.begin_deep_scan_tick(tick_now());
        // Per-tick admission bound: rotate past the last attempted newcomer
        // before selecting this tick's window. Failed opens/scans must not
        // consume the same first window forever and starve later processes.
        // Deferred requests and their explicit evidence are retained.
        // Newcomers first: with free slots, candidates absent from the
        // previous enumeration sort ahead of backlog up to a bounded share;
        // while view slots are scarce — a reconcile pass that just evicted
        // still counts as scarce — pending pids requested after the
        // previous tick started sort ahead of pending backlog up to the
        // same share, with rotation candidates appended after both
        // pending classes. Both windows interleave their pending classes
        // (leading backlog when the previous tick owed it one), so a
        // quantum-truncated round defers pending proportionally while
        // rotation waits; eviction-freed slots still reach pending waiters
        // first instead of refilling with never-touched long runners
        // ahead of them.
        let (admitted, deferred, ledger) =
            self.admission_window(&new_pids, &newcomers, &serviced_requests, reconcile_evicted);
        // Arrival marks in processing order (first diff wins; the admitted
        // window marks first so cap pressure lands on the deferred tail).
        let arrival_now = crate::attach::monotonic_ns();
        for pid in admitted.iter().chain(deferred.iter()) {
            self.mark_newcomer_arrival(*pid, arrival_now);
        }
        failed_refresh_pids.extend(deferred.iter().copied());
        if !deferred.is_empty() {
            skipped.push(new_processes_deferred(NEW_PROCESSES_DEFERRED[0]));
        }
        let newcomers_first = self
            .scheduler
            .newcomers_first(!refreshed.is_empty(), !admitted.is_empty());
        #[cfg(feature = "h6-reexec-diagnostic")]
        let initial_scan_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Scan,
                [Some(refreshed.len() as u64), None, None, None],
            )
        });
        let (refresh_outcome, admission_outcome) = if newcomers_first {
            let admission =
                self.admit_inventory_new_views(admitted, &ledger, max_scan_pids, &mut *tick_now);
            let refresh = self.scan_inventory_views(
                &refreshed,
                "a requested inventory refresh failed",
                &mut *tick_now,
            );
            (refresh, admission)
        } else {
            let refresh = self.scan_inventory_views(
                &refreshed,
                "a requested inventory refresh failed",
                &mut *tick_now,
            );
            // Admissions keep their own quantum: a rescan phase that spent
            // the first quantum must not leave every newcomer unattempted.
            self.scheduler.extend_tick_deadline_for_admissions();
            let admission =
                self.admit_inventory_new_views(admitted, &ledger, max_scan_pids, &mut *tick_now);
            (refresh, admission)
        };
        let (mut refreshed_scans, failed_scan_pids, deferred_scan_pids, refresh_skips) =
            refresh_outcome;
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = initial_scan_span {
            span.finish(
                if failed_scan_pids.is_empty() && deferred_scan_pids.is_empty() {
                    DiagnosticOutcome::Ok
                } else {
                    DiagnosticOutcome::Incomplete
                },
            );
        }
        failed_refresh_pids.extend(failed_scan_pids.iter().copied());
        failed_refresh_pids.extend(deferred_scan_pids);
        skipped.extend(refresh_skips);
        self.settle_polling_rescans(&refreshed_scans, &failed_scan_pids, &removed);
        let (admitted_views, failed_admission_pids, admission_skips) = admission_outcome;
        new_views.extend(admitted_views);
        failed_refresh_pids.extend(failed_admission_pids);
        skipped.extend(admission_skips);
        for (view, _, _) in new_views.iter() {
            if !view.still_the_same() && view.original_exited() != Ok(true) {
                skipped.push(Skipped {
                    subject: "process view".into(),
                    reason: STALE_VIEW_REASON.into(),
                });
            }
        }
        let mut new_view_pids: BTreeSet<_> =
            new_views.iter().map(|(view, _, _)| view.pid()).collect();
        let mut deferred_new_view_records = Vec::new();
        let mut refreshed_ok: BTreeSet<_> =
            refreshed_scans.iter().map(|(view, _, _)| *view).collect();
        // Trial builds in newcomer isolation must not leak rejected keys:
        // remember the set the first build starts from.
        let saved_rejected_keys = self.retire.rejected_keys().clone();
        let saved_superseded_keys = self.retire.superseded_keys().clone();
        // First-candidate reuse fences: the inputs the First build is
        // about to consume, the pin-set generation it clones, and the
        // changed-latch flags it clones (a `Cell` latch bumps no
        // version). The Final build may reuse the First candidate only
        // if every fence still matches there.
        #[cfg(not(test))]
        let reuse_enabled = true;
        #[cfg(test)]
        let reuse_enabled = self.candidate_reuse_enabled();
        let first_removed = removed.clone();
        let mut first_new_view_ids: Vec<_> =
            new_views.iter().map(|(view, _, _)| view.id()).collect();
        let first_pinned_fence = (
            self.publish.pinned().revision(),
            self.publish.pinned().copy_version(),
        );
        let first_pinned_changed = self.publish.pinned().changed_flags_snapshot();
        let (mut candidate, first_direct) = match inventory_candidate_observed(
            session,
            InventoryDiagnosticPass::First,
            || {
                [
                    Some(removed.len() as u64),
                    Some(refreshed_scans.len() as u64),
                    Some(new_views.len() as u64),
                    None,
                ]
            },
            || {
                self.inventory_candidate(
                    &removed,
                    &refreshed_scans,
                    new_views,
                    skipped.clone(),
                    &declined,
                )
            },
        ) {
            Ok(candidate) => (candidate, true),
            Err(error) => match self.isolate_broken_newcomers(
                &removed,
                &refreshed_scans,
                new_views,
                &mut skipped,
                &declined,
                saved_rejected_keys,
                saved_superseded_keys,
                &mut *tick_now,
            ) {
                Some(isolation) => {
                    new_view_pids.retain(|pid| {
                        !isolation.held.contains(pid) && !isolation.deferred.contains(pid)
                    });
                    failed_refresh_pids.extend(isolation.deferred.iter().copied());
                    (isolation.candidate, false)
                }
                None => {
                    self.note_dropped_tick(&error, &serviced_requests, &failed_refresh_pids);
                    *additions_allowed = false;
                    closure.fail();
                    return Ok(stride_changed);
                }
            },
        };
        let mut admission = self.preflight_tick_candidate(
            session,
            InventoryDiagnosticPass::First,
            &candidate,
            &removed,
            new_views,
            &declined,
        );
        let mut changed = if matches!(self.inputs.scope(), Scope::Pid(_))
            && !self.view_table.exec_rearm_views().is_empty()
        {
            false // The final candidate latches only after its preservation check.
        } else {
            self.latch_candidate_ambiguity(&candidate.plan)
        };
        changed |= stride_changed;
        // The latch above is the one post-First-build plan mutation reuse
        // must see: a latched ambiguity changes the plan the Final build
        // would clone, so a changed latch disables reuse below.
        let first_latch_changed = changed;
        self.retire
            .note_rejected(admission.newly_rejected_keys.iter().copied());
        // Processes that ended since this tick read them; the next one retires
        // those that had a view before.
        let mut ended: BTreeSet<ProcessViewId> = BTreeSet::new();
        let mut left_out = LeftOut::Clean;
        if !admission.stale_views.is_empty()
            && let Some(left) = self.leave_out_ended(
                &mut admission,
                &mut candidate,
                new_views,
                &mut new_view_pids,
                &mut refreshed_scans,
                &mut refreshed_ok,
                &mut ended,
                &mut failed_refresh_pids,
                "an exact retained or newly opened process generation changed during inventory preflight",
            )
        {
            left_out = left;
            first_new_view_ids = new_views.iter().map(|(view, _, _)| view.id()).collect();
        }
        if !admission.stale_views.is_empty() {
            changed |= self.settle_stale_admission(
                &admission.stale_views,
                new_views,
                &candidate,
                &mut failed_refresh_pids,
                session,
                additions_allowed,
                records,
                pending_views,
                collect,
                closure,
            )?;
            return Ok(changed);
        }
        if !admission.targets_ok
            && admission.missing_contexts.is_empty()
            && left_out == LeftOut::Clean
        {
            self.mark_partial(
                "live inventory transaction",
                "candidate preflight failed; canonical identity, plan, and links were unchanged",
            );
            changed |= self.process_discovery_records(
                session,
                records,
                pending_views,
                additions_allowed,
                collect,
                closure,
            )?;
            return Ok(changed);
        }

        let first_state = CandidateInputState::of(self);
        let mut reusable_first =
            (reuse_enabled && first_direct && !first_latch_changed && left_out == LeftOut::Clean)
                .then_some(candidate);
        for context_id in &admission.missing_contexts {
            let Some(context) = self.loader_registry.context(*context_id) else {
                continue;
            };
            let view = context.spec.view;
            if !removed.contains(&view) {
                refreshed_ok.insert(view);
            }
            if let Some(pid) = self
                .view_table
                .views()
                .iter()
                .find(|candidate| candidate.id() == view)
                .map(ProcessView::pid)
            {
                self.request_refresh(pid, crate::attach::monotonic_ns());
            }
        }

        let mut retirement_views: BTreeSet<_> = removed.union(&refreshed_ok).copied().collect();
        self.queue_inventory_retirements(&retirement_views, &stale, &departed, pending_views);
        // Accepted decisions govern the removal sets: a stale view with no
        // recorded intent was declined (a contradicted or unprovable
        // report), so it stays fully retained — view, contexts, claims,
        // slots — and the next pass re-checks. A sticky earlier intent
        // still stands. Departed and refreshed views are never declined.
        declined = stale
            .iter()
            .filter(|view| !self.retire.intents().contains_key(*view))
            .copied()
            .collect();
        let first_declined = ended.clone();
        declined.extend(ended.iter().copied());
        if !declined.is_empty() {
            removed.retain(|view| !declined.contains(view));
            retirement_views.retain(|view| !declined.contains(view));
            self.cull_shadowed_newcomers(&declined, new_views, &mut new_view_pids);
        }
        let retirements = self.retire_tick_contexts(
            &retirement_views,
            &mut failed_refresh_pids,
            session,
            additions_allowed,
            pending_views,
            collect,
            closure,
        )?;
        let TickRetirements {
            failed: failed_retirements,
            contexts: context_retirements,
            started: mutation_started,
            changed: retirement_changed,
        } = retirements;
        changed |= retirement_changed;
        removed.retain(|view| !failed_retirements.contains(view));
        refreshed_ok.retain(|view| !failed_retirements.contains(view));
        // Only a view that is actually leaving queues the conservative
        // replay: that candidate drops every pin the view owns, which is
        // right for a generation that is gone and wrong for a retained
        // view whose loader contexts merely retired for a refresh (the
        // ExecRefresh rule at the other queueing site). A refreshed live
        // holder queued here would have its provider re-pinned under a
        // fresh object id on the next build, retiring its whole slot
        // generation and allocating a duplicate one, so its calls would
        // fall in detach/reattach windows and never count.
        // The complement the replay skips: retained live contexts the
        // rescan below must settle first (same files keep their pins).
        // Only a rescan that does not complete falls back to the
        // conservative cleanup, after it.
        let rescan_contexts: BTreeSet<_> = context_retirements
            .iter()
            .copied()
            .filter(|view| {
                !removed.contains(view)
                    && self
                        .view_table
                        .views()
                        .iter()
                        .find(|candidate| candidate.id() == *view)
                        .is_some_and(ProcessView::still_the_same)
            })
            .collect();
        let completed_retirements =
            completed_retirement_intent(&removed, &context_retirements, &failed_retirements);
        self.retire
            .queue_replay(completed_retirements.iter().copied().filter(|view| {
                removed.contains(view)
                    || !self
                        .view_table
                        .views()
                        .iter()
                        .find(|candidate| candidate.id() == *view)
                        .is_some_and(ProcessView::still_the_same)
            }));
        let mut pre_candidate_records = Vec::new();
        for queued in std::mem::take(records) {
            if new_view_pids.contains(&((queued.record.pid_tgid >> 32) as u32)) {
                deferred_new_view_records.push(queued);
            } else {
                pre_candidate_records.push(queued);
            }
        }
        *records = pre_candidate_records;
        let pre_candidate_result = self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        );
        records.extend(deferred_new_view_records);
        changed |= pre_candidate_result?;
        if !self.retire.queued().is_empty() || !self.retire.rejected_keys().is_empty() {
            // The tick stops here and a later rebuild finishes the cleanup.
            // When all it postpones is the cleanup of groups that exited or
            // are in their final exit — no newcomer, no refreshed live view,
            // no rejected retry — nothing observable waits: those groups can
            // never call again. Anything else is a disclosed postponement.
            if self.postpones_only_ending_cleanup(new_views.is_empty(), refreshed_ok.is_empty()) {
                self.invalidate_causal_timing();
            } else {
                self.mark_partial(
                    "live inventory transaction",
                    "completed conservative retirement remains queued for a later current-state rebuild",
                );
            }
            return Ok(changed);
        }
        #[cfg(feature = "h6-reexec-diagnostic")]
        let rescan_span = session.reexec_diagnostic().filter(|d| d.active()).map(|d| {
            d.begin(
                DiagnosticPhase::Scan,
                [Some(refreshed_ok.len() as u64), None, None, None],
            )
        });
        let (rescanned, failed_rescan_pids, deferred_rescan_pids, rescan_skips) =
            self.rescan_after_retirement(&refreshed_ok);
        #[cfg(feature = "h6-reexec-diagnostic")]
        if let Some(span) = rescan_span {
            span.finish(
                if failed_rescan_pids.is_empty() && deferred_rescan_pids.is_empty() {
                    DiagnosticOutcome::Ok
                } else {
                    DiagnosticOutcome::Incomplete
                },
            );
        }
        failed_refresh_pids.extend(failed_rescan_pids);
        failed_refresh_pids.extend(deferred_rescan_pids);
        // On the reuse path the rescan skips are recorded directly (the
        // skipped Final build would have recorded them); keep a copy.
        let mut rescan_skips_replay = if reusable_first.is_some() {
            rescan_skips.clone()
        } else {
            Vec::new()
        };
        skipped.extend(rescan_skips);
        let first_refreshed_scans = std::mem::replace(&mut refreshed_scans, rescanned);
        refreshed_ok = refreshed_scans.iter().map(|(view, _, _)| *view).collect();
        refreshed_ok.retain(|view| !failed_retirements.contains(view));
        let unscanned_contexts: Vec<_> = rescan_contexts
            .iter()
            .filter(|view| !failed_retirements.contains(view) && !refreshed_ok.contains(view))
            .copied()
            .collect();
        if !unscanned_contexts.is_empty() {
            self.retire.queue_replay(unscanned_contexts);
            self.mark_partial(
                "live inventory transaction",
                "completed conservative retirement remains queued for a later current-state rebuild",
            );
            return Ok(changed);
        }
        refreshed_scans.retain(|(view, _, _)| refreshed_ok.contains(view));
        // Test-only staging for the reuse twin: latch the committed
        // changed flags here, after the First build cloned clean pins
        // and before the Final build (or its reuse) reads them —
        // exactly where a between-builds `check_unchanged` detection
        // would land. The fence below must see this latch.
        #[cfg(test)]
        if self.tick.latch_pinned_changed_between_builds_for_test {
            self.publish.pinned.latch_changed_for_test();
        }
        // Test-only staging for the reuse twin: file the staged typed deferral between the First
        // snapshot and the Final fence check (same shape, new counts).
        #[cfg(test)]
        if let Some((subject, reason)) = self
            .apply_knobs
            .restage_deferral_between_builds_for_test
            .take()
        {
            self.mark_deferral(&subject, reason);
        }
        // Reuse the First candidate as the Final one only when the Final
        // build would consume identical inputs against identical state:
        // same removed/declined/new-view sets, rescans with identical
        // module and pin content, an unchanged committed plan, pin set
        // and changed-latch flags, facts revision and counters, and no
        // selection state for the candidate tail to re-derive against
        // the live loader registry. Anything else rebuilds exactly as
        // before.
        let reuse_first = reusable_first.is_some()
            && !self.newcomer.full_candidate_forced()
            && removed == first_removed
            && declined == first_declined
            && new_views
                .iter()
                .map(|(view, _, _)| view.id())
                .eq(first_new_view_ids.iter().copied())
            && (
                self.publish.pinned().revision(),
                self.publish.pinned().copy_version(),
            ) == first_pinned_fence
            && self.publish.pinned().changed_flags_snapshot() == first_pinned_changed
            && first_state.is_unchanged(self)
            && self.selection.claims().is_empty()
            && self.selection.tables().is_empty()
            && refreshed_scans_equal(&first_refreshed_scans, &refreshed_scans);
        // A provider process that ends while the plan is built is left out and
        // the plan is built again for the others. Each round has fewer
        // processes than the one before.
        // The same when it ends after the last check, just before the apply.
        let (outcome, rearms, conservative_only) = loop {
            let (candidate, lowered_exec_rearms, admission) = loop {
                let mut candidate = match inventory_candidate_observed(
                    session,
                    InventoryDiagnosticPass::Final,
                    || {
                        [
                            Some(removed.len() as u64),
                            Some(refreshed_scans.len() as u64),
                            Some(new_views.len() as u64),
                            None,
                        ]
                    },
                    || {
                        if reuse_first && reusable_first.is_some() {
                            self.note_object_skips(std::mem::take(&mut rescan_skips_replay));
                            Ok(reusable_first
                                .take()
                                .expect("reuse was fenced on a held First candidate"))
                        } else {
                            self.inventory_candidate(
                                &removed,
                                &refreshed_scans,
                                new_views,
                                skipped.clone(),
                                &declined,
                            )
                        }
                    },
                ) {
                    Ok(candidate) => candidate,
                    Err(error) => {
                        self.note_dropped_tick(&error, &serviced_requests, &failed_refresh_pids);
                        *additions_allowed = false;
                        closure.fail();
                        return Ok(changed);
                    }
                };
                // Declined views stay in the candidate's pins and modules (the
                // apply carries them over unchanged) but leave its currency set:
                // the apply reads `candidate.views` raw for its admission,
                // attach, and finalize staleness checks, and a known-stale
                // deferral must not trip any of them.
                candidate.views.retain(|view| !declined.contains(view));
                // Exec-refreshed views whose rescan re-accepted the same static
                // PID targets force them through detach/replace: PID-bound links may
                // be dead while still recorded as attached. Global file links remain
                // governed by the ordinary delta. Lowered before admission so
                // the forced targets are preflighted like any other replacement.
                self.lower_registered_retries(session, &mut candidate);
                let lowered_exec_rearms = self.lower_exec_rearms(
                    session,
                    &mut candidate,
                    &refreshed_ok,
                    &serviced_requests,
                );
                // Declined views keep their retained coverage but mint no fresh
                // links: withhold their sole-owned retries before admission, so the
                // currency exemption below cannot attach them unproven.
                self.withhold_declined_retry_targets(&mut candidate, &declined);
                let mut admission = self.preflight_tick_candidate(
                    session,
                    InventoryDiagnosticPass::Final,
                    &candidate,
                    &removed,
                    new_views,
                    &declined,
                );
                if !admission.stale_views.is_empty() {
                    let left = self.leave_out_ended(
                    &mut admission,
                    &mut candidate,
                    new_views,
                    &mut new_view_pids,
                    &mut refreshed_scans,
                    &mut refreshed_ok,
                    &mut ended,
                    &mut failed_refresh_pids,
                    "an exact retained or newly opened process generation changed during post-retirement preflight",
                );
                    declined.extend(ended.iter().copied());
                    if left == Some(LeftOut::Rebuild) {
                        continue;
                    }
                }
                break (candidate, lowered_exec_rearms, admission);
            };
            if candidate.has_exec_receipts()
                && (!admission.targets_ok
                    || !admission.stale_views.is_empty()
                    || !admission.missing_contexts.is_empty())
            {
                self.intake.defer_for_continuity();
                *additions_allowed = false;
                self.mark_partial("live exec continuity", "preservation candidate lost its preflight or original custody; refresh remains pending before static mutation");
                return Ok(changed);
            }
            if !candidate.has_exec_receipts() {
                changed |= self.latch_candidate_ambiguity(&candidate.plan);
            }
            self.retire
                .note_rejected(admission.newly_rejected_keys.iter().copied());
            let conservative_only = admission.requires_conservative_apply(mutation_started);
            if !admission.stale_views.is_empty() || !admission.missing_contexts.is_empty() {
                changed |= self.settle_lost_preflight(
                    admission,
                    new_views,
                    &candidate,
                    &removed,
                    &refreshed_ok,
                    conservative_only,
                    session,
                    additions_allowed,
                    records,
                    pending_views,
                    collect,
                    closure,
                )?;
                return Ok(changed);
            }
            if !admission.targets_ok {
                self.mark_partial(
                "live inventory transaction",
                "post-retirement candidate preflight failed; conservative retirements were committed and additions were blocked",
            );
                if mutation_started {
                    *additions_allowed = false;
                }
                return Ok(changed);
            }

            let extra_views: Vec<_> = new_views.iter().map(|(view, _, _)| view).collect();
            let rearms = (lowered_exec_rearms, candidate.completed_rearms());
            let mut outcome = match self.apply_candidate(
                session,
                candidate,
                additions_allowed,
                true,
                &extra_views,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    self.note_dropped_tick(&error, &serviced_requests, &failed_refresh_pids);
                    *additions_allowed = false;
                    closure.fail();
                    return Ok(changed);
                }
            };
            if let Some(given_back) = outcome.given_back.take() {
                let (mut candidate, mut admission) = *given_back;
                let left = self.leave_out_ended(
                    &mut admission,
                    &mut candidate,
                    new_views,
                    &mut new_view_pids,
                    &mut refreshed_scans,
                    &mut refreshed_ok,
                    &mut ended,
                    &mut failed_refresh_pids,
                    "an exact newly opened process generation changed just before the apply",
                );
                declined.extend(ended.iter().copied());
                if left.is_some() {
                    continue;
                }
                changed |= self.settle_lost_preflight(
                    admission,
                    new_views,
                    &candidate,
                    &removed,
                    &refreshed_ok,
                    conservative_only,
                    session,
                    additions_allowed,
                    records,
                    pending_views,
                    collect,
                    closure,
                )?;
                return Ok(changed);
            }
            break (outcome, rearms, conservative_only);
        };
        self.record_apply_timing(&outcome);
        if outcome.disposition == ApplyDisposition::Deferred {
            // Retain exact original request serials, ages, newcomers and exec
            // markers. The fresh frame will reopen and rescan these views.
            self.queue_apply_outcome(&outcome, pending_views);
            closure.fail();
            self.intake.queue(std::mem::take(records));
            return Ok(changed || outcome.changed);
        }
        if !outcome.retains_intent() {
            self.settle_tick_rearms(session, rearms.0, &rearms.1, &outcome);
        }
        if Self::should_owe_tick_blocked_static(&outcome, *additions_allowed) {
            self.owe_tick_blocked_static(&outcome.static_failure_targets);
        }
        // An unpublished newcomer committed nothing: it is released and requested again (U-07).
        let new_view_ids: BTreeSet<_> = if conservative_only {
            BTreeSet::new()
        } else {
            new_views
                .iter()
                .map(|(view, _, _)| view.id())
                .filter(|view| !outcome.unpublished_views.contains(view))
                .collect()
        };
        let new_view_pids: Vec<_> = new_view_pids.into_iter().collect();
        for view in outcome.stale_views.iter().chain(&outcome.unpublished_views) {
            if let Some(pid) = new_views
                .iter()
                .find(|(candidate, _, _)| candidate.id() == *view)
                .map(|(view, _, _)| view.pid())
            {
                self.request_refresh(pid, crate::attach::monotonic_ns());
                failed_refresh_pids.insert(pid);
            }
        }
        if outcome.accepted() && !conservative_only {
            self.retain_admitted_newcomers(new_views, &new_view_ids, records);
        } else if !outcome.published_newcomers.is_empty() {
            self.retain_newcomers_to_arm(new_views, &outcome.published_newcomers, records);
        }
        self.queue_tick_outcome(&outcome, new_views, pending_views);
        closure.observe_apply(&outcome);
        changed |= outcome.changed;
        changed |= self.process_discovery_records(
            session,
            records,
            pending_views,
            additions_allowed,
            collect,
            closure,
        )?;
        if !outcome.accepted() {
            return Ok(changed);
        }
        if matches!(self.inputs.scope(), Scope::Pid(_)) && self.intake.physical_gap().open {
            self.retry_failed_static_views(&outcome, &mut failed_refresh_pids);
        }
        if conservative_only || !*additions_allowed {
            failed_refresh_pids.extend(retirement_views.iter().filter_map(|view| {
                self.view_table
                    .views()
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .map(ProcessView::pid)
            }));
            failed_refresh_pids.extend(new_view_pids);
        }
        self.release_removed_views(&removed, &refreshed_ok);
        changed |= self.arm_tick_views(
            &refreshed_ok,
            &new_view_ids,
            &mut failed_refresh_pids,
            export_incomplete,
            tail_settled,
            session,
            additions_allowed,
            records,
            pending_views,
            collect,
            closure,
        )?;
        self.finish_tick_requests(session, &serviced_requests, &failed_refresh_pids);
        Ok(changed)
    }
}
