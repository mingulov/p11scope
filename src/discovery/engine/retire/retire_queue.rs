//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/retire.rs

use super::*;

/// One snapshotted attached endpoint a global detach may retire: the
/// committed original index, endpoint key, module ids and the endpoint's
/// stable identity (for distinct slot counting across re-pins).
pub(in crate::discovery::engine) struct RetireEntry {
    pub(in crate::discovery::engine) index: u32,
    pub(in crate::discovery::engine) key: plan::AttachKey,
    pub(in crate::discovery::engine) modules: BTreeSet<plan::ModuleId>,
    pub(in crate::discovery::engine) endpoint: crate::discovery::coverage_retire::RetiredEndpoint,
}

/// The row of a stale report that the view's own pin did not confirm.
/// Withdrawn at capture end when every such report was answered.
pub(in crate::discovery::engine) const UNCONFIRMED_STALE: [&str; 2] = [
    "live discovery generation",
    "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
];

/// One row covers every way to lose a generation; this names the one.
fn report_lost_generation(which: &str) {
    if cfg!(test) || crate::run::capture_diagnostics_on() {
        eprintln!("p11scope: generation lost: {which}");
    }
}

impl Engine {
    /// A retained generation changed under an operation that needed it. Loss —
    /// unless the retained original pin *proves* the process simply ended, the
    /// same authority `queue_retirement` and the live-record rule already use:
    /// a `--cgroup` capture of a workload that forks per unit of work loses a
    /// generation mid-arm every time one of its subprocesses finishes, and that
    /// is the ordinary end of a process. Timing proof goes either way.
    #[track_caller]
    pub(in crate::discovery::engine) fn mark_generation_change(
        &mut self,
        view: ProcessViewId,
        subject: &str,
        reason: &str,
    ) {
        // A group in its final exit has ended too: it can never call or
        // load again, even before its pin reports the exit.
        if self.original_exited(view) || self.original_ending(view) {
            self.invalidate_causal_timing();
            return;
        }
        self.mark_live_loss(subject, reason);
    }

    #[track_caller]
    pub(in crate::discovery::engine) fn mark_live_loss(&mut self, subject: &str, reason: &str) {
        self.owned_run.doubt_initial_exec();
        self.invalidate_causal_timing();
        self.mark_partial(subject, reason);
    }

    /// The retirement justification for one view's committed pins
    /// (admission owner 3): liveness-derived, one place. `None`
    /// means the generation is unreadable — fail closed (keep pins
    /// + named gap) instead of retiring it.
    pub(crate) fn retirement_proof_for(&self, view: ProcessViewId) -> Option<RetirementProof> {
        let Some(live) = self
            .view_table
            .views()
            .iter()
            .find(|held| held.id() == view)
        else {
            return classify_retirement(false, Err("untracked".to_string()));
        };
        classify_retirement(true, live.original_generation_state())
    }

    /// The ONE exit-proof decider for loader-work consequences: every
    /// loader scan/record failure settlement (catch-up arms, deferred
    /// fallback, announced/zero-state records, missing-mapping reject,
    /// unreadable-view precheck) and every silent discard consults this
    /// function, never the bare predicate directly, so the proven-exit
    /// consequence can never diverge between arms. The predicate stays
    /// bare and honest (only `Ok(true)` proves); only the consequence
    /// is decided here. Non-loader lifecycle/retirement readers keep
    /// the bare predicate (different question, tabled in the report).
    pub(in crate::discovery::engine) fn exit_proven(&self, view: ProcessViewId) -> bool {
        self.original_exited(view)
    }

    /// The admission of the view retained under this number now.
    fn view_admission_of(&self, view: ProcessViewId) -> Option<ViewAdmission> {
        let views = self.view_table.views();
        views
            .iter()
            .find(|retained| retained.id() == view)
            .map(ProcessView::view_admission)
    }

    /// Whether an inventory preflight's stale views include a generation
    /// that was *lost*, not one that merely ended. A retained view whose
    /// original pin proves it exited is the process ending, which
    /// `queue_retirement` turns into an expected removal — and for a named
    /// target, the ordinary end of the capture. A newly opened view that
    /// ended is no loss either when every provider its finished scan found is
    /// hooked already, and has its own count when its scan ended with it
    /// ([`Self::newcomer_ended_unmissed`]).
    /// Asked before the retirement drops the view, while the pin is still held.
    pub(in crate::discovery::engine) fn inventory_preflight_lost_generation(
        &mut self,
        retained_stale: &BTreeSet<ProcessViewId>,
        stale: &BTreeSet<ProcessViewId>,
        new_views: &[InventoryNewView],
        candidate: &LiveCandidate,
    ) -> bool {
        let mut lost = self.retained_generation_lost(retained_stale);
        if lost {
            report_lost_generation("a retained process did not end");
        }
        for stale in stale.difference(retained_stale) {
            match new_views.iter().find(|(view, _, _)| view.id() == *stale) {
                Some(new) => lost |= !self.newcomer_ended_unmissed(new, candidate),
                None => {
                    lost = true;
                    report_lost_generation("the view is not known");
                }
            }
        }
        lost
    }

    /// Whether this newcomer has ended and every provider its scan could see
    /// was hooked: the scan ran to its end, and no function it decoded still
    /// waits for a hook. Hooks are per file, so the ones in place saw this
    /// process too.
    ///
    /// A scan that was cut short, mostly by that end, proves nothing. When it
    /// had found no provider, the process is one that nobody scanned:
    /// `pid_descendant_gaps` counts it, and a row would say it twice.
    ///
    /// It says nothing about a provider loaded after the scan. No record can:
    /// the exit record names only files that are watched already, and most
    /// captures get none. Such an end is the same loss as that of a process
    /// nobody ever scanned, and `pid_descendant_gaps` counts both, so the
    /// capture stays partial.
    fn newcomer_ended_unmissed(
        &mut self,
        (view, modules, _): &InventoryNewView,
        candidate: &LiveCandidate,
    ) -> bool {
        let gone = process::scan_failure_gone(view.original_exited() == Ok(true), view.pid());
        let whole = view.was_scanned_whole();
        let hooked = stale_views_own_no_delta_target(&BTreeSet::from([view.id()]), candidate);
        let counted =
            gone && !whole && modules.is_empty() && self.newcomer_end_is_counted(view.pid());
        let unmissed = gone && ((whole && hooked) || counted);
        if !unmissed {
            report_lost_generation(&format!(
                "a new process: ended={gone} scanned_whole={whole} hooked={hooked} \
                 providers={} counted={counted}",
                modules.len()
            ));
        }
        unmissed
    }

    /// Whether any of these retained views changed generation other than by
    /// a provable exit of its original process.
    pub(in crate::discovery::engine) fn retained_generation_lost(
        &self,
        retained_stale: &BTreeSet<ProcessViewId>,
    ) -> bool {
        retained_stale
            .iter()
            .any(|view| !self.original_exited(*view) && !self.original_ending(*view))
    }

    pub(in crate::discovery::engine) fn queue_inventory_retirements(
        &mut self,
        retirement_views: &BTreeSet<ProcessViewId>,
        stale: &BTreeSet<ProcessViewId>,
        departed: &BTreeSet<ProcessViewId>,
        pending_views: &mut PendingViewRetirements,
    ) {
        #[cfg(test)]
        if let Some(pid) = self.tick.exec_before_removal_for_test.take() {
            self.request_refresh_consumed(pid, Some(1));
        }
        // One final-exit read budget for the whole batch.
        let mut work = crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(
            self.frame.deadline(),
        );
        for view in retirement_views {
            let cause = if stale.contains(view) {
                RetirementCause::GenerationLost
            } else if departed.contains(view) {
                self.retire.ready_expected_removals.insert(*view);
                RetirementCause::ExpectedRemoval
            } else if self.hooks_outlive_the_scan(*view) {
                continue;
            } else {
                RetirementCause::ExecRefresh
            };
            self.queue_retirement_within(*view, cause, pending_views, &mut work);
        }
    }

    /// The one place every retirement intent is recorded, and therefore the one
    /// place that decides whether a generation that is no longer current was
    /// *lost* or simply *ended*. `still_the_same()` is false for both, so every
    /// caller that only asks that question hands this an incoming
    /// `GenerationLost`; the retained original pin is the stronger authority and
    /// `run` already treats it as definitive (`should_finish`, src/run.rs). A
    /// pin that proves the original exited names the ordinary leader-exit
    /// transition, so the capture ends instead of failing — the `LEADER_EXIT`
    /// record is still in the ring when the pidfd is already readable, and a
    /// short-lived target loses that race almost every time. A loss report
    /// the pin contradicts (it re-reads Current) or cannot judge (its
    /// observation failed, or no view is retained) is declined with a
    /// partial mark — never recorded, never sticky — and the next pass
    /// re-checks: a real exit is persistent, so deferral cannot hide one,
    /// while recording loss without positive evidence of change aborted
    /// live captures (E17 midfinal: an unprovable pin for a live caller
    /// skipped every terminal COUNT/EVIDENCE record). The exit verdict is
    /// observed once per call: a positive proof is reused below, so a later
    /// observation failure cannot overwrite it with fatal loss. An
    /// already-recorded loss stays sticky: only the incoming cause is
    /// reclassified.
    #[track_caller]
    pub(in crate::discovery::engine) fn queue_retirement(
        &mut self,
        view: ProcessViewId,
        cause: RetirementCause,
        pending_views: &mut PendingViewRetirements,
    ) {
        self.queue_retirement_within(
            view,
            cause,
            pending_views,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(
                self.frame.deadline(),
            ),
        );
    }

    /// [`Self::queue_retirement`] charging its final-exit proof to a
    /// caller-owned budget, so batch callers share one bound. It tracks
    /// its caller, so the loss witness names the real enqueue site.
    #[track_caller]
    pub(in crate::discovery::engine) fn queue_retirement_within(
        &mut self,
        view: ProcessViewId,
        mut cause: RetirementCause,
        pending_views: &mut PendingViewRetirements,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) {
        #[cfg(test)]
        {
            self.retire.last_retirement_caller_line_for_test =
                Some(std::panic::Location::caller().line());
        }
        // One exit observation per call: a positive proof below must
        // survive a later observation failure instead of becoming fatal
        // loss, so the merge reuses this verdict and never re-reads.
        let proven_exited = cause == RetirementCause::GenerationLost && self.original_exited(view);
        // A declined report has no side effects at all: re-verify before
        // clearing exec state, merging causes, or settling loader scans.
        if cause == RetirementCause::GenerationLost && !proven_exited {
            match self.retained_generation_state(view) {
                // A group in its final exit has ended even while its pidfd
                // is not ready yet: retire it as an expected end, like a
                // proven exit, instead of deferring with a gap.
                Some(Ok(OriginalGenerationState::Current))
                    if self.original_ending_within(view, work) =>
                {
                    cause = RetirementCause::ExpectedRemoval;
                }
                Some(Ok(OriginalGenerationState::Current)) | Some(Err(_)) | None => {
                    let admission = self.view_admission_of(view);
                    self.retire.doubt(view, admission);
                    self.mark_partial(UNCONFIRMED_STALE[0], UNCONFIRMED_STALE[1]);
                    return;
                }
                // The exit/reuse won the race after the stale report (or
                // after the first exit check): retire as an expected end,
                // mapped directly without a third pin read.
                Some(Ok(OriginalGenerationState::Exited | OriginalGenerationState::Reused)) => {
                    cause = RetirementCause::ExpectedRemoval;
                }
            }
        }
        self.owned_run.doubt_initial_exec_of(view);
        let incoming = cause;
        let previous = self.retire.retirement_intents.get(&view).copied();
        let cause = if cause == RetirementCause::GenerationLost && proven_exited {
            RetirementCause::ExpectedRemoval
        } else {
            cause
        };
        let cause = previous.map_or(cause, |current| current.merge(cause));
        let admission = self.view_admission_of(view);
        self.retire.answer_doubt(view, admission.as_ref(), cause);
        if cause != RetirementCause::ExpectedRemoval
            && self
                .retire
                .ended_pid_retirement
                .as_ref()
                .is_some_and(|ended| ended.owner.id() == view)
        {
            self.retire.ended_pid_retirement = None;
        }
        let pending_reason = match cause {
            RetirementCause::ExpectedRemoval => {
                "a deferred loader memory scan was unresolved at expected process exit"
            }
            RetirementCause::ExecRefresh | RetirementCause::GenerationLost => {
                "a deferred loader memory scan was unresolved at loader context retirement"
            }
        };
        self.settle_pending_loader_scans_for_view(
            view,
            pending_reason,
            cause == RetirementCause::ExpectedRemoval,
        );
        if cause != RetirementCause::ExpectedRemoval {
            self.retire.ready_expected_removals.remove(&view);
        }
        self.retire.retirement_intents.insert(view, cause);
        pending_views
            .entry(view)
            .and_modify(|current| *current = current.merge(cause))
            .or_insert(cause);

        if let Some(pid) = self
            .view_table
            .views()
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(ProcessView::pid)
        {
            match cause {
                RetirementCause::ExpectedRemoval => {
                    self.clear_refresh_for_view(view, pid);
                    // The view is leaving, so its pending poll dies with it:
                    // no rescan will settle it, and the removal evidence is
                    // its publication (F1).
                    self.turnover.settle_poll(pid);
                }
                RetirementCause::ExecRefresh | RetirementCause::GenerationLost => {
                    self.request_refresh(pid, crate::attach::monotonic_ns());
                }
            }
        }
        if cause == RetirementCause::GenerationLost
            && previous != Some(RetirementCause::GenerationLost)
        {
            let reason =
                "a retained process generation changed and was scheduled for conservative cleanup";
            if matches!(self.inputs.scope(), Scope::Pid(_)) {
                // The first named-generation loss terminates this capture:
                // one bounded witness, without per-record/per-PID history in
                // multi-process captures. This is a later observation, not a
                // replacement for the check that originally refused authority.
                let retained = self
                    .view_table
                    .views()
                    .iter()
                    .find(|candidate| candidate.id() == view);
                let pid = retained.map_or(0, ProcessView::pid);
                let original = match retained.map(ProcessView::original_generation_state) {
                    Some(Ok(OriginalGenerationState::Current)) => "Current",
                    Some(Ok(OriginalGenerationState::Exited)) => "Exited",
                    Some(Ok(OriginalGenerationState::Reused)) => "Reused",
                    Some(Err(_)) => "Unproven",
                    None => "Missing",
                };
                self.mark_live_loss(
                    "live discovery generation",
                    &format!(
                        "{reason}; view={} pid={pid} enqueue_line={} incoming={incoming:?} previous={previous:?} original={original} cancel_at_enqueue={}",
                        view.get(),
                        std::panic::Location::caller().line(),
                        self.cancellation_requested(),
                    ),
                );
            } else {
                self.mark_live_loss("live discovery generation", reason);
            }
        }
    }

    /// Whether `view`'s original thread group has exited or is in its
    /// final exit, so it can never run user code again: no further
    /// provider call and no further load can come from it. A per-process
    /// arm or hook that failed on such a group loses nothing a success at
    /// the same moment would have covered. Unlike `original_exited`, it
    /// never consumes a scripted pin answer.
    pub(in crate::discovery::engine) fn original_ending(&self, view: ProcessViewId) -> bool {
        self.original_ending_within(
            view,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(
                self.frame.deadline(),
            ),
        )
    }

    /// [`Self::original_ending`] charged to a caller-owned budget, so a
    /// loop over many views shares one bound; exhaustion answers false.
    pub(in crate::discovery::engine) fn original_ending_within(
        &self,
        view: ProcessViewId,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) -> bool {
        // The test override still charges the shared budget, so a test can
        // show a batch running out of it.
        #[cfg(test)]
        if self.retire.final_exit_views_for_test.contains(&view) {
            return work.spend(1);
        }
        self.view_table
            .views()
            .iter()
            .find(|candidate| candidate.id() == view)
            .is_some_and(|retained| retained.final_exit_in_progress_within(work))
    }

    #[cfg(test)]
    pub(crate) fn set_final_exit_for_test(&mut self, view: ProcessViewId) {
        self.retire.final_exit_views_for_test.insert(view);
    }

    /// Names what waits when queued retirements end a tick: a later rebuild
    /// finishes the cleanup. When all it postpones is the cleanup of groups
    /// that exited or are in their final exit, nothing observable waits: those
    /// groups can never call again. Anything else is a disclosed postponement.
    /// After the stop no later rebuild comes for a newcomer: it is named for
    /// what was missed, as at the stop gate, and postpones nothing.
    pub(in crate::discovery::engine) fn name_postponed_work(
        &mut self,
        stopped: bool,
        new_views: &[InventoryNewView],
        refreshed: bool,
    ) {
        if stopped {
            let modules = new_views.iter().flat_map(|(_, modules, _)| modules);
            self.name_newcomers_after_stop(
                new_views.iter().map(|(view, _, _)| view.id()),
                modules.map(|module| module.view),
            );
        }
        if self.postpones_only_ending_cleanup(stopped || new_views.is_empty(), !refreshed) {
            self.invalidate_causal_timing();
        } else {
            self.mark_partial(
                "live inventory transaction",
                "completed conservative retirement remains queued for a later current-state rebuild",
            );
        }
    }

    /// Whether a tick stopped by queued retirements postpones only the
    /// cleanup of ended groups: no newcomer, no refreshed live view, no
    /// rejected retry, and every queued retirement on a gone generation.
    /// Only a leaving retirement (a proven exit, an accepted generation
    /// loss, or a ready intake proof) queues a view that is no longer
    /// retained, so a released view is a gone generation; a retained one
    /// — an unscanned live context — counts only while its group is
    /// ending.
    pub(crate) fn postpones_only_ending_cleanup(
        &self,
        no_new_views: bool,
        no_refreshed_views: bool,
    ) -> bool {
        // One bound for the whole batch: a large retirement set spends at
        // most one proof's budget, and a spent budget keeps the gap.
        self.postpones_only_ending_cleanup_within(
            no_new_views,
            no_refreshed_views,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(
                self.frame.deadline(),
            ),
        )
    }

    /// [`Self::postpones_only_ending_cleanup`] charging every retained
    /// view's final-exit proof to one caller-owned budget.
    pub(in crate::discovery::engine) fn postpones_only_ending_cleanup_within(
        &self,
        no_new_views: bool,
        no_refreshed_views: bool,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) -> bool {
        no_new_views
            && no_refreshed_views
            && self.retire.pending_rejected_keys.is_empty()
            && self.retire.pending_retirements.iter().all(|view| {
                !self
                    .view_table
                    .views()
                    .iter()
                    .any(|retained| retained.id() == *view)
                    || self.original_ending_within(*view, work)
            })
    }

    /// Whether this view's retained original pin *proves* its process exited.
    /// A poll failure or a dropped view is not exit evidence and stays false,
    /// so an unprovable loss is never downgraded.
    pub(in crate::discovery::engine) fn original_exited(&self, view: ProcessViewId) -> bool {
        #[cfg(test)]
        if let Some(answer) = self.pop_pin_probe_exited() {
            return answer == Ok(true);
        }
        self.view_table
            .views()
            .iter()
            .find(|candidate| candidate.id() == view)
            .is_some_and(|retained| retained.original_exited() == Ok(true))
    }

    /// The retained pin's generation verdict for `view`: `None` when no
    /// view is retained. The one place `queue_retirement` re-verifies a
    /// loss report, so tests script the race there instead of in the pin.
    pub(in crate::discovery::engine) fn retained_generation_state(
        &self,
        view: ProcessViewId,
    ) -> Option<Result<OriginalGenerationState, String>> {
        #[cfg(test)]
        if let Some(answer) = self.pop_pin_probe_state() {
            return answer;
        }
        self.view_table
            .views()
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(|retained| retained.original_generation_state())
    }

    #[track_caller]
    pub(in crate::discovery::engine) fn queue_apply_outcome(
        &mut self,
        outcome: &ApplyOutcome,
        pending_views: &mut PendingViewRetirements,
    ) {
        self.queue_tick_outcome(outcome, &[], pending_views);
    }

    /// [`Self::queue_apply_outcome`] for an apply that also carried new
    /// processes. The ones still in `new_views` were not published: the tick
    /// asked for them again, or their exit is counted, so a stale report of
    /// one has no retained view to retire.
    #[track_caller]
    pub(in crate::discovery::engine) fn queue_tick_outcome(
        &mut self,
        outcome: &ApplyOutcome,
        new_views: &[InventoryNewView],
        pending_views: &mut PendingViewRetirements,
    ) {
        // Both an accepted candidate and a conservative cleanup consumed the
        // retry intent they were built from. Refusal and worker deferral retain it.
        if outcome.retains_intent() {
            self.retire
                .pending_rejected_keys
                .extend(outcome.newly_rejected_keys.iter().copied());
        } else {
            self.retire
                .pending_rejected_keys
                .retain(|key| !outcome.newly_rejected_keys.contains(key));
        }
        for context_id in &outcome.missing_contexts {
            let Some(context) = self.loader_registry.context(*context_id) else {
                continue;
            };
            let view = context.spec.view;
            self.queue_retirement(view, RetirementCause::ExecRefresh, pending_views);
        }
        let mut stale = outcome.stale_views.clone();
        stale.retain(|stale| !new_views.iter().any(|(view, _, _)| view.id() == *stale));
        self.queue_stale_views(&stale, pending_views);
    }
}
