//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/terminal.rs

use super::*;

/// The retained consumer (§6.4): a finished outcome keeps
/// today's reads; a retained run drains beside its driver, and a
/// malformed mixture holds its owners and reports.
impl ClassicDriver<'_> {
    pub(in crate::inventory) fn consume_outcome(
        &mut self,
        outcome: ClassicOutcome<FacadeLane>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        match outcome.into_completion() {
            Ok(ClassicCompletion::Finalized {
                stopped,
                error,
                zero_pass,
            }) => {
                self.complete_published_joint_lane();
                (stopped, self.fold_retained_joint_error(error), zero_pass)
            }
            Ok(ClassicCompletion::Retained { run, error }) => {
                self.consume_retained_run(run, error, clock, publish)
            }
            Err(mixed) => {
                // Defensive: neither loop mixes retained owners with
                // stopped evidence. Hold the run for exit and report.
                if let Some(run) = mixed.retained {
                    ExitRetention::hold(run);
                }
                let error = mixed.error.or_else(|| {
                    Some(anyhow::anyhow!(
                        "retained completion mixed stopped and unfinished owners"
                    ))
                });
                (mixed.stopped, error, mixed.zero_pass)
            }
        }
    }

    /// Fold the Joint first error into a retained outcome or an abandoned
    /// terminal Finish. An earlier outcome error stays first. Ordinary
    /// completion must not revive a prior promotion-winding refusal.
    /// Overload degradation: a joint `Unavailable` finish whose first
    /// kept hold carries a typed overload cause (a staging or admission
    /// refusal, a re-arm-admittable audit-step latch, or either
    /// no-progress watchdog trip, recorded on the coordinator by the
    /// hold) and has S1 data degrades to its already-staged counted gaps
    /// with rc 0. Calls happened, so the report shows data; the gaps name
    /// the loss. Any other `Unavailable` (an internal invariant refusal),
    /// every other failure, and an overload with no observed S1 edge
    /// still end the run.
    pub(in crate::inventory) fn fold_retained_joint_error(
        &mut self,
        error: Option<anyhow::Error>,
    ) -> Option<anyhow::Error> {
        if self.suspended
            || (self.stop_requested && matches!(self.joint_finish, JointFinishDriver::Abandoned))
        {
            let first = self.joint_first_error.take();
            error.or_else(|| {
                let first = first?;
                if first == crate::inventory_semantics::SemanticRefusal::Unavailable.code()
                    && self.coordinator.joint_first_overload()
                    && self.coordinator.registry().counter_census().0 > 0
                {
                    return None;
                }
                Some(anyhow::anyhow!(first))
            })
        } else {
            error
        }
    }

    /// Release a Published Joint lane at the terminal consume: no
    /// further hook will reap it. Steps the wound-down on the 10 ms
    /// cadence while the detach still runs; a quick join completes
    /// with no hold. The wait mirrors the legacy owned-detach wait:
    /// it runs until the detach completes, interruptible only by the
    /// second operator signal (each waiting step escalates like the
    /// lane stop). The run deadline ends the capture window, not the
    /// stop, so a normal timed stop gains no hold past it. Polling
    /// and unbegun lanes stay seated for their hooks.
    pub(in crate::inventory) fn complete_published_joint_lane(&mut self) {
        while matches!(self.joint_finish, JointFinishDriver::Published) && self.semantic.is_some() {
            let started = crate::clock::now();
            self.step_retained_joint_finish();
            if matches!(self.joint_finish, JointFinishDriver::Published) && self.semantic.is_some()
            {
                if self.second_signal.is_some_and(|signal| signal()) {
                    self.escalate_joint_finish("second stop during joint finish");
                    return;
                }
                let elapsed = crate::clock::elapsed(&started);
                if elapsed < Duration::from_millis(10) {
                    crate::clock::sleep(Duration::from_millis(10) - elapsed);
                }
            }
        }
    }

    /// Hold a Joint commit stuck Pending past the retained wall
    /// bound: serve the hold's post-commit summary past the handoff
    /// (marked Partial, like a conversion), dropping the hold error
    /// so the run exits 0, clear the pending flag, and name the hold
    /// in its own gap plus a stderr line. The pump's next Poll then
    /// legacy-commits past the held lane and the report writes.
    pub(in crate::inventory) fn hold_stuck_retained_joint_publication(
        &mut self,
        stalled: Duration,
    ) {
        self.snapshot_seated_summary();
        if let Some(summary) = self.seated_summary.as_mut() {
            summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
        }
        // A standing publication, whoever owns it, goes to the one
        // terminal owner (a seated one through the stuck hold below);
        // a seated lane whose commit is stuck before any publication
        // stood is held the same way.
        self.own_terminal_joint_publications(TerminalPath::RetainedStuck);
        self.hold_seated_lane_for_retained_stuck();
        self.joint_commit_pending = false;
        self.coordinator.note_scope_gap(
            "retained joint publication timed out".to_string(),
            format!(
                "the joint publication was still pending {}s after the deadline; the semantic lane was held and the report written without its latest pass",
                stalled.as_secs(),
            ),
        );
        self.warn(&format!(
            "p11scope: the joint publication was still pending {}s after the deadline; the semantic lane is held so the report can be written",
            stalled.as_secs(),
        ));
    }

    /// The stuck bound's seated hold: hold the seated lane for exit
    /// (the hold's total abandon clears its publication) and serve
    /// the hold's post-commit summary past the handoff, marked
    /// Partial like a conversion. No seated lane: a no-op.
    pub(in crate::inventory) fn hold_seated_lane_for_retained_stuck(&mut self) {
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        if let Some(lane) = self.semantic.take() {
            let (_, summary) = Self::hold_joint_lane_for_exit(
                lane,
                &mut *self.coordinator,
                "retained joint publication timed out",
                "joint finish abandoned for exit",
                &mut warn,
                None,
            );
            self.seated_summary = Some(summary);
            if let Some(summary) = self.seated_summary.as_mut() {
                summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
            }
        }
    }

    /// Drain a retained run beside its driver: every 10 ms poll with
    /// a 1024-action budget until the run finalizes. An abandoned
    /// Joint finish exits through the folded first error; the lane
    /// stays held, never joined or minted.
    pub(in crate::inventory) fn consume_retained_run(
        &mut self,
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        self.consume_retained_run_with_bound(
            run,
            error,
            clock,
            publish,
            RETAINED_JOINT_PUBLICATION_TIMEOUT,
        )
    }

    /// The drain above with an explicit wall bound on a continuously
    /// pending Joint commit (tests pose a short one; production
    /// passes the retained publication timeout). Past the bound the
    /// drain holds the stuck lane — named gap, Partial summary, no
    /// run error — so the report still writes instead of hanging.
    pub(in crate::inventory) fn consume_retained_run_with_bound(
        &mut self,
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
        bound: Duration,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        self.suspended = true;
        // Freeze the pre-arm stop boundary and probe result on entry: the
        // retained drain never called `on_stop_requested`, so without this
        // the terminal close samples the probe after the detach (native: a
        // Ctrl-C during detach relabels a deadline end) or never samples it
        // at all (scan-only: an operator stop ends `scope_end` with no
        // bound). First wins; an earlier `on_stop_requested` freeze stands.
        if self.prearm_probe_stop.is_none() {
            self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
        }
        self.coordinator
            .freeze_prearm_stop(crate::attach::monotonic_ns());
        // The retained path skipped the stop hook: before any retained
        // commit, a winding or ownerless publication settles or is held
        // here. A seated one stays with the retained commit poll.
        self.own_terminal_joint_publications(TerminalPath::RetainedEntry);
        // Name a deadline-retained pending publication: a slow drain
        // is visible instead of a silent hang.
        if run.stop_cause == Some(crate::inventory_capture::ZeroPassCause::Deadline)
            && self.publication_pending()
        {
            self.warn(
                "p11scope: the deadline arrived while a joint publication was still pending; draining the retained run to write the report",
            );
        }
        let mut outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        // Start of the current continuously pending Joint commit, if
        // any; any Published, refusal or conversion resets it.
        let mut pending_since: Option<Instant> = None;
        // Start and poll count of the current begun seated finish: the
        // retained commit poll steps it, so the direct stop's settle
        // bound bounds it here as well.
        let settle_bound = terminal_settle_bound();
        let mut finish_since: Option<(Instant, u64)> = None;
        loop {
            match outcome.into_completion() {
                Ok(ClassicCompletion::Finalized {
                    stopped,
                    error,
                    zero_pass,
                }) => {
                    self.complete_published_joint_lane();
                    return (stopped, self.fold_retained_joint_error(error), zero_pass);
                }
                Ok(ClassicCompletion::Retained { run, error }) => {
                    // A begun seated finish: the machine's no-progress
                    // watchdog ends a stalled one; this total-time bound
                    // (the direct stop's settle bound) ends one that keeps
                    // making progress without completing.
                    let finish_polling = matches!(self.joint_finish, JointFinishDriver::Polling)
                        && self.semantic.as_ref().is_some_and(Self::is_joint_lane);
                    if finish_polling {
                        let now = crate::clock::now();
                        let (since, polls) = finish_since.get_or_insert((now, 0));
                        if now.duration_since(*since) >= settle_bound {
                            self.coordinator.note_scope_gap(
                                "joint finish settle bound reached".to_string(),
                                format!(
                                    "finish did not complete within {}s across {} retained polls; abandoning the finish for exit",
                                    now.duration_since(*since).as_secs(),
                                    polls,
                                ),
                            );
                            self.escalate_joint_finish("joint finish settle bound reached");
                            finish_since = None;
                        } else {
                            *polls += 1;
                        }
                    } else {
                        finish_since = None;
                    }
                    // The stuck bound covers every running-commit shape the
                    // fence holds, including cgroup coordinator-only pending
                    // (a tick-begun preparation with no driver flag); a
                    // polling Joint finish has the settle bound above.
                    let running_commit_owed = self.semantic.is_some()
                        && (self.joint_commit_pending
                            || (self.cgroup.is_some() && self.coordinator.publication_pending()));
                    if running_commit_owed {
                        let now = crate::clock::now();
                        let since = *pending_since.get_or_insert(now);
                        if now.duration_since(since) >= bound {
                            self.hold_stuck_retained_joint_publication(now.duration_since(since));
                            pending_since = None;
                        }
                    } else {
                        pending_since = None;
                    }
                    let started = crate::clock::now();
                    let mut budget = RetainedWorkBudget {
                        remaining_actions: 1024,
                        deadline: started + Duration::from_millis(10),
                    };
                    outcome = poll_retained_classic(self, run, error, clock, &mut budget, publish);
                    // A finalizing poll calls no driver hooks, so the
                    // consumer keeps the dashboard live once per cycle.
                    if let Some(display) = self.display.as_mut() {
                        display.tick();
                    }
                    // Pace the wait only: a terminal poll returns now.
                    if outcome.retained.is_some() {
                        let elapsed = crate::clock::elapsed(&started);
                        if elapsed < Duration::from_millis(10) {
                            crate::clock::sleep(Duration::from_millis(10) - elapsed);
                        }
                    }
                }
                Err(mixed) => {
                    if let Some(run) = mixed.retained {
                        ExitRetention::hold(run);
                    }
                    let error = mixed.error.or_else(|| {
                        Some(anyhow::anyhow!(
                            "retained completion mixed stopped and unfinished owners"
                        ))
                    });
                    return (mixed.stopped, error, mixed.zero_pass);
                }
            }
        }
    }
}

impl ClassicDriver<'_> {
    /// Linked Joint hook (§6.06): pump linked live DISCOVERY first
    /// with a guaranteed share, then service the machine on the same
    /// shared per-hook budget (R1, mirroring the unlinked rule).
    pub(in crate::inventory) fn service_linked_joint_hook(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut crate::inventory_semantics::JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
        tick_refusal: &mut Option<crate::inventory_semantics::SemanticRefusal>,
    ) {
        // Linked-DD pump (§6.06): pump first with a guaranteed share.
        // When the shared budget holds more than one action and the
        // hook deadline stands, pump `(remaining - 1).min(256)`
        // through the lane's owner seam and spend the drained records,
        // reserving one action for the machine below. The budget gates
        // mirror `JointWorkBudget::available`/`spend`, which stay
        // private to the machine (`machine.rs`); this arm reads and
        // spends the shared fields directly. A fault or over-work
        // answer records `Unavailable` for the fallback stop reason
        // and charges the share it was given, but never latches the
        // machine: it sets the capture's sticky discovery status, so
        // the lane's coverage fails permanently at the next audit
        // while publication proceeds with coverage failed. One-credit
        // hooks skip the pump and advance the machine, as in the
        // unlinked rule.
        let mut pump_refusal = None;
        if budget.remaining_actions > 1 && crate::clock::now() < budget.deadline {
            let work = (budget.remaining_actions - 1)
                .min(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM);
            match lane.service_linked_live_discovery(work, budget.deadline) {
                Ok(records) if records <= work => {
                    budget.remaining_actions = budget.remaining_actions.saturating_sub(records);
                }
                // A refused pump drained up to its share before failing,
                // so both refusal arms charge the share: `work` never
                // exceeds `remaining - 1`, so the machine keeps at least
                // one action and the hook keeps its action bound.
                Ok(_) => {
                    budget.remaining_actions -= work;
                    pump_refusal = Some(crate::inventory_semantics::SemanticRefusal::Unavailable);
                }
                Err(reason) => {
                    budget.remaining_actions -= work;
                    pump_refusal = Some(reason);
                }
            }
        }
        // Then service the machine on the same budget, whatever the
        // pump returned, so a DD fault cannot pre-empt EVENTS service.
        // The machine owns its latch and retries; a refused hook
        // simply services again on the next tick. The first refusal is
        // kept instead of dropped: the machine's refusal from this
        // hook wins over the pump's `Unavailable`, and it names the
        // lane's stop if the lane later holds with no latched reason
        // of its own.
        if let Err(reason) = lane.service_joint_for_linked_hook(
            coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            budget,
            acquisition,
        ) {
            tick_refusal.get_or_insert(reason);
        }
        if let Some(reason) = pump_refusal {
            tick_refusal.get_or_insert(reason);
        }
    }

    /// The settle above with an explicit wall bound (tests pose a
    /// short one; production passes the settle backstop). At the
    /// bound the finish abandons with its own settle-bound gap,
    /// worded as the total time it measures (never "without
    /// progress", which only the machine's stall clock may claim),
    /// and escalates with its own cause. The Polling step returns
    /// only Stayed or Abandoned, so no wound-down arm belongs here:
    /// the terminal consume reaps a Published lane through its own
    /// hook.
    pub(in crate::inventory) fn settle_joint_finish_with_bound(&mut self, bound: Duration) {
        let start = crate::clock::now();
        let mut polls = 0u64;
        while matches!(self.joint_finish, JointFinishDriver::Polling)
            && self.semantic.as_ref().is_some_and(Self::is_joint_lane)
        {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.escalate_joint_finish("second stop during joint finish");
                return;
            }
            if crate::clock::elapsed(&start) >= bound {
                self.coordinator.note_scope_gap(
                    "joint finish settle bound reached".to_string(),
                    format!(
                        "finish did not complete within {}s across {} settle polls; abandoning the finish for exit",
                        crate::clock::elapsed(&start).as_secs(),
                        polls,
                    ),
                );
                self.escalate_joint_finish("joint finish settle bound reached");
                return;
            }
            let started = crate::clock::now();
            let outcome = self.step_final_joint_finish_once();
            polls += 1;
            if !matches!(outcome, JointStepOutcome::Stayed)
                || !matches!(self.joint_finish, JointFinishDriver::Polling)
            {
                return;
            }
            let elapsed = crate::clock::elapsed(&started);
            if elapsed < Duration::from_millis(10) {
                crate::clock::sleep(Duration::from_millis(10) - elapsed);
            }
        }
    }

    /// One begun-finish step (§8.3) with the seated summary snapshot:
    /// shared by the post-retirement hook and the pre-retirement
    /// settle above.
    pub(in crate::inventory) fn step_final_joint_finish_once(&mut self) -> JointStepOutcome {
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        self.snapshot_seated_summary();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        Self::step_begun_joint_finish_with_warn(
            &mut self.semantic,
            &mut self.joint_finish,
            &mut *self.coordinator,
            &mut self.joint_first_error,
            &mut warn,
            None,
            &mut self.seated_summary,
        )
    }
}
