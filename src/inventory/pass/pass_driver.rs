//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/pass.rs

use super::*;

impl PassDriver<PidPin> for ClassicDriver<'_> {
    type Host = InventoryCoordinator<OsProcessSource>;

    fn host(&mut self) -> &mut Self::Host {
        self.coordinator
    }

    /// Whether a publication is still owed: a begun-but-unpublished
    /// Joint commit, or a Joint finish mid-poll, beside a live lane.
    /// A held lane owes nothing further. A cgroup run also owes while
    /// the coordinator holds a pending publication: a tick-begun Joint
    /// preparation pends there with no driver flag, and the next cgroup
    /// collection must defer past it (its apply refuses while the
    /// previous publication retains the cgroup continuation). The legacy
    /// path keeps its proceed-and-resume shape past such
    /// coordinator-only pending.
    fn publication_pending(&self) -> bool {
        self.semantic.is_some()
            && (self.joint_commit_pending
                || matches!(self.joint_finish, JointFinishDriver::Polling)
                || (self.cgroup.is_some() && self.coordinator.publication_pending()))
    }

    /// The suspension gate (§6.2): latch only, never terminal I/O.
    fn on_publication_suspended(&mut self) {
        self.suspended = true;
    }

    /// Spend one retained hook on a blocked publication (§6.1): a
    /// Joint lane steps its §8.3 driver once, then the block holds
    /// while anything stays pending. Blocks the loop's table owns —
    /// collected, scoped completion, native — resolve with no step;
    /// the N1 wait lives in the table, not here.
    fn dispose_retained<L>(
        &mut self,
        block: RetainedBlock,
        _run: &mut RetainedClassicRun<L>,
        _budget: &mut RetainedWorkBudget,
    ) -> Result<BlockDisposition> {
        if !matches!(block, RetainedBlock::Publication) {
            return Ok(BlockDisposition::Resolved);
        }
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // No seated Joint lane resumes it: a standing publication
            // goes to the one terminal owner before the block resolves.
            self.own_terminal_joint_publications(TerminalPath::RetainedDispose);
            return Ok(BlockDisposition::Resolved);
        }
        self.step_retained_joint_finish();
        if self.publication_pending() {
            Ok(BlockDisposition::Pending)
        } else {
            Ok(BlockDisposition::Resolved)
        }
    }

    fn collector(&mut self) -> crate::inventory_capture::CollectJob {
        use crate::scope::inventory_cgroup::CollectionProgress;
        if let Some(cgroup) = &mut self.cgroup {
            // Owner rule 2026-11-09: pass 0 completes like a sync
            // collection while it progresses, even past the run deadline,
            // so a short timed run still publishes what it saw. The forked
            // worker control carries no deadline — but the outer wait still
            // applies the stall rule, so a pass-0 worker that stops
            // progressing past the deadline abandons with the named gap
            // instead of hanging the run. The run control keeps the deadline
            // and still gates later passes; operator stops still reach this
            // same worker control through the shared source and the loop's
            // direct latch.
            let forked = self.coordinator.passes() == 0;
            let control = if forked {
                cgroup.control.without_deadline()
            } else {
                cgroup.control.clone()
            };
            let progress = CollectionProgress::new();
            let task = cgroup
                .continuation
                .take()
                .ok_or(CgroupJobFailure::Preparation)
                .and_then(|state| {
                    self.coordinator
                        .cgroup_collector_observed(
                            state,
                            cgroup.limits.clone(),
                            control.clone(),
                            self.max_scan_pids,
                            cgroup.observer.clone(),
                            progress.clone(),
                        )
                        .map(|job| {
                            if !forked {
                                return Box::new(job) as crate::inventory_capture::CgroupCollectJob;
                            }
                            // Pass 0 freezes its outcome where the worker
                            // returns, before anything wrapping the job
                            // runs: a stop that lands later (operator or
                            // tick) ends the run, never this returned
                            // collection (controller ruling 2026-11-10 05:05).
                            let returned = control.clone();
                            Box::new(move || {
                                let collection = job();
                                collection.freeze_worker_return();
                                returned.mark_worker_returned();
                                collection
                            })
                                as crate::inventory_capture::CgroupCollectJob
                        })
                        .map_err(|_| CgroupJobFailure::Preparation)
                });
            return CollectJob::Cgroup {
                control,
                task,
                progress,
            };
        }
        match self.inventory_scope {
            Some(scope) => {
                let progress = CollectionProgress::new();
                let job = match (&scope, self.identity.clone()) {
                    // D3d: `--system` collections share the capture-owned
                    // identity state; `--pid` stays on the plain path.
                    (InventoryScope::System, Some(shared)) => {
                        Box::new(self.coordinator.collector_with_identity(
                            scope,
                            self.max_scan_pids,
                            shared,
                            self.semantic.as_ref().is_some_and(|lane| lane.is_live()),
                            progress.clone(),
                        )) as crate::inventory_capture::LegacyCollectJob
                    }
                    _ => Box::new(self.coordinator.collector(
                        scope,
                        self.max_scan_pids,
                        progress.clone(),
                    )) as crate::inventory_capture::LegacyCollectJob,
                };
                CollectJob::Legacy { job, progress }
            }
            None => CollectJob::Cgroup {
                control: crate::scope::inventory_cgroup::CollectionControl::new(self.deadline),
                task: Err(CgroupJobFailure::Preparation),
                progress: CollectionProgress::new(),
            },
        }
    }

    fn collection_control(&self) -> Option<crate::scope::inventory_cgroup::CollectionControl> {
        self.cgroup.as_ref().map(|cgroup| cgroup.control.clone())
    }

    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<PidPin>,
        now_ns: u64,
    ) -> Result<PassReport> {
        let collected = match collected {
            CollectedPass::Cgroup(Ok(collection)) => {
                return self
                    .coordinator
                    .apply_cgroup_collection(*collection, now_ns);
            }
            CollectedPass::Cgroup(Err(failure)) => {
                self.coordinator
                    .note_scope_gap("cgroup collection failed".into(), failure.reason().into());
                anyhow::bail!("{}", failure.reason());
            }
            CollectedPass::Legacy(catalog) => catalog.map(|catalog| *catalog),
        };
        let scope = match self.scope {
            InventoryRunScope::Pid(pid) => InspectScope::Pid(pid),
            InventoryRunScope::System => InspectScope::System,
            InventoryRunScope::Cgroup => {
                anyhow::bail!("cgroup requires a scoped collection result")
            }
        };
        let (report, warning) = apply_one_pass(
            self.coordinator,
            collected,
            scope,
            &mut self.guard,
            self.deadline,
            identity,
            now_ns,
        )?;
        if let Some(warning) = warning {
            self.warn(&warning);
        }
        self.attempt_deferred_scan_seal(Scope::from(scope));
        if let Some(lane) = self.semantic.as_mut() {
            bind_semantic_callers(self.coordinator, lane);
        }
        Ok(report)
    }

    fn commit(&mut self, engine_changed: bool) -> Result<()> {
        self.commit_with_acquisition(engine_changed, None)
    }

    /// T18 (§9 item 3): a Joint lane publishes through its machine
    /// (begin once per publication, then poll); a legacy lane keeps
    /// today's sync commit plus Published. The loop's acquisition
    /// handle forwards to whichever step prepares the physical
    /// publication (the Joint machine's prepare, or the sync commit).
    fn poll_commit(&mut self, engine_changed: bool) -> Result<PassCommitProgress> {
        self.poll_commit_with_acquisition(engine_changed, None)
    }

    fn poll_commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        // Stop already gated this lane and transferred its publication to
        // Finish. Keep that original terminal owner: a running poll rejects
        // the gated Session before Finish can publish or detach can join.
        if matches!(
            self.joint_finish,
            JointFinishDriver::Polling | JointFinishDriver::Published
        ) && self.semantic.as_ref().is_some_and(Self::is_joint_lane)
        {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.escalate_joint_finish("second stop during joint finish");
            } else {
                let outcome = self.step_final_joint_finish_once();
                if matches!(outcome, JointStepOutcome::WoundDown) {
                    self.complete_final_joint_lane();
                }
            }
            // Published can still own a pending detach even though
            // publication_pending() is false. Only the joined handoff or
            // explicit abandonment admits the ordinary final commit below.
            if self.semantic.is_some() {
                return Ok(PassCommitProgress::Pending);
            }
        }
        if self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.has_joint_machine())
        {
            return self.poll_joint_commit_path(engine_changed, acquisition);
        }
        if let Err(error) =
            self.commit_with_acquisition(engine_changed, reborrow_acquisition(&mut acquisition))
        {
            // Terminal-commit wedge (soak shape): the lane is already
            // held but the coordinator still holds its unfinished
            // Joint publication, so the plain commit refuses. Name the
            // semantic cause — never the internal message. A live
            // lane keeps the raw failure: it is not stopped.
            if self.semantic.is_none()
                && Self::commit_hit_unfinished_joint_publication(&error, &*self.coordinator)
            {
                self.warn(
                    "p11scope: the semantic lane is held but its unfinished joint publication still blocks the broad commit; the run cannot continue past it",
                );
                return Err(anyhow::anyhow!(
                    "semantic lane held; the unfinished joint publication still blocks the broad commit and this run cannot continue past it"
                ));
            }
            return Err(error);
        }
        Ok(PassCommitProgress::Published)
    }

    fn snapshot_resume_pending(&mut self) -> bool {
        // Snapshots only: a duration run past its deadline still ends.
        // A stop anywhere above already broke the loop; the control
        // check keeps this predicate from reviving one.
        if self.deadline.is_some() || self.stop_requested {
            return false;
        }
        let passes = self.coordinator.passes();
        let Some(cgroup) = &mut self.cgroup else {
            return false;
        };
        if cgroup.control.check().is_err() {
            return false;
        }
        // Only a work stop resumes: unfinished, advancing decode
        // progress continues the scan, and a converged scan with no
        // budget left to bind gets one settle pass. Every other
        // outcome keeps its single snapshot. The settle grant is
        // recorded here, where it is issued, so a later convergence
        // after churn cannot settle again.
        let work_stop = cgroup.last_outcome
            == Some(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Incomplete(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionGap::Membership(
                        crate::scope::inventory_cgroup::CgroupIncomplete::WorkLimit,
                    ),
                ),
            );
        if !work_stop {
            return false;
        }
        if cgroup.resume.advancing() {
            return true;
        }
        if cgroup.resume.settle_pending(passes) {
            cgroup.resume.settle_granted = true;
            return true;
        }
        false
    }

    fn finish_pass(&mut self, report: &mut PassReport) -> Result<()> {
        if let Some(cgroup) = &mut self.cgroup {
            let completion = self.coordinator.take_cgroup_completion().ok_or_else(|| {
                anyhow::anyhow!("cgroup publication did not supply its owned completion")
            })?;
            let warning = completion.driver_warning();
            cgroup.continuation = Some(completion.state);
            cgroup.resume.observe(completion.resume);
            cgroup.last_outcome = Some(completion.outcome);
            report.scan_callers = completion.scan_callers;
            if let Some(warning) = warning {
                self.warn(&warning);
            }
            report.events.extend(completion.events);
        }
        // The deferred scan seal runs post-commit on the cgroup path:
        // the commit above absorbed this pass's lowering (the mint's
        // sources), so the legacy apply hook is too early there. The
        // settle, mint, start and authority rules are the same; only
        // the hook and the scope differ. Legacy passes attempt in
        // `apply` and must not attempt again here.
        // The stop boundary: the retained drain and the ordinary
        // post-publication path both reach this hook after the host
        // stopped. The owned completion above still publishes, but a
        // new seal attempt starts a new capture — allowed only while
        // the driver and the cgroup run control remain active (the
        // coordinator's no-new-start stop contract). A frozen
        // Completed outcome does not prove the run is still active.
        let seal_run_active = !self.stop_requested
            && !self.suspended
            && self
                .cgroup
                .as_ref()
                .is_some_and(|cgroup| cgroup.control.check().is_ok());
        if matches!(self.scope, InventoryRunScope::Cgroup) && seal_run_active {
            let engine_scope = self.seal_scope.clone();
            self.attempt_deferred_scan_seal(engine_scope);
        }
        Ok(())
    }

    fn on_tick(&mut self) {
        self.on_tick_with_acquisition(None);
    }

    fn on_tick_with_acquisition(&mut self, mut acquisition: Option<&mut dyn ImageAcquisition>) {
        if let Some(display) = self.display.as_mut() {
            display.tick();
        }
        // While suspended the hook services only the display above
        // and one retained step of the Joint finish (§6.3): no
        // promotion, no lane ticks, no new work.
        if self.suspended {
            self.step_retained_joint_finish();
            return;
        }
        // Item 9: while the final Joint finish polls or reaps, the
        // hook runs only the display tick above and one driver
        // step. No promotion conjunct: the promotion flag arms only
        // on a fresh wind-down begin (which leaves the driver
        // finish NotBegun) and disarms when the winding retires,
        // before any new lane seats — so a begun driver finish
        // never coincides with an armed flag (R1.4 minor ruling:
        // the old `!promotion_finish()` conjunct was dead by
        // design; mutant H is inapplicable).
        if matches!(
            self.joint_finish,
            JointFinishDriver::Polling | JointFinishDriver::Published
        ) {
            #[cfg(test)]
            {
                self.joint_step_calls += 1;
            }
            self.snapshot_seated_summary();
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            let outcome = Self::step_begun_joint_finish_with_warn(
                &mut self.semantic,
                &mut self.joint_finish,
                &mut *self.coordinator,
                &mut self.joint_first_error,
                &mut warn,
                None,
                &mut self.seated_summary,
            );
            if matches!(outcome, JointStepOutcome::WoundDown) {
                self.complete_final_joint_lane();
            }
            return;
        }
        self.poll_promotion();
        // T18 (§9 item 4): an initialized Joint lane services its
        // machine every hook instead of the staged commit and
        // `lane.tick` below. The staged flag never suppresses this
        // service: it gates only fresh legacy collection.
        if self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.has_joint_machine())
        {
            let mut budget = crate::inventory_semantics::JointWorkBudget {
                remaining_actions: RUNNING_HOOK_ACTIONS,
                deadline: Instant::now() + RUNNING_HOOK_DEADLINE,
            };
            let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
            if let Some(lane) = semantic.as_mut() {
                Self::service_linked_joint_hook(
                    lane,
                    coordinator,
                    &mut budget,
                    reborrow_acquisition(&mut acquisition),
                    &mut self.joint_tick_refusal,
                );
            }
            return;
        }
        // The classic lane's own DISCOVERY reader must flow while a semantic
        // batch waits for publication. This does not collect another EVENTS
        // prefix or change the retained batch; Joint owns its separate path.
        if let Some(lane) = self.semantic.as_mut() {
            lane.service_live_discovery();
        }
        // Bound the wait for staged evidence even when collection runs
        // long. Failed commits retry at the next staleness deadline
        // instead of gap-spamming.
        let stale = self.semantic_staged
            && self
                .semantic
                .as_ref()
                .and_then(|lane| lane.staged_semantic_age())
                .is_some_and(|age| age >= STAGED_SEMANTIC_MAX_AGE);
        if stale
            && let Err(error) =
                self.commit_with_acquisition(false, reborrow_acquisition(&mut acquisition))
        {
            self.coordinator
                .note_scope_gap("semantic staged commit failed".into(), format!("{error:#}"));
            if let Some(lane) = self.semantic.as_mut() {
                lane.note_semantic_staged();
            }
        }
        // Regular and collection-time lane ticks share this hook: the
        // loop calls it between passes and while the pass's collection
        // runs. At most one quantum stages ahead of the next commit.
        if self.semantic_staged {
            return;
        }
        let Some(lane) = self.semantic.as_mut() else {
            return;
        };
        if !lane.is_live() || lane.is_finished() {
            return;
        }
        let pins = self.coordinator.semantic_bindings_mut().bindings_for_tick();
        // The borrow ends with the tick: the batch owns its outcomes.
        let staged = match lane.tick(pins) {
            Ok(batch) => {
                // Original receipt lifetimes include time already spent
                // in the refresh stash. Publish during this tick: no
                // later service interval can guarantee timely validation.
                // A saturated collection likewise commits now: the ring
                // likely still holds more, and the next service is only
                // milliseconds away, while the next pass is a second out.
                // Idle and low-rate ticks keep today's batching.
                let publish_now = batch.has_current_receipts() || lane.last_collection_saturated();
                self.coordinator.stage_semantic_batch(batch);
                lane.note_semantic_staged();
                if publish_now {
                    match self
                        .commit_with_acquisition(false, reborrow_acquisition(&mut acquisition))
                    {
                        Ok(()) => false,
                        Err(error) => {
                            self.coordinator.note_scope_gap(
                                "semantic staged commit failed".into(),
                                format!("{error:#}"),
                            );
                            true
                        }
                    }
                } else {
                    true
                }
            }
            Err(_) => false,
        };
        self.semantic_staged = staged;
    }

    fn on_native_service(
        &mut self,
        mut capture: Option<&mut dyn crate::inventory_capture::CaptureLane<PidPin>>,
    ) {
        if self.suspended {
            return;
        }
        #[cfg(test)]
        {
            self.service_caller_metadata_calls += 1;
        }
        self.coordinator.service_caller_metadata(
            |original, window| match capture.as_mut() {
                Some(capture) => capture.observe_caller_image(original, window),
                None => Err(anyhow::anyhow!("caller image observation unavailable")),
            },
            now_ns(),
        );
        self.schedule_promotion_baseline(capture);
    }

    fn on_stop_requested(&mut self) {
        // A second stop escalates a begun-but-unfinished Joint finish
        // to the typed exit instead of re-running the stop path.
        if self.stop_requested && !matches!(self.joint_finish, JointFinishDriver::NotBegun) {
            self.escalate_joint_finish("second stop during joint finish");
            return;
        }
        let first_stop = !self.stop_requested;
        self.stop_requested = true;
        // Terminal gap phase at the stop: disclosures staged from now on
        // (including this function's own stop disclosures below) carry the
        // terminal flag and may use the stop-time headroom, never crowded
        // out by a staged per-drain flood. Idempotent; `on_lane_stopped`
        // re-enters for bare lane stops.
        self.coordinator.enter_terminal_phase();
        if first_stop {
            // Freeze the pre-arm stop boundary and probe result once: the
            // terminal close uses these, never a later re-read past the
            // detach. First wins; the native lane's `end_capture_coverage`
            // freeze (if any) stands beside this loop-end instant.
            self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
            self.coordinator
                .freeze_prearm_stop(crate::attach::monotonic_ns());
        }
        self.coordinator.stop_caller_metadata();
        if let Some(observer) = self
            .cgroup
            .as_ref()
            .and_then(|cgroup| cgroup.observer.as_ref())
        {
            observer.retiring();
        }
        // Gate Detailed immediately, before the (possibly slow) native
        // retirement: one producer's stop never certifies the other.
        if let Some(lane) = self.semantic.as_mut() {
            lane.request_semantic_stop();
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // Joint lanes skip the blocking terminal sequence: the
            // finish driver owns them from here (§8.3). An in-flight
            // finish is kept, never re-begun.
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.begin_final_joint_finish();
            }
        } else {
            // Flush staged and stashed evidence NOW, before native
            // retirement runs: retirement's 5-10s budget exceeds the 2s
            // receipt window, so evidence must finalize here instead of
            // after it. The post-retirement hook below is then a no-op.
            self.run_semantic_terminal_sequence();
        }
        // DR37: cancel promotion work and reclaim held installs, then
        // poll the service once per hook without installing: teardown
        // never starts new lanes, and later ticks drain the service.
        self.lifecycle
            .note_cancel(crate::inventory_promotion::PromotionEnd::RunStopped);
        self.reclaim_pending_install(crate::inventory_promotion::PromotionEnd::RunStopped);
        let mut sink = std::io::sink();
        if let Some(event) = self.lifecycle.poll(&mut sink) {
            self.apply_lifecycle_event(event);
            self.reclaim_pending_install(crate::inventory_promotion::PromotionEnd::RunStopped);
        }
        // A stop during A's promotion finish keeps that finish and
        // discloses once that later process exits retire nothing (§8.6).
        if first_stop
            && self.retiring.as_ref().is_some_and(|retiring| {
                retiring.winding.as_ref().is_some_and(|winding| {
                    winding.joint
                        && winding.lane.is_some()
                        && !matches!(winding.finish, JointFinishDriver::Abandoned)
                })
            })
        {
            self.coordinator.note_scope_gap(
                "terminal stop during promotion".to_string(),
                "process exits after the last inventory scan were not retired at the stop"
                    .to_string(),
            );
        }
        // A winding of either kind never joins past the stop: hold
        // it at drop and disclose that once, before the final
        // commit, so the hold publishes.
        if first_stop {
            self.record_unjoined_winding_gap();
        }
    }

    fn on_lane_stopped(&mut self) {
        // Terminal gap phase first (a stop request entered it already;
        // this covers bare lane stops): disclosures staged from now on
        // carry the terminal flag and may use the stop-time headroom,
        // never crowded out by a per-drain flood.
        self.coordinator.enter_terminal_phase();
        // Terminal coverage disclosure first: post-last-pass newcomers
        // (exec hooks plus the stop-time diff over starters no
        // completed pass saw) stage before the final commit publishes
        // them. Unlisted stop-time members count against the diff,
        // never silently covered.
        let (live_at_stop, stop_lost) = crate::discovery::engine::scope_pids(&Scope::System);
        self.coordinator
            .note_post_pass_newcomers(&live_at_stop, stop_lost.len());
        // The counted short-lived gap stages beside the named disclosure.
        self.coordinator.note_short_lived_never_scanned();
        // A scan seal that never seated would otherwise misread as
        // "needs --manifest": disclose the terminal state here for
        // native runs (the scan-only finish covers runs with no lane).
        // Staged like the newcomers above, published by the final
        // commit; idempotent across the two terminal hooks.
        self.disclose_unseated_scan_seal();
        // The counted never-admitted gap stages from stop-time
        // records: retired subset-edged callers no subset instance
        // ever covered. Its refused-admission companion counts the
        // refused-for-cause partition; its without-joins companion
        // counts retired subset-instanced callers with zero joined
        // calls. Only when a semantic lane exists (no lane, no
        // admission to miss).
        if let Some(lane) = self.semantic.as_ref() {
            self.coordinator.note_callers_never_admitted(lane);
            self.coordinator.note_callers_refused_admission(lane);
            self.coordinator.note_admitted_callers_without_joins(lane);
            // A run that ends without a terminal Binding still names them.
            let _ = self.coordinator.skip_demand_at_finish();
        }
        // Terminal pre-arm close, staged before the loop's final commit so
        // the staged changed-identity gap publishes with it (no extra plain
        // commit). Uses the frozen probe result and stop boundary from
        // `on_stop_requested`/`end_capture_coverage`, never a re-read: an
        // operator stop or failure ends `Stop`, a deadline `ScopeEnd`. A bare
        // lane stop without a stop request still freezes here (tests), but
        // never overwrites an entry freeze from the retained drain: first
        // wins, so a Ctrl-C during detach cannot relabel a deadline end.
        if !self.stop_requested {
            if self.prearm_probe_stop.is_none() {
                self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
            }
            self.coordinator
                .freeze_prearm_stop(crate::attach::monotonic_ns());
        }
        if self.coordinator.has_prearm() {
            let stop = self.prearm_probe_stop.unwrap_or(false) || self.coordinator.capture_failed();
            let cause = if stop {
                crate::render::PrearmWatchEnd::Stop
            } else {
                crate::render::PrearmWatchEnd::ScopeEnd
            };
            // `None` relies on the frozen boundary (unknown if never frozen).
            self.coordinator.finish_prearm_watches(cause, None);
        }
        // A stop request already disclosed the unjoined winding; a
        // bare lane stop discloses it here instead, still once and
        // still before the final commit.
        if !self.stop_requested {
            self.record_unjoined_winding_gap();
        }
        if let Some(observer) = self
            .cgroup
            .as_ref()
            .and_then(|cgroup| cgroup.observer.as_ref())
        {
            observer.retired();
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // The Joint finish begins once here when the stop request
            // did not begin it; a begun finish steps once (§8.3).
            // The second operator signal escalates a begun finish
            // instead of stepping it: the run is leaving, so the
            // finish is held for exit rather than reaped.
            if self.second_signal.is_some_and(|signal| signal())
                && !matches!(self.joint_finish, JointFinishDriver::NotBegun)
            {
                self.escalate_joint_finish("second stop during joint finish");
                return;
            }
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.begin_final_joint_finish();
                return;
            }
            if matches!(
                self.joint_finish,
                JointFinishDriver::Polling | JointFinishDriver::Published
            ) {
                let outcome = self.step_final_joint_finish_once();
                if matches!(outcome, JointStepOutcome::WoundDown) {
                    self.complete_final_joint_lane();
                }
            }
            return;
        }
        // Safety net for the same terminal sequence (a no-op once the
        // stop request above already ran it before native retirement).
        self.run_semantic_terminal_sequence();
    }

    /// Drive a begun (Polling) Joint finish to Published or Abandoned
    /// before the native retirement. The pre-retirement settle runs on
    /// the 10 ms cadence; a second operator signal escalates instead
    /// of stepping further: the run is leaving, so the finish is held
    /// for exit rather than reaped. An explicit wall backstop (twice
    /// the machine's Audited no-progress timeout plus a margin)
    /// escalates with its own cause even when the machine never
    /// latches, so a wedged finish always ends finitely without an
    /// operator. The machine's own trip fires first on a true stall;
    /// the settle only backstops finishes that keep progressing yet
    /// never complete. Unbegun, published, abandoned and legacy lanes
    /// are untouched: the post-retirement hook and the terminal
    /// consume own those.
    /// The direct stop's terminal owner pass: before any terminal
    /// commit, a begun seated finish settles under its bound and a
    /// winding finish steps or holds; nothing commits past a standing
    /// publication.
    fn settle_joint_finish(&mut self) {
        self.own_terminal_joint_publications(TerminalPath::DirectStop);
    }
}
