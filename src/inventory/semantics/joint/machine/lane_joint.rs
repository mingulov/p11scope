//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

#[cfg(test)]
thread_local! {
    /// Posed no-progress trip for the exit-hold twin: substituted lanes
    /// carry no live machine to trip, so the twin stages the trip here
    /// (like the lane's `scripted_*` seams stage machine behavior) and
    /// the accessor returns it. Cleared by the twin when done.
    static POSED_NO_PROGRESS_TRIP: std::cell::Cell<Option<FinishNoProgressTrip>> =
        const { std::cell::Cell::new(None) };
    /// Posed running-commit no-progress trip for the exit-hold twin: a
    /// separate override from the finish trip above, so posing one never
    /// names the other. Cleared by the twin when done.
    static POSED_AUDIT_NO_PROGRESS_TRIP: std::cell::Cell<Option<FinishNoProgressTrip>> =
        const { std::cell::Cell::new(None) };
    /// Posed disposition reason for the exit-hold twin: substituted
    /// lanes carry no live machine to latch, so the twin stages the
    /// latched refusal here (like the lane's `scripted_*` seams stage
    /// machine behavior) and the accessor returns it. Cleared by the
    /// twin when done.
    static POSED_DISPOSITION_REASON: std::cell::Cell<Option<SemanticRefusal>> =
        const { std::cell::Cell::new(None) };
}

impl AttestedSemanticLane {
    /// Bind the initial machine to the actual Session and canonical pool,
    /// before the first publication request. This performs no EVENTS/H0 work.
    pub(crate) fn initialize_joint(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        {
            self.script.joint_init_calls += 1;
        }
        #[cfg(test)]
        if let Some(scripted) = self.script.scripted_joint_init {
            if scripted.is_ok() {
                // A scripted success marks the lane Joint: substituted
                // lanes carry no live machine to install.
                self.sub.test_joint_machine = true;
            }
            return scripted;
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.gate.gated() || live.gate.finished() {
            return Err(SemanticRefusal::Unavailable);
        }
        if live.joint_machine.is_none() {
            if live.tally.ticks() != 0 || !live.stashed_refresh.is_empty() {
                return Err(SemanticRefusal::Unavailable);
            }
            let producers = live
                .session
                .drain_producers()
                .ok_or(SemanticRefusal::Unavailable)?;
            live.joint_machine = Some(LiveJointMachine::new(
                &producers,
                &coordinator.registry().semantic_storage_reserver(),
            )?);
            coordinator.note_journal_linked(producers.journal_linked());
            if !producers.journal_linked() {
                coordinator.disclose_joint_journal_unavailable_once();
            }
        }
        Ok(())
    }

    /// Inactive entrypoint: callers have not yet selected this machine in the
    /// ordinary driver. The temporary move splits scheduling state only; the
    /// canonical Capture/model/ledger and native Session stay in place.
    pub(super) fn with_machine<R>(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        service: impl FnOnce(
            &mut LiveJointMachine,
            &mut Self,
            &mut InventoryCoordinator<OsProcessSource>,
            &mut SessionMachineIo,
        ) -> Result<R, SemanticRefusal>,
    ) -> Result<R, SemanticRefusal> {
        self.with_machine_owner(coordinator, false, service)
    }

    pub(super) fn with_machine_owner<R>(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        terminal: bool,
        service: impl FnOnce(
            &mut LiveJointMachine,
            &mut Self,
            &mut InventoryCoordinator<OsProcessSource>,
            &mut SessionMachineIo,
        ) -> Result<R, SemanticRefusal>,
    ) -> Result<R, SemanticRefusal> {
        #[cfg(test)]
        if self.sub.inject_pre_machine {
            return Err(SemanticRefusal::Unavailable);
        }
        if self.live.as_deref().is_some_and(|live| !live.gate.gated()) {
            self.initialize_joint(coordinator)?;
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.gate.finished() || (live.gate.gated() && !terminal) {
            return Err(SemanticRefusal::Unavailable);
        }
        let producers = live
            .session
            .drain_producers()
            .ok_or(SemanticRefusal::Unavailable)?;
        let discovery = live
            .joint_machine
            .as_ref()
            .and_then(|machine| machine.finish.observed_q())
            .map(|q| live.session.collected_finish_discovery_domain(q).cloned())
            .transpose()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let mut machine = live
            .joint_machine
            .take()
            .ok_or(SemanticRefusal::Unavailable)?;
        let mut io = SessionMachineIo {
            producers,
            discovery,
        };
        let result = service(&mut machine, self, coordinator, &mut io);
        self.live
            .as_deref_mut()
            .expect("service cannot extract its native owner")
            .joint_machine = Some(machine);
        result
    }

    /// Whether this lane's Finish latched a disposition refusal, on the
    /// lane flag or in the machine.
    pub(crate) fn joint_finish_disposition_required(&self) -> bool {
        self.stop.finish_failure().is_some()
            || self.live.as_deref().is_some_and(|live| {
                live.joint_machine
                    .as_ref()
                    .is_some_and(|machine| machine.finish_disposition_required())
            })
    }

    /// The machine's latched disposition refusal, if it latched one.
    /// Reads only the machine latch (the commit-path trigger), never
    /// the lane's Finish flag, so a Finish refusal cannot misname a
    /// commit hold. In tests, a posed reason wins (substituted lanes
    /// carry no live machine).
    pub(crate) fn joint_disposition_reason(&self) -> Option<SemanticRefusal> {
        #[cfg(test)]
        if let Some(posed) = POSED_DISPOSITION_REASON.with(|posed| posed.get()) {
            return Some(posed);
        }
        self.live.as_deref().and_then(|live| {
            live.joint_machine
                .as_ref()
                .and_then(|machine| machine.disposition_reason())
        })
    }

    /// Pose (or clear) the disposition reason the accessor returns, so
    /// the exit-hold twin can stage a latched lane without a live
    /// machine. Associated rather than a method: substituted lanes
    /// carry no live machine, so there is no lane state to hang it
    /// on. The twin clears it when done (thread-local).
    #[cfg(test)]
    pub(crate) fn pose_joint_disposition_reason_for_test(reason: Option<SemanticRefusal>) {
        POSED_DISPOSITION_REASON.with(|posed| {
            posed.set(reason);
        });
    }

    /// The recorded Audited no-progress trip, if the wall-time bound
    /// fired on this lane's machine. The exit hold names it on stderr:
    /// the wedged publication stands in front of the commit, so the
    /// staged gap cannot commit while the wedge stands. In tests, a
    /// posed trip wins (substituted lanes carry no live machine).
    pub(crate) fn joint_finish_no_progress_trip(&self) -> Option<FinishNoProgressTrip> {
        #[cfg(test)]
        if let Some(posed) = POSED_NO_PROGRESS_TRIP.with(|posed| posed.get()) {
            return Some(posed);
        }
        self.live.as_deref().and_then(|live| {
            live.joint_machine
                .as_ref()
                .and_then(|machine| machine.watch.finish_trip())
        })
    }

    /// Pose (or clear) the no-progress trip the accessor returns, so
    /// the exit-hold twin can stage a tripped lane without a live
    /// machine. Associated rather than a method: substituted lanes
    /// carry no live machine, so there is no lane state to hang it
    /// on. Takes raw parts because the trip type stays inside the
    /// joint module. The twin clears it when done (thread-local).
    #[cfg(test)]
    pub(crate) fn pose_no_progress_trip_for_test(trip: Option<(u32, Duration)>) {
        POSED_NO_PROGRESS_TRIP.with(|posed| {
            posed.set(trip.map(|(polls, stalled)| FinishNoProgressTrip { polls, stalled }));
        });
    }

    /// The recorded running-commit Audited no-progress trip, if the
    /// wall-time bound fired on this lane's machine. The exit hold
    /// names it on stderr beside the finish wedge: the wedged live
    /// publication stands in front of the commit, so the staged gap
    /// cannot commit while the wedge stands. In tests, a posed trip
    /// wins (substituted lanes carry no live machine).
    pub(crate) fn joint_audit_no_progress_trip(&self) -> Option<FinishNoProgressTrip> {
        #[cfg(test)]
        if let Some(posed) = POSED_AUDIT_NO_PROGRESS_TRIP.with(|posed| posed.get()) {
            return Some(posed);
        }
        self.live.as_deref().and_then(|live| {
            live.joint_machine
                .as_ref()
                .and_then(|machine| machine.watch.audit_trip())
        })
    }

    /// Pose (or clear) the running-commit no-progress trip the audit
    /// accessor returns. Separate from the finish pose above: the two
    /// trips name independently. The twin clears it when done.
    #[cfg(test)]
    pub(crate) fn pose_audit_no_progress_trip_for_test(trip: Option<(u32, Duration)>) {
        POSED_AUDIT_NO_PROGRESS_TRIP.with(|posed| {
            posed.set(trip.map(|(polls, stalled)| FinishNoProgressTrip { polls, stalled }));
        });
    }

    /// The typed overload cause of this lane's terminal Joint latch, if
    /// the latch is overload-shaped ([`JointOverloadCause`]). The exit
    /// hold reads this before anything consumes the lane; the terminal
    /// fold degrades an `Unavailable` finish with observed S1 data
    /// exactly when a cause stands. In tests, posed no-progress trips on
    /// a substituted lane (no live machine) type their watchdog arm, so
    /// the exit-hold twins pose trips without a live machine.
    pub(crate) fn joint_overload_cause(&self) -> Option<JointOverloadCause> {
        if let Some(cause) = self
            .live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::overload_cause)
        {
            return Some(cause);
        }
        #[cfg(test)]
        {
            if POSED_NO_PROGRESS_TRIP.with(|posed| posed.get()).is_some() {
                return Some(JointOverloadCause::FinishWatchdog);
            }
            if POSED_AUDIT_NO_PROGRESS_TRIP
                .with(|posed| posed.get())
                .is_some()
            {
                return Some(JointOverloadCause::AuditWatchdog);
            }
        }
        None
    }

    /// Whether this lane's machine began a Finish that still owns control.
    #[allow(dead_code)] // Staged Finish query; the driver reads the latched failure instead.
    pub(crate) fn joint_finish_begun(&self) -> bool {
        self.live.as_deref().is_some_and(|live| {
            live.joint_machine
                .as_ref()
                .is_some_and(|machine| machine.finish_begun())
        })
    }

    /// Latch a terminal Finish refusal noted by the driver. Keeps the first.
    pub(crate) fn note_joint_finish_failure(&mut self, reason: SemanticRefusal) {
        self.stop.note_finish_failure(reason);
    }

    /// Arm the pre-machine Finish refusal seam (lane-flag test).
    #[cfg(test)]
    pub(crate) fn set_inject_pre_machine_for_test(&mut self, on: bool) {
        self.sub.inject_pre_machine = on;
    }

    /// Request admission STOP, retaining this lane's original machine/Session.
    pub(crate) fn begin_joint_finish(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        if let Some(scripted) = self.script.scripted_finish_begin {
            // A scripted error latches like a pre-machine refusal on
            // unfinished lanes; Ok runs the begun arm latch-free.
            if let Err(reason) = &scripted
                && !self.is_finished()
            {
                self.stop.note_finish_failure(*reason);
            }
            return scripted;
        }
        let mut ran = false;
        let result =
            self.with_machine_owner(coordinator, true, |machine, lane, coordinator, io| {
                ran = true;
                machine.begin_finish_with_io(lane, coordinator, io)
            });
        if let Err(reason) = &result
            && !ran
            && !self.is_finished()
        {
            self.stop.note_finish_failure(*reason);
        }
        result
    }

    /// No Session or scheduling owner escapes while bounded Finish is pending.
    pub(crate) fn poll_joint_finish(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        #[cfg(test)]
        {
            self.script.finish_poll_calls += 1;
        }
        #[cfg(test)]
        if let Some(scripted) = self
            .script
            .scripted_finish_poll_queue
            .pop_front()
            .or(self.script.scripted_finish_poll)
        {
            // A publishing scripted poll completes a posed publication
            // when the test asks, as a real finish completes its own.
            if matches!(scripted, Ok(JointCommitProgress::Published(_)))
                && SCRIPTED_FINISH_COMPLETES_POSED_FOR_TEST.with(std::cell::Cell::get)
            {
                coordinator.complete_posed_joint_publication_for_test();
            }
            // A scripted error latches like a pre-machine refusal on
            // unfinished lanes; scripted progress runs latch-free.
            if let Err(reason) = &scripted
                && !self.is_finished()
            {
                self.stop.note_finish_failure(*reason);
            }
            return scripted;
        }
        let mut ran = false;
        let result =
            self.with_machine_owner(coordinator, true, |machine, lane, coordinator, io| {
                ran = true;
                machine.poll_finish_with_io(lane, coordinator, io, budget)
            });
        if let Err(reason) = &result
            && !ran
            && !self.is_finished()
        {
            self.stop.note_finish_failure(*reason);
        }
        result
    }

    pub(crate) fn service_joint(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        self.service_joint_with_acquisition(coordinator, mode, budget, None)
    }

    pub(crate) fn service_joint_with_acquisition(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        #[cfg(test)]
        {
            self.script.joint_service_calls += 1;
        }
        self.with_machine(coordinator, move |machine, lane, coordinator, io| {
            machine.service_with_io_and_acquisition(
                lane,
                coordinator,
                io,
                mode,
                budget,
                acquisition,
            )
        })
    }

    pub(crate) fn begin_joint_commit(
        &mut self,
        engine_changed: bool,
    ) -> Result<(), JointCommitRefusal> {
        #[cfg(test)]
        {
            self.script.joint_commit_begin_calls += 1;
        }
        #[cfg(test)]
        if let Some(scripted) = self.script.scripted_joint_begin {
            return scripted;
        }
        let machine = self
            .live
            .as_deref_mut()
            .and_then(|live| live.joint_machine.as_mut())
            .ok_or(JointCommitRefusal::NotInitialized)?;
        machine.begin_commit(engine_changed)
    }

    /// The phase this lane's latched machine holds, for the stop gap.
    pub(crate) fn joint_latched_phase(&self) -> Option<&'static str> {
        #[cfg(test)]
        if let Some(posed) = self.script.scripted_latched_phase {
            return posed;
        }
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::latched_phase_label)
    }

    /// Running quanta this lane's machine abandoned and re-armed past.
    pub(crate) fn joint_running_rearms(&self) -> u32 {
        #[cfg(test)]
        if let Some(posed) = self.script.scripted_running_rearms {
            return posed;
        }
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .map_or(0, |machine| machine.rearm.total())
    }

    /// Why this lane's machine refused its last attempted running
    /// re-arm (`None` when none was attempted or the last one
    /// succeeded). The stop gap names the cause.
    pub(crate) fn joint_rearm_refusal(&self) -> Option<RunningRearmRefusal> {
        #[cfg(test)]
        if let Some(posed) = self.script.scripted_rearm_refusal {
            return posed;
        }
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(|machine| machine.rearm.refusal())
    }

    /// This lane's machine's retained audit-step preflight refusal
    /// code, if it latched on the audit itself refusing before it
    /// ran. The driver discloses it on the verbose-only diagnostic
    /// line.
    pub(crate) fn joint_audit_refusal(&self) -> Option<&'static str> {
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::audit_refusal)
    }

    /// Which audit conjunct disagreed with a mark, when the latched
    /// refusal is the subject check. The driver discloses it beside
    /// the code on the verbose-only diagnostic line.
    pub(crate) fn joint_audit_refusal_detail(&self) -> Option<&'static str> {
        self.live
            .as_deref()
            .and_then(|live| live.joint_machine.as_ref())
            .and_then(LiveJointMachine::audit_refusal_detail)
    }

    /// Re-arm this lane's latched running machine past one transient
    /// refusal ([`LiveJointMachine::rearm_after_running_refusal`]).
    /// `None` when there is no live machine or the latch must stand.
    pub(crate) fn rearm_joint_after_running_refusal(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        reason: &str,
    ) -> Option<bool> {
        #[cfg(test)]
        if let Some(scripted) = self.script.scripted_joint_rearm.take() {
            return scripted;
        }
        let mut machine = self.live.as_deref_mut()?.joint_machine.take()?;
        let result = machine.rearm_after_running_refusal(self, coordinator, reason);
        self.live
            .as_deref_mut()
            .expect("the re-arm cannot extract its native owner")
            .joint_machine = Some(machine);
        result
    }

    pub(crate) fn poll_joint_commit(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        self.poll_joint_commit_with_acquisition(coordinator, budget, None)
    }

    pub(crate) fn poll_joint_commit_with_acquisition(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        #[cfg(test)]
        if self.script.commit_poll_needs_begin && self.script.joint_commit_begin_calls == 0 {
            return Ok(JointCommitProgress::Pending);
        }
        #[cfg(test)]
        if let Some(scripted) = self
            .script
            .scripted_commit_poll_queue
            .pop_front()
            .or(self.script.scripted_commit_poll)
        {
            // A scripted error never latches: the driver's
            // conversion owns the verdict for commit refusals.
            return scripted;
        }
        self.with_machine(coordinator, move |machine, lane, coordinator, io| {
            machine.poll_commit_with_io_and_acquisition(lane, coordinator, io, budget, acquisition)
        })
    }
}
