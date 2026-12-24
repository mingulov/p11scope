//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

impl AttestedSemanticLane {
    /// Tests-only Joint drive state for the live root cells'
    /// diagnostics: the lane gates plus the machine's retained
    /// phase/demand, read-only. After a refused service or poll the
    /// retained phase names the exact failing step; a refusal that
    /// advances nothing (same phase as the pre-step line) fired in
    /// the lane wrapper or the owner check.
    #[cfg(test)]
    pub(crate) fn joint_drive_state_for_test(&self) -> JointDriveState {
        let Some(live) = self.live.as_deref() else {
            return (false, false, false, 0, "NoLane", "None", None, 0, None);
        };
        let (phase, demand, work, base) = live
            .joint_machine
            .as_ref()
            .map(joint::LiveJointMachine::diagnostic_snapshot_for_test)
            .unwrap_or(("NoMachine", "None", None, 0));
        let staging = live
            .joint_machine
            .as_ref()
            .and_then(joint::LiveJointMachine::staging_detail_for_test);
        (
            true,
            live.gate.gated(),
            live.gate.finished(),
            live.tally.ticks(),
            phase,
            demand,
            work,
            base,
            staging,
        )
    }

    /// The retained Joint frame's scalar audit tags, if a machine holds
    /// one: failure gap, H3 evidence, staged max, pending floor, active
    /// result. Read-only; names the exact stuck audit on unpublished.
    #[cfg(test)]
    pub(crate) fn joint_audit_diagnostic_for_test(&self) -> Option<String> {
        let live = self.live.as_deref()?;
        let machine = live.joint_machine.as_ref()?;
        machine
            .diagnostic_audit_for_test()
            .map(|diagnostic| format!("{diagnostic:?}"))
    }

    /// Test-only stuck-transaction diagnostic for the live root cells:
    /// the capture's awaiting groups plus the last tick's scans and
    /// refusals. Counts only; no pids, paths or argument values.
    #[cfg(test)]
    pub(crate) fn joint_stuck_diagnostic_for_test(&self) -> Option<String> {
        let live = self.live.as_deref()?;
        Some(
            live.capture
                .stuck_waiters_for_test(std::time::Instant::now()),
        )
    }

    /// First failed collected quantum's audit, if any tick delivered
    /// a failed quantum. Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn first_failed_quantum_audit_for_test(
        &self,
    ) -> Option<crate::semantics_objects::journal::JournalCollection> {
        self.live
            .as_deref()
            .and_then(|live| live.capture.first_failed_quantum_audit_for_test())
    }

    /// Coverage-failure state for the stuck-transaction diagnostic only.
    /// Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn router_coverage_for_test(
        &self,
    ) -> Option<crate::semantic_capture::RouterCoverageForTest> {
        self.live
            .as_deref()
            .map(|live| live.capture.router_coverage_for_test())
    }

    /// The live fault/sticky generation cells, for the
    /// stuck-transaction diagnostic only. None without a live lane
    /// or when the cells cannot be read. Test-visible; production
    /// behavior never reads it.
    #[cfg(test)]
    pub(crate) fn instance_fault_cells_for_test(&self) -> Option<(u64, u64)> {
        self.live
            .as_deref()
            .and_then(|live| live.session.instance_fault_cells_for_test().ok())
    }

    /// Per-hook kernel recursion misses, for the stuck-transaction
    /// diagnostic only. None without a live lane or when the stats
    /// cannot be read. Test-visible; production behavior never
    /// reads it.
    #[cfg(test)]
    pub(crate) fn instance_hook_misses_for_test(&self) -> Option<Vec<(&'static str, u64)>> {
        let live = self.live.as_deref()?;
        live.session.instance_hook_stats().ok().map(|stats| {
            stats
                .into_iter()
                .map(|(name, stats)| (name, stats.recursion_misses))
                .collect()
        })
    }

    /// Test-only no-progress guard trip cause for the current transaction,
    /// if the bound expired a true stall.
    #[cfg(test)]
    pub(crate) fn joint_guard_trip_for_test(&self) -> Option<&'static str> {
        let live = self.live.as_deref()?;
        live.joint_machine.as_ref()?.h0_guard_trip_for_test()
    }

    /// Whether this lane owns a Joint machine (§8.3).
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn has_joint_machine(&self) -> bool {
        #[cfg(test)]
        if self.sub.test_joint_machine {
            return true;
        }
        self.live
            .as_deref()
            .is_some_and(|live| live.joint_machine.is_some())
    }

    /// Whether the lane retains a Joint frame (§8.3): the test seam,
    /// checked first, or a live machine on an unfinished lane. The
    /// machine phase itself is joint-module state; until Finish
    /// publication marks the lane finished, any lane with a machine
    /// may still hold its frame. Conservative while unfinished, exact
    /// once published; lanes without a machine read false.
    #[cfg_attr(not(test), allow(dead_code))] // The joint driver consumes the terminal API.
    pub(crate) fn has_joint_frame(&self) -> bool {
        #[cfg(test)]
        if self.sub.test_joint_frame {
            return true;
        }
        self.has_joint_machine() && !self.is_finished()
    }

    /// Take the machine's retained audit frame for the exit-hold
    /// abandon, if it holds one. Substituted lanes and frameless
    /// machines yield None (the unapplied abandon needs no frame).
    pub(crate) fn take_joint_frame_for_abandon(
        &mut self,
    ) -> Option<crate::semantics_objects::journal::joint_audit::IngestedJointQuantum> {
        self.live
            .as_mut()
            .and_then(|live| live.joint_machine.as_mut())
            .and_then(|machine| machine.take_abandoned_frame())
    }

    /// Force the retained-frame answer for the retire-gate tests.
    #[cfg(test)]
    pub(crate) fn set_test_joint_frame(&mut self, on: bool) {
        self.sub.test_joint_frame = on;
    }

    /// Watch this shell's drop for the lane-kept cells.
    #[cfg(test)]
    pub(crate) fn set_drop_spy_for_test(&mut self, spy: Rc<Cell<usize>>) {
        self.sub.drop_spy = Some(spy);
    }

    /// Mark the lane Joint through the machine seam (independent of
    /// the frame): substituted lanes carry no live machine.
    #[cfg(test)]
    pub(crate) fn set_test_joint_machine(&mut self, on: bool) {
        self.sub.test_joint_machine = on;
    }

    /// Mark the lane linked through the test seam: substituted lanes
    /// carry no live Session to derive linkage from (§6.06).
    #[cfg(test)]
    pub(crate) fn set_test_joint_linked(&mut self, on: bool) {
        self.sub.test_joint_linked = on;
    }

    /// Script the substituted pump drain (or clear it with `None`):
    /// the pump returns this many records so the driver's spend is
    /// observable without a live Session.
    #[cfg(test)]
    pub(crate) fn set_scripted_pump_drained_for_test(&mut self, drained: Option<usize>) {
        self.script.scripted_pump_drained = drained;
    }

    /// Script a substituted pump fault: the pump touches the owner
    /// seam then refuses `Unavailable`, mirroring a live fault.
    #[cfg(test)]
    pub(crate) fn set_scripted_pump_fault_for_test(&mut self, on: bool) {
        self.script.scripted_pump_fault = on;
    }

    /// Script the driver-hook machine spend (or clear it with `None`):
    /// the machine service spends this many shared-budget actions
    /// instead of running a live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_service_spend_for_test(&mut self, spend: Option<usize>) {
        self.script.scripted_service_spend = spend;
    }

    /// Script the driver-hook machine outcome (or clear it with
    /// `None`): the machine service answers it instead of running a
    /// live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_service_outcome_for_test(
        &mut self,
        outcome: Option<Result<JointServiceProgress, SemanticRefusal>>,
    ) {
        self.script.scripted_service_outcome = outcome;
    }

    /// Pump work observed by this lane, in call order.
    #[cfg(test)]
    pub(crate) fn pump_work_seen_for_test(&self) -> &[usize] {
        &self.script.pump_work_seen
    }

    /// Shared-budget remaining observed at each driver-hook machine
    /// service, in call order.
    #[cfg(test)]
    pub(crate) fn service_budget_seen_for_test(&self) -> &[usize] {
        &self.script.service_budget_seen
    }

    /// Hook order observed by this lane (`"pump"`/`"machine"`).
    #[cfg(test)]
    pub(crate) fn hook_order_for_test(&self) -> &[&'static str] {
        &self.script.hook_order
    }

    /// Fault the live pump through the test seam, so the live
    /// discovery fault twins can fault a real linked lane without
    /// kernel surgery: a malformed marker stages at the head of the
    /// live session's queue, the next pump observes it first, marks
    /// the capture's sticky discovery status and refuses — while the
    /// capture keeps running, as under a genuine discovery fault.
    /// Linkage still derives from the real seal: the seam injects
    /// only the fault, never authority. No live lane means no-op
    /// (the twin's refusal assertion then fails on its own).
    #[cfg(test)]
    pub(crate) fn stage_malformed_discovery_for_test(&mut self) {
        if let Some(live) = self.live.as_mut() {
            live.session.stage_malformed_discovery_for_test();
        }
    }

    /// Read the live seal's attach generation through the test seam
    /// (read-only): the marker-gating twin observes publication
    /// without disturbing the lane. `None` without a live lane.
    #[cfg(test)]
    pub(crate) fn live_seal_generation_for_test(&self) -> Option<u64> {
        self.live.as_ref().map(|live| live.attached.generation())
    }

    /// Script the Joint-machine init outcome (or clear it with
    /// `None`): a scripted Ok marks the lane Joint without a live
    /// machine, so the driver's D5 wiring runs unprivileged.
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_init_for_test(
        &mut self,
        outcome: Option<Result<(), SemanticRefusal>>,
    ) {
        self.script.scripted_joint_init = outcome;
    }

    /// How many `initialize_joint` calls this lane served.
    #[cfg(test)]
    pub(crate) fn joint_init_calls_for_test(&self) -> usize {
        self.script.joint_init_calls
    }

    /// Script the Joint-commit begin outcome (or clear it with
    /// `None`): the begin answers it without a live machine, so the
    /// driver's begin-once wiring runs unprivileged.
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_begin_for_test(
        &mut self,
        outcome: Option<Result<(), JointCommitRefusal>>,
    ) {
        self.script.scripted_joint_begin = outcome;
    }

    /// Script the next running re-arm answer (taken once).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_rearm_for_test(&mut self, outcome: Option<bool>) {
        self.script.scripted_joint_rearm = Some(outcome);
    }

    /// Pose the latched phase the stop gap names (tests only).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_latched_phase_for_test(
        &mut self,
        phase: Option<&'static str>,
    ) {
        self.script.scripted_latched_phase = Some(phase);
    }

    /// Pose the re-arm count the stop gap names (tests only).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_rearms_for_test(&mut self, rearms: u32) {
        self.script.scripted_running_rearms = Some(rearms);
    }

    /// Pose the re-arm refusal the stop gap names (tests only).
    #[cfg(test)]
    pub(crate) fn set_scripted_joint_rearm_refusal_for_test(
        &mut self,
        refusal: Option<RunningRearmRefusal>,
    ) {
        self.script.scripted_rearm_refusal = Some(refusal);
    }

    /// Pose the retained-decoder total the release snapshot and
    /// tail fallback read (tests only): `Some(n)` stands in for a
    /// live drain's terminal total, `None` for a lane without one.
    #[cfg(test)]
    pub(crate) fn set_scripted_decoder_malformed_for_test(&mut self, total: Option<u64>) {
        self.posed.scripted_decoder_malformed = Some(total);
    }

    /// How many `begin_joint_commit` calls this lane served.
    #[cfg(test)]
    pub(crate) fn joint_commit_begin_calls_for_test(&self) -> usize {
        self.script.joint_commit_begin_calls
    }

    /// How many `service_joint` calls this lane served.
    #[cfg(test)]
    pub(crate) fn joint_service_calls_for_test(&self) -> usize {
        self.script.joint_service_calls
    }

    /// Script the Joint-commit poll outcome (or clear it with
    /// `None`): each poll answers it without a live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_commit_poll_for_test(
        &mut self,
        outcome: Option<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.script.scripted_commit_poll = outcome;
    }

    /// Answer commit polls like a live machine: Pending until a begin.
    #[cfg(test)]
    pub(crate) fn commit_poll_needs_begin_for_test(&mut self) {
        self.script.commit_poll_needs_begin = true;
    }

    /// Script a Joint-commit poll sequence: each poll pops its head
    /// without a live machine, ahead of the sticky scripted outcome.
    #[cfg(test)]
    pub(crate) fn set_scripted_commit_poll_queue_for_test(
        &mut self,
        outcomes: Vec<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.script.scripted_commit_poll_queue = outcomes.into();
    }

    /// Script the Finish begin outcome (or clear it with `None`):
    /// the begin-Ok arm runs without a live machine. A scripted
    /// error latches like a pre-machine refusal on unfinished lanes.
    #[cfg(test)]
    pub(crate) fn set_scripted_finish_begin_for_test(
        &mut self,
        outcome: Option<Result<(), SemanticRefusal>>,
    ) {
        self.script.scripted_finish_begin = outcome;
    }

    /// Script the Finish poll outcome (or clear it with `None`):
    /// each poll answers it without a live machine.
    #[cfg(test)]
    pub(crate) fn set_scripted_finish_poll_for_test(
        &mut self,
        outcome: Option<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.script.scripted_finish_poll = outcome;
    }

    /// Script a Finish poll sequence: each poll pops its head without
    /// a live machine, ahead of the sticky scripted outcome.
    #[cfg(test)]
    pub(crate) fn set_scripted_finish_poll_queue_for_test(
        &mut self,
        outcomes: Vec<
            Result<
                crate::discovery::engine::inventory_coordinator::JointCommitProgress,
                SemanticRefusal,
            >,
        >,
    ) {
        self.script.scripted_finish_poll_queue = outcomes.into();
    }

    /// How many `poll_joint_finish` calls this lane served.
    #[cfg(test)]
    pub(crate) fn finish_poll_calls_for_test(&self) -> usize {
        self.script.finish_poll_calls
    }

    /// The substituted lane's admission-deferral (total, per-reason)
    /// scan-refusal counts, mirrored from the live lane's counters:
    /// refreshes through `refresh_candidate_with_custody_inner`
    /// count into these through the shared counting entry.
    #[cfg(test)]
    pub(crate) fn admission_scan_refusals_for_test(&self) -> (u64, [u64; 12]) {
        (self.posed.scan.refusals(), self.posed.scan.counts())
    }

    /// Script the live-derived stop counts (or clear them with
    /// `None`): the stop readers answer them without a live
    /// Session, so the driver's stop disclosure runs unprivileged
    /// with nonzero counts. Shed stays real (`note_shed_calls`).
    #[cfg(test)]
    pub(crate) fn set_scripted_stop_counts_for_test(&mut self, counts: Option<ScriptedStopCounts>) {
        self.posed.scripted_stop_counts = counts;
    }
}
