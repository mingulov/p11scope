//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    /// Resolve this live Capture's pending originals at actual Q, then transfer
    /// the retained report once. A refused receiver retries only that transfer.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::too_many_arguments)] // Preserve disjoint original owners, Q and explicit work.
    pub(crate) fn resolve_pending_h0_at_q_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
        budget: &mut JointWorkBudget,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        if !budget.available() {
            return Ok(JointServiceProgress::Pending);
        }
        self.validate_owner(lane, coordinator, io)?;
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        if !q.matches_owner(&self.producers, discovery)
            || self
                .grant
                .as_ref()
                .is_some_and(|grant| !q.matches_retained_grant(grant))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        // Strict: an original with nothing left to expire is refused here,
        // exactly as before; only Finish falls back to its ordinary tick.
        self.resolve_checked_pending_h0_at_q(lane, coordinator, io, q, discovery, budget)?
            .ok_or(SemanticRefusal::ProviderStorage)
    }

    /// Reuse the actual original resolution after the caller's Q/grant guard.
    /// Every report/expiry still checks the same Raw, ledger and Capture.
    /// `Ok(None)`: the Capture validated this AwaitH0 original and found no
    /// call of it still waiting at Q. Nothing was reserved, expired or
    /// latched, and the phase is unchanged.
    #[allow(clippy::too_many_arguments)] // Keep disjoint owners and their shared work budget borrowed.
    pub(super) fn resolve_checked_pending_h0_at_q<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
        budget: &mut JointWorkBudget,
    ) -> Result<Option<JointServiceProgress>, SemanticRefusal> {
        // A pending report refusal latches at its site: this branch also
        // serves the standalone pending-Q entry, which has no wrapper.
        if matches!(self.phase, Some(Phase::PendingQ { .. })) {
            #[cfg(test)]
            if self.take_inject(FinishSite::PendingReport) {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            }
            let Some(Phase::PendingQ { original, .. }) = self.phase.as_ref() else {
                unreachable!("matched just above");
            };
            if original
                .raw
                .validate_pending_finish_report(
                    coordinator.joint_capture().adapter(),
                    &self.producers,
                    discovery,
                    q,
                )
                .is_err()
            {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            }
            #[cfg(test)]
            if self.take_inject(FinishSite::PendingPhase) {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            }
            let Some(phase) = self.phase.take() else {
                self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                return Err(SemanticRefusal::Unavailable);
            };
            let (phase, result) = self.merge_pending_q_phase(phase, lane, coordinator, budget);
            self.phase = Some(phase);
            if let Err(reason) = result {
                if reason != SemanticRefusal::ProviderStorage {
                    self.state = RunState::DispositionRequired(reason);
                }
                return Err(reason);
            }
            return Ok(Some(JointServiceProgress::Pending));
        }
        let Some(Phase::AwaitH0(original)) = self.phase.as_ref() else {
            return Err(SemanticRefusal::Unavailable);
        };
        original
            .raw
            .validate_pending_finish(
                coordinator.joint_capture().adapter(),
                &self.producers,
                discovery,
                q,
            )
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if original
            .reports
            .as_ref()
            .is_none_or(|reports| reports.refused.is_some())
        {
            return Err(SemanticRefusal::Unavailable);
        }
        let Some(bytes) = io.pending_h0_at_q_storage_bytes(
            lane,
            &original.raw,
            coordinator.joint_capture().adapter(),
            q,
            discovery,
        )?
        else {
            return Ok(None);
        };
        if bytes == 0 {
            return Err(SemanticRefusal::ProviderStorage);
        }
        let storage = coordinator
            .registry()
            .semantic_storage_reserver()
            .reserve(bytes)
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        let phase = self.phase.take().ok_or(SemanticRefusal::Unavailable)?;
        let Phase::AwaitH0(mut original) = phase else {
            self.phase = Some(phase);
            return Err(SemanticRefusal::Unavailable);
        };
        let mut pending = PendingQReport {
            report: TickReport::default(),
            resolution: PendingQResolution::Attempted,
            bytes,
            _storage: storage,
        };
        budget.spend(1);
        let result = io.resolve_pending_h0_at_q(
            lane,
            &mut original.raw,
            coordinator.joint_capture().adapter(),
            q,
            discovery,
            &mut pending.report,
        );
        let result = result.and_then(|()| {
            original
                .raw
                .matches_pending_finish_report(&pending.report)
                .then_some(())
                .ok_or(SemanticRefusal::Unavailable)
        });
        if result.is_ok() {
            pending.resolution = PendingQResolution::Resolved;
        }
        // Retain even a refused callback's partially produced report. It must
        // never be silently dropped or cause another expiry attempt.
        self.phase = Some(Phase::PendingQ { original, pending });
        if let Err(reason) = result {
            self.state = RunState::DispositionRequired(reason);
            return Err(reason);
        }
        if budget.available() {
            let phase = self.phase.take().ok_or(SemanticRefusal::Unavailable)?;
            let (phase, result) = self.merge_pending_q_phase(phase, lane, coordinator, budget);
            self.phase = Some(phase);
            if let Err(reason) = result {
                if reason != SemanticRefusal::ProviderStorage {
                    self.state = RunState::DispositionRequired(reason);
                }
                return Err(reason);
            }
        }
        Ok(Some(JointServiceProgress::Pending))
    }

    pub(super) fn merge_pending_q_phase(
        &mut self,
        phase: Phase,
        lane: &AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut JointWorkBudget,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        let Phase::PendingQ {
            mut original,
            mut pending,
        } = phase
        else {
            return (phase, Err(SemanticRefusal::Unavailable));
        };
        if !matches!(pending.resolution, PendingQResolution::Resolved) || pending.bytes == 0 {
            return (
                Phase::PendingQ { original, pending },
                Err(SemanticRefusal::Unavailable),
            );
        }
        if original
            .raw
            .validate_collected_report_owner(coordinator.joint_capture().adapter(), &self.producers)
            .is_err()
            || !original.raw.matches_pending_finish_report(&pending.report)
        {
            return (
                Phase::PendingQ { original, pending },
                Err(SemanticRefusal::Unavailable),
            );
        }
        if !budget.available() {
            return (Phase::PendingQ { original, pending }, Ok(Step::Yield));
        }
        budget.spend(1);
        #[cfg(test)]
        if self.refuse_pending_q_merge_once {
            self.refuse_pending_q_merge_once = false;
            return (
                Phase::PendingQ { original, pending },
                Err(SemanticRefusal::ProviderStorage),
            );
        }
        let before = original.h0_accumulated();
        let result = original
            .reports
            .as_mut()
            .ok_or(SemanticRefusal::Unavailable)
            .and_then(|reports| reports.merge_pending_q(lane.domain(), &mut pending.report));
        let complete = match result {
            Ok(complete) => complete,
            Err(reason) => return (Phase::PendingQ { original, pending }, Err(reason)),
        };
        drop(pending); // Dropped incoming buffers precede their exact lease refund.
        if !complete {
            // The increment path is unreachable-in-practice: a PendingQ merge
            // with anything pending always appends (the Q resolve expires all
            // quantum waiters into outcomes), so reaching here needs an empty
            // yet incomplete pending report, i.e. origin-less awaitings, which
            // collected ticks cannot produce (unpositioned records never enter
            // awaiting; the machine is single-flight with empty awaiting at
            // transaction start). Sixteen via PendingQ alone is structurally
            // impossible (one merge per PendingQ phase, then leave). Keep the
            // note call: its reset on a progressing PendingQ merge matters to
            // the shared count. On the unreachable trip, never refuse the
            // lane; AwaitH0's ticks or its own guard trip expire and publish.
            if original.note_h0_merge(before, false, false, false) {
                original.h0_guard_trip = Some("h0_no_progress_no_job_no_hold_expired");
            }
            return (Phase::AwaitH0(original), Ok(Step::Yield));
        }
        let Some(batch) = original
            .reports
            .as_mut()
            .and_then(|reports| reports.batch.take())
        else {
            return (Phase::AwaitH0(original), Err(SemanticRefusal::Unavailable));
        };
        coordinator.stage_semantic_batch(batch);
        (Phase::Preparing(original), Ok(Step::Continue))
    }

    pub(crate) fn poll_commit_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        self.poll_commit_with_io_and_acquisition(lane, coordinator, io, budget, None)
    }

    pub(crate) fn poll_commit_with_io_and_acquisition<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        self.validate_owner(lane, coordinator, io)?;
        if matches!(self.demand, Some(Demand::Published(_))) {
            return Ok(self.take_published());
        }
        if self.demand.is_none() {
            return Ok(JointCommitProgress::Pending);
        }
        self.service_with_io_and_acquisition(
            lane,
            coordinator,
            io,
            JointServiceMode::Running,
            budget,
            acquisition,
        )?;
        Ok(self.take_published())
    }

    pub(super) fn take_published(&mut self) -> JointCommitProgress {
        if !matches!(self.demand, Some(Demand::Published(_))) {
            return JointCommitProgress::Pending;
        }
        let Some(Demand::Published(receipt)) = self.demand.take() else {
            unreachable!()
        };
        JointCommitProgress::Published(receipt)
    }

    pub(crate) fn service_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        self.service_with_io_and_acquisition(lane, coordinator, io, mode, budget, None)
    }
}
