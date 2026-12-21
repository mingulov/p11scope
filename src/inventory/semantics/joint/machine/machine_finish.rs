//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    /// The typed overload cause of this machine's terminal latch, if the
    /// latch is overload-shaped ([`JointOverloadCause`]). Per-refusal: the
    /// cause derives from the terminal latch's own retained typed
    /// refusal, never the phase alone. Early and structural latches
    /// never type: they leave the predating phase behind. A standing
    /// trip always names its own latch (it fires in the same poll that
    /// latches through an advance wrapper, and only a re-arm success
    /// clears the audit trip, which also clears the latch). A Staging
    /// latch retains its sub-exit detail, and the phase freezes at the
    /// latch, so the detail speaks for this latch only; the `Finish`
    /// sub-exit is a cursor/ownership invariant and never types, while
    /// `StageNext` types only overload-shaped refusals. The re-arm arm
    /// mirrors the running re-arm's own transient shape, minus the
    /// audit subject check, which names an invariant disagreement,
    /// never pressure.
    pub(crate) fn overload_cause(&self) -> Option<JointOverloadCause> {
        // No latch, no cause. The flag travels atomically with the
        // latch (set only beside a step latch, cleared only beside an
        // unlatch), so it implies latchedness; early latches inherit
        // the clear value.
        if !self.latched_at_step {
            return None;
        }
        if self.finish_no_progress_trip.is_some() {
            return Some(JointOverloadCause::FinishWatchdog);
        }
        if self.audit_no_progress_trip.is_some() {
            return Some(JointOverloadCause::AuditWatchdog);
        }
        match self.phase.as_ref() {
            // A step latch at Staging types only through its retained
            // typed refusal: both Staging arms retain their sub-exit
            // detail, and no other path sets it. A finish-internal
            // latch that found a prepared batch mid-staging never
            // reaches here: early latches clear the step flag above.
            // A missing detail (unreachable: every Staging latch arm
            // retains one) fails closed to no cause.
            Some(Phase::Staging { .. })
                if matches!(
                    self.staging_detail,
                    Some(StagingDetail::StageNext { reason, .. })
                        if reason.is_overload_shaped()
                ) =>
            {
                Some(JointOverloadCause::Staging)
            }
            // The re-arm-admittable audit step: an Audited frame the
            // commit refused, or an Auditing latch the subject check did
            // not cause. An audit subject-check refusal stays internal.
            Some(Phase::Audited { frame: Some(_), .. }) | Some(Phase::Auditing { .. })
                if self.audit_refusal.is_none() =>
            {
                Some(JointOverloadCause::Rearm)
            }
            _ => None,
        }
    }

    /// The audit step's internal preflight refusal code, if the
    /// machine latched on the audit itself refusing before it ran.
    /// The driver discloses it on the verbose-only diagnostic line.
    pub(crate) fn audit_refusal(&self) -> Option<&'static str> {
        self.audit_refusal
    }

    /// Which audit conjunct disagreed with a mark, when the latched
    /// refusal is the subject check. The driver discloses it beside
    /// the code on the verbose-only diagnostic line.
    pub(crate) fn audit_refusal_detail(&self) -> Option<&'static str> {
        self.audit_refusal_detail
    }

    /// Whether a Finish began and still owns its control.
    pub(crate) fn finish_begun(&self) -> bool {
        self.finish.is_some()
    }

    /// Latch the request before invoking the existing immediate admission
    /// gate. The same machine retains every later Q/report/frame owner.
    #[allow(dead_code)] // Live Finish entry: the Joint finish driver begins here.
    pub(crate) fn begin_finish_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
    ) -> Result<(), SemanticRefusal> {
        let finished_before = lane.is_finished();
        let duplicate = self.finish.is_some();
        let result = self.begin_finish_inner(lane, coordinator, io);
        if let Err(reason) = &result
            && !finished_before
            && !duplicate
        {
            self.latch_finish(*reason);
        }
        result
    }

    pub(super) fn begin_finish_inner<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        if self.take_inject(FinishSite::ValidateOwner) {
            return Err(SemanticRefusal::Unavailable);
        }
        self.validate_owner(lane, coordinator, io)?;
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        if self.finish.is_some() {
            return Err(SemanticRefusal::Unavailable);
        }
        // A requested Running pull may have set the pulled flag and yielded
        // on an empty drain just before this begin; rows landing after that
        // pull are still unread. Clear the flag so the finish's first
        // advance takes its own fresh pull past the begin.
        if let Some(Phase::Collecting(original)) = self.phase.as_mut() {
            original.request_pulled = false;
        }
        // The observed Q is boxed once so the transfer owner the native
        // carrier compares stays stable across machine moves. A refused
        // box latches at once; no Finish starts without it.
        let q_storage = match coordinator
            .registry()
            .semantic_storage_reserver()
            .reserve(size_of::<CollectedFinishQ>() + OWNED_ALLOCATION_PADDING)
        {
            Ok(storage) => storage,
            Err(_) => {
                self.state = RunState::DispositionRequired(SemanticRefusal::ProviderStorage);
                return Err(SemanticRefusal::ProviderStorage);
            }
        };
        // Preserve an attempted error instead of automatically repeating the
        // native gate callback. This is not a successful Finish disposition.
        self.finish = Some(FinishControl {
            q: None,
            q_storage: Some(q_storage),
            discovery: FinishDiscovery::Pending,
        });
        lane.mark_collected_finish_requested();
        match io.request_finish_stop(lane) {
            Ok(()) => Ok(()),
            Err(reason) => {
                self.state = RunState::DispositionRequired(reason);
                Err(reason)
            }
        }
    }

    /// Bounded service of the same original until actual Finish publication.
    #[allow(dead_code)] // Live Finish entry: the Joint finish driver polls here.
    pub(crate) fn poll_finish_with_io<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        let finished_before = lane.is_finished();
        let result = self.poll_finish_inner(lane, coordinator, io, budget);
        if let Err(reason) = &result
            && !finished_before
        {
            self.latch_finish(*reason);
        }
        result
    }

    pub(super) fn poll_finish_inner<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        #[cfg(test)]
        if self.take_inject(FinishSite::ValidateOwner) {
            return Err(SemanticRefusal::Unavailable);
        }
        self.validate_owner(lane, coordinator, io)?;
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        let mut finish = self.finish.take().ok_or(SemanticRefusal::Unavailable)?;
        let result = self.drive_finish(lane, coordinator, io, &mut finish, budget);
        self.finish = Some(finish); // Every result retains this SAME owned Q.
        result
    }

    pub(super) fn drive_finish<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        finish: &mut FinishControl,
        budget: &mut JointWorkBudget,
    ) -> Result<JointCommitProgress, SemanticRefusal> {
        if !budget.available() {
            return Ok(JointCommitProgress::Pending);
        }
        if finish.q.is_none() {
            budget.spend(1);
            match io.observe_finish_q(lane, self.grant.as_ref()) {
                Ok(q) => finish.q = q.map(Box::new),
                Err(reason) => {
                    self.state = RunState::DispositionRequired(reason);
                    return Err(reason);
                }
            }
            return Ok(JointCommitProgress::Pending);
        }
        let q = finish.q.as_deref().expect("owned observed Q");
        #[cfg(test)]
        if self.take_inject(FinishSite::DiscoveryDomain) {
            return Err(SemanticRefusal::Unavailable);
        }
        let discovery = io.finish_discovery_domain()?.clone();
        if !q.matches_owner(&self.producers, &discovery)
            || self
                .grant
                .as_ref()
                .is_some_and(|grant| !finish_grant_admissible(q, grant, &self.producers))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        if matches!(finish.discovery, FinishDiscovery::Pending) {
            // Spend discovery credits up to the hook budget. A credit
            // without moved records still counts when the Engine
            // progressed; only 64 consecutive idle credits yield.
            let mut idle = 0;
            while budget.available() {
                budget.spend(1);
                #[cfg(test)]
                FINISH_Q_ADDR.with(|addr| addr.set(q as *const _ as usize));
                let progress = match io.service_finish_discovery(lane, coordinator, q, 1) {
                    Ok(progress) => progress,
                    Err(reason) => {
                        self.state = RunState::DispositionRequired(reason);
                        return Err(reason);
                    }
                };
                if progress.failed || progress.post_q {
                    self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                    return Err(SemanticRefusal::Unavailable);
                }
                if !progress.backlog {
                    finish.discovery = FinishDiscovery::AtQ;
                    break;
                }
                let moved = progress.records > 0 || io.finish_discovery_progressed(coordinator);
                if moved {
                    idle = 0;
                } else {
                    idle += 1;
                    if idle >= 64 {
                        return Ok(JointCommitProgress::Pending);
                    }
                }
            }
            if matches!(finish.discovery, FinishDiscovery::Pending) {
                return Ok(JointCommitProgress::Pending);
            }
        }
        // No restage here: the finish gated the lane before Q and the
        // producers are already gated, so there is no ring pressure
        // during finish; the bounded drain below consumes directly.
        while budget.available() {
            // The owned Finish guard above permits only its first genuine
            // Raw-minted grant after an observed None. Q itself stays
            // unchanged; the standalone pending-Q wrapper remains strict.
            // When the Capture validates that no call of the original waits
            // at Q any more (a pass refresh between hooks resolved it into
            // the lane stash), nothing is reserved or expired and the
            // ordinary at-Q tick below collects the original instead. An
            // at-Q merge that completes nothing likewise refuses nothing:
            // the incomplete PendingQ merge branch yields back to AwaitH0.
            if matches!(self.phase.as_ref(), Some(Phase::AwaitH0(original)) if original.raw.h0_waiting())
                && self
                    .resolve_checked_pending_h0_at_q(lane, coordinator, io, q, &discovery, budget)?
                    .is_some()
            {
                return Ok(JointCommitProgress::Pending);
            }
            let phase = self.phase.take().expect("retained original Finish phase");
            // Finish prepares handle-less by construction: the run
            // is ending and no loop handle reaches this driver.
            let (phase, progress) =
                self.advance(phase, lane, coordinator, io, budget, Some(q), None);
            self.phase = Some(phase);
            match progress {
                Ok(Step::Published) => {
                    if self.finish_completed.is_some() {
                        #[cfg(test)]
                        if self.take_inject(FinishSite::CompleteFinish) {
                            return Err(SemanticRefusal::Unavailable);
                        }
                        let completed = self.finish_completed.as_ref().expect("checked just above");
                        lane.complete_collected_finish(completed, q)?;
                        drop(self.finish_completed.take());
                        #[cfg(test)]
                        if self.take_inject(FinishSite::MissingReceipt) {
                            return Err(SemanticRefusal::Unavailable);
                        }
                        return self
                            .finish_receipt
                            .take()
                            .map(JointCommitProgress::Published)
                            .ok_or(SemanticRefusal::Unavailable);
                    }
                    return Ok(JointCommitProgress::Pending); // Yield after each actual live publication.
                }
                Ok(Step::Yield) => return Ok(JointCommitProgress::Pending),
                Ok(Step::Continue) => {}
                Err(reason) => {
                    let retryable = reason == SemanticRefusal::ProviderStorage
                        && matches!(
                            self.phase,
                            Some(Phase::FinishStopReady(_))
                                | Some(Phase::FinishStopReport {
                                    pending: PendingQReport {
                                        resolution: PendingQResolution::Resolved,
                                        ..
                                    },
                                    ..
                                })
                                | Some(Phase::PendingQ {
                                    pending: PendingQReport {
                                        resolution: PendingQResolution::Resolved,
                                        ..
                                    },
                                    ..
                                })
                        );
                    if !retryable {
                        self.latch_step(reason);
                    }
                    return Err(reason);
                }
            }
        }
        Ok(JointCommitProgress::Pending)
    }
}
