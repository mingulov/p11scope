//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

/// Drain the kernel EVENTS ring into the lane's staging queue ahead of
/// collection, on every service whatever the seal state. Collection
/// consumes the queue first, so a seal awaiting future input or a
/// binding no longer wedges the ring behind it. Bounded by the live
/// poll quantum with one action reserved for the phase advance; a
/// queue stopped at its bounds with the ring still holding records
/// stages the named saturation gap (identical gaps aggregate by
/// repeats) instead of losing anything silently.
pub(super) fn stage_events_ahead<I: JointMachineIo>(
    io: &mut I,
    lane: &mut AttestedSemanticLane,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    budget: &mut JointWorkBudget,
    stop: Option<usize>,
) -> usize {
    if !budget.available() || budget.remaining_actions <= 1 {
        return 0;
    }
    let quantum = (budget.remaining_actions - 1).min(crate::events::LIVE_POLL_QUANTUM);
    let outcome = io.stage_events(lane, quantum, stop);
    budget.spend(outcome.staged);
    if outcome.saturated {
        coordinator.note_scope_gap(
            EVENTS_STAGE_SATURATED_SUBJECT.to_string(),
            EVENTS_STAGE_SATURATED_REASON.to_string(),
        );
    }
    outcome.staged
}

impl LiveJointMachine {
    pub(crate) fn service_with_io_and_acquisition<I: JointMachineIo>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        _mode: JointServiceMode,
        budget: &mut JointWorkBudget,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        self.validate_owner(lane, coordinator, io)?;
        if self.finish.is_some()
            || lane.exit_retained
            || lane.live.as_ref().is_some_and(|live| live.gated)
        {
            return Err(SemanticRefusal::Unavailable);
        }
        #[cfg(test)]
        if lane.test_gated {
            return Err(SemanticRefusal::Unavailable);
        }
        if let RunState::DispositionRequired(reason) = self.state {
            return Err(reason);
        }
        if stage_events_ahead(io, lane, coordinator, budget, None) > 0 {
            // Conservative: staged events may feed new absence inputs, so
            // the next Idle poll re-scans instead of trusting the flag.
            self.absence_done = false;
        }
        // Production v0.5.0 installs this machine with no journal producer.
        // Service its own DISCOVERY even while a raw/audited original waits,
        // leaving linked Joint's records and every Finish-Q bound untouched.
        // Reserve one action so one-credit calls still advance their phase.
        if !self.producers.journal_linked() && budget.available() && budget.remaining_actions > 1 {
            let work = (budget.remaining_actions - 1)
                .min(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM);
            match io.service_unlinked_discovery(lane, work, budget.deadline) {
                Ok(records) if records <= work => {
                    budget.spend(records);
                    if records > 0 {
                        // Conservative: discovery may map new absence
                        // targets (see above).
                        self.absence_done = false;
                    }
                }
                _ => {
                    self.state = RunState::DispositionRequired(SemanticRefusal::Unavailable);
                    return Err(SemanticRefusal::Unavailable);
                }
            }
        }
        while budget.available() {
            let phase = self.phase.take().expect("one original machine phase");
            let (phase, result) = self.advance(
                phase,
                lane,
                coordinator,
                io,
                budget,
                None,
                reborrow_acquisition(&mut acquisition),
            );
            self.phase = Some(phase);
            match result {
                Ok(Step::Continue) => {}
                Ok(Step::Yield) => return Ok(JointServiceProgress::Pending),
                Ok(Step::Published) => return Ok(JointServiceProgress::Published),
                Err(reason) => {
                    // This exact produced report remains the retry input.
                    // Other failed phases keep their existing disposition gate.
                    if reason != SemanticRefusal::ProviderStorage
                        || !matches!(
                            self.phase,
                            Some(Phase::PendingQ {
                                pending: PendingQReport {
                                    resolution: PendingQResolution::Resolved,
                                    ..
                                },
                                ..
                            })
                        )
                    {
                        self.latch_step(reason);
                        self.rearm_eligible = self.running_rearm_shape(reason);
                    }
                    return Err(reason);
                }
            }
        }
        Ok(JointServiceProgress::Pending)
    }

    pub(super) fn validate_owner<I: JointMachineIo>(
        &self,
        lane: &AttestedSemanticLane,
        coordinator: &InventoryCoordinator<OsProcessSource>,
        io: &I,
    ) -> Result<(), SemanticRefusal> {
        if !self.producers.same_producers(io.producers())
            || lane.domain() != self.producers.native_domain()
            || !lane.is_live()
            || lane.is_finished()
            || self
                .ledger
                .as_ref()
                .is_some_and(|ledger| !ledger.matches_owner(coordinator.joint_capture()))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(())
    }

    /// Count one pre-grant linked close under its reason. Callers
    /// gate on pre-grant + linked; the only production effect is the
    /// increment.
    pub(super) fn note_pregrant_close(&mut self, reason: PregrantCloseReason) {
        let counts = &mut self.pregrant_close_counts;
        match reason {
            PregrantCloseReason::Timeout => counts.timeout = counts.timeout.saturating_add(1),
            PregrantCloseReason::RawCapacity => {
                counts.raw_capacity = counts.raw_capacity.saturating_add(1);
            }
            PregrantCloseReason::MaxPending => {
                counts.max_pending = counts.max_pending.saturating_add(1);
            }
            PregrantCloseReason::Q => counts.q = counts.q.saturating_add(1),
            PregrantCloseReason::Request => counts.request = counts.request.saturating_add(1),
            PregrantCloseReason::Custody => counts.custody = counts.custody.saturating_add(1),
            PregrantCloseReason::BeginTable => {
                counts.begin_table = counts.begin_table.saturating_add(1);
            }
            PregrantCloseReason::NoHold => counts.no_hold = counts.no_hold.saturating_add(1),
        }
    }
}
