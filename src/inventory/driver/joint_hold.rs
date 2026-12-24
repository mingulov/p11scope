//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

impl ClassicDriver<'_> {
    /// Convert a semantic-lane Joint commit refusal into a held lane
    /// plus a published pass: hold the lane for exit (its stop counts
    /// disclose once), serve its post-commit summary past the handoff
    /// (marked Partial: the lane stopped with declared loss for the
    /// rest of the run), clear the pending commit, name the stop in
    /// its own gap, and commit the pass's native evidence past the
    /// held lane. Later passes continue on the legacy path. The
    /// hold's first error is dropped on purpose: the gap carries the
    /// disclosure, and `joint_first_error` stays for the finish path,
    /// so a continued run never surfaces this stale refusal as a
    /// later retained error. A broad commit failure still fails the
    /// call; a wedged-publication failure (the machine latched after
    /// physically preparing) names the semantic cause instead of the
    /// internal message.
    pub(in crate::inventory) fn hold_joint_commit_lane_and_publish(
        &mut self,
        engine_changed: bool,
        reason: &str,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        // Partial, never stop: a transient running refusal whose
        // quantum the abandon disposes in full re-arms the lane (that
        // quantum's loss is named), and the commit continues on it. A
        // bound demand counts the abandon as its publication (an
        // applied abandon published its work; an unapplied one kept
        // its staged facts for the next pass); an unbound or not yet
        // begun demand polls the re-armed machine.
        // Bounded by the machine's re-arm rate window; every other
        // latch holds the lane below as before.
        let coordinator = &mut *self.coordinator;
        // The verbose-only audit code, read before the re-arm attempt:
        // a success clears the latch it names.
        let (audit_code, audit_phase, audit_detail) = match self.seat.lane() {
            Some(lane) => (
                lane.joint_audit_refusal(),
                lane.joint_latched_phase(),
                lane.joint_audit_refusal_detail(),
            ),
            None => (None, None, None),
        };
        let rearmed = self
            .seat
            .lane_mut()
            .and_then(|lane| lane.rearm_joint_after_running_refusal(coordinator, reason));
        if let Some(published) = rearmed {
            if self
                .seat
                .lane()
                .is_some_and(|lane| lane.joint_running_rearms() == 1)
            {
                self.warn(&format!(
                    "p11scope: abandoned one unfinished live publication ({reason}); the semantic lane continues, coverage is partial"
                ));
            }
            {
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                Self::disclose_joint_audit_refusal(
                    &mut warn,
                    audit_code,
                    audit_phase,
                    audit_detail,
                );
            }
            if published {
                self.seat.set_commit_pending(false);
                return Ok(PassCommitProgress::Published);
            }
            return self
                .poll_joint_commit_path(engine_changed, reborrow_acquisition(&mut acquisition));
        }
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        Self::disclose_joint_audit_refusal(&mut warn, audit_code, audit_phase, audit_detail);
        self.seat.hold_for_exit(
            LaneEnd::CommitStopped(reason),
            &mut *self.coordinator,
            &mut self.joint_first_error,
            &mut warn,
            None,
        );
        match self.commit_with_acquisition(engine_changed, acquisition) {
            Ok(()) => Ok(PassCommitProgress::Published),
            Err(error)
                if Self::commit_hit_unfinished_joint_publication(&error, &*self.coordinator) =>
            {
                // The machine latched after physically preparing the
                // commit: the coordinator still holds the unfinished
                // Joint publication, so this plain commit (and every
                // later one) refuses. Name the semantic cause on
                // stderr and in the error — never the internal
                // resume-original-frame message. A full
                // hold-and-publish past this wedge needs a coordinator
                // abandon API (no inventory-side call clears the
                // prepared publication); until then the run fails
                // honestly with its cause named.
                self.warn(&format!(
                    "p11scope: the semantic lane stopped ({reason}) but its unfinished joint publication still blocks the broad commit; the run cannot continue past it",
                ));
                Err(anyhow::anyhow!(
                    "semantic lane stopped ({reason}); the unfinished joint publication still blocks the broad commit and this run cannot continue past it"
                ))
            }
            Err(error) => Err(error),
        }
    }

    /// Whether a conversion-commit failure is the wedged-publication
    /// shape: the coordinator still holds an unfinished Joint
    /// publication, or the failure names it (fault-injected tests
    /// pose the message without preparing a real publication).
    pub(in crate::inventory) fn commit_hit_unfinished_joint_publication(
        error: &anyhow::Error,
        coordinator: &InventoryCoordinator<OsProcessSource>,
    ) -> bool {
        coordinator.publication_pending()
            || format!("{error:#}").contains("unfinished Joint publication")
    }

    /// One NotBegun promotion step (item 7): poll the pending commit.
    /// Running passes begin through poll_commit; Published begins the
    /// finish while Pending stays (T16b refines Pending with its
    /// publication query); a retryable refusal stays, anything else
    /// notes the failure and takes the finite stop. Never retires directly.
    /// One NotBegun §8.3 step over an explicit lane slot (§6.1,
    /// §6.3): poll the pending commit — stay while it pends, begin
    /// once it publishes. A non-retryable refusal on a running
    /// commit converts like the Poll path (hold, named stop gap, no
    /// run error); only a finished lane's refusal fails the finish
    /// through I2. The conversion holds without re-arm by intent:
    /// this cursor only ever sees the final drain, and running
    /// recovery belongs to the Poll path; its stop gap still names
    /// the shared phase and re-arm suffix. The winding and
    /// final-lane retained steps share it; callers count polls and
    /// begins.
    pub(in crate::inventory) fn step_not_begun_joint_finish(
        seat: &mut LaneSeat,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut FirstJointError,
        warn: &mut WarnSink<'_>,
    ) -> NotBegunStep {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: crate::clock::now() + Duration::from_millis(10),
        };
        enum Outcome {
            Begin,
            Stayed,
            Fail(crate::inventory_semantics::SemanticRefusal),
        }
        let outcome = match seat.lane_mut() {
            None => return NotBegunStep::Idle,
            Some(lane) => match lane.poll_joint_commit(coordinator, &mut budget) {
                Ok(JointCommitProgress::Published(_)) => Outcome::Begin,
                Ok(JointCommitProgress::Pending) => Outcome::Stayed,
                Err(reason) if seat.retry_commit(reason) => Outcome::Stayed,
                Err(reason) => Outcome::Fail(reason),
            },
        };
        match outcome {
            Outcome::Stayed => NotBegunStep::Stepped,
            Outcome::Begin => {
                let begun = match seat.lane_mut() {
                    Some(lane) => Self::begin_lane_finish(lane, coordinator),
                    None => return NotBegunStep::Idle,
                };
                match begun {
                    JointFinishDriver::Abandoned => {
                        seat.hold_for_exit(
                            LaneEnd::FinishFailed("joint finish disposition required"),
                            coordinator,
                            first_error,
                            warn,
                            None,
                        );
                    }
                    begun => {
                        seat.set_finish(begun);
                    }
                }
                NotBegunStep::Began
            }
            Outcome::Fail(reason) => {
                let finished = match seat.lane() {
                    Some(inner) => inner.is_finished(),
                    None => return NotBegunStep::Idle,
                };
                // A finished lane's refusal latches a finish failure
                // and keeps the finite-stop verdict. A running-commit
                // refusal converts exactly like the Poll path (F2,
                // ruling E1): hold, name the stop, publish past it —
                // no latched finish failure, no run error. The gap
                // carries the disclosure, so whichever cursor sees
                // the refusal first, the run ends the same way.
                if finished {
                    if let Some(inner) = seat.lane_mut() {
                        inner.note_joint_finish_failure(reason);
                    }
                    // The gap repeats the hold's own error, so the two
                    // cannot disagree.
                    if let Some(held) = seat.hold_for_exit(
                        LaneEnd::FinishFailed("joint finish disposition required"),
                        coordinator,
                        first_error,
                        warn,
                        None,
                    ) {
                        coordinator.note_scope_gap("joint finish held for exit".to_string(), held);
                    }
                } else {
                    // The terminal cursor holds without re-arm: running
                    // recovery belongs to the Poll path, and this step
                    // only ever sees the final drain.
                    let inner = seat.lane().expect("a failed lane holds");
                    Self::disclose_joint_audit_refusal(
                        &mut *warn,
                        inner.joint_audit_refusal(),
                        inner.joint_latched_phase(),
                        inner.joint_audit_refusal_detail(),
                    );
                    seat.hold_for_exit(
                        LaneEnd::CommitStopped(&reason.to_string()),
                        coordinator,
                        first_error,
                        warn,
                        None,
                    );
                    seat.set_finish(JointFinishDriver::Abandoned);
                }
                NotBegunStep::Stepped
            }
        }
    }

    /// One retained §8.3 step for the final Joint lane (§6.1, §6.3),
    /// shared by the suspended tick and Publication disposal:
    /// NotBegun polls a pending commit or begins; a begun finish
    /// steps; an abandoned finish rests.
    pub(in crate::inventory) fn step_retained_joint_finish(&mut self) {
        if !self.seat.is_joint() {
            return;
        }
        if matches!(self.seat.finish(), JointFinishDriver::NotBegun) {
            if self.seat.commit_pending() {
                // Snapshot before the step: a converting refusal
                // holds the lane, and the final report serves the
                // snapshot past the handoff, like the Poll path.
                self.seat.snapshot_summary();
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                let stepped = Self::step_not_begun_joint_finish(
                    &mut self.seat,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut warn,
                );
                match stepped {
                    NotBegunStep::Began => {
                        self.seat.set_commit_pending(false);
                        #[cfg(test)]
                        {
                            self.spies.joint_commit_polls += 1;
                            self.spies.joint_begin_calls += 1;
                        }
                    }
                    NotBegunStep::Stepped => {
                        #[cfg(test)]
                        {
                            self.spies.joint_commit_polls += 1;
                        }
                    }
                    NotBegunStep::Idle => {}
                }
            } else {
                self.begin_final_joint_finish();
            }
            return;
        }
        if matches!(self.seat.finish(), JointFinishDriver::Abandoned) {
            return;
        }
        #[cfg(test)]
        {
            self.spies.joint_step_calls += 1;
        }
        self.seat.snapshot_summary();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        let outcome = Self::step_begun_joint_finish_with_warn(
            &mut self.seat,
            &mut *self.coordinator,
            &mut self.joint_first_error,
            &mut warn,
            None,
        );
        if matches!(outcome, JointStepOutcome::WoundDown) {
            self.complete_final_joint_lane();
        }
    }
}
