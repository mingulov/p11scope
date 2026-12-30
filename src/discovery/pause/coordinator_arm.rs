//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: arm, release and disarm.

use super::*;

impl PauseCoordinator {
    pub(crate) fn arm(&mut self, io: &mut impl PauseIo) -> Result<ArmResult, PauseError> {
        let result = self.arm_epoch(io);
        self.leave(io, result)
    }

    /// Every way out of the coordinator. A cycle takes the engine's terminal
    /// batch to apply it under the stop; once the call returns, only the
    /// engine can finish it. An engine whose batch is kept here waits for it
    /// for good and drops every later scan of the process.
    pub(super) fn leave<T>(
        &mut self,
        io: &mut impl PauseIo,
        result: Result<T, PauseError>,
    ) -> Result<T, PauseError> {
        let Err(refused) = io.hand_back_terminal_batch(&mut self.terminal_batch) else {
            return result;
        };
        if std::mem::replace(&mut self.hand_back_refused, true) {
            // Reported before, and the pause is over since then.
            return result;
        }
        let released = self.give_up_pause(io, &refused);
        result?;
        released?;
        Err(Self::policy_error(self.policy, refused, false))
    }

    /// The engine refuses its batch, so no later cycle can succeed. The pause
    /// ends here: without this the next call fails the same way before it
    /// services a stop, and the child stays stopped until the capture ends.
    fn give_up_pause(&mut self, io: &mut impl PauseIo, cause: &str) -> Result<(), PauseError> {
        if !self.armed && !self.rearming_enabled {
            return Ok(());
        }
        self.void_hold();
        self.begin_attempt();
        io.note_unconfirmed_cycle();
        self.rearming_enabled = false;
        let mut errors = Vec::new();
        self.withdraw_and_release(io, &mut errors);
        self.epoch = PauseEpoch::default();
        self.active_deadline = None;
        self.failure_deadline = None;
        self.failure_items = 0;
        // What the release still owes is retried by every later `arm`.
        errors.insert(0, cause.to_string());
        self.finish_nonconfirmed(
            PauseDiagnostic::other(PauseOtherReason::HandBackRefused),
            errors.join("; "),
        )
    }

    pub(crate) fn service(&mut self, io: &mut impl PauseIo) -> Result<(), PauseError> {
        let result = self.service_next(io);
        self.leave(io, result)
    }

    fn arm_epoch(&mut self, io: &mut impl PauseIo) -> Result<ArmResult, PauseError> {
        if self.policy == PausePolicy::Never || !self.rearming_enabled {
            self.service_disarm_backlog(io)?;
            return Ok(ArmResult::Disabled);
        }
        if self.armed {
            return Ok(ArmResult::Armed);
        }
        // A key or a stop of the last epoch must not outlive the next arm.
        self.service_disarm_backlog(io)?;
        if !self.rearming_enabled {
            return Ok(ArmResult::Disabled);
        }
        let same_generation = match io.same_generation(self.pid, self.generation) {
            Ok(same) => same,
            Err(error) => {
                self.begin_attempt();
                return self
                    .fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::IoFailed),
                        error,
                        true,
                    )
                    .map(|()| ArmResult::Disabled);
            }
        };
        if !same_generation {
            return self.arm_failed(io, MSG_ARM_FAILED);
        }
        self.ring_loss_baseline = match io.ring_loss() {
            Ok(loss) => loss,
            Err(error) => {
                self.begin_attempt();
                return self
                    .fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::RingLossUnreadable),
                        error,
                        true,
                    )
                    .map(|()| ArmResult::Disabled);
            }
        };
        let armed_at = io.now_ns().ok();
        #[cfg(test)]
        cell::race::note_rearm(self.hold_armed_once);
        let outcome = match self.issue_key(io) {
            Ok(outcome) => outcome,
            Err(error) => return self.arm_cleanup_failed(io, error, false),
        };
        match outcome {
            // A hook that won before the read-back is the ordinary trigger
            // of a cycle: `service` consumes its stop like any other.
            ArmOutcome::Armed | ArmOutcome::WonByHook => {
                self.armed = true;
                self.armed_at_ns = armed_at;
                // The hold's start bound is the first arm's clock only: a
                // re-arm or successor install never moves it, not even
                // after a clockless first arm (which stays unboundable).
                if !self.hold_armed_once {
                    self.hold_armed_once = true;
                    self.hold_start_ns = armed_at;
                }
                self.successors_left = MAX_SUCCESSORS_PER_ARM;
                self.unrenewed_left = MAX_SUCCESSORS_PER_ARM;
                self.renewed.prepare(false);
                Ok(ArmResult::Armed)
            }
            ArmOutcome::Absent => {
                self.arm_doubted(io, "pause authorization was absent after arm".into())
            }
            ArmOutcome::Unknown(cause) => self.arm_doubted(io, cause),
        }
    }

    /// Writes the key. An error means that nothing was written.
    pub(super) fn issue_key(&mut self, io: &mut impl PauseIo) -> Result<ArmOutcome, String> {
        let outcome = io.arm(&mut self.cell, &AUTHORITY)?;
        self.key_issued = true;
        self.key_withdrawn = false;
        Ok(outcome)
    }

    /// The key was written, but what became of it is not known: a hook may
    /// have used it. The cycle fails, the key is removed and the child is
    /// resumed; the capture goes on without the pause.
    fn arm_doubted(
        &mut self,
        io: &mut impl PauseIo,
        cause: String,
    ) -> Result<ArmResult, PauseError> {
        self.begin_attempt();
        self.doubt_stop(io, StopDoubt::ArmUnknown);
        self.arm_cleanup_failed(io, cause, false)
    }

    pub(crate) fn revalidate_after_release(
        &mut self,
        io: &mut impl PauseIo,
    ) -> Result<(), PauseError> {
        let result = self.revalidate_released(io);
        self.leave(io, result)
    }

    fn revalidate_released(&mut self, io: &mut impl PauseIo) -> Result<(), PauseError> {
        loop {
            let pause_owned = self.active_epoch();
            match io.revalidate_after_release(pause_owned) {
                Ok(PauseRevalidationOutcome::Deferred(received)) if pause_owned => {
                    self.service_deferred(io, received)?;
                }
                Ok(PauseRevalidationOutcome::Deferred(_)) => {
                    return Err(Self::policy_error(
                        self.policy,
                        "ordinary revalidation returned a pause-owned discovery item",
                        true,
                    ));
                }
                Ok(PauseRevalidationOutcome::Complete(outcome))
                    if outcome.required_complete || !pause_owned =>
                {
                    return Ok(());
                }
                Ok(PauseRevalidationOutcome::Complete(_)) => {
                    self.begin_attempt();
                    self.set_diagnostic(PauseDiagnostic::PostReleaseRevalidationIncomplete);
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::PostReleaseRevalidationIncomplete,
                        MSG_POST_RELEASE_REVALIDATION_INCOMPLETE,
                        false,
                    );
                }
                Err(error) if !pause_owned => {
                    return Err(Self::policy_error(self.policy, error, true));
                }
                Err(error) => {
                    self.begin_attempt();
                    return self.fail_cycle(
                        io,
                        PauseDiagnostic::other(PauseOtherReason::PostReleaseRevalidationError),
                        error,
                        false,
                    );
                }
            }
        }
    }

    pub(super) fn arm_failed(
        &mut self,
        io: &mut impl PauseIo,
        message: impl Into<String>,
    ) -> Result<ArmResult, PauseError> {
        let message = message.into();
        self.begin_attempt();
        self.set_diagnostic(PauseDiagnostic::ArmFailedBeforeEpoch);
        self.rearming_enabled = false;
        io.note_unconfirmed_cycle();
        io.note_arm_failed();
        match self.policy {
            PausePolicy::Auto => {
                // Never-stop: a failed re-arm must not leave the child
                // stopped or the kernel armed with nobody servicing it
                // (a stale key from an earlier arm, or a stop that
                // landed on one). Before the first issuance the map
                // holds no key by construction, so a failed first arm
                // owes no disarm read. After it, an absent key owes
                // nothing; any other read — a live key or an unreadable
                // map — removes the key and releases the child, and
                // owes a disarm retry while the removal is unproven
                // plus a release retry while the release is unproven.
                // Removal runs before the resume: a stop that landed
                // just before the removal is released by the resume,
                // and none can land after it (the key is gone and
                // nothing re-arms).
                if self.key_issued {
                    match io.authorization(&self.cell) {
                        Ok(Authorization::Absent) => {}
                        _ => {
                            let _ = self.remove_key(io);
                            self.release_owed = true;
                            if self.pay_release(io).is_err() {
                                io.note_release_unproven();
                            }
                        }
                    }
                }
                self.counters.partial = self.counters.partial.saturating_add(1);
                let _ = self.emit_partial_diagnostic(PauseDiagnostic::ArmFailedBeforeEpoch);
                self.attempt_open = false;
                Ok(ArmResult::Disabled)
            }
            PausePolicy::Always => self
                .terminal_cleanup_with_cause(io, vec![message], true, false)
                .map(|()| ArmResult::Disabled),
            PausePolicy::Never => Ok(ArmResult::Disabled),
        }
    }

    pub(super) fn arm_cleanup_failed(
        &mut self,
        io: &mut impl PauseIo,
        message: impl Into<String>,
        lifecycle: bool,
    ) -> Result<ArmResult, PauseError> {
        self.begin_attempt();
        self.set_diagnostic(PauseDiagnostic::ArmFailedBeforeEpoch);
        self.fail_cycle(
            io,
            PauseDiagnostic::ArmFailedBeforeEpoch,
            message,
            lifecycle,
        )
        .map(|()| ArmResult::Disabled)
    }

    /// Whether a stop may be waiting for `service` between capture frames
    /// (F-T4-2). The run loop asks this on every tick between frames, so it
    /// costs nothing unless an epoch is armed (the initial arm, a frame's
    /// re-arm, or an installed successor), and then exactly one
    /// authorization read. Only an exact ARMED readback proves that no hook
    /// won the arm (see `service_received`). REQUESTED, an absent or unknown
    /// state, and a failed read all count as pending, and `service`
    /// classifies each under its existing deadlines and failure rules.
    pub(crate) fn stop_pending(&self, io: &mut impl PauseIo) -> bool {
        self.policy != PausePolicy::Never
            && self.rearming_enabled
            && self.armed
            && !matches!(io.authorization(&self.cell), Ok(Authorization::Armed))
    }
}
