//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: arm, release and disarm.

use super::*;

impl PauseCoordinator {
    pub(crate) fn arm(&mut self, io: &mut impl PauseIo) -> Result<ArmResult, PauseError> {
        if self.policy == PausePolicy::Never || !self.rearming_enabled {
            self.service_disarm_backlog(io)?;
            return Ok(ArmResult::Disabled);
        }
        if self.armed {
            return Ok(ArmResult::Armed);
        }
        let same_generation = match io.same_generation(self.pid, self.generation) {
            Ok(same) => same,
            Err(error) => {
                self.begin_attempt();
                return self
                    .fail_cycle(io, error, true)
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
                    .fail_cycle(io, error, true)
                    .map(|()| ArmResult::Disabled);
            }
        };
        let armed_at = io.now_ns().ok();
        if let Err(error) = io.arm() {
            return self.arm_cleanup_failed(io, error, false);
        }
        self.key_issued = true;
        match io.authorization() {
            Ok(Some(PAUSE_ARMED)) => {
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
                Ok(ArmResult::Armed)
            }
            Ok(_) => {
                self.arm_cleanup_failed(io, "pause authorization did not read back ARMED", true)
            }
            Err(error) => self.arm_cleanup_failed(io, error, true),
        }
    }

    pub(crate) fn revalidate_after_release(
        &mut self,
        io: &mut impl PauseIo,
    ) -> Result<(), PauseError> {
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
                    return self.fail_cycle(io, MSG_POST_RELEASE_REVALIDATION_INCOMPLETE, false);
                }
                Err(error) if !pause_owned => {
                    return Err(Self::policy_error(self.policy, error, true));
                }
                Err(error) => {
                    self.begin_attempt();
                    return self.fail_cycle(io, error, false);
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
                    match io.authorization() {
                        Ok(None) => {}
                        _ => {
                            let removed = io.remove_authorization().is_ok();
                            let released = io.resume().is_ok();
                            self.disarm_owed = !removed;
                            // The release attempt always runs here; only a
                            // failure consults liveness, to tell debt (live
                            // or doubted: owe the retry and file the row)
                            // from moot (already gone: nothing was owed).
                            let gone = !released && matches!(io.original_exited(), Ok(true));
                            self.settle_release_attempt(io, released, gone);
                        }
                    }
                }
                self.counters.partial = self.counters.partial.saturating_add(1);
                let _ = self.emit_partial_diagnostic();
                self.attempt_open = false;
                Ok(ArmResult::Disabled)
            }
            PausePolicy::Always => self
                .terminal_cleanup_with_cause(io, vec![message], true, false)
                .map(|()| ArmResult::Disabled),
            PausePolicy::Never => Ok(ArmResult::Disabled),
        }
    }

    /// Settles one arm-failure release attempt into the retry debt: a
    /// proven release clears it and its failure count, a failure
    /// against a live-or-doubted child files the named gap, owes the
    /// retry, and counts one consecutive failure, and a failure
    /// against a proven-gone child is moot (nothing was owed).
    pub(super) fn settle_release_attempt(
        &mut self,
        io: &mut impl PauseIo,
        released: bool,
        gone: bool,
    ) {
        if released || gone {
            self.release_owed = false;
            self.release_failures = 0;
        } else {
            io.note_release_unproven();
            self.release_owed = true;
            self.release_failures = self.release_failures.saturating_add(1);
        }
    }

    /// Retries an arm-failure disarm or release the earlier pass could
    /// not prove: the kernel may still hold the key, and a stop may
    /// have landed on it since. Removal first (nothing can stop after
    /// an acknowledged delete: only an arm creates the key, and
    /// re-arming is disabled), then the release for any stop that
    /// landed before it — owed, or protective while the key is
    /// doubted. A gone child settles the release silently (no further
    /// signal is attempted); doubt retries. At most three bounded
    /// calls per pass (removal, liveness, release). After
    /// `MAX_RELEASE_FAILURES` consecutive live-or-doubted failures the
    /// debt escalates to a lifecycle error like the normal-path resume
    /// failure: the capture ends and settles instead of leaving the
    /// child stopped with no bound in time.
    pub(super) fn service_disarm_backlog(
        &mut self,
        io: &mut impl PauseIo,
    ) -> Result<(), PauseError> {
        if !self.disarm_owed && !self.release_owed {
            return Ok(());
        }
        if self.disarm_owed {
            self.disarm_owed = io.remove_authorization().is_err();
        }
        if matches!(io.original_exited(), Ok(true)) {
            self.release_owed = false;
            self.release_failures = 0;
            return Ok(());
        }
        let released = io.resume().is_ok();
        self.settle_release_attempt(io, released, false);
        if self.release_owed && self.release_failures >= MAX_RELEASE_FAILURES {
            self.begin_attempt();
            return self.fail_cycle(io, MSG_RELEASE_FAILED_REPEATEDLY, true);
        }
        Ok(())
    }

    pub(super) fn arm_cleanup_failed(
        &mut self,
        io: &mut impl PauseIo,
        message: impl Into<String>,
        lifecycle: bool,
    ) -> Result<ArmResult, PauseError> {
        self.begin_attempt();
        self.set_diagnostic(PauseDiagnostic::ArmFailedBeforeEpoch);
        self.fail_cycle(io, message, lifecycle)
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
            && !matches!(io.authorization(), Ok(Some(PAUSE_ARMED)))
    }
}
