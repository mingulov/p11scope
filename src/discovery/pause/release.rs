//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: the one remove-then-release path. Arm failure, the
//! retry of an unproven disarm, failure cleanup and terminal cleanup all
//! withdraw the authorization with `remove_key` and then resume the child
//! with `pay_release`, in that order: a stop that landed before the removal
//! is released by the resume, and none can land after it.

use super::*;

impl PauseCoordinator {
    /// Withdraws the authorization and releases any stop that may be ours.
    /// Every step runs, whatever failed before it.
    ///
    /// A key that is missing, unreadable or impossible is an error only for a
    /// required pause. Under `auto` it is a gap: the child is resumed and the
    /// capture goes on (`key_error`).
    pub(super) fn withdraw_and_release(&mut self, io: &mut impl PauseIo, errors: &mut Vec<String>) {
        self.take_stop_candidate_seen(io);
        match io.authorization(&self.cell) {
            Ok(state) => {
                if let Err(error) =
                    self.classify_authorization(io, state, AuthorizationSource::Observation)
                {
                    self.key_error(io, errors, error);
                }
            }
            Err(error) => {
                self.may_be_stopped |= self.has_proven_resume_debt();
                // Under `auto` the removal below settles what the key was.
                if self.policy != PausePolicy::Auto {
                    errors.push(error);
                }
            }
        }
        if let Err(error) = self.remove_and_account(io) {
            self.key_error(io, errors, error.to_string());
        }
        self.armed = false;
        if let Err(error) = self.pay_release(io) {
            errors.push(error);
        }
    }

    fn key_error(&mut self, io: &mut impl PauseIo, errors: &mut Vec<String>, error: String) {
        if self.policy == PausePolicy::Auto {
            self.doubt_stop(io, StopDoubt::KeyUnknown);
        } else {
            errors.push(error);
        }
    }

    /// Whether the child, held by this cycle, is still fully stopped. Asked
    /// after the key is gone, a yes proves that no hook is between its win and
    /// its stop, and that none ran while the key was removed.
    fn still_held(&self, io: &mut impl PauseIo) -> bool {
        self.epoch.held
            && io
                .task_states(self.pid)
                .is_ok_and(|tasks| !tasks.is_empty() && tasks.values().all(|state| *state == b'T'))
    }

    /// Asked after the key is gone: whether no hook used it, or why that is
    /// not known. A hook that won
    /// asks for its stop before it finishes. Since about Linux 6.14 the kernel
    /// may send it from an interrupt it raises on the same CPU, which normally
    /// runs at once. So once every hook that could have read the key is done,
    /// its stop shows on the child.
    fn no_stop_was_sent(&mut self, io: &mut impl PauseIo) -> Result<(), StopDoubt> {
        if !io.wait_hooks_out(&mut self.cell) {
            return Err(StopDoubt::HooksRunning);
        }
        match io.stop_landed(self.pid) {
            Ok(false) => Ok(()),
            Ok(true) => Err(StopDoubt::StopSeen),
            Err(_) => Err(StopDoubt::ChildUnread),
        }
    }

    /// Removes the key and reads what it was. A failed removal is owed until
    /// a later one succeeds.
    pub(super) fn remove_key(&mut self, io: &mut impl PauseIo) -> Result<Authorization, String> {
        let quiet = io.hooks_quiet();
        match io.disarm(&mut self.cell, &AUTHORITY, quiet) {
            Ok(removed) => {
                let counted = std::mem::take(&mut self.disarm_owed);
                self.key_withdrawn |= removed.state != Authorization::Absent;
                // Also for the callers that only repeat a removal: the win
                // is known, so its stop is owed a release.
                self.epoch.authorization_consumed |=
                    removed.state == Authorization::WonByHook && !self.epoch.rejected;
                if removed.may_hide_win && !self.still_held(io) {
                    match self.no_stop_was_sent(io) {
                        Ok(()) => {
                            self.void_hold();
                            // The resume costs nothing and stays as a safeguard.
                            self.release_owed |= !self.epoch.rejected;
                        }
                        Err(_) if counted => self.epoch.stop_doubt = true,
                        Err(why) => self.doubt_stop(io, why),
                    }
                }
                Ok(removed.state)
            }
            Err(error) => {
                if self.disarm_owed {
                    // Counted by the first failure; the stop stays possible.
                    self.epoch.stop_doubt = true;
                } else {
                    self.disarm_owed = true;
                    self.doubt_stop(io, StopDoubt::RemovalFailed);
                }
                Err(error)
            }
        }
    }

    /// `remove_key`, with what it read booked into the epoch.
    pub(super) fn remove_and_account(&mut self, io: &mut impl PauseIo) -> Result<(), PauseError> {
        let policy = self.policy;
        let state = self
            .remove_key(io)
            .map_err(|error| Self::policy_error(policy, error, true))?;
        self.classify_authorization(io, state, AuthorizationSource::Removal)
            .map_err(|error| Self::policy_error(policy, error, true))
    }

    /// Records that a hook may have stopped the child without leaving a
    /// trace. The gap is named and counted as a partial attempt (by the open
    /// cycle when there is one), never reported as a stop that happened. A
    /// child that is gone has nothing left to doubt.
    pub(super) fn doubt_stop(&mut self, io: &mut impl PauseIo, why: StopDoubt) {
        if self.epoch.stop_doubt || self.epoch.rejected || matches!(io.original_exited(), Ok(true))
        {
            return;
        }
        self.epoch.stop_doubt = true;
        self.void_hold();
        io.note_stop_doubt(why);
        if !self.attempt_open {
            self.counters.attempts = self.counters.attempts.saturating_add(1);
            self.counters.partial = self.counters.partial.saturating_add(1);
        }
    }

    /// Whether a stop of ours may still hold the child.
    fn release_is_due(&self) -> bool {
        let stopped = self.may_be_stopped
            && if self.epoch.accepted {
                !self.epoch.resume_succeeded
            } else {
                self.has_proven_resume_debt()
            };
        self.release_owed || (!self.epoch.rejected && (stopped || self.epoch.stop_doubt))
    }

    /// Whether a hook may have won the key without having sent its stop yet.
    /// REQUESTED proves only the exchange: the signal comes later in the same
    /// hook, and the winner's record after the signal. So a win is settled
    /// only by its accepted record, and an accepted record says nothing about
    /// a win of the successor armed after it.
    fn stop_may_follow(&self) -> bool {
        let successor = self.epoch.successor_installed && self.epoch.successor_unresolved;
        self.epoch.stop_doubt
            || (self.epoch.authorization_consumed && (!self.epoch.accepted || successor))
    }

    /// Resumes the child when a stop of ours may hold it. A stop may still be
    /// on its way (`stop_may_follow`), and a resume before that signal changes
    /// nothing. So the resume first waits until every hook that could have
    /// read the key has finished; without that proof the release stays owed
    /// and the next pass repeats it. A failed resume stays owed too. A child
    /// that is gone owes nothing.
    pub(super) fn pay_release(&mut self, io: &mut impl PauseIo) -> Result<(), String> {
        if !self.release_is_due() {
            return Ok(());
        }
        if self.release_owed && matches!(io.original_exited(), Ok(true)) {
            self.settle_resume_debt();
            self.release_owed = false;
            self.release_failures = 0;
            return Ok(());
        }
        let stop_may_follow = self.stop_may_follow()
            && io.hooks_quiet().is_none()
            && !io.wait_hooks_out(&mut self.cell);
        if let Err(error) = io.resume(&AUTHORITY)
            && !matches!(io.original_exited(), Ok(true))
        {
            self.release_owed = true;
            self.release_failures = (self.release_failures + 1).min(MAX_RELEASE_FAILURES);
            return Err(error);
        }
        self.settle_resume_debt();
        self.release_owed = stop_may_follow;
        self.release_failures = 0;
        Ok(())
    }

    fn settle_resume_debt(&mut self) {
        self.may_be_stopped = false;
        self.epoch.authorization_consumed = false;
        self.epoch.zero_candidate = false;
        self.epoch.accepted = false;
        self.epoch.successor_unresolved = false;
        self.epoch.stop_doubt = false;
        self.epoch.held = false;
    }

    /// Retries an arm-failure disarm or release the earlier pass could
    /// not prove: the kernel may still hold the key, and a stop may
    /// have landed on it since. A gone child settles the release silently
    /// (no further signal is attempted). After `MAX_RELEASE_FAILURES`
    /// consecutive failures against a live-or-doubted child the debt
    /// escalates to a lifecycle error like the normal-path resume failure:
    /// the capture ends and settles instead of leaving the child stopped
    /// with no bound in time.
    pub(super) fn service_disarm_backlog(
        &mut self,
        io: &mut impl PauseIo,
    ) -> Result<(), PauseError> {
        if !self.disarm_owed && !self.release_owed {
            return Ok(());
        }
        if self.disarm_owed {
            let _ = self.remove_key(io);
            self.release_owed = true;
        }
        if self.pay_release(io).is_err() {
            io.note_release_unproven();
            if self.release_failures >= MAX_RELEASE_FAILURES {
                self.begin_attempt();
                return self.fail_cycle(
                    io,
                    PauseDiagnostic::other(PauseOtherReason::ReleaseFailedRepeatedly),
                    MSG_RELEASE_FAILED_REPEATEDLY,
                    true,
                );
            }
        }
        Ok(())
    }
}
