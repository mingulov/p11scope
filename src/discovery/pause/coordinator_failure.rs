//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: failed cycles and terminal cleanup.

use super::*;

impl PauseCoordinator {
    pub(super) fn fail_cycle(
        &mut self,
        io: &mut impl PauseIo,
        message: impl Into<String>,
        lifecycle: bool,
    ) -> Result<(), PauseError> {
        self.fail_cycle_inner(io, message, lifecycle, false)
    }

    pub(super) fn fail_cycle_inner(
        &mut self,
        io: &mut impl PauseIo,
        message: impl Into<String>,
        lifecycle: bool,
        engine_incomplete: bool,
    ) -> Result<(), PauseError> {
        self.void_hold();
        let message = message.into();
        self.set_message_diagnostic(&message);
        // An engine-incomplete cycle under `auto` is a counted named gap,
        // not the end of the chain: the cleanup below resumes the child,
        // so a later loader hit arms and is serviced like any other. The
        // cause arrives typed from the incomplete-apply call site, never
        // from the sticky first-cause diagnostic (an earlier unowned apply
        // may have set that for a different failure). Consecutive
        // incompletes retire after the cap with a counted named gap.
        let incomplete_candidate =
            !lifecycle && self.policy == PausePolicy::Auto && engine_incomplete;
        if !incomplete_candidate {
            self.consecutive_engine_incomplete = 0;
        }
        let rearm_after_incomplete = incomplete_candidate
            && self.consecutive_engine_incomplete < MAX_CONSECUTIVE_ENGINE_INCOMPLETE;
        let retire_after_incomplete = incomplete_candidate && !rearm_after_incomplete;
        io.note_unconfirmed_cycle();
        if !lifecycle {
            self.set_diagnostic(PauseDiagnostic::OtherAutoNonconfirmed);
        }
        self.rearming_enabled = false;
        if lifecycle || self.policy == PausePolicy::Always || self.unvalidated_records != 0 {
            return self.terminal_cleanup_with_cause(
                io,
                vec![message],
                !lifecycle && self.policy == PausePolicy::Always,
                lifecycle,
            );
        }
        let mut errors = vec![message.clone()];
        let deadline = self.failure_bound(io, &mut errors);
        while self.failure_items < MAX_FAILURE_ITEMS {
            match self.timed_dequeue(io, Some(deadline)) {
                Ok(Some(TimedItem {
                    item: DiscoveryItem::Record(_),
                    ..
                })) => {
                    self.failure_items += 1;
                }
                Ok(Some(TimedItem {
                    item: DiscoveryItem::Malformed,
                    ..
                })) => {
                    self.failure_items += 1;
                    errors.push("malformed discovery record during failure cleanup".into());
                }
                Ok(None) => break,
                Err(error) => {
                    let lifecycle = error.lifecycle();
                    let message = error.message();
                    self.set_message_diagnostic(&message);
                    errors.push(message);
                    if lifecycle {
                        return self.terminal_cleanup_with_errors(io, errors);
                    }
                    break;
                }
            }
        }
        if let Err(error) = io.apply_batch(
            std::mem::take(&mut self.pending_records),
            Some(deadline),
            true,
            self.active_epoch(),
            &mut self.terminal_batch,
        ) {
            if let Some(diagnostic) = error.diagnostic {
                self.set_diagnostic(diagnostic);
            }
            errors.push(error.to_string());
        }
        self.take_stop_candidate_seen(io);
        match io.authorization() {
            Ok(state) => {
                if let Err(error) = self.classify_authorization(
                    state,
                    RemovalDisposition::Normal,
                    AuthorizationSource::Observation,
                ) {
                    errors.push(error);
                    return self.terminal_cleanup_with_errors(io, errors);
                }
            }
            Err(error) => {
                errors.push(error);
                self.may_be_stopped |= self.has_proven_resume_debt();
                return self.terminal_cleanup_with_errors(io, errors);
            }
        }
        if let Err(error) = self.remove_and_account(io) {
            errors.push(error.to_string());
            return self.terminal_cleanup_with_errors(io, errors);
        }
        self.armed = false;
        self.rearming_enabled = false;
        if self.epoch.accepted && self.may_be_stopped && !self.epoch.resume_attempted {
            self.epoch.resume_attempted = true;
            if let Err(error) = io.resume() {
                errors.push(error);
                return self.terminal_cleanup_with_errors(io, errors);
            }
            self.epoch.resume_succeeded = true;
            self.may_be_stopped = false;
        } else if !self.epoch.accepted
            && !self.epoch.rejected
            && self.may_be_stopped
            && (self.epoch.authorization_consumed
                || self.epoch.zero_candidate
                || (self.epoch.successor_installed
                    && self.epoch.successor_unresolved
                    && self.epoch.resume_succeeded))
            && !self.epoch.protective_resume_attempted
        {
            self.epoch.protective_resume_attempted = true;
            if let Err(error) = io.resume() {
                errors.push(error);
                return self.terminal_cleanup_with_errors(io, errors);
            } else {
                self.may_be_stopped = false;
            }
        }
        self.epoch = PauseEpoch::default();
        self.active_deadline = None;
        self.failure_deadline = None;
        self.failure_items = 0;
        self.rearming_enabled = rearm_after_incomplete;
        if rearm_after_incomplete {
            self.consecutive_engine_incomplete =
                self.consecutive_engine_incomplete.saturating_add(1);
        }
        let result = self.finish_nonconfirmed(message);
        if retire_after_incomplete {
            self.consecutive_engine_incomplete =
                self.consecutive_engine_incomplete.saturating_add(1);
            self.engine_incomplete_retirements =
                self.engine_incomplete_retirements.saturating_add(1);
            eprintln!(
                "{}",
                render_pause_incomplete_retirement(u64::from(self.consecutive_engine_incomplete))
            );
        }
        result
    }

    pub(super) fn finish_nonconfirmed(&mut self, message: String) -> Result<(), PauseError> {
        match self.policy {
            PausePolicy::Auto => {
                self.set_diagnostic(PauseDiagnostic::OtherAutoNonconfirmed);
                self.counters.partial = self.counters.partial.saturating_add(1);
                self.attempt_open = false;
                let _ = self.emit_partial_diagnostic();
                debug_assert!(self.counters.valid());
                Ok(())
            }
            PausePolicy::Always => {
                let diagnostic = self
                    .pending_diagnostic
                    .unwrap_or(PauseDiagnostic::OtherAutoNonconfirmed);
                Err(PauseError::one(
                    Self::annotate_primary(message, diagnostic),
                    true,
                    false,
                ))
            }
            PausePolicy::Never => Ok(()),
        }
    }

    /// The capture's final cleanup. When the capture ends (operator stop,
    /// `--duration`, error) after the kernel consumed an arm but before any
    /// service cycle reached it, the helper's stop is still holding the child:
    /// its owner opens only here, where cleanup resumes that child. It never
    /// confirmed, so it closes like every other unconfirmed owner — `auto`
    /// partial, `always` refused — instead of rendering as a confirmed stop.
    /// An owner already open before this call keeps its original outcome,
    /// unless an earlier cleanup discovered its opening and failed before
    /// classifying it: then this call applies that pending classification.
    pub(crate) fn cleanup(&mut self, io: &mut impl PauseIo) -> Result<(), PauseError> {
        let owner_was_open = self.attempt_open;
        let result = self.terminal_cleanup(io);
        if self.attempt_open && !owner_was_open {
            self.unserviced_stop_pending = true;
        }
        result?;
        if self.attempt_open && self.unserviced_stop_pending {
            self.unserviced_stop_pending = false;
            return self.finish_nonconfirmed(MSG_UNSERVICED_AT_CLEANUP.into());
        }
        Ok(())
    }

    pub(super) fn terminal_cleanup(&mut self, io: &mut impl PauseIo) -> Result<(), PauseError> {
        self.terminal_cleanup_with_cause(io, Vec::new(), false, false)
    }

    pub(super) fn terminal_cleanup_with_errors(
        &mut self,
        io: &mut impl PauseIo,
        errors: Vec<String>,
    ) -> Result<(), PauseError> {
        self.terminal_cleanup_with_cause(io, errors, false, true)
    }

    pub(super) fn terminal_cleanup_with_cause(
        &mut self,
        io: &mut impl PauseIo,
        mut errors: Vec<String>,
        required: bool,
        lifecycle: bool,
    ) -> Result<(), PauseError> {
        if self.cleaned || self.cleaning {
            return if errors.is_empty() {
                Ok(())
            } else {
                Err(PauseError::many(errors, required, lifecycle))
            };
        }
        let initiating_errors = errors.len();
        self.cleaning = true;
        if let Err(error) = io.reconcile_terminal_authority(&mut self.terminal_batch) {
            errors.push(error);
        }
        if self.terminal_batch.is_none()
            && io.terminal_authority_pending()
            && let Err(error) = io.cleanup_terminal_batch_without_replay(&mut self.terminal_batch)
        {
            errors.push(error);
        }
        let deadline = self.failure_bound(io, &mut errors);
        while self.failure_items < MAX_FAILURE_ITEMS {
            match self.timed_dequeue(io, Some(deadline)) {
                Ok(Some(TimedItem {
                    item: DiscoveryItem::Malformed,
                    ..
                })) => {
                    self.failure_items += 1;
                    errors.push("malformed discovery record during cleanup".into());
                }
                Ok(Some(TimedItem {
                    item: DiscoveryItem::Record(_),
                    ..
                })) => {
                    self.failure_items += 1;
                }
                Ok(None) => break,
                Err(error) => {
                    let message = error.message();
                    self.set_message_diagnostic(&message);
                    errors.push(message);
                    break;
                }
            }
        }
        let unvalidated = std::mem::take(&mut self.unvalidated_records);
        match io.apply_batch(
            std::mem::take(&mut self.pending_records),
            Some(deadline),
            false,
            self.active_epoch(),
            &mut self.terminal_batch,
        ) {
            Ok(outcome) => {
                if let Some(diagnostic) = outcome.diagnostic {
                    self.set_diagnostic(diagnostic);
                }
            }
            Err(error) => {
                if let Some(diagnostic) = error.diagnostic {
                    self.set_diagnostic(diagnostic);
                }
                errors.push(error.to_string());
                self.annotate_required_primary(&mut errors, required);
            }
        }
        if self.terminal_batch.is_some() {
            match io.apply_batch(
                Vec::new(),
                Some(deadline),
                false,
                self.active_epoch(),
                &mut self.terminal_batch,
            ) {
                Ok(outcome) => {
                    if let Some(diagnostic) = outcome.diagnostic {
                        self.set_diagnostic(diagnostic);
                    }
                }
                Err(error) => {
                    if let Some(diagnostic) = error.diagnostic {
                        self.set_diagnostic(diagnostic);
                    }
                    errors.push(error.to_string());
                    self.annotate_required_primary(&mut errors, required);
                }
            }
            if self.terminal_batch.is_some()
                && let Err(error) =
                    io.cleanup_terminal_batch_without_replay(&mut self.terminal_batch)
            {
                errors.push(error);
            }
        }
        if unvalidated != 0 {
            io.account_unvalidated_records(unvalidated);
        }
        self.take_stop_candidate_seen(io);
        match io.authorization() {
            Ok(state) => {
                let disposition = if self.epoch.rejected {
                    RemovalDisposition::Rejected
                } else {
                    RemovalDisposition::Normal
                };
                if let Err(error) = self.classify_authorization(
                    state,
                    disposition,
                    AuthorizationSource::Observation,
                ) {
                    errors.push(error);
                }
            }
            Err(error) => {
                errors.push(error);
                self.may_be_stopped |= self.has_proven_resume_debt();
            }
        }
        if let Err(error) = self.remove_and_account(io) {
            errors.push(error.to_string());
        }
        self.armed = false;
        if self.epoch.accepted && self.may_be_stopped && !self.epoch.resume_attempted {
            self.epoch.resume_attempted = true;
            if let Err(error) = io.resume() {
                errors.push(error);
            } else {
                self.epoch.resume_succeeded = true;
                self.settle_cleanup_resume_debt();
            }
        } else if !self.epoch.accepted
            && !self.epoch.rejected
            && self.may_be_stopped
            && (self.epoch.authorization_consumed
                || self.epoch.zero_candidate
                || (self.epoch.successor_installed
                    && self.epoch.successor_unresolved
                    && self.epoch.resume_succeeded))
            && !self.epoch.protective_resume_attempted
        {
            self.epoch.protective_resume_attempted = true;
            if let Err(error) = io.resume() {
                errors.push(error);
            } else {
                self.settle_cleanup_resume_debt();
            }
        }
        // The arm-failure release debt is independent of the epoch above:
        // a stop may still hold the child, so the final cleanup probes
        // liveness and resumes once. A gone child settles silently; a
        // failure is collected and the debt stays unpaid, with the
        // parent-death SIGCONT arm as the final protective resume.
        if self.release_owed {
            match io.original_exited() {
                Ok(true) => {
                    self.release_owed = false;
                    self.release_failures = 0;
                }
                _ => match io.resume() {
                    Ok(()) => {
                        self.release_owed = false;
                        self.release_failures = 0;
                    }
                    Err(error) => {
                        errors.push(error);
                    }
                },
            }
        }
        // After every resume is observed: a stopped child must never wait
        // on serialized kernel teardown (F-T4-3).
        if let Err(error) = io.detach_pause_links() {
            errors.push(error);
        }
        if self.terminal_batch.is_none()
            && io.terminal_authority_pending()
            && let Err(error) = io.cleanup_terminal_batch_without_replay(&mut self.terminal_batch)
        {
            errors.push(error);
        }
        if self.terminal_batch.is_some() || io.terminal_authority_pending() {
            errors.push("terminal discovery authority remained unresolved after cleanup".into());
            self.annotate_required_primary(&mut errors, required);
            self.cleaning = false;
            return Err(PauseError::many(errors, required, true));
        }
        let cleanup_failed = errors.len() > initiating_errors;
        self.cleaned = !cleanup_failed;
        self.cleaning = false;
        if errors.is_empty() {
            Ok(())
        } else {
            self.annotate_required_primary(&mut errors, required);
            Err(PauseError::many(
                errors,
                required,
                lifecycle || cleanup_failed,
            ))
        }
    }

    pub(super) fn settle_cleanup_resume_debt(&mut self) {
        self.may_be_stopped = false;
        self.epoch.authorization_consumed = false;
        self.epoch.zero_candidate = false;
        self.epoch.accepted = false;
        self.epoch.successor_unresolved = false;
    }
}
