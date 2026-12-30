//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: failed cycles and terminal cleanup.

use super::*;

impl PauseCoordinator {
    pub(super) fn fail_cycle(
        &mut self,
        io: &mut impl PauseIo,
        cause: PauseDiagnostic,
        message: impl Into<String>,
        lifecycle: bool,
    ) -> Result<(), PauseError> {
        self.fail_cycle_inner(io, cause, message, lifecycle, false)
    }

    /// Fails the cycle because of the key itself: it is missing, unreadable,
    /// could not be deleted, or was won when nothing could win it. A required
    /// pause ends the capture. Under `auto` the child is resumed, the cycle
    /// counts as partial and the capture goes on without the pause.
    pub(super) fn fail_key(
        &mut self,
        io: &mut impl PauseIo,
        cause: PauseDiagnostic,
        message: impl Into<String>,
    ) -> Result<(), PauseError> {
        let auto = self.policy == PausePolicy::Auto;
        if auto {
            self.begin_attempt();
        }
        self.fail_cycle(io, cause, message, !auto)
    }

    pub(super) fn fail_cycle_inner(
        &mut self,
        io: &mut impl PauseIo,
        cause: PauseDiagnostic,
        message: impl Into<String>,
        lifecycle: bool,
        engine_incomplete: bool,
    ) -> Result<(), PauseError> {
        self.void_hold();
        // An armed epoch that fails is one attempt, opened before the cleanup:
        // whatever that cleanup finds belongs to it and is not counted again.
        if self.armed {
            self.begin_attempt();
        }
        let message = message.into();
        // First cause wins: a diagnostic an earlier apply recorded for this
        // attempt keeps its name; the failing site names every other way.
        self.set_diagnostic(cause);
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
                    if matches!(error, TimedDequeueError::Deadline(_)) {
                        self.set_diagnostic(PauseDiagnostic::LaterPauseBoundary);
                    }
                    errors.push(error.message());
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
        let before = errors.len();
        self.withdraw_and_release(io, &mut errors);
        if errors.len() > before {
            return self.terminal_cleanup_with_errors(io, errors);
        }
        self.rearming_enabled = false;
        self.epoch = PauseEpoch::default();
        self.active_deadline = None;
        self.failure_deadline = None;
        self.failure_items = 0;
        self.rearming_enabled = rearm_after_incomplete;
        if rearm_after_incomplete {
            self.consecutive_engine_incomplete =
                self.consecutive_engine_incomplete.saturating_add(1);
        }
        let result = self.finish_nonconfirmed(cause, message);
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

    pub(super) fn finish_nonconfirmed(
        &mut self,
        cause: PauseDiagnostic,
        message: String,
    ) -> Result<(), PauseError> {
        // First cause wins, as in `fail_cycle_inner`.
        self.set_diagnostic(cause);
        match self.policy {
            PausePolicy::Auto => {
                self.counters.partial = self.counters.partial.saturating_add(1);
                self.attempt_open = false;
                let _ = self.emit_partial_diagnostic(cause);
                debug_assert!(self.counters.valid());
                Ok(())
            }
            PausePolicy::Always => {
                let diagnostic = self.pending_diagnostic.unwrap_or(cause);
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
        let result = self.leave(io, result);
        if self.attempt_open && !owner_was_open {
            self.unserviced_stop_pending = true;
        }
        result?;
        if self.attempt_open && self.unserviced_stop_pending {
            self.unserviced_stop_pending = false;
            return self.finish_nonconfirmed(
                PauseDiagnostic::other(PauseOtherReason::UnservicedStopAtCleanup),
                MSG_UNSERVICED_AT_CLEANUP.into(),
            );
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
                    if matches!(error, TimedDequeueError::Deadline(_)) {
                        self.set_diagnostic(PauseDiagnostic::LaterPauseBoundary);
                    }
                    errors.push(error.message());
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
        self.withdraw_and_release(io, &mut errors);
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
        // A key or a stop that is still owed keeps the next cleanup working.
        self.cleaned = !cleanup_failed && !self.disarm_owed && !self.release_owed;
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
}
