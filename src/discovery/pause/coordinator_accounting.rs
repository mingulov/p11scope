//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! Pause coordinator: counters, diagnostics and authorization state.

use super::*;

impl PauseCoordinator {
    pub(super) fn failure_bound(&mut self, io: &mut impl PauseIo, errors: &mut Vec<String>) -> u64 {
        let existing = match (self.active_deadline, self.failure_deadline) {
            (Some(active), Some(failure)) => Some(active.min(failure)),
            (Some(active), None) | (None, Some(active)) => Some(active),
            (None, None) => None,
        };
        if let Some(deadline) = existing {
            let deadline = clamp_deadline(&mut self.failure_deadline, deadline);
            clamp_deadline(&mut self.active_deadline, deadline);
            return deadline;
        }
        let now = match io.now_ns() {
            Ok(now) => now,
            Err(error) => {
                errors.push(error);
                u64::MAX.saturating_sub(CYCLE_NS)
            }
        };
        let deadline = now.saturating_add(CYCLE_NS);
        clamp_deadline(&mut self.failure_deadline, deadline)
    }

    pub(crate) fn counters(&self) -> PauseCounters {
        self.counters
    }

    /// Why the pause did not hold, when a failed cycle recorded one.
    /// `None` unless a lifecycle failure ended the run.
    pub(crate) fn refusal(&self) -> Option<PauseRefusal> {
        self.refused
    }

    /// Engine-incomplete cap retirements this run. Each is one counted
    /// partial (already in `counters`); the count is a subset
    /// annotation, not a lattice member. Rendered in JSON as
    /// `evidence.pause_engine_incomplete_retirements`.
    pub(crate) fn engine_incomplete_retirements(&self) -> u64 {
        self.engine_incomplete_retirements
    }

    /// Records one `--pause always` degrade that collected unpaused
    /// instead of aborting (never-stop). The attempt was already counted
    /// by `begin_attempt`; this moves it to `unavailable` (partial).
    pub(crate) fn note_unavailable(&mut self) {
        self.counters.unavailable = self.counters.unavailable.saturating_add(1);
        debug_assert!(
            self.counters.valid(),
            "unavailable must stay within attempts: {:?}",
            self.counters
        );
    }

    /// A lifecycle failure that ends the run (`--pause always` refusal, or
    /// any fatal cycle not handed back) closes its open attempt as one
    /// partial, so the sealed report never reads a refused cycle as a
    /// confirmed `sigstop` and the counters still add up. It also records
    /// why the pause did not hold — a stop was pending (`cancelled`) or
    /// the protection could not be completed — even when no attempt is
    /// open, so a failure after an earlier confirm still names itself.
    /// The first record wins; repeats never rewrite it.
    pub(crate) fn note_failed_cycle(&mut self, cancelled: bool) {
        if self.attempt_open {
            self.attempt_open = false;
            self.counters.partial = self.counters.partial.saturating_add(1);
        }
        if self.refused.is_none() {
            self.refused = Some(if cancelled {
                PauseRefusal::Interrupted
            } else {
                PauseRefusal::Refused
            });
        }
        debug_assert!(self.counters.valid());
    }

    /// Closes the attempt a cancelled cycle left behind as one counted
    /// partial under `auto` and returns `true`: the run then ends by signal
    /// with a report, so the lattice must stay valid (an unclosed attempt
    /// would render `sigstop` with no confirmed stop, and a stop cancelled
    /// before its attempt opened would vanish a consumed stop). Any other
    /// policy returns `false` and changes nothing: a required (`always`)
    /// pause keeps refusing, so the caller must propagate the failure.
    /// Only the run loop's cancelled conversion calls this; every other
    /// lifecycle failure propagates: the failed loop still seals its
    /// report with an Error end and the error stays outer.
    #[must_use]
    pub(crate) fn note_cancelled_cycle(&mut self) -> bool {
        if self.policy != PausePolicy::Auto {
            return false;
        }
        self.begin_attempt();
        self.attempt_open = false;
        self.counters.partial = self.counters.partial.saturating_add(1);
        debug_assert!(self.counters.valid());
        true
    }

    /// Records a stopped-sample instant toward the first hold: the child
    /// was proven stopped at `now`. Frozen holds never move.
    pub(super) fn note_hold_sample(&mut self, now: u64) {
        if !self.hold_frozen {
            let end = self.hold_end_ns.get_or_insert(now);
            *end = (*end).max(now);
        }
    }

    /// Voids the from-start claim after anything unproven. Sticky until
    /// the freeze; frozen holds are immutable (a later gap lands after
    /// the proven end, so it ends nothing).
    pub(super) fn void_hold(&mut self) {
        if !self.hold_frozen {
            self.hold_void = true;
        }
    }

    /// The first-hold proof for pre-arm exactness, once the coordinator
    /// armed: `None` while no arm proved a hold (a passive capture, a
    /// failed or disabled arm, or a missing arm clock). The end bound
    /// publishes only after the first resume freezes it, so a cycle that
    /// never completes can never lend a partial end to a proof. A
    /// returned hold carries its own gap flag; the builder trusts only a
    /// continuous one.
    pub(crate) fn pause_hold(&self) -> Option<PauseGateHold> {
        let start = self.hold_start_ns?;
        let end = self.hold_end_ns.filter(|_| self.hold_frozen);
        let sane = end.is_none_or(|end| start <= end);
        Some(PauseGateHold {
            start_ns: Some(start),
            end_ns: end,
            continuous: !self.hold_void && sane,
        })
    }

    #[allow(dead_code)] // Introspection accessor; exercised only by the pause tests.
    pub(crate) fn status(&self) -> PauseStatus {
        self.counters.status()
    }

    #[allow(dead_code)] // Introspection accessor; exercised only by the pause tests.
    pub(crate) fn is_armed(&self) -> bool {
        self.armed
    }

    #[allow(dead_code)] // Introspection accessor; exercised only by the pause tests.
    pub(crate) fn rearming_enabled(&self) -> bool {
        self.rearming_enabled
    }

    #[allow(dead_code)] // Introspection accessor; exercised only by the pause tests.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn begin_attempt(&mut self) {
        if !self.attempt_open {
            self.pending_diagnostic = None;
            self.diagnostic_annotated = false;
            self.counters.attempts = self.counters.attempts.saturating_add(1);
            self.attempt_open = true;
        }
    }

    pub(super) fn set_diagnostic(&mut self, diagnostic: PauseDiagnostic) {
        self.pending_diagnostic.get_or_insert(diagnostic);
    }

    pub(super) fn set_message_diagnostic(&mut self, message: &str) {
        if let Some(diagnostic) = diagnostic_for_message(message) {
            self.set_diagnostic(diagnostic);
        }
    }

    pub(super) fn emit_partial_diagnostic(&mut self) -> String {
        let diagnostic = self
            .pending_diagnostic
            .take()
            .unwrap_or(PauseDiagnostic::OtherAutoNonconfirmed);
        let count = self.diagnostic_emit_counts.entry(diagnostic).or_insert(0);
        *count = count.saturating_add(1);
        let line = render_pause_diagnostic(diagnostic);
        if *count == 1 {
            eprintln!("{line}");
        }
        line
    }

    pub(super) fn annotate_primary(message: String, diagnostic: PauseDiagnostic) -> String {
        let message = message.replace("pause_diag=", "pause_diag_escaped=");
        format!("{message} [pause_diag={}]", diagnostic.token())
    }

    pub(super) fn annotate_required_primary(&mut self, errors: &mut [String], required: bool) {
        if required
            && let Some(primary) = errors.first_mut()
            && !self.diagnostic_annotated
        {
            let diagnostic = self
                .pending_diagnostic
                .unwrap_or(PauseDiagnostic::OtherAutoNonconfirmed);
            *primary = Self::annotate_primary(std::mem::take(primary), diagnostic);
            self.diagnostic_annotated = true;
        }
    }

    pub(super) fn active_epoch(&self) -> bool {
        self.policy != PausePolicy::Never && (self.armed || self.has_proven_resume_debt())
    }

    pub(super) fn classify_authorization(
        &mut self,
        io: &mut impl PauseIo,
        state: Authorization,
        source: AuthorizationSource,
    ) -> Result<(), String> {
        let successor = self.epoch.successor_installed && self.epoch.successor_unresolved;
        match state {
            Authorization::WonByHook if self.epoch.rejected => {
                self.epoch.authorization_consumed = false;
                self.may_be_stopped = successor;
            }
            Authorization::WonByHook => {
                self.may_be_stopped = true;
                self.epoch.authorization_consumed = true;
                self.epoch.successor_unresolved |= self.epoch.successor_installed;
                self.begin_attempt();
            }
            Authorization::Armed => {
                if self.epoch.zero_candidate
                    && !self.epoch.authorization_consumed
                    && !self.epoch.accepted
                {
                    self.epoch.zero_candidate = false;
                }
                let prior_authorization_debt = self.has_proven_authorization_debt();
                if prior_authorization_debt && !successor {
                    return Err("ARMED authorization followed consumed pause debt".into());
                }
                if matches!(source, AuthorizationSource::Removal) && successor {
                    self.epoch.successor_unresolved = false;
                }
                self.may_be_stopped = if matches!(source, AuthorizationSource::Removal) {
                    prior_authorization_debt
                } else {
                    self.has_proven_resume_debt()
                };
                if !self.may_be_stopped {
                    self.epoch.successor_unresolved = false;
                    self.epoch.authorization_consumed = false;
                }
            }
            Authorization::Absent if self.key_withdrawn => {
                self.may_be_stopped |= self.has_proven_resume_debt();
            }
            Authorization::Absent if self.has_proven_resume_debt() => {
                self.may_be_stopped = true;
                return Err("pause authorization disappeared after consumed pause debt".into());
            }
            // Nobody else deletes the key, so a hook may have won it first.
            Authorization::Absent if self.policy != PausePolicy::Never && self.armed => {
                self.doubt_stop(io, StopDoubt::KeyUnknown);
                return Err("active pause authorization was absent".into());
            }
            Authorization::Absent => {
                self.epoch.successor_unresolved = false;
                self.may_be_stopped = false;
                self.epoch.authorization_consumed = false;
            }
            Authorization::Unknown(_) => {
                self.doubt_stop(io, StopDoubt::KeyUnknown);
                if self.armed {
                    return Err("unknown pause authorization state".into());
                }
            }
        }
        Ok(())
    }

    pub(super) fn has_proven_resume_debt(&self) -> bool {
        self.has_proven_authorization_debt()
            || (self.epoch.successor_installed
                && self.epoch.successor_unresolved
                && self.epoch.resume_succeeded)
    }

    pub(super) fn has_proven_authorization_debt(&self) -> bool {
        self.epoch.authorization_consumed || self.epoch.accepted || self.epoch.zero_candidate
    }

    pub(super) fn take_stop_candidate_seen(&mut self, io: &mut impl PauseIo) {
        let seen = io.take_stop_candidate_seen();
        if self.active_epoch() {
            self.epoch.zero_candidate |= seen;
            self.may_be_stopped |= seen;
        }
    }

    pub(super) fn policy_error(
        policy: PausePolicy,
        message: impl Into<String>,
        lifecycle: bool,
    ) -> PauseError {
        PauseError::one(message, policy == PausePolicy::Always, lifecycle)
    }
}
