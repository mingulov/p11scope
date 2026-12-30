//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Pause status, refusals, counters, errors and epoch state.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PauseStatus {
    None,
    Sigstop,
    Partial,
}

/// Why a failed pause cycle did not hold, recorded by
/// `note_failed_cycle` for the sealed report. Mirrors the `always`
/// failure texts: a signalled run was interrupted, only an unsignalled
/// one refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PauseRefusal {
    Interrupted,
    Refused,
}

impl PauseRefusal {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Interrupted => "interrupted",
            Self::Refused => "refused",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PauseCounters {
    pub(crate) attempts: u64,
    pub(crate) confirmed: u64,
    pub(crate) partial: u64,
    /// `--pause always` degrades that collected unpaused instead of
    /// aborting (never-stop F-16). Each counts as partial for the
    /// status and the `PARTIAL` verdict.
    pub(crate) unavailable: u64,
}

impl PauseCounters {
    #[cfg(test)]
    pub(super) fn confirmed(attempts: u64) -> Self {
        Self {
            attempts,
            confirmed: attempts,
            partial: 0,
            unavailable: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn partial(attempts: u64) -> Self {
        Self {
            attempts,
            confirmed: 0,
            partial: attempts,
            unavailable: 0,
        }
    }

    pub(crate) fn status(self) -> PauseStatus {
        match (self.attempts, self.partial, self.unavailable) {
            (0, _, _) => PauseStatus::None,
            (_, 0, 0) => PauseStatus::Sigstop,
            _ => PauseStatus::Partial,
        }
    }

    pub(super) fn valid(self) -> bool {
        self.confirmed
            .saturating_add(self.partial)
            .saturating_add(self.unavailable)
            == self.attempts
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArmResult {
    Disabled,
    Armed,
}

#[derive(Debug)]
pub(crate) struct PauseError {
    pub(super) messages: Vec<String>,
    pub(super) required: bool,
    pub(super) lifecycle: bool,
}

impl PauseError {
    pub(super) fn one(message: impl Into<String>, required: bool, lifecycle: bool) -> Self {
        Self {
            messages: vec![message.into()],
            required,
            lifecycle,
        }
    }

    pub(super) fn many(messages: Vec<String>, required: bool, lifecycle: bool) -> Self {
        Self {
            messages,
            required,
            lifecycle,
        }
    }

    pub(crate) fn required(&self) -> bool {
        self.required
    }

    pub(crate) fn lifecycle(&self) -> bool {
        self.lifecycle
    }
}

impl std::fmt::Display for PauseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.messages.join("; "))
    }
}

impl std::error::Error for PauseError {}

/// One task's `/proc` state letter and kernel start time (boot-relative
/// clock ticks), taken from a single read of its `stat` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TaskSample {
    pub(crate) state: u8,
    pub(crate) start: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PauseBatchOutcome {
    pub(crate) required_complete: bool,
    pub(super) diagnostic: Option<PauseDiagnostic>,
}

#[allow(clippy::large_enum_variant)] // The frozen 920-byte item stays allocation-free in transfer.
pub(crate) enum PauseRevalidationOutcome {
    Complete(PauseBatchOutcome),
    Deferred(TimedItem),
}

#[derive(Debug, Default)]
pub(super) struct PauseEpoch {
    pub(super) authorization_consumed: bool,
    pub(super) zero_candidate: bool,
    pub(super) accepted: bool,
    pub(super) rejected: bool,
    pub(super) resume_succeeded: bool,
    pub(super) successor_installed: bool,
    pub(super) successor_unresolved: bool,
    /// The child was sampled fully stopped in this cycle and not resumed
    /// since.
    pub(super) held: bool,
    /// A hook may have stopped the child without a trace: the key was
    /// removed, or lost, while a hook could still win it. The child is
    /// resumed on this alone; it is never reported as a stop.
    pub(super) stop_doubt: bool,
}

#[derive(Clone, Copy)]
pub(super) enum AuthorizationSource {
    Observation,
    Removal,
}

/// Gap-free hold of the owned child across the first pause epoch
/// (R2-D1-6 proof source (i)): the pause-proven segment of the from-start
/// hold the pre-arm exactness builder checks. A held child can neither map
/// nor call. The segment alone does not prove the window: the child may
/// run its command before the first *verified* pause stop, so the
/// builder additionally requires every declared first-stamp to precede the
/// barrier release — pre-release windows are barrier-covered exactly, and
/// post-release stamps withhold the proof. The owned `run` path composes
/// the claim start (its pre-spawn scope start, bridged by spawn order and
/// the pre-exec barrier) and the release bound with this segment; the
/// builder emits the proof only when the composed interval covers a
/// pre-release window, and assembly still exact-matches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PauseGateHold {
    /// Lower bound on the arm that opened the hold: the first arm's
    /// `armed_at_ns`, installed before the barrier release. `None` when the
    /// arm clock read failed: unboundable, never exact.
    pub(crate) start_ns: Option<u64>,
    /// Last instant the child was proven stopped before the first resume:
    /// the latest stopped-sample clock of the first completed pause cycle,
    /// sampled after the cycle's attach batch. `None` until the first
    /// resume freezes a hold (an armed-but-never-stopped child ran free).
    pub(crate) end_ns: Option<u64>,
    /// The first epoch stayed gap-free. Anything unproven before the
    /// first resume voids it, sticky: a failed cycle, a rejected or
    /// refuted stop, a revalidation failure, a missing clock. The freeze at
    /// the first completing resume is immutable: a re-arm starts a new
    /// interval (the child ran between), and a later gap is after the
    /// proven end, so neither moves nor voids the frozen hold.
    pub(crate) continuous: bool,
}

/// Why the child could not be observed running on after its resume.
/// Typed so the partial names its cause without matching message text.
pub(super) enum ResumeFault {
    /// The key: see `fail_key`.
    Key(ResumeKeyFault),
    Other(ResumeWaitFault),
}

/// A resume-observation failure the key itself caused.
pub(super) enum ResumeKeyFault {
    RestingStateUnreached,
    AuthorizationIo(String),
}

impl ResumeKeyFault {
    pub(super) fn cause(&self) -> PauseDiagnostic {
        match self {
            Self::RestingStateUnreached => {
                PauseDiagnostic::other(PauseOtherReason::RestingStateUnreached)
            }
            Self::AuthorizationIo(_) => {
                PauseDiagnostic::other(PauseOtherReason::AuthorizationUnreadable)
            }
        }
    }

    pub(super) fn message(self) -> String {
        match self {
            Self::RestingStateUnreached => {
                "pause authorization did not reach the expected resting state".into()
            }
            Self::AuthorizationIo(error) => error,
        }
    }
}

/// A resume-observation failure outside the key.
pub(super) enum ResumeWaitFault {
    GenerationChanged,
    Deadline,
    Io(String),
}

impl ResumeWaitFault {
    pub(super) fn cause(&self) -> PauseDiagnostic {
        match self {
            Self::GenerationChanged | Self::Io(_) => {
                PauseDiagnostic::other(PauseOtherReason::ResumeUnobserved)
            }
            Self::Deadline => PauseDiagnostic::LaterPauseBoundary,
        }
    }

    pub(super) fn message(self) -> String {
        match self {
            Self::GenerationChanged => "owned child generation changed after resume".into(),
            Self::Deadline => MSG_PAUSE_RESUME_DEADLINE.into(),
            Self::Io(error) => error,
        }
    }
}

/// Why it is not known whether a hook used a key that is gone now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopDoubt {
    StopSeen,
    /// Also a child that may be traced: its tracer can hide a stop.
    ChildUnread,
    HooksRunning,
    RemovalFailed,
    KeyUnknown,
    ArmUnknown,
}

impl StopDoubt {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::StopSeen => crate::report_reasons::PAUSE_STOP_DOUBT_SEEN_REASON,
            Self::ChildUnread => crate::report_reasons::PAUSE_STOP_DOUBT_UNREAD_REASON,
            Self::HooksRunning => crate::report_reasons::PAUSE_STOP_DOUBT_HOOKS_REASON,
            Self::RemovalFailed => crate::report_reasons::PAUSE_STOP_DOUBT_REMOVAL_REASON,
            Self::KeyUnknown => crate::report_reasons::PAUSE_STOP_DOUBT_KEY_REASON,
            Self::ArmUnknown => crate::report_reasons::PAUSE_STOP_DOUBT_ARM_REASON,
        }
    }
}
