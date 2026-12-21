//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/records/skip.rs

use super::*;

/// Convert an untyped internal discovery loss into the finite public
/// capture record. Port of `render::capture_skipped_out`: same
/// `kinds::function_id` verdict, same arms, same outputs.
pub(crate) fn project_skip(s: &Skipped) -> SkippedOut {
    let is_function_subject = crate::kinds::function_id(&s.subject).is_some();
    SkipKind::classify(&s.subject, &s.reason, is_function_subject)
        .render(&s.subject, is_function_subject)
}

// ---------------------------------------------------------------------------
// Owned-handoff vocabulary (ports of private `run.rs` consts).
//
// The handoff seals file these twelve reasons directly into
// `evidence.skipped[]` (schema v3 closed enum); they never flow through
// `capture_skipped_out`, so they form their own typed family instead of
// projection arms. The old consts are private: the texts are pinned by
// the two-way schema test (a typo fails both directions) and the old
// `owned_handoff_gap_reasons_are_schema_reasons` oracle.
// ---------------------------------------------------------------------------

/// Port of the private `HANDOFF_REASON_STEP_PROFILE` in `run.rs`.
pub(crate) const HANDOFF_REASON_STEP_PROFILE: &str = "the owned startup step failed before the capture loop; the report holds what was captured up to the failure";
/// Port of the private `HANDOFF_REASON_STEP_TRACE` in `run.rs`.
pub(crate) const HANDOFF_REASON_STEP_TRACE: &str = "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure";
/// Port of the private `HANDOFF_REASON_IDENTITY` in `run.rs`.
pub(crate) const HANDOFF_REASON_IDENTITY: &str =
    "the terminal identity recheck failed; provider sameness is unproven";
/// Port of the private `HANDOFF_REASON_TAIL_RETIRE` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_RETIRE: &str =
    "the reaped child's tail could not be retired; its events may be missing or double-counted";
/// Port of the private `HANDOFF_REASON_TAIL_CANCELLED` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_CANCELLED: &str =
    "the reaped child's tail drain was cancelled; its events are unproven";
/// Port of the private `HANDOFF_REASON_TAIL_DEADLINE` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_DEADLINE: &str =
    "the reaped child's tail drain reached its deadline; its events are unproven";
/// Port of the private `HANDOFF_REASON_TAIL_DRAIN` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_DRAIN: &str =
    "the reaped child's tail drain failed; its events are unproven";
/// Port of the private `HANDOFF_REASON_EVENTS_DRAIN` in `run.rs`.
pub(crate) const HANDOFF_REASON_EVENTS_DRAIN: &str =
    "the terminal event drain failed; calls past the failure are unproven";
/// Port of the private `HANDOFF_REASON_EVENTS_OPEN` in `run.rs`.
pub(crate) const HANDOFF_REASON_EVENTS_OPEN: &str =
    "the EVENTS reader could not be opened; calls are unproven";
/// Port of the private `HANDOFF_REASON_COUNTER` in `run.rs`.
pub(crate) const HANDOFF_REASON_COUNTER: &str =
    "the terminal counter read failed; counts are unproven";
/// Port of the private `HANDOFF_REASON_RING_LOSS` in `run.rs`.
pub(crate) const HANDOFF_REASON_RING_LOSS: &str =
    "the ring-loss line could not be emitted; loss is unproven";
/// Port of the private `HANDOFF_REASON_KERNEL` in `run.rs`.
pub(crate) const HANDOFF_REASON_KERNEL: &str =
    "the terminal kernel evidence read failed; loss is unproven";
/// Port of the private `HANDOFF_GAP_PROVIDER_IDENTITY` in `run.rs`.
pub(crate) const HANDOFF_GAP_PROVIDER_IDENTITY: &str = "provider identity";
/// Port of the private `HANDOFF_GAP_ORIGINAL_ROOT_TAIL` in `run.rs`.
pub(crate) const HANDOFF_GAP_ORIGINAL_ROOT_TAIL: &str = "original root tail";
/// Port of the private `HANDOFF_GAP_EVENTS_DRAIN` in `run.rs`.
pub(crate) const HANDOFF_GAP_EVENTS_DRAIN: &str = "events drain";
/// Port of the private `HANDOFF_GAP_COUNTER_COLLECTION` in `run.rs`.
pub(crate) const HANDOFF_GAP_COUNTER_COLLECTION: &str = "counter collection";
/// Port of the private `HANDOFF_GAP_RING_LOSS` in `run.rs`.
pub(crate) const HANDOFF_GAP_RING_LOSS: &str = "ring loss report";
/// Port of the private `HANDOFF_GAP_KERNEL_EVIDENCE` in `run.rs`.
pub(crate) const HANDOFF_GAP_KERNEL_EVIDENCE: &str = "kernel evidence";
/// Port of the private `HANDOFF_STEP_PAUSE_ARM` in `run.rs`.
pub(crate) const HANDOFF_STEP_PAUSE_ARM: &str = "pause arm";
/// Port of the private `HANDOFF_STEP_EXEC` in `run.rs`.
pub(crate) const HANDOFF_STEP_EXEC: &str = "exec handoff";
/// Port of the private `HANDOFF_STEP_POST_RELEASE` in `run.rs`.
pub(crate) const HANDOFF_STEP_POST_RELEASE: &str = "post-release pause revalidation";

/// Which owned startup step a step-failure gap names. The failed step
/// rides in `name`; the reason says report or trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandoffStep {
    PauseArm,
    Exec,
    PostRelease,
}

impl HandoffStep {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::PauseArm => HANDOFF_STEP_PAUSE_ARM,
            Self::Exec => HANDOFF_STEP_EXEC,
            Self::PostRelease => HANDOFF_STEP_POST_RELEASE,
        }
    }

    pub(crate) fn all() -> &'static [Self] {
        &[Self::PauseArm, Self::Exec, Self::PostRelease]
    }
}

/// One owned-handoff skip: the twelve finite reasons the handoff seals
/// file in `evidence.skipped[]`, in producer order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandoffKind {
    StepProfile,
    StepTrace,
    Identity,
    TailRetire,
    TailCancelled,
    TailDeadline,
    TailDrain,
    EventsDrain,
    EventsOpen,
    Counter,
    RingLoss,
    Kernel,
}

impl HandoffKind {
    /// Every handoff kind, for the catalogue and the closed-vocabulary
    /// tests.
    pub(crate) fn all() -> &'static [Self] {
        use HandoffKind as K;
        &[
            K::StepProfile,
            K::StepTrace,
            K::Identity,
            K::TailRetire,
            K::TailCancelled,
            K::TailDeadline,
            K::TailDrain,
            K::EventsDrain,
            K::EventsOpen,
            K::Counter,
            K::RingLoss,
            K::Kernel,
        ]
    }

    /// The filed reason. Same text as the old seal.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::StepProfile => HANDOFF_REASON_STEP_PROFILE,
            Self::StepTrace => HANDOFF_REASON_STEP_TRACE,
            Self::Identity => HANDOFF_REASON_IDENTITY,
            Self::TailRetire => HANDOFF_REASON_TAIL_RETIRE,
            Self::TailCancelled => HANDOFF_REASON_TAIL_CANCELLED,
            Self::TailDeadline => HANDOFF_REASON_TAIL_DEADLINE,
            Self::TailDrain => HANDOFF_REASON_TAIL_DRAIN,
            Self::EventsDrain => HANDOFF_REASON_EVENTS_DRAIN,
            Self::EventsOpen => HANDOFF_REASON_EVENTS_OPEN,
            Self::Counter => HANDOFF_REASON_COUNTER,
            Self::RingLoss => HANDOFF_REASON_RING_LOSS,
            Self::Kernel => HANDOFF_REASON_KERNEL,
        }
    }

    /// The filed subject. `None` for the two step reasons, which file
    /// under the failed step's own name.
    pub(crate) const fn fixed_subject(self) -> Option<&'static str> {
        match self {
            Self::StepProfile | Self::StepTrace => None,
            Self::Identity => Some(HANDOFF_GAP_PROVIDER_IDENTITY),
            Self::TailRetire | Self::TailCancelled | Self::TailDeadline | Self::TailDrain => {
                Some(HANDOFF_GAP_ORIGINAL_ROOT_TAIL)
            }
            Self::EventsDrain | Self::EventsOpen => Some(HANDOFF_GAP_EVENTS_DRAIN),
            Self::Counter => Some(HANDOFF_GAP_COUNTER_COLLECTION),
            Self::RingLoss => Some(HANDOFF_GAP_RING_LOSS),
            Self::Kernel => Some(HANDOFF_GAP_KERNEL_EVIDENCE),
        }
    }
}
