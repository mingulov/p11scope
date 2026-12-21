//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! Pause diagnostics and their rendering.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PauseDiagnostic {
    ArmFailedBeforeEpoch,
    PostReleaseRevalidationIncomplete,
    PauseHelperRejected,
    DeadlineBeforeEngineApply,
    DeadlineDuringEngineApply,
    EngineIncompleteWithinDeadline,
    NestedCollectorDeadline,
    LaterPauseBoundary,
    OtherAutoNonconfirmed,
}

impl PauseDiagnostic {
    pub(super) fn token(self) -> &'static str {
        match self {
            Self::ArmFailedBeforeEpoch => "arm_failed_before_epoch",
            Self::PostReleaseRevalidationIncomplete => "post_release_revalidation_incomplete",
            Self::PauseHelperRejected => "pause_helper_rejected",
            Self::DeadlineBeforeEngineApply => "deadline_before_engine_apply",
            Self::DeadlineDuringEngineApply => "deadline_during_engine_apply",
            Self::EngineIncompleteWithinDeadline => "engine_incomplete_within_deadline",
            Self::NestedCollectorDeadline => "nested_collector_deadline",
            Self::LaterPauseBoundary => "later_pause_boundary",
            Self::OtherAutoNonconfirmed => "other_auto_nonconfirmed",
        }
    }
}

pub(super) fn render_pause_diagnostic(diagnostic: PauseDiagnostic) -> String {
    format!(
        "p11scope: pause: partial [pause_diag={}]",
        diagnostic.token()
    )
}

pub(super) fn render_pause_incomplete_retirement(consecutive: u64) -> String {
    format!(
        "p11scope: pause: partial [pause_diag={}] (retired after {consecutive} consecutive incomplete cycles)",
        PauseDiagnostic::EngineIncompleteWithinDeadline.token()
    )
}

pub(super) fn diagnostic_for_message(message: &str) -> Option<PauseDiagnostic> {
    match message {
        MSG_ARM_FAILED => Some(PauseDiagnostic::ArmFailedBeforeEpoch),
        MSG_POST_RELEASE_REVALIDATION_INCOMPLETE => {
            Some(PauseDiagnostic::PostReleaseRevalidationIncomplete)
        }
        MSG_PAUSE_HELPER_REJECTED => Some(PauseDiagnostic::PauseHelperRejected),
        MSG_NESTED_DEADLINE_BEFORE | MSG_NESTED_DEADLINE_AFTER => {
            Some(PauseDiagnostic::NestedCollectorDeadline)
        }
        _ if message == MSG_DEADLINE_BEFORE_DEQUEUE
            || message == MSG_DEADLINE_AFTER_DEQUEUE
            || message == MSG_PAUSE_CONFIRMATION_DEADLINE
            || message == MSG_PAUSE_RESUME_DEADLINE
            || message == MSG_PAUSE_CAUSAL_DEADLINE
            || message == MSG_COALESCED_RECORD_DEADLINE =>
        {
            Some(PauseDiagnostic::LaterPauseBoundary)
        }
        _ => None,
    }
}

pub(super) fn classify_apply_diagnostic(
    before_ns: Option<u64>,
    after_ns: Option<u64>,
    deadline: Option<u64>,
    required_complete: bool,
    nested_deadline: bool,
) -> Option<PauseDiagnostic> {
    if nested_deadline {
        return Some(PauseDiagnostic::NestedCollectorDeadline);
    }
    let deadline = deadline?;
    if before_ns.is_some_and(|before| before > deadline) {
        return Some(PauseDiagnostic::DeadlineBeforeEngineApply);
    }
    if before_ns.is_some_and(|before| before <= deadline)
        && after_ns.is_some_and(|after| after > deadline)
    {
        return Some(PauseDiagnostic::DeadlineDuringEngineApply);
    }
    if !required_complete && after_ns.is_some_and(|after| after <= deadline) {
        return Some(PauseDiagnostic::EngineIncompleteWithinDeadline);
    }
    None
}

#[derive(Debug)]
pub(crate) struct PauseBatchError {
    pub(super) message: String,
    pub(super) diagnostic: Option<PauseDiagnostic>,
}

impl PauseBatchError {
    pub(super) fn new(message: impl Into<String>, diagnostic: Option<PauseDiagnostic>) -> Self {
        Self {
            message: message.into(),
            diagnostic,
        }
    }
}

impl std::fmt::Display for PauseBatchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.message.fmt(formatter)
    }
}

impl std::error::Error for PauseBatchError {}
