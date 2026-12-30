//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs
//!
//! Pause diagnostics and their rendering.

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
    OtherAutoNonconfirmed(PauseOtherReason),
}

/// Why an `auto` cycle never confirmed, named by the failing call site:
/// the partial line prints the reason beside the family token, so the
/// cause reaches the user instead of a bare "other". Every
/// `fail_cycle` / `fail_key` / `finish_nonconfirmed` caller passes one;
/// lifecycle failures pass theirs too, for the double fault in which a
/// refused hand-back emits them. Variants follow the cycle's stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PauseOtherReason {
    RingLossInEpoch,
    RingLossUnreadable,
    RequestWithoutRecord,
    MalformedRecord,
    UnaccountedRecord,
    UnexpectedDrainRecord,
    ZeroCandidateAuthorizationLost,
    UnknownCoalescedStatus,
    DeadlineOverflow,
    RecordClockInvalid,
    CoalescedWithoutWinner,
    WinnerCoalescedStatus,
    WinnerUnknownHelper,
    TaskSetChanged,
    TaskSampleUnreadable,
    StoppedSnapshotsTooClose,
    ProtectedMarkerObserved,
    UnownedApplyFailed,
    FrozenApplyFailed,
    FrozenAttachmentsIncomplete,
    QueueNotEmptyBeforeResume,
    ResumeUnobserved,
    PostReleaseRevalidationError,
    HandBackRefused,
    UnservicedStopAtCleanup,
    EpochAuthorizationLost,
    RequestedWithoutEpoch,
    RequestAuthorizationChanged,
    SuccessorConsumedEarly,
    KeyRemovalFailed,
    SuccessorArmFailed,
    SuccessorArmUnknown,
    AuthorizationUnreadable,
    RestingStateUnreached,
    DequeueFailed,
    IoFailed,
    Cancelled,
    ResumeFailed,
    ReleaseFailedRepeatedly,
}

impl PauseOtherReason {
    pub(super) fn token(self) -> &'static str {
        match self {
            Self::RingLossInEpoch => "ring_loss_in_epoch",
            Self::RingLossUnreadable => "ring_loss_unreadable",
            Self::RequestWithoutRecord => "request_without_record",
            Self::MalformedRecord => "malformed_record",
            Self::UnaccountedRecord => "unaccounted_record",
            Self::UnexpectedDrainRecord => "unexpected_drain_record",
            Self::ZeroCandidateAuthorizationLost => "zero_candidate_authorization_lost",
            Self::UnknownCoalescedStatus => "unknown_coalesced_status",
            Self::DeadlineOverflow => "deadline_overflow",
            Self::RecordClockInvalid => "record_clock_invalid",
            Self::CoalescedWithoutWinner => "coalesced_without_winner",
            Self::WinnerCoalescedStatus => "winner_coalesced_status",
            Self::WinnerUnknownHelper => "winner_unknown_helper",
            Self::TaskSetChanged => "task_set_changed",
            Self::TaskSampleUnreadable => "task_sample_unreadable",
            Self::StoppedSnapshotsTooClose => "stopped_snapshots_too_close",
            Self::ProtectedMarkerObserved => "protected_marker_observed",
            Self::UnownedApplyFailed => "unowned_apply_failed",
            Self::FrozenApplyFailed => "frozen_apply_failed",
            Self::FrozenAttachmentsIncomplete => "frozen_attachments_incomplete",
            Self::QueueNotEmptyBeforeResume => "queue_not_empty_before_resume",
            Self::ResumeUnobserved => "resume_unobserved",
            Self::PostReleaseRevalidationError => "post_release_revalidation_error",
            Self::HandBackRefused => "hand_back_refused",
            Self::UnservicedStopAtCleanup => "unserviced_stop_at_cleanup",
            Self::EpochAuthorizationLost => "epoch_authorization_lost",
            Self::RequestedWithoutEpoch => "requested_without_epoch",
            Self::RequestAuthorizationChanged => "request_authorization_changed",
            Self::SuccessorConsumedEarly => "successor_consumed_early",
            Self::KeyRemovalFailed => "key_removal_failed",
            Self::SuccessorArmFailed => "successor_arm_failed",
            Self::SuccessorArmUnknown => "successor_arm_unknown",
            Self::AuthorizationUnreadable => "authorization_unreadable",
            Self::RestingStateUnreached => "resting_state_unreached",
            Self::DequeueFailed => "dequeue_failed",
            Self::IoFailed => "io_failed",
            Self::Cancelled => "cancelled",
            Self::ResumeFailed => "resume_failed",
            Self::ReleaseFailedRepeatedly => "release_failed_repeatedly",
        }
    }
}

impl PauseDiagnostic {
    pub(super) fn other(reason: PauseOtherReason) -> Self {
        Self::OtherAutoNonconfirmed(reason)
    }

    pub(super) fn token(self) -> String {
        match self {
            Self::ArmFailedBeforeEpoch => "arm_failed_before_epoch".into(),
            Self::PostReleaseRevalidationIncomplete => {
                "post_release_revalidation_incomplete".into()
            }
            Self::PauseHelperRejected => "pause_helper_rejected".into(),
            Self::DeadlineBeforeEngineApply => "deadline_before_engine_apply".into(),
            Self::DeadlineDuringEngineApply => "deadline_during_engine_apply".into(),
            Self::EngineIncompleteWithinDeadline => "engine_incomplete_within_deadline".into(),
            Self::NestedCollectorDeadline => "nested_collector_deadline".into(),
            Self::LaterPauseBoundary => "later_pause_boundary".into(),
            Self::OtherAutoNonconfirmed(reason) => {
                format!("other_auto_nonconfirmed:{}", reason.token())
            }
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
