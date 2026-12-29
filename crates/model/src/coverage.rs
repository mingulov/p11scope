//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What one caller/module edge's usage can claim, when it claims nothing.

use std::sync::Arc;

/// Why one edge's usage is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnknownReason {
    /// No native usage producer runs: the scan lane alone.
    ScanOnly,
    /// The module's admission verdict is not `admitted`.
    NotAdmitted,
    /// A producer runs, but this edge's module endpoints are not attached
    /// for this caller.
    NotAttached,
    /// Attaching one of the module's endpoints failed.
    AttachFailed,
    /// The caller's identity cannot be bound to native evidence.
    IdentityUnavailable,
    /// A retained cgroup filter does not prove continuous caller residency.
    ScopeMembershipUnproven,
    /// A capture capacity (named resource) ran out.
    CapacityLimited(&'static str),
    /// Evidence was lost (a global health regression demoted the edge).
    /// Shared: one regression's text is not cloned per edge.
    Loss(Arc<str>),
    /// The caller retired before any coverage reached the edge.
    RetiredBeforeCoverage,
    /// A CALLER_USE row from this caller's pid was not bound to it (often
    /// a use before its admission): the pair's only row exists, so later
    /// use leaves no row and a watch could not see it (R-C51-1). Sticky.
    UseBeforeAdmission,
    /// A CALLER_USE row from this caller's pid, provably after its
    /// admission, stayed unbound because the caller exited before the
    /// row could be matched to a live incarnation and the retained
    /// identity was ambiguous: same sticky R-C51-1 downgrade as
    /// [`Self::UseBeforeAdmission`], with honest post-admission wording.
    CallerExitedBeforeMatch,
    /// A CALLER_USE row of this caller's pid on this module is read but
    /// undecided (its lifecycle and health horizons have not arrived):
    /// the edge may have been used. Transient, never staged: the
    /// presentation overlays it while the row is pending, and the staged
    /// watch resumes once the row binds elsewhere (DR-LIVE-LABEL-LAG).
    PendingFirstUse,
    /// A CALLER_USE pair insert failed (the map was full): some pair has
    /// use but no row, so absence proves nothing for every edge without
    /// positive history. Sticky for the capture; the detail names the
    /// `PairInsertFailure` evidence. Never a zero (C7 C4).
    Uncounted(Arc<str>),
}

/// One list of the reasons and their codes, so that whoever reads a saved
/// report knows exactly the codes that are written.
macro_rules! reason_codes {
    ($($reason:pat => $code:literal,)*) => {
        /// Every machine code [`UnknownReason::code`] gives.
        pub const CODES: &'static [&'static str] = &[$($code),*];

        /// Stable machine code (`entries.coverage.reason`).
        pub const fn code(&self) -> &'static str {
            match self {
                $($reason => $code,)*
            }
        }
    };
}

impl UnknownReason {
    reason_codes! {
        Self::ScanOnly => "scan_only",
        Self::NotAdmitted => "not_admitted",
        Self::NotAttached => "not_attached",
        Self::AttachFailed => "attach_failed",
        Self::IdentityUnavailable => "identity_unavailable",
        Self::ScopeMembershipUnproven => "scope_membership_unproven",
        Self::CapacityLimited(_) => "capacity_limited",
        Self::Loss(_) => "loss",
        Self::RetiredBeforeCoverage => "retired_before_coverage",
        Self::UseBeforeAdmission => "use_before_admission",
        Self::CallerExitedBeforeMatch => "caller_exited_before_match",
        Self::PendingFirstUse => "pending_first_use",
        Self::Uncounted(_) => "uncounted",
    }

    /// The reason's detail (`entries.coverage.detail`): the exhausted
    /// resource, or what was lost.
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::CapacityLimited(resource) => Some(resource),
            Self::Loss(reason) => Some(reason),
            Self::Uncounted(evidence) => Some(evidence),
            _ => None,
        }
    }

    /// Human wording for snapshots and the dashboard.
    pub fn text(&self) -> String {
        match self {
            Self::ScanOnly => "scan only".into(),
            Self::NotAdmitted => "not admitted".into(),
            Self::NotAttached => "not attached".into(),
            Self::AttachFailed => "attach failed".into(),
            Self::IdentityUnavailable => "caller identity unavailable".into(),
            Self::ScopeMembershipUnproven => "continuous cgroup membership unproven".into(),
            Self::CapacityLimited(resource) => format!("capacity limited: {resource}"),
            Self::Loss(reason) => format!("loss: {reason}"),
            Self::RetiredBeforeCoverage => "retired before coverage".into(),
            Self::UseBeforeAdmission => "use before admission".into(),
            Self::CallerExitedBeforeMatch => "the caller exited before it could be matched".into(),
            Self::PendingFirstUse => "first use undecided".into(),
            Self::Uncounted(evidence) => format!("uncounted: {evidence}"),
        }
    }
}

/// One coverage note a producer stages for an edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageNote {
    /// A counting feed covers the edge from `since_ns`.
    Counted { since_ns: u64 },
    /// Every endpoint of the module is attached for this caller from
    /// `since_ns`, with clean health.
    Watched { since_ns: u64 },
    /// The edge's usage is unknown for this reason (an attach failure, a
    /// capacity refusal, …). Never overrides positive history.
    Unknown(UnknownReason),
}
