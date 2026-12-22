//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

/// A live lane's capture status from its loss signals: stopped
/// once finished, else partial with any refused endpoint, declared
/// loss, or disclosed ring loss, else active.
pub(crate) fn live_capture_status(
    finished: bool,
    scan_refusals: u64,
    semantic_loss: bool,
    events_ring_loss: u64,
) -> SemanticCaptureStatus {
    if finished {
        SemanticCaptureStatus::Stopped
    } else if scan_refusals > 0 || semantic_loss || events_ring_loss > 0 {
        SemanticCaptureStatus::Partial
    } else {
        SemanticCaptureStatus::Active
    }
}

/// `observation.semantic_capture.status`: the lane's sanitized state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SemanticCaptureStatus {
    #[default]
    Disabled,
    Active,
    Partial,
    Unavailable,
    Stopped,
}

impl SemanticCaptureStatus {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Active => "active",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
            Self::Stopped => "stopped",
        }
    }
}

/// `observation.semantic_capture.stop_quiescence`: the stop-gate outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SemanticStopQuiescence {
    #[default]
    NotRequested,
    Quiesced,
    Unproven,
}

impl SemanticStopQuiescence {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NotRequested => "not_requested",
            Self::Quiesced => "quiesced",
            Self::Unproven => "unproven",
        }
    }
}

/// The sanitized `observation.semantic_capture` summary: counts only,
/// never instance API-entry totals. Per-provider/edge gaps stay
/// authoritative for availability; this summary grants no permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SemanticCaptureSummary {
    pub status: SemanticCaptureStatus,
    pub admitted_endpoints: u64,
    pub refused_endpoints: u64,
    pub continuity_cuts: u64,
    pub unrouted_returns: u64,
    pub events_lost: u64,
    pub length_insert_failures: u64,
    pub length_stash_mismatches: u64,
    /// Mapping-hook runs the kernel skipped: it runs one copy of a hook per
    /// CPU, and a preempted one makes the next event pass unseen.
    pub hook_misses: u64,
    /// Observations of a load kept across such misses: a reload among the
    /// unseen events cannot be excluded for them.
    pub continued_across_misses: u64,
    pub stop_quiescence: SemanticStopQuiescence,
    pub final_drain: Option<bool>,
}

impl SemanticCaptureSummary {
    /// The exact `observation.semantic_capture` shape: `{status,
    /// admitted_endpoints, refused_endpoints, continuity_cuts,
    /// unrouted_returns, events_lost, length_insert_failures,
    /// length_stash_mismatches, hook_misses, continued_across_misses,
    /// stop_quiescence, final_drain}`.
    /// `final_drain` is null before stop, then a boolean.
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "status": self.status.label(),
            "admitted_endpoints": self.admitted_endpoints,
            "refused_endpoints": self.refused_endpoints,
            "continuity_cuts": self.continuity_cuts,
            "unrouted_returns": self.unrouted_returns,
            "events_lost": self.events_lost,
            "length_insert_failures": self.length_insert_failures,
            "length_stash_mismatches": self.length_stash_mismatches,
            "hook_misses": self.hook_misses,
            "continued_across_misses": self.continued_across_misses,
            "stop_quiescence": self.stop_quiescence.label(),
            "final_drain": self.final_drain,
        })
    }
}
