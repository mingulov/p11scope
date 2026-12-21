//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

mod inventory_refresh;
mod requests;

/// Consecutive drops that keep serviced requests queued for retry
/// before a further drop completes them: two retries cover transient
/// faults, then the capture degrades instead of stalling.
pub(super) const DROPPED_PASS_RETAIN_LIMIT: u64 = 2;

/// The live-loss row for a consumed refresh request refused at a full
/// queue that no later pass can service (v0.7.1 wording, run-path R2).
pub(super) const REFRESH_QUEUE_DROPPED_REASON: &str =
    "refresh requests exceeded the bounded pending queue; excess requests were dropped";

#[derive(Clone, Copy)]
pub(super) enum InventoryDiagnosticPass {
    First,
    Final,
}

#[cfg(feature = "h6-reexec-diagnostic")]
impl InventoryDiagnosticPass {
    pub(super) fn candidate_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::CandidateFirst,
            Self::Final => DiagnosticPhase::CandidateFinal,
        }
    }

    pub(super) fn admission_phase(self) -> DiagnosticPhase {
        match self {
            Self::First => DiagnosticPhase::AdmissionFirst,
            Self::Final => DiagnosticPhase::AdmissionFinal,
        }
    }
}

pub(super) fn inventory_candidate_observed<T>(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.candidate_phase(),
        _counts(),
        operation,
        |result: &Result<T>| {
            if result.is_ok() {
                DiagnosticOutcome::Ok
            } else {
                DiagnosticOutcome::Error
            }
        }
    )
}

pub(super) fn inventory_admission_observed(
    _session: &dyn EngineSession,
    _pass: InventoryDiagnosticPass,
    _counts: impl FnOnce() -> [Option<u64>; 4],
    operation: impl FnOnce() -> CandidateAdmission,
) -> CandidateAdmission {
    crate::attach::reexec_diagnostic::evaluate!(
        _session,
        _pass.admission_phase(),
        _counts(),
        operation,
        |result: &CandidateAdmission| {
            if result.refuses_candidate() {
                DiagnosticOutcome::Refused
            } else {
                DiagnosticOutcome::Ok
            }
        }
    )
}

pub(super) const STALE_VIEW_REASON: &str = "accepted process generation changed during attach preparation; its discovery claims were removed";

/// Whether two inventory scan rounds produced identical candidate
/// inputs: same views in the same order, equal scanned modules, and pin
/// sets with identical identity content (scan-local pin ids aside).
pub(super) fn refreshed_scans_equal(
    first: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
    second: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
) -> bool {
    first.len() == second.len()
        && first.iter().zip(second).all(
            |(
                (first_view, first_modules, first_pins),
                (second_view, second_modules, second_pins),
            )| {
                first_view == second_view
                    && first_modules == second_modules
                    && first_pins.same_pin_content(second_pins)
            },
        )
}

pub(super) fn completed_retirement_intent(
    removed: &BTreeSet<ProcessViewId>,
    context_views: &BTreeSet<ProcessViewId>,
    failed: &BTreeSet<ProcessViewId>,
) -> BTreeSet<ProcessViewId> {
    removed
        .union(context_views)
        .filter(|view| !failed.contains(view))
        .copied()
        .collect()
}

pub(super) fn inventory_retirement_cause(
    original_current: bool,
    membership_authoritative: bool,
    still_in_scope: bool,
    refresh_requested: bool,
) -> Option<(RetirementCause, bool)> {
    if membership_authoritative && !still_in_scope {
        Some((RetirementCause::ExpectedRemoval, true))
    } else if !original_current {
        Some((RetirementCause::GenerationLost, false))
    } else if refresh_requested {
        Some((RetirementCause::ExecRefresh, false))
    } else {
        None
    }
}
