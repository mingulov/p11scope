//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod expiry;
mod marks;
mod refusals;

/// Why one image was tainted: an ingest contradiction, a
/// negative-only invalidation, a sighting failure, an
/// other-caller refusal, or a seal-time claim gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaintCause {
    Contradiction(JournalContradiction),
    NegativeOnlyInvalidated,
    SightingFailure,
    OtherCallerRefused,
    ClaimAmbiguity,
    ClaimUnmatched,
    UnclaimedInvalidation,
}

impl TaintCause {
    /// Frozen snake_case name for diagnostics.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Contradiction(kind) => kind.label(),
            Self::NegativeOnlyInvalidated => "negative_only_invalidated",
            Self::SightingFailure => "sighting_failure",
            Self::OtherCallerRefused => "other_caller_refused",
            Self::ClaimAmbiguity => "claim_ambiguity",
            Self::ClaimUnmatched => "claim_unmatched",
            Self::UnclaimedInvalidation => "unclaimed_invalidation",
        }
    }
}

/// Diagnostic-only ingest-taint telemetry: contradiction counts by
/// kind plus the first taint's cause. Global counts and one frozen
/// label only — no image identities; disclosed beside the stop
/// line while stage timings are requested, never a contract.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalContradictionDiagnosis {
    pub(crate) duplicate_begin: u64,
    pub(crate) terminal_before_begin: u64,
    pub(crate) duplicate_terminal: u64,
    pub(crate) sequence_regression: u64,
    pub(crate) no_end_completed: u64,
    pub(crate) end_begin_mismatch: u64,
    pub(crate) call_and_end: u64,
    pub(crate) ambiguous_return: u64,
    pub(crate) floor_exhausted: u64,
    pub(crate) refused_overflow: u64,
    pub(crate) unclosed_endpoint: u64,
    pub(crate) negative_only_invalidated: u64,
    pub(crate) sighting_failure: u64,
    pub(crate) other_caller_refused: u64,
    pub(crate) claim_ambiguity: u64,
    pub(crate) claim_unmatched: u64,
    pub(crate) unclaimed_invalidation: u64,
    /// Total contradiction events, including re-taints of one image.
    pub(crate) events: u64,
    pub(crate) first_cause: &'static str,
}

impl Default for JournalContradictionDiagnosis {
    fn default() -> Self {
        Self {
            duplicate_begin: 0,
            terminal_before_begin: 0,
            duplicate_terminal: 0,
            sequence_regression: 0,
            no_end_completed: 0,
            end_begin_mismatch: 0,
            call_and_end: 0,
            ambiguous_return: 0,
            floor_exhausted: 0,
            refused_overflow: 0,
            unclosed_endpoint: 0,
            negative_only_invalidated: 0,
            sighting_failure: 0,
            other_caller_refused: 0,
            claim_ambiguity: 0,
            claim_unmatched: 0,
            unclaimed_invalidation: 0,
            events: 0,
            first_cause: "none",
        }
    }
}

impl JournalContradictionDiagnosis {
    pub(crate) fn note(&mut self, cause: TaintCause) {
        self.events = self.events.saturating_add(1);
        if self.first_cause == "none" {
            self.first_cause = cause.label();
        }
        match cause {
            TaintCause::Contradiction(JournalContradiction::DuplicateBegin) => {
                self.duplicate_begin = self.duplicate_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin) => {
                self.terminal_before_begin = self.terminal_before_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::DuplicateTerminal) => {
                self.duplicate_terminal = self.duplicate_terminal.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::SequenceRegression) => {
                self.sequence_regression = self.sequence_regression.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::NoEndCompleted) => {
                self.no_end_completed = self.no_end_completed.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::EndBeginMismatch) => {
                self.end_begin_mismatch = self.end_begin_mismatch.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::CallAndEnd) => {
                self.call_and_end = self.call_and_end.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::AmbiguousReturn) => {
                self.ambiguous_return = self.ambiguous_return.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::FloorExhausted) => {
                self.floor_exhausted = self.floor_exhausted.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::RefusedOverflow) => {
                self.refused_overflow = self.refused_overflow.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::UnclosedEndpoint) => {
                self.unclosed_endpoint = self.unclosed_endpoint.saturating_add(1);
            }
            TaintCause::NegativeOnlyInvalidated => {
                self.negative_only_invalidated = self.negative_only_invalidated.saturating_add(1);
            }
            TaintCause::SightingFailure => {
                self.sighting_failure = self.sighting_failure.saturating_add(1);
            }
            TaintCause::OtherCallerRefused => {
                self.other_caller_refused = self.other_caller_refused.saturating_add(1);
            }
            TaintCause::ClaimAmbiguity => {
                self.claim_ambiguity = self.claim_ambiguity.saturating_add(1);
            }
            TaintCause::ClaimUnmatched => {
                self.claim_unmatched = self.claim_unmatched.saturating_add(1);
            }
            TaintCause::UnclaimedInvalidation => {
                self.unclaimed_invalidation = self.unclaimed_invalidation.saturating_add(1);
            }
        }
    }
}
