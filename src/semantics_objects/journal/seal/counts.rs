//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/seal.rs

use super::*;

/// Diagnostic-only seal bootstrap refusal arms: which
/// bootstrap check refused a seal. Counts only; no identities, paths
/// or payloads. Disclosed on stderr when verbose text is requested,
/// never a contract and never part of reports. Instrumentation only:
/// it changes no Joint decision, seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SealBootstrapCounts {
    /// Fresh-evidence takes that failed, by refusal variant (see
    /// `take_arm_name` for the slot order).
    pub(crate) take_failed: [u64; SealBootstrapCounts::TAKE_ARMS],
    /// Birth re-verifications that failed, by refusal variant (see
    /// `reverify_arm_name` for the slot order).
    pub(crate) reverify_failed: [u64; SealBootstrapCounts::REVERIFY_ARMS],
    /// Seals refused because the birth cut does not cover retained
    /// staged history for the key.
    pub(crate) covers_failed: u64,
    /// Seals refused on a pinned-cut mismatch (rebirth above a
    /// different cut for the same key-era).
    pub(crate) pin_failed: u64,
    /// Seals refused at any other bootstrap-mismatch arm (missing
    /// key, era mismatch, stream-cut rejection, cut above frontier).
    pub(crate) other_failed: u64,
}

impl SealBootstrapCounts {
    /// Take-failure slots: one per `BirthObservationRefusal`
    /// variant. A new variant extends this count, the name table and
    /// the index match together (the index match is exhaustive, so a
    /// new variant fails to compile until it is placed).
    pub(crate) const TAKE_ARMS: usize = 26;
    /// Re-verify-failure slots: one per `BirthRefusal` variant,
    /// with the same extend-together rule.
    pub(crate) const REVERIFY_ARMS: usize = 8;
    /// Take-failure slot names in index order.
    pub(in crate::semantics_objects::journal) const TAKE_ARM_NAMES: [&'static str;
        Self::TAKE_ARMS] = [
        "CurrentPartition",
        "StreamCut",
        "AbsenceHistory",
        "MarkerNotReady",
        "LatchTripped",
        "SpentExhausted",
        "CustodyLost",
        "AttachmentMismatch",
        "MarkerPublished",
        "RowUnreadable",
        "BindingMismatch",
        "GenerationMismatch",
        "AppearanceForeign",
        "AppearanceNotAdvanced",
        "AppearanceRejected",
        "NegativeFenceMismatch",
        "RetainedWitnessMismatch",
        "EpochDrift",
        "CaptureDrift",
        "WitnessStale",
        "TakeDeadline",
        "SessionBorrowed",
        "Stopped",
        "AuthorityExhausted",
        "CoverageFailed",
        "HooksMoved",
    ];
    /// Re-verify-failure slot names in index order.
    pub(in crate::semantics_objects::journal) const REVERIFY_ARM_NAMES: [&'static str;
        Self::REVERIFY_ARMS] = [
        "ImageTainted",
        "ImageUnknown",
        "ClosureStale",
        "NoveltyBroken",
        "AbsenceUnproven",
        "EvidenceMismatch",
        "BelowVoidFence",
        "AttachHistoryBroken",
    ];

    /// Slot for one take-failure refusal (exhaustive: a new variant
    /// must take a slot here and a name above).
    pub(crate) fn take_index(refusal: crate::attach::BirthObservationRefusal) -> usize {
        use crate::attach::BirthObservationRefusal::*;
        match refusal {
            CurrentPartition => 0,
            StreamCut => 1,
            AbsenceHistory => 2,
            MarkerNotReady => 3,
            LatchTripped => 4,
            SpentExhausted => 5,
            CustodyLost => 6,
            AttachmentMismatch => 7,
            MarkerPublished => 8,
            RowUnreadable => 9,
            BindingMismatch => 10,
            GenerationMismatch => 11,
            AppearanceForeign => 12,
            AppearanceNotAdvanced => 13,
            AppearanceRejected => 14,
            NegativeFenceMismatch => 15,
            RetainedWitnessMismatch => 16,
            EpochDrift => 17,
            CaptureDrift => 18,
            WitnessStale => 19,
            TakeDeadline => 20,
            SessionBorrowed => 21,
            Stopped => 22,
            AuthorityExhausted => 23,
            CoverageFailed => 24,
            HooksMoved => 25,
        }
    }

    /// Slot for one re-verify refusal (exhaustive, same rule).
    pub(crate) fn reverify_index(refusal: BirthRefusal) -> usize {
        use BirthRefusal::*;
        match refusal {
            ImageTainted => 0,
            ImageUnknown => 1,
            ClosureStale => 2,
            NoveltyBroken => 3,
            AbsenceUnproven => 4,
            EvidenceMismatch => 5,
            BelowVoidFence => 6,
            AttachHistoryBroken => 7,
        }
    }

    /// Name of one take-failure slot (`None` past the table: a
    /// misplaced index prints nothing rather than panicking).
    pub(crate) fn take_arm_name(index: usize) -> Option<&'static str> {
        Self::TAKE_ARM_NAMES.get(index).copied()
    }

    /// Name of one re-verify-failure slot (same fail-soft rule).
    pub(crate) fn reverify_arm_name(index: usize) -> Option<&'static str> {
        Self::REVERIFY_ARM_NAMES.get(index).copied()
    }

    /// Total failed takes across all refusal variants.
    pub(crate) fn take_failed_total(&self) -> u64 {
        self.take_failed
            .iter()
            .fold(0u64, |total, count| total.saturating_add(*count))
    }

    /// Total failed re-verifications across all refusal variants.
    pub(crate) fn reverify_failed_total(&self) -> u64 {
        self.reverify_failed
            .iter()
            .fold(0u64, |total, count| total.saturating_add(*count))
    }
}

/// Diagnostic-only per-stage seal counts: which gate refused,
/// waited, passed or stopped a seal, plus successes and current
/// staging gauges. Every seal attempt that reaches staging
/// adjudication lands in exactly one gate; attempts refused before
/// it are counted elsewhere, never here: collection-audit voids
/// (`Fault*`, `Malformed`, `CounterUnprovable`, `H3Loss`,
/// `H3Exhausted`, `Discarded`, `IngestBreakLoss`, plus audit-level
/// `H3Pending`, `ClosureStale` and `ResourceUnavailable` — whose
/// staging-adjudication twins count stage gates instead) in the
/// void/failure telemetry, and bootstrap mismatches per arm in
/// `SealBootstrapCounts` (a below-fence resumption carries the
/// `BootstrapMismatch` gap but has its own stage gate). Counts only;
/// no identities, paths or payloads. Disclosed on stderr when
/// verbose text is requested, never a contract and never part of
/// reports. Instrumentation only: it changes no Joint decision,
/// seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SealStageCounts {
    pub(crate) domain_tainted: u64,
    pub(crate) image_tainted: u64,
    pub(crate) drain_mismatch: u64,
    pub(crate) domain_ended: u64,
    pub(crate) closure_stale: u64,
    pub(crate) frontier_regression: u64,
    pub(crate) below_fence: u64,
    pub(crate) unbound_staging: u64,
    pub(crate) attribution_pending: u64,
    pub(crate) claim_unmatched: u64,
    pub(crate) fresh_birth_no_history: u64,
    pub(crate) floors_past_frontier: u64,
    pub(crate) abandon_return_pending: u64,
    pub(crate) refused_return_pending: u64,
    pub(crate) h3_pending: u64,
    pub(crate) model_refused: u64,
    pub(crate) success: u64,
    pub(crate) stopped: u64,
    pub(crate) adapter_invalidated: u64,
    pub(crate) resource_unavailable: u64,
    pub(crate) cut_exhausted: u64,
    pub(crate) open_staged: u64,
    pub(crate) refused_staged: u64,
    pub(crate) claims_held: u64,
}

/// One seal-stage gate (diagnostic-only): counted by
/// `JournalAdapter::note_seal_stage`, never authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealStageGate {
    DomainTainted,
    ImageTainted,
    DrainMismatch,
    DomainEnded,
    ClosureStale,
    FrontierRegression,
    BelowFence,
    UnboundStaging,
    AttributionPending,
    ClaimUnmatched,
    FreshBirthNoHistory,
    FloorsPastFrontier,
    AbandonReturnPending,
    RefusedReturnPending,
    H3Pending,
    ModelRefused,
    Success,
    Stopped,
    AdapterInvalidated,
    /// A seal-time convert shortfall (missing H8 reservation), not an
    /// audit-void resource refusal (which stays in void telemetry).
    ResourceUnavailable,
    /// A `u64::MAX` floor increment with no successor. The seal's
    /// floor inputs never exceed the consumed frontier, so this is
    /// unreachable end to end; the gate exists so the line stays
    /// exhaustive.
    CutExhausted,
}

/// One seal bootstrap refusal arm (diagnostic-only): counted by
/// `JournalAdapter::note_bootstrap_arm`, never authority.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SealBootstrapArm {
    /// The fresh-evidence take failed with this refusal.
    Take(crate::attach::BirthObservationRefusal),
    /// Birth re-verification failed with this refusal.
    Reverify(BirthRefusal),
    /// The birth cut does not cover retained staged history.
    Covers,
    /// A pinned-cut mismatch for the key-era.
    Pin,
    /// Any other bootstrap-mismatch arm.
    Other,
}

/// Why a seal attempt answered `BoundNotReady` (internal diagnostics
/// and the frame's future-input decision; never authority).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealWait {
    None,
    UnboundStaging,
    AttributionPending,
    /// A fresh birth whose key has no staged call of its own above the
    /// birth cut inside this frontier: only the caller's future calls
    /// can ground it, so an immutable frame can never seal it.
    FreshBirthNoHistory,
    FloorsPastFrontier,
    AbandonReturnPending,
    RefusedReturnPending,
}

/// Finite seal/audit refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalGap {
    FaultChanged,
    FaultUnreadable,
    FaultSaturated,
    Malformed,
    /// A cumulative reader counter regressed or saturated; the lost
    /// history bound cannot be established from this audit.
    CounterUnprovable,
    /// Resource custody could not retain an original invocation or a
    /// required physical role. This is separate from malformed wire/loss.
    ResourceUnavailable,
    H3Pending,
    H3Loss,
    AdapterInvalidated,
    DomainTainted,
    ImageTainted,
    FrontierRegression,
    BootstrapMismatch,
    /// A required terminal or capacity bound is not yet established within
    /// this frontier: staged inputs are kept for a later seal, nothing is
    /// published, and no proof is voided.
    BoundNotReady,
    ModelRefused,
    DomainEnded,
    ClosureStale,
    Stopped,
    /// The collection's Session drain is not the proof's: history
    /// collected through one Session never seals under another's key.
    /// A wiring refusal, not a loss: nothing is voided.
    DrainMismatch,
    /// The H0 allocator is exhausted: no future history can certify.
    /// The adapter stops permanently.
    H3Exhausted,
    /// The retained reader consumed kernel-discarded reservations
    /// during the collection: lost history voids the seal.
    Discarded,
    /// A required strict cut increment overflowed the cut space:
    /// `u64::MAX` has no successor, so no fence above it can be
    /// derived. The seal refuses explicitly instead of saturating
    /// into a vacuous re-seal; staged inputs are kept.
    CutExhausted,
    /// A staged entry no admission claim can ever name: a claim on its
    /// own entry-time identity reports a return it cannot have made,
    /// two entries share one entry-time identity, or its END's H0
    /// position was disposed (clean H3 coverage) without a claim. The
    /// image is tainted; the seal ends named instead of waiting.
    ClaimUnmatched,
    /// A linked stream broke while ingesting: the void fenced the
    /// consumed history as an explicitly lost interval (no key
    /// refused) and dropped staged custody. Later seals re-prove
    /// above the recorded fence; nothing re-covers fenced history.
    IngestBreakLoss,
    /// Ruling O6-2b: a quantum collected before any journal key existed
    /// was disposed without an admission (a request closed it before
    /// any admission bound a grant). Its interval is fenced as loss and
    /// every call still open in it is counted, named loss, never
    /// attributed; the images keep no permanent taint and re-enter
    /// Joint at the next admission that binds above the fence.
    PregrantNonAdmission,
    /// The same pre-key disposal for a capacity or terminal loss.
    PregrantRawLoss,
}

impl JournalGap {
    /// Frozen snake_case name for disclosures (`joint_seal_<label>_<class>`).
    /// Never the `Debug` spelling: renaming a variant must not change
    /// published output.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::FaultChanged => "fault_changed",
            Self::FaultUnreadable => "fault_unreadable",
            Self::FaultSaturated => "fault_saturated",
            Self::Malformed => "malformed",
            Self::CounterUnprovable => "counter_unprovable",
            Self::ResourceUnavailable => "resource_unavailable",
            Self::H3Pending => "h3_pending",
            Self::H3Loss => "h3_loss",
            Self::AdapterInvalidated => "adapter_invalidated",
            Self::DomainTainted => "domain_tainted",
            Self::ImageTainted => "image_tainted",
            Self::FrontierRegression => "frontier_regression",
            Self::BootstrapMismatch => "bootstrap_mismatch",
            Self::BoundNotReady => "bound_not_ready",
            Self::ModelRefused => "model_refused",
            Self::DomainEnded => "domain_ended",
            Self::ClosureStale => "closure_stale",
            Self::Stopped => "stopped",
            Self::DrainMismatch => "drain_mismatch",
            Self::H3Exhausted => "h3_exhausted",
            Self::Discarded => "discarded",
            Self::CutExhausted => "cut_exhausted",
            Self::ClaimUnmatched => "claim_unmatched",
            Self::IngestBreakLoss => "ingest_break_loss",
            Self::PregrantNonAdmission => "pregrant_nonadmission",
            Self::PregrantRawLoss => "pregrant_raw_loss",
        }
    }
}
