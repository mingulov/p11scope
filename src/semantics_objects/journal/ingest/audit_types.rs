//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

// ---------------------------------------------------------------------------
// Ingest records and dispositions
// ---------------------------------------------------------------------------

/// One journal record with its Session-owned consumption ordinal. Built
/// only by collection over the retained drain, in delivery order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditedJournalRecord {
    pub(in crate::semantics_objects::journal) ordinal: ConsumptionOrdinal,
    pub(in crate::semantics_objects::journal) record: JournalRecord,
}

impl AuditedJournalRecord {
    /// Collection-only constructor: the ingest assigns the ordinal.
    pub(in crate::semantics_objects::journal) fn collected(
        ordinal: ConsumptionOrdinal,
        record: JournalRecord,
    ) -> Self {
        Self { ordinal, record }
    }
}

/// What one ingested record did. Every contradiction taints before
/// disposing; nothing silently skips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalDisposition {
    /// A BEGIN reserved one open entry (or recorded a capacity refusal).
    BeginAdmitted,
    /// A capacity refusal was recorded for a later bound or seal refusal.
    BeginRefusedCapacity,
    /// An END matched its open key and staged its terminal.
    EndStaged,
    /// An ABANDON matched its open key and staged its disposition.
    AbandonStaged,
    /// A negative-only invocation arrived as the frozen valid NO_END
    /// signal: the possibly affected image is tainted and its staged
    /// entries disposed without proof. A legal signal, not a
    /// contradiction — but proof for the image ends here.
    NegativeOnlyInvalidated,
    /// An ordinary CALL corroborated an open key's synchronous return.
    ReturnObserved,
    /// An ordinary record carried no journal meaning; its ordinal still
    /// counts toward frontier completeness.
    OrdinaryCounted,
    /// The record contradicted retained journal truth: the affected image
    /// or key is tainted and the entry disposed without proof.
    Contradiction(JournalContradiction),
    /// Ingest after stop, or for a tainted/refused image: refused outright.
    Refused,
}

/// Finite ingest contradiction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalContradiction {
    DuplicateBegin,
    TerminalBeforeBegin,
    DuplicateTerminal,
    SequenceRegression,
    NoEndCompleted,
    EndBeginMismatch,
    CallAndEnd,
    AmbiguousReturn,
    FloorExhausted,
    RefusedOverflow,
    /// A BEGIN named a function outside the journaled set (unclassified
    /// or proved irrelevant), or a negative-only invocation promised an
    /// END against the frozen NO_END entry rule: the frozen endpoint
    /// table is contradicted and the image is tainted.
    UnclosedEndpoint,
}

impl JournalContradiction {
    /// Frozen snake_case name for diagnostics. Never the `Debug`
    /// spelling: renaming a variant must not change output.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DuplicateBegin => "duplicate_begin",
            Self::TerminalBeforeBegin => "terminal_before_begin",
            Self::DuplicateTerminal => "duplicate_terminal",
            Self::SequenceRegression => "sequence_regression",
            Self::NoEndCompleted => "no_end_completed",
            Self::EndBeginMismatch => "end_begin_mismatch",
            Self::CallAndEnd => "call_and_end",
            Self::AmbiguousReturn => "ambiguous_return",
            Self::FloorExhausted => "floor_exhausted",
            Self::RefusedOverflow => "refused_overflow",
            Self::UnclosedEndpoint => "unclosed_endpoint",
        }
    }
}

/// Diagnostic-only Joint void counters (Task 0 plus the scope-round
/// split): the run-global event counts, without the per-key gauges.
/// Copying this snapshot touches no key state, so retirement adopts
/// it without the full diagnosis scan. Counts only; instrumentation
/// only, never authority.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JointVoidCounts {
    /// Breaks recorded through dispose_without_ingest (non-contiguous
    /// cut or failed collection on the dispose path).
    pub(crate) break_dispose: u64,
    /// Breaks recorded through RawJointQuantum::ingest (non-contiguous
    /// stream on the ingest path).
    pub(crate) break_ingest: u64,
    /// Seals voided through reject_audit (H3 loss, fault change,
    /// malformed or discarded records): the fence moved and staged
    /// custody dropped without any stream break.
    pub(crate) void_audit: u64,
    /// Linked-lane re-syncs that fenced a void (resolve_birth_cut): the
    /// total the per-side break counts should match, one per void.
    pub(crate) void_resync: u64,
    /// Seal endings refused at the void-fence check (receipt cut below
    /// the fence is the refusing cause).
    pub(crate) seal_below_fence: u64,
    /// Audit voids by sub-cause (scope round): the `void_audit` total
    /// split by the gap that voided. The two `fault_changed` buckets
    /// split further by site (chain check vs seal-time re-read); the
    /// eight buckets sum to `void_audit`.
    pub(crate) audit_fault_changed_chain: u64,
    pub(crate) audit_fault_changed_reread: u64,
    pub(crate) audit_h3_loss: u64,
    pub(crate) audit_discarded: u64,
    pub(crate) audit_malformed: u64,
    pub(crate) audit_counter_unprovable: u64,
    pub(crate) audit_fault_unreadable: u64,
    pub(crate) audit_resource_unavailable: u64,
    /// Absorbed post-collection faults by site (chain check vs seal-time
    /// re-read): counted and named beside the void buckets, outside the
    /// eight-bucket sum (absorbs void nothing).
    pub(crate) audit_fault_absorbed_chain: u64,
    pub(crate) audit_fault_absorbed_reread: u64,
    /// Voids that ended at least one Joint feed (scope round): counted
    /// once per void no matter how many feeds it ended.
    pub(crate) voids_ended_joint_feed: u64,
}

/// Diagnostic-only Joint re-entry counters: the run-global re-entry
/// events. Counts only; instrumentation only, never authority.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JointReentryCounts {
    /// New keys bound past void-fenced live registered siblings.
    pub(crate) sibling_binds: u64,
    /// Fresh incarnations minted for dead fenced bindings.
    pub(crate) incarnations: u64,
    /// Fenced taint quarantines lifted for fresh births.
    pub(crate) taint_lifts: u64,
    /// Quarantines ended on new object proof: mints the death rule
    /// alone would refuse (a capable-grounded doom, a permanent
    /// taint) or could not reach past an image taint.
    pub(crate) quarantine_ends: u64,
    /// Successors minted on uses quorum (no establishing proof):
    /// uses-only bindings whose keys all died.
    pub(crate) uses_quorums: u64,
}

/// Diagnostic-only Joint void telemetry (Task 0): where stream breaks
/// were recorded (dispose vs ingest arm), how many seals voided through
/// a failed audit, how many seal endings refused at the void-fence
/// check, and the current per-key gauges (total, refused, tainted,
/// pending). Counts only; no identities, paths or payloads. Disclosed
/// on stderr when verbose text is requested, never a contract and never
/// part of reports. Instrumentation only: it changes no Joint decision,
/// seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JointVoidDiagnosis {
    /// Breaks recorded through dispose_without_ingest (non-contiguous
    /// cut or failed collection on the dispose path).
    pub(crate) break_dispose: u64,
    /// Breaks recorded through RawJointQuantum::ingest (non-contiguous
    /// stream on the ingest path).
    pub(crate) break_ingest: u64,
    /// Seals voided through reject_audit (H3 loss, fault change,
    /// malformed or discarded records): the fence moved and staged
    /// custody dropped without any stream break.
    pub(crate) void_audit: u64,
    /// Linked-lane re-syncs that fenced a void (resolve_birth_cut): the
    /// total the per-side break counts should match, one per void.
    pub(crate) void_resync: u64,
    /// Seal endings refused at the void-fence check (receipt cut below
    /// the fence is the refusing cause).
    pub(crate) seal_below_fence: u64,
    /// Audit voids by sub-cause (scope round): the `void_audit` total
    /// split by the gap that voided; the eight buckets sum to
    /// `void_audit`.
    pub(crate) audit_fault_changed_chain: u64,
    pub(crate) audit_fault_changed_reread: u64,
    pub(crate) audit_h3_loss: u64,
    pub(crate) audit_discarded: u64,
    pub(crate) audit_malformed: u64,
    pub(crate) audit_counter_unprovable: u64,
    pub(crate) audit_fault_unreadable: u64,
    pub(crate) audit_resource_unavailable: u64,
    /// Absorbed post-collection faults by site (chain check vs seal-time
    /// re-read): counted and named beside the void buckets, outside the
    /// eight-bucket sum (absorbs void nothing).
    pub(crate) audit_fault_absorbed_chain: u64,
    pub(crate) audit_fault_absorbed_reread: u64,
    /// Voids that ended at least one Joint feed (scope round): counted
    /// once per void no matter how many feeds it ended.
    pub(crate) voids_ended_joint_feed: u64,
    /// Keys currently retained.
    pub(crate) keys_total: u64,
    /// Keys with the refused flag set.
    pub(crate) keys_refused: u64,
    /// Keys that cannot birth for taint: per-key flag set or image
    /// refused future proof (individually tainted, or untracked past
    /// saturation).
    pub(crate) keys_tainted: u64,
    /// Keys with no pinned bootstrap cut (never sealed in this
    /// era/window, including every key after a staged clear).
    pub(crate) keys_pending: u64,
}

/// The seven `reject_audit` void gaps, in disclosure order: each void
/// discloses one counted `joint_void_<label>_history_loss` scope gap.
/// Parallel to the coordinator's per-gap disclosure baseline.
pub(crate) const AUDIT_VOID_GAPS: [JournalGap; 7] = [
    JournalGap::FaultChanged,
    JournalGap::H3Loss,
    JournalGap::Discarded,
    JournalGap::Malformed,
    JournalGap::CounterUnprovable,
    JournalGap::FaultUnreadable,
    JournalGap::ResourceUnavailable,
];

/// The model's bootstrap floor: strictly above the birth, the last
/// sealed frontier, the void fence and every recorded or pending loss
/// bound. The maximum of strict successors is the strict successor of
/// the maximum, so one checked increment derives the whole floor.
pub(in crate::semantics_objects::journal) fn derive_model_floors(
    birth_cut: u64,
    sealed_through: u64,
    void_fence: u64,
    bounded_upper: Option<u64>,
    pending_bounds: &[u64],
) -> Result<u64, JournalGap> {
    let mut bound = birth_cut.max(sealed_through).max(void_fence);
    if let Some(upper) = bounded_upper {
        bound = bound.max(upper);
    }
    for at in pending_bounds {
        bound = bound.max(*at);
    }
    bound.checked_add(1).ok_or(JournalGap::CutExhausted)
}
