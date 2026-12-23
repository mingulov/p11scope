//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Diagnostic-only counts. Never authority.
pub(super) struct Diagnosis {
    /// Diagnostic-only break source counts (Task 0): breaks recorded
    /// through the dispose arm vs the ingest arm. Saturating;
    /// instrumentation only, never authority.
    pub(super) break_dispose: u64,
    pub(super) break_ingest: u64,
    /// Diagnostic-only audit voids (Task 0): seals voided through
    /// reject_audit. Saturating; instrumentation only.
    pub(super) void_audit: u64,
    /// Diagnostic-only re-sync total (Task 0): linked-lane re-syncs
    /// that fenced a void. Saturating; instrumentation only.
    pub(super) void_resync: u64,
    /// Diagnostic-only below-fence seal endings (Task 0): seals refused
    /// at the void-fence check. Saturating; instrumentation only.
    pub(super) seal_below_fence: u64,
    /// Diagnostic-only audit-void split (scope round): the `void_audit`
    /// total by voiding gap, with `fault_changed` split further by site
    /// (chain check vs seal-time re-read). Saturating; instrumentation
    /// only, never authority.
    pub(super) audit_fault_changed_chain: u64,
    pub(super) audit_fault_changed_reread: u64,
    pub(super) audit_h3_loss: u64,
    pub(super) audit_discarded: u64,
    pub(super) audit_malformed: u64,
    pub(super) audit_counter_unprovable: u64,
    pub(super) audit_fault_unreadable: u64,
    pub(super) audit_resource_unavailable: u64,
    /// Diagnostic-only absorbed post-collection faults: `FaultChanged`
    /// audits the seal absorbed instead of voiding, split by site (chain
    /// check vs seal-time re-read) like the void split. Outside the void
    /// sum (absorbs void nothing); saturating, instrumentation only.
    pub(super) audit_fault_absorbed_chain: u64,
    pub(super) audit_fault_absorbed_reread: u64,
    /// Diagnostic-only voids that ended at least one Joint feed (scope
    /// round): one per void however many feeds it ended. Saturating;
    /// instrumentation only, never authority.
    pub(super) voids_ended_joint_feed: u64,
    /// Diagnostic-only Joint re-entry counts: new keys bound past
    /// void-fenced siblings, fresh incarnations minted for dead fenced
    /// bindings, fenced taint quarantines lifted, and quarantines
    /// ended on new object proof. Saturating; instrumentation only,
    /// never authority.
    pub(super) reentry_sibling_binds: u64,
    pub(super) reentry_incarnations: u64,
    pub(super) reentry_taint_lifts: u64,
    pub(super) reentry_quarantine_ends: u64,
    pub(super) reentry_uses_quorums: u64,
    /// Diagnostic-only seal bootstrap refusal arms: which
    /// bootstrap check refused a seal, by arm. Saturating;
    /// instrumentation only, never authority.
    pub(super) seal_bootstrap: SealBootstrapCounts,
    /// Diagnostic-only per-stage seal gates: which gate refused,
    /// waited or passed a seal. Saturating; instrumentation only,
    /// never authority. Gauges in the stored copy are stale until
    /// `seal_stage_diagnosis` overwrites them.
    pub(super) seal_stages: SealStageCounts,
    pub(super) contradictions: JournalContradictionDiagnosis,
}

impl Diagnosis {
    pub(super) fn new() -> Self {
        Self {
            break_dispose: 0,
            break_ingest: 0,
            void_audit: 0,
            void_resync: 0,
            seal_below_fence: 0,
            audit_fault_changed_chain: 0,
            audit_fault_changed_reread: 0,
            audit_h3_loss: 0,
            audit_discarded: 0,
            audit_malformed: 0,
            audit_counter_unprovable: 0,
            audit_fault_unreadable: 0,
            audit_resource_unavailable: 0,
            audit_fault_absorbed_chain: 0,
            audit_fault_absorbed_reread: 0,
            voids_ended_joint_feed: 0,
            reentry_sibling_binds: 0,
            reentry_incarnations: 0,
            reentry_taint_lifts: 0,
            reentry_quarantine_ends: 0,
            reentry_uses_quorums: 0,
            seal_bootstrap: SealBootstrapCounts::default(),
            seal_stages: SealStageCounts::default(),
            contradictions: JournalContradictionDiagnosis::default(),
        }
    }
}
