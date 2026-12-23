//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

owned_state! {
    /// Diagnostic-only counts. Never authority.
    pub(in crate::semantics_objects::journal) struct Diagnosis {
        /// Diagnostic-only break source counts (Task 0): breaks recorded
        /// through the dispose arm vs the ingest arm. Saturating;
        /// instrumentation only, never authority.
        break_dispose: u64,
        break_ingest: u64,
        /// Diagnostic-only audit voids (Task 0): seals voided through
        /// reject_audit. Saturating; instrumentation only.
        void_audit: u64,
        /// Diagnostic-only re-sync total (Task 0): linked-lane re-syncs
        /// that fenced a void. Saturating; instrumentation only.
        void_resync: u64,
        /// Diagnostic-only below-fence seal endings (Task 0): seals refused
        /// at the void-fence check. Saturating; instrumentation only.
        seal_below_fence: u64,
        /// Diagnostic-only audit-void split (scope round): the `void_audit`
        /// total by voiding gap, with `fault_changed` split further by site
        /// (chain check vs seal-time re-read). Saturating; instrumentation
        /// only, never authority.
        audit_fault_changed_chain: u64,
        audit_fault_changed_reread: u64,
        audit_h3_loss: u64,
        audit_discarded: u64,
        audit_malformed: u64,
        audit_counter_unprovable: u64,
        audit_fault_unreadable: u64,
        audit_resource_unavailable: u64,
        /// Diagnostic-only absorbed post-collection faults: `FaultChanged`
        /// audits the seal absorbed instead of voiding, split by site (chain
        /// check vs seal-time re-read) like the void split. Outside the void
        /// sum (absorbs void nothing); saturating, instrumentation only.
        audit_fault_absorbed_chain: u64,
        audit_fault_absorbed_reread: u64,
        /// Diagnostic-only voids that ended at least one Joint feed (scope
        /// round): one per void however many feeds it ended. Saturating;
        /// instrumentation only, never authority.
        voids_ended_joint_feed: u64,
        /// Diagnostic-only Joint re-entry counts: new keys bound past
        /// void-fenced siblings, fresh incarnations minted for dead fenced
        /// bindings, fenced taint quarantines lifted, and quarantines
        /// ended on new object proof. Saturating; instrumentation only,
        /// never authority.
        reentry_sibling_binds: u64,
        reentry_incarnations: u64,
        reentry_taint_lifts: u64,
        reentry_quarantine_ends: u64,
        reentry_uses_quorums: u64,
        /// Diagnostic-only seal bootstrap refusal arms: which
        /// bootstrap check refused a seal, by arm. Saturating;
        /// instrumentation only, never authority.
        seal_bootstrap: SealBootstrapCounts,
        /// Diagnostic-only per-stage seal gates: which gate refused,
        /// waited or passed a seal. Saturating; instrumentation only,
        /// never authority. Gauges in the stored copy are stale until
        /// `seal_stage_diagnosis` overwrites them.
        seal_stages: SealStageCounts,
        contradictions: JournalContradictionDiagnosis,
    }
}

impl Diagnosis {
    /// A post-collection fault move the seal absorbed, by site.
    pub(in crate::semantics_objects::journal) fn note_absorbed_fault(&mut self, chain: bool) {
        if chain {
            self.audit_fault_absorbed_chain = self.audit_fault_absorbed_chain.saturating_add(1);
        } else {
            self.audit_fault_absorbed_reread = self.audit_fault_absorbed_reread.saturating_add(1);
        }
    }

    /// A seal the audit voided, split by gap; `chain` says where a fault move was seen.
    pub(in crate::semantics_objects::journal) fn note_audit_void(
        &mut self,
        gap: JournalGap,
        chain: bool,
    ) {
        self.void_audit = self.void_audit.saturating_add(1);
        match gap {
            JournalGap::FaultChanged if chain => {
                self.audit_fault_changed_chain = self.audit_fault_changed_chain.saturating_add(1);
            }
            JournalGap::FaultChanged => {
                self.audit_fault_changed_reread = self.audit_fault_changed_reread.saturating_add(1);
            }
            JournalGap::H3Loss => {
                self.audit_h3_loss = self.audit_h3_loss.saturating_add(1);
            }
            JournalGap::Discarded => {
                self.audit_discarded = self.audit_discarded.saturating_add(1);
            }
            JournalGap::Malformed => {
                self.audit_malformed = self.audit_malformed.saturating_add(1);
            }
            JournalGap::CounterUnprovable => {
                self.audit_counter_unprovable = self.audit_counter_unprovable.saturating_add(1);
            }
            JournalGap::FaultUnreadable => {
                self.audit_fault_unreadable = self.audit_fault_unreadable.saturating_add(1);
            }
            JournalGap::ResourceUnavailable => {
                self.audit_resource_unavailable = self.audit_resource_unavailable.saturating_add(1);
            }
            _ => {}
        }
    }

    /// A linked-lane re-sync fenced one void.
    pub(in crate::semantics_objects::journal) fn note_resync_void(&mut self) {
        self.void_resync = self.void_resync.saturating_add(1);
    }

    /// A seal refused at the void fence.
    pub(in crate::semantics_objects::journal) fn note_below_fence(&mut self) {
        self.seal_below_fence = self.seal_below_fence.saturating_add(1);
    }

    /// A new key bound past void-fenced siblings.
    pub(in crate::semantics_objects::journal) fn note_sibling_bind(&mut self) {
        self.reentry_sibling_binds = self.reentry_sibling_binds.saturating_add(1);
    }

    /// A fresh incarnation of a dead fenced binding.
    pub(in crate::semantics_objects::journal) fn note_incarnation(&mut self) {
        self.reentry_incarnations = self.reentry_incarnations.saturating_add(1);
    }

    /// A quarantine ended on new object proof.
    pub(in crate::semantics_objects::journal) fn note_quarantine_end(&mut self) {
        self.reentry_quarantine_ends = self.reentry_quarantine_ends.saturating_add(1);
    }

    /// A fenced taint quarantine lifted.
    pub(in crate::semantics_objects::journal) fn note_taint_lift(&mut self) {
        self.reentry_taint_lifts = self.reentry_taint_lifts.saturating_add(1);
    }

    /// A uses-quorum mint.
    pub(in crate::semantics_objects::journal) fn note_uses_quorum(&mut self) {
        self.reentry_uses_quorums = self.reentry_uses_quorums.saturating_add(1);
    }

    pub(in crate::semantics_objects::journal) fn note_contradiction(&mut self, cause: TaintCause) {
        self.contradictions.note(cause);
    }

    pub(in crate::semantics_objects::journal) fn new() -> Self {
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

impl JournalAdapter {
    /// Whether one image is refused future proof: individually
    /// retained, or untracked past taint saturation (the conservative
    /// bounded fallback — an image whose taint could not be recorded
    /// is never silently admitted).
    pub(in crate::semantics_objects::journal) fn is_tainted(&self, image: (u64, u64)) -> bool {
        self.taint.tainted_images().contains(&image)
            || (**self.taint.overflow() && !self.domains.sightings().contains_key(&image))
    }

    /// Taint one image permanently: attestation for it is refused, its keys'
    /// seals are refused, and its staged entries are disposed without proof.
    /// Retained history stays; only future proof for this image ends.
    /// The retained set is capped at the sighting bound; past it, the
    /// overflow latches, the image's sighting is dropped (future
    /// attestation refuses it as unknown), and its existing keys are
    /// tainted directly so their seals still refuse.
    /// Ingest contradiction telemetry for the stop disclosure (counts
    /// only): contradiction counts by kind plus the first taint's
    /// cause. No image identities.
    pub(crate) fn contradiction_diagnosis(&self) -> JournalContradictionDiagnosis {
        self.diagnosis.contradictions
    }

    /// Diagnostic-only (Task 0): count a dispose-side break, but only
    /// on a linked lane — an unlinked (S1-only) lane re-syncs without
    /// moving any fence, so its breaks are not voids. Saturating;
    /// instrumentation only, never authority.
    pub(in crate::semantics_objects::journal) fn note_break_dispose(&mut self) {
        if self
            .session
            .producers()
            .is_some_and(|producers| producers.journal_linked())
        {
            self.diagnosis.break_dispose = self.diagnosis.break_dispose.saturating_add(1);
        }
    }

    /// Diagnostic-only (Task 0): count an ingest-side break, linked
    /// lanes only (see note_break_dispose). Saturating; instrumentation
    /// only, never authority.
    pub(in crate::semantics_objects::journal) fn note_break_ingest(&mut self) {
        if self
            .session
            .producers()
            .is_some_and(|producers| producers.journal_linked())
        {
            self.diagnosis.break_ingest = self.diagnosis.break_ingest.saturating_add(1);
        }
    }

    /// Diagnostic-only (scope round): count a void that ended at least
    /// one Joint feed. The frame calls this once per void (deduped by
    /// fence and gap). Saturating; instrumentation only, never
    /// authority.
    pub(in crate::semantics_objects::journal) fn note_void_ended_joint_feed(&mut self) {
        self.diagnosis.voids_ended_joint_feed =
            self.diagnosis.voids_ended_joint_feed.saturating_add(1);
    }

    /// Diagnostic-only (Task 0): adopt a retired owner's event counters
    /// across joint-owner replacement. Global counters never reset; the
    /// per-key gauges are not carried (they recompute from this owner's
    /// own retained state on read). Instrumentation only, never
    /// authority.
    /// Diagnostic-only Joint re-entry counts: the run-global
    /// re-entry events. Counts only; instrumentation only, never
    /// authority.
    /// Current fallback pass clock (diagnostic row ordinals).
    pub(crate) fn fallback_pass_clock(&self) -> u64 {
        self.domains.fallback_pass()
    }

    pub(crate) fn joint_reentry_counts(&self) -> JointReentryCounts {
        JointReentryCounts {
            sibling_binds: self.diagnosis.reentry_sibling_binds,
            incarnations: self.diagnosis.reentry_incarnations,
            taint_lifts: self.diagnosis.reentry_taint_lifts,
            quarantine_ends: self.diagnosis.reentry_quarantine_ends,
            uses_quorums: self.diagnosis.reentry_uses_quorums,
        }
    }

    pub(crate) fn carry_joint_reentry_counts(&mut self, carried: &JointReentryCounts) {
        self.diagnosis.reentry_sibling_binds = carried.sibling_binds;
        self.diagnosis.reentry_incarnations = carried.incarnations;
        self.diagnosis.reentry_taint_lifts = carried.taint_lifts;
        self.diagnosis.reentry_quarantine_ends = carried.quarantine_ends;
        self.diagnosis.reentry_uses_quorums = carried.uses_quorums;
    }

    pub(crate) fn carry_joint_void_counts(&mut self, carried: &JointVoidCounts) {
        self.diagnosis.break_dispose = carried.break_dispose;
        self.diagnosis.break_ingest = carried.break_ingest;
        self.diagnosis.void_audit = carried.void_audit;
        self.diagnosis.void_resync = carried.void_resync;
        self.diagnosis.seal_below_fence = carried.seal_below_fence;
        self.diagnosis.audit_fault_changed_chain = carried.audit_fault_changed_chain;
        self.diagnosis.audit_fault_changed_reread = carried.audit_fault_changed_reread;
        self.diagnosis.audit_h3_loss = carried.audit_h3_loss;
        self.diagnosis.audit_discarded = carried.audit_discarded;
        self.diagnosis.audit_malformed = carried.audit_malformed;
        self.diagnosis.audit_counter_unprovable = carried.audit_counter_unprovable;
        self.diagnosis.audit_fault_unreadable = carried.audit_fault_unreadable;
        self.diagnosis.audit_resource_unavailable = carried.audit_resource_unavailable;
        self.diagnosis.audit_fault_absorbed_chain = carried.audit_fault_absorbed_chain;
        self.diagnosis.audit_fault_absorbed_reread = carried.audit_fault_absorbed_reread;
        self.diagnosis.voids_ended_joint_feed = carried.voids_ended_joint_feed;
    }

    /// Diagnostic-only (bootstrap arms): count one seal bootstrap refusal arm.
    /// Saturating; instrumentation only, never authority.
    pub(in crate::semantics_objects::journal) fn note_bootstrap_arm(
        &mut self,
        arm: SealBootstrapArm,
    ) {
        let counts = &mut self.diagnosis.seal_bootstrap;
        match arm {
            SealBootstrapArm::Take(refusal) => {
                let index = SealBootstrapCounts::take_index(refusal);
                if let Some(slot) = counts.take_failed.get_mut(index) {
                    *slot = slot.saturating_add(1);
                } else {
                    debug_assert!(false, "take arm index past its table");
                }
            }
            SealBootstrapArm::Reverify(refusal) => {
                let index = SealBootstrapCounts::reverify_index(refusal);
                if let Some(slot) = counts.reverify_failed.get_mut(index) {
                    *slot = slot.saturating_add(1);
                } else {
                    debug_assert!(false, "re-verify arm index past its table");
                }
            }
            SealBootstrapArm::Covers => {
                counts.covers_failed = counts.covers_failed.saturating_add(1);
            }
            SealBootstrapArm::Pin => {
                counts.pin_failed = counts.pin_failed.saturating_add(1);
            }
            SealBootstrapArm::Other => {
                counts.other_failed = counts.other_failed.saturating_add(1);
            }
        }
    }

    /// Diagnostic-only (bootstrap arms): adopt a retired owner's bootstrap-arm
    /// counters across joint-owner replacement. Instrumentation only,
    /// never authority.
    pub(crate) fn carry_seal_bootstrap_counts(&mut self, carried: &SealBootstrapCounts) {
        self.diagnosis.seal_bootstrap = *carried;
    }

    /// Diagnostic-only (bootstrap arms): snapshot the seal bootstrap refusal
    /// arms. Instrumentation only, never authority.
    pub(crate) fn seal_bootstrap_diagnosis(&self) -> SealBootstrapCounts {
        self.diagnosis.seal_bootstrap
    }

    /// Diagnostic-only (seal stages): count one seal-stage gate.
    /// Saturating; instrumentation only, never authority.
    pub(crate) fn note_seal_stage(&mut self, gate: SealStageGate) {
        let counts = &mut self.diagnosis.seal_stages;
        match gate {
            SealStageGate::DomainTainted => {
                counts.domain_tainted = counts.domain_tainted.saturating_add(1);
            }
            SealStageGate::ImageTainted => {
                counts.image_tainted = counts.image_tainted.saturating_add(1);
            }
            SealStageGate::DrainMismatch => {
                counts.drain_mismatch = counts.drain_mismatch.saturating_add(1);
            }
            SealStageGate::DomainEnded => {
                counts.domain_ended = counts.domain_ended.saturating_add(1);
            }
            SealStageGate::ClosureStale => {
                counts.closure_stale = counts.closure_stale.saturating_add(1);
            }
            SealStageGate::FrontierRegression => {
                counts.frontier_regression = counts.frontier_regression.saturating_add(1);
            }
            SealStageGate::BelowFence => {
                counts.below_fence = counts.below_fence.saturating_add(1);
            }
            SealStageGate::UnboundStaging => {
                counts.unbound_staging = counts.unbound_staging.saturating_add(1);
            }
            SealStageGate::AttributionPending => {
                counts.attribution_pending = counts.attribution_pending.saturating_add(1);
            }
            SealStageGate::ClaimUnmatched => {
                counts.claim_unmatched = counts.claim_unmatched.saturating_add(1);
            }
            SealStageGate::FreshBirthNoHistory => {
                counts.fresh_birth_no_history = counts.fresh_birth_no_history.saturating_add(1);
            }
            SealStageGate::FloorsPastFrontier => {
                counts.floors_past_frontier = counts.floors_past_frontier.saturating_add(1);
            }
            SealStageGate::AbandonReturnPending => {
                counts.abandon_return_pending = counts.abandon_return_pending.saturating_add(1);
            }
            SealStageGate::RefusedReturnPending => {
                counts.refused_return_pending = counts.refused_return_pending.saturating_add(1);
            }
            SealStageGate::H3Pending => {
                counts.h3_pending = counts.h3_pending.saturating_add(1);
            }
            SealStageGate::ModelRefused => {
                counts.model_refused = counts.model_refused.saturating_add(1);
            }
            SealStageGate::Success => {
                counts.success = counts.success.saturating_add(1);
            }
            SealStageGate::Stopped => {
                counts.stopped = counts.stopped.saturating_add(1);
            }
            SealStageGate::AdapterInvalidated => {
                counts.adapter_invalidated = counts.adapter_invalidated.saturating_add(1);
            }
            SealStageGate::ResourceUnavailable => {
                counts.resource_unavailable = counts.resource_unavailable.saturating_add(1);
            }
            SealStageGate::CutExhausted => {
                counts.cut_exhausted = counts.cut_exhausted.saturating_add(1);
            }
        }
    }

    /// Diagnostic-only (seal stages): adopt a retired owner's
    /// seal-stage counters across joint-owner replacement.
    /// Instrumentation only, never authority.
    pub(crate) fn carry_seal_stage_counts(&mut self, carried: &SealStageCounts) {
        // Gauges are recomputed at diagnosis; only counters carry.
        let gauges = (
            self.diagnosis.seal_stages.open_staged,
            self.diagnosis.seal_stages.refused_staged,
            self.diagnosis.seal_stages.claims_held,
        );
        self.diagnosis.seal_stages = *carried;
        self.diagnosis.seal_stages.open_staged = gauges.0;
        self.diagnosis.seal_stages.refused_staged = gauges.1;
        self.diagnosis.seal_stages.claims_held = gauges.2;
    }

    /// Diagnostic-only (seal stages): snapshot the per-stage seal
    /// gates with current staging gauges. Instrumentation only,
    /// never authority.
    pub(crate) fn seal_stage_diagnosis(&self) -> SealStageCounts {
        let mut counts = self.diagnosis.seal_stages;
        counts.open_staged = self.staged.open().len() as u64;
        counts.refused_staged = self.staged.refused().len() as u64;
        counts.claims_held = self.claim_store.claim_count() as u64;
        counts
    }

    /// Diagnostic-only (Task 0 plus the scope-round split): snapshot
    /// the run-global event counters without scanning any key.
    /// Retirement adopts this; verbose diagnostics read the full
    /// diagnosis below. Instrumentation only, never authority.
    pub(crate) fn joint_void_counts(&self) -> JointVoidCounts {
        JointVoidCounts {
            break_dispose: self.diagnosis.break_dispose,
            break_ingest: self.diagnosis.break_ingest,
            void_audit: self.diagnosis.void_audit,
            void_resync: self.diagnosis.void_resync,
            seal_below_fence: self.diagnosis.seal_below_fence,
            audit_fault_changed_chain: self.diagnosis.audit_fault_changed_chain,
            audit_fault_changed_reread: self.diagnosis.audit_fault_changed_reread,
            audit_h3_loss: self.diagnosis.audit_h3_loss,
            audit_discarded: self.diagnosis.audit_discarded,
            audit_malformed: self.diagnosis.audit_malformed,
            audit_counter_unprovable: self.diagnosis.audit_counter_unprovable,
            audit_fault_unreadable: self.diagnosis.audit_fault_unreadable,
            audit_resource_unavailable: self.diagnosis.audit_resource_unavailable,
            audit_fault_absorbed_chain: self.diagnosis.audit_fault_absorbed_chain,
            audit_fault_absorbed_reread: self.diagnosis.audit_fault_absorbed_reread,
            voids_ended_joint_feed: self.diagnosis.voids_ended_joint_feed,
        }
    }

    /// Diagnostic-only Joint void telemetry (Task 0): break source
    /// counts, below-fence seal endings, and per-key gauges computed
    /// from retained state. Counts only; no identities. Readonly;
    /// instrumentation only, never authority.
    pub(crate) fn joint_void_diagnosis(&self) -> JointVoidDiagnosis {
        let mut refused = 0u64;
        let mut tainted = 0u64;
        let mut pending = 0u64;
        for (key, state) in self.domains.key_states() {
            if state.refused {
                refused = refused.saturating_add(1);
            }
            if state.tainted || self.is_tainted((key.cookie, key.exec)) {
                tainted = tainted.saturating_add(1);
            }
            if state.bootstraps.is_empty() {
                pending = pending.saturating_add(1);
            }
        }
        let counts = self.joint_void_counts();
        JointVoidDiagnosis {
            break_dispose: counts.break_dispose,
            break_ingest: counts.break_ingest,
            void_audit: counts.void_audit,
            void_resync: counts.void_resync,
            seal_below_fence: counts.seal_below_fence,
            audit_fault_changed_chain: counts.audit_fault_changed_chain,
            audit_fault_changed_reread: counts.audit_fault_changed_reread,
            audit_h3_loss: counts.audit_h3_loss,
            audit_discarded: counts.audit_discarded,
            audit_malformed: counts.audit_malformed,
            audit_counter_unprovable: counts.audit_counter_unprovable,
            audit_fault_unreadable: counts.audit_fault_unreadable,
            audit_resource_unavailable: counts.audit_resource_unavailable,
            audit_fault_absorbed_chain: counts.audit_fault_absorbed_chain,
            audit_fault_absorbed_reread: counts.audit_fault_absorbed_reread,
            voids_ended_joint_feed: counts.voids_ended_joint_feed,
            keys_total: self.domains.key_states().len() as u64,
            keys_refused: refused,
            keys_tainted: tainted,
            keys_pending: pending,
        }
    }
}
