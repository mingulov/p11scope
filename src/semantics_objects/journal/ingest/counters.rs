//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ingest.rs

use super::*;

impl JournalAdapter {
    /// Whether one image is refused future proof: individually
    /// retained, or untracked past taint saturation (the conservative
    /// bounded fallback — an image whose taint could not be recorded
    /// is never silently admitted).
    pub(in crate::semantics_objects::journal) fn is_tainted(&self, image: (u64, u64)) -> bool {
        self.taint.tainted_images.contains(&image)
            || (*self.taint.taint_overflow && !self.domains.sightings.contains_key(&image))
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
            .resource_producers
            .as_ref()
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
            .resource_producers
            .as_ref()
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
        self.domains.fallback_pass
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
        counts.open_staged = self.staged.open.len() as u64;
        counts.refused_staged = self.staged.refused.len() as u64;
        counts.claims_held = self.claim_store.claim_counts as u64;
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
        for (key, state) in &self.domains.keys {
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
            keys_total: self.domains.keys.len() as u64,
            keys_refused: refused,
            keys_tainted: tainted,
            keys_pending: pending,
        }
    }
}
