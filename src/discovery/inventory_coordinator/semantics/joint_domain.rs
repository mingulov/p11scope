//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics.rs

use super::*;

owned_state! {
    /// Native domains whose semantic authority ended for good.
    pub(crate) struct JointDomains {
        /// Detailed domains whose semantic authority ended permanently
        /// (cut/writeback/counter failure): new batches refuse, broad
        /// Inventory continues.
        refused_semantic_domains: HashSet<NativeDomainId>,
    }
}

impl JointDomains {
    pub(crate) fn new() -> Self {
        Self {
            refused_semantic_domains: HashSet::new(),
        }
    }

    pub(crate) fn has_ended(&self, domain: NativeDomainId) -> bool {
        self.refused_semantic_domains.contains(&domain)
    }

    /// The domain's semantic authority ended; it never comes back.
    pub(crate) fn end(&mut self, domain: NativeDomainId) {
        self.refused_semantic_domains.insert(domain);
    }
}

/// Why a domain retire refused. Every variant leaves the live
/// namespace untouched: pending work stays live, and a foreign
/// completion retires nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointRetireRefusal {
    /// The completion names no live finalizer namespace.
    NotLiveDomain,
    /// A quantum or drop is still staged: drain first, then retire.
    PendingWork,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// DR37 wind-down gate: whether the domain's finalizer namespace
    /// still holds unpublished work that needs its validating lane. A
    /// staged quantum always needs the lane (it still requires its
    /// audited finalization/drop). Staged h3 evidence does not hold
    /// this shared gate: every finalized batch stages it, and only the
    /// Joint seal audit takes it, so a legacy lane would never wind
    /// down; Joint lanes refuse retire on it through
    /// `retire_joint_domain_with_lane`. A drop
    /// shadow needs the lane only while the domain stays live: once
    /// the domain is permanently refused, its terminal loss is
    /// disposable without restoring positives, so the wind-down
    /// releases the lane and the retire below disposes the shadow
    /// with the namespace. Staged h9 ledger entries also need the
    /// lane: retiring replaces the joint owner they charge against.
    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): called by the driver wind-down.
    pub(crate) fn joint_domain_has_pending_work(&self, domain: NativeDomainId) -> bool {
        if self.joint_capture.ledger().staged() != 0 {
            return true;
        }
        self.semantic_finalizer.as_ref().is_some_and(|state| {
            state.domain == domain
                && (state.pending_semantic.is_some()
                    || (state.pending_drop.is_some() && !self.joint_domain.has_ended(domain)))
        })
    }

    /// Retire one genuinely completed domain for the next (D5): the
    /// native completion names the live finalizer namespace, which
    /// must be quiescent (no staged quantum, and no pending drop
    /// unless the domain is already permanently refused, whose
    /// terminal shadow disposes with the namespace without restoring
    /// positives); refused batches publish their terminal negatives
    /// at refusal, so existing claims are already unknown by
    /// disposal. Other pending work refuses and the namespace stays
    /// live. Every refusal hands the completion back with the reason:
    /// the source delivers once, so a retryable refusal preserves the
    /// authority required to retry. Retire removes the domain's bindings,
    /// refusal-only history and successor reservations (other
    /// domains' entries preserved), clears its tail markers, drops
    /// the finalizer namespace (including its seal admission: no
    /// cross-domain grant reuse), refuses the domain permanently, and
    /// `mem::replace`s the joint owner with a fresh one (the old
    /// ledger's exact charges refund by drop; no counter resets).
    /// Adapter positions are stream/Session-local and correctly
    /// restart; global counters never reset.
    ///
    /// Seal-drained callers retire through
    /// `retire_joint_domain_with_lane`, which refuses while h3
    /// evidence, staged h9 entries or the lane's joint frame are
    /// still live; this entry keeps the namespace-quiescence gate.
    /// Legacy lanes have no seal audit to drain h3, so their evidence
    /// drops with the namespace here, as before the Joint path.
    #[cfg_attr(not(test), allow(dead_code))] // STAGED (DR37): called by the driver on completion.
    pub(crate) fn retire_joint_domain(
        &mut self,
        completion: SessionNativeCompletion,
    ) -> Result<(), (SessionNativeCompletion, JointRetireRefusal)> {
        let domain = completion.domain();
        let live = self
            .semantic_finalizer
            .as_ref()
            .is_some_and(|state| state.domain == domain);
        if !live {
            return Err((completion, JointRetireRefusal::NotLiveDomain));
        }
        let quiescent = self.semantic_finalizer.as_ref().is_some_and(|state| {
            state.pending_semantic.is_none()
                && (state.pending_drop.is_none() || self.joint_domain.has_ended(domain))
        });
        if !quiescent {
            return Err((completion, JointRetireRefusal::PendingWork));
        }
        let removed = self.semantic_bindings.retire_domain(domain);
        self.semantic_tail
            .retain_image_proofs(|image_domain, _| image_domain != domain);
        for caller in &removed {
            self.semantic_tail.forget_caller(*caller);
        }
        self.semantic_finalizer = None;
        self.forget_late_bindings(domain);
        self.joint_domain.end(domain);
        // Diagnostic-only (Task 0 plus the scope-round split): the
        // void counters are run-global and never reset, so the
        // replacement owner adopts them. The snapshot copies all
        // fourteen counters directly, without the per-key gauge scan
        // the full diagnosis runs.
        let carried = self.joint_capture.adapter().joint_void_counts();
        let carried_bootstrap = self.joint_capture.adapter().seal_bootstrap_diagnosis();
        let carried_stages = self.joint_capture.adapter().seal_stage_diagnosis();
        let carried_reentry = self.joint_capture.adapter().joint_reentry_counts();
        self.joint_capture =
            crate::semantics_objects::journal::joint_driver::JointCaptureOwner::new(
                crate::semantics_objects::journal::JournalLimits::policy(),
                self.registry.semantic_storage_reserver(),
            );
        self.joint_capture
            .adapter_mut()
            .carry_joint_void_counts(&carried);
        self.joint_capture
            .adapter_mut()
            .carry_joint_reentry_counts(&carried_reentry);
        self.joint_capture
            .adapter_mut()
            .carry_seal_bootstrap_counts(&carried_bootstrap);
        self.joint_capture
            .adapter_mut()
            .carry_seal_stage_counts(&carried_stages);
        Ok(())
    }

    /// Seal-drained retirement: refuse `PendingWork`, returning the
    /// completion unchanged, while the joint ledger still stages h9
    /// entries, the validating lane still holds a joint frame, h3
    /// evidence is still staged, or the domain still has pending work. A drained domain
    /// delegates to `retire_joint_domain`, which reports a foreign
    /// completion as `NotLiveDomain`.
    #[cfg_attr(not(test), allow(dead_code))] // STAGED: the promotion driver wires the lane; tests exercise it.
    pub(crate) fn retire_joint_domain_with_lane(
        &mut self,
        lane: &AttestedSemanticLane,
        completion: SessionNativeCompletion,
    ) -> Result<(), (SessionNativeCompletion, JointRetireRefusal)> {
        let domain = completion.domain();
        let h3_pending = self
            .semantic_finalizer
            .as_ref()
            .is_some_and(|state| state.domain == domain && state.h3_pending.is_some());
        if self.joint_capture.ledger().staged() != 0
            || lane.has_joint_frame()
            || h3_pending
            || self.joint_domain_has_pending_work(domain)
        {
            return Err((completion, JointRetireRefusal::PendingWork));
        }
        self.retire_joint_domain(completion)
    }

    /// Tests-only shorthand for
    /// [`Self::record_scan_refusals_gap_with_overflow`] with zero
    /// overflow. Production always routes through the shared entry so
    /// the cap note cannot be dropped by a stale call site.
    #[cfg(test)]
    pub(crate) fn record_scan_refusals_gap(&mut self, counts: &[u64; 12]) {
        self.record_scan_refusals_gap_with_overflow(counts, 0);
    }

    /// One aggregate gap for lifetime semantic scan/refresh refusals,
    /// with per-reason finite labels and counts, plus an `(N not
    /// settled: ledger full)` note when `overflow` refusals counted
    /// past the settle-ledger cap. Nothing is recorded when no scan
    /// ever refused. Counts only; no pids, paths or payloads.
    pub(crate) fn record_scan_refusals_gap_with_overflow(
        &mut self,
        counts: &[u64; 12],
        overflow: u64,
    ) {
        let Some(reason) =
            crate::inventory_semantics::scan_refusals_gap_reason_with_overflow(counts, overflow)
        else {
            return;
        };
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "semantic scan refused".into(),
            reason,
            budget: None,
            units: None,
        });
    }

    /// A failed fresh membership proof is a persistent suspension, not only
    /// a one-publication loss marker. History retains its original custody.
    pub(crate) fn suspend_semantic_scope_except(&mut self, allowed: &BTreeSet<CallerId>) {
        let mut changed = false;
        for binding in &mut self.semantic_bindings.bindings {
            if (binding.scope_current || !binding.suspension_cut)
                && !allowed.contains(&binding.caller)
            {
                changed |= binding.scope_current || binding.suspension_cut;
                binding.scope_current = false;
                binding.suspension_cut = false;
                self.registry.note_member_unscanned(binding.caller);
                self.semantic_tail.physically_uncertain(binding.caller);
            }
        }
        if changed {
            self.semantic_bindings.bump_revision();
        }
    }
}
