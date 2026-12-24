//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// The diagnostics recorder and what it could not read.
    pub(crate) struct DiagnosticsState {
        diagnostics: Option<Recorder>,
        diagnostic_native_unavailable: bool,
    }
}

impl DiagnosticsState {
    pub(crate) fn new() -> Self {
        Self {
            diagnostics: None,
            diagnostic_native_unavailable: false,
        }
    }

    /// Whether this run records diagnostics.
    pub(crate) fn is_on(&self) -> bool {
        self.diagnostics.is_some()
    }

    pub(crate) fn recorder(&mut self) -> Option<&mut Recorder> {
        self.diagnostics.as_mut()
    }
}

/// Audit-subject telemetry (diagnostics): staging marks committed,
/// ingested-quantum audits run, and audit refusals split by whether
/// a running re-arm had happened yet. Counts only; no identities.
/// Disclosed on stderr when verbose text is requested and as the
/// additive `joint_audit_subjects` JSON key, never a contract.
/// Instrumentation only: it changes no Joint decision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct JointAuditSubjectDiagnosis {
    /// Staging marks that committed.
    pub(crate) marks: u64,
    /// Ingested-quantum audits run.
    pub(crate) audits: u64,
    /// Audit refusals before the first running re-arm.
    pub(crate) refusals_before_first_rearm: u64,
    /// Audit refusals after the first running re-arm.
    pub(crate) refusals_after_first_rearm: u64,
}

impl JointAuditSubjectDiagnosis {
    /// No mark, audit or refusal observed yet.
    pub(crate) fn is_empty(&self) -> bool {
        self.marks == 0
            && self.audits == 0
            && self.refusals_before_first_rearm == 0
            && self.refusals_after_first_rearm == 0
    }
}

/// The end of a withheld-calls gap: why the calls were not added, where the
/// cause is one the reader can act on.
pub(super) fn withheld_why(reason: DiagnosticReason) -> &'static str {
    match reason {
        DiagnosticReason::CaptureStopped => {
            "; they were read when the counting had ended or before their owner was proven again"
        }
        DiagnosticReason::CaptureLoss => {
            "; records of the kernel were lost or the watch was not proven, so it is not proven whose they are"
        }
        DiagnosticReason::IdentityChanged => {
            "; the process ended or ran another program since the last counted reading"
        }
        _ => "",
    }
}

fn diagnostic_revocation_reason(cause: RevocationCause) -> Option<DiagnosticReason> {
    Some(match cause {
        RevocationCause::None => return None,
        RevocationCause::ProvenShared => DiagnosticReason::SharedOwner,
        RevocationCause::ProvenAbsence => DiagnosticReason::ProvenAbsence,
        RevocationCause::DifferentSole => DiagnosticReason::DifferentSoleOwner,
        RevocationCause::MembersFilter => DiagnosticReason::MembersFilter,
        RevocationCause::InvalidSlot => DiagnosticReason::InvalidSlot,
        RevocationCause::InvalidEdge => DiagnosticReason::InvalidEdge,
        RevocationCause::AuthorityFailure => DiagnosticReason::AuthorityFailure,
    })
}

pub(super) fn diagnostic_binding_reason(reason: UnboundReason) -> DiagnosticReason {
    match reason {
        UnboundReason::CookieUnavailable
        | UnboundReason::ExecCoverageGap
        | UnboundReason::ClocksIncomparable
        | UnboundReason::EvidenceIncomplete => DiagnosticReason::BindingUnproven,
        UnboundReason::LifecycleLoss => DiagnosticReason::CaptureLoss,
        UnboundReason::Capacity => DiagnosticReason::BudgetRefused,
        UnboundReason::NoLiveCaller
        | UnboundReason::CallerExited
        | UnboundReason::CookieMismatch
        | UnboundReason::BeforeAdmission
        | UnboundReason::ExecAfterAdmission
        | UnboundReason::ExecAmbiguous
        | UnboundReason::ExecTransition => DiagnosticReason::IdentityChanged,
    }
}

pub(super) fn nonzero_ref(seq: u64) -> Option<u64> {
    (seq != 0).then_some(seq)
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(crate) fn take_diagnostics(
        &mut self,
        outcome: DiagnosticOutcome,
    ) -> Option<FinishedDiagnostics> {
        self.diag
            .diagnostics
            .take()
            .map(|recorder| recorder.finish(outcome))
    }

    pub(crate) fn enable_diagnostics(&mut self, config: DiagnosticConfig) -> Result<(), InitError> {
        self.diag.diagnostics = Some(Recorder::try_new(config)?);
        Ok(())
    }

    pub(crate) fn note_diagnostics_native_unavailable(&mut self) {
        if let Some(recorder) = &mut self.diag.diagnostics
            && !self.diag.diagnostic_native_unavailable
        {
            let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
            record.reason = Some(DiagnosticReason::NativeUnavailable);
            recorder.record(record);
            self.diag.diagnostic_native_unavailable = true;
        }
    }

    pub(super) fn diagnostic_identity(&self, record: &mut DiagnosticRecord, caller: CallerId) {
        record.caller = Some(caller.0);
        if let Some(caller) = self.adapter.record(caller) {
            record.pid = Some(caller.pid);
            record.incarnation = Some(u64::from(caller.incarnation));
        } else {
            record.context_unavailable = true;
        }
    }

    pub(super) fn diagnostic_count_record(
        &self,
        key: PairKey,
        caller: CallerId,
        observation: PairCount,
        base: u64,
        staged: u64,
        since: u64,
    ) -> DiagnosticRecord {
        let recovery = self.recovery.of(&key);
        let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision)
            .with_pair(key.diagnostic_key())
            .with_private_ids(
                None,
                recovery.and_then(|recovery| recovery.epoch().map(|epoch| epoch.0)),
                None,
            );
        self.diagnostic_identity(&mut record, caller);
        record.absolute = Some(observation.count);
        record.base = Some(base);
        record.staged = Some(staged);
        record.after = Some(base);
        record.through = Some(observation.count);
        record.pre = Some(observation.anchor_ns);
        record.post = Some(observation.last_ns);
        record.baseline_pre = (base != 0).then_some(since);
        record.fence = recovery.and_then(|recovery| recovery.fence().map(|read| read.count));
        record.observation_ref = nonzero_ref(observation.diagnostic_observation);
        record.transition_ref = recovery
            .and_then(|recovery| nonzero_ref(recovery.diagnostic.transition_ref))
            .or_else(|| nonzero_ref(observation.diagnostic_transition));
        // Ordinary targets retain PRE only; a matching immutable recovery fence
        // also retains the genuine read POST. Never infer it from newer counts.
        if let Some(fence) = recovery.and_then(|recovery| recovery.fence())
            && fence.count == base
            && fence.anchor_ns == since
        {
            record.baseline_pre = Some(fence.anchor_ns);
            record.baseline_post = Some(fence.last_ns);
        }
        record.context_unavailable = record.pid.is_none()
            || record.observation_ref.is_none()
            || base != 0 && record.baseline_post.is_none();
        record
    }

    pub(super) fn diagnostic_raw_count(
        &mut self,
        key: PairKey,
        pid: Option<u32>,
        origin: ReadOrigin,
        count: u64,
        interval: (u64, u64),
        valid: bool,
    ) {
        if self.diag.diagnostics.is_none() {
            return;
        }
        let previous = self.pairs.held(&key).copied();
        let reason = if previous.is_some_and(|held| count < held.count) {
            Some(DiagnosticReason::StaleObservation)
        } else if !valid {
            Some(DiagnosticReason::CountInvalid)
        } else {
            None
        };
        if previous.is_some_and(|held| held.diagnostic_last_raw == Some(count)) {
            if let Some(reason) = reason {
                self.diag
                    .diagnostics
                    .as_mut()
                    .expect("enabled recorder")
                    .note_reason(reason);
            }
            return;
        }
        let caller = match self.pairs.target(&key) {
            Some(
                PairTarget::Bound { caller, .. }
                | PairTarget::Pending { caller, .. }
                | PairTarget::Suspended { caller, .. },
            ) => Some(*caller),
            _ => None,
        };
        let mut record =
            DiagnosticRecord::new(DiagnosticKind::CountObservation).with_pair(key.diagnostic_key());
        record.pid = pid;
        if let Some(caller) = caller {
            self.diagnostic_identity(&mut record, caller);
        }
        record.origin = Some(origin);
        record.absolute = Some(count);
        let (pre, post) = interval;
        record.pre = Some(pre);
        record.post = Some(post);
        record.reason = reason;
        let seq = self
            .diag
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record_changed(previous.and_then(|held| held.diagnostic_last_raw), record)
            .unwrap_or(0);
        self.pairs.note_diagnosed_count(&key, count, seq);
    }

    pub(super) fn diagnostic_recovery_decision(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        reason: DiagnosticReason,
        held: Option<PairCount>,
        decision: DiagnosticDecision,
    ) {
        if self.diag.diagnostics.is_none() {
            return;
        }
        let state = (
            reason,
            decision,
            held.map_or(0, |held| held.diagnostic_observation),
            recovery.watermark(),
            recovery.fence().map_or(0, |read| read.count),
        );
        if recovery.diagnostic.wait == Some(state) {
            self.diag
                .diagnostics
                .as_mut()
                .expect("enabled recorder")
                .note_reason(reason);
            return;
        }
        let mut record = if let Some(held) = held {
            self.diagnostic_count_record(
                key,
                recovery.caller(),
                held,
                recovery.watermark(),
                recovery.watermark(),
                recovery.fence().map_or(0, |read| read.anchor_ns),
            )
        } else {
            let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision)
                .with_pair(key.diagnostic_key());
            self.diagnostic_identity(&mut record, recovery.caller());
            record.context_unavailable = true;
            record
        };
        record = record.with_private_ids(None, recovery.epoch().map(|epoch| epoch.0), None);
        record.fence = recovery.fence().map(|read| read.count);
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        record.decision = Some(decision);
        record.reason = Some(reason);
        self.diag
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record);
        recovery.diagnostic.wait = Some(state);
    }

    pub(super) fn diagnostic_recovery_wait(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        reason: DiagnosticReason,
        held: Option<PairCount>,
    ) {
        self.diagnostic_recovery_decision(key, recovery, reason, held, DiagnosticDecision::Pending);
    }

    pub(super) fn diagnostic_ownership(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        candidate: &CurrentCandidates,
        revocation_cause: RevocationCause,
        last_cause: RevocationCause,
        raw_sequence: u64,
    ) {
        if self.diag.diagnostics.is_none() {
            return;
        }
        let (eligibility, module, epoch, interval, reason) = match candidate {
            CurrentCandidates::Unknown => (
                Eligibility::Unknown,
                None,
                None,
                None,
                diagnostic_revocation_reason(last_cause)
                    .or_else(|| diagnostic_revocation_reason(revocation_cause))
                    .unwrap_or(DiagnosticReason::OwnershipUnknown),
            ),
            CurrentCandidates::Shared => (
                Eligibility::SharedOwner,
                None,
                None,
                None,
                DiagnosticReason::SharedOwner,
            ),
            CurrentCandidates::Sole {
                module,
                epoch,
                scan,
            } => (
                Eligibility::SoleOwner,
                self.registry.module_id_for(module),
                Some(epoch.0),
                Some((scan.started_ns(), scan.finished_ns())),
                if last_cause == RevocationCause::DifferentSole {
                    DiagnosticReason::DifferentSoleOwner
                } else {
                    DiagnosticReason::SoleOwner
                },
            ),
        };
        let state = (eligibility, module, epoch, reason);
        if recovery.diagnostic.ownership == Some(state) {
            return;
        }
        let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition)
            .with_pair(key.diagnostic_key())
            .with_private_ids(None, epoch, None);
        self.diagnostic_identity(&mut record, recovery.caller());
        record.reason = Some(reason);
        record.prior_eligibility = recovery.diagnostic.ownership.map(|state| state.0);
        record.new_eligibility = Some(eligibility);
        record.module = module.map(|module| module.0);
        record.base = Some(recovery.watermark());
        record.checkpoint = Some(recovery.ordinary_checkpoint());
        record.sequence = Some(raw_sequence);
        record.fence = recovery.fence().map(|read| read.count);
        if recovery.epoch().map(|epoch| epoch.0) != epoch {
            record.fence = None;
            record.context_unavailable = true;
        }
        if let Some((pre, post)) = interval {
            record.baseline_pre = Some(pre);
            record.baseline_post = Some(post);
        }
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        recovery.diagnostic.transition_ref = self
            .diag
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record)
            .unwrap_or(0);
        recovery.diagnostic.ownership = Some(state);
        recovery.diagnostic.wait = None;
    }

    pub(super) fn diagnostic_recovery_selection(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        proven: bool,
    ) {
        if self.diag.diagnostics.is_none() {
            return;
        }
        let state = (
            recovery.epoch().map(|epoch| epoch.0),
            recovery.fence().map_or(0, |read| read.count),
            proven,
        );
        if recovery.diagnostic.selection == Some(state) {
            return;
        }
        let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition)
            .with_pair(key.diagnostic_key())
            .with_private_ids(None, state.0, None);
        self.diagnostic_identity(&mut record, recovery.caller());
        record.reason = Some(if proven {
            DiagnosticReason::SoleOwner
        } else {
            // Name what armed this fence: the revocation that broke
            // ordinary continuity for this pair, when one is recorded.
            diagnostic_revocation_reason(
                self.pairs
                    .ownership()
                    .revocation_cause(recovery.caller(), key.object),
            )
            .unwrap_or(DiagnosticReason::OwnershipTransition)
        });
        record.prior_eligibility = recovery.diagnostic.selection.map(|state| {
            if state.2 {
                Eligibility::SoleOwner
            } else {
                Eligibility::Unproven
            }
        });
        record.new_eligibility = Some(if proven {
            Eligibility::SoleOwner
        } else {
            Eligibility::Unproven
        });
        record.base = Some(recovery.watermark());
        record.fence = nonzero_ref(state.1);
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        if let Some(scan) = &recovery.scan() {
            record.baseline_pre = Some(scan.started_ns());
            record.baseline_post = Some(scan.finished_ns());
        }
        if let Some(read) = recovery.fence() {
            record.absolute = Some(read.count);
            record.pre = Some(read.anchor_ns);
            record.post = Some(read.last_ns);
            record.observation_ref = nonzero_ref(read.diagnostic_observation);
        } else {
            record.context_unavailable = true;
        }
        recovery.diagnostic.transition_ref = self
            .diag
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record)
            .unwrap_or(0);
        recovery.diagnostic.selection = Some(state);
    }

    pub(super) fn diagnostic_pending_refusal(
        &mut self,
        key: PairKey,
        caller: CallerId,
        observation: PairCount,
        base: u64,
        since: u64,
        reason: DiagnosticReason,
    ) {
        if self.diag.diagnostics.is_none() {
            return;
        }
        let state = (reason, observation.count, base);
        if self
            .pairs
            .held(&key)
            .is_some_and(|held| held.diagnostic_refusal == Some(state))
        {
            self.diag
                .diagnostics
                .as_mut()
                .expect("enabled recorder")
                .note_reason(reason);
            return;
        }
        let mut record = self.diagnostic_count_record(key, caller, observation, base, base, since);
        record.decision = Some(DiagnosticDecision::Rejected);
        record.reason = Some(reason);
        self.diag
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record);
        self.pairs.note_diagnosed_refusal(&key, state);
    }

    pub(super) fn diagnostic_pending_result(
        &mut self,
        pending_id: u64,
        pending: &PendingCountObservation,
        outcome: Option<&PendingCountOutcome>,
    ) {
        if self.diag.diagnostics.is_none() {
            return;
        }
        let mut record = self
            .diagnostic_count_record(
                pending.key,
                pending.caller,
                pending.observation,
                pending.diagnostic.map_or(0, |diagnostic| diagnostic.base),
                pending.diagnostic.map_or(0, |diagnostic| diagnostic.staged),
                pending.diagnostic.map_or(0, |diagnostic| diagnostic.since),
            )
            .with_private_ids(
                None,
                match pending.origin {
                    PendingCountOrigin::Recovered(epoch) => Some(epoch.0),
                    _ => None,
                },
                Some(pending_id),
            );
        if let Some(diagnostic) = pending.diagnostic {
            record.fence = nonzero_ref(diagnostic.fence);
            record.baseline_post = nonzero_ref(diagnostic.baseline_post);
            record.transition_ref = nonzero_ref(diagnostic.transition_ref);
            record.context_unavailable = record.pid.is_none()
                || record.observation_ref.is_none()
                || diagnostic.base != 0 && record.baseline_post.is_none();
        } else {
            record.base = None;
            record.staged = None;
            record.after = None;
            record.baseline_pre = None;
            record.fence = None;
            record.transition_ref = None;
            record.context_unavailable = true;
        }
        match outcome {
            Some(PendingCountOutcome::Placed { module }) => {
                record.kind = DiagnosticKind::Publication;
                record.decision = Some(DiagnosticDecision::Placed);
                record.reason = Some(DiagnosticReason::SoleOwner);
                record.module = self.registry.module_id_for(module).map(|module| module.0);
                record.edge_total = self
                    .registry
                    .module_id_for(module)
                    .and_then(|module| self.registry.edge(pending.caller, module))
                    .map(|edge| edge.entry_count);
            }
            Some(PendingCountOutcome::Rejected { reason }) => {
                record.decision = Some(DiagnosticDecision::Rejected);
                record.reason = Some(match reason {
                    PendingRejection::Ambiguous => DiagnosticReason::SharedOwner,
                    PendingRejection::NoEdge => DiagnosticReason::OwnershipUnknown,
                });
            }
            Some(PendingCountOutcome::Unadmitted { module }) => {
                record.decision = Some(DiagnosticDecision::Pending);
                record.reason = Some(DiagnosticReason::NotAdmitted);
                record.module = self.registry.module_id_for(module).map(|module| module.0);
            }
            None => {
                record.decision = Some(DiagnosticDecision::Rejected);
                record.reason = Some(DiagnosticReason::StaleDecision);
            }
        }
        self.diag
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record);
    }

    pub(super) fn diagnostic_withheld(
        &mut self,
        key: PairKey,
        recovery: &PairRecovery,
        after: u64,
        through: u64,
        reason: DiagnosticReason,
        read: Option<PairCount>,
    ) {
        if self.diag.diagnostics.is_none() || through <= after {
            return;
        }
        let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision)
            .with_pair(key.diagnostic_key())
            .with_private_ids(None, recovery.epoch().map(|epoch| epoch.0), None);
        self.diagnostic_identity(&mut record, recovery.caller());
        record.decision = Some(DiagnosticDecision::Withheld);
        record.reason = Some(reason);
        record.base = Some(after);
        record.after = Some(after);
        record.through = Some(through);
        record.fence = recovery.fence().map(|read| read.count);
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        if let Some(read) = read {
            record.absolute = Some(read.count);
            record.pre = Some(read.anchor_ns);
            record.post = Some(read.last_ns);
            record.observation_ref = nonzero_ref(read.diagnostic_observation);
        }
        record.context_unavailable = true;
        self.diag
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record);
    }

    /// Joint-seal outcomes by progress kind (diagnostics).
    pub(crate) fn seal_diagnosis(&self) -> semantics::SealDiagnosis {
        self.joint_commit.seal_outcomes()
    }

    /// Ingest contradiction counts by kind plus the first taint's
    /// cause (diagnostics).
    pub(crate) fn contradiction_diagnosis(
        &self,
    ) -> crate::semantics_objects::journal::JournalContradictionDiagnosis {
        self.joint_capture.adapter().contradiction_diagnosis()
    }

    /// Joint void telemetry: break sources, below-fence endings and
    /// per-key gauges (diagnostics, Task 0).
    pub(crate) fn joint_void_diagnosis(
        &self,
    ) -> crate::semantics_objects::journal::JointVoidDiagnosis {
        self.joint_capture.adapter().joint_void_diagnosis()
    }

    /// The last lane-release decoder snapshot (`None` means unknown),
    /// for the verbose tails once the seated lane no longer reads.
    pub(crate) fn joint_decoder_diagnosis(&self) -> Option<u64> {
        self.joint_disclosure.released_decoder_malformed()
    }

    /// Joint re-entry telemetry: sibling binds past fenced siblings,
    /// fresh incarnations minted, and fenced taint quarantines lifted
    /// (diagnostics).
    pub(crate) fn joint_reentry_diagnosis(
        &self,
    ) -> crate::semantics_objects::journal::JointReentryCounts {
        self.joint_capture.adapter().joint_reentry_counts()
    }

    /// Seal bootstrap telemetry: which bootstrap check refused a
    /// seal, by arm (bootstrap-arm diagnostics).
    pub(crate) fn joint_seal_bootstrap_diagnosis(
        &self,
    ) -> crate::semantics_objects::journal::SealBootstrapCounts {
        self.joint_capture.adapter().seal_bootstrap_diagnosis()
    }

    /// Seal-stage telemetry: which gate refused, waited or passed
    /// each seal, plus staging gauges (seal-stage diagnostics).
    pub(crate) fn joint_seal_stage_diagnosis(
        &self,
    ) -> crate::semantics_objects::journal::SealStageCounts {
        self.joint_capture.adapter().seal_stage_diagnosis()
    }

    /// First failing audit conjunct for a marked S1-only subject, if
    /// any (diagnostics): re-reads live adapter state at the refused
    /// quantum's frontier, so the verbose audit-refusal line names
    /// which check disagreed with the mark.
    pub(crate) fn joint_s1only_mismatch_detail(
        &self,
        frontier: crate::semantics_objects::journal::ConsumptionOrdinal,
    ) -> Option<&'static str> {
        self.joint_capture
            .adapter()
            .s1only_subject_mismatch_detail(frontier)
    }

    /// Audit-subject telemetry: marks, audits and refusals split by
    /// the first running re-arm (diagnostics).
    pub(crate) fn joint_audit_subject_diagnosis(&self) -> JointAuditSubjectDiagnosis {
        self.joint_audit.diagnosis()
    }

    /// First birth-registration `Capacity` arm and table sizes
    /// (diagnostics).
    pub(crate) fn first_birth_capacity(
        &self,
    ) -> Option<crate::discovery::caller_registry::instance_input::BirthCapacityLatch> {
        self.registry().first_birth_capacity()
    }
}
