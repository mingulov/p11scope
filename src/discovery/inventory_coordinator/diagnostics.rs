//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The capture-owned handle table, shared: per-pass diagnostics
    /// render [`HandleTable::diagnostic_line`] through here.
    pub(crate) fn handle_table(&self) -> &crate::discovery::handle_table::HandleTable {
        self.engine.handle_table()
    }

    pub(crate) fn enable_diagnostics(&mut self, config: DiagnosticConfig) -> Result<(), InitError> {
        self.diagnostics = Some(Recorder::try_new(config)?);
        Ok(())
    }

    pub(crate) fn take_diagnostics(
        &mut self,
        outcome: DiagnosticOutcome,
    ) -> Option<FinishedDiagnostics> {
        self.diagnostics
            .take()
            .map(|recorder| recorder.finish(outcome))
    }

    pub(crate) fn note_diagnostics_native_unavailable(&mut self) {
        if let Some(recorder) = &mut self.diagnostics
            && !self.diagnostic_native_unavailable
        {
            let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
            record.reason = Some(DiagnosticReason::NativeUnavailable);
            recorder.record(record);
            self.diagnostic_native_unavailable = true;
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
        let recovery = self.recoveries.get(&key);
        let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision)
            .with_pair(key.diagnostic_key())
            .with_private_ids(
                None,
                recovery.and_then(|recovery| recovery.epoch.map(|epoch| epoch.0)),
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
        record.fence = recovery.and_then(|recovery| recovery.fence.map(|read| read.count));
        record.observation_ref = nonzero_ref(observation.diagnostic_observation);
        record.transition_ref = recovery
            .and_then(|recovery| nonzero_ref(recovery.diagnostic.transition_ref))
            .or_else(|| nonzero_ref(observation.diagnostic_transition));
        // Ordinary targets retain PRE only; a matching immutable recovery fence
        // also retains the genuine read POST. Never infer it from newer counts.
        if let Some(fence) = recovery.and_then(|recovery| recovery.fence)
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
        if self.diagnostics.is_none() {
            return;
        }
        let previous = self.pair_counts.get(&key).copied();
        let reason = if previous.is_some_and(|held| count < held.count) {
            Some(DiagnosticReason::StaleObservation)
        } else if !valid {
            Some(DiagnosticReason::CountInvalid)
        } else {
            None
        };
        if previous.is_some_and(|held| held.diagnostic_last_raw == Some(count)) {
            if let Some(reason) = reason {
                self.diagnostics
                    .as_mut()
                    .expect("enabled recorder")
                    .note_reason(reason);
            }
            return;
        }
        let caller = match self.pair_targets.get(&key) {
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
            .diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record_changed(previous.and_then(|held| held.diagnostic_last_raw), record)
            .unwrap_or(0);
        if let Some(held) = self.pair_counts.get_mut(&key) {
            held.diagnostic_last_raw = Some(count);
            if count > held.count {
                held.diagnostic_observation = seq;
            }
        }
    }

    pub(super) fn diagnostic_recovery_decision(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        reason: DiagnosticReason,
        held: Option<PairCount>,
        decision: DiagnosticDecision,
    ) {
        if self.diagnostics.is_none() {
            return;
        }
        let state = (
            reason,
            decision,
            held.map_or(0, |held| held.diagnostic_observation),
            recovery.watermark,
            recovery.fence.map_or(0, |read| read.count),
        );
        if recovery.diagnostic.wait == Some(state) {
            self.diagnostics
                .as_mut()
                .expect("enabled recorder")
                .note_reason(reason);
            return;
        }
        let mut record = if let Some(held) = held {
            self.diagnostic_count_record(
                key,
                recovery.caller,
                held,
                recovery.watermark,
                recovery.watermark,
                recovery.fence.map_or(0, |read| read.anchor_ns),
            )
        } else {
            let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision)
                .with_pair(key.diagnostic_key());
            self.diagnostic_identity(&mut record, recovery.caller);
            record.context_unavailable = true;
            record
        };
        record = record.with_private_ids(None, recovery.epoch.map(|epoch| epoch.0), None);
        record.fence = recovery.fence.map(|read| read.count);
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        record.decision = Some(decision);
        record.reason = Some(reason);
        self.diagnostics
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
        if self.diagnostics.is_none() {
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
        self.diagnostic_identity(&mut record, recovery.caller);
        record.reason = Some(reason);
        record.prior_eligibility = recovery.diagnostic.ownership.map(|state| state.0);
        record.new_eligibility = Some(eligibility);
        record.module = module.map(|module| module.0);
        record.base = Some(recovery.watermark);
        record.checkpoint = Some(recovery.ordinary_checkpoint);
        record.sequence = Some(raw_sequence);
        record.fence = recovery.fence.map(|read| read.count);
        if recovery.epoch.map(|epoch| epoch.0) != epoch {
            record.fence = None;
            record.context_unavailable = true;
        }
        if let Some((pre, post)) = interval {
            record.baseline_pre = Some(pre);
            record.baseline_post = Some(post);
        }
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        recovery.diagnostic.transition_ref = self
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
        if self.diagnostics.is_none() {
            return;
        }
        let state = (
            recovery.epoch.map(|epoch| epoch.0),
            recovery.fence.map_or(0, |read| read.count),
            proven,
        );
        if recovery.diagnostic.selection == Some(state) {
            return;
        }
        let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition)
            .with_pair(key.diagnostic_key())
            .with_private_ids(None, state.0, None);
        self.diagnostic_identity(&mut record, recovery.caller);
        record.reason = Some(if proven {
            DiagnosticReason::SoleOwner
        } else {
            // Name what armed this fence: the revocation that broke
            // ordinary continuity for this pair, when one is recorded.
            diagnostic_revocation_reason(
                self.count_ownership
                    .revocation_cause(recovery.caller, key.object),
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
        record.base = Some(recovery.watermark);
        record.fence = nonzero_ref(state.1);
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        if let Some(scan) = &recovery.scan {
            record.baseline_pre = Some(scan.started_ns());
            record.baseline_post = Some(scan.finished_ns());
        }
        if let Some(read) = recovery.fence {
            record.absolute = Some(read.count);
            record.pre = Some(read.anchor_ns);
            record.post = Some(read.last_ns);
            record.observation_ref = nonzero_ref(read.diagnostic_observation);
        } else {
            record.context_unavailable = true;
        }
        recovery.diagnostic.transition_ref = self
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
        if self.diagnostics.is_none() {
            return;
        }
        let state = (reason, observation.count, base);
        if self
            .pair_counts
            .get(&key)
            .is_some_and(|held| held.diagnostic_refusal == Some(state))
        {
            self.diagnostics
                .as_mut()
                .expect("enabled recorder")
                .note_reason(reason);
            return;
        }
        let mut record = self.diagnostic_count_record(key, caller, observation, base, base, since);
        record.decision = Some(DiagnosticDecision::Rejected);
        record.reason = Some(reason);
        self.diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record);
        if let Some(held) = self.pair_counts.get_mut(&key) {
            held.diagnostic_refusal = Some(state);
        }
    }

    pub(super) fn diagnostic_pending_result(
        &mut self,
        pending_id: u64,
        pending: &PendingCountObservation,
        outcome: Option<&PendingCountOutcome>,
    ) {
        if self.diagnostics.is_none() {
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
        self.diagnostics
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
        if self.diagnostics.is_none() || through <= after {
            return;
        }
        let mut record = DiagnosticRecord::new(DiagnosticKind::CountDecision)
            .with_pair(key.diagnostic_key())
            .with_private_ids(None, recovery.epoch.map(|epoch| epoch.0), None);
        self.diagnostic_identity(&mut record, recovery.caller);
        record.decision = Some(DiagnosticDecision::Withheld);
        record.reason = Some(reason);
        record.base = Some(after);
        record.after = Some(after);
        record.through = Some(through);
        record.fence = recovery.fence.map(|read| read.count);
        record.transition_ref = nonzero_ref(recovery.diagnostic.transition_ref);
        if let Some(read) = read {
            record.absolute = Some(read.count);
            record.pre = Some(read.anchor_ns);
            record.post = Some(read.last_ns);
            record.observation_ref = nonzero_ref(read.diagnostic_observation);
        }
        record.context_unavailable = true;
        self.diagnostics
            .as_mut()
            .expect("enabled recorder")
            .record(record);
    }

    /// COOKIE_CTL identity refusals latched from witness health.
    pub(crate) fn identity_unavailable_refused(&self) -> u64 {
        self.identity_unavailable_refused
    }

    /// Whether the identity ticket budget spent itself.
    pub(crate) fn identity_budget_exhausted(&self) -> bool {
        self.identity_budget_exhausted
    }

    /// Records discarded by the promotion route (diagnostics).
    #[allow(dead_code)] // Consumed by T12c.
    pub(crate) fn promotion_records_discarded(&self) -> u64 {
        self.promotion_records_discarded
    }

    /// Joint-seal outcomes by progress kind (diagnostics).
    pub(crate) fn seal_diagnosis(&self) -> semantics::SealDiagnosis {
        self.seal_diagnosis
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
        self.retained_decoder_malformed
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
        JointAuditSubjectDiagnosis {
            marks: self.joint_subject_marks,
            audits: self.joint_subject_audits,
            refusals_before_first_rearm: self.joint_subject_refusals_before_rearm,
            refusals_after_first_rearm: self.joint_subject_refusals_after_rearm,
        }
    }

    /// First birth-registration `Capacity` arm and table sizes
    /// (diagnostics).
    pub(crate) fn first_birth_capacity(
        &self,
    ) -> Option<crate::discovery::caller_registry::instance_input::BirthCapacityLatch> {
        self.registry().first_birth_capacity()
    }

    /// Applied Joint-mode feeds (diagnostics).
    pub(crate) fn joint_feeds(&self) -> usize {
        self.registry.joint_feeds()
    }

    /// Enable or disable the diagnostic settlement-latency
    /// histogram on the registry. Default off; the run path enables
    /// it from the diagnostic env toggle.
    pub(crate) fn set_diagnostic_settlement_latency(&mut self, on: bool) {
        self.registry.set_diagnostic_settlement_latency(on);
    }

    /// The cumulative settlement-latency summary, when enabled.
    pub(crate) fn settlement_latency_summary(
        &self,
    ) -> Option<crate::discovery::caller_registry::SettlementLatencySummary> {
        self.registry.settlement_latency_summary()
    }

    /// Admission failures, one gap per pass and kind rather than one per
    /// pid per pass (C1b ruling 4): at system scale a full caller budget
    /// refuses every new caller every pass. A single failure keeps its
    /// exact per-pid record; several aggregate with a count — budget
    /// refusals carry the budget (the highest occupancy requested), pin
    /// failures name the first.
    pub(super) fn record_admission_failures(
        &mut self,
        failed: &[(u32, &str, Option<BudgetRefusal>)],
    ) {
        let (refused, unpinned): (Vec<_>, Vec<_>) =
            failed.iter().partition(|(_, _, budget)| budget.is_some());
        for group in [refused, unpinned] {
            match group.as_slice() {
                [] => {}
                [(pid, reason, budget)] => self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: Some(*pid),
                    subject: "caller admission failed".into(),
                    reason: (*reason).to_string(),
                    budget: *budget,
                    units: None,
                }),
                [(first_pid, first_reason, _), ..] => {
                    let budget = group
                        .iter()
                        .filter_map(|(_, _, budget)| *budget)
                        .max_by_key(|budget| budget.requested);
                    let reason = match budget {
                        Some(budget) => format!(
                            "{} admissions refused this pass: caller budget exhausted: the \
                             registry retains at most {} callers; the admissions were refused",
                            group.len(),
                            budget.limit
                        ),
                        None => format!(
                            "{} pids could not be admitted this pass; first: pid {first_pid}: \
                             {first_reason}",
                            group.len()
                        ),
                    };
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "caller admission failed".into(),
                        reason,
                        budget,
                        units: None,
                    });
                }
            }
        }
    }

    /// Authority gaps: per-caller where a native open was attempted and
    /// failed (a real signal), once per run where no native identity
    /// exists at all (the scan lane).
    pub(super) fn record_authority_gaps(
        &mut self,
        native_failures: Vec<(u32, String)>,
        scan_pinned: usize,
    ) {
        for (pid, reason) in native_failures {
            self.registry.record_gap(RegistryGap {
                caller: self.adapter.live_id(pid),
                module: None,
                pid: Some(pid),
                subject: "native inventory owner unavailable".into(),
                reason: format!("{reason}; scan-lane incarnation by pidfd/start-time"),
                budget: None,
                units: None,
            });
        }
        if scan_pinned > 0 && !self.authority_gap_recorded {
            self.authority_gap_recorded = true;
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "exact image authority unavailable".into(),
                reason: "no BPF image identity; scan-lane incarnations by pidfd/start-time with exe-identity exec detection"
                    .into(),
                budget: None,
                units: None,
            });
        }
    }

    /// Files the named exhaustion aggregate when this staging spent
    /// past the holder-scan pool: the owed rows, held decisions and
    /// unstamped exits retry on a later batch. Per-staging attempted
    /// totals vary, so the filing aggregates lane-wide (one row with
    /// the deferred-scan count and the largest attempted total)
    /// instead of one gap row per total. Rows held only by their
    /// pid's queued hooks file the separate unbudgeted waiting gap
    /// instead: a queue-only hold is waiting evidence, never a failed
    /// charge.
    pub(super) fn record_holder_pool_exhaustion(&mut self) {
        if self.holder_pool.deferrals() > 0 {
            self.registry.record_aggregated_exhaustion(
                self.holder_pool.deferrals(),
                self.holder_pool.over_limit_attempted(),
                HolderScanBudget::limit(),
            );
        }
        if self.holder_pool.reserved_holds() > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "holder scans held for the front's reservation".into(),
                reason: "a per-PID holder scan waited on capacity reserved for the held \
                     front's decide-time revalidation; the owed rows and held decisions \
                     retry on a later batch"
                    .into(),
                budget: None,
                units: None,
            });
        }
        if self.holder_pool.queued_holds() > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "exit resolution waiting on queued hooks".into(),
                reason: "a per-PID holder scan held for its pid's queued leader-exit hooks; \
                     the owed rows and held decisions retry after the queued hooks drain"
                    .into(),
                budget: None,
                units: None,
            });
        }
    }

    /// One witness read's integrity rows: never bound, never dropped
    /// silently — one gap per read that had any.
    pub(super) fn record_witness_integrity(&mut self, batch: &WitnessBatch) {
        let Some(first) = batch.integrity.first() else {
            return;
        };
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "native witness rows failed validation".into(),
            reason: format!(
                "{} CALLER_USE row(s) failed validation in this read (first: {}); {} so far \
                 this capture; they are integrity evidence and never bind",
                batch.integrity.len(),
                first.reason,
                batch.integrity_total
            ),
            budget: None,
            units: None,
        });
    }

    /// The owning pid and generation for a freshly dropped base: the
    /// named caller's record pid and admission start time, or unknown
    /// (0, `None`) when its record is already gone. A folded record
    /// names a departed task, so the age drain treats unknown like
    /// gone; every live drop resolves a real pid.
    pub(super) fn record_pid_and_start_or_unknown(&self, caller: CallerId) -> (u32, Option<u64>) {
        self.adapter
            .record(caller)
            .map(|record| (record.pid, record.start_time))
            .unwrap_or((0, None))
    }
}
