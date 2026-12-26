//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;
use crate::attach::JudgedFiles;

impl AttestedSemanticLane {
    /// Bootstrap from H0's accepted original-custody scan, independent of
    /// Inventory's native identity domain. Every fallible owner/provider read
    /// happens here, before cgroup's final membership sample.
    pub(crate) fn prepare_caller_admission(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        let (_, effective) = self.refresh_candidate_with_custody_inner(pin, slot, None, None)?;
        self.prepare_refreshed_caller_admission(effective, slot, module, reserve)
    }

    /// The same admission consumer, with New tied to the original collected
    /// prefix before any ordinary H0 input is acknowledged.
    #[allow(clippy::too_many_arguments)] // Original collection and existing owners are borrowed, never duplicated.
    pub(crate) fn prepare_caller_admission_collected(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        raw: &mut RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        raw.validate_refresh(adapter, producers).map_err(|_| {
            AdmissionPreparationError::unavailable(
                AdmissionUnavailableSite::CollectedRefreshInvalid,
            )
        })?;
        let (_, effective) = self.refresh_candidate_with_custody_inner(
            pin,
            slot,
            Some((raw, adapter, producers)),
            None,
        )?;
        self.prepare_refreshed_caller_admission(effective, slot, module, reserve)
    }

    #[allow(clippy::too_many_arguments)] // Same original/producers/Q precede the retained provider query.
    pub(crate) fn prepare_caller_admission_collected_at_q(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        raw: &mut RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        raw.validate_refresh(adapter, producers).map_err(|_| {
            AdmissionPreparationError::unavailable(
                AdmissionUnavailableSite::CollectedRefreshInvalid,
            )
        })?;
        raw.validate_collected_q(producers, discovery, q)
            .map_err(|_| {
                AdmissionPreparationError::unavailable(AdmissionUnavailableSite::CollectedQInvalid)
            })?;
        let (_, effective) = self.refresh_candidate_with_custody_inner(
            pin,
            slot,
            Some((raw, adapter, producers)),
            Some(q),
        )?;
        self.prepare_refreshed_caller_admission(effective, slot, module, reserve)
    }

    pub(super) fn prepare_refreshed_caller_admission(
        &mut self,
        effective: Arc<PidPin>,
        slot: u32,
        module: &ModuleKey,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<PreparedSemanticAdmission, AdmissionPreparationError> {
        #[cfg(test)]
        let receipt = if let Some(test) = self.sub.test_io.as_mut() {
            test.take_refresh_receipt(&effective, slot)
        } else {
            self.live
                .as_mut()
                .and_then(|live| live.stashed_refresh.take_for_admission(&effective, slot))
        };
        #[cfg(not(test))]
        let receipt = self
            .live
            .as_mut()
            .and_then(|live| live.stashed_refresh.take_for_admission(&effective, slot));
        let receipt = receipt.ok_or(AdmissionPreparationError::unavailable(
            AdmissionUnavailableSite::NoReceipt,
        ))?;

        let mut validation = TickReport::default();
        let result = (|| {
            // Preserve the owned refresh's existing preflight/refusal order.
            // Subject errors land in the provider result (the OwnerRefused
            // surface names them at consume); only scan/receipt failures
            // fail preparation itself.
            let subject = self.current_provider_subject(&receipt, &effective, slot, module)?;
            let (_, provider) = self
                .validate_current_provider_subject(&receipt, Ok(subject), &mut validation, reserve)
                .map_err(|_| {
                    SemanticRefusal::ProviderInstanceUnproven(UnprovenSite::AdmissionValidation)
                })?;
            provider
        })();
        // Validation may consume invalidations even on refusal. Keep them
        // beside the original receipt, never copy that receipt into two paths.
        self.stash_admission_evidence(Vec::new(), validation.into_outcomes());
        Ok(PreparedSemanticAdmission {
            receipt,
            provider: result,
        })
    }

    pub(super) fn current_provider_subject<'a>(
        &mut self,
        receipt: &'a CurrentPartitionReceipt,
        effective: &Arc<PidPin>,
        slot: u32,
        module: &'a ModuleKey,
    ) -> Result<CurrentProviderSubject<'a>, SemanticRefusal> {
        let endpoint = receipt.endpoint();
        // A changed file of another library is no answer about this one.
        let judged = JudgedFiles::Of(endpoint.object);
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_mut() {
            test.validate_attachment(&self.subset, judged)?;
        } else {
            let live = self.live.as_ref().ok_or(SemanticRefusal::Unavailable)?;
            live.session
                .validate_semantic_set(&live.attached, judged)
                .map_err(|_| SemanticRefusal::Attachment(AttachmentSite::AdmissionRevalidate))?;
        }
        #[cfg(not(test))]
        {
            let live = self.live.as_ref().ok_or(SemanticRefusal::Unavailable)?;
            live.session
                .validate_semantic_set(&live.attached, judged)
                .map_err(|_| SemanticRefusal::Attachment(AttachmentSite::AdmissionRevalidate))?;
        }
        if receipt.domain() != self.domain
            || !Arc::ptr_eq(receipt.original_pin(), effective)
            || !self.subset.proves_provider_module(endpoint.object, module)
            || !receipt
                .watched()
                .same_object_as(self.subset.pins(), endpoint.object)
            || receipt.watched().check_unchanged() != Ok(true)
            || !self
                .subset
                .required()
                .get(&endpoint.object)
                .is_some_and(|required| required.contains(&slot))
            || !self.subset.plan().slots.iter().any(|actual| {
                actual.index == slot
                    && actual.object == endpoint.object
                    && actual.file_offset == endpoint.offset
            })
        {
            return Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::AdmissionSubject,
            ));
        }
        Ok(CurrentProviderSubject { receipt, module })
    }

    pub(super) fn validate_current_provider_subject(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        subject: Result<CurrentProviderSubject<'_>, SemanticRefusal>,
        report: &mut TickReport,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<
        (
            LaneCoverage,
            Result<SemanticProviderTarget, SemanticRefusal>,
        ),
        CurrentReceiptRefusal,
    > {
        // Exactly the normal conversion's actual owner validation. Its
        // negatives remain in the caller's SAME report, even on refusal.
        let coverage = self.validate_current(receipt, report)?;
        let provider = subject.and_then(|subject| {
            let bytes =
                SemanticProviderTarget::copy_charge(subject.module, subject.receipt.watched())
                    .ok_or(SemanticRefusal::ProviderStorage)?;
            let storage = reserve(bytes).map_err(|_| SemanticRefusal::ProviderStorage)?;
            Ok(SemanticProviderTarget {
                module: subject.module.clone(),
                endpoint: subject.receipt.endpoint(),
                _retained: subject.receipt.watched().share(),
                _storage: storage,
            })
        });
        Ok((coverage, provider))
    }

    /// Validate this original Current once for conversion and, when a
    /// physical-context label exists, for provider admission. This path never
    /// takes/stashes a receipt or queries a replacement New.
    pub(crate) fn validate_current_for_provider(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        module: Option<&ModuleKey>,
        report: &mut TickReport,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<
        (
            LaneCoverage,
            Result<SemanticProviderTarget, SemanticRefusal>,
        ),
        CurrentReceiptRefusal,
    > {
        let subject = match module {
            Some(module) => self.current_provider_subject(
                receipt,
                receipt.original_pin(),
                receipt.attachment_slot(),
                module,
            ),
            None => Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::AdmissionNoModule,
            )),
        };
        self.validate_current_provider_subject(receipt, subject, report, reserve)
    }

    pub(crate) fn deliver_admission_receipt(&mut self, receipt: CurrentPartitionReceipt) {
        self.stash_admission_evidence(vec![receipt], Vec::new());
    }

    pub(super) fn stash_admission_evidence(
        &mut self,
        receipts: Vec<CurrentPartitionReceipt>,
        outcomes: Vec<TickOutcome>,
    ) {
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_mut() {
            test.stash_admission_evidence(receipts, outcomes);
            return;
        }
        if let Some(live) = self.live.as_mut() {
            let shed = live.stashed_refresh.push_all(receipts, outcomes);
            live.scans.note_shed(shed);
        }
    }

    pub(crate) fn validate_collected_preparation(
        &self,
        raw: &RawJointQuantum,
    ) -> Result<(), SemanticRefusal> {
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_ref() {
            return test.validate_collected_preparation(raw);
        }
        let live = self.live.as_ref().ok_or(SemanticRefusal::Unavailable)?;
        if live.gate.finished() {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .validate_collected_preparation(raw)
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    /// Extend only the original collected quantum through this lane's real
    /// physical-cut path. The shell cannot manufacture a collected report.
    /// At its close (success or refusal) the latched cause, if any, is
    /// synced into the shell stop cell.
    pub(crate) fn apply_physical_gaps_collected(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.apply_physical_gaps_collected_driving(gaps, raw);
        self.sync_coverage_cell();
        outcome
    }

    /// Collected-cut body: drives H0; the wrapper syncs the shell
    /// stop cell at its close.
    pub(super) fn apply_physical_gaps_collected_driving(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.validate_collected_preparation(raw)?;
        #[cfg(test)]
        let gaps = {
            let mut gaps = gaps;
            if let Some(test) = self.sub.test_io.as_mut() {
                return test
                    .physical_gaps_collected(self.domain, &mut gaps, raw)
                    .unwrap_or(Err(SemanticRefusal::Unavailable));
            }
            gaps
        };
        let live = self.live.as_mut().ok_or(SemanticRefusal::Unavailable)?;
        if live.gate.finished() {
            return Err(SemanticRefusal::Unavailable);
        }
        let report = live
            .capture
            .apply_physical_gaps_collected(&mut live.session, gaps, raw)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        live.drain
            .note_continuity_cuts(live.capture.continuity_cuts());
        let negatives = report
            .outcomes()
            .iter()
            .filter_map(|outcome| match outcome {
                TickOutcome::Invalidation(invalidation)
                    if matches!(invalidation.scope(), InvalidationScope::FaultEra) =>
                {
                    invalidation.position()
                }
                _ => None,
            })
            .max()
            .map(|ordinal| vec![LaneNegative::CutBarrier { ordinal }])
            .unwrap_or_default();
        SemanticBatch::from_tick_report(self.domain, report, negatives, now_ns())
    }

    /// Apply this lane's real physical-cut path. At its close
    /// (success or refusal) the latched cause, if any, is synced
    /// into the shell stop cell.
    pub(crate) fn apply_physical_gaps(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.apply_physical_gaps_driving(gaps);
        self.sync_coverage_cell();
        outcome
    }

    /// Cut body: drives H0; the wrapper syncs the shell stop cell
    /// at its close.
    pub(super) fn apply_physical_gaps_driving(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        #[cfg(test)]
        let gaps = {
            let mut gaps = gaps;
            if let Some(test) = self.sub.test_io.as_mut()
                && let Some(batch) = test.physical_gaps(self.domain, &mut gaps)
            {
                return batch;
            }
            gaps
        };
        if let Some(live) = self.live.as_mut() {
            let domain = self.domain;
            if live.gate.finished() {
                return Err(SemanticRefusal::Unavailable);
            }
            let report = live
                .capture
                .apply_physical_gaps(&mut live.session, gaps)
                .map_err(|_| SemanticRefusal::Unavailable)?;
            live.drain
                .note_continuity_cuts(live.capture.continuity_cuts());
            // The cut's barrier is H0-timeline evidence: the maximum
            // fault-era position this publication allocated, after all
            // issued records. The finalizer carries it into the queued
            // ordinary quantum.
            let barrier = report
                .outcomes()
                .iter()
                .filter_map(|outcome| match outcome {
                    TickOutcome::Invalidation(invalidation)
                        if matches!(invalidation.scope(), InvalidationScope::FaultEra) =>
                    {
                        invalidation.position()
                    }
                    _ => None,
                })
                .max();
            let negatives = barrier
                .map(|ordinal| vec![LaneNegative::CutBarrier { ordinal }])
                .unwrap_or_default();
            return SemanticBatch::from_tick_report(domain, report, negatives, now_ns());
        }
        self.apply_physical_gaps_shell(gaps)
    }

    /// The shell cut: records adjudication for tests without a Session.
    /// Production without a live lane refuses, and the finalizer treats
    /// the refusal as a cut failure, preserving broad Inventory.
    pub(super) fn apply_physical_gaps_shell(
        &mut self,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        #[cfg(not(test))]
        {
            let _ = gaps;
            Err(SemanticRefusal::Unavailable)
        }
        #[cfg(test)]
        {
            if self.sub.fail_next_cut {
                self.sub.fail_next_cut = false;
                self.sub.recorded_gaps.extend(gaps);
                return Err(SemanticRefusal::Unavailable);
            }
            self.sub.recorded_gaps.extend(gaps);
            let mut negatives = Vec::new();
            if let Some(ordinal) = self.sub.scripted_barrier.take() {
                negatives.push(LaneNegative::CutBarrier { ordinal });
            }
            Ok(SemanticBatch::scripted(self.domain, negatives, 0))
        }
    }

    /// A pass of work starts: the reads of processes have all its time.
    pub(crate) fn begin_read_pass(&self) {
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_ref() {
            test.begin_read_pass();
        }
        if let Some(live) = self.live.as_ref() {
            live.capture.begin_read_pass();
        }
    }

    /// Whether this pass has no time left to check another receipt.
    pub(crate) fn receipt_pass_over(&self) -> bool {
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_ref() {
            return test.receipt_pass_over();
        }
        self.live
            .as_ref()
            .is_none_or(|live| live.capture.receipt_pass_over())
    }

    /// The actual-owner receipt validator: the live lane re-proves
    /// custody, attachment, epoch and partition against the Session's
    /// retained binding/router state through H0. The shell has no
    /// Session to re-prove through and refuses. In tests with
    /// substituted H0 I/O, the same H0 validation runs through it.
    /// At its close (success or refusal) the latched cause, if any,
    /// is synced into the shell stop cell.
    pub(crate) fn validate_current(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<LaneCoverage, CurrentReceiptRefusal> {
        let outcome = self.validate_current_driving(receipt, report);
        self.sync_coverage_cell();
        outcome
    }

    /// Receipt-validation body: drives H0; the wrapper syncs the
    /// shell stop cell at its close.
    pub(super) fn validate_current_driving(
        &mut self,
        receipt: &CurrentPartitionReceipt,
        report: &mut TickReport,
    ) -> Result<LaneCoverage, CurrentReceiptRefusal> {
        #[cfg(test)]
        if let Some(test) = self.sub.test_io.as_mut() {
            test.validate_current(receipt, report)?;
            return Ok(LaneCoverage::from_validated_receipt(receipt));
        }
        let Some(live) = self.live.as_mut() else {
            return Err(CurrentReceiptRefusal::Custody);
        };
        live.capture
            .validate_current(&mut live.session, receipt, report)?;
        Ok(LaneCoverage::from_validated_receipt(receipt))
    }

    /// Gaps the shell consumed, in order. Tests assert adjudication
    /// reached the lane; the gaps stay opaque.
    #[cfg(test)]
    pub(crate) fn recorded_gaps(&self) -> &[PhysicalSemanticGap] {
        &self.sub.recorded_gaps
    }

    /// Script the next cut's barrier ordinal (test H0-timeline evidence).
    #[cfg(test)]
    pub(crate) fn script_cut_barrier(&mut self, ordinal: u64) {
        self.sub.scripted_barrier = Some(ordinal);
    }

    /// Fail the next cut (test cut-failure handling).
    #[cfg(test)]
    pub(crate) fn fail_cut_once(&mut self) {
        self.sub.fail_next_cut = true;
    }

    /// Drain recorded gaps (test isolation between publications).
    #[cfg(test)]
    pub(crate) fn take_recorded_gaps(&mut self) -> Vec<PhysicalSemanticGap> {
        std::mem::take(&mut self.sub.recorded_gaps)
    }

    /// Record the conversion barrier the finalizer carried into this
    /// batch's queued calls (finalizer side only).
    #[cfg(test)]
    pub(crate) fn note_conversion_barrier(&mut self, barrier: Option<u64>) {
        self.sub.last_conversion_barrier = barrier;
    }

    /// Drain the last conversion barrier (test isolation).
    #[cfg(test)]
    pub(crate) fn take_last_conversion_barrier(&mut self) -> Option<u64> {
        self.sub.last_conversion_barrier.take()
    }
}
