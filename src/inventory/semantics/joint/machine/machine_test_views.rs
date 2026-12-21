//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    /// The diagnostic pre-grant close-reason counts (F4).
    #[cfg(test)]
    pub(crate) fn pregrant_close_counts_for_test(&self) -> PregrantCloseCounts {
        self.pregrant_close_counts
    }

    #[cfg(test)]
    pub(crate) fn retained_drain_grant_for_test(&self) -> Option<&SessionDrainGrant> {
        self.grant.as_ref()
    }

    /// Arm a one-shot fault at a real Finish `Err` site (latch tests).
    #[cfg(test)]
    pub(crate) fn inject_finish_site_for_test(&mut self, site: FinishSite) {
        self.inject = Some(site);
    }

    /// Take an armed fault once. Each injection fires a single time so the
    /// next poll observes the latched first reason, not a fresh fault.
    #[cfg(test)]
    pub(super) fn take_inject(&mut self, site: FinishSite) -> bool {
        if self.inject == Some(site) {
            self.inject = None;
            true
        } else {
            false
        }
    }

    /// Last Q address observed by Finish discovery service (Q-box test).
    #[cfg(test)]
    pub(crate) fn finish_q_addr_for_test() -> usize {
        FINISH_Q_ADDR.with(|addr| addr.get())
    }

    #[cfg(test)]
    pub(crate) fn finish_stop_ready_for_test(&self) -> bool {
        matches!(self.phase, Some(Phase::FinishStopReady(_)))
    }

    #[cfg(test)]
    pub(crate) fn retained_finish_q_for_test(&self) -> Option<&CollectedFinishQ> {
        self.finish.as_ref()?.q.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn retained_finish_report_for_test(&self) -> Option<(&TickReport, usize)> {
        let Phase::FinishStopReport { pending, .. } = self.phase.as_ref()? else {
            return None;
        };
        Some((&pending.report, pending.bytes))
    }

    #[cfg(test)]
    pub(crate) fn retained_finish_disposition_for_test(&self) -> Option<&DisposedJointQuantum> {
        self.finish_disposed.as_ref()
    }

    /// Borrow the retained genuine completion, if the Finish published
    /// one (a CompleteFinish-injection test presents it to another lane).
    #[cfg(test)]
    pub(crate) fn retained_finish_completed_for_test(&self) -> Option<&CompletedJointFinish> {
        self.finish_completed.as_ref()
    }

    /// Refusal-only hook has no receiver to affect until real output exists.
    #[cfg(test)]
    pub(crate) fn reference_refuse_finish_q_merge_once(&mut self) {
        self.refuse_finish_q_merge_once = true;
    }

    /// Borrow the actual receiver-owned report and its retained lease size.
    #[cfg(test)]
    pub(crate) fn retained_pending_q_report_for_test(&self) -> Option<(&TickReport, usize)> {
        let Phase::PendingQ { pending, .. } = self.phase.as_ref()? else {
            return None;
        };
        Some((&pending.report, pending.bytes))
    }

    /// Refusal only, consumed after actual output and lease are retained.
    #[cfg(test)]
    pub(crate) fn reference_refuse_pending_q_merge_once(&mut self) {
        self.refuse_pending_q_merge_once = true;
    }

    #[cfg(test)]
    pub(crate) fn retained_raw_for_test(&self) -> Option<&RawJointQuantum> {
        match self.phase.as_ref()? {
            Phase::Collecting(value)
            | Phase::Binding(value)
            | Phase::AwaitH0(value)
            | Phase::PendingQ {
                original: value, ..
            }
            | Phase::Preparing(value)
            | Phase::PreparationAttempted(value)
            | Phase::FinishStopReady(value)
            | Phase::FinishStopReport {
                original: value, ..
            }
            | Phase::PreparingAdmissions(value)
            | Phase::Ingesting(value)
            | Phase::StagingNegative(value)
            | Phase::BindingKeys {
                original: value, ..
            } => Some(&value.raw),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn retained_original_for_test(&self) -> Option<RawQuantumIdentity> {
        self.retained_raw_for_test()
            .map(RawJointQuantum::h0_identity)
            .or_else(|| match self.phase.as_ref()? {
                Phase::Claiming { identity, .. }
                | Phase::InstallingClosure { identity, .. }
                | Phase::Births { identity, .. }
                | Phase::Staging { identity, .. }
                | Phase::Auditing { identity, .. }
                | Phase::Negative { identity, .. }
                | Phase::Audited { identity, .. }
                | Phase::PublishedLossPoll { identity, .. } => Some(*identity),
                _ => None,
            })
    }

    #[cfg(test)]
    pub(crate) fn retained_consumer_progress_for_test(&self) -> Option<(usize, usize, usize)> {
        let Phase::Audited {
            frame: Some(frame), ..
        } = self.phase.as_ref()?
        else {
            return None;
        };
        Some(frame.consumer_progress_for_test())
    }

    /// The phase a latched machine holds, as a finite label for the
    /// stop gap (no identities or payloads). `None` while runnable.
    pub(crate) fn latched_phase_label(&self) -> Option<&'static str> {
        if !matches!(self.state, RunState::DispositionRequired(_)) {
            return None;
        }
        Some(match self.phase.as_ref()? {
            Phase::Idle => "Idle",
            Phase::Voiding => "Voiding",
            Phase::VoidingStaged => "VoidingStaged",
            Phase::Collecting(_) => "Collecting",
            Phase::Binding(_) => "Binding",
            Phase::AwaitH0(_) => "AwaitH0",
            Phase::PendingQ { .. } => "PendingReport",
            Phase::Preparing(_) => "Preparing",
            Phase::FinishStopReady(_) => "FinishStopReady",
            Phase::FinishStopReport { .. } => "FinishStopReport",
            Phase::PreparationAttempted(_) => "PreparationAttempted",
            Phase::PreparingAdmissions(_) => "PreparingAdmissions",
            Phase::BindingKeys { .. } => "BindingKeys",
            Phase::Ingesting(_) => "Ingesting",
            Phase::StagingNegative(_) => "StagingNegative",
            Phase::Claiming { .. } => "Claiming",
            Phase::InstallingClosure { .. } => "InstallingClosure",
            Phase::Births { .. } => "Births",
            Phase::Staging { .. } => "Staging",
            Phase::Auditing { .. } => "Auditing",
            Phase::Negative { .. } => "Negative",
            Phase::Audited { .. } => "Audited",
            Phase::PublishedLossPoll { .. } => "PublishedLossPoll",
        })
    }

    #[cfg(test)]
    pub(crate) fn diagnostic_snapshot_for_test(
        &self,
    ) -> (&'static str, &'static str, Option<(usize, usize)>, u64) {
        let (phase, original) = match self.phase.as_ref() {
            None => ("NoPhase", None),
            Some(Phase::Idle) => ("Idle", None),
            Some(Phase::Voiding) => ("Voiding", None),
            Some(Phase::VoidingStaged) => ("VoidingStaged", None),
            Some(Phase::Collecting(value)) => ("Collecting", Some(value)),
            Some(Phase::Binding(value)) => ("Binding", Some(value)),
            Some(Phase::AwaitH0(value)) => ("AwaitH0", Some(value)),
            Some(Phase::PendingQ { original, .. }) => ("PendingQReport", Some(original)),
            Some(Phase::Preparing(value)) => ("Preparing", Some(value)),
            Some(Phase::FinishStopReady(value)) => ("FinishStopReady", Some(value)),
            Some(Phase::FinishStopReport { original, .. }) => ("FinishStopReport", Some(original)),
            Some(Phase::PreparationAttempted(value)) => ("PreparationAttempted", Some(value)),
            Some(Phase::PreparingAdmissions(value)) => ("PreparingAdmissions", Some(value)),
            Some(Phase::BindingKeys { original, .. }) => ("BindingKeys", Some(original)),
            Some(Phase::Ingesting(value)) => ("Ingesting", Some(value)),
            Some(Phase::StagingNegative(value)) => ("StagingNegative", Some(value)),
            Some(Phase::Claiming { .. }) => ("Claiming", None),
            Some(Phase::InstallingClosure { .. }) => ("InstallingClosure", None),
            Some(Phase::Births { .. }) => ("Births", None),
            Some(Phase::Staging { .. }) => ("Staging", None),
            Some(Phase::Auditing { .. }) => ("Auditing", None),
            Some(Phase::Negative { .. }) => ("Negative", None),
            Some(Phase::Audited { .. }) => ("Audited", None),
            Some(Phase::PublishedLossPoll { .. }) => ("PublishedLossPoll", None),
        };
        let demand = match self.demand {
            None => "None",
            Some(Demand::Requested { .. }) => "Requested",
            Some(Demand::Bound { .. }) => "Bound",
            Some(Demand::Published(_)) => "Published",
        };
        (
            phase,
            demand,
            original.map(|value| (value.attempted, value.raw.pending_h0_records())),
            self.prepared_base,
        )
    }

    /// Staging diagnosis, if Staging refused.
    #[cfg(test)]
    pub(crate) fn staging_detail_for_test(&self) -> Option<StagingDetail> {
        self.staging_detail
    }

    /// The no-progress guard trip cause for the current transaction, if the
    /// bound expired a true stall (waiters disclosed as unobserved, joined
    /// outcomes kept, transaction published).
    #[cfg(test)]
    pub(crate) fn h0_guard_trip_for_test(&self) -> Option<&'static str> {
        match self.phase.as_ref()? {
            Phase::Collecting(value)
            | Phase::Binding(value)
            | Phase::AwaitH0(value)
            | Phase::Preparing(value)
            | Phase::PreparationAttempted(value)
            | Phase::FinishStopReady(value)
            | Phase::PreparingAdmissions(value)
            | Phase::Ingesting(value)
            | Phase::StagingNegative(value) => value.h0_guard_trip,
            Phase::PendingQ { original, .. }
            | Phase::FinishStopReport { original, .. }
            | Phase::BindingKeys { original, .. } => original.h0_guard_trip,
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn diagnostic_audit_for_test(&self) -> Option<JointAuditDiagnostic> {
        use crate::semantics_objects::journal::H3DispositionEvidence;
        let Phase::Audited {
            frame: Some(frame), ..
        } = self.phase.as_ref()?
        else {
            return None;
        };
        let (h3, bound, pending) = match frame.audit_for_test().h3_for_test() {
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => ("Clean", Some(*staged_max), *pending_floor),
            H3DispositionEvidence::StagedLoss { barrier } => ("StagedLoss", Some(*barrier), None),
            H3DispositionEvidence::Exhausted => ("Exhausted", None, None),
        };
        Some((
            frame.failure_for_test().map(|failure| failure.gap),
            h3,
            bound,
            pending,
            if frame.active_seal_for_test().is_some() {
                "ActiveSuccess"
            } else {
                "NoActiveSuccess"
            },
        ))
    }

    #[cfg(test)]
    pub(crate) fn retained_h0_for_test(
        &self,
    ) -> Option<(&[TickOutcome], &[CurrentPartitionReceipt])> {
        let original = match self.phase.as_ref()? {
            Phase::AwaitH0(original) | Phase::PendingQ { original, .. } => original,
            _ => return None,
        };
        let batch = original.reports.as_ref()?.batch.as_ref()?;
        Some((&batch.outcomes, &batch.current))
    }

    #[cfg(test)]
    pub(crate) fn report_preparation_pending_for_test(&self) -> bool {
        matches!(self.phase, Some(Phase::Binding(_)))
    }

    #[cfg(test)]
    pub(crate) fn retained_negative_for_test(&self) -> Option<&RawDisposition> {
        let Phase::Negative { original, .. } = self.phase.as_ref()? else {
            return None;
        };
        Some(original)
    }

    #[cfg(test)]
    pub(crate) fn retained_births_for_test(&self) -> &RetainedJointBirths {
        &self.births
    }

    /// Test-only read of the Idle absence-scan episode state: whether the
    /// scan completed, its sampled admission revision and required-target
    /// count, and its resume cursors. Admission twins assert the completed
    /// flag clears and the cursors restart when a caller is admitted
    /// between polls; pacing twins assert they keep skipping when inputs
    /// stand. Never authority.
    #[cfg(test)]
    pub(crate) fn absence_episode_for_test(
        &self,
    ) -> (
        bool,
        u64,
        usize,
        usize,
        Option<crate::discovery::identity::PinnedObjectId>,
        usize,
    ) {
        (
            self.absence_done,
            self.absence_revision,
            self.absence_required,
            self.absence_binding,
            self.absence_after,
            self.absence_entry,
        )
    }

    #[cfg(test)]
    pub(crate) fn next_absence_allocation_for_test(
        &self,
        lane: &AttestedSemanticLane,
        coordinator: &InventoryCoordinator<OsProcessSource>,
    ) -> Option<(usize, usize, usize)> {
        let binding = coordinator.joint_absence_binding(self.absence_binding)?;
        let (object, _) = match self.absence_after {
            Some(after) => lane
                .subset()
                .required()
                .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                .next(),
            None => lane.subset().required().iter().next(),
        }?;
        if self
            .births
            .contains_subject(binding, lane.subset().pins(), *object)
        {
            return None;
        }
        let nested = lane
            .subset()
            .pins()
            .retained_target_copy_allocation_charge(*object)?;
        self.births.next_allocation_for_test(nested)
    }

    #[cfg(test)]
    pub(crate) fn retained_storage_for_test(&self) -> usize {
        assert!(
            matches!(self.phase, Some(Phase::Idle)),
            "this observer measures the actual idle machine and birth leases"
        );
        size_of::<Self>() + self.births.retained_storage_for_test()
    }
}
