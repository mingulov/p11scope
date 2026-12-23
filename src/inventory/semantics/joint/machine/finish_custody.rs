//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What a Finish owns from its request until its publication leaves.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct FinishCustody {
        // A request-attempt latch only; it proves no Q, Stop or publication.
        // Its inline bytes are included in the existing size_of::<Self>() lease.
        control: Option<FinishControl>,
        /// The original that carries the final stop report.
        original: Option<RawQuantumIdentity>,
        disposed: Option<DisposedJointQuantum>,
        completed: Option<CompletedJointFinish>,
        receipt: Option<BatchReceipt>,
    }
}

impl FinishCustody {
    /// Whether a Finish began and still owns its control.
    pub(super) fn begun(&self) -> bool {
        self.control.is_some()
    }

    /// Whether any Finish custody stands: a control or a final original.
    pub(super) fn active(&self) -> bool {
        self.control.is_some() || self.original.is_some()
    }

    /// Record the Finish request with the paid storage for its Q.
    pub(super) fn begin(&mut self, q_storage: ResourceLease) {
        self.control = Some(FinishControl {
            q: None,
            q_storage: Some(q_storage),
            discovery: FinishDiscovery::Pending,
        });
    }

    /// Lend the control to one drive; `restore` returns it on every result.
    pub(super) fn take_control(&mut self) -> Option<FinishControl> {
        self.control.take()
    }

    pub(super) fn restore(&mut self, control: FinishControl) {
        self.control = Some(control);
    }

    /// The Q the Finish observed, if it has.
    pub(super) fn observed_q(&self) -> Option<&CollectedFinishQ> {
        self.control.as_ref()?.q.as_deref()
    }

    pub(super) fn mark_final_original(&mut self, identity: RawQuantumIdentity) {
        self.original = Some(identity);
    }

    pub(super) fn is_final_original(&self, identity: RawQuantumIdentity) -> bool {
        self.original == Some(identity)
    }

    /// The two outputs the final commit fills.
    pub(super) fn commit_outputs(
        &mut self,
    ) -> (
        &mut Option<DisposedJointQuantum>,
        &mut Option<CompletedJointFinish>,
    ) {
        (&mut self.disposed, &mut self.completed)
    }

    /// The completion the final commit produced, until the lane took it.
    pub(super) fn completion(&self) -> Option<&CompletedJointFinish> {
        self.completed.as_ref()
    }

    pub(super) fn drop_completion(&mut self) {
        drop(self.completed.take());
    }

    /// Hold the final publication's receipt for the poll that returns it.
    pub(super) fn keep_receipt(&mut self, receipt: BatchReceipt) {
        self.receipt = Some(receipt);
    }

    pub(super) fn take_receipt(&mut self) -> Option<BatchReceipt> {
        self.receipt.take()
    }

    #[cfg(test)]
    pub(super) fn disposed_for_test(&self) -> Option<&DisposedJointQuantum> {
        self.disposed.as_ref()
    }

    #[cfg(test)]
    pub(super) fn pose_begun_for_test(&mut self) {
        self.control = Some(FinishControl {
            q: None,
            q_storage: None,
            discovery: FinishDiscovery::Pending,
        });
    }
}
