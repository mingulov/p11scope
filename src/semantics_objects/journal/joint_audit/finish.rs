//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

impl IngestedJointQuantum {
    /// Existing real-frame test controls use one finite service slice per
    /// selected consumer. Production supplies its budget explicitly above.
    #[cfg(test)]
    pub(crate) fn deliver_next(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        let mut remaining = super::super::MAX_UNSETTLED_STAGED;
        let selected = self.cursor;
        // Diagnostic-only; existing controls assert progress, not telemetry.
        let mut diagnosis = DeliverDiagnosis::default();
        loop {
            let before = remaining;
            let progress = self.deliver_next_bounded(ports, &mut remaining, &mut diagnosis)?;
            if progress != QuantumSealProgress::DeliveryReady
                || remaining == 0
                || before == remaining
                || self.cursor != selected
            {
                return Ok(progress);
            }
        }
    }

    #[allow(clippy::result_large_err)] // Refusal returns the same move-only frame and retained buffers.
    pub(crate) fn finish_frame(
        self,
        ports: &mut JointPublicationPorts<'_>,
    ) -> Result<DisposedJointQuantum, (Self, RawQuantumRefusal)> {
        if self
            .original_failures()
            .any(|failure| failure.gap == JournalGap::H3Pending)
        {
            return Err((self, RawQuantumRefusal::H3Undisposed));
        }
        if self.awaits_rejection() {
            // An unfilled original keeps the frame: its per-row work and
            // its delivery are still owed.
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        self.finish_frame_inner(ports)
    }

    #[cfg(test)]
    #[allow(clippy::result_large_err)] // Refusal preserves the same frame and original custody.
    pub(crate) fn finish_pending_h3(
        self,
        ports: &mut JointPublicationPorts<'_>,
        lane: &crate::inventory_semantics::AttestedSemanticLane,
    ) -> Result<DisposedJointQuantum, (Self, RawQuantumRefusal)> {
        if let Err(reason) = self.preflight(ports) {
            return Err((self, reason));
        }
        let mut held = Some(self);
        lane.with_joint_continuation(|view| {
            held.take()
                .expect("the original frame moves into one pending check")
                .finish_pending_h3_with_view(ports, view)
        })
        .unwrap_or_else(|| {
            Err((
                held.expect("an unavailable view preserves the original frame"),
                RawQuantumRefusal::H3Undisposed,
            ))
        })
    }

    #[allow(clippy::result_large_err)] // Refusal preserves the same frame and original custody.
    pub(crate) fn finish_pending_h3_with_view(
        self,
        ports: &mut JointPublicationPorts<'_>,
        view: &crate::inventory_semantics::JointContinuationView<'_>,
    ) -> Result<DisposedJointQuantum, (Self, RawQuantumRefusal)> {
        if let Err(reason) = self.preflight(ports) {
            return Err((self, reason));
        }
        if !self.pending_h3_is_owned(ports, view) {
            return Err((self, RawQuantumRefusal::H3Undisposed));
        }
        if !self.bound || self.active.is_some() || self.pending != 0 || self.awaits_rejection() {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        // The exact continuation above qualified all negative consumers and
        // original H8/H9 owners. They may remain Future only here; no generic
        // finish or H3 void acknowledgement is manufactured for history
        // still held by the live producer. Negative-only histories may have
        // completed their original spans, without any positive replay.
        if self.consumers.iter().any(|consumer| {
            !matches!(
                consumer.state,
                ConsumerState::Future | ConsumerState::NegativeOnly | ConsumerState::LossDelivered
            )
        }) {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        self.fence_histories_ended_outside_a_seal(ports);
        let fault_after = self.audit.fault_after;
        let disposed = DisposedJointQuantum {
            identity: self.identity(),
            frontier: self.frontier,
        };
        drop(self); // Only frame buffers drop; physical originals retain their owners.
        // Zero eligible heads still require the same exact continuation and
        // native prefix. A refused finish must leave the baseline unchanged.
        let (_, owner, _, _, _) = ports.split();
        owner.adapter_mut().audit.pin_fault(fault_after);
        Ok(disposed)
    }

    #[allow(clippy::result_large_err)] // Original frame returned on refusal.
    pub(super) fn finish_frame_inner(
        self,
        ports: &mut JointPublicationPorts<'_>,
    ) -> Result<DisposedJointQuantum, (Self, RawQuantumRefusal)> {
        if let Err(reason) = self.preflight(ports) {
            return Err((self, reason));
        }
        if !self.bound || self.active.is_some() || self.pending != 0 {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        if self.original_failures().any(|failure| {
            self.consumers.iter().any(|consumer| {
                failure.affects_domain(consumer.target.bootstrap().domain())
                    && consumer.state != ConsumerState::LossDelivered
            })
        }) {
            return Err((self, RawQuantumRefusal::DispositionMismatch));
        }
        self.fence_histories_ended_outside_a_seal(ports);
        // Check the complete union first. No first original may acknowledge
        // H3 while a later original still has an undisposed consumer.
        for failure in self.original_failures() {
            if let Some(voided_below) = failure.h3_voided {
                let (_, _, _, finalizer, producers) = ports.split();
                finalizer.acknowledge_h3_void(H3VoidAcknowledgement {
                    producers: producers.clone(),
                    voided_below,
                });
            }
        }
        Ok(DisposedJointQuantum {
            identity: self.identity(),
            frontier: self.frontier,
        })
    }

    /// A history can end between two seals: its calls were replayed without
    /// a proof, or one came that the journal does not have. No seal closes its
    /// key then, and without a fence no new history could begin.
    fn fence_histories_ended_outside_a_seal(&self, ports: &mut JointPublicationPorts<'_>) {
        let (registry, owner, _, _, _) = ports.split();
        let (adapter, _) = owner.parts();
        for consumer in &self.consumers {
            let target = &consumer.target;
            if let Some(end) = registry.take_unfenced_end(target) {
                let at = self.frontier;
                super::deliver::fence_ended_key(registry, adapter, target, at, None, end);
            }
        }
    }

    /// Up to which position the journal ended every history for a loss this
    /// frame would acknowledge at its end.
    pub(crate) fn ended_at_h3_loss(&self) -> Option<u64> {
        let ended = self.original_failures();
        ended.filter_map(|failure| failure.h3_voided).max()
    }

    /// The carried void of a frame that is thrown away, for the consumers that
    /// have not heard of it: the next frame has to tell them. Without that their
    /// histories stay closed and never begin again.
    pub(crate) fn take_untold_void(&mut self) -> Option<super::super::joint_driver::PendingVoid> {
        let mut failure = self.void_failure.take()?;
        let lease = self.void_storage.take().expect("a carried void is paid");
        let told: BTreeSet<ObjectDomain> = (self.consumers.iter())
            .filter(|consumer| consumer.state == ConsumerState::LossDelivered)
            .map(|consumer| consumer.target.bootstrap().domain())
            .collect();
        if let SealFailureScope::AffectedDomains(domains) = &mut failure.scope {
            domains.retain(|domain| !told.contains(domain));
            if domains.is_empty() {
                return None;
            }
        }
        let bytes = lease.bytes();
        Some(super::super::joint_driver::PendingVoid {
            failure,
            bytes,
            lease,
        })
    }

    /// Abandon disposal for the exit hold: mint the frame's completion
    /// metadata without seal proof. The caller holds the semantic lane
    /// for exit, so the frame can never resume; its unfinished audit
    /// state drops with its buffers (physical originals retain their
    /// owners) and the abandon gap discloses the loss. No H3 void is
    /// acknowledged: the seal never consumed this frame's evidence.
    pub(crate) fn abandon_unfinished(self) -> DisposedJointQuantum {
        let disposed = DisposedJointQuantum {
            identity: self.identity(),
            frontier: self.frontier,
        };
        drop(self); // Only frame buffers drop; physical originals retain their owners.
        disposed
    }
}
