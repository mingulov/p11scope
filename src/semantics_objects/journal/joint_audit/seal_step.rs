//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

impl IngestedJointQuantum {
    #[cfg(test)]
    pub(crate) fn seal_next_bounded(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        births: &mut impl JointBirthEvidenceSource,
        fault: &impl FaultEpoch,
        remaining: &mut usize,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        let mut pools = super::super::SealPools::shared(remaining);
        self.seal_next_inner(ports, births, fault, &mut pools)
    }

    /// Machine seal call: the barrier scan draws from `scan`, the slices of
    /// the caller's poll, while every step draws from the shared action pool,
    /// so a small seal still decides in one service. A scan the poll has no
    /// time to finish leaves the slice spent and resumes on the next poll's.
    pub(crate) fn seal_next_credited(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        births: &mut impl JointBirthEvidenceSource,
        fault: &impl FaultEpoch,
        scan: &mut super::super::ScanSlices,
        steps: &mut usize,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        let mut pools = super::super::SealPools::split(scan, steps);
        self.seal_next_inner(ports, births, fault, &mut pools)
    }

    pub(super) fn seal_next_inner(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        births: &mut impl JointBirthEvidenceSource,
        fault: &impl FaultEpoch,
        pools: &mut super::super::SealPools,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        self.preflight(ports)?;
        if !self.bound {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        if *pools.steps() == 0 {
            return Ok(self.progress());
        }
        // Deferred rejection work first: no original is read, sealed past
        // or delivered until its per-row work has filled it.
        if self.awaits_rejection() {
            let (_, owner, _, _, _) = ports.split();
            let (adapter, model) = owner.parts();
            if !self.complete_rejections(adapter, model, pools.steps()) {
                return Ok(QuantumSealProgress::DeliveryReady);
            }
            self.reconcile_provisional(ports)?;
            if let Some(parked) = self.parked.take() {
                return Ok(self.settle_outcome(
                    ports,
                    parked.consumer,
                    parked.outcome,
                    parked.storage,
                    parked.bytes,
                    pools.steps(),
                ));
            }
        }
        if self.active.is_some() {
            return Ok(QuantumSealProgress::DeliveryReady);
        }
        if self.pending == 0 {
            return Ok(self.progress());
        }
        // Pending-H3 negative service may have visited every consumer while
        // leaving original producer-owned history Pending. Only the exact
        // continuation can turn it Future; no finished-cursor indexing.
        if self.cursor == self.consumers.len() {
            return Ok(QuantumSealProgress::LocalPending);
        }
        let index = self.cursor;
        if self
            .failure_for(self.consumers[index].target.bootstrap().domain())
            .is_some()
        {
            return Ok(QuantumSealProgress::DeliveryReady);
        }
        if self.failure.is_some() {
            return Ok(QuantumSealProgress::LocalPending);
        }
        if let FrameIngress::Disposed(reason) = self.ingress {
            let _ = reason; // Retain the original reason, never positive authority.
            return Ok(QuantumSealProgress::DeliveryReady);
        }
        // Only a Joint history seals positively: an S1-only consumer is
        // Pending solely for a failure that names it (served above).
        if self.consumers[index].mode != FeedMode::Joint || self.consumers[index].provisional {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        // An unrelated raw-only image negative does not replace the actual
        // clean collection audit for this disjoint selected Joint target.
        let target = self.consumers[index].target;
        let (_, owner, bindings, _, _) = ports.split();
        let binding = bindings
            .get(target.caller())
            .ok_or(RawQuantumRefusal::Admission)?;
        let bounds = ReplayBounds::sample(owner.adapter(), owner.model())
            .ok_or(RawQuantumRefusal::Capacity)?;
        let bytes = result_storage_bound(owner.adapter(), owner.model())
            .and_then(|base| base.checked_add(bounds.retained_bytes()?))
            .ok_or(RawQuantumRefusal::Capacity)?;
        let temporary = bounds
            .temporary_bytes()
            .ok_or(RawQuantumRefusal::Capacity)?;
        let reserver = owner
            .ledger()
            .resource_reserver()
            .ok_or(RawQuantumRefusal::ForeignLedger)?;
        let storage = reserver
            .reserve(bytes)
            .map_err(RawQuantumRefusal::Resource)?;
        let locator_storage = reserver
            .reserve(temporary)
            .map_err(RawQuantumRefusal::Resource)?;
        let replay = ReplayPreparation::allocate(bounds, locator_storage)
            .ok_or(RawQuantumRefusal::Capacity)?;
        let (adapter, model) = owner.parts();
        let input = AuditedDomainInput {
            audit: &self.audit,
            receipt: target.bootstrap(),
            frontier: self.frontier,
        };
        let mut selected = SelectedBirth {
            source: births,
            target: &target,
            binding,
        };
        let mark = adapter.rejection_mark();
        // A refusal decided by this seal runs its inline rejection work
        // from the step pool, never past it. The barrier scan charges
        // the scan slice per examined row before it.
        adapter.bound_inline_credit(*pools.steps());
        let attempt = adapter.seal_in_audit(
            model,
            input,
            &mut selected,
            fault,
            replay,
            &mut self.seal_barrier,
            pools,
        );
        let spent = adapter.take_inline_spent();
        let steps = pools.steps();
        *steps = steps.saturating_sub(spent);
        let outcome = match attempt {
            super::super::SealAttempt::Yielded => {
                // The barrier scan spent its slice and saved its
                // cursor; the same seal resumes next service with
                // more budget. No decision, no active, no advance.
                // (`storage` drops here, refunding its reservation.)
                return Ok(QuantumSealProgress::LocalPending);
            }
            super::super::SealAttempt::Decided(outcome) => outcome,
        };
        assert!(
            outcome_storage(&outcome).is_some_and(|actual| actual <= bytes),
            "retained seal result exceeds its checked preflight bound"
        );
        assert!(
            lookup_storage(&outcome).is_some_and(|actual| actual <= temporary),
            "retained original lookup exceeds its original preflight lease"
        );
        if outcome.is_err()
            && let Some(ticket) = adapter.rejection_issued_since(mark)
        {
            // The refusal published; its per-row work (an audit void's
            // preserve/fence/wipe, a doomed key's model rows) runs under
            // this shared budget, resuming next service when it
            // exhausts. The outcome settles only once filled.
            self.parked = Some(ParkedSeal {
                consumer: index,
                ticket: Some(ticket),
                outcome,
                storage,
                bytes,
            });
            if !self.complete_rejections(adapter, model, pools.steps()) {
                return Ok(QuantumSealProgress::DeliveryReady);
            }
            let parked = self.parked.take().expect("filled parked seal");
            return Ok(self.settle_outcome(
                ports,
                parked.consumer,
                parked.outcome,
                parked.storage,
                parked.bytes,
                pools.steps(),
            ));
        }
        Ok(self.settle_outcome(ports, index, outcome, storage, bytes, pools.steps()))
    }

    /// Settle one selected seal outcome (filled): a broad failure
    /// requeues every consumer it affects; a wait that needs future
    /// input (claims, floors, corroborating returns, a fresh birth's
    /// first history, or an awaited terminal) waits as future input;
    /// anything else becomes the active delivery.
    pub(super) fn settle_outcome(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        index: usize,
        outcome: Result<SealSuccess, SealFailure>,
        storage: ResourceLease,
        bytes: usize,
        remaining: &mut usize,
    ) -> QuantumSealProgress {
        assert!(
            outcome_storage(&outcome).is_some_and(|actual| actual <= bytes),
            "retained seal result exceeds its checked preflight bound"
        );
        let (registry, owner, _, _, _) = ports.split();
        let adapter = owner.adapter();
        if let Err(failure) = &outcome {
            if matches!(failure.scope, SealFailureScope::AffectedDomains(_)) {
                let failure = outcome.expect_err("checked original broad failure");
                for consumer in &mut self.consumers {
                    if failure.affects_domain(consumer.target.bootstrap().domain()) {
                        self.pending += usize::from(consumer.state != ConsumerState::Pending);
                        self.future -= usize::from(consumer.state == ConsumerState::Future);
                        consumer.state = ConsumerState::Pending;
                        consumer.failure = FailureReplayCursor::default();
                    }
                }
                // One broad failure may revisit earlier positives. Rewind
                // once, rather than rescan the whole target list per delivery.
                self.cursor = self
                    .consumers
                    .iter()
                    .position(|consumer| consumer.state == ConsumerState::Pending)
                    .unwrap_or(self.consumers.len());
                self.failure = Some(failure);
                self.failure_storage = Some(storage);
                self.reset_park();
                return QuantumSealProgress::DeliveryReady;
            }
            // A wait that needs future input (claims, floors,
            // corroborating returns, or a fresh birth's first history)
            // can only be grounded by the caller's future calls: this
            // immutable frame never seals it, so it waits as future
            // input exactly like an awaited terminal, instead of
            // retrying until the lane-wide no-progress bound stops
            // every caller. The seal just adjudicated this wait on
            // staging nothing has touched since (a wait issues no
            // rejection, so no fill ran between the seal and this
            // settle): remember its decision instead of re-scanning
            // staging. Only an undecided wait consults the terminal
            // fallback, which the same paid seal scan decided, and a
            // decided UnboundStaging barrier is still present, so no
            // terminal is awaited past it. An UnboundStaging barrier (calls
            // of unknown processes) made only of BEGINs still in flight at
            // this cut is future input too: their returns, and the S1
            // calls that dispose or refuse their images, arrive in a later
            // quantum. A barrier whose oldest in-flight row is newer than
            // the last granted frontier gets one grace frame; a row still
            // barring a later frame retries toward the void shed.
            let wait = adapter.last_seal_wait();
            if failure.gap == JournalGap::BoundNotReady
                && (seal_wait_advances_as_future(wait, false)
                    || (wait != super::super::SealWait::UnboundStaging
                        && adapter.last_seal_awaits_terminal())
                    || (wait == super::super::SealWait::UnboundStaging
                        && adapter.take_unbound_in_flight_grace(self.frontier.0)))
            {
                // This original target advanced without a delivery. Charge
                // the same shared slice so later targets and the machine's
                // no-progress guard observe the actual committed work. The
                // decision credit is reserved: with no budget left the
                // same seal retries with fresh budget instead of advancing
                // for free or underflowing the slice.
                let Some(left) = remaining.checked_sub(1) else {
                    // (`storage` drops here, refunding its reservation.)
                    return QuantumSealProgress::LocalPending;
                };
                *remaining = left;
                if waits_for_running_call(wait) {
                    registry.note_running_call(&self.consumers[index].target);
                }
                self.advance_consumer(ConsumerState::Future);
                return QuantumSealProgress::AwaitFutureInput;
            }
        }
        self.active = Some(ActiveSeal {
            consumer: index,
            outcome,
            replay: SealReplayCursor::default(),
            _storage: storage,
        });
        QuantumSealProgress::DeliveryReady
    }

    #[cfg(test)]
    pub(crate) fn seal_next(
        &mut self,
        ports: &mut JointPublicationPorts<'_>,
        births: &mut impl JointBirthEvidenceSource,
        fault: &impl FaultEpoch,
    ) -> Result<QuantumSealProgress, RawQuantumRefusal> {
        let mut remaining = usize::MAX;
        self.seal_next_bounded(ports, births, fault, &mut remaining)
    }
}
