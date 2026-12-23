//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

impl RawJointQuantum {
    /// Collect validated original records through the actual retained cursor.
    /// Reserve both arrays from the capture's existing pool BEFORE allocation,
    /// fault reads or polling. Refusal leaves the cursor untouched. Comparing
    /// the retained producer pair here establishes only wire custody: the
    /// existing admission-based SessionDrainGrant remains necessary for ingest.
    #[cfg(test)]
    pub(crate) fn collect<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<Self, RawQuantumRefusal> {
        Self::collect_inner(
            drain,
            descriptors,
            limit,
            fault,
            producers,
            reserve,
            None,
            limit.min(1_024),
        )
    }

    #[allow(clippy::too_many_arguments)] // One retained cursor, pool and resource owner, no second handle.
    pub(crate) fn collect_with_adapter<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        adapter: &mut JournalAdapter,
    ) -> Result<Self, RawQuantumRefusal> {
        if drain.domain_id() != producers.events_id() {
            return Err(RawQuantumRefusal::ForeignDrain);
        }
        if !adapter.bind_resource_producers(producers) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if adapter.ledger.generation().is_none() {
            return Err(RawQuantumRefusal::ForeignLedger);
        }
        adapter
            .ledger
            .prepare_capacity()
            .map_err(RawQuantumRefusal::Ledger)?;
        Self::collect_inner(
            drain,
            descriptors,
            limit,
            fault,
            producers,
            reserve,
            Some((
                &mut adapter.ledger,
                adapter.staged.open(),
                producers,
                adapter.taint.tainted_images(),
                adapter.taint.derived_absent(),
            )),
            limit.min(1_024),
        )
    }

    #[allow(clippy::too_many_arguments)] // Common allocation path for the marked legacy fixture and actual owner.
    pub(super) fn collect_inner<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        resources: Option<ResourceContext<'_>>,
        initial_work: usize,
    ) -> Result<Self, RawQuantumRefusal> {
        if drain.domain_id() != producers.events_id() {
            return Err(RawQuantumRefusal::ForeignDrain);
        }
        if !(1..=LIVE_POLL_QUANTUM).contains(&limit) {
            return Err(RawQuantumRefusal::InvalidLimit);
        }
        let identity = NEXT_RAW_QUANTUM
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                last.checked_add(1)
            })
            .map(|last| RawQuantumIdentity(last + 1))
            .map_err(|_| RawQuantumRefusal::IdentityExhausted)?;
        let charge = reserve(Self::storage_bytes(limit)).map_err(RawQuantumRefusal::Resource)?;
        let mut ordered = Vec::new();
        let mut ordinary = Vec::new();
        let mut h0_origins = Vec::new();
        let mut invocations = Vec::new();
        ordered
            .try_reserve_exact(limit)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        ordinary
            .try_reserve_exact(limit)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        h0_origins
            .try_reserve_exact(limit)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        invocations
            .try_reserve_exact(limit.min(super::super::MAX_UNSETTLED_STAGED))
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        // Capacity is the requested allocation, not an advisory callback
        // limit. Refuse an allocator over-reservation before touching EVENTS.
        if ordered.capacity() != limit
            || ordinary.capacity() != limit
            || h0_origins.capacity() != limit
            || invocations.capacity() != limit.min(super::super::MAX_UNSETTLED_STAGED)
        {
            return Err(RawQuantumRefusal::Allocation);
        }
        let fault_before = fault.fault_epoch().map_err(RawQuantumRefusal::Fault)?;
        if fault_before > u64::from(u32::MAX) {
            return Err(RawQuantumRefusal::Fault(FaultReadError::Saturated));
        }
        let malformed_seen = drain.malformed();
        let discarded_seen = drain.discarded();
        let audit = JournalCollection {
            ingested: 0,
            ordinary: 0,
            malformed_delta: 0,
            discarded_delta: 0,
            counter_error: malformed_seen == u64::MAX || discarded_seen == u64::MAX,
            resource_refused: false,
            fault_before,
            fault_after: fault_before,
            fault_error: None,
            drain_domain: drain.domain_id(),
            h0_allocated_below: 0,
        };
        let mut retained = Self {
            identity,
            ordered,
            ordinary,
            audit,
            native: producers.native_domain(),
            producers: producers.clone(),
            descriptors: *descriptors,
            capacity: limit,
            attempted: 0,
            malformed_seen,
            discarded_seen,
            h0_origins,
            h0_delivered: 0,
            completed_delivered: false,
            h0_pending: false,
            h0_reported: false,
            h0_owner: None,
            finish: None,
            invocations,
            ledger_generation: resources
                .as_ref()
                .and_then(|(ledger, _, _, _, _)| ledger.generation()),
            resource_refused: false,
            cuts: None,
            _charge: charge,
        };
        if initial_work != 0 {
            retained.poll_slice(drain, descriptors, initial_work, fault, resources);
        }
        Ok(retained)
    }
}
