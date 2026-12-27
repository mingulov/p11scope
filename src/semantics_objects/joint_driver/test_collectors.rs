//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

//! Short forms of the collector for tests.

use super::*;

impl RawJointQuantum {
    /// The product's collector with a stop position to choose and the first
    /// slice as large as allowed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn collect_bounded_with_adapter<S: BoundedRecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        stop: Option<EventsStop>,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        adapter: &mut JournalAdapter,
    ) -> Result<Self, RawQuantumRefusal> {
        Self::begin_bounded_with_adapter(
            drain,
            descriptors,
            limit,
            limit.min(1_024),
            stop,
            fault,
            producers,
            reserve,
            adapter,
        )
        .map(|(raw, _)| raw)
    }

    /// One slice into an adapter's ledger with no cursor cuts, so a test can
    /// hold several quanta of one adapter that it never ingested. The
    /// product's collector refuses a second one in that state.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn collect_with_adapter<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
        adapter: &mut JournalAdapter,
    ) -> Result<Self, RawQuantumRefusal> {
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
        let mut raw = Self::collect_inner(
            drain,
            descriptors,
            limit,
            fault,
            producers,
            reserve,
            adapter.ledger.generation(),
        )?;
        raw.poll_slice(
            drain,
            descriptors,
            limit.min(1_024),
            fault,
            Some((
                &mut adapter.ledger,
                adapter.staged.open(),
                producers,
                adapter.taint.tainted_images(),
                adapter.taint.derived_absent(),
            )),
        );
        Ok(raw)
    }

    /// The product's continuation while the producers still run.
    pub(crate) fn continue_collect_with_adapter<S: BoundedRecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        adapter: &mut JournalAdapter,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        self.continue_bounded_with_adapter(
            drain,
            descriptors,
            work,
            None,
            fault,
            producers,
            adapter,
        )
    }

    /// Records only, with no ledger: for tests of what comes after
    /// collection. The product always collects with one.
    pub(crate) fn collect<S: RecordSource>(
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        limit: usize,
        fault: &impl FaultEpoch,
        producers: &SessionDrainProducers,
        reserve: impl FnOnce(usize) -> Result<ResourceLease, SemanticResourceRefusal>,
    ) -> Result<Self, RawQuantumRefusal> {
        let mut raw =
            Self::collect_inner(drain, descriptors, limit, fault, producers, reserve, None)?;
        raw.poll_slice(drain, descriptors, limit.min(1_024), fault, None);
        Ok(raw)
    }

    /// One more slice with no cursor cuts, for tests that change a source's
    /// counters between slices. The product refuses that as another boundary
    /// and only ever sees them change during a read.
    pub(crate) fn continue_collect<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        self.observe_counters(drain.malformed(), drain.discarded());
        self.observe_fault(fault.fault_epoch())
            .map_err(RawQuantumRefusal::Fault)?;
        let work = work.min(self.capacity - self.attempted);
        Ok(self.poll_slice(drain, descriptors, work, fault, None))
    }

    fn poll_slice<S: RecordSource>(
        &mut self,
        drain: &mut EventDrain<S>,
        descriptors: &[ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
        work: usize,
        fault: &impl FaultEpoch,
        resources: Option<ResourceContext<'_>>,
    ) -> crate::events::DispatchPoll {
        self.poll_slice_using(
            drain,
            descriptors,
            work,
            fault,
            resources,
            |drain, rows, work, ordinary, journal| {
                Ok(drain.poll_dispatched_quantum(Some(work), rows, ordinary, journal))
            },
        )
    }
}
