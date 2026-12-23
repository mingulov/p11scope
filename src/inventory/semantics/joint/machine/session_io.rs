//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

/// The final read ends at Q, but first where calls from before skipped hooks
/// end, so that those are still judged by their own time.
fn stop_before_q(
    session: &crate::attach::Session,
    q: &CollectedFinishQ,
    calls_from: Option<usize>,
) -> EventsStop {
    match session.checked_events_end(calls_from) {
        Some(checked) if checked < q.events_stop() => EventsStop::Checked(checked),
        _ => EventsStop::AtQ(q.events_stop()),
    }
}

/// No Session borrow survives a leaf call. The retained producer allocation
/// is captured once; every operation checks it against the same live owner.
#[allow(dead_code)] // The actual Session bridge is staged until ordinary driver selection.
pub(in crate::inventory_semantics::joint) struct SessionMachineIo {
    pub(in crate::inventory_semantics::joint) producers: SessionDrainProducers,
    pub(super) discovery: Option<DiscoveryDomain>,
}

#[allow(dead_code)] // Paired with the inactive actual Session entrypoints below.
impl SessionMachineIo {
    pub(super) fn live_owner<'a>(
        &self,
        lane: &'a mut AttestedSemanticLane,
    ) -> Result<&'a mut crate::inventory_semantics::LiveLane, SemanticRefusal> {
        if lane.domain() != self.producers.native_domain() {
            return Err(SemanticRefusal::Unavailable);
        }
        let live = lane
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.gate.finished()
            || !live
                .session
                .drain_producers()
                .as_ref()
                .is_some_and(|own| own.same_producers(&self.producers))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(live)
    }

    pub(super) fn live<'a>(
        &self,
        lane: &'a mut AttestedSemanticLane,
    ) -> Result<&'a mut crate::inventory_semantics::LiveLane, SemanticRefusal> {
        let live = self.live_owner(lane)?;
        if live.gate.gated() {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(live)
    }

    pub(super) fn live_at_q<'a>(
        &self,
        lane: &'a mut AttestedSemanticLane,
        q: &CollectedFinishQ,
    ) -> Result<&'a mut crate::inventory_semantics::LiveLane, SemanticRefusal> {
        let live = self.live_owner(lane)?;
        let discovery = live
            .session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if !q.matches_owner(&self.producers, discovery)
            || self
                .discovery
                .as_ref()
                .is_some_and(|own| !own.same_allocation(discovery))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        Ok(live)
    }
}

impl JointMachineIo for SessionMachineIo {
    fn producers(&self) -> &SessionDrainProducers {
        &self.producers
    }

    fn stage_events(
        &mut self,
        lane: &mut AttestedSemanticLane,
        quantum: usize,
        stop: Option<usize>,
    ) -> crate::events::EventsStageOutcome {
        // Gated, finished or foreign lanes keep today's direct reads:
        // the queue only ever moves bytes the collector would read.
        let live = match self.live(lane) {
            Ok(live) => live,
            Err(_) => return crate::events::EventsStageOutcome::default(),
        };
        let drain = match live.session.event_drain() {
            Ok(drain) => drain,
            Err(_) => return crate::events::EventsStageOutcome::default(),
        };
        drain.stage_events(quantum, stop)
    }

    fn service_unlinked_discovery(
        &mut self,
        lane: &mut AttestedSemanticLane,
        work: usize,
        deadline: Instant,
    ) -> Result<usize, SemanticRefusal> {
        let live = self.live(lane)?;
        live.capture
            .service_live_discovery_until(&mut live.session, work, deadline)
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    fn request_finish_stop(
        &mut self,
        lane: &mut AttestedSemanticLane,
    ) -> Result<(), SemanticRefusal> {
        self.live_owner(lane)?;
        lane.request_semantic_stop();
        Ok(())
    }

    fn observe_finish_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        grant: Option<&SessionDrainGrant>,
    ) -> Result<Option<CollectedFinishQ>, SemanticRefusal> {
        let live = self.live_owner(lane)?;
        let observed = live
            .session
            .observe_collected_finish_q(&self.producers, grant)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if let Some(q) = observed.as_ref() {
            self.discovery = Some(
                live.session
                    .collected_finish_discovery_domain(q)
                    .map_err(|_| SemanticRefusal::Unavailable)?
                    .clone(),
            );
        }
        Ok(observed)
    }

    fn reach_skipped_hooks(&mut self, lane: &mut AttestedSemanticLane) -> Option<u64> {
        let live = self.live_owner(lane).ok()?;
        if !live.session.events_reach_skip() {
            return None;
        }
        // The histories end also when the epoch cannot be read now.
        let io = live.session.joint_collection_io().ok();
        let epoch = io.and_then(|(_, _, fault)| fault.fault_epoch().ok());
        Some(epoch.unwrap_or(0))
    }

    fn stands_at_skipped_hooks(&mut self, lane: &mut AttestedSemanticLane) -> bool {
        self.live_owner(lane)
            .is_ok_and(|live| live.session.events_stand_at_skip())
    }

    fn finish_discovery_domain(&self) -> Result<&DiscoveryDomain, SemanticRefusal> {
        self.discovery.as_ref().ok_or(SemanticRefusal::Unavailable)
    }

    fn collect_raw_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &SemanticResourceReserver,
        q: &CollectedFinishQ,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal> {
        let live = self
            .live_at_q(lane, q)
            .map_err(|_| RawQuantumRefusal::Stopped)?;
        let stop = stop_before_q(&live.session, q, None);
        let (drain, rows, fault) = live
            .session
            .joint_collection_io_at_q(q)
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        let rows = rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?;
        RawJointQuantum::begin_bounded_with_adapter(
            drain,
            rows,
            capacity,
            work,
            Some(stop),
            &fault,
            &self.producers,
            |bytes| reserve.reserve(bytes),
            adapter,
        )
    }

    fn continue_raw_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        q: &CollectedFinishQ,
        work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal> {
        let live = self
            .live_at_q(lane, q)
            .map_err(|_| RawQuantumRefusal::Stopped)?;
        let stop = stop_before_q(&live.session, q, raw.calls_began_at());
        let (drain, rows, fault) = live
            .session
            .joint_collection_io_at_q(q)
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        raw.continue_bounded_with_adapter(
            drain,
            rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?,
            work,
            Some(stop),
            &fault,
            &self.producers,
            adapter,
        )
    }

    fn service_finish_discovery(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        q: &CollectedFinishQ,
        work: usize,
    ) -> Result<LaneDrainOutcome, SemanticRefusal> {
        let live = self.live_at_q(lane, q)?;
        coordinator.service_collected_finish_session(&mut live.session, q, work)
    }

    fn finish_h0_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
    ) -> Result<usize, SemanticRefusal> {
        let live = lane.live.as_deref().ok_or(SemanticRefusal::Unavailable)?;
        let discovery = live
            .session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if live.gate.finished() || !q.matches_owner(&self.producers, discovery) {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .collected_stop_at_q_storage_bytes(raw, adapter, &self.producers, discovery, q)
            .map_err(|_| SemanticRefusal::ProviderStorage)
    }

    fn finish_h0_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        q: &CollectedFinishQ,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        let live = self.live_at_q(lane, q)?;
        let discovery = live
            .session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?
            .clone();
        let positions = live
            .session
            .discovery_positions()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if positions.consumer != q.discovery_stop()
            || coordinator.collected_finish_discovery_pending(live.session.staged_discovery_len())
        {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .stop_collected_at_q(
                raw,
                coordinator.joint_capture().adapter(),
                &self.producers,
                &discovery,
                q,
                report,
            )
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    fn collect_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &SemanticResourceReserver,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal> {
        let live = self.live(lane).map_err(|_| RawQuantumRefusal::Stopped)?;
        let stop = live
            .session
            .checked_events_end(None)
            .map(EventsStop::Checked);
        let (drain, rows, fault) = live
            .session
            .joint_collection_io()
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        let rows = rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?;
        RawJointQuantum::begin_bounded_with_adapter(
            drain,
            rows,
            capacity,
            work,
            stop,
            &fault,
            &self.producers,
            |bytes| reserve.reserve(bytes),
            adapter,
        )
    }

    fn continue_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal> {
        let live = self.live(lane).map_err(|_| RawQuantumRefusal::Stopped)?;
        let stop = live
            .session
            .checked_events_end(raw.calls_began_at())
            .map(EventsStop::Checked);
        let (drain, rows, fault) = live
            .session
            .joint_collection_io()
            .map_err(|_| RawQuantumRefusal::DrainUnbound)?;
        let rows = rows.ok_or(RawQuantumRefusal::ForeignDescriptors)?;
        raw.continue_bounded_with_adapter(drain, rows, work, stop, &fault, &self.producers, adapter)
    }

    fn tick_collected(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.live(lane)?;
        lane.tick_collected(bindings, raw)
    }

    fn pending_h0_at_q_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
    ) -> Result<Option<usize>, SemanticRefusal> {
        let live = lane.live.as_deref().ok_or(SemanticRefusal::Unavailable)?;
        if live.gate.finished()
            || !live
                .session
                .collected_finish_discovery_domain(q)
                .is_ok_and(|actual| actual.same_allocation(discovery))
            || !live
                .session
                .drain_producers()
                .as_ref()
                .is_some_and(|own| own.same_producers(&self.producers))
        {
            return Err(SemanticRefusal::Unavailable);
        }
        live.capture
            .pending_h0_at_q_storage_bytes(raw, adapter, &self.producers, discovery, q)
            .map_err(|_| SemanticRefusal::ProviderStorage)
    }

    fn resolve_pending_h0_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
        discovery: &DiscoveryDomain,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        let live = self.live_at_q(lane, q)?;
        live.capture
            .resolve_collected_pending_at_q(
                &mut live.session,
                raw,
                adapter,
                &self.producers,
                discovery,
                q,
                report,
            )
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    fn expire_collected_h0_for_guard(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        // Guard expiry is terminal disposal, not service: it runs on a
        // gated lane (a Finish gates, then its stall guard must still
        // expire waiters and publish), failing closed only on owner,
        // finished or producer mismatch like the at-Q paths.
        self.live_owner(lane)?;
        lane.expire_joint_h0_stall_for_guard(raw)
    }

    fn prepare_publication(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
    ) -> anyhow::Result<()> {
        self.live(lane).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication(engine_changed, lane, raw, &self.producers)
    }

    fn prepare_publication_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.live(lane).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication_with_acquisition(
            engine_changed,
            lane,
            raw,
            &self.producers,
            acquisition,
        )
    }

    fn tick_collected_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: &CollectedFinishQ,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.live_at_q(lane, q)?;
        lane.tick_collected_at_q(bindings, raw, q)
    }

    fn prepare_publication_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        q: &CollectedFinishQ,
    ) -> anyhow::Result<()> {
        self.live_at_q(lane, q).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication(changed, lane, raw, &self.producers)
    }

    fn prepare_publication_at_q_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        q: &CollectedFinishQ,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.live_at_q(lane, q).map_err(anyhow::Error::msg)?;
        coordinator.prepare_joint_publication_with_acquisition(
            changed,
            lane,
            raw,
            &self.producers,
            acquisition,
        )
    }

    #[allow(clippy::too_many_arguments)] // Delegate the same original candidate/negative/native subject to Capture.
    fn consume_birth(
        &mut self,
        lane: &mut AttestedSemanticLane,
        offer: &mut BirthOffer,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        let live = self
            .live(lane)
            .map_err(|_| BirthObservationRefusal::BindingMismatch)?;
        live.capture.consume_birth(
            &mut live.session,
            offer,
            absence,
            input,
            binding,
            &live.attached,
            proof,
            adapter,
        )
    }

    #[allow(clippy::too_many_arguments)] // The same original candidate is checked against its Q-bound owner.
    fn consume_birth_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        offer: &mut BirthOffer,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
        q: &CollectedFinishQ,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        let live = self
            .live_at_q(lane, q)
            .map_err(|_| BirthObservationRefusal::BindingMismatch)?;
        live.capture.consume_birth(
            &mut live.session,
            offer,
            absence,
            input,
            binding,
            &live.attached,
            proof,
            adapter,
        )
    }

    fn acquire_absence(
        &mut self,
        lane: &mut AttestedSemanticLane,
        binding: &SemanticCallerBinding,
        slot: u32,
        adapter: &mut JournalAdapter,
    ) -> Result<CommittedAbsenceBirth, BirthObservationRefusal> {
        let live = self
            .live(lane)
            .map_err(|_| BirthObservationRefusal::BindingMismatch)?;
        live.capture.acquire_absence_birth(
            &mut live.session,
            binding,
            &live.attached,
            slot,
            adapter,
        )
    }

    fn absence_query_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        object: PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize> {
        let live = lane.live.as_deref()?;
        if live.gate.gated()
            || live.gate.finished()
            || !self
                .producers
                .same_producers(&live.session.drain_producers()?)
        {
            return None;
        }
        live.session
            .absence_query_storage_bytes(object, target_copy)
    }

    fn with_native<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        self.live(lane)?;
        lane.with_joint_commit_io_for_births(witnesses, inspect)
    }

    fn with_native_at_q<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        q: &CollectedFinishQ,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        self.live_at_q(lane, q)?;
        lane.with_joint_commit_io_for_births(witnesses, inspect)
    }
}
