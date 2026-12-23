//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

pub(crate) struct JointWorkBudget {
    pub(crate) remaining_actions: usize,
    pub(crate) deadline: Instant,
}
impl JointWorkBudget {
    pub(super) fn available(&self) -> bool {
        self.remaining_actions != 0 && Instant::now() < self.deadline
    }
    pub(super) fn spend(&mut self, actions: usize) {
        self.remaining_actions = self.remaining_actions.saturating_sub(actions);
    }
}

#[derive(Clone, Copy)]
pub(crate) enum JointServiceMode {
    Running,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointServiceProgress {
    Pending,
    Published,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JointCommitRefusal {
    NotInitialized,
    OutstandingRequest,
    DispositionRequired,
}

/// The real Session implementation below and the genuine H0 fixture replace
/// only native/cursor leaves. No method supplies a prepared call, H3, audit,
/// seal, receipt or publication-completion word.
pub(crate) trait JointMachineIo {
    fn producers(&self) -> &SessionDrainProducers;
    /// Running S1-only service uses the same retained Session cursor. Linked
    /// Joint keeps its publication-bearing DISCOVERY for its existing owner.
    fn service_unlinked_discovery(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _work: usize,
        _deadline: Instant,
    ) -> Result<usize, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// The Session override admits the live Finish request against the
    /// owning lane; the default refuses. A test may forward only the
    /// existing immediate admission gate.
    #[allow(dead_code)] // Default refuses; the Session override serves the live Finish.
    fn request_finish_stop(
        &mut self,
        _lane: &mut AttestedSemanticLane,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    #[allow(dead_code)] // Default observes no Q; the Session override serves the live Finish.
    fn observe_finish_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _grant: Option<&SessionDrainGrant>,
    ) -> Result<Option<CollectedFinishQ>, SemanticRefusal> {
        Ok(None)
    }
    /// Whether the next quantum follows skipped hooks, once for each skip:
    /// the fault epoch that begins there.
    fn reach_skipped_hooks(&mut self, _lane: &mut AttestedSemanticLane) -> Option<u64> {
        None
    }
    /// Whether `reach_skipped_hooks` has a skip to tell, by the checks so far.
    fn stands_at_skipped_hooks(&mut self, _lane: &mut AttestedSemanticLane) -> bool {
        false
    }
    #[allow(dead_code)] // No terminal native-owner bridge is active yet.
    fn finish_discovery_domain(&self) -> Result<&DiscoveryDomain, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    #[allow(dead_code)] // The inert port never allocates or polls a Raw.
    fn collect_raw_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _adapter: &mut JournalAdapter,
        _reserve: &SemanticResourceReserver,
        _q: &CollectedFinishQ,
        _capacity: usize,
        _work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal> {
        Err(RawQuantumRefusal::DispositionMismatch)
    }
    #[allow(dead_code)] // The inert port never advances the original cursor.
    fn continue_raw_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _raw: &mut RawJointQuantum,
        _adapter: &mut JournalAdapter,
        _q: &CollectedFinishQ,
        _work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal> {
        Err(RawQuantumRefusal::DispositionMismatch)
    }
    #[allow(dead_code)] // Bounded real Engine service is not implemented yet.
    fn service_finish_discovery(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _coordinator: &mut InventoryCoordinator<OsProcessSource>,
        _q: &CollectedFinishQ,
        _work: usize,
    ) -> Result<LaneDrainOutcome, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Whether the last discovery service call progressed the Engine
    /// without moving records. The discovery loop yields only after 64
    /// consecutive credits without progress, so graph work is not capped
    /// by the record count.
    #[allow(dead_code)] // Observed once the discovery loop spends graph credits.
    fn finish_discovery_progressed(
        &self,
        coordinator: &InventoryCoordinator<OsProcessSource>,
    ) -> bool {
        coordinator.collected_finish_progressed()
    }
    #[allow(dead_code)] // No Stop output allowance is invented by this scaffold.
    fn finish_h0_storage_bytes(
        &self,
        _lane: &AttestedSemanticLane,
        _raw: &RawJointQuantum,
        _adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
    ) -> Result<usize, SemanticRefusal> {
        Err(SemanticRefusal::ProviderStorage)
    }
    #[allow(dead_code)] // Capture.stop and its report remain inactive.
    fn finish_h0_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _coordinator: &InventoryCoordinator<OsProcessSource>,
        _raw: &mut RawJointQuantum,
        _q: &CollectedFinishQ,
        _report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Terminal forwarding keeps the ordinary gate closed. The actual Session
    /// overrides these leaves with current-Q checks; test I/O still runs its
    /// same real Capture/owner implementation beneath that boundary.
    fn tick_collected_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        _q: &CollectedFinishQ,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected(lane, bindings, raw)
    }

    fn prepare_publication_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        _q: &CollectedFinishQ,
    ) -> anyhow::Result<()> {
        self.prepare_publication(lane, coordinator, raw, changed)
    }

    /// `prepare_publication` with the pass's image-acquisition
    /// handle for the physical preparation inside it. The default
    /// ignores the handle (test I/O prepares handle-less exactly as
    /// before); the Session implementation forwards it.
    fn prepare_publication_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
        _acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.prepare_publication(lane, coordinator, raw, engine_changed)
    }

    /// `prepare_publication_at_q` with the acquisition handle; same
    /// defaulting rule as `prepare_publication_with_acquisition`.
    fn prepare_publication_at_q_with_acquisition(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        q: &CollectedFinishQ,
        _acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> anyhow::Result<()> {
        self.prepare_publication_at_q(lane, coordinator, raw, changed, q)
    }

    #[allow(clippy::too_many_arguments)] // Original candidate and actual Q remain separate borrowed authority.
    fn consume_birth_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        offer: &mut BirthOffer,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        self.consume_birth(lane, offer, absence, input, binding, proof, adapter)
    }

    fn with_native_at_q<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        _q: &CollectedFinishQ,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        self.with_native(lane, witnesses, inspect)
    }
    fn collect_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &SemanticResourceReserver,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<DispatchPoll>), RawQuantumRefusal>;
    fn continue_raw(
        &mut self,
        lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        work: usize,
    ) -> Result<DispatchPoll, RawQuantumRefusal>;
    /// Drain up to `quantum` EVENTS records off the kernel ring into the
    /// lane's bounded userspace staging queue, never past `stop` when a
    /// stop bounds the move. The machine service calls this on every
    /// service, whatever the seal state, so a seal awaiting future input
    /// or a binding never wedges the ring behind it; collection consumes
    /// the queue first. The default stages nothing (existing scripted
    /// drivers keep their direct reads); the Session driver overrides it.
    fn stage_events(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _quantum: usize,
        _stop: Option<usize>,
    ) -> crate::events::EventsStageOutcome {
        crate::events::EventsStageOutcome::default()
    }
    fn tick_collected(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal>;
    /// Fail closed unless an implementation reads the actual owning Capture.
    /// `Ok(None)` passes the Capture's validated "no call of this original
    /// waits at Q" through unchanged; every refusal stays a refusal.
    fn pending_h0_at_q_storage_bytes(
        &self,
        _lane: &AttestedSemanticLane,
        _raw: &RawJointQuantum,
        _adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
        _discovery: &DiscoveryDomain,
    ) -> Result<Option<usize>, SemanticRefusal> {
        Err(SemanticRefusal::ProviderStorage)
    }
    /// Fail closed unless the same native/Capture owner supplies the operation.
    fn resolve_pending_h0_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _raw: &mut RawJointQuantum,
        _adapter: &JournalAdapter,
        _q: &CollectedFinishQ,
        _discovery: &DiscoveryDomain,
        _report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    /// Expire the no-progress guard's true stall through the owning Capture.
    /// Fail closed unless the same H0 owner supplies the operation.
    fn expire_collected_h0_for_guard(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }
    fn prepare_publication(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
    ) -> anyhow::Result<()>;
    #[allow(clippy::too_many_arguments)] // Move the original optional negative beside the existing subject borrows.
    fn consume_birth(
        &mut self,
        lane: &mut AttestedSemanticLane,
        offer: &mut BirthOffer,
        absence: Option<CommittedAbsenceBirth>,
        input: &AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal>;
    fn acquire_absence(
        &mut self,
        lane: &mut AttestedSemanticLane,
        binding: &SemanticCallerBinding,
        slot: u32,
        adapter: &mut JournalAdapter,
    ) -> Result<CommittedAbsenceBirth, BirthObservationRefusal>;
    fn absence_query_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        object: PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize>;
    fn with_native<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &RetainedJointBirths,
        inspect: impl for<'io> FnOnce(JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal>;
}
