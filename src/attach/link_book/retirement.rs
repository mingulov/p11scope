//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Links that leave a session through its cleanup worker, step by step.

use super::*;

impl LinkBook {
    /// Whether hooks may still be on their way out, or could not be closed.
    pub(in crate::attach) fn retirement_under_way(&self) -> bool {
        self.native.blocking()
    }

    /// Whether a collected retirement holds the list.
    pub(in crate::attach) fn collecting(&self) -> bool {
        self.native.collected_blocking()
    }

    /// Whether any link still waits for its close.
    pub(in crate::attach) fn waits_for_close(&self) -> bool {
        self.native.blocking() || !self.deferred.is_empty()
    }

    /// Whether hooks of these slots may still be on their way out.
    pub(in crate::attach) fn takes_off(&self, slots: &BTreeSet<u32>) -> bool {
        self.native.takes_off(slots) || !self.deferred.slots().is_disjoint(slots)
    }

    /// Slots of links the hand-over at the end really submitted.
    pub(in crate::attach) fn submitted(&mut self, slots: impl IntoIterator<Item = u32>) {
        self.deferred.submitted(slots);
    }

    /// Whether the hand-over submitted every deferred member.
    pub(in crate::attach) fn deferred_proven(&self) -> bool {
        self.deferred.proven()
    }

    /// Hands the links of a whole global retirement to the cleanup worker.
    pub(in crate::attach) fn begin_global_retirement(
        &mut self,
        _: &MayLeave,
        scope: UProbeScope,
        slots: &[Slot],
        worker: &CleanupWorker,
        transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
    ) -> Result<Option<RetirementTicket>> {
        self.native.begin_with(
            scope,
            false,
            false,
            false,
            slots,
            self.links.change(),
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            transfer,
            pid_continuity::comparable_monotonic_ns,
        )
    }

    pub(in crate::attach) fn poll_global_retirement(
        &mut self,
        ticket: &RetirementTicket,
        worker: &CleanupWorker,
    ) -> RetirementPoll {
        self.native.poll(ticket, worker)
    }

    /// The program the next step of a collected retirement will need.
    pub(in crate::attach) fn program_to_validate(&self) -> Option<&'static str> {
        self.native.program_to_validate(&self.links)
    }

    #[allow(clippy::too_many_arguments)] // The session's side of one step.
    pub(in crate::attach) fn prepare_collected(
        &mut self,
        owner: CollectedFinishQOwner<'_>,
        q: &CollectedFinishQ,
        scope: UProbeScope,
        input: &mut Option<RetainedRetirementInput>,
        reserver: &crate::semantics_edge::resources::SemanticResourceReserver,
        worker: &CleanupWorker,
        read_events: impl FnOnce() -> Result<events::EventsConsumptionCut>,
        read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
        work: usize,
    ) -> Result<RetirementProgress> {
        self.native.prepare_collected_with(
            owner,
            q,
            scope,
            input,
            reserver,
            &self.links,
            &self.retained_static,
            &self.pid_pairs,
            worker,
            read_events,
            read_discovery,
            work,
        )
    }

    /// Hands over the links a prepared collected retirement named. It holds
    /// the list since its preparation: its ticket is its leave.
    #[allow(clippy::too_many_arguments)] // The session's side of one step.
    pub(in crate::attach) fn begin_collected(
        &mut self,
        owner: CollectedFinishQOwner<'_>,
        q: &CollectedFinishQ,
        scope: UProbeScope,
        ticket: &CollectedRetirementTicket,
        worker: &CleanupWorker,
        transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
        read_events: impl FnOnce() -> Result<events::EventsConsumptionCut>,
        read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
        work: usize,
    ) -> Result<RetirementProgress> {
        self.native.begin_collected_with(
            owner,
            q,
            scope,
            ticket,
            self.links.change(),
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            transfer,
            read_events,
            read_discovery,
            self.deferred.slots(),
            work,
        )
    }

    #[allow(clippy::too_many_arguments)] // The session's side of one step.
    pub(in crate::attach) fn poll_collected(
        &mut self,
        owner: CollectedFinishQOwner<'_>,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        worker: &CleanupWorker,
        read_events: impl FnOnce() -> Result<events::EventsConsumptionCut>,
        read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
        work: usize,
    ) -> Result<RetirementProgress> {
        self.native
            .poll_collected_with(owner, q, ticket, worker, read_events, read_discovery, work)
    }

    pub(in crate::attach) fn cancel_collected(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        worker: &CleanupWorker,
        work: usize,
    ) -> Result<RetirementProgress> {
        self.native
            .cancel_collected_with(input, ticket, worker, work)
    }

    /// Splits one collected removal into whole groups and members that have
    /// to wait for the hand-over at the end.
    pub(in crate::attach) fn defer_collected(
        &mut self,
        q: &CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        self.native.defer_collected_with(
            q as *const CollectedFinishQ as usize,
            input,
            &self.links,
            &self.retained_static,
            &self.pid_pairs,
            self.deferred.slots_mut(),
            reserve,
            work,
        )
    }
}
