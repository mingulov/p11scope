//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/retire.rs

use super::*;

/// What every step of a collected retirement takes from its Session. It
/// borrows single fields, so that a step can still change the link book.
struct CollectedStep<'a> {
    producers: SessionDrainProducers,
    gate: &'a StopGate,
    events: &'a events::OwnedDrain,
    discovery_domain: &'a events::DiscoveryDomain,
    discovery: &'a events::OwnedDiscoveryDrain,
    detach: &'a OwnedProducerDetach,
    worker: &'a CleanupWorker,
}

impl<'a> CollectedStep<'a> {
    /// A step is refused for the first part the Session does not retain.
    fn gather(
        producers: Option<SessionDrainProducers>,
        gate: &'a StopGate,
        events: &'a EventsCursor,
        discovery_domain: &'a events::DiscoveryDomain,
        discovery: &'a DiscoveryCursor,
        detach: &'a Teardown,
    ) -> Result<Self> {
        Ok(Self {
            producers: producers.context("collected retirement has no original producers")?,
            gate,
            events: events
                .get()
                .context("collected retirement needs retained EVENTS")?,
            discovery_domain,
            discovery: discovery
                .get()
                .context("collected retirement needs retained DISCOVERY")?,
            detach: detach.job(),
            worker: detach
                .worker()
                .context("collected retirement needs its prestarted worker")?,
        })
    }

    fn owner(&self) -> CollectedFinishQOwner<'_> {
        CollectedFinishQOwner {
            gate: self.gate,
            producers: &self.producers,
            discovery: self.discovery_domain,
            detach: self.detach,
        }
    }

    fn events_cut(&self) -> Result<events::EventsConsumptionCut> {
        self.events
            .consumption_cut()
            .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
    }

    fn discovery_positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        events::discovery_drain_positions(self.discovery)
    }
}

impl Session {
    pub(crate) fn prepare_ended_pid_retirement(
        &self,
        view: &crate::process::ProcessView,
        slots: &[Slot],
    ) -> Option<EndedPidRetirement> {
        if self.mutation_stopped() {
            return None;
        }
        EndedPidRetirement::prepare(
            &self.discovery_domain,
            self.setup.uprobe_scope(),
            view,
            slots,
            self.book.links(),
            self.book.retained(),
        )
    }

    /// Whether a global native retirement is already pending or
    /// uncertain: while blocking, detached-link ownership sits with the
    /// worker and no other detach path may run.
    pub(crate) fn global_retirement_blocking(&self) -> bool {
        self.book.retirement_under_way()
    }

    /// Opt-in ownership handoff for the ordinary whole-candidate consumer.
    /// Generic selective detach remains synchronous.
    pub(crate) fn begin_global_static_retirement(
        &mut self,
        slots: &[Slot],
    ) -> Result<Option<RetirementTicket>> {
        if !matches!(self.setup.uprobe_scope(), UProbeScope::AllProcesses)
            || self.mutation_stopped()
        {
            return Ok(None);
        }
        let leave = self.book.may_retire()?;
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        if plan_group_rebuild(self.book.links(), &requested).is_some() {
            return Ok(None);
        }
        // Resolve every fallible singles program/type lookup before the gap
        // ledger or live registry can change, as the synchronous path does.
        for link in self.book.links().iter() {
            if let RegisteredLink::UProbe { program, slot, .. } = link
                && requested.contains(slot)
            {
                let _: &mut UProbe = self
                    .ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing before static retirement"))?
                    .try_into()?;
            }
        }
        let Some(worker) = self.detach.worker() else {
            return Ok(None);
        };
        let counter_keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.book.begin_global_retirement(
            &leave,
            self.setup.uprobe_scope(),
            slots,
            worker,
            |link| {
                take_owned_links(ebpf, link).map(|links| {
                    links
                        .into_iter()
                        .map(|link| counter_banks::retain_link(link, counter_keepalive.as_ref()))
                        .collect()
                })
            },
        )
    }

    pub(crate) fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        let Some(worker) = self.detach.worker() else {
            return RetirementPoll::Refused;
        };
        self.book.poll_global_retirement(ticket, worker)
    }

    /// Whether the session's cleanup worker thread is still running
    /// (test seam for the freed-slot phase; side-effect-free, unlike a
    /// join or a poll).
    #[cfg(test)]
    pub(crate) fn cleanup_worker_running_for_test(&self) -> bool {
        self.detach.worker().is_some_and(|worker| worker.running())
    }

    /// Bounded collected retirement on this original stopped Session. STOP
    /// prevents fresh attachment; the exact original Q separately permits
    /// this removal-only carrier. No live-only stopped refusal is reused.
    pub(crate) fn prepare_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserver: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        // The current item alone is resolved. There is no registry-wide
        // program lookup hidden inside one preparation credit.
        if let Some(program) = self.book.program_to_validate() {
            let _: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing before collected retirement"))?
                .try_into()?;
        }
        let step = CollectedStep::gather(
            self.drain_producers(),
            &self.stop_gate,
            &self.events,
            &self.discovery_domain,
            &self.discovery,
            &self.detach,
        )?;
        self.book.prepare_collected(
            step.owner(),
            q,
            self.setup.uprobe_scope(),
            input,
            reserver,
            step.worker,
            || step.events_cut(),
            || Ok(step.discovery_positions()),
            work,
        )
    }

    pub(crate) fn begin_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let step = CollectedStep::gather(
            self.drain_producers(),
            &self.stop_gate,
            &self.events,
            &self.discovery_domain,
            &self.discovery,
            &self.detach,
        )?;
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.book.begin_collected(
            step.owner(),
            q,
            self.setup.uprobe_scope(),
            ticket,
            step.worker,
            |original| {
                take_collected_owned_link(ebpf, original)
                    .map(|owned| vec![counter_banks::retain_link(owned, keepalive.as_ref())])
            },
            || step.events_cut(),
            || Ok(step.discovery_positions()),
            work,
        )
    }

    pub(crate) fn poll_collected_static_retirement(
        &mut self,
        q: &CollectedFinishQ,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let step = CollectedStep::gather(
            self.drain_producers(),
            &self.stop_gate,
            &self.events,
            &self.discovery_domain,
            &self.discovery,
            &self.detach,
        )?;
        self.book.poll_collected(
            step.owner(),
            q,
            ticket,
            step.worker,
            || step.events_cut(),
            || Ok(step.discovery_positions()),
            work,
        )
    }

    pub(crate) fn cancel_collected_static_retirement(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        if work == 0 {
            return Ok(RetirementProgress::yielded());
        }
        let worker = self
            .detach
            .worker()
            .context("collected cancellation needs its original worker")?;
        self.book.cancel_collected(input, ticket, worker, work)
    }

    /// Partition one collected removal into whole groups (which proceed
    /// natively) and partial shared-Multi members, recorded in
    /// `deferred_group_slots` for the terminal detach. Only a requested
    /// stop with proven quiescence may park removals this way.
    pub(crate) fn defer_collected_partial_groups(
        &mut self,
        q: &CollectedFinishQ,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        if work == 0 {
            return Ok(DeferralProgress::Yielded);
        }
        anyhow::ensure!(
            self.stop_gate.stop_requested() && self.stop_gate.quiescent(),
            native_retirement::DEFER_ENTRY_REFUSAL
        );
        self.book.defer_collected(q, input, reserve, work)
    }

    /// Whether this Session retires collected removals physically at Q.
    /// Multi lanes close links natively; Singles lanes retire logically
    /// only and the terminal detach closes everything.
    pub(crate) fn collected_retirement_is_physical(&self) -> bool {
        Self::collected_retirement_is_physical_for(self.setup.backend())
    }

    pub(crate) fn collected_retirement_is_physical_for(backend: AttachBackend) -> bool {
        backend == AttachBackend::Multi
    }
}
