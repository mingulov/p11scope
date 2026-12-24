//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/retire.rs

use super::*;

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
            &self.book.links,
            &self.book.retained_static,
        )
    }

    /// Whether a global native retirement is already pending or
    /// uncertain: while blocking, detached-link ownership sits with the
    /// worker and no other detach path may run.
    pub(crate) fn global_retirement_blocking(&self) -> bool {
        self.native_retirement.blocking()
    }

    /// Opt-in ownership handoff for the ordinary whole-candidate consumer.
    /// Generic selective detach remains synchronous.
    pub(crate) fn begin_global_static_retirement(
        &mut self,
        slots: &[Slot],
    ) -> Result<Option<RetirementTicket>> {
        let stopped = self.mutation_stopped();
        if !matches!(self.setup.uprobe_scope(), UProbeScope::AllProcesses) || stopped {
            return Ok(None);
        }
        if self.native_retirement.blocking() {
            bail!("an earlier global native retirement is pending or uncertain");
        }
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        if plan_group_rebuild(&self.book.links, &requested).is_some() {
            return Ok(None);
        }
        // Resolve every fallible singles program/type lookup before the gap
        // ledger or live registry can change, as the synchronous path does.
        for link in self.book.links.iter() {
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
        let Some(worker) = self.cleanup_worker.as_ref() else {
            return Ok(None);
        };
        let counter_keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.begin_with(
            self.setup.uprobe_scope(),
            stopped,
            false,
            false,
            slots,
            &mut self.book.links,
            &mut self.book.retained_static,
            &mut self.book.pid_pairs,
            &mut self.book.global_retirements,
            worker,
            |link| {
                take_owned_links(ebpf, link).map(|links| {
                    links
                        .into_iter()
                        .map(|link| counter_banks::retain_link(link, counter_keepalive.as_ref()))
                        .collect()
                })
            },
            pid_continuity::comparable_monotonic_ns,
        )
    }

    pub(crate) fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        let Some(worker) = &self.cleanup_worker else {
            return RetirementPoll::Refused;
        };
        self.native_retirement.poll(ticket, worker)
    }

    /// Whether the session's cleanup worker thread is still running
    /// (test seam for the freed-slot phase; side-effect-free, unlike a
    /// join or a poll).
    #[cfg(test)]
    pub(crate) fn cleanup_worker_running_for_test(&self) -> bool {
        self.cleanup_worker
            .as_ref()
            .is_some_and(|worker| worker.running())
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
        if let Some(program) = self.native_retirement.program_to_validate(&self.book.links) {
            let _: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .with_context(|| format!("program {program} missing before collected retirement"))?
                .try_into()?;
        }
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events
            .get()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery
            .get()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        self.native_retirement.prepare_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            self.setup.uprobe_scope(),
            input,
            reserver,
            &self.book.links,
            &self.book.retained_static,
            &self.book.pid_pairs,
            worker,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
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
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events
            .get()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery
            .get()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.begin_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            self.setup.uprobe_scope(),
            ticket,
            &mut self.book.links,
            &mut self.book.retained_static,
            &mut self.book.pid_pairs,
            &mut self.book.global_retirements,
            worker,
            |original| {
                take_collected_owned_link(ebpf, original)
                    .map(|owned| vec![counter_banks::retain_link(owned, keepalive.as_ref())])
            },
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
            self.deferred.slots(),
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
        let producers = self
            .drain_producers()
            .context("collected retirement has no original producers")?;
        let events = self
            .events
            .get()
            .context("collected retirement needs retained EVENTS")?;
        let discovery = self
            .discovery
            .get()
            .context("collected retirement needs retained DISCOVERY")?;
        let worker = self
            .cleanup_worker
            .as_ref()
            .context("collected retirement needs its prestarted worker")?;
        self.native_retirement.poll_collected_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            q,
            ticket,
            worker,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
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
            .cleanup_worker
            .as_ref()
            .context("collected cancellation needs its original worker")?;
        self.native_retirement
            .cancel_collected_with(input, ticket, worker, work)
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
        self.native_retirement.defer_collected_with(
            q as *const CollectedFinishQ as usize,
            input,
            &self.book.links,
            &self.book.retained_static,
            &self.book.pid_pairs,
            self.deferred.slots_mut(),
            reserve,
            work,
        )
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
