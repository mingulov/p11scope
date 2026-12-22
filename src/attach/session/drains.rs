//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/session.rs

use super::*;

impl Session {
    /// The Session's retained drain producers: its native identity
    /// domain plus its retained EVENTS domain. The drain grant mints
    /// through this pair (never through two independently supplied
    /// halves), so the admission is always checked against the
    /// Session retaining the EVENTS identity it binds. `None` while
    /// the Session retains no native domain.
    // Per-hook linkage read for the linked-DD pump; tests pair via test_pair.
    pub(crate) fn drain_producers(&self) -> Option<SessionDrainProducers> {
        Some(SessionDrainProducers {
            native: self.native_domain()?,
            events: self.events_domain(),
            // Derived from the retained sealed fact, never a literal: a
            // sealed attachment carries its derived linkage to the drain,
            // while a never-sealed session drains unlinked.
            journal_linked: drain_linkage_from_sealed(self.sealed_journal_linked),
        })
    }

    /// The session's single retained `EVENTS` consumer, with exclusive
    /// `&mut` access: one cursor and one malformed total across every
    /// live, root-tail and terminal poll. Built once on first drain; the
    /// reader owns its mappings and never borrows this session's `Ebpf`.
    pub fn event_drain(&mut self) -> Result<&mut events::OwnedDrain> {
        self.event_drain_with_object_table().map(|(drain, _)| drain)
    }

    /// The session's single retained EVENTS consumer plus, on the
    /// attested allowlisted lane with verified object rows, the frozen
    /// receipt-bound decode table. One call hands out both disjoint
    /// borrows, so semantic collection retains object facts on exactly that
    /// lane. Ordinary drains validate their producer's full transport form and
    /// receive its base without semantic object authority.
    pub(crate) fn event_drain_with_object_table(
        &mut self,
    ) -> Result<(&mut events::OwnedDrain, Option<&ObjectRows>)> {
        self.ensure_events_consumer()?;
        let consumer = self
            .events_consumer
            .as_mut()
            .context("retained EVENTS consumer vanished after creation")?;
        let table = self.object_decode.as_ref().map(ObjectDecodeTable::rows);
        Ok((consumer, table))
    }

    /// Borrow the one retained cursor, its frozen decode rows and live fault
    /// maps together. These disjoint borrows add no drain or admission authority.
    /// The selected Joint caller must refuse a missing attested decode table.
    #[allow(dead_code)] // N1 collection bridge is staged until its real grants exist.
    pub(crate) fn joint_collection_io(
        &mut self,
    ) -> Result<(
        &mut events::OwnedDrain,
        Option<&ObjectRows>,
        InstanceMaps<'_>,
    )> {
        self.ensure_events_consumer()?;
        let consumer = self
            .events_consumer
            .as_mut()
            .context("retained EVENTS consumer vanished after creation")?;
        let table = self.object_decode.as_ref().map(ObjectDecodeTable::rows);
        Ok((consumer, table, InstanceMaps { ebpf: &self.ebpf }))
    }

    /// Observe only the SAME retained Session/Q domains and producer bounds.
    /// No consumer creation, polling, scrub or detach is performed here.
    pub(crate) fn collected_finish_discovery_domain(
        &self,
        q: &CollectedFinishQ,
    ) -> Result<&events::DiscoveryDomain> {
        anyhow::ensure!(
            self.matches_collected_finish_q(q),
            "foreign or no-longer-current Finish Q"
        );
        let events = self
            .events_consumer
            .as_ref()
            .context("Finish Q lost its original EVENTS cursor")?
            .consumption_cut()
            .map_err(|reason| anyhow!("Finish EVENTS cut refused: {reason:?}"))?;
        let discovery = events::discovery_drain_positions(
            self.discovery_consumer
                .as_ref()
                .context("Finish Q lost its original DISCOVERY cursor")?,
        );
        anyhow::ensure!(
            q.covers_events_bounds(&events)
                && events.producer_bound() == q.events_stop()
                && discovery.producer == q.discovery_stop()
                && discovery.consumer <= q.discovery_stop()
                && self.matches_collected_finish_q(q),
            "an original producer moved after Finish Q"
        );
        Ok(&self.discovery_domain)
    }

    pub(crate) fn joint_collection_io_at_q(
        &mut self,
        q: &CollectedFinishQ,
    ) -> Result<(
        &mut events::OwnedDrain,
        Option<&ObjectRows>,
        InstanceMaps<'_>,
    )> {
        self.collected_finish_discovery_domain(q)?;
        self.joint_collection_io()
    }

    /// Borrow the EVENTS map descriptor for readiness waits. The idle
    /// wait polls this fd (wake on data or timeout); draining still
    /// goes through `event_drain`, the single consumer.
    pub(crate) fn events_readiness_fd(&self) -> BorrowedFd<'_> {
        self.events_domain.as_fd()
    }

    /// Borrow the DISCOVERY map descriptor for readiness waits, beside
    /// EVENTS: a filling discovery ring wakes the idle loop to stage it.
    pub(crate) fn discovery_readiness_fd(&self) -> BorrowedFd<'_> {
        self.discovery_domain.as_fd()
    }

    /// Staged DISCOVERY items currently held in the session FIFO.
    pub(crate) fn staged_discovery_len(&self) -> usize {
        self.discovery_staged.len()
    }

    /// How far this session has read the DISCOVERY ring; `None` if it never
    /// read it. Creates no reader.
    pub(crate) fn discovery_ring_state(&self) -> Option<DiscoveryRingState> {
        self.discovery_consumer
            .as_ref()
            .map(|drain| DiscoveryRingState {
                consumed: drain.consumed(),
                drained_at: drain.drained_at(),
                staged: self.discovery_staged.len(),
            })
    }

    /// Userspace consumed totals per ring: what each retained drain took
    /// off its ring. `None` per ring without a drain (never drained in
    /// this session): unknown, never zero. Read-only: it never creates a
    /// reader, so a second consumer can never desynchronize the cursor.
    pub(crate) fn ring_consumed(&self) -> crate::ring_accounting::RingConsumed {
        crate::ring_accounting::RingConsumed {
            discovery: self
                .discovery_consumer
                .as_ref()
                .map(|drain| drain.consumed()),
            events: self
                .events_consumer
                .as_ref()
                .map(|drain| drain.ring_exited()),
        }
    }

    /// Live ring positions per ring (`producer`, `consumer` byte offsets)
    /// from the retained drains. `None` per ring without a drain. Like
    /// [`Self::ring_consumed`] this never creates a reader.
    pub(crate) fn ring_positions(&self) -> crate::ring_accounting::RingPositions {
        crate::ring_accounting::RingPositions {
            discovery: self.discovery_consumer.as_ref().map(|drain| {
                let positions = events::discovery_drain_positions(drain);
                (positions.producer as u64, positions.consumer as u64)
            }),
            events: self.events_consumer.as_ref().map(|drain| {
                let positions = events::event_drain_positions(drain);
                (positions.producer as u64, positions.consumer as u64)
            }),
        }
    }

    /// The retained EVENTS decoder's terminal malformed-record total:
    /// what the single retained drain counted undecodable. `None`
    /// without a drain (never drained in this session): unknown,
    /// never zero. Read-only: like [`Self::ring_consumed`] this never
    /// creates a reader. A saturated total (`u64::MAX`) is unprovable:
    /// the true count is at least that large.
    pub(crate) fn events_decoder_malformed(&self) -> Option<u64> {
        self.events_consumer.as_ref().map(|drain| drain.malformed())
    }

    /// The idle-wait descriptors against the shared discovery allowance:
    /// EVENTS always, and DISCOVERY while the staged FIFO plus what the
    /// Engine still holds leaves room. Stopping the poll while the Engine
    /// drains its backlog keeps the loop from spin-waking on a ring whose
    /// records cannot be staged yet.
    pub(crate) fn readiness_fds_with_held(&self, engine_held: usize) -> Vec<BorrowedFd<'_>> {
        let mut fds = vec![self.events_readiness_fd()];
        if DiscoveryStage::poll_discovery(self.discovery_staged.len(), engine_held) {
            fds.push(self.discovery_readiness_fd());
        }
        fds
    }

    /// Moves up to `quantum` DISCOVERY items off the kernel ring into the
    /// session's FIFO without applying any (RB-2), without letting staged
    /// plus `engine_held` exceed the shared 4,096-item allowance. The cap
    /// is enforced structurally by the FIFO; the outcome reports whether
    /// the allowance stopped the move.
    pub(crate) fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<DiscoveryStageOutcome> {
        self.ensure_discovery_consumer()?;
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        let shared_cap = DiscoveryStage::CAPACITY.saturating_sub(engine_held);
        Ok(self
            .discovery_staged
            .stage(quantum, shared_cap, || consumer.dequeue()))
    }

    /// Every staged item, in ring order, leaving the FIFO empty.
    pub(crate) fn take_staged_discovery(&mut self) -> Vec<events::DiscoveryItem> {
        self.discovery_staged.take()
    }

    /// Stage a malformed discovery marker at the head of the staged
    /// FIFO, so the live linked fault twin can fault the pump on a
    /// running capture: the next dequeue observes the marker first,
    /// the pump marks its sticky discovery status and refuses, and
    /// the capture keeps running. Test-only; production markers
    /// arrive only from the ring consumer.
    #[cfg(test)]
    pub(crate) fn stage_malformed_discovery_for_test(&mut self) {
        self.discovery_staged
            .items
            .push_front(events::DiscoveryItem::Malformed);
    }

    pub(crate) fn discovery_dequeue(&mut self) -> Result<Option<events::DiscoveryItem>> {
        if let Some(item) = self.discovery_staged.pop() {
            return Ok(Some(item));
        }
        self.ensure_discovery_consumer()?;
        Ok(self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?
            .dequeue())
    }

    pub(in crate::attach) fn ensure_events_consumer(&mut self) -> Result<()> {
        if self.events_consumer.is_none() {
            let transport = object_transport_rows_with(
                self.policy,
                self.object_decode.as_ref().map(|table| &table.rows),
                || freeze_object_decode_table(&self.ebpf).map(|table| table.rows),
            )?;
            let consumer = events::OwnedDrain::for_session_with_transport(
                &self.ebpf,
                &self.events_domain,
                transport,
            )?;
            self.events_consumer = Some(consumer);
            self.wire_trace_consumers()
                .map_err(|reason| anyhow!("private trace proof: {reason:?}"))?;
        }
        Ok(())
    }

    pub(in crate::attach) fn ensure_discovery_consumer(&mut self) -> Result<()> {
        let created = ensure_pid_discovery_consumer_with(
            &mut self.discovery_consumer,
            self.pid_lifecycle.as_ref(),
            || events::OwnedDiscoveryDrain::for_session(&self.ebpf, &self.discovery_domain),
        )?;
        if created {
            self.wire_trace_consumers()
                .map_err(|reason| anyhow!("private trace proof: {reason:?}"))
                .inspect_err(|_| {
                    if let Some(tap) = &self.pid_lifecycle {
                        tap.observe_failure();
                    }
                })?;
        }
        Ok(())
    }

    /// Polls the stop gate for quiescence for up to `budget`, servicing
    /// the EVENTS/DISCOVERY drains between polls. The caller requests the
    /// stop first (immediately, before the stop marker); `None` for
    /// `service_events` skips the EVENTS consumer entirely (`--mode
    /// metrics` never drains that ring). Field-split borrows keep the
    /// gate shared while the service closures drain through the two
    /// retained consumers.
    pub(crate) fn quiesce_terminal(
        &mut self,
        budget: std::time::Duration,
        mut service_events: Option<impl FnMut(&mut events::OwnedDrain)>,
        mut service_discovery: impl FnMut(&mut events::OwnedDiscoveryDrain),
        now: impl FnMut() -> std::time::Instant,
    ) -> Result<crate::run::StopState> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "quiescence cannot invalidate an active collected retirement registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "quiescence cannot invalidate while a collected group deferral owns removals"
        );
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        if service_events.is_some() {
            self.ensure_events_consumer()?;
        }
        self.ensure_discovery_consumer()?;
        let gate = &self.stop_gate;
        let mut events = self.events_consumer.as_mut();
        let discovery = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        let state = crate::run::quiesce_with(
            gate,
            budget,
            || {
                if let Some(service) = service_events.as_mut() {
                    service(
                        events
                            .as_deref_mut()
                            .expect("EVENTS service without an EVENTS consumer"),
                    );
                }
                service_discovery(&mut *discovery);
            },
            now,
        );
        if matches!(state, crate::run::StopState::Quiesced { .. }) {
            object_stop::scrub_after_quiescence(&mut self.ebpf, gate)
                .context("scrubbing object START after terminal quiescence")?;
        }
        Ok(state)
    }

    /// The EVENTS ring's current positions, for reading the Q stop
    /// position after quiescence is proven.
    pub(crate) fn event_drain_positions(
        &mut self,
    ) -> Result<aya::maps::ring_buf::RingBufPositions> {
        self.ensure_events_consumer()?;
        Ok(events::event_drain_positions(
            self.events_consumer
                .as_ref()
                .context("retained EVENTS consumer vanished after creation")?,
        ))
    }

    /// The DISCOVERY ring's current positions, for reading the Q stop
    /// position after quiescence is proven.
    pub(crate) fn discovery_positions(&mut self) -> Result<aya::maps::ring_buf::RingBufPositions> {
        self.ensure_discovery_consumer()?;
        Ok(events::discovery_drain_positions(
            self.discovery_consumer
                .as_ref()
                .context("retained DISCOVERY consumer vanished after creation")?,
        ))
    }

    /// One DISCOVERY quantum bounded by the Q `stop` position: the
    /// collected records, the malformed count, and the
    /// `(post_q_record, backlog)` contract of the bounded drains.
    pub(crate) fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<p11scope_ebpf_common::DiscoveryRecord>, u64, bool, bool)> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "legacy discovery drain cannot invalidate an active collected retirement registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "legacy discovery drain cannot invalidate while a collected group deferral owns removals"
        );
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        self.ensure_discovery_consumer()?;
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        collect_staged_discovery_to_position(&mut self.discovery_staged, consumer, stop, quantum)
    }
}
