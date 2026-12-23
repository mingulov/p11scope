//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

impl SemanticCapture {
    pub(crate) fn apply_physical_gaps(
        &mut self,
        session: &mut Session,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> anyhow::Result<TickReport> {
        self.apply_physical_gaps_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            gaps,
        )
    }

    /// Only the Capture that routed this actual collection may extend its
    /// H0 disposition. Native-domain equality alone does not bind an owner.
    pub(crate) fn validate_collected_preparation(
        &self,
        quantum: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<(), crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
        quantum.validate_h0_cut(CollectedH0Owner(self.identity))
    }

    /// Check actual owner/original association without allocating scratch.
    /// A different Raw's waiters are preserved, and may not share any image
    /// selected by this expiry because the router expires a whole image.
    /// `Ok(0)` is a fully validated original none of whose calls still
    /// waits here; each caller decides what that means for it.
    pub(super) fn pending_h0_at_q_selection(
        &self,
        quantum: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<usize, crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
        use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
        quantum.validate_pending_finish(adapter, producers, discovery, q)?;
        quantum
            .validate_pending_h0_owner(CollectedH0Owner(self.identity), self.positions.next())?;
        if self.stop.stopped() || self.router.domain() != producers.native_domain() {
            return Err(RawQuantumRefusal::Stopped);
        }
        if self.work.calls().len() > MAX_PENDING {
            return Err(RawQuantumRefusal::Capacity);
        }
        let selected = |waiting: &Awaiting| {
            waiting
                .collected_origin
                .is_some_and(|origin| origin.in_quantum(quantum.h0_identity()))
        };
        let mut count = 0usize;
        for (position, waiting) in self.work.calls() {
            if selected(waiting) {
                let origin = waiting
                    .collected_origin
                    .ok_or(RawQuantumRefusal::Admission)?;
                if !quantum.matches_pending_h0_original(*position, origin, &waiting.record, adapter)
                {
                    return Err(RawQuantumRefusal::Admission);
                }
                let Some(facts) = self
                    .router
                    .pending_facts()
                    .find(|facts| facts.token == *position)
                else {
                    return Err(RawQuantumRefusal::Admission);
                };
                if facts.domain != self.router.domain()
                    || facts.image != waiting.record.base.event.image
                    || facts.entry != waiting.record.base.continuity.entry_stamp
                    || facts.ret != waiting.record.base.continuity.return_stamp
                    || facts.ip != EntryIp::new(waiting.record.base.continuity.entry_ip)
                    || facts.attached_offset != waiting.endpoint.map(|endpoint| endpoint.offset)
                {
                    return Err(RawQuantumRefusal::Admission);
                }
                count += 1;
            } else if self.work.calls().values().any(|candidate| {
                selected(candidate)
                    && candidate.record.base.event.image == waiting.record.base.event.image
            }) {
                return Err(RawQuantumRefusal::Admission);
            }
        }
        // Every route the scoped router operation can emit must still have
        // its SAME original awaiting record in this Capture.
        for facts in self.router.pending_facts() {
            if self
                .work
                .calls()
                .values()
                .any(|waiting| selected(waiting) && waiting.record.base.event.image == facts.image)
                && !self.work.calls().get(&facts.token).is_some_and(selected)
            {
                return Err(RawQuantumRefusal::Admission);
            }
        }
        Ok(count)
    }

    /// Complete checked envelope for the incoming report, its coexistence
    /// with the paid accumulator, scoped-image/job scratch and counter growth.
    /// The finite counters keep their existing H0 retention class; the extra
    /// S1 lease owns report/scratch overlap, not the eventual router-node drop.
    /// `Ok(None)`: the validated original has no call waiting here any more
    /// (a pass refresh between hooks resolved it into the lane stash), so
    /// there is nothing to expire or pay for at Q.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn pending_h0_at_q_storage_bytes(
        &self,
        quantum: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<Option<usize>, crate::semantics_objects::journal::joint_driver::RawQuantumRefusal>
    {
        use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
        let count = self.pending_h0_at_q_selection(quantum, adapter, producers, discovery, q)?;
        if count == 0 {
            return Ok(None);
        }
        let bytes = (|| {
            std::mem::size_of::<TickReport>()
                .checked_add(pending_q_array_bytes::<TickOutcome>(count)?.checked_mul(2)?)?
                .checked_add(pending_q_array_bytes::<(u64, u64)>(count)?)?
                .checked_add(pending_q_array_bytes::<(u64, u64, u32)>(
                    self.work.calls().len(),
                )?)?
                .checked_add(self.router.pending_expiry_storage_bytes()?)
        })();
        bytes.map(Some).ok_or(RawQuantumRefusal::Capacity)
    }

    /// Resolve only validated original waiters into the caller's already-paid
    /// report. No ring poll, scan, global fault, new position or Stop occurs.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::too_many_arguments)] // Keep original owner, Q and caller-owned output explicit.
    pub(super) fn resolve_collected_pending_at_q_with(
        &mut self,
        io: &mut impl CaptureIo,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
        report: &mut TickReport,
    ) -> Result<(), crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
        use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
        let count = self.pending_h0_at_q_selection(quantum, adapter, producers, discovery, q)?;
        if count == 0 {
            return Err(RawQuantumRefusal::H0Undelivered);
        }
        if io.domain() != Some(self.router.domain()) {
            return Err(RawQuantumRefusal::ForeignCapture);
        }
        if report.outcomes.capacity() != 0
            || report.current.capacity() != 0
            || report.observations.capacity() != 0
            || report.scan_refusals.capacity() != 0
            || report.reload_not_excluded.capacity() != 0
            || report.allocated_below != 0
            || report.awaiting_floor.is_some()
            || report.shed_floor.is_some()
            || report.exhausted
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        let mut images = Vec::new();
        let mut remaining_keys = Vec::new();
        images
            .try_reserve_exact(count)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        remaining_keys
            .try_reserve_exact(self.work.calls().len())
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        report
            .outcomes
            .try_reserve_exact(count)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        if images.capacity() != count
            || remaining_keys.capacity() != self.work.calls().len()
            || report.outcomes.capacity() != count
        {
            return Err(RawQuantumRefusal::Allocation);
        }
        for waiting in self.work.calls().values().filter(|waiting| {
            waiting
                .collected_origin
                .is_some_and(|origin| origin.in_quantum(quantum.h0_identity()))
        }) {
            let image = waiting.record.base.event.image;
            images.push((image.task_cookie, image.exec_id));
        }
        images.sort_unstable();
        images.dedup();
        let domain = self.router.domain();
        let work = &mut self.work;
        self.router
            .expire_images_into(&images, &mut |token, route| {
                if let Some(waiting) = work.take(token) {
                    Self::emit_in_domain(
                        domain,
                        Some(token),
                        waiting.record,
                        waiting.endpoint,
                        route,
                        waiting.collected_origin,
                        report,
                    );
                }
            });
        if self.work.calls().is_empty() {
            self.work.clear_jobs();
        } else {
            remaining_keys.extend(self.work.calls().values().map(Awaiting::key));
            remaining_keys.sort_unstable();
            remaining_keys.dedup();
            self.work
                .keep_jobs(|job| remaining_keys.binary_search(&job.key()).is_ok());
        }
        self.stamp_disposition(report);
        self.note_collected_disposition(quantum, report)
            .map_err(|_| RawQuantumRefusal::DispositionMismatch)?;
        Ok(())
    }

    /// Checked incoming/union peak for the final empty original. Outstanding
    /// H0 originals must have reached their earlier actual Q dispositions.
    pub(crate) fn collected_stop_at_q_storage_bytes(
        &self,
        quantum: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<usize, crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
        use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
        quantum.validate_final_stop(adapter, producers, discovery, q)?;
        quantum
            .validate_pending_h0_owner(CollectedH0Owner(self.identity), self.positions.next())?;
        if self.stop.stopped() || self.router.domain() != producers.native_domain() {
            return Err(RawQuantumRefusal::Stopped);
        }
        if !self.work.calls().is_empty() || self.router.pending_facts().next().is_some() {
            return Err(RawQuantumRefusal::H0Undelivered);
        }
        if self.positions.exhausted() || self.positions.next().checked_add(1).is_none() {
            return Err(RawQuantumRefusal::IdentityExhausted);
        }
        std::mem::size_of::<TickReport>()
            .checked_add(
                pending_q_array_bytes::<TickOutcome>(1)
                    .and_then(|bytes| bytes.checked_mul(2))
                    .ok_or(RawQuantumRefusal::Capacity)?,
            )
            .ok_or(RawQuantumRefusal::Capacity)
    }

    pub(crate) fn owns_collected_finish(&self, owner: CollectedH0Owner) -> bool {
        self.stop.stopped() && owner == CollectedH0Owner(self.identity)
    }

    /// All fallible checks/reserves precede the actual Stop mutation. The
    /// caller already owns the complete declared report/union allowance.
    pub(crate) fn stop_collected_at_q(
        &mut self,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
        report: &mut TickReport,
    ) -> Result<(), crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
        use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
        self.collected_stop_at_q_storage_bytes(quantum, adapter, producers, discovery, q)?;
        if report.outcomes.capacity() != 0
            || report.current.capacity() != 0
            || report.observations.capacity() != 0
            || report.scan_refusals.capacity() != 0
            || report.reload_not_excluded.capacity() != 0
            || report.allocated_below != 0
            || report.awaiting_floor.is_some()
            || report.shed_floor.is_some()
            || report.exhausted
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        report
            .outcomes
            .try_reserve_exact(1)
            .map_err(|_| RawQuantumRefusal::Capacity)?;
        if report.outcomes.capacity() != 1 {
            return Err(RawQuantumRefusal::Capacity);
        }
        let position = self.positions.next();
        // The existing Stop core writes into the caller's already-paid output;
        // there are no unresolved images/temporary expiry buffers at this gate.
        self.stop_into(report);
        quantum.note_h0_finish(
            CollectedH0FinishDisposition {
                disposition: CollectedH0Disposition {
                    quantum: quantum.h0_identity(),
                    native: self.router.domain(),
                    owner: CollectedH0Owner(self.identity),
                    allocated_below: report.allocated_below(),
                    pending: report.awaiting_floor().is_some(),
                },
                position,
            },
            adapter,
            producers,
        )
    }

    /// Normal Session forwarding to the same private Capture operation.
    /// Session/Q association precedes all report allocation or route mutation.
    #[allow(dead_code)] // Pending-at-Q forwarding remains inactive in the ordinary driver.
    #[allow(clippy::too_many_arguments)] // Explicit original custody and caller-owned output.
    pub(crate) fn resolve_collected_pending_at_q(
        &mut self,
        session: &mut Session,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &crate::events::DiscoveryDomain,
        q: &crate::attach::CollectedFinishQ,
        report: &mut TickReport,
    ) -> Result<(), crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
        if !session.matches_collected_finish_q(q)
            || !session
                .drain_producers()
                .as_ref()
                .is_some_and(|own| own.same_producers(producers))
        {
            return Err(
                crate::semantics_objects::journal::joint_driver::RawQuantumRefusal::ForeignCapture,
            );
        }
        self.resolve_collected_pending_at_q_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            quantum,
            adapter,
            producers,
            discovery,
            q,
            report,
        )
    }

    /// Test-only guard-stall pose for the gated-expiry seam: one
    /// awaiting waiter plus its router pending, so guard expiry
    /// expires exactly one typed waiter. The live raw carries its
    /// own cut from real takes. Returns the waiter token. Never
    /// production: real stalls arrive through takes.
    #[cfg(test)]
    pub(crate) fn pose_guard_stall_for_test(&mut self, record: DecodedEventRecord) -> u64 {
        let token = self
            .allocate_position()
            .expect("a posed stall allocates its waiter token");
        let image = record.base.event.image;
        self.work.wait(
            token,
            Awaiting {
                record,
                endpoint: None,
                collected_origin: None,
            },
        );
        let domain = self.router.domain();
        self.router
            .pose_pending_for_test(crate::discovery::instances::CallFacts {
                token,
                domain,
                image,
                entry: p11scope_ebpf_common::InstanceStamp::default(),
                ret: p11scope_ebpf_common::InstanceStamp::default(),
                ip: crate::discovery::instances::EntryIp::new(0),
                attached_offset: None,
            });
        token
    }

    /// Expire every remaining collected waiter for the no-progress guard's
    /// true stall (no job, no hold, no deadline, no scan): the same disclosed
    /// `unobserved` shed as the deadline expiry, keeping already-joined
    /// outcomes. Every waiter the owning capture still holds expires,
    /// whatever quantum minted it; the quantum's disposition advances to
    /// not-pending. No ring poll, scan, fault or Stop occurs.
    pub(crate) fn expire_collected_remaining_for_guard(
        &mut self,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        report: &mut TickReport,
    ) -> Result<(), crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
        use crate::semantics_objects::journal::joint_driver::RawQuantumRefusal;
        quantum
            .validate_pending_h0_owner(CollectedH0Owner(self.identity), self.positions.next())?;
        if self.stop.stopped() {
            return Err(RawQuantumRefusal::Stopped);
        }
        if self.work.calls().len() > MAX_PENDING {
            return Err(RawQuantumRefusal::Capacity);
        }
        if report.outcomes.capacity() != 0
            || report.current.capacity() != 0
            || report.observations.capacity() != 0
            || report.scan_refusals.capacity() != 0
            || report.reload_not_excluded.capacity() != 0
            || report.allocated_below != 0
            || report.awaiting_floor.is_some()
            || report.shed_floor.is_some()
            || report.exhausted
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        let count = self.work.calls().len();
        if count == 0 {
            return Err(RawQuantumRefusal::H0Undelivered);
        }
        let mut images = Vec::new();
        images
            .try_reserve_exact(count)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        report
            .outcomes
            .try_reserve_exact(count)
            .map_err(|_| RawQuantumRefusal::Allocation)?;
        if images.capacity() != count || report.outcomes.capacity() != count {
            return Err(RawQuantumRefusal::Allocation);
        }
        for waiting in self.work.calls().values() {
            let image = waiting.record.base.event.image;
            images.push((image.task_cookie, image.exec_id));
        }
        images.sort_unstable();
        images.dedup();
        let domain = self.router.domain();
        let work = &mut self.work;
        self.router
            .expire_images_into(&images, &mut |token, route| {
                if let Some(waiting) = work.take(token) {
                    Self::emit_in_domain(
                        domain,
                        Some(token),
                        waiting.record,
                        waiting.endpoint,
                        route,
                        waiting.collected_origin,
                        report,
                    );
                }
            });
        self.work.clear_jobs();
        self.stamp_disposition(report);
        self.note_collected_disposition(quantum, report)
            .map_err(|_| RawQuantumRefusal::DispositionMismatch)?;
        Ok(())
    }

    pub(crate) fn apply_physical_gaps_collected(
        &mut self,
        session: &mut Session,
        gaps: Vec<PhysicalSemanticGap>,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> anyhow::Result<TickReport> {
        self.apply_physical_gaps_collected_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            gaps,
            quantum,
        )
    }

    pub(super) fn apply_physical_gaps_collected_with(
        &mut self,
        io: &mut impl CaptureIo,
        gaps: Vec<PhysicalSemanticGap>,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> anyhow::Result<TickReport> {
        self.validate_collected_preparation(quantum)
            .map_err(|reason| anyhow::anyhow!("retained semantic cut owner: {reason:?}"))?;
        let mut report = self.apply_physical_gaps_with(io, gaps)?;
        // Even an already-applied or exhausted cut carries the real current
        // floors and allocator state. Do not manufacture a clean watermark.
        self.stamp_disposition(&mut report);
        self.note_collected_disposition(quantum, &report)?;
        Ok(report)
    }

    pub(super) fn apply_physical_gaps_with(
        &mut self,
        io: &mut impl CaptureIo,
        gaps: Vec<PhysicalSemanticGap>,
    ) -> anyhow::Result<TickReport> {
        anyhow::ensure!(
            io.domain() == Some(self.router.domain()),
            "foreign semantic Session"
        );
        anyhow::ensure!(
            !self.stop.stopped() && gaps.len() <= MAX_INSTANCES,
            "invalid physical gap publication"
        );
        // Validate the whole bounded publication before audit, CAS or state
        // mutation. Equal numeric PID or a duplicated fd is not this Arc.
        for gap in &gaps {
            let episode = &gap.episode;
            let binding = self
                .tasks
                .get(episode.image.task_cookie)
                .ok_or_else(|| anyhow::anyhow!("physical gap custody unavailable"))?;
            anyhow::ensure!(
                episode.domain == self.router.domain()
                    && binding.domain == episode.domain
                    && Arc::ptr_eq(&episode.pin, &binding.pin)
                    && (episode.applied.load(Ordering::SeqCst) || binding.image == episode.image),
                "foreign physical gap authority"
            );
        }
        let mut report = TickReport::default();
        if gaps
            .iter()
            .all(|gap| gap.episode.applied.load(Ordering::SeqCst))
            || self.coverage.failed()
            || self.positions.exhausted()
        {
            return Ok(report);
        }
        // The gap ends this time for every call, also for those before a skip.
        self.skipped.begin_quantum(None);
        if !self.audit(io, &mut report) {
            return Ok(report);
        }
        let Some(cuts) = self.tallies.next_continuity_cut() else {
            self.exhaust(&mut report);
            return Ok(report);
        };
        let Ok(raised) = io.raise_fault() else {
            self.exhaust(&mut report);
            return Ok(report);
        };
        self.tallies.record_continuity_cuts(cuts);
        let Ok(health) = io.health() else {
            self.exhaust(&mut report);
            return Ok(report);
        };
        if raised <= self.fault.fault()
            || raised > u64::from(u32::MAX)
            || health.fault < raised
            || health.fault > u64::from(u32::MAX)
            || health.sticky != 0
        {
            self.exhaust(&mut report);
            return Ok(report);
        }
        // This shared audited path clears old observations, resolves old
        // pending calls and allocates one position after all issued records.
        if !self.audit_health(health, &mut report) {
            return Ok(report);
        }
        for gap in gaps {
            gap.episode.applied.store(true, Ordering::SeqCst);
        }
        Ok(report)
    }

    /// The hook recursion-miss total at the last audit (counts only).
    pub(crate) fn hook_misses(&self) -> u64 {
        self.fault.hook_misses()
    }
}
