//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

impl SemanticCapture {
    pub(crate) fn tick(
        &mut self,
        session: &mut Session,
        targets: &[Arc<PidPin>],
    ) -> anyhow::Result<TickReport> {
        anyhow::ensure!(targets.len() <= MAX_PENDING, "semantic target capacity");
        self.tick_with(&mut SessionIo { session, targets })
    }

    /// One bounded no-call refresh through the same owned Session, endpoint
    /// and original pin. The freshly selected image comes only from the seal.
    pub(crate) fn refresh(
        &mut self,
        session: &mut Session,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> anyhow::Result<TickReport> {
        self.refresh_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            pin,
            slot,
        )
    }

    pub(super) fn refresh_with(
        &mut self,
        io: &mut impl CaptureIo,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> anyhow::Result<TickReport> {
        let mut report = self.refresh_with_inner(io, pin, slot, None)?;
        self.stamp_disposition(&mut report);
        Ok(report)
    }

    /// Refresh against the original pre-H0 cut, without routing or acknowledging
    /// any of its records. The same Capture owns the later collected tick.
    #[allow(clippy::too_many_arguments)] // Borrow the original raw and its existing producer/ledger owners together.
    pub(crate) fn refresh_collected(
        &mut self,
        session: &mut Session,
        pin: Arc<PidPin>,
        slot: u32,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
    ) -> anyhow::Result<TickReport> {
        self.refresh_collected_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            pin,
            slot,
            quantum,
            adapter,
            producers,
        )
    }

    #[allow(clippy::too_many_arguments)] // The real I/O leaf retains the same original authority borrows.
    pub(super) fn refresh_collected_with(
        &mut self,
        io: &mut impl CaptureIo,
        pin: Arc<PidPin>,
        slot: u32,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        adapter: &JournalAdapter,
        producers: &crate::attach::SessionDrainProducers,
    ) -> anyhow::Result<TickReport> {
        quantum
            .validate_refresh(adapter, producers)
            .map_err(|reason| anyhow::anyhow!("retained semantic refresh: {reason:?}"))?;
        anyhow::ensure!(
            io.domain() == Some(self.router.domain()),
            "foreign semantic Session"
        );
        anyhow::ensure!(!self.stopped, "semantic capture stopped");
        quantum
            .h0_input(self.router.domain(), self.limits.records)
            .map_err(|reason| anyhow::anyhow!("retained semantic collection: {reason:?}"))?;
        quantum
            .pin_h0_owner(CollectedH0Owner(self.identity))
            .map_err(|reason| anyhow::anyhow!("retained semantic owner: {reason:?}"))?;
        let birth_cut = quantum
            .birth_cut()
            .cloned()
            .map(|cut| (cut, quantum.h0_identity()));
        let mut report = self.refresh_with_inner(io, pin, slot, birth_cut)?;
        self.stamp_disposition(&mut report);
        Ok(report)
    }

    /// Stamp one tick's H3 disposition inputs: the allocation watermark
    /// (every position below it was minted by this tick or earlier),
    /// the route-waiting floor, and allocator exhaustion. The finalizer
    /// carries these into disposition evidence.
    pub(super) fn stamp_disposition(&self, report: &mut TickReport) {
        report.allocated_below = self.next_token;
        report.awaiting_floor = self.awaiting.keys().next().copied();
        report.exhausted = report.exhausted || self.exhausted;
    }

    pub(crate) fn pending_h3_watermark(&self) -> Option<(u64, Option<u64>, u64)> {
        (!self.stopped && !self.image_failed && !self.exhausted && self.sticky == 0).then_some((
            self.next_token,
            self.awaiting.keys().next().copied(),
            self.fault,
        ))
    }

    /// Pose the H0 fault era directly (test-only): the chain twin mints
    /// its pending original at the old era, then poses the new era that
    /// production would have reached via a clean intermediate tick, so
    /// the watermark epoch matches the chain audit without re-ticking.
    /// Production moves fault only through health audit with invalidation.
    #[cfg(test)]
    pub(crate) fn pose_fault_for_test(&mut self, fault: u64) {
        self.fault = fault;
    }

    /// Borrow the original pending records; no copied queue or manufactured
    /// allocation accompanies the lane's continuation inspection.
    pub(crate) fn pending_h3_originals(&self) -> impl Iterator<Item = PendingH3Original<'_>> {
        self.awaiting.iter().map(|(position, waiting)| {
            (
                Some(*position),
                waiting.collected_origin,
                &waiting.record.base,
                waiting.record.joint_resource,
            )
        })
    }

    /// First failed collected quantum's audit, if any tick delivered
    /// a failed quantum. Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn first_failed_quantum_audit_for_test(
        &self,
    ) -> Option<crate::semantics_objects::journal::JournalCollection> {
        self.first_failed_quantum_audit_for_test
    }

    /// Tests-only seal-take hold (see the field): while set, takes
    /// hold as partition contention across the stop.
    #[cfg(test)]
    pub(crate) fn set_hold_takes_for_test(&mut self, on: bool) {
        self.hold_takes_for_test = on;
    }

    /// Tests-only stop-latch read: whether the capture already
    /// stopped. The seal cell asserts through this that its
    /// published finish ran the production stop, read-only.
    #[cfg(test)]
    pub(crate) fn capture_stopped_for_test(&self) -> bool {
        self.stopped
    }

    /// Tests-only batch-shed pose (see the field): while set, the
    /// router sheds every tick's batch with real labels/counting.
    #[cfg(test)]
    pub(crate) fn pose_fail_batches_for_test(&mut self, on: bool) {
        self.fail_batches_for_test = on;
    }

    /// Whether this tick's batch routes shed: the production
    /// scoped-quantum flag, or the posed test seam (which, unlike
    /// the flag, stays set until the test clears it).
    pub(super) fn fail_batch_routing(&self) -> bool {
        if self.batch_failed {
            return true;
        }
        #[cfg(test)]
        if self.fail_batches_for_test {
            return true;
        }
        false
    }

    /// Coverage-failure state for the stuck-transaction diagnostic only:
    /// (capture image_failed, pending discovery complete, router
    /// image_failed, faulted key count, faulted-overflow latch, router
    /// counters). Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn router_coverage_for_test(&self) -> RouterCoverageForTest {
        (
            self.image_failed,
            self.pending_discovery_status == CollectionStatus::Complete,
            self.router.coverage_state_for_test(),
            self.router.counters(),
        )
    }

    /// Test-only stuck-transaction diagnostic: awaiting tokens grouped by
    /// (pin present, job present, job deadline remaining, last scan
    /// refusal, binding present/current, retained hold inside its horizon),
    /// plus the last tick's scan count and refusals. Counts only; no pids,
    /// paths or argument values.
    #[cfg(test)]
    pub(crate) fn stuck_waiters_for_test(&self, now: std::time::Instant) -> String {
        use std::collections::BTreeMap;
        fn refusal_name(refusal: &ImageQueryRefusal) -> &'static str {
            match refusal {
                ImageQueryRefusal::Policy => "Policy",
                ImageQueryRefusal::Coverage => "Coverage",
                ImageQueryRefusal::Custody => "Custody",
                ImageQueryRefusal::Deadline => "Deadline",
                ImageQueryRefusal::Capacity => "Capacity",
                ImageQueryRefusal::Exhausted => "Exhausted",
                ImageQueryRefusal::Stream => "Stream",
                ImageQueryRefusal::Unknown => "Unknown",
                ImageQueryRefusal::Unstable => "Unstable",
                ImageQueryRefusal::Empty => "Empty",
                ImageQueryRefusal::Fence => "Fence",
                ImageQueryRefusal::Present => "Present",
            }
        }
        type GroupKey = (bool, bool, Option<u64>, &'static str, bool, bool, bool);
        let mut groups: BTreeMap<GroupKey, usize> = BTreeMap::new();
        for waiting in self.awaiting.values() {
            let key = Self::pending_key(waiting);
            let image = waiting.record.base.event.image;
            let job = self.jobs.iter().find(|job| job.key() == key);
            let job_present = job.is_some();
            let remaining_ms = job.map(|job| {
                job.deadline
                    .checked_duration_since(now)
                    .map(|left| left.as_millis().min(u128::from(u64::MAX)) as u64)
                    .unwrap_or(0)
            });
            let last_refusal = self
                .last_refusal_by_key_for_test
                .get(&key)
                .map(refusal_name)
                .unwrap_or("none");
            let binding = self.bindings.get(&image.task_cookie);
            let binding_present = binding.is_some();
            let binding_current = binding.is_some_and(|binding| binding.current);
            // A pin is present when a job or a binding still holds its Arc;
            // pin-less waiters have neither.
            let pin_present = job_present || binding_present;
            let retained_hold = self
                .retained
                .get(&(image.task_cookie, image.exec_id))
                .is_some_and(|(_, at)| {
                    now.checked_duration_since(*at)
                        .is_none_or(|age| age <= RETAINED_IMAGE_HORIZON)
                });
            *groups
                .entry((
                    pin_present,
                    job_present,
                    remaining_ms,
                    last_refusal,
                    binding_present,
                    binding_current,
                    retained_hold,
                ))
                .or_default() += 1;
        }
        let mut refusal_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for refusal in self.last_tick_refusals_for_test.iter() {
            *refusal_counts.entry(refusal_name(refusal)).or_default() += 1;
        }
        let groups_text = groups
            .iter()
            .map(
                |((pin, job, remaining, refusal, bind, current, hold), count)| {
                    format!(
                        "pin={} job={} rem={} ref={} bind={} cur={} hold={}:n={}",
                        u8::from(*pin),
                        u8::from(*job),
                        remaining.map_or_else(|| "-".to_string(), |ms| format!("{ms}ms")),
                        refusal,
                        u8::from(*bind),
                        u8::from(*current),
                        u8::from(*hold),
                        count,
                    )
                },
            )
            .collect::<Vec<_>>()
            .join(",");
        let refusals_text = refusal_counts
            .iter()
            .map(|(name, count)| format!("{name}:{count}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "awaiting={} scans={} refusals=[{}] groups=[{}]",
            self.awaiting.len(),
            self.last_tick_scans_for_test,
            refusals_text,
            groups_text,
        )
    }

    pub(super) fn refresh_with_inner(
        &mut self,
        io: &mut impl CaptureIo,
        pin: Arc<PidPin>,
        slot: u32,
        birth_cut: Option<(
            JournalBirthCut,
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        )>,
    ) -> anyhow::Result<TickReport> {
        anyhow::ensure!(
            io.domain() == Some(self.router.domain()),
            "foreign semantic Session"
        );
        anyhow::ensure!(!self.stopped, "semantic capture stopped");
        self.tick_quantum = birth_cut.as_ref().map(|(_, quantum)| *quantum);
        // One storage_null snapshot per scan pass for the Q1(b) gate.
        self.router.note_storage_null(io.storage_null());
        let mut report = TickReport::default();
        if !self.audit(io, &mut report) {
            return Ok(report);
        }
        let Some(endpoint) = io.endpoint(slot) else {
            report.scan_refusals.push(ImageQueryRefusal::Coverage);
            return Ok(report);
        };
        // The scan I/O window stays one slice (as in the tick path's
        // attempt deadline), while the minted proof stays provable for
        // the full pending window: a quiet provider's refresh receipt
        // waits the normal pass interval for the next tick batch, and a
        // 50ms receipt deadline would expire it first. Validation still
        // re-proves custody, attachment, epochs and partition live.
        let Some(scan_deadline) = io.now().checked_add(self.limits.scan_slice) else {
            self.exhaust(&mut report);
            return Ok(report);
        };
        let Some(proof_deadline) = io.now().checked_add(self.limits.pending_for) else {
            self.exhaust(&mut report);
            return Ok(report);
        };
        let fence = self.router.fence();
        report.scans = 1;
        let result = io.scan_selected(&pin, endpoint, scan_deadline, fence, &|| {
            self.router.fence()
        });
        let healthy = self.audit(io, &mut report);
        // The break is recorded from the already-obtained result
        // before the slice check: a scan that proves the module
        // unmapped breaks continuity even when the slice elapsed
        // mid-scan.
        if matches!(result, Err(ImageQueryRefusal::Empty)) {
            self.note_refresh_absence(&pin, endpoint.file_slot);
        }
        if io.now() >= scan_deadline {
            report.scan_refusals.push(ImageQueryRefusal::Deadline);
        } else if healthy {
            match result {
                Ok(proof) => {
                    // Retry custody: when an earlier accepted refresh
                    // retained an Arc for this task and the bind then
                    // failed, the retry offers a fresh duplicate. Adopt
                    // H0's retained Arc instead so the retry reuses the
                    // same custody; `accept_scan` still gates domain,
                    // exec monotonicity and currency afterwards.
                    let pin = self
                        .bindings
                        .get(&proof.image().task_cookie)
                        .map(|binding| binding.pin.clone())
                        .unwrap_or(pin);
                    let job = ScanJob {
                        image: proof.image(),
                        endpoint,
                        slot,
                        pin,
                        deadline: proof_deadline,
                        birth_cut,
                    };
                    self.accept_scan(io, proof, &job, fence, &mut report);
                }
                Err(refusal) => {
                    // A scan that proves the module unmapped breaks router
                    // continuity for the refresh target, so a later reload
                    // mints instead of reviving the old ID. The refusal
                    // carries no image (the scan mints none), so the task
                    // is identified through H0's own binding: a bind retry
                    // reuses H0's retained Arc exactly, and a truly unbound
                    // candidate holds no observations to break.
                    if refusal == ImageQueryRefusal::Empty {
                        self.note_refresh_absence(&pin, endpoint.file_slot);
                    }
                    report.scan_refusals.push(refusal);
                }
            }
        }
        Ok(report)
    }

    pub(super) fn note_refresh_absence(&mut self, pin: &Arc<PidPin>, file: u32) {
        let images: Vec<ImageIdentity> = self
            .bindings
            .values()
            .filter(|binding| Arc::ptr_eq(&binding.pin, pin))
            .map(|binding| binding.image)
            .collect();
        for image in images {
            self.router.note_proven_absence(image, file);
        }
    }

    pub(super) fn emit(
        &self,
        token: Option<u64>,
        record: DecodedEventRecord,
        endpoint: Option<Endpoint>,
        route: Route,
        collected_origin: Option<CollectedCallOrigin>,
        report: &mut TickReport,
    ) {
        Self::emit_in_domain(
            self.router.domain(),
            token,
            record,
            endpoint,
            route,
            collected_origin,
            report,
        );
    }

    pub(super) fn emit_in_domain(
        domain: NativeDomainId,
        token: Option<u64>,
        record: DecodedEventRecord,
        endpoint: Option<Endpoint>,
        route: Route,
        collected_origin: Option<CollectedCallOrigin>,
        report: &mut TickReport,
    ) {
        report.outcomes.push(TickOutcome::Call(RoutedCall {
            domain,
            decoded: record,
            route,
            endpoint,
            token,
            collected_origin,
        }));
    }

    pub(super) fn allocate_position(&mut self) -> Option<u64> {
        if self.exhausted {
            return None;
        }
        let next = self
            .next_token
            .checked_add(1)
            .filter(|_| self.next_token != 0)?;
        let position = self.next_token;
        self.next_token = next;
        Some(position)
    }

    pub(super) fn invalidate(&mut self, scope: InvalidationScope, report: &mut TickReport) {
        let position = self.allocate_position();
        report
            .outcomes
            .push(TickOutcome::Invalidation(Invalidation {
                domain: self.router.domain(),
                scope,
                position,
            }));
        if position.is_none() && !self.exhausted {
            self.exhaust(report);
        }
    }
}
