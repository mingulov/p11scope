//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

impl AttestedSemanticLane {
    /// Service only the classic lane's own DISCOVERY reader while an original
    /// batch is retained. No EVENTS read, batch or Inventory authority results.
    pub(crate) fn service_live_discovery(&mut self) {
        if self.exit_retained || self.is_finished() || self.has_joint_machine() {
            return;
        }
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if !self.test_gated {
                test.service_live_discovery();
            }
            return;
        }
        if let Some(live) = self.live.as_mut()
            && !live.gated
            && !live.finished
            && live.joint_machine.is_none()
        {
            live.capture.service_live_discovery(&mut live.session);
        }
    }

    /// Service linked live DISCOVERY on a Joint lane (§6.06): the
    /// driver pump's lane half. Linked-only, machine-required and
    /// bounded: exit-retained, finished, machineless, unlinked or
    /// budget-empty calls answer `Ok(0)` without touching the seam.
    /// A transport fault answers `Err(Unavailable)` and never latches
    /// the machine, but it sets the capture's sticky discovery status,
    /// so the linked lane's coverage fails permanently at the next
    /// audit while publication proceeds with coverage failed.
    /// Complements the machine-side prohibition (linked Joint keeps
    /// its publication-bearing DISCOVERY for its existing owner).
    pub(crate) fn service_linked_live_discovery(
        &mut self,
        work: usize,
        deadline: Instant,
    ) -> Result<usize, SemanticRefusal> {
        if self.exit_retained || self.is_finished() || !self.has_joint_machine() {
            return Ok(0);
        }
        // Linkedness: substituted lanes read the test seam (no live
        // Session to derive from); live lanes derive from the Session's
        // retained sealed fact, the same source `initialize_joint`
        // builds the machine from.
        #[cfg(test)]
        let linked = if self.test_io.is_some() {
            self.test_joint_linked
        } else {
            self.live_linked()
        };
        #[cfg(not(test))]
        let linked = self.live_linked();
        if !linked {
            return Ok(0);
        }
        #[cfg(test)]
        {
            self.pump_work_seen.push(work);
            self.hook_order.push("pump");
        }
        if work == 0 || Instant::now() >= deadline {
            return Ok(0);
        }
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if !self.test_gated {
                test.service_live_discovery();
            }
            if self.scripted_pump_fault {
                return Err(SemanticRefusal::Unavailable);
            }
            if let Some(drained) = self.scripted_pump_drained {
                return Ok(drained);
            }
            return Ok(0);
        }
        if let Some(live) = self.live.as_mut()
            && !live.gated
            && !live.finished
        {
            // A fault refuses without latching the machine, but sets
            // the sticky discovery status: the next audit fails the
            // lane's coverage permanently while publication proceeds
            // with coverage failed.
            return live
                .capture
                .service_live_discovery_until(&mut live.session, work, deadline)
                .map_err(|_| SemanticRefusal::Unavailable);
        }
        Ok(0)
    }

    /// Machine service for the linked driver hook (§6.06): production
    /// delegates to the Joint machine; tests record the shared-budget
    /// entry and, when scripted, spend and answer without a live
    /// machine so R1 order and budget sharing are observable
    /// unprivileged. Unscripted tests delegate exactly.
    pub(crate) fn service_joint_for_linked_hook(
        &mut self,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        mode: JointServiceMode,
        budget: &mut JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointServiceProgress, SemanticRefusal> {
        #[cfg(test)]
        {
            self.service_budget_seen.push(budget.remaining_actions);
            self.hook_order.push("machine");
            if self.scripted_service_spend.is_some() || self.scripted_service_outcome.is_some() {
                self.joint_service_calls += 1;
                let spend = self.scripted_service_spend.unwrap_or(0);
                budget.remaining_actions = budget.remaining_actions.saturating_sub(spend);
                return self
                    .scripted_service_outcome
                    .unwrap_or(Ok(JointServiceProgress::Pending));
            }
        }
        self.service_joint_with_acquisition(coordinator, mode, budget, acquisition)
    }

    /// Whether this lane tracks keys: a linked journal producer
    /// (substituted lanes read the test seam). False for the ordinary
    /// lane a refused journal start falls back to.
    pub(crate) fn key_tracking_linked(&self) -> bool {
        #[cfg(test)]
        if self.test_io.is_some() {
            return self.test_joint_linked;
        }
        self.live_linked()
    }

    /// Whether the live Session retains a linked journal producer (§6.06).
    pub(super) fn live_linked(&self) -> bool {
        self.live
            .as_deref()
            .and_then(|live| live.session.drain_producers())
            .is_some_and(|producers| producers.journal_linked())
    }

    /// One H0 collect→audit→route quantum over the bound callers' stable
    /// custody Arcs. The only producer of lane call batches; a gated,
    /// finished or shell lane refuses instead of inventing calls. At
    /// its close (success or refusal) the latched cause, if any, is
    /// synced into the shell stop cell.
    pub(crate) fn tick(
        &mut self,
        bindings: &[SemanticCallerBinding],
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.tick_driving(bindings);
        self.sync_coverage_cell();
        outcome
    }

    /// [`tick`](Self::tick) body: drives H0; the wrapper syncs the
    /// shell stop cell at its close.
    pub(super) fn tick_driving(
        &mut self,
        bindings: &[SemanticCallerBinding],
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let domain = self.domain;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if self.test_gated || self.test_finished {
                return Err(SemanticRefusal::Unavailable);
            }
            // Targets resolve through the substituted I/O; the H0 tick,
            // stash merge and batch construction are the shared ones.
            test.tick_targets(
                &bindings
                    .iter()
                    .filter(|binding| binding.scope_current())
                    .map(SemanticCallerBinding::pin)
                    .collect::<Vec<_>>(),
            );
            let batch = test.tick(domain);
            if batch.is_ok() {
                self.last_collection_saturated = test.collection_saturated();
            }
            return batch;
        }
        let Some(live) = self.live.as_mut() else {
            return Err(SemanticRefusal::Unavailable);
        };
        if live.gated || live.finished || live.joint_machine.is_some() {
            return Err(SemanticRefusal::Unavailable);
        }
        let pins: Vec<Arc<PidPin>> = bindings
            .iter()
            .filter(|binding| binding.scope_current())
            .map(SemanticCallerBinding::pin)
            .collect();
        let mut report = live
            .capture
            .tick(&mut live.session, &pins)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let saturated = report.collection_saturated;
        live.ticks += 1;
        live.scan_refusals = live
            .scan_refusals
            .saturating_add(report.scan_refusals.len() as u64);
        count_scan_refusals(&mut live.refusal_counts, &report.scan_refusals);
        forget_retired_admission_refusals(&mut live.admission_refusals, bindings, &report);
        live.collected_calls = live
            .collected_calls
            .saturating_add(report.collected_calls as u64);
        live.continuity_cuts = live.capture.continuity_cuts();
        // Quiet no-call registrations stashed since the last tick join
        // this batch behind its own fresh evidence.
        let shed = merge_stash_into_report(&mut live.stashed_refresh, &mut report);
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        let counted = unjoined_shed_counts(report.outcomes());
        let oversized_births = crate::semantic_capture::count_birth_receipts(report.current());
        self.last_collection_saturated = saturated;
        match SemanticBatch::from_tick_report(domain, report, Vec::new(), now_ns()) {
            Ok(batch) => Ok(batch),
            Err(_) => {
                // Defensive: the report exceeded batch caps (one tick
                // holds at most records + pending resolutions, far below
                // the caps). Its collected calls are already counted
                // above, so its unjoined calls shed here with the
                // oversized label; the next finalize discloses them.
                self.stash_oversized_shed(counted, oversized_births);
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// Count a refused report's unjoined calls into shed now and stash
    /// their route labels for the next finalize's disclosure gap.
    /// Birth-bearing receipts in the dropped report count on the
    /// live funnel, so shed offers are named, never silent.
    pub(super) fn stash_oversized_shed(
        &mut self,
        counted: BTreeMap<&'static str, u64>,
        births: u64,
    ) {
        for (label, count) in counted {
            let slot = self.oversized_drop_shed.entry(label).or_default();
            *slot = slot.saturating_add(count);
            self.disclosed_calls_shed = self.disclosed_calls_shed.saturating_add(count);
        }
        if let Some(live) = self.live.as_deref_mut() {
            live.oversized_birth_shed = live.oversized_birth_shed.saturating_add(births);
        }
    }

    /// Route only the machine's original retained records. This never polls
    /// EVENTS; empty retries resolve the same Capture jobs and merge its stash.
    #[allow(dead_code)] // Actual Session bridge; the live Joint driver ticks here.
    pub(super) fn tick_collected(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected_inner(bindings, raw, None)
    }

    /// Test-only collected tick through substituted H0 I/O (see
    /// [`refresh_candidate`](Self::refresh_candidate)): drives the
    /// production wrapper without a live Session.
    #[cfg(test)]
    pub(crate) fn tick_collected_for_test(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected_inner(bindings, raw, None)
    }

    #[allow(dead_code)] // Actual Session bridge; the live Joint driver ticks here.
    pub(super) fn tick_collected_at_q(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.tick_collected_inner(bindings, raw, Some(q))
    }

    pub(super) fn tick_collected_inner(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let outcome = self.tick_collected_driving(bindings, raw, q);
        self.sync_coverage_cell();
        outcome
    }

    /// Collected-tick body: drives H0; the `_inner` wrapper syncs
    /// the shell stop cell at its close.
    pub(super) fn tick_collected_driving(
        &mut self,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            return test.tick_collected(self.domain, raw);
        }
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.finished || (live.gated && q.is_none()) {
            return Err(SemanticRefusal::Unavailable);
        }
        if let Some(q) = q {
            live.session
                .joint_collection_io_at_q(q)
                .map_err(|_| SemanticRefusal::Unavailable)?;
        }
        let pins: Vec<_> = bindings
            .iter()
            .filter(|binding| binding.scope_current())
            .map(SemanticCallerBinding::pin)
            .collect();
        let (report, shed) = tick_collected_with_stash_merge(
            &mut live.capture,
            &mut live.stashed_refresh,
            |capture| capture.tick_collected(&mut live.session, &pins, raw),
        )
        .map_err(|_| SemanticRefusal::Unavailable)?;
        live.ticks = live.ticks.saturating_add(1);
        live.scan_refusals = live
            .scan_refusals
            .saturating_add(report.scan_refusals.len() as u64);
        count_scan_refusals(&mut live.refusal_counts, &report.scan_refusals);
        forget_retired_admission_refusals(&mut live.admission_refusals, bindings, &report);
        live.collected_calls = live
            .collected_calls
            .saturating_add(report.collected_calls as u64);
        live.continuity_cuts = live.capture.continuity_cuts();
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        let counted = unjoined_shed_counts(report.outcomes());
        let oversized_births = crate::semantic_capture::count_birth_receipts(report.current());
        match SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns()) {
            Ok(batch) => Ok(batch),
            Err(_) => {
                self.stash_oversized_shed(counted, oversized_births);
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// Expire the Joint no-progress guard's true stall: every remaining
    /// collected waiter becomes disclosed `unobserved`, keeping the
    /// already-joined outcomes for publication. The lane must be live and
    /// unfinished; gating does not block the expiry itself.
    /// Test-only guard-stall pose on the live lane for the
    /// gated-expiry seam: one waiter in the live capture. None
    /// without a live lane or on a finished one. Never production:
    /// real stalls arrive through takes.
    #[cfg(test)]
    pub(crate) fn pose_live_h0_guard_stall_for_test(
        &mut self,
        record: crate::events::DecodedEventRecord,
    ) -> Option<u64> {
        let live = self.live.as_deref_mut()?;
        if live.finished {
            return None;
        }
        Some(live.capture.pose_guard_stall_for_test(record))
    }

    pub(crate) fn expire_joint_h0_stall_for_guard(
        &mut self,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let live = self
            .live
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        if live.finished {
            return Err(SemanticRefusal::Unavailable);
        }
        let mut report = TickReport::default();
        live.capture
            .expire_collected_remaining_for_guard(raw, &mut report)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        live.continuity_cuts = live.capture.continuity_cuts();
        let counted = unjoined_shed_counts(report.outcomes());
        let oversized_births = crate::semantic_capture::count_birth_receipts(report.current());
        match SemanticBatch::from_tick_report(self.domain, report, Vec::new(), now_ns()) {
            Ok(batch) => Ok(batch),
            Err(_) => {
                self.stash_oversized_shed(counted, oversized_births);
                Err(SemanticRefusal::Unavailable)
            }
        }
    }

    /// One bounded no-call refresh for an unbound candidate pin through
    /// the same owned Session: the accepted scan's images come back as
    /// binding hints, still to be re-proven by the coordinator proof.
    /// The images are claims only; custody and attachment re-verify. The
    /// scan's receipts stash for the next tick batch, so a quiet
    /// provider's proof registers instead of dropping.
    #[cfg(test)]
    pub(crate) fn refresh_candidate(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<Vec<ImageIdentity>, SemanticRefusal> {
        self.refresh_candidate_with_custody(pin, slot)
            .map(|(images, _)| images)
    }

    /// The custody-preserving refresh behind [`refresh_candidate`](Self::refresh_candidate):
    /// the same images plus the effective custody Arc H0 retained for
    /// them. An accepted refresh after a failed bind adopts H0's retained
    /// Arc instead of the fresh duplicate, so the stored binding must
    /// share the returned Arc (H0's `ptr_eq` gates refuse any other).
    /// Compatibility wrapper: the plain refusal without the firing
    /// site. Production admission calls the inner function directly;
    /// the test seam keeps this signature.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refresh_candidate_with_custody(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
        self.refresh_candidate_with_custody_inner(pin, slot, None, None)
            .map_err(|error| error.refusal())
    }

    pub(super) fn refresh_candidate_with_custody_inner(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        collected: Option<(
            &mut RawJointQuantum,
            &JournalAdapter,
            &crate::attach::SessionDrainProducers,
        )>,
        terminal: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), AdmissionPreparationError> {
        let outcome = self.refresh_candidate_with_custody_driving(pin, slot, collected, terminal);
        self.sync_coverage_cell();
        outcome
    }

    /// Refresh body: drives H0; the `_inner` wrapper syncs the shell
    /// stop cell at its close.
    pub(super) fn refresh_candidate_with_custody_driving(
        &mut self,
        pin: Arc<PidPin>,
        slot: u32,
        collected: Option<(
            &mut RawJointQuantum,
            &JournalAdapter,
            &crate::attach::SessionDrainProducers,
        )>,
        terminal: Option<&crate::attach::CollectedFinishQ>,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), AdmissionPreparationError> {
        use AdmissionUnavailableSite as Site;
        #[cfg(test)]
        if let Some(test) = self.test_io.as_mut() {
            if self.test_finished || (self.test_gated && terminal.is_none()) {
                return Err(AdmissionPreparationError::unavailable(
                    Site::RefreshTestSeam,
                ));
            }
            let result = match collected {
                Some((raw, adapter, producers)) => {
                    test.refresh_collected(pin.clone(), slot, raw, adapter, producers)
                }
                None => test.refresh(pin.clone(), slot),
            }
            .map_err(|refusal| match refusal {
                SemanticRefusal::Unavailable => {
                    AdmissionPreparationError::unavailable(Site::RefreshTestSeam)
                }
                other => AdmissionPreparationError::refused(other),
            });
            // Count the substituted refresh through the same counting
            // entry the live site below uses, into the tests-only
            // counter mirror beside the ledger.
            if result.is_ok()
                && let Some((refusals, minted)) = test.take_refresh_counts()
            {
                self.test_admission_refusals.count_parts(
                    &pin,
                    slot,
                    &refusals,
                    minted
                        .iter()
                        .map(|(minted_pin, minted_slot)| (minted_pin.as_ref(), *minted_slot)),
                    &mut self.test_scan_refusals,
                    &mut self.test_refusal_counts,
                );
            }
            return result;
        }
        let Some(live) = self.live.as_mut() else {
            return Err(AdmissionPreparationError::unavailable(Site::RefreshNoLive));
        };
        if live.finished || (live.gated && terminal.is_none()) {
            return Err(AdmissionPreparationError::unavailable(
                Site::RefreshFinishedOrGated,
            ));
        }
        if let Some(q) = terminal {
            live.session
                .joint_collection_io_at_q(q)
                .map_err(|_| AdmissionPreparationError::unavailable(Site::RefreshCollectionIo))?;
        }
        let mut report = match collected {
            Some((raw, adapter, producers)) => live.capture.refresh_collected(
                &mut live.session,
                pin.clone(),
                slot,
                raw,
                adapter,
                producers,
            ),
            None => live.capture.refresh(&mut live.session, pin.clone(), slot),
        }
        .map_err(|_| AdmissionPreparationError::unavailable(Site::RefreshFailed))?;
        live.admission_refusals.count_refresh(
            &pin,
            slot,
            &report,
            &mut live.scan_refusals,
            &mut live.refusal_counts,
        );
        // The minted receipt carries the Arc H0 actually retained
        // (adopted across a failed-bind retry, else the passed pin).
        let effective = effective_refresh_custody(&report, pin);
        let (images, shed) = stash_refresh_report(&mut live.stashed_refresh, &mut report);
        live.scan_refusals = live.scan_refusals.saturating_add(shed);
        Ok((images, effective))
    }
}
