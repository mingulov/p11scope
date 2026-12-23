//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

impl SemanticCapture {
    pub(super) fn resolve(&mut self, outcomes: Vec<(u64, Route)>, report: &mut TickReport) {
        for (token, route) in outcomes {
            if let Some(waiting) = self.work.take(token) {
                if matches!(route, Route::Joined(_))
                    && let Some(endpoint) = waiting.endpoint
                {
                    self.router.note_routed_call(
                        waiting.record.base.event.image,
                        endpoint.file_slot,
                        waiting
                            .collected_origin
                            .as_ref()
                            .map(CollectedCallOrigin::quantum),
                    );
                }
                self.emit(
                    Some(token),
                    waiting.record,
                    waiting.endpoint,
                    route,
                    waiting.collected_origin,
                    report,
                );
            }
        }
    }

    /// First-cause record for the permanent coverage latch (`None`
    /// unless `fail_coverage` ran). Naming only; routing never reads it.
    pub(crate) fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
        self.coverage.cause()
    }

    pub(super) fn fail_coverage(
        &mut self,
        io: &mut impl CaptureIo,
        report: &mut TickReport,
        trigger: CoverageFailureTrigger,
    ) {
        if self.coverage.latch(trigger) {
            self.invalidate(InvalidationScope::CoverageFailed, report);
            // Permanent router failure does not depend on this ordinary raise.
            let _ = io.raise_fault();
        }
        let resolved = self.router.fail_image_coverage();
        self.resolve(resolved, report);
        self.work.clear_jobs();
    }

    /// The scoped twin of [`Self::fail_coverage`] for a collected delivery
    /// whose quantum audit proves a bounded loss with stable eras: this
    /// tick's batch routes CoverageFault, history is failed, and the loss
    /// is disclosed, but nothing latches and the shared fault is NOT
    /// raised, so the next tick audits normally and fresh scans re-prove
    /// at the unchanged era. A bounded per-quantum loss (short-lived
    /// churn shed inside one quantum with exact deltas, a stable fault
    /// bracket and readable counters) must not void every joint domain
    /// (JK-22): the cleared observations force fresh scans, which mint
    /// from the still-authoritative live counters, and calls rejoin only
    /// on an exact epoch match. BPF-side faults still raise independently
    /// (those still void, as they should). Legacy drain failures keep
    /// the permanent path: without the quantum audit the scope is
    /// unknowable.
    pub(super) fn fail_quantum_coverage(
        &mut self,
        io: &mut impl CaptureIo,
        report: &mut TickReport,
    ) {
        let _ = io;
        self.invalidate(InvalidationScope::CoverageFailed, report);
        let resolved = self.router.fail_quantum_coverage();
        self.resolve(resolved, report);
        self.work.clear_jobs();
        self.coverage.fail_batch();
    }

    pub(super) fn exhaust(&mut self, report: &mut TickReport) {
        if !self.positions.exhausted() {
            let position = self.allocate_position();
            self.positions.latch_exhausted();
            report
                .outcomes
                .push(TickOutcome::Invalidation(Invalidation {
                    domain: self.router.domain(),
                    scope: InvalidationScope::AuthorityExhausted,
                    position,
                }));
        }
        let resolved = self.router.refuse_exhaustion();
        self.resolve(resolved, report);
        self.work.clear_jobs();
    }

    pub(super) fn audit(&mut self, io: &mut impl CaptureIo, report: &mut TickReport) -> bool {
        // This audit applies whatever a cadence health read deferred.
        self.cadence.audit_ran();
        if !self.discovery.complete() {
            let status = self.discovery.get();
            self.fail_coverage(
                io,
                report,
                CoverageFailureTrigger::DiscoveryTransport { status },
            );
            return false;
        }
        let health = match io.health() {
            Ok(health) => health,
            Err(error) => {
                self.fail_coverage(io, report, CoverageFailureTrigger::HealthRead { error });
                return false;
            }
        };
        let (misses, raises) = io.hook_miss_totals();
        if self.calls_precede_skip(io, health.fault) && health.sticky == self.fault.sticky() {
            self.stay_before_skip(report);
            return false;
        }
        self.skipped.note_passed();
        io.events_skip_passed();
        if self.fault.note_miss_totals(misses, raises, health.fault) {
            // The fault moved for hook misses only: unchanged loads
            // re-prove onto their previous instances (continuity uncertain).
            self.router.note_hook_miss_era();
        }
        self.audit_health(health, report)
    }

    pub(super) fn audit_health(&mut self, health: Health, report: &mut TickReport) -> bool {
        if health.fault > u64::from(u32::MAX) || health.fault < self.fault.fault() {
            self.exhaust(report);
            return false;
        }
        if health.fault != self.fault.fault() || health.sticky != self.fault.sticky() {
            self.invalidate(InvalidationScope::FaultEra, report);
            self.fault.advance(health.fault, health.sticky);
        }
        let resolved = self.router.audit(health.fault, health.sticky, 0);
        self.resolve(resolved, report);
        self.prune_jobs();
        !self.coverage.failed() && !self.positions.exhausted() && health.sticky == 0
    }

    pub(super) fn prune_jobs(&mut self) {
        #[cfg(test)]
        self.probe
            .walk(self.work.calls().len() + self.work.jobs().len());
        self.work.prune_jobs();
    }

    pub(super) fn expire(&mut self, image: ImageIdentity, report: &mut TickReport) {
        let resolved = self.router.expire_image(image);
        self.resolve(resolved, report);
    }

    /// First-drain stamp of a retained image, for registration
    /// backdating: the batch observed the calls then, even though the
    /// binding proof only completed later.
    pub(crate) fn retained_registration_ns(&self, image: ImageIdentity) -> Option<u64> {
        self.retention.drained_ns(image)
    }

    pub(super) fn refuse_binding(&mut self, image: ImageIdentity, report: &mut TickReport) {
        let domain = self.router.domain();
        let resolved =
            self.router
                .refuse_image_pending(domain, image, UnknownReason::BindingCapacity);
        self.resolve(resolved, report);
        self.prune_jobs();
    }

    /// Queue admission jobs for held keys of bound tasks whose pins have
    /// since arrived. A record collected while its task had no pin waits
    /// with no job, and no later batch revisits it; without this pass it
    /// never scans even after the coordinator admits its task. Only keys
    /// whose task already holds a semantic binding requeue: the binding
    /// proves the pin-to-task link a held record alone cannot carry, so a
    /// never-bound burst (pid reuse, exec) is never scanned under another
    /// task's pin. Visits at most `scans` distinct keys per pass from a
    /// wrapping resume cursor. The cursor advances past queued keys and
    /// persistently unserviceable ones (retired, unbound, endpoint-less),
    /// so a serviceable key behind any number of them is evaluated
    /// within a finite number of passes; transient waits (already queued,
    /// pin absent) are retried from the same cursor and resolve or shed
    /// within a finite horizon, so no key starves forever. Queueing needs
    /// a live pin, no existing job and no retirement; every other key
    /// keeps waiting for a later pass, its horizon, or stop.
    /// Evaluated-but-unqueued keys are counted by named reason in the
    /// report (`held_requeue_skips`). Queued jobs join the sweep below,
    /// so no new budget is spent: the sweep's own bound paces them.
    /// Never sheds.
    pub(super) fn requeue_held_admissions(
        &mut self,
        io: &mut impl CaptureIo,
        birth_cut: &Option<(
            JournalBirthCut,
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        )>,
        report: &mut TickReport,
    ) {
        let bound = self.limits.scans;
        let start = self.work.held_cursor();
        let mut seen: BTreeSet<(u64, u64, u32)> = BTreeSet::new();
        enum Action {
            Queue(ImageIdentity, Endpoint, u32, Arc<PidPin>),
            Skip(usize),
        }
        let mut actions: Vec<Action> = Vec::new();
        // The cursor advances past queued keys and persistently
        // unserviceable ones (retired, unbound, endpoint-less), so a
        // serviceable key behind any number of them is evaluated within
        // a finite number of passes. Transient waits (already queued,
        // pin absent) are retried from the same cursor: they resolve or
        // shed within a finite horizon, so no key starves forever.
        let mut last_advanced = start;
        {
            let after = self
                .work
                .calls()
                .range((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded));
            let wrapped = self
                .work
                .calls()
                .range((std::ops::Bound::Unbounded, std::ops::Bound::Included(start)));
            for (token, waiting) in after.chain(wrapped) {
                if seen.len() >= bound {
                    break;
                }
                let key = waiting.key();
                if !seen.insert(key) {
                    // A second waiter for an evaluated key: past it.
                    last_advanced = *token;
                    continue;
                }
                let image = waiting.record.base.event.image;
                let pid = (waiting.record.base.event.pid_tgid >> 32) as u32;
                if self.work.jobs().iter().any(|job| job.key() == key) {
                    actions.push(Action::Skip(HELD_REQUEUE_SKIP_HAS_JOB));
                    continue;
                }
                let Some(endpoint) = waiting.endpoint else {
                    actions.push(Action::Skip(HELD_REQUEUE_SKIP_NO_ENDPOINT));
                    last_advanced = *token;
                    continue;
                };
                // Retired images never requeue (a rebound exec keeps its
                // binding slot under the successor, so retirement is
                // checked before the binding gate below).
                if self.router.is_image_retired(image) {
                    actions.push(Action::Skip(HELD_REQUEUE_SKIP_RETIRED));
                    last_advanced = *token;
                    continue;
                }
                // Only bound tasks requeue (see above); the binding also
                // answers the capacity question, since the accept path skips
                // its bindings check for an already-bound task.
                if self.tasks.get(image.task_cookie).is_none() {
                    actions.push(Action::Skip(HELD_REQUEUE_SKIP_UNBOUND));
                    last_advanced = *token;
                    continue;
                }
                let Some(pin) = io.target(pid) else {
                    actions.push(Action::Skip(HELD_REQUEUE_SKIP_NO_PIN));
                    continue;
                };
                actions.push(Action::Queue(
                    image,
                    endpoint,
                    waiting.record.base.event.slot,
                    pin,
                ));
                last_advanced = *token;
            }
        }
        self.work.advance_held_cursor(last_advanced);
        for action in actions {
            match action {
                Action::Skip(slot) => {
                    report.held_requeue_skips[slot] =
                        report.held_requeue_skips[slot].saturating_add(1);
                }
                Action::Queue(image, endpoint, slot, pin) => {
                    let Some(deadline) = io.now().checked_add(self.limits.pending_for) else {
                        self.exhaust(report);
                        continue;
                    };
                    self.work.queue(ScanJob {
                        image,
                        endpoint,
                        slot,
                        pin,
                        deadline,
                        birth_cut: birth_cut.clone(),
                    });
                }
            }
        }
    }
}
