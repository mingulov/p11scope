//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::ended_task::EndedTask;
use super::*;

impl SemanticCapture {
    pub(super) fn resolve(&mut self, outcomes: Vec<(u64, Route)>, report: &mut TickReport) {
        for (token, route) in outcomes {
            if let Some(waiting) = self.awaiting.remove(&token) {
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
        self.coverage_cause.clone()
    }

    pub(super) fn fail_coverage(
        &mut self,
        io: &mut impl CaptureIo,
        report: &mut TickReport,
        trigger: CoverageFailureTrigger,
    ) {
        if !self.image_failed {
            self.image_failed = true;
            self.coverage_cause = Some(CoverageFailureCause {
                trigger,
                at_ns: now_ns(),
            });
            self.invalidate(InvalidationScope::CoverageFailed, report);
            // Permanent router failure does not depend on this ordinary raise.
            let _ = io.raise_fault();
        }
        let resolved = self.router.fail_image_coverage();
        self.resolve(resolved, report);
        self.jobs.clear();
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
        self.jobs.clear();
        self.batch_failed = true;
    }

    pub(super) fn exhaust(&mut self, report: &mut TickReport) {
        if !self.exhausted {
            let position = self.allocate_position();
            self.exhausted = true;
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
        self.jobs.clear();
    }

    pub(super) fn audit(&mut self, io: &mut impl CaptureIo, report: &mut TickReport) -> bool {
        // This audit applies whatever a cadence health read deferred.
        self.take_refresh_audit_deferred = false;
        if self.pending_discovery_status != CollectionStatus::Complete {
            let status = self.pending_discovery_status;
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
        self.hook_misses = misses;
        if moved_only_by_miss_raises(self.miss_raises, raises, self.fault, health.fault) {
            // The fault moved for hook misses only: unchanged loads
            // re-prove onto their previous instances (continuity uncertain).
            self.router.note_hook_miss_era();
        }
        self.miss_raises = raises;
        self.audit_health(health, report)
    }

    pub(super) fn audit_health(&mut self, health: Health, report: &mut TickReport) -> bool {
        if health.fault > u64::from(u32::MAX) || health.fault < self.fault {
            self.exhaust(report);
            return false;
        }
        if health.fault != self.fault || health.sticky != self.sticky {
            self.invalidate(InvalidationScope::FaultEra, report);
            self.fault = health.fault;
            self.sticky = health.sticky;
        }
        let resolved = self.router.audit(health.fault, health.sticky, 0);
        self.resolve(resolved, report);
        self.prune_jobs();
        !self.image_failed && !self.exhausted && health.sticky == 0
    }

    pub(super) fn pending_key(waiting: &Awaiting) -> (u64, u64, u32) {
        let image = waiting.record.base.event.image;
        (
            image.task_cookie,
            image.exec_id,
            u32::from(waiting.record.base.continuity.entry_stamp.file_slot_plus1).saturating_sub(1),
        )
    }

    pub(super) fn prune_jobs(&mut self) {
        #[cfg(test)]
        {
            self.walk_units_for_test += self.awaiting.len() + self.jobs.len();
        }
        let keys: std::collections::BTreeSet<_> =
            self.awaiting.values().map(Self::pending_key).collect();
        self.jobs.retain(|job| keys.contains(&job.key()));
    }

    pub(super) fn expire(&mut self, image: ImageIdentity, report: &mut TickReport) {
        let resolved = self.router.expire_image(image);
        self.resolve(resolved, report);
    }

    /// Hold one drained pin-less image iff its task provably started
    /// after the lane attached: the fresh `/proc` start time (clock
    /// ticks, the same basis as the cutover) is strictly later. A pid
    /// reused between the BPF record and this read observes another
    /// task's start, but the later join still requires the full image
    /// (cookie plus exec) to match the bound scan proof, and cookies are
    /// never reused, so a wrongly held image never joins: it waits under
    /// the pending budget until stop. Unreadable or older tasks return
    /// false and shed exactly as before.
    pub(super) fn retain_post_attach(
        &mut self,
        now: Instant,
        pid: u32,
        image: ImageIdentity,
    ) -> bool {
        let Some(attach) = self.retention_attach_ticks else {
            return false;
        };
        let Ok(start) = process_start_time(pid) else {
            return false;
        };
        if start <= attach {
            return false;
        }
        self.retained
            .entry((image.task_cookie, image.exec_id))
            .or_insert_with(|| (now_ns(), now));
        true
    }

    /// First-drain stamp of a retained image, for registration
    /// backdating: the batch observed the calls then, even though the
    /// binding proof only completed later.
    pub(crate) fn retained_registration_ns(&self, image: ImageIdentity) -> Option<u64> {
        self.retained
            .get(&(image.task_cookie, image.exec_id))
            .map(|(ns, _)| *ns)
    }

    pub(super) fn refuse_binding(&mut self, image: ImageIdentity, report: &mut TickReport) {
        let domain = self.router.domain();
        let resolved =
            self.router
                .refuse_image_pending(domain, image, UnknownReason::BindingCapacity);
        self.resolve(resolved, report);
        self.prune_jobs();
    }

    /// Retire the tasks whose process ended. A plain tick settles its calls
    /// at once and retires at once. A collected tick (`quantum`, and whether
    /// it left the ring empty) keeps an ended task until its last records
    /// were drained and their quantum settled, see [`EndedTask`]; only a
    /// full binding table cuts that short.
    pub(super) fn terminal_tasks(
        &mut self,
        quantum: Option<(
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
            bool,
        )>,
        report: &mut TickReport,
    ) {
        // Cursor advances for errors and nonready pins too; one READY pin
        // with aliases still spends one work unit per cookie association.
        let mut keys: Vec<_> = self
            .bindings
            .range((
                std::ops::Bound::Excluded(self.terminal_cursor),
                std::ops::Bound::Unbounded,
            ))
            .map(|(&cookie, _)| cookie)
            .take(self.limits.terminal_reads)
            .collect();
        if keys.len() < self.limits.terminal_reads {
            keys.extend(
                self.bindings
                    .range(..=self.terminal_cursor)
                    .map(|(&cookie, _)| cookie)
                    .take(self.limits.terminal_reads - keys.len()),
            );
        }
        for cookie in keys {
            self.terminal_cursor = cookie;
            let binding = &self.bindings[&cookie];
            if binding.domain != self.router.domain()
                || binding.pin.pidfd().is_err()
                || !matches!(binding.pin.wait_ready(Some(Duration::ZERO)), Ok(true))
            {
                continue;
            }
            if let Some((quantum, drained)) = quantum
                && self.bindings.len() < self.limits.bindings
            {
                let ended = match binding.ended {
                    None => EndedTask::Draining { seen_in: quantum },
                    Some(EndedTask::Draining { seen_in }) if seen_in != quantum && drained => {
                        EndedTask::Settling { last: quantum }
                    }
                    Some(ended) => ended,
                };
                if !matches!(ended, EndedTask::Settling { last } if last != quantum) {
                    if let Some(binding) = self.bindings.get_mut(&cookie) {
                        binding.ended = Some(ended);
                    }
                    // No scan can prove another load of an ended process.
                    let resolved = self.router.end_task_scans(cookie);
                    self.resolve(resolved, report);
                    continue;
                }
            }
            let proof = TerminalTaskProof {
                domain: binding.domain,
                cookie,
                _pin: binding.pin.clone(),
            };
            if let Some(resolved) = self.router.retire_task(proof) {
                self.invalidate(InvalidationScope::TaskRetired(cookie), report);
                self.resolve(resolved, report);
                self.bindings.remove(&cookie); // deadbit committed before pin release
            }
        }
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
        let start = self.held_requeue_cursor;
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
                .awaiting
                .range((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded));
            let wrapped = self
                .awaiting
                .range((std::ops::Bound::Unbounded, std::ops::Bound::Included(start)));
            for (token, waiting) in after.chain(wrapped) {
                if seen.len() >= bound {
                    break;
                }
                let key = Self::pending_key(waiting);
                if !seen.insert(key) {
                    // A second waiter for an evaluated key: past it.
                    last_advanced = *token;
                    continue;
                }
                let image = waiting.record.base.event.image;
                let pid = (waiting.record.base.event.pid_tgid >> 32) as u32;
                if self.jobs.iter().any(|job| job.key() == key) {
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
                if !self.bindings.contains_key(&image.task_cookie) {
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
        self.held_requeue_cursor = last_advanced;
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
                    self.jobs.push_back(ScanJob {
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
