//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

impl SemanticCapture {
    pub(super) fn tick_with_inner(
        &mut self,
        io: &mut impl CaptureIo,
        collected: Option<H0Delivery<'_>>,
    ) -> anyhow::Result<TickReport> {
        anyhow::ensure!(
            io.domain() == Some(self.router.domain()),
            "foreign semantic Session"
        );
        anyhow::ensure!(!self.stopped, "semantic capture stopped");
        // One storage_null snapshot per scan pass for the Q1(b) gate.
        self.router.note_storage_null(io.storage_null());
        // Re-offer budgets resume per pass (owner rule); the at-cap
        // retry sweep budget refills with the same pass.
        self.router.begin_scan_pass();
        self.room_reads = self.limits.terminal_reads;
        let mut report = TickReport::default();
        let mut owned;
        let is_collected = collected.is_some();
        let ring = collected.as_ref().map(|input| (input.quantum, input.ring));
        let (records, status, mut positions, birth_cut, failed_permanent, quantum_audit) =
            match collected {
                Some(input) => (
                    input.records,
                    if input.failed {
                        CollectionStatus::ReadError
                    } else {
                        CollectionStatus::Complete
                    },
                    Some(input.positions),
                    input.birth_cut.map(|cut| (cut, input.quantum)),
                    input.failed_permanent,
                    Some(input.audit),
                ),
                None => {
                    owned = io.collect(self.limits.records);
                    owned.status = owned.status.combine(std::mem::replace(
                        &mut self.pending_discovery_status,
                        CollectionStatus::Complete,
                    ));
                    report.collection_saturated = owned.quantum_exhausted;
                    // Legacy drain failures stay permanent: without the
                    // quantum audit their scope is unknowable.
                    (
                        owned.records.as_slice(),
                        owned.status,
                        None,
                        None,
                        true,
                        None,
                    )
                }
            };
        self.tick_quantum = birth_cut.as_ref().map(|(_, quantum)| *quantum);
        let collection_failed =
            status != CollectionStatus::Complete || records.len() > self.limits.records;
        // Positions belong to first collection, including noncalls. Pending
        // resolutions retain them; delivery order is deliberately not FIFO.
        let batch: Vec<_> = records
            .iter()
            .take(self.limits.records)
            .copied()
            .enumerate()
            .map(|(index, record)| {
                let position = self.allocate_position();
                if position.is_none() {
                    self.exhaust(&mut report);
                }
                let origin = position.and_then(|position| {
                    positions
                        .as_mut()
                        .map(|positions| positions.allocate(index, H0Allocation(position)))
                });
                (position, record, origin)
            })
            .collect();
        // Joined calls already have a route, but later publications need a
        // fresh owner proof. These interests are bounded by this collection
        // and never enter the Pending queue or renew its original deadlines.
        let mut joined_interests = BTreeMap::new();
        // A malformed/read-error prefix still contains genuine consumed
        // records. Keep their positions, then forbid every positive route.
        // A collected delivery whose audit proves a bounded loss fails
        // scoped (this tick only); anything else latches coverage.
        if collection_failed {
            if failed_permanent {
                let trigger = match quantum_audit {
                    Some(audit) => CoverageFailureTrigger::CollectedQuantum {
                        fault_error: audit.fault_error,
                        counter_error: audit.counter_error,
                    },
                    None => CoverageFailureTrigger::LegacyDrain {
                        status,
                        over_limit: records.len() > self.limits.records,
                    },
                };
                self.fail_coverage(io, &mut report, trigger);
            } else {
                self.fail_quantum_coverage(io, &mut report);
            }
        }
        // Collection never routes; every batch (including empty batches) audits.
        let _ = self.audit(io, &mut report);
        for (position, record, origin) in batch {
            if record.base.event.event_type != event_type::CALL {
                report.outcomes.push(TickOutcome::Other(OtherRecord {
                    domain: self.router.domain(),
                    record: record.base,
                    position,
                }));
                continue;
            }
            report.collected_calls += 1;
            let endpoint = io.endpoint(record.base.event.slot);
            let Some(token) = position else {
                self.emit(
                    None,
                    record,
                    endpoint,
                    Route::Unknown(UnknownReason::AuthorityExhausted),
                    origin,
                    &mut report,
                );
                continue;
            };
            // An evicted call carries a zeroed entry stamp (its
            // INSTANCE_START entry was gone on the return path): it has
            // no file slot to check against the endpoint, so it must
            // reach the router (Unstamped) instead of the
            // endpoint-mismatch arm (NoFile).
            let stamped = record.base.continuity.entry_stamp.flags & instance::STAMP_VALID != 0;
            if stamped
                && endpoint.is_none_or(|ep| {
                    u32::from(record.base.continuity.entry_stamp.file_slot_plus1)
                        != ep.file_slot + 1
                })
            {
                self.emit(
                    Some(token),
                    record,
                    endpoint,
                    Route::Unknown(UnknownReason::NoFile),
                    origin,
                    &mut report,
                );
                continue;
            }
            let facts = CallFacts {
                token,
                domain: self.router.domain(),
                image: record.base.event.image,
                entry: record.base.continuity.entry_stamp,
                ret: record.base.continuity.return_stamp,
                ip: EntryIp::new(record.base.continuity.entry_ip),
                attached_offset: endpoint.map(|e| e.offset),
            };
            // A scoped quantum failure routes this tick's batch exactly
            // as latched coverage would; the flag clears below, so the
            // next tick routes normally again. The posed test seam
            // routes with the same label but stays until cleared and
            // skips the invalidation/job clearing (see the field).
            let route = if self.fail_batch_routing() {
                Route::Unknown(UnknownReason::CoverageFault)
            } else {
                self.router.route(facts)
            };
            if route != Route::Pending {
                if matches!(route, Route::Joined(_)) {
                    let endpoint = endpoint.expect("checked owned endpoint");
                    let image = record.base.event.image;
                    self.router
                        .note_routed_call(image, endpoint.file_slot, self.tick_quantum);
                    let key = (image.task_cookie, image.exec_id, endpoint.file_slot);
                    joined_interests.entry(key).or_insert((
                        image,
                        endpoint,
                        record.base.event.slot,
                        (record.base.event.pid_tgid >> 32) as u32,
                    ));
                }
                self.emit(Some(token), record, endpoint, route, origin, &mut report);
                continue;
            }
            // A pending call is real (it joins once its scan lands):
            // record it as the key's first call so this same tick's
            // New scan can offer with it instead of waiting a tick
            // and racing the offer quantum. Never a kill vector: the
            // join notes again (or ends the retry) with its quantum.
            if self.tick_quantum.is_some()
                && let Some(ep) = endpoint
            {
                self.router.note_routed_call(
                    record.base.event.image,
                    ep.file_slot,
                    self.tick_quantum,
                );
            }
            self.awaiting.insert(
                token,
                Awaiting {
                    record,
                    endpoint,
                    collected_origin: origin,
                },
            );
            let image = record.base.event.image;
            if !self.bindings.contains_key(&image.task_cookie) && !self.make_room(&mut report) {
                self.refuse_binding(image, &mut report);
                continue;
            }
            let pid = (record.base.event.pid_tgid >> 32) as u32;
            let Some(pin) = io.target(pid) else {
                // No binding pin yet: a live tick holds a provably
                // post-attach task's first burst for the imminent
                // binding; everything else sheds exactly as before
                // (R-34). A collected transaction fixes its binding set
                // at Binding, so no later pin can arrive for these
                // records: they expire instead of waiting out the
                // quantum for a bind that cannot land in time.
                let hold = !is_collected && self.retain_post_attach(io.now(), pid, image);
                if !hold {
                    self.expire(image, &mut report);
                }
                continue;
            };
            let endpoint = endpoint.expect("checked owned endpoint");
            let key = (image.task_cookie, image.exec_id, endpoint.file_slot);
            if !self.jobs.iter().any(|job| job.key() == key) {
                let Some(deadline) = io.now().checked_add(self.limits.pending_for) else {
                    self.exhaust(&mut report);
                    continue;
                };
                self.jobs.push_back(ScanJob {
                    image,
                    endpoint,
                    slot: record.base.event.slot,
                    pin,
                    deadline,
                    birth_cut: birth_cut.clone(),
                });
            }
        }
        // Terminal retirement runs after the collected batch routes, so
        // already-collected calls join before their task's exit retires
        // the image; retiring first shed them as retired.
        self.terminal_tasks(ring, &mut report);
        self.batch_failed = false;
        self.prune_jobs();
        let expired: Vec<_> = self
            .jobs
            .iter()
            .filter(|job| io.now() >= job.deadline)
            .map(|job| job.image)
            .collect();
        for image in expired {
            self.expire(image, &mut report);
        }
        self.prune_jobs();
        // Retained images with no records left and no binding holding
        // that exact image are gone (shed without ever binding); the rest
        // keep waiting for their binding's scan proof, and joined images
        // keep their drain stamp for conversion. The binding half compares
        // the full image: a historical exec marker drops at the next prune
        // once its cookie's binding moves on.
        let awaited: BTreeSet<(u64, u64)> = self
            .awaiting
            .values()
            .map(|waiting| {
                let image = waiting.record.base.event.image;
                (image.task_cookie, image.exec_id)
            })
            .collect();
        self.retained.retain(|key, _| {
            awaited.contains(key)
                || self
                    .bindings
                    .get(&key.0)
                    .is_some_and(|binding| binding.current && binding.image.exec_id == key.1)
        });
        // Held keys whose pins arrived after collection get their first
        // scan here: no later batch revisits them. Live ticks only: a
        // collected transaction fixes its binding set at Binding.
        if !is_collected {
            self.requeue_held_admissions(io, &birth_cut, &mut report);
        }
        // Visit each initial queued job at most once. Refused peers rotate.
        let attempts = self.limits.scans.min(self.jobs.len());
        let mut attempted_keys = BTreeSet::new();
        for _ in 0..attempts {
            let Some(job) = self.jobs.pop_front() else {
                break;
            };
            if io.now() >= job.deadline {
                self.expire(job.image, &mut report);
                continue;
            }
            report.scans += 1;
            attempted_keys.insert(job.key());
            let fence = self.router.fence();
            let Some(slice_end) = io.now().checked_add(self.limits.scan_slice) else {
                self.exhaust(&mut report);
                break;
            };
            let attempt_deadline = slice_end.min(job.deadline);
            let result = io.scan(&job, attempt_deadline, fence, &|| self.router.fence());
            let healthy = self.audit(io, &mut report);
            // The break is recorded from the already-obtained result
            // before the expiry branch: a scan that proves the module
            // unmapped breaks continuity even when the job expires on
            // this same tick.
            if matches!(result, Err(ImageQueryRefusal::Empty)) {
                self.router
                    .note_proven_absence(job.image, job.endpoint.file_slot);
            }
            self.note_late_read(io.now() >= attempt_deadline);
            // A limit says when to stop reading and let others go on. What
            // was proven in the end is proven, however long it took.
            if healthy {
                match result {
                    // The task runs a later program: no scan can prove the
                    // load these calls used any more. They end here and do
                    // not hold everyone else until the job's deadline.
                    Ok(proof)
                        if proof.domain() == self.router.domain()
                            && proof.image().task_cookie == job.image.task_cookie
                            && proof.image().exec_id > job.image.exec_id =>
                    {
                        self.expire(job.image, &mut report);
                    }
                    Ok(proof) => {
                        self.accept_scan(io, proof, &job, fence, &mut report);
                    }
                    Err(refusal) => {
                        // A scan that proves the module unmapped breaks
                        // router continuity for the job's key, so a later
                        // reload mints instead of reviving the old ID.
                        if refusal == ImageQueryRefusal::Empty {
                            self.router
                                .note_proven_absence(job.image, job.endpoint.file_slot);
                        }
                        report.scan_refusals.push(refusal);
                        #[cfg(test)]
                        self.last_refusal_by_key_for_test.insert(job.key(), refusal);
                        // No later scan can prove a load of a process that
                        // ended: its calls do not hold everyone else until
                        // the job's deadline.
                        if job.pin.original_ended() {
                            self.expire(job.image, &mut report);
                        }
                    }
                }
            }
            if self
                .awaiting
                .values()
                .any(|waiting| Self::pending_key(waiting) == job.key())
            {
                if io.now() >= job.deadline {
                    self.expire(job.image, &mut report);
                } else {
                    self.jobs.push_back(job);
                }
            }
        }
        // Take-requested partition refreshes join this same sweep,
        // so the router follows the current truth a raced take saw
        // even with no new calls. Resolved fresh; a stale interest is
        // consumed as a counted drop, and one the sweep does not reach
        // is requeued for a later tick. A call-driven
        // interest for the same key wins (its scan re-observes
        // anyway). Refresh scans carry no birth cut: they re-prove
        // the partition without offering, and births keep flowing
        // through re-arm accounting.
        // Pending shed discloses through this report (swap-take: a
        // cadence report may have taken it first): the shared drain.
        self.drain_pending_shed(&mut report);
        let mut refresh_keys = BTreeSet::new();
        // Drained refreshes this tick may not reach (its scan quota or
        // a capture failure ends the sweep first) are requeued below.
        let mut drained = BTreeMap::new();
        for ((cookie, exec, file), interest) in self.take_refresh_interests() {
            let key = (cookie, exec, file);
            if joined_interests.contains_key(&key) {
                drained.insert(key, interest);
                continue;
            }
            let Some(endpoint) = io
                .endpoint(interest.attachment_slot)
                .filter(|endpoint| endpoint.file_slot == file)
            else {
                // A stale interest is consumed (counted, and carried to
                // a typed note with the batch).
                self.take_refresh_counts.dropped =
                    self.take_refresh_counts.dropped.saturating_add(1);
                report.take_refresh_stale = report.take_refresh_stale.saturating_add(1);
                continue;
            };
            drained.insert(key, interest);
            joined_interests.insert(
                key,
                (
                    interest.image,
                    endpoint,
                    interest.attachment_slot,
                    interest.pid,
                ),
            );
            refresh_keys.insert(key);
        }
        // Pending keeps its existing queue, deadlines, and first claim on
        // the shared scan cap. Sweep only this tick's Joined interests in a
        // separate cyclic order; a refusal advances the cursor as well.
        let mut joined_keys: Vec<_> = joined_interests
            .keys()
            .filter(|key| !attempted_keys.contains(*key))
            .copied()
            .collect();
        let split = self.joined_refresh_cursor.map_or(0, |cursor| {
            joined_keys.partition_point(|key| *key <= cursor)
        });
        joined_keys.rotate_left(split);
        for key in joined_keys {
            if report.scans >= self.limits.scans
                || self.image_failed
                || self.exhausted
                || self.sticky != 0
            {
                break;
            }
            // Reached: the scan (or its refusal) disposes of the key.
            drained.remove(&key);
            // One per-key scan (the cadence stages its own); the
            // cursor advances per scanned key, as before (its move
            // from before the scan to after is unobservable: the
            // cursor is only read at the next sweep start).
            let birth_cut = if refresh_keys.contains(&key) {
                None
            } else {
                birth_cut.clone()
            };
            match self.scan_one_joined_key(io, joined_interests[&key], birth_cut, &mut report) {
                JoinedScanOutcome::Scanned => {
                    self.joined_refresh_cursor = Some(key);
                }
                JoinedScanOutcome::Skipped => {}
                JoinedScanOutcome::Break => break,
            }
        }
        // Unreached refreshes wait for a later tick (a scanned pending
        // job of the same key already re-observed it); a full or
        // contended queue makes the loss a counted gap.
        for (key, interest) in drained {
            // The `|| self.stopped` disjunct below is defensive-dead:
            // ticks refuse post-stop at entry, stop() clears the
            // queue, and ingress refuses past stop, so no drained
            // interest can meet it. Left untouched on purpose.
            if attempted_keys.contains(&key) || self.stopped {
                continue;
            }
            if !self.requeue_refresh_interest(key, interest) {
                self.take_refresh_counts.dropped =
                    self.take_refresh_counts.dropped.saturating_add(1);
                report.take_refresh_shed = report.take_refresh_shed.saturating_add(1);
            }
        }
        // Retained images that never bind get a bounded horizon: past it
        // their records expire mid-run as Unobserved (the existing shed
        // disclosure) instead of occupying the pending budget until stop.
        // Exactly-bound images are skipped: their scans resolve or refuse
        // them. A never-bound exec expires at its own horizon even when
        // its cookie's binding has moved on to a successor exec.
        let over_horizon: Vec<ImageIdentity> =
            self.retained
                .iter()
                .filter(|((cookie, exec), (_, at))| {
                    io.now()
                        .checked_duration_since(*at)
                        .is_some_and(|age| age > RETAINED_IMAGE_HORIZON)
                        && !self.bindings.get(cookie).is_some_and(|binding| {
                            binding.current && binding.image.exec_id == *exec
                        })
                })
                .map(|((cookie, exec), _)| ImageIdentity {
                    task_cookie: *cookie,
                    exec_id: *exec,
                })
                .collect();
        for image in over_horizon {
            self.expire(image, &mut report);
            self.retained.remove(&(image.task_cookie, image.exec_id));
        }
        report.pending_scans = attempted_keys.len();
        let now = io.now();
        report.awaited_jobs_pending = self.jobs.iter().any(|job| {
            now < job.deadline
                && self
                    .awaiting
                    .values()
                    .any(|waiting| Self::pending_key(waiting) == job.key())
        });
        report.awaited_hold_pending = self.awaiting.values().any(|waiting| {
            let image = waiting.record.base.event.image;
            self.retained
                .get(&(image.task_cookie, image.exec_id))
                .is_some_and(|(_, at)| {
                    now.checked_duration_since(*at)
                        .is_none_or(|age| age <= RETAINED_IMAGE_HORIZON)
                })
        });
        #[cfg(test)]
        {
            self.last_tick_scans_for_test = report.scans;
            self.last_tick_refusals_for_test = report.scan_refusals.clone();
        }
        Ok(report)
    }

    pub(crate) fn stop(&mut self) -> TickReport {
        let mut report = TickReport::default();
        self.stop_into(&mut report);
        report
    }

    pub(super) fn stop_into(&mut self, report: &mut TickReport) {
        if self.stopped {
            // A repeat stop still drains: refusals counted after the
            // terminal stop (post-stop requests fail closed into the
            // same pending counter) disclose through the next stop
            // report instead of stranding.
            self.drain_pending_shed(report);
            self.stamp_disposition(report);
            return;
        }
        self.stopped = true;
        // The terminal drain runs before invalidation: a refusal
        // pending after the last tick/sweep (e.g. a final-quantum
        // birth revalidation refused at admission with an empty
        // queue, so no cadence sweep runs) discloses through this
        // stop report instead of stranding in the side counter.
        self.drain_pending_shed(report);
        // Stop-time interests are permanent drops, counted as stale:
        // the held interest plus everything still queued. The queue is
        // cleared so nothing lingers uncounted past stop (post-stop
        // creation is refused at ingress). On a contended lock the
        // queue stays for post-stop ticks, which count each dropped
        // interest at the drain below.
        if self.take_refresh_held.take().is_some() {
            report.take_refresh_stale = report.take_refresh_stale.saturating_add(1);
        }
        if let Ok(mut interests) = self.refresh_interests.try_lock() {
            let stranded = interests.queued.len();
            interests.queued.clear();
            report.take_refresh_stale = report.take_refresh_stale.saturating_add(stranded as u32);
        }
        self.invalidate(InvalidationScope::Stopped, report);
        let images: Vec<_> = self
            .awaiting
            .values()
            .map(|w| w.record.base.event.image)
            .collect();
        for image in images {
            self.expire(image, report);
        }
        self.jobs.clear();
        self.retained.clear();
        self.stamp_disposition(report);
    }
}
