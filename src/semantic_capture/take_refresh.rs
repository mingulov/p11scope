//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

impl SemanticCapture {
    /// Request a partition refresh for a key whose take raced live
    /// truth: the next tick re-observes it through the normal
    /// joined sweep, so the router follows current truth and the
    /// retried take validates. One interest per key (a repeat
    /// request renews it); beyond the pending cap, past the per-pass
    /// creation budget, on a contended queue, or after stop, the
    /// request is refused as a counted gap (see
    /// [`Self::take_refresh_counts`]) and re-requested by the next
    /// raced take. Fail-soft throughout: a refused request only
    /// delays the refresh, never fails the take.
    ///
    /// This is the sole admission routine for refresh interests: a
    /// fresh key is created only by taking a per-pass budget unit,
    /// so post-snapshot creation can never exceed what the pass
    /// reservation funded. Re-requests of queued keys take no unit.
    /// Every refusal also feeds the typed shed gap (flushed into the
    /// next report), never diagnostic-only.
    pub(crate) fn request_partition_refresh(
        &self,
        image: ImageIdentity,
        file_slot: u32,
        attachment_slot: u32,
        pid: u32,
    ) {
        // A stopped capture can never drain: refuse up front with the
        // typed gap instead of queueing into a dead end. (Takes run on
        // the service thread, so no other thread can stop between this
        // check and the insert below.)
        if self.stopped {
            Self::count_ingress_refusal(
                &self.refresh_ingress_refused,
                &self.pending_shed.ingress_shed,
            );
            return;
        }
        let Ok(mut interests) = self.refresh_interests.try_lock() else {
            Self::count_ingress_refusal(
                &self.refresh_ingress_refused,
                &self.pending_shed.ingress_shed,
            );
            return;
        };
        let key = (image.task_cookie, image.exec_id, file_slot);
        if !interests.queued.contains_key(&key)
            && (interests.queued.len() >= MAX_PENDING
                || interests.post_snapshot_creates >= REFRESH_POST_SNAPSHOT_HEADROOM)
        {
            Self::count_ingress_refusal(
                &self.refresh_ingress_refused,
                &self.pending_shed.ingress_shed,
            );
            return;
        }
        if !interests.queued.contains_key(&key) {
            interests.post_snapshot_creates = interests.post_snapshot_creates.saturating_add(1);
        }
        interests.queued.insert(
            key,
            RefreshInterest {
                image,
                attachment_slot,
                pid,
            },
        );
    }

    /// Count one refused refresh request, diagnostically and toward
    /// the typed shed gap. Takes the counters directly so callers
    /// holding the queue guard stay borrow-clean. The typed increment
    /// cannot drop on CAS contention: `try_update` retries until the
    /// closure's value lands, and the closure always returns `Some`
    /// (the `Err` arm is unreachable by construction).
    pub(super) fn count_ingress_refusal(refused: &AtomicU64, shed: &AtomicU32) {
        refused.fetch_add(1, Ordering::Relaxed);
        let _ = shed.try_update(Ordering::Relaxed, Ordering::Relaxed, |shed| {
            Some(shed.saturating_add(1))
        });
    }

    /// Drain every pending shed/refusal side counter into a report's
    /// typed shed count. Swap-take: exactly one report carries each
    /// refusal. THE terminal routine: the tick, the cadence sweep and
    /// both stop arms call this same routine, so a refusal pending at
    /// any report boundary discloses through the first report that
    /// runs. The destructure below is exhaustive on purpose (no `..`):
    /// a new [`PendingShedSides`] field breaks compilation here until
    /// the drain carries it.
    pub(super) fn drain_pending_shed(&self, report: &mut TickReport) {
        let PendingShedSides { ingress_shed } = &self.pending_shed;
        let shed = ingress_shed.swap(0, Ordering::Relaxed);
        report.take_refresh_shed = report.take_refresh_shed.saturating_add(shed);
    }

    /// Whether a partition refresh is queued for one key
    /// (test-only drain reach for the refresh twins).
    #[cfg(test)]
    pub(crate) fn has_refresh_interest_for_test(
        &self,
        cookie: u64,
        exec: u64,
        file_slot: u32,
    ) -> bool {
        self.refresh_interests
            .try_lock()
            .is_ok_and(|interests| interests.queued.contains_key(&(cookie, exec, file_slot)))
    }

    /// Queued partition refreshes (test-only drain reach for the
    /// refresh twins).
    #[cfg(test)]
    pub(crate) fn refresh_interest_count_for_test(&self) -> usize {
        self.refresh_interests
            .try_lock()
            .map_or(0, |interests| interests.queued.len())
    }

    /// Start a collection pass's interest budget: reset the
    /// post-snapshot creation counter and report the queued depth the
    /// reservation must fund, under one lock. The reservation covers
    /// the returned depth plus [`REFRESH_POST_SNAPSHOT_HEADROOM`]
    /// later creates; creation past the headroom is refused with a
    /// typed gap, so no pass can be under-covered. Fail-soft toward
    /// the queue cap on contention (the reservation covers the worst
    /// case, and the un-reset counter only over-refuses).
    pub(crate) fn begin_refresh_interest_pass(&self) -> usize {
        self.refresh_interests
            .try_lock()
            .map_or(MAX_PENDING, |mut queue| {
                queue.post_snapshot_creates = 0;
                queue.queued.len()
            })
    }

    /// Drain take-requested partition refreshes for the tick's
    /// joined sweep. Fail-soft: a contended drain waits for the
    /// next tick.
    pub(super) fn take_refresh_interests(&self) -> Vec<((u64, u64, u32), RefreshInterest)> {
        let Ok(mut interests) = self.refresh_interests.try_lock() else {
            return Vec::new();
        };
        std::mem::take(&mut interests.queued).into_iter().collect()
    }

    /// Pop one take-requested refresh interest (smallest key) for
    /// the budgeted cadence step. Fail-soft: a contended queue
    /// waits for the next eligible step.
    pub(super) fn take_one_refresh_interest(&self) -> Option<((u64, u64, u32), RefreshInterest)> {
        let mut interests = self.refresh_interests.try_lock().ok()?;
        let key = interests.queued.keys().next().copied()?;
        interests.queued.remove_entry(&key)
    }

    /// Re-queue one unprocessed refresh interest for a later step (a
    /// service yield, a deferred audit or a withheld stale scan). A
    /// newer request for the same key already queued wins. False when
    /// a contended or full queue could not take it (the caller counts
    /// the drop; the next raced take re-requests it).
    pub(super) fn requeue_refresh_interest(
        &self,
        key: (u64, u64, u32),
        interest: RefreshInterest,
    ) -> bool {
        let Ok(mut interests) = self.refresh_interests.try_lock() else {
            return false;
        };
        if interests.queued.contains_key(&key) {
            return true;
        }
        if interests.queued.len() >= MAX_PENDING {
            return false;
        }
        interests.queued.insert(key, interest);
        true
    }

    /// Take-refresh keys re-scanned by cadence sweeps
    /// (diagnostic only): the stop disclosure reads this beside
    /// the seal-bootstrap arms.
    pub(crate) fn take_refresh_scans(&self) -> u64 {
        self.take_refresh_scans
    }

    /// Whether any take-refresh work waits (production reach for the
    /// cadence sweep): a queued interest (only raced takes queue
    /// them), one the cadence cursor holds between passes, or pending
    /// shed disclosure (a refusal with an empty queue still needs a
    /// report to carry it; the sweep flushes before its early return).
    /// Fail-soft: a contended queue check reads empty and the next
    /// service retries.
    pub(crate) fn has_queued_take_refresh(&self) -> bool {
        self.take_refresh_held.is_some()
            || self.pending_shed.ingress_shed.load(Ordering::Relaxed) > 0
            || self
                .refresh_interests
                .try_lock()
                .is_ok_and(|interests| !interests.queued.is_empty())
    }

    /// Take-refresh cadence telemetry (diagnostic only). The dropped
    /// total includes requests refused at ingress.
    pub(crate) fn take_refresh_counts(&self) -> TakeRefreshCounts {
        TakeRefreshCounts {
            scans: self.take_refresh_scans,
            dropped: self
                .take_refresh_counts
                .dropped
                .saturating_add(self.refresh_ingress_refused.load(Ordering::Relaxed)),
            ..self.take_refresh_counts
        }
    }

    /// One bounded no-call take-refresh pass through the same owned
    /// Session (machine cadence). The pin comes from the key's own
    /// canonical binding, never a global pin list. See the cursor
    /// below.
    pub(crate) fn sweep_take_refresh(
        &mut self,
        session: &mut Session,
        budget: &mut usize,
        service_deadline: Instant,
    ) -> TickReport {
        self.sweep_take_refresh_with(
            &mut SessionIo {
                session,
                targets: &[],
            },
            budget,
            service_deadline,
        )
    }

    /// Re-observe take-raced keys between seal retries (machine
    /// cadence) through one resumable cursor: like one tick
    /// joined-scan, but with no collection or routing, and with every
    /// leaf paid for before it starts. The caller stashes the report
    /// for the next tick merge, so a re-observed receipt and resolved
    /// outcomes join a batch instead of dropping.
    ///
    /// Each stage is one credit unit, debited first, and runs only
    /// while credit remains and the service window is open: the
    /// interest pick, each native read of the stepped health audit,
    /// each DESCRIPTORS readback stride (no lookup starts after the
    /// window closes, even mid-stride) and static-side walk stride of
    /// at most [`REFRESH_STRIDE`] entries, the custody check, the
    /// storage_null samples bracketing the scan (a move inside the
    /// bracket withholds the proof), the scan, each read of the
    /// post-scan audit, and the retained target's identity check. The router observation pays its join's whole bounded
    /// work up front; a join costing more than
    /// [`REFRESH_ACCEPT_CREDITS`] is left to the tick. A spent credit
    /// or a closed window yields with the held interest and its stage
    /// kept for the next pass.
    /// Progress carries the attachment revision it was proven under,
    /// and a scan result the router revision it was taken against; a
    /// foreign change withholds the stale part (counted) and the
    /// interest re-earns it. Health that moved is never applied here:
    /// the cursor defers it (and an oversized join) to the next tick,
    /// withholds the evidence and requeues the interest. At most one interest
    /// starts per pass; stale interests are consumed and counted.
    /// Generic I/O variant; production wraps the live Session above,
    /// twins drive it with scripted I/O, and the substituted lane
    /// drives it with held I/O.
    // The I/O seam stays sealed: `CaptureIo` is private, so only
    // in-crate descendants can implement or name it; this bound
    // merely lets those callers pass their own I/O through.
    #[allow(private_bounds)]
    pub(crate) fn sweep_take_refresh_with(
        &mut self,
        io: &mut impl CaptureIo,
        budget: &mut usize,
        service_deadline: Instant,
    ) -> TickReport {
        let mut report = TickReport::default();
        // Pending shed discloses through the first report that runs,
        // even a quiet one: the shared terminal drain, exactly once.
        self.drain_pending_shed(&mut report);
        if !self.has_queued_take_refresh() {
            return report;
        }
        if self.stopped {
            // Defensive: stop() already cleared the held interest, so
            // this is reachable only with a posed hold; count it all
            // the same (a held interest dropped at stop is stale, wherever).
            if self.take_refresh_held.take().is_some() {
                report.take_refresh_stale = report.take_refresh_stale.saturating_add(1);
            }
            return report;
        }
        // At most one interest per pass: a resumed one counts.
        let mut started = self.take_refresh_held.is_some();
        loop {
            // Memory-only gates first: a failed, exhausted, sticky or
            // incompletely audited capture (or a deferred health move)
            // does no I/O and keeps the held interest.
            if self.image_failed
                || self.exhausted
                || self.sticky != 0
                || self.pending_discovery_status != CollectionStatus::Complete
                || self.take_refresh_audit_deferred
            {
                break;
            }
            if self.take_refresh_held.is_none() && started {
                break;
            }
            if *budget == 0 || io.now() >= service_deadline {
                self.take_refresh_counts.yields = self.take_refresh_counts.yields.saturating_add(1);
                break;
            }
            let Some(mut held) = self.take_refresh_held.take() else {
                started = true;
                let Some((key, interest)) = self.take_one_refresh_interest() else {
                    break;
                };
                // The pick's credit pays the binding lookup; a stale
                // key is consumed on it. The storage_null sample waits
                // for the scan it gates.
                *budget -= 1;
                let Some((endpoint, pin)) = self.refresh_binding(io, key, interest) else {
                    self.take_refresh_counts.dropped =
                        self.take_refresh_counts.dropped.saturating_add(1);
                    // A stale pick permanently drops a queued
                    // interest: count it toward the typed stale total
                    // like the tick drain does, never only diagnostic.
                    report.take_refresh_stale = report.take_refresh_stale.saturating_add(1);
                    break;
                };
                self.take_refresh_held = Some(HeldRefresh {
                    key,
                    interest,
                    endpoint,
                    pin,
                    attached: true,
                    stage: RefreshStage::PreAudit {
                        walk: HealthWalk::default(),
                    },
                });
                continue;
            };
            match self.refresh_stage(io, &mut held, budget, service_deadline, &mut report) {
                RefreshFlow::Continue => self.take_refresh_held = Some(held),
                RefreshFlow::Done => {}
                RefreshFlow::Yield => {
                    self.take_refresh_held = Some(held);
                    self.take_refresh_counts.yields =
                        self.take_refresh_counts.yields.saturating_add(1);
                    break;
                }
            }
        }
        self.stamp_disposition(&mut report);
        report
    }

    /// The key's canonical current binding and endpoint (memory only):
    /// same domain, current, the exact image, the interest's pid and
    /// the endpoint's file slot.
    pub(super) fn refresh_binding(
        &self,
        io: &impl CaptureIo,
        key: (u64, u64, u32),
        interest: RefreshInterest,
    ) -> Option<(Endpoint, Arc<PidPin>)> {
        let endpoint = io.endpoint(interest.attachment_slot)?;
        if endpoint.file_slot != key.2 {
            return None;
        }
        let binding = self.bindings.get(&interest.image.task_cookie)?;
        if binding.domain != self.router.domain()
            || !binding.current
            || binding.image != interest.image
            || binding.pin.pid() != interest.pid
        {
            return None;
        }
        Some((endpoint, binding.pin.clone()))
    }

    /// The held interest still names the same canonical binding and
    /// endpoint (memory only), re-checked before custody and the scan.
    pub(super) fn refresh_binding_holds(&self, io: &impl CaptureIo, held: &HeldRefresh) -> bool {
        self.refresh_binding(io, held.key, held.interest)
            .is_some_and(|(endpoint, pin)| {
                endpoint == held.endpoint && Arc::ptr_eq(&pin, &held.pin)
            })
    }

    /// Release a held interest back to the queue for a later step; a
    /// full or contended queue consumes it (counted toward the typed
    /// shed total like the tick drain's requeue site).
    pub(super) fn release_refresh(
        &mut self,
        key: (u64, u64, u32),
        interest: RefreshInterest,
        report: &mut TickReport,
    ) {
        if !self.requeue_refresh_interest(key, interest) {
            self.take_refresh_counts.dropped = self.take_refresh_counts.dropped.saturating_add(1);
            report.take_refresh_shed = report.take_refresh_shed.saturating_add(1);
        }
    }

    /// One step of the stepped health read (one native read, paid by
    /// the caller). The complete read is accepted only as the
    /// unchanged steady state the last applied audit left: same
    /// fault, no sticky, same miss raises (`Some(true)`). Anything
    /// else (a moved or failed read) is `Some(false)`, left for the
    /// next tick's audit to apply; the cursor never invalidates,
    /// resolves or prunes from here. `None`: more reads remain.
    pub(super) fn refresh_health_step(
        &mut self,
        io: &mut impl CaptureIo,
        walk: &mut HealthWalk,
    ) -> Option<bool> {
        match io.health_stride(walk) {
            HealthStep::More => None,
            HealthStep::Read { fault, sticky } => {
                let (_, raises) = io.hook_miss_totals();
                Some(
                    fault == self.fault
                        && sticky == 0
                        && self.sticky == 0
                        && raises == self.miss_raises,
                )
            }
            HealthStep::Moved | HealthStep::Failed => Some(false),
        }
    }

    /// Defer work to the next tick: a moved or failed health read (its
    /// audit applies it) or a join too large for a cadence pass (its
    /// joined sweep re-observes the key). No further cadence I/O until
    /// the tick's audit runs; the interest is requeued for it.
    pub(super) fn defer_refresh_audit(
        &mut self,
        key: (u64, u64, u32),
        interest: RefreshInterest,
        report: &mut TickReport,
    ) {
        self.take_refresh_audit_deferred = true;
        self.take_refresh_counts.deferred = self.take_refresh_counts.deferred.saturating_add(1);
        self.release_refresh(key, interest, report);
    }

    /// Whether a carried scan is still the router's and attachment's
    /// current truth; otherwise withhold it and requeue (counted).
    pub(super) fn refresh_scan_current(
        &mut self,
        io: &impl CaptureIo,
        held: &HeldRefresh,
        scanned: &ScannedRefresh,
        report: &mut TickReport,
    ) -> bool {
        if Revised::revision(&self.router) == scanned.router
            && io.attachment_revision() == scanned.session
        {
            return true;
        }
        self.take_refresh_counts.restarts = self.take_refresh_counts.restarts.saturating_add(1);
        self.release_refresh(held.key, held.interest, report);
        false
    }

    /// Push one cadence scan refusal into the report.
    pub(super) fn refuse_refresh_scan(
        &mut self,
        job: &ScanJob,
        refusal: ImageQueryRefusal,
        report: &mut TickReport,
    ) {
        report.scan_refusals.push(refusal);
        #[cfg(test)]
        self.last_refusal_by_key_for_test.insert(job.key(), refusal);
        #[cfg(not(test))]
        let _ = job;
    }

    /// Run one resumable cadence stage. The loop above checked credit
    /// and the service window; every stage debits before its I/O.
    pub(super) fn refresh_stage(
        &mut self,
        io: &mut impl CaptureIo,
        held: &mut HeldRefresh,
        budget: &mut usize,
        service_deadline: Instant,
        report: &mut TickReport,
    ) -> RefreshFlow {
        // Pre-scan progress restarts at the readback under a moved
        // attachment revision (memory only, no credit).
        let session = io.attachment_revision();
        if let RefreshStage::Readback {
            session: proven, ..
        }
        | RefreshStage::Sides {
            session: proven, ..
        }
        | RefreshStage::Custody {
            session: proven, ..
        }
        | RefreshStage::Bracket {
            session: proven, ..
        }
        | RefreshStage::Scan {
            session: proven, ..
        } = &held.stage
            && *proven != session
        {
            self.take_refresh_counts.restarts = self.take_refresh_counts.restarts.saturating_add(1);
            held.attached = true;
            held.stage = RefreshStage::Readback { next: 0, session };
            return RefreshFlow::Continue;
        }
        match std::mem::replace(
            &mut held.stage,
            RefreshStage::PreAudit {
                walk: HealthWalk::default(),
            },
        ) {
            RefreshStage::PreAudit { mut walk } => {
                *budget -= 1;
                held.stage = match self.refresh_health_step(io, &mut walk) {
                    None => RefreshStage::PreAudit { walk },
                    Some(true) => RefreshStage::Readback { next: 0, session },
                    Some(false) => {
                        self.defer_refresh_audit(held.key, held.interest, report);
                        return RefreshFlow::Done;
                    }
                };
            }
            RefreshStage::Readback { next, session } => {
                let total = io.attachment_readback_len();
                if next >= total {
                    // Nothing (left) to read back: no lookup, no credit.
                    held.stage = RefreshStage::Sides {
                        walk: SidesWalk::default(),
                        session,
                    };
                    return RefreshFlow::Continue;
                }
                *budget -= 1;
                let len = (total - next).min(REFRESH_STRIDE as u32);
                // A stride the window closed mid-way keeps its compared
                // prefix: the loop yields and the next pass resumes at
                // the first unread entry.
                held.stage = match io.attachment_readback_stride(next, len, service_deadline) {
                    Ok(read) if next + read.min(len) >= total => RefreshStage::Sides {
                        walk: SidesWalk::default(),
                        session,
                    },
                    Ok(read) => RefreshStage::Readback {
                        next: next + read.min(len),
                        session,
                    },
                    Err(_) => {
                        held.attached = false;
                        RefreshStage::Custody { session }
                    }
                };
            }
            RefreshStage::Sides { mut walk, session } => {
                *budget -= 1;
                held.stage = match io.attachment_sides_stride(
                    held.interest.attachment_slot,
                    &mut walk,
                    REFRESH_STRIDE,
                ) {
                    SidesStep::Found => RefreshStage::Custody { session },
                    SidesStep::Missing => {
                        held.attached = false;
                        RefreshStage::Custody { session }
                    }
                    SidesStep::More => RefreshStage::Sides { walk, session },
                };
            }
            RefreshStage::Custody { session } => {
                if !self.refresh_binding_holds(io, held) {
                    self.take_refresh_counts.dropped =
                        self.take_refresh_counts.dropped.saturating_add(1);
                    // A binding that moved mid-cadence permanently loses
                    // its queued interest: count it toward the typed
                    // stale total, never only diagnostic.
                    report.take_refresh_stale = report.take_refresh_stale.saturating_add(1);
                    return RefreshFlow::Done;
                }
                *budget -= 1;
                if !io.custody(&held.pin) {
                    self.take_refresh_counts.dropped =
                        self.take_refresh_counts.dropped.saturating_add(1);
                    // Lost custody loses the queued interest with it:
                    // count it toward the typed stale total.
                    report.take_refresh_stale = report.take_refresh_stale.saturating_add(1);
                    return RefreshFlow::Done;
                }
                held.stage = RefreshStage::Bracket { session };
            }
            RefreshStage::Bracket { session } => {
                *budget -= 1;
                held.stage = RefreshStage::Scan {
                    session,
                    storage_before: io.storage_null(),
                };
            }
            RefreshStage::Scan {
                session,
                storage_before,
            } => {
                if !self.refresh_binding_holds(io, held) {
                    self.take_refresh_counts.dropped =
                        self.take_refresh_counts.dropped.saturating_add(1);
                    // A binding that moved before the scan permanently
                    // loses its queued interest: count it toward the
                    // typed stale total, never only diagnostic.
                    report.take_refresh_stale = report.take_refresh_stale.saturating_add(1);
                    return RefreshFlow::Done;
                }
                let now = io.now();
                let (Some(proof_deadline), Some(slice_end)) = (
                    now.checked_add(self.limits.pending_for),
                    now.checked_add(self.limits.scan_slice),
                ) else {
                    self.exhaust(report);
                    return RefreshFlow::Done;
                };
                *budget -= 1;
                // Refresh scans carry no birth cut: they re-prove the
                // partition without offering.
                let job = ScanJob {
                    image: held.interest.image,
                    endpoint: held.endpoint,
                    slot: held.interest.attachment_slot,
                    pin: held.pin.clone(),
                    deadline: proof_deadline,
                    birth_cut: None,
                };
                report.scans += 1;
                self.take_refresh_scans = self.take_refresh_scans.saturating_add(1);
                let fence = self.router.fence();
                let attempt_deadline = slice_end.min(proof_deadline).min(service_deadline);
                let result = io.scan(&job, attempt_deadline, fence, &|| self.router.fence());
                // A proven absence breaks continuity from the obtained
                // result alone, even when the window elapsed mid-scan.
                if matches!(result, Err(ImageQueryRefusal::Empty)) {
                    self.router
                        .note_proven_absence(job.image, job.endpoint.file_slot);
                }
                // A scan that ran into its window starts no further
                // I/O: no post-scan audit, no positive evidence; the
                // key waits for a later step.
                if io.now() >= attempt_deadline {
                    self.refuse_refresh_scan(&job, ImageQueryRefusal::Deadline, report);
                    self.release_refresh(held.key, held.interest, report);
                    return RefreshFlow::Done;
                }
                held.stage = RefreshStage::PostAudit {
                    scanned: Box::new(ScannedRefresh {
                        job,
                        fence,
                        result,
                        watched: None,
                        storage: storage_before,
                        session,
                        router: Revised::revision(&self.router),
                    }),
                    walk: HealthWalk::default(),
                };
            }
            RefreshStage::PostAudit { scanned, mut walk } => {
                if !self.refresh_scan_current(io, held, &scanned, report) {
                    return RefreshFlow::Done;
                }
                *budget -= 1;
                match self.refresh_health_step(io, &mut walk) {
                    None => {
                        held.stage = RefreshStage::PostAudit { scanned, walk };
                        return RefreshFlow::Continue;
                    }
                    Some(true) => {}
                    Some(false) => {
                        self.defer_refresh_audit(held.key, held.interest, report);
                        return RefreshFlow::Done;
                    }
                }
                if io.now() >= scanned.job.deadline {
                    self.refuse_refresh_scan(&scanned.job, ImageQueryRefusal::Deadline, report);
                    self.release_refresh(held.key, held.interest, report);
                    return RefreshFlow::Done;
                }
                if let Err(refusal) = scanned.result {
                    self.refuse_refresh_scan(&scanned.job, refusal, report);
                    return RefreshFlow::Done;
                }
                held.stage = RefreshStage::Storage(scanned);
            }
            RefreshStage::Storage(mut scanned) => {
                if !self.refresh_scan_current(io, held, &scanned, report) {
                    return RefreshFlow::Done;
                }
                *budget -= 1;
                // Q1(b): the scan is bracketed by two samples. Equal
                // samples prove no storage_null move during the scan,
                // so the counter is the one its epochs belong to. A
                // move inside the bracket cannot be placed before or
                // after the sealed epochs: withhold the proof (counted)
                // and keep the router's reference; the re-scan proves
                // post-move truth. An unreadable pre-scan sample falls
                // back to the readable post-scan one (fail closed: a
                // proven move since the last observation mints); only
                // an unreadable post-scan sample keeps the legacy rule.
                let before = scanned.storage;
                let after = io.storage_null();
                if before.is_some() && after.is_some() && before != after {
                    self.take_refresh_counts.restarts =
                        self.take_refresh_counts.restarts.saturating_add(1);
                    self.release_refresh(held.key, held.interest, report);
                    return RefreshFlow::Done;
                }
                scanned.storage = after;
                held.stage = if held.attached {
                    RefreshStage::Target(scanned)
                } else {
                    RefreshStage::Accept(scanned)
                };
            }
            RefreshStage::Target(mut scanned) => {
                if !self.refresh_scan_current(io, held, &scanned, report) {
                    return RefreshFlow::Done;
                }
                *budget -= 1;
                scanned.watched = io.attachment_target(scanned.job.slot).ok();
                held.stage = RefreshStage::Accept(scanned);
            }
            RefreshStage::Accept(scanned) => {
                if !self.refresh_scan_current(io, held, &scanned, report) {
                    return RefreshFlow::Done;
                }
                if io.now() >= scanned.job.deadline {
                    self.refuse_refresh_scan(&scanned.job, ImageQueryRefusal::Deadline, report);
                    self.release_refresh(held.key, held.interest, report);
                    return RefreshFlow::Done;
                }
                let Ok(proof) = &scanned.result else {
                    return RefreshFlow::Done;
                };
                // The observation's mapping comparison and its joins
                // (every pending row visited, each matching row's epoch,
                // range and partition search) pay their whole bounded
                // work up front. A join no cadence pass may buy is the
                // tick's to make.
                // Units: the router's bound, plus one emission per
                // resolved pending row.
                let units = self
                    .router
                    .observe_work_bound(proof)
                    .saturating_add(self.router.pending_len());
                let cost = units.div_ceil(REFRESH_STRIDE).max(1);
                if cost > REFRESH_ACCEPT_CREDITS {
                    self.defer_refresh_audit(held.key, held.interest, report);
                    return RefreshFlow::Done;
                }
                if *budget < cost {
                    held.stage = RefreshStage::Accept(scanned);
                    return RefreshFlow::Yield;
                }
                *budget -= cost;
                let ScannedRefresh {
                    job,
                    fence,
                    result,
                    watched,
                    storage,
                    ..
                } = *scanned;
                // The sample tied to this scan gates its observation.
                self.router.note_storage_null(storage);
                if let Ok(proof) = result {
                    self.accept_scan_with(
                        io,
                        proof,
                        &job,
                        fence,
                        report,
                        AcceptMode::Refresh {
                            watched: watched.map(Box::new),
                        },
                    );
                }
                return RefreshFlow::Done;
            }
        }
        RefreshFlow::Continue
    }

    /// Scan one joined-sweep key: the tick's per-key guards, scan,
    /// post-scan audit and accept (tick only; the cadence runs the
    /// staged equivalent in `refresh_stage`, which a guard change here
    /// must follow deliberately). `birth_cut` is the tick's cut for
    /// call-driven interests and `None` for refresh interests (no
    /// birth offered). The tick advances its cyclic cursor on
    /// `Scanned`.
    pub(super) fn scan_one_joined_key(
        &mut self,
        io: &mut impl CaptureIo,
        interest: (ImageIdentity, Endpoint, u32, u32),
        birth_cut: Option<(
            JournalBirthCut,
            crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
        )>,
        report: &mut TickReport,
    ) -> JoinedScanOutcome {
        if self.renew_ended_task(io, interest, birth_cut.as_ref(), report) {
            return JoinedScanOutcome::Skipped;
        }
        let (image, endpoint, slot, pid) = interest;
        let Some(pin) = io.target(pid) else {
            return JoinedScanOutcome::Skipped;
        };
        let Some(binding) = self.bindings.get(&image.task_cookie) else {
            return JoinedScanOutcome::Skipped;
        };
        if binding.domain != self.router.domain()
            || !binding.current
            || binding.image != image
            || pin.pid() != pid
            || !Arc::ptr_eq(&pin, &binding.pin)
            || !pin.still_the_same()
        {
            return JoinedScanOutcome::Skipped;
        }
        let now = io.now();
        let (Some(proof_deadline), Some(slice_end)) = (
            now.checked_add(self.limits.pending_for),
            now.checked_add(self.limits.scan_slice),
        ) else {
            self.exhaust(report);
            return JoinedScanOutcome::Break;
        };
        let job = ScanJob {
            image,
            endpoint,
            slot,
            pin,
            deadline: proof_deadline,
            birth_cut,
        };
        report.scans += 1;
        let proofs = report.current.len();
        let fence = self.router.fence();
        let attempt_deadline = slice_end.min(proof_deadline);
        let result = io.scan(&job, attempt_deadline, fence, &|| self.router.fence());
        let healthy = self.audit(io, report);
        // The break is recorded from the already-obtained result
        // before the slice check: a scan that proves the module
        // unmapped breaks continuity even when the slice elapsed
        // mid-scan.
        if matches!(result, Err(ImageQueryRefusal::Empty)) {
            self.router
                .note_proven_absence(job.image, job.endpoint.file_slot);
        }
        if io.now() >= attempt_deadline {
            report.scan_refusals.push(ImageQueryRefusal::Deadline);
            #[cfg(test)]
            self.last_refusal_by_key_for_test
                .insert(job.key(), ImageQueryRefusal::Deadline);
        } else if healthy {
            match result {
                Ok(proof) => self.accept_scan(io, proof, &job, fence, report),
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
                    // A process on its way out loses its maps before its
                    // pin reads as ended: what is left of this scan's own
                    // slice waits for that.
                    if matches!(
                        refusal,
                        ImageQueryRefusal::Stream | ImageQueryRefusal::Custody
                    ) {
                        let left = attempt_deadline.saturating_duration_since(io.now());
                        let _ = job.pin.wait_ready(Some(left));
                    }
                }
            }
        }
        // The process may have ended under this very scan.
        if report.current.len() == proofs {
            self.renew_ended_task(io, interest, job.birth_cut.as_ref(), report);
        }
        JoinedScanOutcome::Scanned
    }

    /// Test-only drain reach for the live twins: production `accept_scan`
    /// already consumes this queue into every TickReport, so live twins
    /// assert the positive disclosure from the report and use this only to
    /// pin queue-level negative/terminal emptiness.
    #[cfg(test)]
    pub(crate) fn take_reload_not_excluded_for_test(
        &mut self,
    ) -> Vec<crate::discovery::instances::ReloadNotExcluded> {
        self.router.take_reload_not_excluded()
    }

    pub(crate) fn continuity_cuts(&self) -> u64 {
        self.continuity_cuts
    }
}
