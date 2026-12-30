//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture.rs

use super::*;

impl<L> NativeLane<L> {
    /// Test-only: the lane's capture, for twins that pin
    /// preparation state through the real open path. FULL only,
    /// like its threading-cell caller (P0 has no INFO lane).
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(crate) fn capture_for_test(&self) -> &L {
        &self.capture
    }

    /// Startup (invariant 1). A capture whose activation is refused comes
    /// back with the reason, and the host forgets the coverage it began.
    /// `lossy` marks a run whose watches can never be proven (a foreign PID
    /// namespace, ruling D1): coverage is unproven from the start.
    pub(crate) fn start<Pin, H>(
        mut capture: L,
        host: &mut H,
        windows: LaneWindows,
        lossy: Option<String>,
    ) -> std::result::Result<Self, (L, String)>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        host.begin_capture_coverage(capture.scope_coverage());
        // The activation extend carries the host's pending delta (pre-arm
        // proved offsets absorbed before passes), so the module is watched
        // before it is mapped instead of after the first full scan pass. An
        // empty host still activates empty, exactly as before.
        let mut delta = if host.has_pending_targets() {
            host.take_target_delta()
        } else {
            TargetDelta::default()
        };
        host.order_drain_targets(&mut delta.endpoints, capture.backend().backend());
        let receipt = capture.extend(
            delta,
            host.capture_targets(),
            windows.extend_for(capture.backend().backend()),
        );
        if let Some(reason) = receipt.refused.clone() {
            host.abandon_capture_coverage();
            return Err((capture, reason));
        }
        if !receipt.activated_roots || receipt.exec_coverage.is_none() {
            host.abandon_capture_coverage();
            return Err((
                capture,
                "the first extend did not activate the capture".into(),
            ));
        }
        host.note_extend_receipt(&receipt, ReceiptKind::Activation);
        host.note_native_lane();
        if let Some(reason) = lossy {
            let at_ns = receipt
                .exec_coverage
                .map_or(0, |coverage| coverage.start_ns());
            host.note_capture_custody(&ScopeCustody::PidUnproven { at_ns, reason });
        }
        let mut lane = Self {
            capture,
            windows,
            backlog: receipt.deferred,
            looked: false,
            pending_events: Vec::new(),
            passes: 0,
            attached: receipt.attached.len(),
            failed: receipt.failed.len(),
            refusal_reported: false,
            held: Vec::new(),
            held_info: Vec::new(),
            held_records: 0,
            tally: LifecycleTally::default(),
            lifecycle_high_water_bytes: None,
            loss_seen: false,
            rescanning: false,
            tick_targets: BTreeMap::new(),
            pending_tick_receipt: ExtendReceipt::default(),
            tick_fd_exhausted: false,
        };
        lane.cache_backlog_targets(host);
        Ok(lane)
    }

    /// The capture as the scan pass's native identity.
    pub(crate) fn identity<Pin>(&mut self) -> &mut dyn NativeIdentity<Pin>
    where
        L: CaptureLane<Pin>,
    {
        &mut self.capture
    }

    /// The pass's native half (invariant 2.3–2.5), after its scan and
    /// before its commit. Returns every native event since the last pass.
    /// Tick attach progress buffered since the last pass forwards first,
    /// as one ordered receipt, so the pass's own extend sees the drained
    /// backlog.
    pub(crate) fn after_pass<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.passes += 1;
        self.flush_tick_progress(host);
        self.extend_targets(host);
        self.stage_pass_evidence(host)
    }

    /// The pass's native half when a stop landed during its apply (F9):
    /// the already-applied owned drain still stages, but no NEW target
    /// extension starts after the stop. The host is already latched, so
    /// the staged evidence drains while successor mint refuses. Tick
    /// attach progress buffered before the stop still forwards (evidence
    /// of links already held, not new work).
    pub(crate) fn after_pass_stopped<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.passes += 1;
        self.flush_tick_progress(host);
        self.stage_pass_evidence(host)
    }

    /// Scoped admission needs the held lifecycle and witness transitions
    /// before its final sample; this phase takes no new target delta.
    /// Tick attach progress buffered during the collection forwards here,
    /// so the commit samples it.
    pub(crate) fn before_cgroup_commit<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.passes += 1;
        self.flush_tick_progress(host);
        self.stage_pass_evidence(host)
    }

    /// Only a published scoped transaction can supply this pass's delta.
    /// The caller publishes this receipt/evidence in a second normal commit.
    pub(crate) fn after_cgroup_commit<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        self.flush_tick_progress(host);
        self.extend_targets(host);
        self.stage_pass_evidence(host)
    }

    pub(super) fn extend_targets<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        // The ticks since the last look may have set the last hooks it owed.
        self.note_when_all_hooked(host);
        let mut delta = std::mem::take(&mut self.backlog);
        delta.append(host.take_target_delta());
        host.order_drain_targets(&mut delta.endpoints, self.capture.backend().backend());
        let owed = !delta.endpoints.is_empty() || !delta.info_revoked.is_empty();
        let receipt = self.capture.extend(
            delta,
            host.capture_targets(),
            self.windows.extend_for(self.capture.backend().backend()),
        );
        // Each pass re-probes descriptors once: a pass that exhausts them
        // latches the ticks until the next pass, a pass that does not
        // unlatches them.
        self.tick_fd_exhausted = receipt.fd_exhausted;
        host.note_extend_receipt(&receipt, ReceiptKind::Pass);
        self.attached += receipt.attached.len();
        self.failed += receipt.failed.len();
        self.note_refused_extend(host, &receipt, owed);
        self.backlog = receipt.deferred;
        self.looked = true;
        self.note_when_all_hooked(host);
        self.cache_backlog_targets(host);
    }

    /// The one place, for every scope, that tells when the watch began: a look
    /// was made and nothing it found still waits for its hooks.
    fn note_when_all_hooked<Pin, H>(&self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        if self.looked && self.backlog.endpoints.is_empty() {
            host.note_all_hooked(crate::attach::monotonic_ns());
        }
    }

    /// A refused extend means providers that are not attached. After the
    /// clean end of a PID target with nothing left to attach there is none:
    /// that process makes no more calls, and no other is watched.
    fn note_refused_extend<Pin, H>(&mut self, host: &mut H, receipt: &ExtendReceipt, owed: bool)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let Some(reason) = &receipt.refused else {
            return;
        };
        let ended = matches!(receipt.custody, Some(ScopeCustody::PidExited { .. }));
        if self.refusal_reported || (ended && !owed) {
            return;
        }
        self.refusal_reported = true;
        host.note_scope_gap(
            "native capture refused an extend".into(),
            format!(
                "{reason}; providers admitted from now on are not attached and their usage \
                 is not covered"
            ),
        );
    }

    /// Clones shared pins for backlog objects the cache lacks, so
    /// collection ticks extend host-free. Called when the backlog forms
    /// (startup, passes); ticks only shrink the backlog, never add new
    /// objects, so the cache stays a valid superset between passes.
    pub(super) fn cache_backlog_targets<Pin, H>(&mut self, host: &H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let sources = host.capture_targets();
        for endpoint in &self.backlog.endpoints {
            if self.tick_targets.contains_key(&endpoint.object) {
                continue;
            }
            let mappers = sources.mappers(endpoint.object);
            let Some(shared) = sources
                .target(endpoint.object)
                .map(RetainedInventoryTarget::share)
            else {
                continue;
            };
            self.tick_targets.insert(
                endpoint.object,
                CachedTickTarget {
                    target: shared,
                    mappers,
                },
            );
        }
    }

    /// Forwards tick attach progress buffered since the last pass as one
    /// ordered receipt: every field the ticks' extends reported, merged
    /// (attached/failed/known in tick order, counts summed, worst
    /// single-attach wall time folded across the ticks). Deferred stays
    /// in `backlog` and is reported by the pass receipt if still
    /// deferred, so ticks never flood gaps. Ticks that report nothing
    /// forwardable (no attaches, fails, known, refusal or INFO counts)
    /// forward nothing; the pass receipt carries custody anyway, and
    /// descriptor exhaustion re-probes on the next pass.
    pub(super) fn flush_tick_progress<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let receipt = std::mem::take(&mut self.pending_tick_receipt);
        if !tick_receipt_forwards(&receipt) {
            return;
        }
        // Pass kind: the flush never carries deferred endpoints, so the
        // kind is moot for deferral accounting (no deferral rows, span
        // or peak; failure rows still stage).
        host.note_extend_receipt(&receipt, ReceiptKind::Pass);
        self.attached += receipt.attached.len();
        self.failed += receipt.failed.len();
        self.note_refused_extend(host, &receipt, !self.backlog.endpoints.is_empty());
    }

    /// Notes the lane backlog still deferred when the stop lands, for
    /// the coordinator's paced fold. Fires only on the terminal stops
    /// (never mid-run, where the next pass extends the backlog); the
    /// take makes repeated calls no-ops. The drain folds only what no
    /// receipt covered, so already-folded endpoints gain no second row.
    /// Both drivers finish the drain before `end_capture_coverage` so
    /// the stop summary splits the folded ids. Never touches the host
    /// delta: no target delta is taken after the stop (F9).
    pub(super) fn note_stop_backlog<Pin, H>(&mut self, host: &mut H)
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        if self.backlog.endpoints.is_empty() {
            return;
        }
        let backlog = std::mem::take(&mut self.backlog);
        host.note_stop_backlog(backlog);
    }

    /// Extends the backlog prefix within one tick window against `targets`,
    /// merging the whole receipt into the buffer for the next pass to
    /// forward. Skips when the backlog is empty or an extend already
    /// refused (no progress possible). The backlog is the receipt's
    /// deferred (the prefix tail, in drain order) plus the untouched suffix.
    /// `targets` must not borrow this lane (host targets); cached ticks
    /// use [`Self::tick_extend_cached`].
    pub(super) fn tick_extend_backlog<Pin>(&mut self, targets: &dyn CaptureTargets)
    where
        L: CaptureLane<Pin>,
    {
        Self::tick_extend_inner(
            &mut self.capture,
            &mut self.backlog,
            &mut self.pending_tick_receipt,
            &mut self.tick_fd_exhausted,
            &self.windows,
            self.refusal_reported,
            targets,
        );
    }

    /// The collection ticks' host-free extend: the backlog prefix against
    /// shared pins cloned at the last pass. No host method runs.
    pub(super) fn tick_extend_cached<Pin>(&mut self)
    where
        L: CaptureLane<Pin>,
    {
        let cached = TickTargets {
            cached: &self.tick_targets,
        };
        // Disjoint field borrows: the targets borrow `tick_targets`
        // shared while the extend mutates the capture and buffers.
        let (capture, backlog, pending, fd_exhausted_latch, windows, refusal_reported) = (
            &mut self.capture,
            &mut self.backlog,
            &mut self.pending_tick_receipt,
            &mut self.tick_fd_exhausted,
            &self.windows,
            self.refusal_reported,
        );
        Self::tick_extend_inner(
            capture,
            backlog,
            pending,
            fd_exhausted_latch,
            windows,
            refusal_reported,
            &cached,
        );
    }

    /// One tick extend against `targets`, shared by host and cached ticks.
    pub(super) fn tick_extend_inner<Pin, C>(
        capture: &mut C,
        backlog: &mut TargetDelta,
        pending: &mut ExtendReceipt,
        fd_exhausted_latch: &mut bool,
        windows: &LaneWindows,
        refusal_reported: bool,
        targets: &dyn CaptureTargets,
    ) where
        C: CaptureLane<Pin>,
    {
        if backlog.endpoints.is_empty()
            || refusal_reported
            || pending.refused.is_some()
            || *fd_exhausted_latch
        {
            return;
        }
        let backend = capture.backend().backend();
        let window = windows.extend_for_tick(backend);
        // The entry bound caps the prefix; the wall binds inside extend.
        let max_entries = match backend {
            AttachBackend::Multi => windows.multi_tick_extend_entries,
            AttachBackend::Singles => windows.tick_extend_entries,
        };
        let take = backlog.endpoints.len().min(max_entries);
        if take == 0 {
            return;
        }
        let mut endpoints = Vec::with_capacity(take);
        let mut objects = Vec::new();
        for endpoint in backlog.endpoints.iter().take(take) {
            endpoints.push(*endpoint);
            if !objects.contains(&endpoint.object) {
                objects.push(endpoint.object);
            }
        }
        let prefix = TargetDelta {
            endpoints,
            objects,
            info_revoked: Vec::new(),
        };
        let receipt = capture.extend(prefix, targets, window);
        if receipt.fd_exhausted {
            *fd_exhausted_latch = true;
        }
        merge_tick_receipt(pending, receipt, backlog, take);
    }

    pub(super) fn stage_pass_evidence<Pin, H>(&mut self, host: &mut H) -> Vec<CallerEvent>
    where
        L: CaptureLane<Pin>,
        H: LaneHost<Pin> + ?Sized,
    {
        let mut events = std::mem::take(&mut self.pending_events);
        // What the collection ticks drained stages here, where the ring's
        // own records of that window always staged: after the scan applied
        // and the extend receipt, before any later quantum and the read.
        // The ticks' held INFO batches stage after the witnesses below.
        let (held_events, held_info) = self.stage_held(host);
        events.extend(held_events);
        events.extend(self.service(host, self.windows.pass_quanta));
        let batch = self.read();
        events.extend(
            host.stage_native(
                NativeBatch::Witness(Box::new(batch)),
                &mut self.capture,
                now_ns(),
            )
            .events,
        );
        // D1: the ticks' held INFO batches, in drain order, then one
        // fresh quantum. Cold traffic needs no mid-run multi-quantum
        // loop; the terminal cut reports the observed backlog.
        for info in held_info {
            events.extend(
                host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                    .events,
            );
        }
        // Keymeta Task 7 (spec §17.4): one INFO quantum per pass,
        // staged after the witnesses whose bindings the join
        // resolves against, so same-pass images already bind.
        let info = self.drain_info();
        events.extend(
            host.stage_native(NativeBatch::Info(info), &mut self.capture, now_ns())
                .events,
        );
        events
    }
}
