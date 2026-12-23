//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

/// The facade operations the lane drives: the real capture in production,
/// a scripted lane in the call-order tests. Every method is the facade's
/// own; `begin_stop` and `poll_retirement` hide the typestate moves.
pub(crate) trait CaptureLane<Pin>: NativeIdentity<Pin> {
    fn domain(&self) -> NativeDomainId;

    /// The lane's native image-acquisition handle while its capture
    /// is active: the pass loop threads it into commit polls and
    /// ticks for the duration of each call only (the capture is
    /// serviced between calls; nothing is retained). Lanes without
    /// an active capture answer `None` (handle-less commits).
    fn image_acquisition(&mut self) -> Option<&mut dyn ImageAcquisition> {
        None
    }
    /// One serialized identity-only observation through the retained capture
    /// owner. This grants no Detailed or semantic admission authority; its
    /// one admission-adjacent consumer is the specifically approved
    /// inventory-owner guard, which checks an independently supplied
    /// expected binding through a fresh observation.
    fn observe_caller_image(
        &mut self,
        _original: &std::sync::Arc<PidPin>,
        _window: ReadWindow,
    ) -> Result<crate::attach::capture::CallerImageObservation> {
        Err(anyhow!("caller image observation unavailable"))
    }
    /// One pre-view baseline acquisition through the retained capture
    /// owner, for the DR37 promotion scheduler. The default refuses:
    /// lanes without the inventory baseline program cannot qualify
    /// views. Object-safe: the reserve callback crosses as `&mut dyn`.
    fn query_promotion_baselines(
        &mut self,
        _capture: crate::inventory_promotion::CaptureId,
        _presentation: std::sync::Arc<crate::inventory_present::Presentation>,
        _targets: &[crate::attach::selected_detailed::baseline::BaselineTarget],
        _window: ReadWindow,
        _reserve: &mut dyn FnMut(
            usize,
        ) -> std::result::Result<
            crate::semantics_edge::resources::ResourceLease,
            crate::semantics_edge::resources::SemanticResourceRefusal,
        >,
    ) -> Result<crate::attach::selected_detailed::baseline::PromotionBaselineBatch> {
        Err(anyhow!("promotion baselines unavailable"))
    }
    /// The attach backend and how it was chosen.
    fn backend(&self) -> LaneBackend {
        LaneBackend::singles()
    }
    /// The kernel links the capture holds now (roots included), when the
    /// lane can count them; else the stop budgets one per endpoint.
    fn live_links(&self) -> Option<usize> {
        None
    }
    fn scope_coverage(&self) -> CaptureScopeCoverage;
    fn extend(
        &mut self,
        delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt;
    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch;
    /// Keymeta Task 7 (spec §17.4): one INFO quantum. The default
    /// drains nothing (lanes without the info pair); the inventory
    /// lane serves its INFO ring.
    fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        let _ = window;
        InfoBatch::empty(self.domain())
    }
    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch;
    /// Starts owned retirement; a second call does nothing.
    fn begin_stop(&mut self);
    /// True once every link had its close attempt (the retired capture is
    /// then held); false while it is still running at `deadline`.
    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool>;
    /// What retirement closed, once it completed.
    fn cleanup(&self) -> Option<CleanupSummary>;
    /// True once every link had its close attempt, even while INFO
    /// teardown still blocks the ownership transfer. Lanes without
    /// the detach/scrub split answer false until they complete.
    fn detach_completed(&self) -> bool {
        false
    }
    /// Keymeta Task 7 (spec §17.4): the INFO stash teardown outcome
    /// for the operator. The default proves nothing pending (lanes
    /// without the info pair); the inventory lane reports its scrub
    /// phase's live status.
    fn info_teardown(&self) -> InfoTeardown {
        InfoTeardown::Proven
    }
}

/// The coordinator calls the lane makes (the C3/C4 staging API). A test
/// host records them around a real coordinator.
pub(crate) trait LaneHost<Pin> {
    fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage);
    /// Forget a capture coverage that never activated (the auto fallback).
    fn abandon_capture_coverage(&mut self);
    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind);
    /// Terminal accounting for the lane backlog still deferred when the
    /// stop lands. The coordinator stashes it for the paced fold below.
    /// Default: ignore (hosts without a fold).
    fn note_stop_backlog(&mut self, _backlog: TargetDelta) {}
    /// Folds up to one stop-backlog credit into the deferral folds.
    /// True while ids remain: the cooperative stop resumes on its next
    /// step, the blocking stop loops. Default: nothing pending.
    fn drain_stop_backlog(&mut self) -> bool {
        false
    }
    /// The lane's initial attach completed: stamp the tick cutover new
    /// callers are measured against. Default: ignore (test hosts set
    /// the cutover explicitly when they need it).
    fn note_attach_ticks(&mut self) {}
    fn note_capture_custody(&mut self, custody: &ScopeCustody);
    fn take_target_delta(&mut self) -> TargetDelta;
    /// Whether the host holds a pending target delta (pre-arm proved
    /// offsets absorbed before passes): `NativeLane::start` sends it with
    /// the activation extend instead of after the first pass. Defaults to
    /// no pending work (empty activation, as before).
    fn has_pending_targets(&self) -> bool {
        false
    }
    /// Order one extend window's endpoints before the lane sends them:
    /// the deferred backlog plus the fresh delta, merged. The lane passes
    /// its attach backend so the order can differ per backend. Defaults to
    /// the merged (ID) order; the coordinator sorts small modules first
    /// on Multi (most-mapped among them, then most-mapped large modules)
    /// and smallest-module-first on Singles, so the providers small token
    /// callers use attach before a cut-short run ends.
    fn order_drain_targets(&self, _endpoints: &mut [AttachEndpoint], _backend: AttachBackend) {}
    fn capture_targets(&self) -> &dyn CaptureTargets;
    fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> NativeReceipt;
    /// Whether the last calls of an ended process wait for the kernel's
    /// records, so that the stop reads those once more before the counting
    /// ends. Default: nothing waits.
    fn last_calls_wait(&self) -> bool {
        false
    }
    fn end_capture_coverage(&mut self, at_ns: u64);
    /// The native lane runs: an edge no coverage note reached reads
    /// `not_attached`, never `scan_only`.
    fn note_native_lane(&mut self);
    fn note_scope_gap(&mut self, subject: String, reason: String);
    /// The lane's terminal count refresh never completed: demote the
    /// retained counts to lower bounds (P1-5 terminal-first).
    fn note_refresh_loss(&mut self, reason: String);
    /// The pass loop ended: gate the host before the (possibly slow)
    /// retirement runs. The gate refuses every NEW scan, attach,
    /// successor/name admission and retry; it never blocks the drain —
    /// the stop's terminal `stage_native` quanta (witness counts,
    /// lifecycle evidence including leader-exit link loss, and staged
    /// semantic batches) still absorb and publish through the final
    /// commit. The classic loop calls this exactly once per run: in-loop
    /// when a PID/System stop latches before new apply/commit work,
    /// otherwise right after the driver's own prompt gate.
    fn stop_coordinator(&mut self) {}
    /// A collection the stop discarded before apply (the sync trailing
    /// mid-pass stop, the retained P2/C1 disposals): account the dropped
    /// catalog's unadmitted provider newcomers, so a newcomer dropped
    /// while the capture stops leaves a named gap instead of vanishing
    /// silently. Read-only over admission; records at most one scope gap,
    /// only for provider newcomers. Default: ignore.
    fn note_discarded_collection(&mut self, _collected: &CollectedPass) {}
    /// Enter the terminal gap phase (state only, no terminal I/O): gaps
    /// staged from now on carry the terminal flag and may use the
    /// stop-time headroom. The retained cooperative stop calls this
    /// before its lane can stage the INFO cut and Finish, matching the
    /// classic stop's `on_stop_requested` order. Default: ignore.
    fn enter_terminal_phase(&mut self) {}
    /// A commit ahead of the final dispatcher failed: record that the
    /// dispatcher must commit again. Default: ignore (test hosts).
    fn owe_tail_commit(&mut self) {}
}

impl<S: ProcessSource> LaneHost<S::Pin> for InventoryCoordinator<S> {
    fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
        InventoryCoordinator::begin_capture_coverage(self, scope);
    }

    fn abandon_capture_coverage(&mut self) {
        InventoryCoordinator::abandon_capture_coverage(self);
    }

    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        InventoryCoordinator::note_extend_receipt(self, receipt, kind);
    }

    fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        InventoryCoordinator::note_stop_backlog(self, backlog);
    }

    fn drain_stop_backlog(&mut self) -> bool {
        InventoryCoordinator::drain_stop_backlog(self)
    }

    fn note_attach_ticks(&mut self) {
        InventoryCoordinator::note_attach_ticks(self);
    }

    fn note_capture_custody(&mut self, custody: &ScopeCustody) {
        InventoryCoordinator::note_capture_custody(self, custody);
    }

    fn take_target_delta(&mut self) -> TargetDelta {
        InventoryCoordinator::take_target_delta(self)
    }

    fn order_drain_targets(&self, endpoints: &mut [AttachEndpoint], backend: AttachBackend) {
        self.attach_set().sort_drain_order(endpoints, backend);
    }

    fn has_pending_targets(&self) -> bool {
        InventoryCoordinator::has_pending_targets(self)
    }

    fn capture_targets(&self) -> &dyn CaptureTargets {
        self.attach_set()
    }

    fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<S::Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        InventoryCoordinator::stage_native(self, batch, identity, now_ns)
    }

    fn last_calls_wait(&self) -> bool {
        InventoryCoordinator::last_calls_wait(self)
    }

    fn end_capture_coverage(&mut self, at_ns: u64) {
        InventoryCoordinator::end_capture_coverage(self, at_ns);
    }

    fn note_native_lane(&mut self) {
        self.set_uncovered_reason(UnknownReason::NotAttached);
    }

    fn owe_tail_commit(&mut self) {
        InventoryCoordinator::owe_tail_commit(self);
    }

    fn note_scope_gap(&mut self, subject: String, reason: String) {
        InventoryCoordinator::note_scope_gap(self, subject, reason);
    }

    fn note_refresh_loss(&mut self, reason: String) {
        InventoryCoordinator::note_refresh_loss(self, reason);
    }

    fn stop_coordinator(&mut self) {
        InventoryCoordinator::stop(self);
    }

    fn note_discarded_collection(&mut self, collected: &CollectedPass) {
        InventoryCoordinator::note_discarded_collection(self, collected);
    }

    fn enter_terminal_phase(&mut self) {
        InventoryCoordinator::enter_terminal_phase(self);
    }
}
