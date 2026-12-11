//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

/// Release pass-transient heap pages back to the kernel after a classic
/// inventory pass or a profile frame publishes. A `--system` pass pins
/// hundreds of module files and buffers the match; glibc otherwise
/// retains the freed peak (about 200 MiB here) for the rest of the run,
/// leaving the soak's 256 MiB bound no margin under load. A hint only:
/// it never frees live state. It costs ~0.4 ms per pass or frame once
/// steady (first call ~45 ms on a 210 MiB fragmented heap;
/// v060-manifest-soak-bounds round 2) — far under the ~2-4 s pass period
/// and the 1 s default profile frame; on the profile path itself the trim
/// measures p50 ~0.2 ms steady (first frame ~5 ms; 27 frames, debug
/// observer, v070-soak-leak round 2), 0.02% of a 1 s frame. At
/// `--drain-interval-ms` below ~100 ms each trim finds proportionally
/// less (p50 ~0.15 ms over 1576 frames at a 5 ms drain) and stays a small
/// fraction of the frame's own pin/snapshot/render work.
///
/// glibc only: musl provides no `malloc_trim` at all (absent from musl
/// 1.2.5 and from rustc's self-contained musl libc, so an unconditional
/// call would not link the static release observer), and the call is
/// compiled out on non-glibc targets. The static musl release observer
/// therefore keeps its allocator's default retention; three Fedora
/// 1800 s release soaks hold RSS flat at ~80 MB peak (round 2),
/// bounded without the trim.
pub(crate) fn reclaim_pass_heap() {
    #[cfg(test)]
    RECLAIM_PASS_HEAP_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    trim_pass_heap();
}

/// The trim half of [`reclaim_pass_heap`], for sites that are not a
/// pass publication boundary (no test counter).
pub(crate) fn trim_pass_heap() {
    // SAFETY: malloc_trim takes a pad length and releases free top pages;
    // it is thread-safe, takes no pointers, and cannot free live state.
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// One owned pass transient awaiting its drop on the reclaim worker.
pub(super) type ReclaimItem = Box<dyn Send>;

/// Handoffs the reclaim worker may queue behind the one it is
/// dropping. A pass hands at most two transients (the catalog and the
/// lowering), and a healthy drop finishes in milliseconds, so a full
/// queue means the worker is stuck (a close blocked on a wedged FUSE
/// daemon): the next value stays in custody instead of waiting.
pub(super) const RECLAIM_QUEUE_DEPTH: usize = 2;

/// Typed counts of the pass-heap reclaim (D3). `worker_busy` counts
/// the services that found the worker busy (monotonic, saturating);
/// `held` is the custody waiting now for the next pass's handoff;
/// `handed` counts values the worker took; `unavailable` counts the
/// services that retained custody because no worker was running
/// (spawn failed); the next pass retries the spawn. No value is
/// ever dropped on the calling thread.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReclaimCounts {
    pub(crate) worker_busy: u64,
    pub(crate) held: usize,
    pub(crate) handed: u64,
    pub(crate) unavailable: u64,
}

pub(super) enum ReclaimWorker {
    NotStarted,
    Running(std::sync::mpsc::SyncSender<ReclaimItem>),
}

/// Pass-heap reclaim off the main loop (D3): one long-lived worker
/// thread, fed through a bounded channel, drops pass transients that
/// were allocated on the collector thread, so freeing them never
/// leaves their pages on the main thread's heap. The caller never
/// waits for the worker: a full queue keeps the value in this
/// custody, counts `worker_busy`, and the next pass hands it again,
/// so the main loop keeps servicing the rings even when a close in
/// the drop blocks (a pinned module fd on a stopped FUSE daemon).
/// The worker is long-lived, so unlike the old per-pass worker it
/// keeps its tcache across passes, and the pass trim
/// ([`trim_pass_heap`]) stays at the publication seam where it can
/// run before the worker has finished dropping: freed pages then
/// come back one pass late. This only affects glibc builds; the
/// static musl release compiles the trim out.
pub(crate) struct PassReclaim {
    pub(super) worker: ReclaimWorker,
    // Behind a mutex only so the owner stays `Sync` (the values are
    // `Send` alone); every access is `get_mut`, never a lock wait.
    pub(super) custody: std::sync::Mutex<std::collections::VecDeque<ReclaimItem>>,
    pub(super) counts: ReclaimCounts,
    /// Handed values the worker finished dropping (FD-census tests
    /// wait for this to catch up with `handed`; production never
    /// waits).
    pub(super) completed: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Fault injection (tests only): the next N worker-spawn
    /// attempts fail, so twins can prove the no-worker path
    /// retains custody instead of dropping inline.
    #[cfg(test)]
    pub(super) spawn_failures_remaining: u32,
}

impl Default for PassReclaim {
    fn default() -> Self {
        Self::new()
    }
}

impl PassReclaim {
    pub(crate) fn new() -> Self {
        Self {
            worker: ReclaimWorker::NotStarted,
            custody: std::sync::Mutex::new(std::collections::VecDeque::new()),
            counts: ReclaimCounts::default(),
            completed: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            spawn_failures_remaining: 0,
        }
    }

    /// Tests only: fail the next `n` worker-spawn attempts.
    #[cfg(test)]
    pub(super) fn fail_next_spawns(&mut self, n: u32) {
        self.spawn_failures_remaining = self.spawn_failures_remaining.saturating_add(n);
    }

    /// Tests only: pose a stalled reclaim (one held value, no running
    /// worker) so twins can prove the terminal stall disclosure
    /// exactly. Deterministic: the injected spawn failure keeps the
    /// worker unstarted, so no thread starts and no custody drains.
    #[cfg(test)]
    pub(crate) fn pose_stall_for_test(&mut self) {
        self.fail_next_spawns(1);
        self.hand_off(0u8);
    }

    /// Tests only: consume one injected spawn failure.
    pub(super) fn injected_spawn_failure(&mut self) -> bool {
        #[cfg(test)]
        if self.spawn_failures_remaining > 0 {
            self.spawn_failures_remaining -= 1;
            return true;
        }
        false
    }

    /// Hand `value` to the reclaim worker without waiting. Earlier
    /// custody goes first; a busy worker, or no running worker at
    /// all, keeps the rest here for the next pass.
    pub(crate) fn hand_off<T: Send + 'static>(&mut self, value: T) {
        self.custody_mut().push_back(Box::new(value));
        self.service();
    }

    pub(super) fn custody_mut(&mut self) -> &mut std::collections::VecDeque<ReclaimItem> {
        self.custody
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Retry the custody: one non-blocking handoff attempt per held
    /// value, in order, stopping at the first refusal (counted
    /// once). When no worker is running, the values stay in
    /// custody: dropping them here could close file descriptors on
    /// the calling thread.
    pub(crate) fn service(&mut self) {
        let mut pending = std::mem::take(self.custody_mut());
        while let Some(item) = pending.pop_front() {
            let Some(sender) = self.sender() else {
                // No worker is running (spawn failed): retain the
                // value and the rest, count the stall once, and let
                // the next pass retry the spawn. Nothing drops here:
                // these values can close file descriptors, and a
                // blocked close must not stop the calling thread.
                pending.push_front(item);
                self.counts.unavailable = self.counts.unavailable.saturating_add(1);
                break;
            };
            match sender.try_send(item) {
                Ok(()) => self.counts.handed = self.counts.handed.saturating_add(1),
                Err(std::sync::mpsc::TrySendError::Full(item)) => {
                    pending.push_front(item);
                    self.counts.worker_busy = self.counts.worker_busy.saturating_add(1);
                    break;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(item)) => {
                    // Defensive; unreachable while the sender is owned
                    // here (the worker survives panicking drops). If
                    // it ever fires, retain the value and respawn on
                    // the next service instead of dropping inline.
                    self.worker = ReclaimWorker::NotStarted;
                    pending.push_front(item);
                    break;
                }
            }
        }
        self.counts.held = pending.len();
        *self.custody_mut() = pending;
    }

    /// Typed reclaim counts: the terminal stall disclosure reads
    /// them in production, and the twins assert the busy path through
    /// them.
    pub(crate) fn counts(&self) -> ReclaimCounts {
        self.counts
    }

    /// Test quiescence for FD-census tests: the worker drops
    /// handed values asynchronously, so a census right after a pass
    /// races it. Drive the custody and wait until every handed value
    /// has dropped. False on timeout (a stuck worker). Production
    /// never waits.
    #[cfg(test)]
    pub(crate) fn wait_reclaim_idle(&mut self, timeout: std::time::Duration) -> bool {
        let end = std::time::Instant::now() + timeout;
        loop {
            if self.counts.held > 0 {
                self.service();
            }
            if self.counts.held == 0
                && self.completed.load(std::sync::atomic::Ordering::SeqCst) == self.counts.handed
            {
                return true;
            }
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    pub(super) fn sender(&mut self) -> Option<&std::sync::mpsc::SyncSender<ReclaimItem>> {
        if matches!(self.worker, ReclaimWorker::NotStarted) && !self.injected_spawn_failure() {
            let (sender, receiver) =
                std::sync::mpsc::sync_channel::<ReclaimItem>(RECLAIM_QUEUE_DEPTH);
            let completed = std::sync::Arc::clone(&self.completed);
            self.worker = match std::thread::Builder::new()
                .name("p11scope-reclaim".into())
                .spawn(move || reclaim_worker(&receiver, &completed))
            {
                // Detached: the handle is never joined. The worker
                // exits once every sender is gone and its queue is
                // empty.
                Ok(_detached) => ReclaimWorker::Running(sender),
                // No latch: the worker stays NotStarted, so the next
                // service retries the spawn.
                Err(_) => ReclaimWorker::NotStarted,
            };
        }
        match &self.worker {
            ReclaimWorker::Running(sender) => Some(sender),
            ReclaimWorker::NotStarted => None,
        }
    }
}

impl Drop for PassReclaim {
    fn drop(&mut self) {
        self.service();
        if self.custody_mut().is_empty() {
            return;
        }
        // The worker is still busy at teardown: the remainder never
        // drops here (that is the close the worker is stuck behind).
        // A detached one-shot thread takes it; failing that, the
        // process keeps it until exit.
        let rest = std::mem::take(self.custody_mut());
        let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(rest)));
        let worker_slot = std::sync::Arc::clone(&slot);
        let spawned = std::thread::Builder::new()
            .name("p11scope-reclaim-exit".into())
            .spawn(move || {
                if let Ok(mut guard) = worker_slot.lock() {
                    drop(guard.take());
                }
            });
        if spawned.is_err()
            && let Ok(mut guard) = slot.lock()
            && let Some(rest) = guard.take()
        {
            ExitRetention::hold(rest);
        }
    }
}

/// The reclaim worker's loop: one drop per received value. A panicking
/// drop is reported and the loop continues, so the worker outlives it.
/// Every attempt counts as completed once the value is gone.
pub(super) fn reclaim_worker(
    receiver: &std::sync::mpsc::Receiver<ReclaimItem>,
    completed: &std::sync::atomic::AtomicU64,
) {
    while let Ok(item) = receiver.recv() {
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(item)));
        if dropped.is_err() {
            let _ = crate::sink::try_stderr_line(
                "p11scope: pass-heap reclaim drop panicked; the worker continues",
            );
        }
        completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl PassDriver<PidPin> for ClassicDriver<'_> {
    type Host = InventoryCoordinator<OsProcessSource>;

    fn host(&mut self) -> &mut Self::Host {
        self.coordinator
    }

    /// Whether a publication is still owed: a begun-but-unpublished
    /// Joint commit, or a Joint finish mid-poll, beside a live lane.
    /// A held lane owes nothing further. A cgroup run also owes while
    /// the coordinator holds a pending publication: a tick-begun Joint
    /// preparation pends there with no driver flag, and the next cgroup
    /// collection must defer past it (its apply refuses while the
    /// previous publication retains the cgroup continuation). The legacy
    /// path keeps its proceed-and-resume shape past such
    /// coordinator-only pending.
    fn publication_pending(&self) -> bool {
        self.semantic.is_some()
            && (self.joint_commit_pending
                || matches!(self.joint_finish, JointFinishDriver::Polling)
                || (self.cgroup.is_some() && self.coordinator.publication_pending()))
    }

    /// The suspension gate (§6.2): latch only, never terminal I/O.
    fn on_publication_suspended(&mut self) {
        self.suspended = true;
    }

    /// Spend one retained hook on a blocked publication (§6.1): a
    /// Joint lane steps its §8.3 driver once, then the block holds
    /// while anything stays pending. Blocks the loop's table owns —
    /// collected, scoped completion, native — resolve with no step;
    /// the N1 wait lives in the table, not here.
    fn dispose_retained<L>(
        &mut self,
        block: RetainedBlock,
        _run: &mut RetainedClassicRun<L>,
        _budget: &mut RetainedWorkBudget,
    ) -> Result<BlockDisposition> {
        if !matches!(block, RetainedBlock::Publication) {
            return Ok(BlockDisposition::Resolved);
        }
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // No seated Joint lane resumes it: a standing publication
            // goes to the one terminal owner before the block resolves.
            self.own_terminal_joint_publications(TerminalPath::RetainedDispose);
            return Ok(BlockDisposition::Resolved);
        }
        self.step_retained_joint_finish();
        if self.publication_pending() {
            Ok(BlockDisposition::Pending)
        } else {
            Ok(BlockDisposition::Resolved)
        }
    }

    fn collector(&mut self) -> crate::inventory_capture::CollectJob {
        use crate::scope::inventory_cgroup::CollectionProgress;
        if let Some(cgroup) = &mut self.cgroup {
            // Owner rule 2026-11-09: pass 0 completes like a sync
            // collection while it progresses, even past the run deadline,
            // so a short timed run still publishes what it saw. The forked
            // worker control carries no deadline — but the outer wait still
            // applies the stall rule, so a pass-0 worker that stops
            // progressing past the deadline abandons with the named gap
            // instead of hanging the run. The run control keeps the deadline
            // and still gates later passes; operator stops still reach this
            // same worker control through the shared source and the loop's
            // direct latch.
            let forked = self.coordinator.passes() == 0;
            let control = if forked {
                cgroup.control.without_deadline()
            } else {
                cgroup.control.clone()
            };
            let progress = CollectionProgress::new();
            let task = cgroup
                .continuation
                .take()
                .ok_or(CgroupJobFailure::Preparation)
                .and_then(|state| {
                    self.coordinator
                        .cgroup_collector_observed(
                            state,
                            cgroup.limits.clone(),
                            control.clone(),
                            self.max_scan_pids,
                            cgroup.observer.clone(),
                            progress.clone(),
                        )
                        .map(|job| {
                            if !forked {
                                return Box::new(job) as crate::inventory_capture::CgroupCollectJob;
                            }
                            // Pass 0 freezes its outcome where the worker
                            // returns, before anything wrapping the job
                            // runs: a stop that lands later (operator or
                            // tick) ends the run, never this returned
                            // collection (controller ruling 2026-11-10 05:05).
                            let returned = control.clone();
                            Box::new(move || {
                                let collection = job();
                                collection.freeze_worker_return();
                                returned.mark_worker_returned();
                                collection
                            })
                                as crate::inventory_capture::CgroupCollectJob
                        })
                        .map_err(|_| CgroupJobFailure::Preparation)
                });
            return CollectJob::Cgroup {
                control,
                task,
                progress,
            };
        }
        match self.inventory_scope {
            Some(scope) => {
                let progress = CollectionProgress::new();
                let job = match (&scope, self.identity.clone()) {
                    // D3d: `--system` collections share the capture-owned
                    // identity state; `--pid` stays on the plain path.
                    (InventoryScope::System, Some(shared)) => {
                        Box::new(self.coordinator.collector_with_identity(
                            scope,
                            self.max_scan_pids,
                            shared,
                            self.semantic.as_ref().is_some_and(|lane| lane.is_live()),
                            progress.clone(),
                        )) as crate::inventory_capture::LegacyCollectJob
                    }
                    _ => Box::new(self.coordinator.collector(
                        scope,
                        self.max_scan_pids,
                        progress.clone(),
                    )) as crate::inventory_capture::LegacyCollectJob,
                };
                CollectJob::Legacy { job, progress }
            }
            None => CollectJob::Cgroup {
                control: crate::scope::inventory_cgroup::CollectionControl::new(self.deadline),
                task: Err(CgroupJobFailure::Preparation),
                progress: CollectionProgress::new(),
            },
        }
    }

    fn collection_control(&self) -> Option<crate::scope::inventory_cgroup::CollectionControl> {
        self.cgroup.as_ref().map(|cgroup| cgroup.control.clone())
    }

    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<PidPin>,
        now_ns: u64,
    ) -> Result<PassReport> {
        let collected = match collected {
            CollectedPass::Cgroup(Ok(collection)) => {
                return self
                    .coordinator
                    .apply_cgroup_collection(*collection, now_ns);
            }
            CollectedPass::Cgroup(Err(failure)) => {
                self.coordinator
                    .note_scope_gap("cgroup collection failed".into(), failure.reason().into());
                anyhow::bail!("{}", failure.reason());
            }
            CollectedPass::Legacy(catalog) => catalog.map(|catalog| *catalog),
        };
        let scope = match self.scope {
            InventoryRunScope::Pid(pid) => InspectScope::Pid(pid),
            InventoryRunScope::System => InspectScope::System,
            InventoryRunScope::Cgroup => {
                anyhow::bail!("cgroup requires a scoped collection result")
            }
        };
        let (report, warning) = apply_one_pass(
            self.coordinator,
            collected,
            scope,
            &mut self.guard,
            self.deadline,
            identity,
            now_ns,
        )?;
        if let Some(warning) = warning {
            self.warn(&warning);
        }
        self.attempt_deferred_scan_seal(Scope::from(scope));
        if let Some(lane) = self.semantic.as_mut() {
            bind_semantic_callers(self.coordinator, lane);
        }
        Ok(report)
    }

    fn commit(&mut self, engine_changed: bool) -> Result<()> {
        self.commit_with_acquisition(engine_changed, None)
    }

    /// T18 (§9 item 3): a Joint lane publishes through its machine
    /// (begin once per publication, then poll); a legacy lane keeps
    /// today's sync commit plus Published. The loop's acquisition
    /// handle forwards to whichever step prepares the physical
    /// publication (the Joint machine's prepare, or the sync commit).
    fn poll_commit(&mut self, engine_changed: bool) -> Result<PassCommitProgress> {
        self.poll_commit_with_acquisition(engine_changed, None)
    }

    fn poll_commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        // Stop already gated this lane and transferred its publication to
        // Finish. Keep that original terminal owner: a running poll rejects
        // the gated Session before Finish can publish or detach can join.
        if matches!(
            self.joint_finish,
            JointFinishDriver::Polling | JointFinishDriver::Published
        ) && self.semantic.as_ref().is_some_and(Self::is_joint_lane)
        {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.escalate_joint_finish("second stop during joint finish");
            } else {
                let outcome = self.step_final_joint_finish_once();
                if matches!(outcome, JointStepOutcome::WoundDown) {
                    self.complete_final_joint_lane();
                }
            }
            // Published can still own a pending detach even though
            // publication_pending() is false. Only the joined handoff or
            // explicit abandonment admits the ordinary final commit below.
            if self.semantic.is_some() {
                return Ok(PassCommitProgress::Pending);
            }
        }
        if self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.has_joint_machine())
        {
            return self.poll_joint_commit_path(engine_changed, acquisition);
        }
        if let Err(error) =
            self.commit_with_acquisition(engine_changed, reborrow_acquisition(&mut acquisition))
        {
            // Terminal-commit wedge (soak shape): the lane is already
            // held but the coordinator still holds its unfinished
            // Joint publication, so the plain commit refuses. Name the
            // semantic cause — never the internal message. A live
            // lane keeps the raw failure: it is not stopped.
            if self.semantic.is_none()
                && Self::commit_hit_unfinished_joint_publication(&error, &*self.coordinator)
            {
                self.warn(
                    "p11scope: the semantic lane is held but its unfinished joint publication still blocks the broad commit; the run cannot continue past it",
                );
                return Err(anyhow::anyhow!(
                    "semantic lane held; the unfinished joint publication still blocks the broad commit and this run cannot continue past it"
                ));
            }
            return Err(error);
        }
        Ok(PassCommitProgress::Published)
    }

    fn snapshot_resume_pending(&mut self) -> bool {
        // Snapshots only: a duration run past its deadline still ends.
        // A stop anywhere above already broke the loop; the control
        // check keeps this predicate from reviving one.
        if self.deadline.is_some() || self.stop_requested {
            return false;
        }
        let passes = self.coordinator.passes();
        let Some(cgroup) = &mut self.cgroup else {
            return false;
        };
        if cgroup.control.check().is_err() {
            return false;
        }
        // Only a work stop resumes: unfinished, advancing decode
        // progress continues the scan, and a converged scan with no
        // budget left to bind gets one settle pass. Every other
        // outcome keeps its single snapshot. The settle grant is
        // recorded here, where it is issued, so a later convergence
        // after churn cannot settle again.
        let work_stop = cgroup.last_outcome
            == Some(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Incomplete(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionGap::Membership(
                        crate::scope::inventory_cgroup::CgroupIncomplete::WorkLimit,
                    ),
                ),
            );
        if !work_stop {
            return false;
        }
        if cgroup.resume.advancing() {
            return true;
        }
        if cgroup.resume.settle_pending(passes) {
            cgroup.resume.settle_granted = true;
            return true;
        }
        false
    }

    fn finish_pass(&mut self, report: &mut PassReport) -> Result<()> {
        if let Some(cgroup) = &mut self.cgroup {
            let completion = self.coordinator.take_cgroup_completion().ok_or_else(|| {
                anyhow::anyhow!("cgroup publication did not supply its owned completion")
            })?;
            let warning = completion.driver_warning();
            cgroup.continuation = Some(completion.state);
            cgroup.resume.observe(completion.resume);
            cgroup.last_outcome = Some(completion.outcome);
            report.scan_callers = completion.scan_callers;
            if let Some(warning) = warning {
                self.warn(&warning);
            }
            report.events.extend(completion.events);
        }
        // The deferred scan seal runs post-commit on the cgroup path:
        // the commit above absorbed this pass's lowering (the mint's
        // sources), so the legacy apply hook is too early there. The
        // settle, mint, start and authority rules are the same; only
        // the hook and the scope differ. Legacy passes attempt in
        // `apply` and must not attempt again here.
        // The stop boundary: the retained drain and the ordinary
        // post-publication path both reach this hook after the host
        // stopped. The owned completion above still publishes, but a
        // new seal attempt starts a new capture — allowed only while
        // the driver and the cgroup run control remain active (the
        // coordinator's no-new-start stop contract). A frozen
        // Completed outcome does not prove the run is still active.
        let seal_run_active = !self.stop_requested
            && !self.suspended
            && self
                .cgroup
                .as_ref()
                .is_some_and(|cgroup| cgroup.control.check().is_ok());
        if matches!(self.scope, InventoryRunScope::Cgroup) && seal_run_active {
            let engine_scope = self.seal_scope.clone();
            self.attempt_deferred_scan_seal(engine_scope);
        }
        Ok(())
    }

    fn on_tick(&mut self) {
        self.on_tick_with_acquisition(None);
    }

    fn on_tick_with_acquisition(&mut self, mut acquisition: Option<&mut dyn ImageAcquisition>) {
        if let Some(display) = self.display.as_mut() {
            display.tick();
        }
        // While suspended the hook services only the display above
        // and one retained step of the Joint finish (§6.3): no
        // promotion, no lane ticks, no new work.
        if self.suspended {
            self.step_retained_joint_finish();
            return;
        }
        // Item 9: while the final Joint finish polls or reaps, the
        // hook runs only the display tick above and one driver
        // step. No promotion conjunct: the promotion flag arms only
        // on a fresh wind-down begin (which leaves the driver
        // finish NotBegun) and disarms when the winding retires,
        // before any new lane seats — so a begun driver finish
        // never coincides with an armed flag (R1.4 minor ruling:
        // the old `!promotion_finish()` conjunct was dead by
        // design; mutant H is inapplicable).
        if matches!(
            self.joint_finish,
            JointFinishDriver::Polling | JointFinishDriver::Published
        ) {
            #[cfg(test)]
            {
                self.joint_step_calls += 1;
            }
            self.snapshot_seated_summary();
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            let outcome = Self::step_begun_joint_finish_with_warn(
                &mut self.semantic,
                &mut self.joint_finish,
                &mut *self.coordinator,
                &mut self.joint_first_error,
                &mut warn,
                None,
                &mut self.seated_summary,
            );
            if matches!(outcome, JointStepOutcome::WoundDown) {
                self.complete_final_joint_lane();
            }
            return;
        }
        self.poll_promotion();
        // T18 (§9 item 4): an initialized Joint lane services its
        // machine every hook instead of the staged commit and
        // `lane.tick` below. The staged flag never suppresses this
        // service: it gates only fresh legacy collection.
        if self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.has_joint_machine())
        {
            let mut budget = crate::inventory_semantics::JointWorkBudget {
                remaining_actions: RUNNING_HOOK_ACTIONS,
                deadline: Instant::now() + RUNNING_HOOK_DEADLINE,
            };
            let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
            if let Some(lane) = semantic.as_mut() {
                Self::service_linked_joint_hook(
                    lane,
                    coordinator,
                    &mut budget,
                    reborrow_acquisition(&mut acquisition),
                    &mut self.joint_tick_refusal,
                );
            }
            return;
        }
        // The classic lane's own DISCOVERY reader must flow while a semantic
        // batch waits for publication. This does not collect another EVENTS
        // prefix or change the retained batch; Joint owns its separate path.
        if let Some(lane) = self.semantic.as_mut() {
            lane.service_live_discovery();
        }
        // Bound the wait for staged evidence even when collection runs
        // long. Failed commits retry at the next staleness deadline
        // instead of gap-spamming.
        let stale = self.semantic_staged
            && self
                .semantic
                .as_ref()
                .and_then(|lane| lane.staged_semantic_age())
                .is_some_and(|age| age >= STAGED_SEMANTIC_MAX_AGE);
        if stale
            && let Err(error) =
                self.commit_with_acquisition(false, reborrow_acquisition(&mut acquisition))
        {
            self.coordinator
                .note_scope_gap("semantic staged commit failed".into(), format!("{error:#}"));
            if let Some(lane) = self.semantic.as_mut() {
                lane.note_semantic_staged();
            }
        }
        // Regular and collection-time lane ticks share this hook: the
        // loop calls it between passes and while the pass's collection
        // runs. At most one quantum stages ahead of the next commit.
        if self.semantic_staged {
            return;
        }
        let Some(lane) = self.semantic.as_mut() else {
            return;
        };
        if !lane.is_live() || lane.is_finished() {
            return;
        }
        let pins = self.coordinator.semantic_bindings_mut().bindings_for_tick();
        // The borrow ends with the tick: the batch owns its outcomes.
        let staged = match lane.tick(pins) {
            Ok(batch) => {
                // Original receipt lifetimes include time already spent
                // in the refresh stash. Publish during this tick: no
                // later service interval can guarantee timely validation.
                // A saturated collection likewise commits now: the ring
                // likely still holds more, and the next service is only
                // milliseconds away, while the next pass is a second out.
                // Idle and low-rate ticks keep today's batching.
                let publish_now = batch.has_current_receipts() || lane.last_collection_saturated();
                self.coordinator.stage_semantic_batch(batch);
                lane.note_semantic_staged();
                if publish_now {
                    match self
                        .commit_with_acquisition(false, reborrow_acquisition(&mut acquisition))
                    {
                        Ok(()) => false,
                        Err(error) => {
                            self.coordinator.note_scope_gap(
                                "semantic staged commit failed".into(),
                                format!("{error:#}"),
                            );
                            true
                        }
                    }
                } else {
                    true
                }
            }
            Err(_) => false,
        };
        self.semantic_staged = staged;
    }

    fn on_native_service(
        &mut self,
        mut capture: Option<&mut dyn crate::inventory_capture::CaptureLane<PidPin>>,
    ) {
        if self.suspended {
            return;
        }
        #[cfg(test)]
        {
            self.service_caller_metadata_calls += 1;
        }
        self.coordinator.service_caller_metadata(
            |original, window| match capture.as_mut() {
                Some(capture) => capture.observe_caller_image(original, window),
                None => Err(anyhow::anyhow!("caller image observation unavailable")),
            },
            now_ns(),
        );
        self.schedule_promotion_baseline(capture);
    }

    fn on_stop_requested(&mut self) {
        // A second stop escalates a begun-but-unfinished Joint finish
        // to the typed exit instead of re-running the stop path.
        if self.stop_requested && !matches!(self.joint_finish, JointFinishDriver::NotBegun) {
            self.escalate_joint_finish("second stop during joint finish");
            return;
        }
        let first_stop = !self.stop_requested;
        self.stop_requested = true;
        // Terminal gap phase at the stop: disclosures staged from now on
        // (including this function's own stop disclosures below) carry the
        // terminal flag and may use the stop-time headroom, never crowded
        // out by a staged per-drain flood. Idempotent; `on_lane_stopped`
        // re-enters for bare lane stops.
        self.coordinator.enter_terminal_phase();
        if first_stop {
            // Freeze the pre-arm stop boundary and probe result once: the
            // terminal close uses these, never a later re-read past the
            // detach. First wins; the native lane's `end_capture_coverage`
            // freeze (if any) stands beside this loop-end instant.
            self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
            self.coordinator
                .freeze_prearm_stop(crate::attach::monotonic_ns());
        }
        self.coordinator.stop_caller_metadata();
        if let Some(observer) = self
            .cgroup
            .as_ref()
            .and_then(|cgroup| cgroup.observer.as_ref())
        {
            observer.retiring();
        }
        // Gate Detailed immediately, before the (possibly slow) native
        // retirement: one producer's stop never certifies the other.
        if let Some(lane) = self.semantic.as_mut() {
            lane.request_semantic_stop();
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // Joint lanes skip the blocking terminal sequence: the
            // finish driver owns them from here (§8.3). An in-flight
            // finish is kept, never re-begun.
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.begin_final_joint_finish();
            }
        } else {
            // Flush staged and stashed evidence NOW, before native
            // retirement runs: retirement's 5-10s budget exceeds the 2s
            // receipt window, so evidence must finalize here instead of
            // after it. The post-retirement hook below is then a no-op.
            self.run_semantic_terminal_sequence();
        }
        // DR37: cancel promotion work and reclaim held installs, then
        // poll the service once per hook without installing: teardown
        // never starts new lanes, and later ticks drain the service.
        self.lifecycle
            .note_cancel(crate::inventory_promotion::PromotionEnd::RunStopped);
        self.reclaim_pending_install(crate::inventory_promotion::PromotionEnd::RunStopped);
        let mut sink = std::io::sink();
        if let Some(event) = self.lifecycle.poll(&mut sink) {
            self.apply_lifecycle_event(event);
            self.reclaim_pending_install(crate::inventory_promotion::PromotionEnd::RunStopped);
        }
        // A stop during A's promotion finish keeps that finish and
        // discloses once that later process exits retire nothing (§8.6).
        if first_stop
            && self.retiring.as_ref().is_some_and(|retiring| {
                retiring.winding.as_ref().is_some_and(|winding| {
                    winding.joint
                        && winding.lane.is_some()
                        && !matches!(winding.finish, JointFinishDriver::Abandoned)
                })
            })
        {
            self.coordinator.note_scope_gap(
                "terminal stop during promotion".to_string(),
                "process exits after the last inventory scan were not retired at the stop"
                    .to_string(),
            );
        }
        // A winding of either kind never joins past the stop: hold
        // it at drop and disclose that once, before the final
        // commit, so the hold publishes.
        if first_stop {
            self.record_unjoined_winding_gap();
        }
    }

    fn on_lane_stopped(&mut self) {
        // Terminal gap phase first (a stop request entered it already;
        // this covers bare lane stops): disclosures staged from now on
        // carry the terminal flag and may use the stop-time headroom,
        // never crowded out by a per-drain flood.
        self.coordinator.enter_terminal_phase();
        // Terminal coverage disclosure first: post-last-pass newcomers
        // (exec hooks plus the stop-time diff over starters no
        // completed pass saw) stage before the final commit publishes
        // them. Unlisted stop-time members count against the diff,
        // never silently covered.
        let (live_at_stop, stop_lost) = crate::discovery::engine::scope_pids(&Scope::System);
        self.coordinator
            .note_post_pass_newcomers(&live_at_stop, stop_lost.len());
        // The counted short-lived gap stages beside the named disclosure.
        self.coordinator.note_short_lived_never_scanned();
        // A scan seal that never seated would otherwise misread as
        // "needs --manifest": disclose the terminal state here for
        // native runs (the scan-only finish covers runs with no lane).
        // Staged like the newcomers above, published by the final
        // commit; idempotent across the two terminal hooks.
        self.disclose_unseated_scan_seal();
        // The counted never-admitted gap stages from stop-time
        // records: retired subset-edged callers no subset instance
        // ever covered. Its refused-admission companion counts the
        // refused-for-cause partition; its without-joins companion
        // counts retired subset-instanced callers with zero joined
        // calls. Only when a semantic lane exists (no lane, no
        // admission to miss).
        if let Some(lane) = self.semantic.as_ref() {
            self.coordinator.note_callers_never_admitted(lane);
            self.coordinator.note_callers_refused_admission(lane);
            self.coordinator.note_admitted_callers_without_joins(lane);
        }
        // Terminal pre-arm close, staged before the loop's final commit so
        // the staged changed-identity gap publishes with it (no extra plain
        // commit). Uses the frozen probe result and stop boundary from
        // `on_stop_requested`/`end_capture_coverage`, never a re-read: an
        // operator stop or failure ends `Stop`, a deadline `ScopeEnd`. A bare
        // lane stop without a stop request still freezes here (tests), but
        // never overwrites an entry freeze from the retained drain: first
        // wins, so a Ctrl-C during detach cannot relabel a deadline end.
        if !self.stop_requested {
            if self.prearm_probe_stop.is_none() {
                self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
            }
            self.coordinator
                .freeze_prearm_stop(crate::attach::monotonic_ns());
        }
        if self.coordinator.has_prearm() {
            let stop = self.prearm_probe_stop.unwrap_or(false) || self.coordinator.capture_failed();
            let cause = if stop {
                crate::render::PrearmWatchEnd::Stop
            } else {
                crate::render::PrearmWatchEnd::ScopeEnd
            };
            // `None` relies on the frozen boundary (unknown if never frozen).
            self.coordinator.finish_prearm_watches(cause, None);
        }
        // A stop request already disclosed the unjoined winding; a
        // bare lane stop discloses it here instead, still once and
        // still before the final commit.
        if !self.stop_requested {
            self.record_unjoined_winding_gap();
        }
        if let Some(observer) = self
            .cgroup
            .as_ref()
            .and_then(|cgroup| cgroup.observer.as_ref())
        {
            observer.retired();
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // The Joint finish begins once here when the stop request
            // did not begin it; a begun finish steps once (§8.3).
            // The second operator signal escalates a begun finish
            // instead of stepping it: the run is leaving, so the
            // finish is held for exit rather than reaped.
            if self.second_signal.is_some_and(|signal| signal())
                && !matches!(self.joint_finish, JointFinishDriver::NotBegun)
            {
                self.escalate_joint_finish("second stop during joint finish");
                return;
            }
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.begin_final_joint_finish();
                return;
            }
            if matches!(
                self.joint_finish,
                JointFinishDriver::Polling | JointFinishDriver::Published
            ) {
                let outcome = self.step_final_joint_finish_once();
                if matches!(outcome, JointStepOutcome::WoundDown) {
                    self.complete_final_joint_lane();
                }
            }
            return;
        }
        // Safety net for the same terminal sequence (a no-op once the
        // stop request above already ran it before native retirement).
        self.run_semantic_terminal_sequence();
    }

    /// Drive a begun (Polling) Joint finish to Published or Abandoned
    /// before the native retirement. The pre-retirement settle runs on
    /// the 10 ms cadence; a second operator signal escalates instead
    /// of stepping further: the run is leaving, so the finish is held
    /// for exit rather than reaped. An explicit wall backstop (twice
    /// the machine's Audited no-progress timeout plus a margin)
    /// escalates with its own cause even when the machine never
    /// latches, so a wedged finish always ends finitely without an
    /// operator. The machine's own trip fires first on a true stall;
    /// the settle only backstops finishes that keep progressing yet
    /// never complete. Unbegun, published, abandoned and legacy lanes
    /// are untouched: the post-retirement hook and the terminal
    /// consume own those.
    /// The direct stop's terminal owner pass: before any terminal
    /// commit, a begun seated finish settles under its bound and a
    /// winding finish steps or holds; nothing commits past a standing
    /// publication.
    fn settle_joint_finish(&mut self) {
        self.own_terminal_joint_publications(TerminalPath::DirectStop);
    }
}

/// One pass's application after its collection, with the shared failure
/// policy: the collection may have run on a worker thread (C5.7); its
/// catalog, or its error, is applied here.
pub(super) fn apply_one_pass(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    collected: Result<crate::inspect_system::Catalog>,
    scope: InspectScope,
    guard: &mut UnavailableImageGuard,
    deadline: Option<Instant>,
    identity: &mut dyn NativeIdentity<PidPin>,
    now: u64,
) -> Result<(PassReport, Option<String>)> {
    // The run's deadline on the pass clock, read after the collection (it
    // may have taken a while on its worker): it bounds the owner scans.
    let pass_deadline = match deadline {
        Some(end) => {
            let remaining = end.saturating_duration_since(Instant::now());
            now_ns().saturating_add(remaining.as_nanos().min(u128::from(u64::MAX)) as u64)
        }
        None => u64::MAX,
    };
    let scope_context = match scope {
        InspectScope::Pid(pid) => format!("inventory --pid {pid}"),
        InspectScope::System => "inventory --system".to_string(),
    };
    match collected.map(|catalog| {
        coordinator.apply_catalog(catalog, guard, &mut *identity, pass_deadline, now)
    }) {
        Ok(report) => Ok((report, None)),
        Err(error) if coordinator.passes() == 0 => Err(error).with_context(|| scope_context),
        Err(error) => {
            // The error text can carry target-controlled strings (paths):
            // escaped once here for stderr and the dashboard log alike.
            let warning = format!(
                "p11scope: pass failed, continuing without its scan: {}",
                crate::render::escape_controls(&format!("{error:#}"))
            );
            let report =
                coordinator.observe_empty_pass(guard, identity, &format!("{error:#}"), now);
            Ok((report, Some(warning)))
        }
    }
}

/// Incremental stream position: gaps are push-only until the bound,
/// so an index plus the suppressed counter replays exactly the new
/// loss on every pass; edges keep one digest each (bounded by the edge
/// limit) so only changes are streamed (DR-C5-EDGE); instances keep one
/// tracked record each with separate dirty flags for the two instance
/// kinds under one shared per-pass quota.
pub(crate) struct StreamState {
    pub(super) gaps: GapEmitter,
    pub(super) metadata: crate::caller_metadata::consumer::MetadataEmitter,
    pub(super) edges: EdgeEmitter,
    pub(super) instances: InstanceEmitter,
    pub(super) key_operations: KeyOperationEmitter,
    pub(super) key_publisher: crate::key_operation_projection::ObservationPublisher,
    /// The last stream-window view a pass published: the prior every
    /// user-visible view reuses while a Joint publication pends. The
    /// run functions seed it with the opening capture; `None` only
    /// before seeding (and in harnesses that never publish).
    pub(super) last_stream_view: Option<Arc<Presentation>>,
    pub(super) emitted_suppressed: u64,
    /// Unbound witness rows per (module, reason) already counted on a
    /// pass marker.
    pub(super) emitted_unbound: BTreeMap<(ModuleId, &'static str), u64>,
    /// Periodic `totals` cadence (`--event-interval`); `None` ⇒ off.
    pub(crate) totals: Option<TotalsCadence>,
    /// Emitter queues still waiting after the last commit: the totals
    /// `deferred` section.
    pub(crate) last_deferred: DeferredCounts,
}

impl StreamState {
    pub(crate) fn new() -> Self {
        Self {
            gaps: GapEmitter::new(),
            metadata: crate::caller_metadata::consumer::MetadataEmitter::default(),
            edges: EdgeEmitter::new(),
            instances: InstanceEmitter::new(),
            key_operations: KeyOperationEmitter::new(),
            key_publisher: crate::key_operation_projection::ObservationPublisher::new(),
            last_stream_view: None,
            emitted_suppressed: 0,
            emitted_unbound: BTreeMap::new(),
            totals: None,
            last_deferred: DeferredCounts::default(),
        }
    }

    /// Install a pre-loaded key publisher (N11 stale-publication
    /// tests): the finish path publishes the current presentation
    /// into this publisher, which may retain an older selection.
    #[cfg(test)]
    pub(crate) fn reference_key_publisher(
        &mut self,
        publisher: crate::key_operation_projection::ObservationPublisher,
    ) {
        self.key_publisher = publisher;
    }
}

/// (module, reason) entries one pass marker lists before it sums the rest
/// as `unbound_rows_truncated`.
pub(super) const UNBOUND_ROWS_PER_PASS: usize = 256;

/// R-C51-2: the unbound witness rows staged since the previous pass
/// marker, per (module, reason) — the delta of the modules' cumulative
/// `unbound_use.reasons` — listed up to `limit` entries in (module,
/// reason) order, the rest summed as truncated. Rows never name a pid.
pub(super) fn unbound_rows_delta<'a>(
    state: &mut StreamState,
    modules: impl Iterator<Item = (ModuleId, &'a crate::discovery::caller_registry::UnboundUse)>,
    limit: usize,
) -> (Vec<serde_json::Value>, u64) {
    let mut listed = Vec::new();
    let mut truncated = 0u64;
    for (id, unbound) in modules {
        for (&reason, &count) in &unbound.reasons {
            let emitted = state.emitted_unbound.entry((id, reason)).or_default();
            let delta = count.saturating_sub(*emitted);
            *emitted = (*emitted).max(count);
            if delta == 0 {
                continue;
            }
            if listed.len() < limit {
                listed.push(serde_json::json!({
                    "module": id.label(),
                    "reason": reason,
                    "rows": delta,
                }));
            } else {
                truncated = truncated.saturating_add(delta);
            }
        }
    }
    (listed, truncated)
}

/// Adds this pass's unbound witness rows to a pass marker.
pub(super) fn add_unbound_rows(
    payload: &mut serde_json::Value,
    state: &mut StreamState,
    presentation: &Presentation,
) {
    let (rows, truncated) = unbound_rows_delta(
        state,
        presentation.modules.iter().filter_map(|module| {
            module
                .unbound_use
                .as_ref()
                .map(|unbound| (module.id, unbound))
        }),
        UNBOUND_ROWS_PER_PASS,
    );
    payload["unbound_rows"] = serde_json::Value::from(rows);
    payload["unbound_rows_truncated"] = serde_json::Value::from(truncated);
}

/// Append one committed pass to the event stream: caller turnover,
/// every new gap verbatim, then the pass marker with this pass's loss
/// accounting. A refused capture produces stream gaps identical in
/// meaning to snapshot gaps (same subject/reason/budget). Shared with
/// the loop-regression harness, which streams through the real emitters.
pub(crate) fn emit_pass_events(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report: &PassReport,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<(), String> {
    emit_commit(writer, state, report, presentation, false, now_ns)
}

/// The one commit emitter (C5.9's single gap emitter): caller events, the
/// fresh gaps through `state.gaps` (unflushed: the classic path's
/// `finish_output` flushes), the changed edges through `state.edges`
/// (capped per pass; `finish_output` sweeps the rest), then the pass
/// marker with its loss accounting, edge record counts and unbound row
/// counts; `final` marks the native stop's commit.
/// Append one `totals` event when the `--event-interval` cadence is
/// due at this pass (pass commits only: the stop commit's `ended`
/// and the final report already carry the final counts). Returns
/// whether a line was appended. Rides the existing pass tick — one
/// small append inside the pass's own commit batch — so there is no
/// new thread and stop never waits for it.
pub(super) fn emit_totals_if_due(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report_pass: u64,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<bool, String> {
    let due = state
        .totals
        .as_ref()
        .is_some_and(|cadence| cadence.due(now_ns));
    if !due {
        return Ok(false);
    }
    let payload = crate::inventory_events::totals_payload(
        report_pass,
        presentation,
        &state.last_deferred,
        writer,
    );
    writer.append("totals", payload, now_ns)?;
    if let Some(cadence) = state.totals.as_mut() {
        cadence.mark_emitted(now_ns);
    }
    Ok(true)
}

pub(super) fn emit_commit(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report: &PassReport,
    presentation: &Presentation,
    stop: bool,
    now_ns: u64,
) -> Result<(), String> {
    // One bounded stdout wait for the whole commit (a no-op for
    // files, which flush per line).
    writer.begin_batch();
    let identities = IdentityIndex::new(presentation);
    for event in &report.events {
        writer.append(
            "caller_event",
            caller_event_payload(event, &identities),
            now_ns,
        )?;
    }
    let metadata_events = state.metadata.emit(writer, presentation, now_ns, false)?;
    // The presentation-synthesized bootstrap row is not a retained
    // recording: it vanishes once a real Joint-birth refusal lands, which
    // breaks the gap emitter's append-only index space (a vanished row
    // swallows the next real row and shifts every later index). Stream
    // retained rows only; the final flush carries a still-silent
    // synthesized row at its tail index.
    let filtered: Option<Vec<crate::inventory_present::GapView>> = presentation
        .gaps
        .iter()
        .any(crate::inventory_present::is_synthetic_bootstrap_gap)
        .then(|| {
            presentation
                .gaps
                .iter()
                .filter(|gap| !crate::inventory_present::is_synthetic_bootstrap_gap(gap))
                .cloned()
                .collect()
        });
    let fresh = state.gaps.emit(
        writer,
        filtered.as_deref().unwrap_or(&presentation.gaps),
        false,
        now_ns,
    )?;
    let edges = state.edges.emit(
        writer,
        &presentation.edges,
        &identities,
        presentation.budgets.edges_limit,
        now_ns,
    )?;
    let instances = state.instances.emit(
        writer,
        &presentation.instances,
        &presentation.semantic_edges,
        presentation.budgets.instances_limit,
        now_ns,
    )?;
    // H9 rows ride from the gated publication (stale-aware), never
    // straight from the fresh presentation: the stream must freeze
    // with a retained publication, not skip ahead of it.
    state
        .key_publisher
        .publish(presentation.object_observations.clone());
    let published = state
        .key_publisher
        .publication()
        .expect("the publisher retains a publication")
        .clone();
    let key_operations = state.key_operations.emit(writer, &published, now_ns)?;
    let suppressed_delta = presentation
        .gaps_suppressed
        .saturating_sub(state.emitted_suppressed);
    state.emitted_suppressed = presentation.gaps_suppressed;
    let mut payload = pass_payload(report, presentation, &published, fresh, suppressed_delta);
    payload["caller_metadata_events"] = metadata_events.into();
    payload["caller_metadata"] = presentation.caller_metadata.summary.json();
    payload["edge_events"] = edges.emitted.into();
    payload["edge_events_deferred"] = edges.deferred.into();
    payload["instance_events"] = instances.instance_emitted.into();
    payload["instance_events_deferred"] = instances.instance_deferred.into();
    payload["semantic_edge_events"] = instances.edge_emitted.into();
    payload["semantic_edge_events_deferred"] = instances.edge_deferred.into();
    payload["key_operation_events"] = key_operations.emitted.into();
    payload["key_operation_events_deferred"] = key_operations.deferred.into();
    add_unbound_rows(&mut payload, state, presentation);
    if stop {
        payload["final"] = serde_json::Value::Bool(true);
    }
    writer.append("pass_committed", payload, now_ns)?;
    // The queues still waiting after this commit: the totals
    // snapshot of this commit reports them as `deferred`.
    state.last_deferred = DeferredCounts {
        edge_events: edges.deferred as u64,
        instance_events: instances.instance_deferred as u64,
        semantic_edge_events: instances.edge_deferred as u64,
        key_operation_events: key_operations.deferred as u64,
    };
    if !stop {
        emit_totals_if_due(writer, state, report.pass, presentation, now_ns)?;
    }
    Ok(())
}

/// Append the native stop's commit to the event stream: the incarnation
/// events and fresh gaps its final staging produced, then one
/// `pass_committed` marked `final` (it commits after the last pass and
/// scans nothing), so the stream's gap accounting stays exact.
pub(crate) fn emit_stop_events(
    writer: &mut EventWriter,
    state: &mut StreamState,
    events: &[CallerEvent],
    passes: u64,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<(), String> {
    let report = PassReport {
        pass: passes.saturating_sub(1),
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: events.to_vec(),
        timings: crate::timing::StageTimings::new(),
    };
    emit_commit(writer, state, &report, presentation, true, now_ns)
}

/// A native run's observation statement: the lane, its settlement (always
/// `unsettled`, ruling D3), how its retirement ended, and the lifecycle
/// feed's own account (C5.7). Absent in the scan lane, whose document is
/// unchanged.
pub(super) fn note_native_observation(document: &mut serde_json::Value, summary: &LaneSummary) {
    let observation = &mut document["observation"];
    observation["lane"] = "native".into();
    observation["settlement"] = crate::inventory_capture::SETTLEMENT.into();
    observation["retirement"] = summary.retirement.label().into();
    // C5.11: the attach mechanism, as the classic `attach_mechanisms`
    // spells it, the operator's selection, and any `auto` fallback reason.
    observation["attach"] = serde_json::json!({
        "selection": summary.backend.selection_label(),
        "mechanism": summary.backend.mechanism(),
        "fallback": summary.backend.fallback,
        "scope_filter": summary.backend.scope_filter.label(),
    });
    let lifecycle = &summary.lifecycle;
    observation["lifecycle"] = serde_json::json!({
        "records": lifecycle.records,
        "ring_loss": lifecycle.ring_loss,
        "malformed": lifecycle.malformed,
        "failed_quanta": lifecycle.failed_quanta,
        "recovery_rescans": lifecycle.recovery_rescans,
    });
}

/// A system run's identity statement (D3d): the resolved sweep proof
/// backend and its first finite fallback, or null. Absent under
/// `--pid`/`--cgroup`, whose implicit default loads nothing.
pub(super) fn note_identity_observation(
    document: &mut serde_json::Value,
    summary: &crate::inspect_system::IdentitySummary,
) {
    document["observation"]["identity"] = summary.json();
}
