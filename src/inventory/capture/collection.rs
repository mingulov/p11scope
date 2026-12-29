//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture.rs

use super::*;

/// One pass's collection, owned (C5.7): it reads the scope through its own
/// inputs and hands back its catalog. It runs on a worker thread, so it
/// shares nothing with the host or the capture; the catalog is the only
/// thing that crosses back.
pub(crate) type LegacyCollectJob = Box<dyn FnOnce() -> Result<Catalog> + Send>;
pub(crate) type CgroupCollectJob = Box<dyn FnOnce() -> CgroupCollection + Send>;

pub(crate) enum CollectJob {
    Legacy {
        job: LegacyCollectJob,
        progress: CollectionProgress,
    },
    Cgroup {
        control: CollectionControl,
        task: Result<CgroupCollectJob, CgroupJobFailure>,
        progress: CollectionProgress,
    },
    /// Runs on the loop's own thread and says itself when a tick is due, so
    /// that a test decides what comes first.
    #[cfg(test)]
    OnThisThread(TickingCollectJob),
}

#[cfg(test)]
pub(crate) type TickingCollectJob = Box<dyn FnOnce(&mut dyn FnMut()) -> Result<Catalog>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CgroupJobFailure {
    Preparation,
    Spawn,
    Panic,
}

impl CgroupJobFailure {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Preparation => "cgroup collection preparation failed",
            Self::Spawn => "cgroup collection worker could not be spawned",
            Self::Panic => "cgroup collection worker panicked",
        }
    }
}

pub(crate) enum CollectedPass {
    Legacy(Result<Box<Catalog>>),
    Cgroup(Result<Box<CgroupCollection>, CgroupJobFailure>),
}

#[cfg(test)]
impl CollectedPass {
    pub(crate) fn legacy(self) -> Result<Catalog> {
        match self {
            Self::Legacy(catalog) => catalog.map(|catalog| *catalog),
            Self::Cgroup(_) => {
                anyhow::bail!("a scoped result cannot be applied as a legacy catalog")
            }
        }
    }
}

/// How long past an operator stop the collection wait keeps servicing
/// before it abandons a still-running worker (B1/B121): the operator wants
/// out, so the stop path ignores progress. Healthy collections finish
/// inside the grace and keep today's path; the abandoned worker is detached
/// instead of joined, and the run publishes prior passes with the named
/// [`ABANDONED_COLLECTION_SUBJECT`] gap.
///
/// Longer than the first scan may go on by itself after a stop
/// ([`crate::discovery::scan::FIRST_SCAN_MAY_FINISH`]), so that what it found
/// still arrives.
pub(crate) const COLLECTION_ABANDON_GRACE: Duration = Duration::from_secs(2);

/// How long past the run deadline the collection wait tolerates a worker
/// that publishes no progress before it abandons it (stall detection). The
/// deadline path — unlike the stop path — must not drop a slow-but
/// progressing pass, so the wait continues while the worker's progress
/// counter advances and abandons only after this window without movement.
/// Sized from the existing per-pass preparation budget
/// (`SELECTED_PREPARATION_WINDOW`, 30 s): generous over healthy inter-bump
/// gaps (millisecond reads, seconds-long setup phases), finite against a
/// wedge. No other constant is raised for this.
pub(crate) const COLLECTION_NO_PROGRESS_WINDOW: Duration = Duration::from_secs(30);

/// The no-progress window the run loop passes to collection waits:
/// the named constant, unless a test overrode it on this thread.
pub(super) fn stall_window_or_default(default: Duration) -> Duration {
    #[cfg(test)]
    {
        collection_stall_window_test::window_or(default)
    }
    #[cfg(not(test))]
    {
        default
    }
}

/// Why a collection wait abandoned its worker: an operator stop arrived
/// (the worker was still running after [`COLLECTION_ABANDON_GRACE`]) or
/// the run deadline passed (no progress for
/// [`COLLECTION_NO_PROGRESS_WINDOW`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CollectionAbandonCause {
    Deadline,
    OperatorStop,
}

/// What a collection wait concluded: the worker's value, an abandonment,
/// or a refusal to start. An abandoned worker was detached (never joined
/// while wedged) and keeps running; its late send fails silently once the
/// wait is gone. A refused collection never started: its worker thread
/// could not be spawned, so the job never ran anywhere (never inline on
/// the loop thread, where a trigger landing mid-run could not abandon it).
pub(crate) enum CollectionOutcome<T> {
    Completed(T),
    Abandoned(CollectionAbandonCause),
    SpawnFailed,
}

/// The subject of the scope gap a run stages when it abandons a wedged
/// pass collection: the pass never applied, prior passes published.
pub(crate) const ABANDONED_COLLECTION_SUBJECT: &str = "collection abandoned (wedged worker)";

/// The abandonment gap reason: the trigger, the pass index, and the bound
/// that fired (the stop grace, or the no-progress window the deadline path
/// waited out). Deterministic (no wall times) so twins pin it exactly.
pub(super) fn abandoned_collection_reason(
    cause: CollectionAbandonCause,
    pass: u64,
    bound: Duration,
) -> String {
    match cause {
        CollectionAbandonCause::OperatorStop => format!(
            "operator stop during pass {pass} collection; the worker was still running \
             after the {}s abandon grace, so this pass was abandoned",
            bound.as_secs()
        ),
        CollectionAbandonCause::Deadline => format!(
            "deadline exceeded during pass {pass} collection; the worker published no \
             progress for {bound:?}, so this pass was abandoned"
        ),
    }
}

/// The subject of the scope gap a run stages when a pass collection never
/// started: no worker thread could be spawned, so the job never ran and the
/// run published prior passes without it.
pub(crate) const SPAWN_FAILED_COLLECTION_SUBJECT: &str =
    "collection abandoned (worker spawn failed)";

/// The spawn-refusal gap reason: the pass index and the consequence.
/// Deterministic (no wall times, no OS error text) so twins pin it exactly.
pub(super) fn spawn_failed_collection_reason(pass: u64) -> String {
    format!(
        "pass {pass} collection never started: the worker thread could not be \
         spawned, so this pass was abandoned"
    )
}

/// The abandonment trigger active now, if any: an operator stop wins over a
/// passed deadline (both end the run; the stop is the salient cause).
/// Used where no worker exists to watch (spawn failure): with a worker, the
/// stop and deadline paths apply their own rules below instead.
pub(super) fn abandon_trigger(
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
) -> Option<CollectionAbandonCause> {
    if stop() {
        Some(CollectionAbandonCause::OperatorStop)
    } else if deadline.is_some_and(|end| crate::clock::now() >= end) {
        Some(CollectionAbandonCause::Deadline)
    } else {
        None
    }
}

/// Deadline-path stall state: the last progress observed and when it moved.
/// The wait feeds it every tick; past the deadline it abandons only after
/// the window without movement, so a slow-but-progressing pass completes.
/// Initialized at wait start, so a worker that wedged before the deadline
/// abandons promptly once the deadline passes (its stall already elapsed).
pub(super) struct StallWatch<'a> {
    pub(super) progress: &'a CollectionProgress,
    pub(super) last: u64,
    pub(super) advanced: Instant,
}

impl<'a> StallWatch<'a> {
    pub(super) fn start(progress: &'a CollectionProgress) -> Self {
        Self {
            progress,
            last: progress.get(),
            advanced: crate::clock::now(),
        }
    }

    /// Records this tick's observation; true when stalled for `window`.
    /// Feed every tick (even pre-deadline); act on it past the deadline.
    pub(super) fn stalled(&mut self, now: Instant, window: Duration) -> bool {
        let seen = self.progress.get();
        if seen != self.last {
            self.last = seen;
            self.advanced = now;
        }
        now.duration_since(self.advanced) >= window
    }
}

/// The stderr line for a refused collection: grep-able and worded as what
/// the run does next (prior passes publish with the gap). It carries the OS
/// spawn error for the operator; the gap reason stays static so twins pin it.
pub(super) fn spawn_failed_line(error: &std::io::Error) -> String {
    format!(
        "p11scope: skipping this pass's collection (its worker thread could not be \
         spawned: {error}); the report publishes prior passes with a named gap"
    )
}

/// The stderr line for an abandoned collection: grep-able, deterministic,
/// and worded as what the run does next (prior passes publish with the gap).
/// Each cause names the bound that fired: the stop grace (progress ignored)
/// or the no-progress window the deadline path waited out.
pub(super) fn abandon_collection_line(cause: CollectionAbandonCause, bound: Duration) -> String {
    let why = match cause {
        CollectionAbandonCause::OperatorStop => {
            format!("the worker was still running {bound:?} after the operator stop")
        }
        CollectionAbandonCause::Deadline => {
            format!("no progress for {bound:?} after the run deadline passed")
        }
    };
    format!(
        "p11scope: abandoning this pass's collection ({why}); \
         the report publishes prior passes with a named gap"
    )
}

pub(super) fn collect_job_off_thread(
    job: CollectJob,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
) -> CollectionOutcome<CollectedPass> {
    match job {
        CollectJob::Legacy { job, progress } => {
            match collect_off_thread_with_deadline(
                job,
                tick,
                service,
                deadline,
                stop,
                grace,
                stall_window,
                &progress,
            ) {
                CollectionOutcome::Completed(collected) => {
                    CollectionOutcome::Completed(CollectedPass::Legacy(collected.map(Box::new)))
                }
                CollectionOutcome::Abandoned(cause) => CollectionOutcome::Abandoned(cause),
                CollectionOutcome::SpawnFailed => CollectionOutcome::SpawnFailed,
            }
        }
        CollectJob::Cgroup {
            control,
            task,
            progress,
        } => match task {
            Ok(job) => {
                let _ = control.check();
                match collect_cgroup_off_thread(
                    job,
                    tick,
                    service,
                    deadline,
                    stop,
                    grace,
                    stall_window,
                    &progress,
                ) {
                    CollectionOutcome::Completed(collected) => {
                        CollectionOutcome::Completed(CollectedPass::Cgroup(collected.map(Box::new)))
                    }
                    CollectionOutcome::Abandoned(cause) => CollectionOutcome::Abandoned(cause),
                    CollectionOutcome::SpawnFailed => {
                        unreachable!("cgroup spawn failures surface as Completed(Err)")
                    }
                }
            }
            Err(failure) => CollectionOutcome::Completed(CollectedPass::Cgroup(Err(failure))),
        },
        #[cfg(test)]
        CollectJob::OnThisThread(job) => {
            CollectionOutcome::Completed(CollectedPass::Legacy(job(service).map(Box::new)))
        }
    }
}

/// One end of an already-spawned collection worker: the value it sent (with
/// its handle, still to reap), or a worker gone before it sent anything.
/// The caller finishes it — the one difference the two waits keep: the
/// legacy path reaps and passes a worker panic through; the cgroup path
/// records the return in its stop observer and names a panic as its gap.
/// The statically-unarmed inline fallback (no worker at all) completes the
/// job itself and never builds one of these.
enum WorkerEnd<T> {
    Value(T, std::thread::JoinHandle<()>),
    Gone(std::thread::JoinHandle<()>),
}

/// The one bounded collection wait: runs `job` on an owned worker thread
/// (never scoped) and calls `service` every `tick` until its value crosses
/// back over a channel; the worker owns everything it reads. Past an
/// operator stop plus the short `grace`, or past the run deadline with no
/// progress for `stall_window`, the worker detaches instead of joining, and
/// the wait reports the abandonment so the run publishes prior passes with
/// a named gap. A returning filesystem operation still determines the next
/// checkpoint.
///
/// When the deadline passes while the worker still runs, the wait names the
/// overrun once (stderr in production, recorded for tests) and keeps
/// servicing while the worker publishes progress. When the worker cannot be
/// spawned, the wait refuses with `SpawnFailed` instead of running the job
/// inline (a trigger could land mid-run); only the statically-unarmed wait
/// below keeps the inline fallback. `finish` turns the spawned worker's end
/// into the caller's value (see [`WorkerEnd`]).
#[allow(clippy::too_many_arguments)] // One bounded wait over the job, name, tick, triggers, bounds, sink and finish.
fn wait_for_collection<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    worker_name: &str,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
    progress: &CollectionProgress,
    // True only for the statically-unarmed wait (no deadline, never-true
    // stop): no trigger can ever arrive there, so running inline on spawn
    // failure is exactly a direct call. Armed waits always refuse instead.
    inline_on_spawn_failure: bool,
    finish: impl FnOnce(WorkerEnd<T>) -> T,
) -> CollectionOutcome<T> {
    use std::sync::mpsc::{self, RecvTimeoutError};
    // The job waits here until the worker takes it, so the unarmed wait can
    // still run it inline on spawn failure (armed waits refuse instead).
    // Shared (not scoped): the worker is owned, and on abandonment its
    // handle drops and the wedged thread detaches.
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(job)));
    let (sender, results) = mpsc::sync_channel(1);
    let worker = if worker_spawn_test_failure() {
        Err(std::io::Error::other("injected collection spawn failure"))
    } else {
        let slot = std::sync::Arc::clone(&slot);
        crate::threads::builder()
            .name(worker_name.into())
            .spawn(move || {
                let job = slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(job) = job {
                    let _ = sender.send(job());
                }
            })
    };
    let worker = match worker {
        Ok(worker) => worker,
        Err(error) => {
            if abandon_trigger(deadline, stop).is_none() && inline_on_spawn_failure {
                // The statically-unarmed wait only (see the parameter): no
                // trigger can ever arrive, so this is exactly a direct call.
                let job = slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("an unspawned worker never took the job");
                return CollectionOutcome::Completed(job());
            }
            // No worker exists to detach, and a trigger already pends or
            // could still land mid-run: refuse at once as a spawn failure
            // (never a wedged worker: nothing ran and no bound elapsed)
            // instead of running a possibly wedged read inline on the loop
            // thread. The run loop publishes prior passes with the named
            // spawn gap.
            let line = spawn_failed_line(&error);
            let _ = crate::sink::try_stderr_line(&line);
            #[cfg(test)]
            spawn_failure_line_test::record(line);
            return CollectionOutcome::SpawnFailed;
        }
    };
    let mut schedule = TickSchedule::starting(crate::clock::now(), tick);
    let mut deadline_noted = false;
    let mut stop_grace_start: Option<Instant> = None;
    let mut stall = StallWatch::start(progress);
    loop {
        match results.recv_timeout(schedule.wait(crate::clock::now())) {
            Ok(value) => {
                return CollectionOutcome::Completed(finish(WorkerEnd::Value(value, worker)));
            }
            Err(RecvTimeoutError::Timeout) => {
                service();
                schedule.advance(crate::clock::now());
                // Name a passed run deadline once while the worker still
                // runs, with the rule that now governs the wait: it holds
                // while the worker publishes progress and abandons only
                // after the no-progress window — the evidence is kept for
                // a progressing pass, not unconditionally.
                if !deadline_noted && deadline.is_some_and(|end| crate::clock::now() >= end) {
                    deadline_noted = true;
                    let _ = crate::sink::try_stderr_line(&format!(
                        "p11scope: the run deadline passed while this pass was still collecting; \
                         waiting while it progresses, abandoning after {stall_window:?} without progress"
                    ));
                    #[cfg(test)]
                    collection_deadline_test::note();
                }
                // An operator stop abandons after the short grace (progress
                // ignored — the operator wants out). A passed deadline
                // abandons only after the no-progress window, so a
                // slow-but-progressing pass completes and publishes.
                let now = crate::clock::now();
                let stalled = stall.stalled(now, stall_window);
                if stop() {
                    let start = *stop_grace_start.get_or_insert(now);
                    if now.duration_since(start) >= grace {
                        // Detach: dropping the handle frees the wait; the
                        // wedged worker keeps running and its late send
                        // fails silently once this receiver is gone.
                        drop(worker);
                        let _ = crate::sink::try_stderr_line(&abandon_collection_line(
                            CollectionAbandonCause::OperatorStop,
                            grace,
                        ));
                        return CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop);
                    }
                } else {
                    stop_grace_start = None;
                    if deadline.is_some_and(|end| now >= end) && stalled {
                        drop(worker);
                        let _ = crate::sink::try_stderr_line(&abandon_collection_line(
                            CollectionAbandonCause::Deadline,
                            stall_window,
                        ));
                        return CollectionOutcome::Abandoned(CollectionAbandonCause::Deadline);
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return CollectionOutcome::Completed(finish(WorkerEnd::Gone(worker)));
            }
        }
    }
}

/// Scoped jobs never run inline. The worker is owned (never scoped): past an
/// operator stop or the run deadline without progress it detaches instead of
/// joining, and the wait reports the abandonment so the run publishes prior
/// passes with a named gap. This is the shared wait above with the scoped
/// end: the return is recorded in the collection's stop observer, a worker
/// panic becomes the named [`CgroupJobFailure::Panic`] gap, and a refused
/// spawn becomes [`CgroupJobFailure::Spawn`] (the system's reason is printed
/// by the wait itself).
#[allow(clippy::too_many_arguments)] // One bounded wait over the job, tick, triggers, bounds and sink.
pub(crate) fn collect_cgroup_off_thread(
    job: CgroupCollectJob,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
    progress: &CollectionProgress,
) -> CollectionOutcome<Result<CgroupCollection, CgroupJobFailure>> {
    match wait_for_collection(
        || Ok(job()),
        "p11scope-cgroup-collect",
        tick,
        service,
        deadline,
        stop,
        grace,
        stall_window,
        progress,
        false,
        |end| match end {
            WorkerEnd::Value(sent, worker) => {
                let value = sent.expect("the scoped job always sends a collection");
                value.observe_worker_returned();
                // The worker sent, so it is exiting; the join reaps it (a
                // panic after the send is impossible — the send is last).
                match worker.join() {
                    Ok(()) => {
                        value.observe_worker_joined();
                        Ok(value)
                    }
                    Err(_) => Err(CgroupJobFailure::Panic),
                }
            }
            WorkerEnd::Gone(worker) => {
                let _ = worker.join();
                Err(CgroupJobFailure::Panic)
            }
        },
    ) {
        CollectionOutcome::Completed(collected) => CollectionOutcome::Completed(collected),
        CollectionOutcome::Abandoned(cause) => CollectionOutcome::Abandoned(cause),
        CollectionOutcome::SpawnFailed => {
            CollectionOutcome::Completed(Err(CgroupJobFailure::Spawn))
        }
    }
}

/// Whether the same owned publication reached its actual boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassCommitProgress {
    // No production poll_commit reports Pending yet; tests script it.
    Pending,
    Published,
}

/// What one retained-block disposal concluded: the block still needs its
/// owning driver (`Pending`) or its owners reconciled (`Resolved`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockDisposition {
    Pending,
    Resolved,
}

/// The classic loop's pass side: one pass's collection, its application at
/// `now`, and the batch commit.
pub(crate) trait PassDriver<Pin> {
    type Host: LaneHost<Pin> + ?Sized;
    fn host(&mut self) -> &mut Self::Host;
    /// The pass's collection job, built on the loop's thread.
    fn collector(&mut self) -> CollectJob;
    fn collection_control(&self) -> Option<CollectionControl> {
        None
    }
    /// Applies what the collection returned (an error goes through the
    /// pass failure policy), with `identity` as the native identity.
    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> Result<PassReport>;
    fn commit(&mut self, engine_changed: bool) -> Result<()>;
    /// Poll the same publication. Only its first call carries the applied
    /// engine change; every retry passes false and resumes original ownership.
    /// If a service hook completed it, acknowledge that same publication;
    /// do not prepare or publish another phase in its place.
    fn poll_commit(&mut self, engine_changed: bool) -> Result<PassCommitProgress> {
        self.commit(engine_changed)?;
        Ok(PassCommitProgress::Published)
    }

    /// `poll_commit` with the active lane's image-acquisition
    /// handle for this call: production drivers forward it to the
    /// coordinator commit entry. The default ignores the handle and
    /// polls as before.
    fn poll_commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        _acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        self.poll_commit(engine_changed)
    }

    /// `on_tick` with the active lane's image-acquisition handle
    /// for this tick: services that can reach a physical
    /// publication prepare (the Joint machine) forward it the same
    /// way. The default ignores the handle and ticks as before.
    fn on_tick_with_acquisition(&mut self, _acquisition: Option<&mut dyn ImageAcquisition>) {
        self.on_tick()
    }
    /// An earlier owned publication fences the next collected pass's apply.
    fn publication_pending(&self) -> bool {
        false
    }
    /// Consume a scoped completion after its real registry publication.
    fn finish_pass(&mut self, _report: &mut PassReport) -> Result<()> {
        Ok(())
    }
    /// Whether a snapshot (no deadline) owes another pass after the
    /// last completion: the cgroup driver says yes while decode
    /// progress is unfinished and advancing, so a member larger than
    /// one pass allowance converges instead of publishing partial.
    /// The cgroup driver answers only without a run deadline (a
    /// duration run past its deadline still ends); every other
    /// driver says no and keeps the single snapshot pass. `&mut`
    /// because granting the one settle pass records the grant.
    fn snapshot_resume_pending(&mut self) -> bool {
        false
    }
    /// Service optional jobs with the sole retained native capture. The loop
    /// calls this after ring service and before the display tick. Absent native
    /// capture stays explicit; callers cannot create a second query owner.
    fn on_native_service(&mut self, _capture: Option<&mut dyn CaptureLane<Pin>>) {}
    /// Once per service tick, after the lane's own service (C5.3: the
    /// interactive dashboard draws here). It must return within a small
    /// bound: it shares the tick.
    fn on_tick(&mut self) {}
    /// Gate new work promptly when an owned publication leaves the loop.
    /// This hook must only latch the stop: no terminal I/O, new drain,
    /// publication, owner extraction or blocking disposal. The caller keeps
    /// this driver/coordinator beside the returned retained run. The loop
    /// owns the separate once-only host stop gate, including an F9 latch.
    fn on_publication_suspended(&mut self) {}
    /// Spend one cooperative credit on a retained block's owned
    /// disposition: one driver step, never a replay of the failed
    /// callback. `Pending` keeps the block; `Resolved` hands it to the
    /// loop's disposition table; `Err` keeps the block and the first error.
    /// The pass reads through `run`: a separate `&RetainedPass` cannot
    /// borrow beside `&mut run` (E0502).
    fn dispose_retained<L>(
        &mut self,
        _block: RetainedBlock,
        _run: &mut RetainedClassicRun<L>,
        _budget: &mut RetainedWorkBudget,
    ) -> Result<BlockDisposition> {
        Ok(BlockDisposition::Pending)
    }
    /// The pass loop ended (stop, deadline, cancellation or error) and
    /// the lane is about to retire: gate promptly anything the stop
    /// must fence before the (possibly slow) retirement runs. Called
    /// exactly once per run, before `Publish::Retiring`.
    fn on_stop_requested(&mut self) {}
    /// The loop ended (stop, deadline, cancellation or error): drive
    /// a begun Joint finish (if any) to terminal while its receipts
    /// are fresh — before the lane stop dispatch on the native-lane
    /// path, before the terminal commit on the scan-fallback path.
    /// Called exactly once per run, on exactly one of the two paths;
    /// drivers without a Joint finish ignore it.
    fn settle_joint_finish(&mut self) {}
    /// The lane retired and staged its stop; the final commit runs
    /// next. A driver with its own terminal evidence finalizes it
    /// here, before that commit publishes.
    fn on_lane_stopped(&mut self) {}
}

/// The collection wait below with a run-deadline check: when the deadline
/// passes while the worker still runs, the wait names the overrun once
/// (stderr in production, recorded for tests) and keeps servicing while the
/// worker publishes progress — abandoning the detached worker, so the run
/// publishes prior passes with a named gap instead of hanging, only after
/// `stall_window` without movement. An operator stop abandons after the
/// short `grace` regardless of progress, so Ctrl-C ends the run with output.
/// When the worker cannot be spawned, the wait refuses with `SpawnFailed`
/// instead of running the job inline (a trigger could land mid-run); only
/// the statically-unarmed wait below keeps the inline fallback.
#[allow(clippy::too_many_arguments)] // One bounded wait over the job, tick, triggers, bounds and sink.
pub(crate) fn collect_off_thread_with_deadline<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
    progress: &CollectionProgress,
) -> CollectionOutcome<T> {
    collect_off_thread_inner(
        job,
        tick,
        service,
        deadline,
        stop,
        grace,
        stall_window,
        progress,
        false,
    )
}

/// Whether the last wait named a passed deadline (tests drain it).
#[cfg(test)]
pub(crate) fn take_collection_deadline_noted_for_test() -> bool {
    collection_deadline_test::take_noted()
}

/// Test hook: records the refused-collection stderr line (cfg(test), like
/// `collection_deadline_test` above: production still writes the line to
/// stderr; tests read the record instead of the FD).
#[cfg(test)]
pub(crate) mod spawn_failure_line_test {
    use std::cell::RefCell;

    thread_local! {
        static LINE: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub(crate) fn record(line: String) {
        LINE.with(|recorded| *recorded.borrow_mut() = Some(line));
    }

    pub(crate) fn take_recorded() -> Option<String> {
        LINE.with(|recorded| recorded.borrow_mut().take())
    }
}

/// Runs `job` on an owned worker thread and calls `service` every `tick`
/// until its result arrives (C5.7, ruling D8): the lifecycle ring is
/// serviced while the scope is collected, not only between passes. The
/// result crosses back over a channel; the worker owns everything it reads.
/// The statically-unarmed wait: no deadline and a never-true stop, so no
/// trigger can ever arrive. A worker that cannot be spawned runs `job` here
/// instead (exactly a direct call); a worker panic resumes here; the value
/// always crosses back. Test-only by construction: production waits check
/// the deadline, so the inline fallback is unreachable from run loops.
#[cfg(test)]
pub(crate) fn collect_off_thread<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    tick: Duration,
    service: &mut dyn FnMut(),
) -> T {
    let progress = CollectionProgress::new();
    match collect_off_thread_inner(
        job,
        tick,
        service,
        None,
        &|| false,
        Duration::MAX,
        Duration::MAX,
        &progress,
        true,
    ) {
        CollectionOutcome::Completed(value) => value,
        CollectionOutcome::Abandoned(_) => {
            unreachable!("no stop or deadline can trigger abandonment")
        }
        CollectionOutcome::SpawnFailed => {
            unreachable!("the unarmed wait inlines on spawn failure")
        }
    }
}

/// The shared wait above with the legacy end: the sent value is reaped as
/// is, and a worker panic resumes on the waiter. `inline_on_spawn_failure`
/// keeps the statically-unarmed wait's inline fallback (see the shared
/// wait); armed waits refuse a failed spawn instead.
#[allow(clippy::too_many_arguments)] // One bounded wait over the job, tick, triggers, bounds and sink.
pub(super) fn collect_off_thread_inner<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    tick: Duration,
    service: &mut dyn FnMut(),
    deadline: Option<Instant>,
    stop: &dyn Fn() -> bool,
    grace: Duration,
    stall_window: Duration,
    progress: &CollectionProgress,
    // True only for the statically-unarmed wait (no deadline, never-true
    // stop): no trigger can ever arrive there, so running inline on spawn
    // failure is exactly a direct call. Armed waits always refuse instead.
    inline_on_spawn_failure: bool,
) -> CollectionOutcome<T> {
    wait_for_collection(
        job,
        "p11scope-collect",
        tick,
        service,
        deadline,
        stop,
        grace,
        stall_window,
        progress,
        inline_on_spawn_failure,
        |end| match end {
            WorkerEnd::Value(value, worker) => {
                // The worker sent, so it is exiting; the join reaps it.
                let _ = worker.join();
                value
            }
            WorkerEnd::Gone(worker) => match worker.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => unreachable!("the worker sends its result before it ends"),
            },
        },
    )
}

pub(super) fn worker_spawn_test_failure() -> bool {
    #[cfg(test)]
    {
        worker_spawn_test::take_failure()
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Test hook: overrides the no-progress window the run loop passes to
/// collection waits (cfg(test) like `worker_spawn_test`; production
/// always reads the named constant). Scoped, so a set window cannot
/// leak into another test on a reused thread.
#[cfg(test)]
pub(crate) mod collection_stall_window_test {
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        static WINDOW: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    struct Restore(Option<Duration>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WINDOW.with(|window| window.set(self.0));
        }
    }

    pub(crate) fn with_window<R>(window: Duration, run: impl FnOnce() -> R) -> R {
        let old = WINDOW.with(|w| w.replace(Some(window)));
        let _restore = Restore(old);
        run()
    }

    pub(crate) fn window_or(default: Duration) -> Duration {
        WINDOW.with(|window| window.get().unwrap_or(default))
    }
}
