//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

pub(super) enum PublicationWait {
    Published,
    Stopped(ZeroPassCause),
}

pub(super) fn publication_stop_cause(
    control: Option<&CollectionControl>,
    clock: &LoopClock<'_>,
) -> Option<ZeroPassCause> {
    if let Some(cause) = clock.stop_cause() {
        if cause == ZeroPassCause::OperatorStop
            && let Some(control) = control
        {
            control.cancel();
        }
        return Some(cause);
    }
    control.and_then(|control| match control.check() {
        Err(scopekit_cgroup::walk::CollectionStop::OperatorStop) => {
            Some(ZeroPassCause::OperatorStop)
        }
        Err(scopekit_cgroup::walk::CollectionStop::Deadline) => Some(ZeroPassCause::Deadline),
        Ok(()) => None,
    })
}

/// The running lane's acquisition handle for one driver call:
/// `Some` exactly while the lane's capture is active.
pub(super) fn lane_acquisition<Pin, L: CaptureLane<Pin>>(
    lane: &mut Option<NativeLane<L>>,
) -> Option<&mut dyn ImageAcquisition> {
    lane.as_mut()
        .and_then(|lane| lane.capture.image_acquisition())
}

/// The retained run's acquisition handle for one disposal call,
/// across its live/stopping/stopped lane states.
pub(super) fn retained_acquisition<Pin, L: CaptureLane<Pin>>(
    native: &mut Option<RetainedNative<L>>,
) -> Option<&mut dyn ImageAcquisition> {
    match native.as_mut() {
        Some(RetainedNative::Live(lane)) => lane.capture.image_acquisition(),
        Some(RetainedNative::Stopping(stop)) => stop.lane.capture.image_acquisition(),
        Some(RetainedNative::Stopped(stopped)) => stopped.capture.image_acquisition(),
        None => None,
    }
}

/// Pending work services the same owner but holds new native quanta under
/// the collection bounds. It cannot stage fresh inputs into an unfinished
/// revision. The next ordinary hook or terminal owner stages them once.
pub(super) fn wait_for_publication<Pin, D, L>(
    driver: &mut D,
    lane: &mut Option<NativeLane<L>>,
    clock: &LoopClock<'_>,
    control: Option<&CollectionControl>,
    mut engine_changed: bool,
    check_before_first_poll: bool,
) -> Result<PublicationWait>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    if check_before_first_poll && let Some(cause) = publication_stop_cause(control, clock) {
        return Ok(PublicationWait::Stopped(cause));
    }
    let mut schedule = TickSchedule::starting(crate::clock::now(), clock.tick);
    loop {
        match driver.poll_commit_with_acquisition(engine_changed, lane_acquisition(lane))? {
            PassCommitProgress::Published => return Ok(PublicationWait::Published),
            PassCommitProgress::Pending => engine_changed = false,
        }
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        crate::clock::sleep(schedule.wait(crate::clock::now()));
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        if let Some(lane) = lane.as_mut() {
            // The stop was checked immediately above (a pending stop
            // returns before the tick), so this tick still extends. A
            // stop landing mid-tick is one bounded quantum by
            // construction — check-then-act without a lock.
            lane.collecting_tick(true);
        }
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        driver.on_native_service(
            lane.as_mut()
                .map(|lane| &mut lane.capture as &mut dyn CaptureLane<Pin>),
        );
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        driver.on_tick_with_acquisition(lane_acquisition(lane));
        if let Some(cause) = publication_stop_cause(control, clock) {
            return Ok(PublicationWait::Stopped(cause));
        }
        schedule.advance(crate::clock::now());
    }
}

pub(crate) fn run_classic_finalizing<Pin, D, L>(
    driver: &mut D,
    mut lane: Option<NativeLane<L>>,
    clock: &LoopClock<'_>,
    initial_error: Option<anyhow::Error>,
    publish: &mut dyn FnMut(&mut D, Publish<'_>) -> Result<()>,
) -> ClassicOutcome<L>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    // A PID/System stop latched in-loop (F9): the post-loop host gate is
    // then skipped, so the host still stops exactly once per run.
    let mut stop_latched = false;
    // A pass collection abandoned mid-loop (B1/B121): the terminal path
    // publishes its named gap instead of the zero-pass diagnostic (whose
    // generic text would contradict the abandonment's own record).
    // Set when a pass collection neither completed nor was discarded: the
    // worker was abandoned (wedged past a trigger), or no worker could be
    // spawned at all. Either way the run staged that pass's own gap, so the
    // terminal suppresses the generic zero-pass text and publishes the gap.
    let mut abandoned_collection = false;
    // The zero-pass diagnostic's inputs, hoisted out of the loop body:
    // completed passes, the first latch's cause, completed collections
    // discarded past the stop, and the loop's start time.
    let mut passes: u64 = 0;
    let mut stop_cause: Option<ZeroPassCause> = None;
    let mut discarded_collections: u64 = 0;
    let loop_start = crate::clock::now();
    let mut retained_pass: Option<(RetainedPass, Option<CollectionControl>)> = None;
    let mut retained_block = None;
    let running = match initial_error {
        Some(error) => {
            if driver.publication_pending() {
                let control = driver.collection_control();
                stop_cause = publication_stop_cause(control.as_ref(), clock);
                retained_pass = Some((RetainedPass::BeforeCollection, control));
            }
            Err(error)
        }
        None => (|| -> Result<()> {
            let mut rescan = false;
            loop {
                let control = driver.collection_control();
                // A previous service hook can leave an owned publication
                // pending before a new pass exists. Resolve or return that
                // owner before cancellation's diagnostic commit, recovery
                // accounting, collector creation or any fresh native work.
                if driver.publication_pending() {
                    match wait_for_publication(
                        driver,
                        &mut lane,
                        clock,
                        control.as_ref(),
                        false,
                        true,
                    ) {
                        Ok(PublicationWait::Published) => {}
                        Ok(PublicationWait::Stopped(cause)) => {
                            stop_cause.get_or_insert(cause);
                            retained_pass = Some((RetainedPass::BeforeCollection, control));
                            return Ok(());
                        }
                        Err(error) => {
                            retained_block = Some(RetainedBlock::Publication);
                            retained_pass = Some((RetainedPass::BeforeCollection, control));
                            return Err(error);
                        }
                    }
                }
                if let Some(control) = &control
                    && latch_collection_stop(control, clock)
                {
                    if passes == 0 {
                        let reason = match control.check() {
                            Err(scopekit_cgroup::walk::CollectionStop::OperatorStop) => {
                                "operator stop"
                            }
                            Err(scopekit_cgroup::walk::CollectionStop::Deadline) => {
                                "collection deadline"
                            }
                            Ok(()) => unreachable!("collection cancellation is sticky"),
                        };
                        driver.host().note_scope_gap(
                            "cgroup collection cancelled before launch".into(),
                            reason.into(),
                        );
                        driver.commit(false)?;
                    }
                    break;
                }
                // A requested stop wins before a pass starts. Scoped
                // startup honors it above; PID/System have no collection
                // control to latch, so the loop gates the host itself
                // (F9) and runs zero passes — the old legacy behavior
                // always ran pass 0.
                if control.is_none()
                    && let Some(cause) = clock.stop_cause()
                {
                    stop_cause.get_or_insert(cause);
                    driver.host().stop_coordinator();
                    stop_latched = true;
                    break;
                }
                if passes > 0 && clock.ending() && !driver.snapshot_resume_pending() {
                    break;
                }
                // A granted recovery rescan counts once its pass really starts.
                if std::mem::take(&mut rescan)
                    && let Some(lane) = lane.as_mut()
                {
                    lane.begin_recovery_rescan();
                }
                let now = now_ns();
                let job = driver.collector();
                // The job's worker control can differ from the run
                // control (a deadline-decoupled pass-0 fork): an
                // operator stop must latch both, so the worker still
                // cancels promptly while the run deadline only ends
                // the run past this pass.
                let worker_control = match &job {
                    CollectJob::Cgroup { control, .. } => Some(control.clone()),
                    CollectJob::Legacy { .. } => None,
                };
                // The ring first, then the display (C5.3): on a fixed-rate schedule,
                // so the draw never delays the next ring service.
                // The no-progress window for the deadline path (tests
                // override it; production uses the named constant).
                let stall_window = stall_window_or_default(COLLECTION_NO_PROGRESS_WINDOW);
                let outcome = collect_job_off_thread(
                    job,
                    clock.collection_tick,
                    &mut || {
                        if let Some(lane) = lane.as_mut() {
                            // F9: a stop or deadline latches below, after
                            // the tick — so the tick itself must not start
                            // new work once either pends. The drain still
                            // runs; only the extend is gated.
                            let extend = collection_tick_may_extend(
                                clock,
                                control.as_ref(),
                                worker_control.as_ref(),
                            );
                            lane.collecting_tick(extend);
                        }
                        driver.on_native_service(
                            lane.as_mut()
                                .map(|lane| &mut lane.capture as &mut dyn CaptureLane<Pin>),
                        );
                        driver.on_tick_with_acquisition(lane_acquisition(&mut lane));
                        if let Some(control) = &control {
                            latch_collection_stop(control, clock);
                        }
                        // A returned worker's collection has its stop
                        // state frozen: a later stop ends the run, not
                        // that collection.
                        if let Some(worker) = &worker_control
                            && !worker.worker_returned()
                        {
                            latch_collection_stop(worker, clock);
                        }
                    },
                    clock.deadline,
                    clock.stop,
                    COLLECTION_ABANDON_GRACE,
                    stall_window,
                );
                let collected = match outcome {
                    CollectionOutcome::Completed(collected) => collected,
                    CollectionOutcome::SpawnFailed => {
                        // No worker ever existed: the pass collection never
                        // started, so there is nothing to detach. Refuse with
                        // a named gap and end the run with prior passes (never
                        // run the job inline on the loop thread, where a
                        // trigger landing mid-run could not abandon it).
                        abandoned_collection = true;
                        driver.host().note_scope_gap(
                            SPAWN_FAILED_COLLECTION_SUBJECT.into(),
                            spawn_failed_collection_reason(passes),
                        );
                        if let Some(control) = &control {
                            latch_collection_stop(control, clock);
                        } else {
                            driver.host().stop_coordinator();
                            stop_latched = true;
                        }
                        break;
                    }
                    CollectionOutcome::Abandoned(cause) => {
                        // B1/B121: the worker wedged past a stop plus the
                        // grace, or past the deadline without progress for
                        // the stall window. It is detached already; publish
                        // prior passes with a named gap and end the run
                        // (never hang, never lose completed data).
                        abandoned_collection = true;
                        stop_cause.get_or_insert(match cause {
                            CollectionAbandonCause::OperatorStop => ZeroPassCause::OperatorStop,
                            CollectionAbandonCause::Deadline => ZeroPassCause::Deadline,
                        });
                        let bound = match cause {
                            CollectionAbandonCause::OperatorStop => COLLECTION_ABANDON_GRACE,
                            CollectionAbandonCause::Deadline => stall_window,
                        };
                        driver.host().note_scope_gap(
                            ABANDONED_COLLECTION_SUBJECT.into(),
                            abandoned_collection_reason(cause, passes, bound),
                        );
                        if let Some(control) = &control {
                            latch_collection_stop(control, clock);
                        } else {
                            driver.host().stop_coordinator();
                            stop_latched = true;
                        }
                        break;
                    }
                };
                if let Some(control) = &control {
                    latch_collection_stop(control, clock);
                }
                // A tick may have started a publication during collection.
                // Keep this exact returned value before apply/native hooks;
                // cancellation cannot turn its original pins into a discard.
                if driver.publication_pending() {
                    match wait_for_publication(
                        driver,
                        &mut lane,
                        clock,
                        control.as_ref(),
                        false,
                        true,
                    ) {
                        Ok(PublicationWait::Published) => {}
                        Ok(PublicationWait::Stopped(cause)) => {
                            stop_cause.get_or_insert(cause);
                            retained_pass = Some((
                                RetainedPass::Collected {
                                    collected,
                                    scan_now_ns: now,
                                },
                                control,
                            ));
                            return Ok(());
                        }
                        Err(error) => {
                            retained_block = Some(RetainedBlock::Publication);
                            retained_pass = Some((
                                RetainedPass::Collected {
                                    collected,
                                    scan_now_ns: now,
                                },
                                control,
                            ));
                            return Err(error);
                        }
                    }
                }
                // P1-2: the stop landed during this pass's collection on
                // a run with no completed pass yet. The completed
                // collection still applies — scan-only, below — instead
                // of discarding into an empty view.
                let mut stopped_before_apply: Option<ZeroPassCause> = None;
                if control.is_none()
                    && let Some(cause) = clock.stop_cause()
                {
                    if passes == 0 {
                        // Owner rule 2026-11-09: a completed collection is
                        // scan-valid data (modules + callers shown, counts
                        // never attached). Attaching after the stop stays
                        // blocked (F9): the pass applies through
                        // ScanOnlyIdentity, the host gates right after
                        // apply (stopped_in_apply), the stopped native
                        // half stages no new extension, and the loop
                        // breaks after this pass publishes.
                        stop_cause.get_or_insert(cause);
                        stopped_before_apply = Some(cause);
                    } else {
                        // The ordinary trailing discard: results exist, so
                        // the stopped pass stays silent. The diagnostic
                        // counts discards only when no pass completed, and
                        // the dropped catalog's unadmitted provider
                        // newcomers leave a named gap.
                        stop_cause.get_or_insert(cause);
                        discarded_collections += 1;
                        driver.host().note_discarded_collection(&collected);
                        driver.host().stop_coordinator();
                        stop_latched = true;
                        break;
                    }
                }
                // The cgroup twin of P1-2 (owner rule 2026-11-09): the
                // stop landed during (deadline, decoupled for pass 0) or
                // just after (any stop) pass 0's collection, which
                // completed. The completed collection still applies
                // below instead of discarding into an empty view, with
                // the same stopped-before-attach marker on a live lane.
                // Attaching after the stop stays blocked: the cgroup
                // commit hooks already refuse extension past a latched
                // stop, and the run breaks after this pass publishes.
                // Any other cancelled collection keeps today's path (no
                // marker here; the transaction gap names it at commit).
                if control.is_some()
                    && passes == 0
                    && let Some(cause) = clock.stop_cause()
                    && matches!(
                        &collected,
                        CollectedPass::Cgroup(Ok(collection))
                            if collection.outcome()
                                == crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete
                    )
                {
                    stop_cause.get_or_insert(cause);
                    if lane.is_some() {
                        driver.host().note_scope_gap(
                            STOPPED_BEFORE_ATTACH_SUBJECT.into(),
                            format!(
                                "{} ({} elapsed); the completed collection applied scan-only: \
                                 modules and callers shown, counts not attached",
                                ZeroPassStop::cause_event(cause, true),
                                elapsed_secs_2dp(crate::clock::elapsed(&loop_start)),
                            ),
                        );
                    }
                }
                // Data-always scan-only: an operator
                // stop during pass-0's collection still publishes the
                // members scanned so far. The commit below takes the
                // scan-only path (no permits, no attach); a live lane
                // names stopped-before-attach beside the rows. An empty
                // partial (nothing scanned) keeps today's path above.
                if control.is_some()
                    && passes == 0
                    && let Some(cause) = clock.stop_cause()
                    && matches!(
                        &collected,
                        CollectedPass::Cgroup(Ok(collection))
                            if collection.outcome()
                                == crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Cancelled(
                                    scopekit_cgroup::walk::CollectionStop::OperatorStop,
                                )
                                && !collection.scan_only_observed().is_empty()
                    )
                {
                    stop_cause.get_or_insert(cause);
                    if lane.is_some() {
                        driver.host().note_scope_gap(
                            STOPPED_BEFORE_ATTACH_SUBJECT.into(),
                            format!(
                                "{} ({} elapsed); the partial collection applied scan-only: \
                                 scanned modules and callers shown, counts not attached",
                                ZeroPassStop::cause_event(cause, true),
                                elapsed_secs_2dp(crate::clock::elapsed(&loop_start)),
                            ),
                        );
                    }
                }
                let mut report = if let Some(cause) = stopped_before_apply {
                    // The kept pass-0 collection: scan-only, so no native
                    // binding can stage from it (ScanOnlyIdentity yields
                    // no images and no cookies). A live lane that never
                    // attached names that in the gap beside the rows; a
                    // scan run's pass needs no marker (it never attaches
                    // by design).
                    if lane.is_some() {
                        driver.host().note_scope_gap(
                            STOPPED_BEFORE_ATTACH_SUBJECT.into(),
                            format!(
                                "{} ({} elapsed); the completed collection applied scan-only: \
                                 modules and callers shown, counts not attached",
                                ZeroPassStop::cause_event(cause, true),
                                elapsed_secs_2dp(crate::clock::elapsed(&loop_start)),
                            ),
                        );
                    }
                    driver.apply(collected, &mut ScanOnlyIdentity, now)?
                } else {
                    match lane.as_mut() {
                        Some(lane) => {
                            // Probes set since the last pass first: the scan
                            // is set against them.
                            lane.flush_tick_progress(driver.host());
                            driver.apply(collected, lane.identity(), now)?
                        }
                        None => driver.apply(collected, &mut ScanOnlyIdentity, now)?,
                    }
                };
                // A stop that landed during apply latches before the
                // pass's native half: the already-applied owned drain
                // still stages and commits below, but no NEW target
                // extension or successor admission starts after it (F9).
                let stopped_in_apply = control.is_none() && clock.stop_requested();
                if stopped_in_apply {
                    driver.host().stop_coordinator();
                    stop_latched = true;
                }
                if let Some(lane) = lane.as_mut() {
                    report.events.extend(if control.is_some() {
                        lane.before_cgroup_commit(driver.host())
                    } else if stopped_in_apply {
                        lane.after_pass_stopped(driver.host())
                    } else {
                        lane.after_pass(driver.host())
                    });
                }
                if let Some(control) = &control {
                    latch_collection_stop(control, clock);
                }
                match wait_for_publication(
                    driver,
                    &mut lane,
                    clock,
                    control.as_ref(),
                    report.engine_changed,
                    false,
                ) {
                    Ok(PublicationWait::Published) => {}
                    Ok(PublicationWait::Stopped(cause)) => {
                        stop_cause.get_or_insert(cause);
                        retained_pass = Some((
                            RetainedPass::Applied {
                                report,
                                phase: AppliedPassPhase::FirstCommit,
                            },
                            control,
                        ));
                        return Ok(());
                    }
                    Err(error) => {
                        retained_block = Some(RetainedBlock::Publication);
                        retained_pass = Some((
                            RetainedPass::Applied {
                                report,
                                phase: AppliedPassPhase::FirstCommitAttempted,
                            },
                            control,
                        ));
                        return Err(error);
                    }
                }
                if let Some(scoped_control) = &control {
                    // First publication is complete, independent of any
                    // readiness flag. A failing completion may already have
                    // moved cgroup ownership and mutated the original report.
                    // Record that once-only boundary explicitly and return
                    // the same owner; never retry it or enter legacy stop.
                    if let Err(error) = driver.finish_pass(&mut report) {
                        retained_block = Some(RetainedBlock::ScopedCompletion);
                        retained_pass = Some((
                            RetainedPass::Applied {
                                report,
                                phase: AppliedPassPhase::ScopedCompletionFailed,
                            },
                            control,
                        ));
                        return Err(error);
                    }
                    if !latch_collection_stop(scoped_control, clock)
                        && let Some(lane) = lane.as_mut()
                    {
                        report
                            .events
                            .extend(lane.after_cgroup_commit(driver.host()));
                    }
                    // No pending scoped transaction remains here. This commits
                    // delayed receipt/native facts without rerunning collection.
                    match wait_for_publication(
                        driver,
                        &mut lane,
                        clock,
                        control.as_ref(),
                        false,
                        false,
                    ) {
                        Ok(PublicationWait::Published) => {}
                        Ok(PublicationWait::Stopped(cause)) => {
                            stop_cause.get_or_insert(cause);
                            retained_pass = Some((
                                RetainedPass::Applied {
                                    report,
                                    phase: AppliedPassPhase::ScopedReceipts,
                                },
                                control,
                            ));
                            return Ok(());
                        }
                        Err(error) => {
                            retained_block = Some(RetainedBlock::Publication);
                            retained_pass = Some((
                                RetainedPass::Applied {
                                    report,
                                    phase: AppliedPassPhase::ScopedReceiptsAttempted,
                                },
                                control,
                            ));
                            return Err(error);
                        }
                    }
                }
                passes += 1;
                // Publication time is sampled AFTER collection, refresh, and
                // commit: rows this pass stamped (rows_read_ns) must not read as
                // the future to the presentation clock, or a rising count reads
                // Quiet live. Scan semantics keep the pass-start `now`.
                let published_ns = now_ns();
                publish(
                    driver,
                    Publish::Pass {
                        report: &report,
                        now_ns: published_ns,
                    },
                )?;
                if stopped_in_apply {
                    // The applied pass published; the latched stop ends
                    // the run before any new sleep, tick, or pass work.
                    // The owned stop drain still runs after the loop.
                    break;
                }
                rescan = lane.as_mut().is_some_and(NativeLane::take_recovery_rescan);
                let next = if rescan {
                    crate::clock::now()
                } else {
                    crate::clock::now() + clock.interval
                };
                let mut schedule = TickSchedule::starting(crate::clock::now(), clock.tick);
                let mut cancelled_in_sleep = false;
                loop {
                    // A pending publication also wins over deadline/stop
                    // escapes. There is no new report to own at this point.
                    if driver.publication_pending() {
                        match wait_for_publication(
                            driver,
                            &mut lane,
                            clock,
                            control.as_ref(),
                            false,
                            true,
                        ) {
                            Ok(PublicationWait::Published) => {}
                            Ok(PublicationWait::Stopped(cause)) => {
                                stop_cause.get_or_insert(cause);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Ok(());
                            }
                            Err(error) => {
                                retained_block = Some(RetainedBlock::Publication);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Err(error);
                            }
                        }
                    }
                    let now = crate::clock::now();
                    if clock.ending()
                        || now >= next
                        || control
                            .as_ref()
                            .is_some_and(|control| control.check().is_err())
                    {
                        break;
                    }
                    crate::clock::sleep(schedule.wait(now).min(next - now));
                    // A stop that landed during the sleep latches before
                    // the tick: no tick work stages on an unstopped host
                    // after cancellation (F9). The owned stop drain still
                    // runs after the loop.
                    if control.is_none() && clock.stop_requested() {
                        driver.host().stop_coordinator();
                        stop_latched = true;
                        cancelled_in_sleep = true;
                        break;
                    }
                    // A scoped cancellation that landed during the sleep ends
                    // the wait before the tick: no attach or staging starts
                    // after cancellation (F9). The run then ends through
                    // the cancelled-collection path, as when the top of
                    // the loop observes it.
                    if control
                        .as_ref()
                        .is_some_and(|control| control.check().is_err())
                    {
                        break;
                    }
                    // The ring first, then the display; the schedule is fixed-rate,
                    // so the draw never delays the next ring service.
                    if let Some(lane) = lane.as_mut() {
                        lane.tick(driver.host());
                    }
                    driver.on_native_service(
                        lane.as_mut()
                            .map(|lane| &mut lane.capture as &mut dyn CaptureLane<Pin>),
                    );
                    driver.on_tick_with_acquisition(lane_acquisition(&mut lane));
                    // This is the actual between-pass producer of Pending.
                    // Do not run another native staging tick or leave through
                    // a clock/control stop before returning its same owner.
                    if driver.publication_pending() {
                        match wait_for_publication(
                            driver,
                            &mut lane,
                            clock,
                            control.as_ref(),
                            false,
                            true,
                        ) {
                            Ok(PublicationWait::Published) => {}
                            Ok(PublicationWait::Stopped(cause)) => {
                                stop_cause.get_or_insert(cause);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Ok(());
                            }
                            Err(error) => {
                                retained_block = Some(RetainedBlock::Publication);
                                retained_pass = Some((RetainedPass::BeforeCollection, control));
                                return Err(error);
                            }
                        }
                    }
                    if let Some(control) = &control {
                        latch_collection_stop(control, clock);
                    }
                    schedule.advance(crate::clock::now());
                }
                if cancelled_in_sleep {
                    break;
                }
            }
            Ok(())
        })(),
    };
    let mut error = running.err();
    if let Some((pass, control)) = retained_pass {
        // Gate only. The old on_stop_requested callback starts terminal I/O,
        // and stop_after_error performs a fresh drain/commit. Neither can
        // consume this unfinished pass. The caller must keep its SAME
        // driver/coordinator with every original owner returned here.
        driver.on_publication_suspended();
        if !stop_latched {
            driver.host().stop_coordinator();
        }
        return ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(RetainedClassicRun {
                block: retained_block.or(match &pass {
                    RetainedPass::Collected { .. } => Some(RetainedBlock::Collected),
                    RetainedPass::Applied {
                        phase: AppliedPassPhase::ScopedCompletionFailed,
                        ..
                    } => Some(RetainedBlock::ScopedCompletion),
                    _ => None,
                }),
                pass,
                native: lane.map(RetainedNative::Live),
                control,
                completed_passes: passes,
                discarded_collections,
                elapsed: crate::clock::elapsed(&loop_start),
                stop_cause,
                host_stopped: true,
                terminal_callback_error: None,
                loop_started_at: loop_start,
                service: RetainedServiceCursor::Poll,
                terminal_zero_pass: None,
            }),
        };
    }
    if let Some(error) = &error {
        driver
            .host()
            .note_scope_gap("inventory capture failed".into(), format!("{error:#}"));
    }
    // The loop ended: gate promptly, before any (possibly slow)
    // retirement. A scan run gates too: a refused native lane never
    // implies a refused semantic lane elsewhere.
    driver.on_stop_requested();
    // The host gate runs with the driver's: terminal EXEC records retire
    // without minting successors, while terminal staging still drains.
    // A PID/System stop already latched in-loop stays single: the loop
    // stops its host exactly once per run.
    if !stop_latched {
        driver.host().stop_coordinator();
    }
    // A silent F9 zero-pass stop now reads as what it is: one scope gap
    // here plus one stderr line from the outcome at the finalizer — both
    // informational, exit 0 and schemas unchanged. Error runs keep only
    // their failure gap, and a trailing discard after published passes
    // stays silent. An abandoned collection owns its zero-pass story
    // through its own named gap instead (the generic "before pass 0
    // started / no collection ran" text would contradict the abandonment
    // mid-collection). Covers the scan-only return below and both
    // cancelled-startup branches (scoped reads the control's sticky
    // latch; the stop callback itself is never re-queried).
    let zero_pass = if error.is_none() && passes == 0 && !abandoned_collection {
        let elapsed = crate::clock::elapsed(&loop_start);
        if stop_latched {
            stop_cause.map(|cause| ZeroPassStop {
                cause,
                discarded: discarded_collections,
                elapsed,
            })
        } else if let Some(control) = driver.collection_control()
            && let Err(stop) = control.check()
        {
            Some(ZeroPassStop {
                cause: match stop {
                    scopekit_cgroup::walk::CollectionStop::OperatorStop => {
                        ZeroPassCause::OperatorStop
                    }
                    scopekit_cgroup::walk::CollectionStop::Deadline => ZeroPassCause::Deadline,
                },
                discarded: discarded_collections,
                elapsed,
            })
        } else {
            None
        }
    } else {
        None
    };
    if let Some(zero) = &zero_pass {
        driver
            .host()
            .note_scope_gap(ZERO_PASS_GAP_SUBJECT.into(), zero.gap_reason());
    }
    let Some(mut lane) = lane else {
        // The stop above may have begun a Joint finish beside the
        // (absent) native lane: drive it exactly like the native-lane
        // path below, while its receipts are fresh. A settle was owed
        // exactly when a publication pends here; its terminal evidence
        // must commit like the failure and zero-pass gaps, or the
        // final view would silently drop the hold it discloses.
        let settle_owed = driver.publication_pending();
        driver.settle_joint_finish();
        // Publish the failure gap (or the zero-pass diagnostic gap, or the
        // abandonment gap) without repeating the failed scan/pass. A failed
        // publication commit must not turn the informational diagnostic
        // into a run failure: exit 0 is preserved.
        if (error.is_some() || zero_pass.is_some() || settle_owed || abandoned_collection)
            && driver.commit(false).is_err()
        {
            // The final dispatcher commits it again, or names the loss.
            driver.host().owe_tail_commit();
        }
        if zero_pass.is_some() || abandoned_collection {
            // Terminal accounting for the diagnostic gap: it streams
            // under this final marker (zero scan counts, `final: true`),
            // so `new_gaps` still sums to every streamed gap without
            // claiming a completed pass. Best-effort like the commit
            // above: a failed terminal publication must not flip
            // F9-success exit 0. Error runs keep their markerless shape.
            let _ = publish(
                driver,
                Publish::Stop {
                    events: &[],
                    now_ns: now_ns(),
                },
            );
        }
        return ClassicOutcome {
            stopped: None,
            error,
            zero_pass,
            retained: None,
        };
    };
    // Tick progress buffered since the last pass joins the counts the
    // retiring line reports (and on Multi the retirement budget covers the
    // flushed endpoints); the stop's own flush then no-ops.
    lane.flush_tick_progress(driver.host());
    if let Err(next) = publish(
        driver,
        Publish::Retiring {
            attached: lane.attached,
            links: lane.retirement_load().links,
            budget: lane.windows.retirement_budget(lane.retirement_load()),
        },
    ) {
        if error.is_none() {
            driver
                .host()
                .note_scope_gap("inventory capture failed".into(), format!("{next:#}"));
        }
        error.get_or_insert(next);
    }
    // A begun Joint finish settles before the (possibly slow) native
    // retirement: its receipts are fresh here, and the lane must be
    // terminal before the final commit and cleanup below.
    driver.settle_joint_finish();
    let stopped = if error.is_some() {
        lane.stop_after_error(driver.host(), clock.second_stop)
    } else if lane.passes == 0
        && let Some(control) = driver.collection_control()
        && control.check().is_err()
    {
        lane.stop_cancelled_scoped_startup(driver.host(), &control, clock.second_stop)
    } else if lane.passes == 0 && stop_latched {
        lane.stop_cancelled_unscoped_startup(driver.host(), clock.second_stop)
    } else {
        lane.stop(driver.host(), clock.second_stop)
    };
    // The driver's own terminal evidence finalizes before the commit
    // below publishes it beside the lane's stop.
    driver.on_lane_stopped();
    if let Err(next) = driver.commit(false) {
        error.get_or_insert(next);
    }
    if let Err(next) = publish(
        driver,
        Publish::Stop {
            events: &stopped.events,
            now_ns: now_ns(),
        },
    ) {
        error.get_or_insert(next);
    }
    ClassicOutcome {
        stopped: Some(stopped),
        error,
        zero_pass,
        retained: None,
    }
}

pub(super) fn latch_collection_stop(control: &CollectionControl, clock: &LoopClock<'_>) -> bool {
    if (clock.stop)() {
        control.cancel();
    }
    control.check().is_err()
}

/// Whether a collection tick may extend the backlog (F9): only while no
/// stop or deadline pends on the run clock and neither the run control
/// nor the worker control reports a cancellation. A returned worker's
/// collection has its stop state frozen, so it never blocks the extend.
pub(super) fn collection_tick_may_extend(
    clock: &LoopClock<'_>,
    control: Option<&CollectionControl>,
    worker_control: Option<&CollectionControl>,
) -> bool {
    clock.stop_cause().is_none()
        && control.is_none_or(|control| control.check().is_ok())
        && worker_control.is_none_or(|worker| worker.worker_returned() || worker.check().is_ok())
}
