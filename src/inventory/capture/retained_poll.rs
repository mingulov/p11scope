//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture.rs

use super::*;

/// Apply the retained-block disposition table to a `Resolved` block: set the
/// next phase with its owned side effect (discard accounting, a first error,
/// the host gate, the scoped gap). Returns false for a pairing the table
/// does not cover, so the caller restores the block instead of completing
/// uncertain work.
pub(super) fn resolve_retained_block<Pin, D, L>(
    driver: &mut D,
    run: &mut RetainedClassicRun<L>,
    error: &mut Option<anyhow::Error>,
    block: RetainedBlock,
) -> bool
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    let stop_due = terminal_stop_due(&run.native, &run.terminal_zero_pass);
    match (block, &mut run.pass) {
        // P1, P3-P5, P7: the failed publication is never replayed; the
        // terminal failure gap reports the retained first error.
        (
            RetainedBlock::Publication,
            pass @ (RetainedPass::BeforeCollection
            | RetainedPass::Applied {
                phase:
                    AppliedPassPhase::FirstCommitAttempted
                    | AppliedPassPhase::ScopedReceiptsAttempted
                    | AppliedPassPhase::EmissionAttempted,
                ..
            }
            | RetainedPass::Terminal {
                phase: RetainedTerminalPhase::ScopedStartupCommitAttempted,
            }),
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FailureGap,
            };
            true
        }
        // P6: without a collection control there is no startup gap to note;
        // record that own first error, then report the failure gap.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::ScopedStartupGap,
            },
        ) if run
            .control
            .as_ref()
            .is_none_or(|control| control.check().is_ok()) =>
        {
            error.get_or_insert(anyhow!("scoped startup gap without collection control"));
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FailureGap,
            };
            true
        }
        // P8: back to the native stop, where the set error admits the error
        // disposition.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::RetiringAttempted,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::NativeStop,
            };
            true
        }
        // P9: like a published final commit, the stop emission is still due
        // while a native owner or a zero-pass diagnostic remains.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FinalCommitAttempted,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: if stop_due {
                    RetainedTerminalPhase::EmitStop
                } else {
                    RetainedTerminalPhase::Complete
                },
            };
            true
        }
        // P10: the failed stop emission never replays; the run completes
        // with its retained error.
        (
            RetainedBlock::Publication,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::EmitStopAttempted,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::Complete,
            };
            true
        }
        // C1, P2: the one place that throws a collected pass away: another
        // pass is shown already, or the publication before this one failed.
        // Dropping it releases its context (the joint raw side stays
        // untouched). Then the failure gap on error, else the zero-pass gap.
        (
            RetainedBlock::Collected | RetainedBlock::Publication,
            pass @ RetainedPass::Collected { .. },
        ) => {
            if let RetainedPass::Collected { collected, .. } = &*pass {
                driver.host().note_discarded_collection(collected);
            }
            *pass = RetainedPass::Terminal {
                phase: if error.is_some() {
                    RetainedTerminalPhase::FailureGap
                } else {
                    RetainedTerminalPhase::ZeroPassGap
                },
            };
            run.discarded_collections += 1;
            true
        }
        // S1: the mutated report is preserved without retry; note the scoped
        // gap once (leaving the phase makes a second note impossible), then
        // report the failure gap.
        (
            RetainedBlock::ScopedCompletion,
            pass @ RetainedPass::Applied {
                phase:
                    AppliedPassPhase::ScopedCompletionAttempted
                    | AppliedPassPhase::ScopedCompletionFailed,
                ..
            },
        ) => {
            let reason = error.as_ref().map_or_else(
                || "completion outcome unavailable".to_string(),
                |error| format!("{error:#}"),
            );
            driver
                .host()
                .note_scope_gap("scoped completion failed".into(), reason);
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::FailureGap,
            };
            true
        }
        // N1/N2: back to the native stop. Without a sampled stop there is
        // nothing to admit yet; with one, gate the host once when needed. A
        // selected but refused admission records its own first error, which
        // then admits the error disposition.
        (
            RetainedBlock::Native,
            RetainedPass::Terminal {
                phase: RetainedTerminalPhase::NativeStop,
            },
        ) => {
            let Some(RetainedNative::Live(lane)) = run.native.as_ref() else {
                return true;
            };
            match select_native_stop_disposition(
                lane,
                error.is_some(),
                run.stop_cause,
                run.host_stopped,
            ) {
                None if run.stop_cause.is_none() => false,
                None => {
                    if !run.host_stopped {
                        driver.host().stop_coordinator();
                        run.host_stopped = true;
                    }
                    true
                }
                Some(disposition) => {
                    if !lane.finite_stop_admissible(disposition, run.control.as_ref()) {
                        error.get_or_insert(anyhow!("native stop admission refused"));
                    }
                    true
                }
            }
        }
        // N3: a live native owner at completion returns to the native stop;
        // the capture is never dropped there.
        (
            RetainedBlock::Native,
            pass @ RetainedPass::Terminal {
                phase: RetainedTerminalPhase::Complete,
            },
        ) => {
            *pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::NativeStop,
            };
            true
        }
        // No table row covers this pairing: keep the block.
        _ => false,
    }
}

/// One retained-loop hold quantum (NB5): drains a bounded lifecycle
/// quantum into the lane's held batches when both shared caps still
/// have room (lifecycle plus INFO shells). True when it drained.
pub(super) fn hold_native_quantum<Pin, L>(
    lane: &mut NativeLane<L>,
    rows: usize,
    deadline: Instant,
) -> bool
where
    L: CaptureLane<Pin>,
{
    let room = lane.windows.held_records.saturating_sub(lane.held_records);
    if room == 0 || lane.batches_held() >= lane.windows.held_batches {
        return false;
    }
    let window = ReadWindow::new(rows.min(room).max(1), deadline)
        .expect("positive room in the original held-record bound");
    let batch = lane.drain_within(window);
    lane.held_records += batch.records.len();
    lane.held.push(batch);
    true
}

/// The first pass a stop caught behind an unfinished publication goes in now,
/// as in the running loop: a list, no hooks. The host stops right after it.
fn apply_waiting_first_pass<Pin, D, L>(
    driver: &mut D,
    run: &mut RetainedClassicRun<L>,
) -> Result<()>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    let failed = RetainedPass::Terminal {
        phase: RetainedTerminalPhase::FailureGap,
    };
    let RetainedPass::Collected {
        collected,
        scan_now_ns,
    } = std::mem::replace(&mut run.pass, failed)
    else {
        unreachable!("only a collected pass waits to be applied");
    };
    if let (Some(cause), Some(_)) = (run.stop_cause, &run.native) {
        note_stopped_first_pass(driver, &collected, cause, run.elapsed);
    }
    let applied = driver.apply(collected, &mut ScanOnlyIdentity, scan_now_ns);
    driver.host().stop_coordinator();
    run.host_stopped = true;
    let mut report = applied?;
    if let Some(RetainedNative::Live(lane)) = run.native.as_mut() {
        report.events.extend(if run.control.is_some() {
            lane.before_cgroup_commit(driver.host())
        } else {
            lane.after_pass_stopped(driver.host())
        });
    }
    run.pass = RetainedPass::Applied {
        report,
        phase: AppliedPassPhase::NewlyApplied,
    };
    Ok(())
}

/// Service an already gated, retained run for one finite cooperative slice.
/// The same driver/coordinator must remain beside every returned owner. This
/// never launches another collector or invents a disposition for a failed
/// callback. A deadline limits which actions start; callbacks are not preempted.
/// The phase-aware driver must restrict its service/terminal hooks to the
/// original owned work after suspension; this grants no fresh admission.
pub(crate) fn poll_retained_classic<Pin, D, L>(
    driver: &mut D,
    mut run: RetainedClassicRun<L>,
    mut error: Option<anyhow::Error>,
    clock: &LoopClock<'_>,
    budget: &mut RetainedWorkBudget,
    publish: &mut dyn FnMut(&mut D, Publish<'_>) -> Result<()>,
) -> ClassicOutcome<L>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    // In particular, do not sample stateful stop/clock callbacks with zero
    // allowance, or touch a blocked owner without its actual disposition.
    let mut finalized = false;
    while budget.remaining_actions > 0 {
        let now = clock.now();
        if now >= budget.deadline {
            break;
        }
        budget.remaining_actions -= 1;
        if run.stop_cause.is_none() {
            run.stop_cause = publication_stop_cause(run.control.as_ref(), clock);
        }
        run.elapsed = run
            .elapsed
            .max(now.saturating_duration_since(run.loop_started_at));

        // A blocked owner spends this credit on one disposal step through
        // its owning driver. The service cursor never runs while blocked.
        if let Some(block) = run.block.take() {
            match driver.dispose_retained(block, &mut run, budget) {
                Ok(BlockDisposition::Pending) => {
                    run.block = Some(block);
                    break;
                }
                Err(next) => {
                    run.block = Some(block);
                    error.get_or_insert(next);
                    break;
                }
                Ok(BlockDisposition::Resolved) => {
                    if !resolve_retained_block(driver, &mut run, &mut error, block) {
                        run.block = Some(block);
                        break;
                    }
                    continue;
                }
            }
        }

        // A one-action caller resumes the saved service cursor; it cannot
        // restart at poll_commit forever and starve the retained native owner.
        match run.service {
            RetainedServiceCursor::HoldNative => {
                if let Some(RetainedNative::Live(lane)) = run.native.as_mut() {
                    let rows = lane.windows.discovery_records;
                    let deadline = budget.deadline.min(now + lane.windows.discovery_budget);
                    hold_native_quantum(lane, rows, deadline);
                }
                run.service = RetainedServiceCursor::ServiceNative;
                continue;
            }
            RetainedServiceCursor::ServiceNative => {
                run.service = RetainedServiceCursor::Tick;
                let capture: Option<&mut dyn CaptureLane<Pin>> = match run.native.as_mut() {
                    Some(RetainedNative::Live(lane)) => Some(&mut lane.capture),
                    Some(RetainedNative::Stopping(stop)) => Some(&mut stop.lane.capture),
                    Some(RetainedNative::Stopped(stopped)) => Some(&mut stopped.capture),
                    None => None,
                };
                driver.on_native_service(capture);
                continue;
            }
            RetainedServiceCursor::Tick => {
                run.service = RetainedServiceCursor::Poll;
                driver.on_tick_with_acquisition(retained_acquisition(&mut run.native));
                continue;
            }
            RetainedServiceCursor::Poll => {}
        }

        let mut failure: Option<(RetainedBlock, anyhow::Error, bool)> = None;
        match &mut run.pass {
            RetainedPass::BeforeCollection => match driver
                .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
            {
                Ok(PassCommitProgress::Pending) => run.service = RetainedServiceCursor::HoldNative,
                Ok(PassCommitProgress::Published) => {
                    run.pass = RetainedPass::Terminal {
                        phase: if error.is_none()
                            && run.completed_passes == 0
                            && run
                                .control
                                .as_ref()
                                .is_some_and(|control| control.check().is_err())
                        {
                            RetainedTerminalPhase::ScopedStartupGap
                        } else {
                            RetainedTerminalPhase::FailureGap
                        },
                    }
                }
                Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
            },
            RetainedPass::Collected { .. } if run.host_stopped => {
                run.block = Some(RetainedBlock::Collected);
            }
            RetainedPass::Collected { .. } => match driver
                .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
            {
                Ok(PassCommitProgress::Pending) => run.service = RetainedServiceCursor::HoldNative,
                Ok(PassCommitProgress::Published) => {
                    if let Err(next) = apply_waiting_first_pass(driver, &mut run) {
                        error.get_or_insert(next);
                    }
                }
                Err(next) => {
                    driver.host().stop_coordinator();
                    run.host_stopped = true;
                    failure = Some((RetainedBlock::Publication, next, false));
                }
            },
            RetainedPass::Applied { report, phase } => match *phase {
                AppliedPassPhase::NewlyApplied | AppliedPassPhase::FirstCommit => {
                    // Only the first attempt says that the pass changed the engine.
                    let changed = *phase == AppliedPassPhase::NewlyApplied && report.engine_changed;
                    *phase = AppliedPassPhase::FirstCommitAttempted;
                    match driver.poll_commit_with_acquisition(
                        changed,
                        retained_acquisition(&mut run.native),
                    ) {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = AppliedPassPhase::FirstCommit;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => {
                            *phase = AppliedPassPhase::FirstPublished
                        }
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                AppliedPassPhase::FirstPublished => {
                    if run.control.is_some() {
                        *phase = AppliedPassPhase::ScopedCompletionAttempted;
                        match driver.finish_pass(report) {
                            Ok(()) => *phase = AppliedPassPhase::ScopedFinished,
                            Err(next) => {
                                *phase = AppliedPassPhase::ScopedCompletionFailed;
                                failure = Some((RetainedBlock::ScopedCompletion, next, false));
                            }
                        }
                    } else {
                        *phase = AppliedPassPhase::ReadyToEmit;
                    }
                }
                AppliedPassPhase::ScopedFinished => {
                    // Every suspended run was already host-gated. Record the
                    // after-cgroup extension SKIP once; only the completion's
                    // already-owned receipt/events may publish from here.
                    *phase = AppliedPassPhase::ScopedReceipts;
                }
                AppliedPassPhase::ScopedReceipts => {
                    *phase = AppliedPassPhase::ScopedReceiptsAttempted;
                    match driver
                        .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
                    {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = AppliedPassPhase::ScopedReceipts;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => *phase = AppliedPassPhase::ReadyToEmit,
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                AppliedPassPhase::ReadyToEmit => {
                    *phase = AppliedPassPhase::EmissionAttempted;
                    // Match the existing loop's count-before-output rule. An
                    // output callback can have partially emitted before Err.
                    run.completed_passes += 1;
                    match publish(
                        driver,
                        Publish::Pass {
                            report,
                            now_ns: now_ns(),
                        },
                    ) {
                        Ok(()) => *phase = AppliedPassPhase::Emitted,
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                AppliedPassPhase::Emitted => {
                    run.pass = RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::FailureGap,
                    };
                }
                AppliedPassPhase::ScopedCompletionAttempted
                | AppliedPassPhase::ScopedCompletionFailed => {
                    run.block = Some(RetainedBlock::ScopedCompletion);
                }
                AppliedPassPhase::FirstCommitAttempted
                | AppliedPassPhase::ScopedReceiptsAttempted
                | AppliedPassPhase::EmissionAttempted => {
                    run.block = Some(RetainedBlock::Publication);
                }
            },
            RetainedPass::Terminal { phase } => match *phase {
                RetainedTerminalPhase::ScopedStartupGap => {
                    let reason = match run
                        .control
                        .as_ref()
                        .and_then(|control| control.check().err())
                    {
                        Some(scopekit_cgroup::walk::CollectionStop::OperatorStop) => {
                            "operator stop"
                        }
                        Some(scopekit_cgroup::walk::CollectionStop::Deadline) => {
                            "collection deadline"
                        }
                        None => {
                            run.block = Some(RetainedBlock::Publication);
                            continue;
                        }
                    };
                    *phase = RetainedTerminalPhase::ScopedStartupCommit;
                    driver.host().note_scope_gap(
                        "cgroup collection cancelled before launch".into(),
                        reason.into(),
                    );
                }
                RetainedTerminalPhase::ScopedStartupCommit => {
                    *phase = RetainedTerminalPhase::ScopedStartupCommitAttempted;
                    match driver
                        .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
                    {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = RetainedTerminalPhase::ScopedStartupCommit;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => {
                            *phase = RetainedTerminalPhase::FailureGap
                        }
                        Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                    }
                }
                RetainedTerminalPhase::FailureGap => {
                    *phase = RetainedTerminalPhase::ZeroPassGap;
                    if let Some(error) = &error {
                        driver.host().note_scope_gap(
                            "inventory capture failed".into(),
                            format!("{error:#}"),
                        );
                    }
                }
                RetainedTerminalPhase::ZeroPassGap => {
                    *phase = RetainedTerminalPhase::Retiring;
                    if error.is_none() && run.completed_passes == 0 {
                        run.terminal_zero_pass = run.stop_cause.map(|cause| ZeroPassStop {
                            cause,
                            discarded: run.discarded_collections,
                            elapsed: run.elapsed,
                        });
                        if let Some(zero) = &run.terminal_zero_pass {
                            driver
                                .host()
                                .note_scope_gap(ZERO_PASS_GAP_SUBJECT.into(), zero.gap_reason());
                        }
                    }
                }
                RetainedTerminalPhase::Retiring => {
                    if let Some(RetainedNative::Live(lane)) = run.native.as_mut() {
                        // Tick progress buffered since the last pass joins the
                        // counts the line reports; the stop's own flush then
                        // no-ops. Without this the line can undercount
                        // `attached` against kernel-truth `links`.
                        lane.flush_tick_progress(driver.host());
                        let load = lane.retirement_load();
                        let point = Publish::Retiring {
                            attached: lane.attached,
                            links: load.links,
                            budget: lane.windows.retirement_budget(load),
                        };
                        *phase = RetainedTerminalPhase::RetiringAttempted;
                        match publish(driver, point) {
                            Ok(()) => *phase = RetainedTerminalPhase::NativeStop,
                            Err(next) => failure = Some((RetainedBlock::Publication, next, false)),
                        }
                    } else if run.native.is_some() {
                        *phase = RetainedTerminalPhase::NativeStop;
                    } else if error.is_some() || run.terminal_zero_pass.is_some() {
                        *phase = RetainedTerminalPhase::FinalCommit;
                    } else {
                        *phase = RetainedTerminalPhase::Complete;
                    }
                }
                RetainedTerminalPhase::NativeStop => {
                    // Terminal phase before the lane can stage its INFO
                    // cut and Finish (state only, no terminal I/O): the
                    // retained path skipped `on_stop_requested`, so
                    // without this the cut, Finish and retirement gap
                    // stage with the ordinary cap and suppress under a
                    // filled log. Idempotent; `on_lane_stopped`
                    // re-enters after the stop.
                    driver.host().enter_terminal_phase();
                    match run.native.take() {
                        Some(RetainedNative::Live(lane)) => {
                            let Some(disposition) = select_native_stop_disposition(
                                &lane,
                                error.is_some(),
                                run.stop_cause,
                                run.host_stopped,
                            ) else {
                                run.native = Some(RetainedNative::Live(lane));
                                run.block = Some(RetainedBlock::Native);
                                continue;
                            };
                            match lane.into_finite_stop::<Pin>(disposition, run.control.as_ref()) {
                                Ok(stop) => run.native = Some(RetainedNative::Stopping(stop)),
                                Err(lane) => {
                                    run.native = Some(RetainedNative::Live(lane));
                                    run.block = Some(RetainedBlock::Native);
                                }
                            }
                        }
                        Some(RetainedNative::Stopping(stop)) => {
                            match stop.step::<Pin, _>(driver.host(), now, budget.deadline, clock) {
                                NativeStopProgress::Pending(stop) => {
                                    run.native = Some(RetainedNative::Stopping(stop))
                                }
                                NativeStopProgress::Stopped(stopped) => {
                                    run.native = Some(RetainedNative::Stopped(stopped));
                                    *phase = RetainedTerminalPhase::LaneStopped;
                                }
                            }
                        }
                        Some(RetainedNative::Stopped(stopped)) => {
                            run.native = Some(RetainedNative::Stopped(stopped));
                            *phase = RetainedTerminalPhase::LaneStopped;
                        }
                        None => *phase = RetainedTerminalPhase::FinalCommit,
                    }
                }
                RetainedTerminalPhase::LaneStopped => {
                    *phase = RetainedTerminalPhase::FinalCommit;
                    driver.on_lane_stopped();
                }
                RetainedTerminalPhase::FinalCommit => {
                    *phase = RetainedTerminalPhase::FinalCommitAttempted;
                    let best_effort = run.native.is_none() && run.terminal_zero_pass.is_some();
                    match driver
                        .poll_commit_with_acquisition(false, retained_acquisition(&mut run.native))
                    {
                        Ok(PassCommitProgress::Pending) => {
                            *phase = RetainedTerminalPhase::FinalCommit;
                            run.service = RetainedServiceCursor::HoldNative;
                        }
                        Ok(PassCommitProgress::Published) => {
                            *phase = if terminal_stop_due(&run.native, &run.terminal_zero_pass) {
                                RetainedTerminalPhase::EmitStop
                            } else {
                                RetainedTerminalPhase::Complete
                            };
                        }
                        Err(next) => {
                            failure = Some((RetainedBlock::Publication, next, best_effort))
                        }
                    }
                }
                RetainedTerminalPhase::EmitStop => {
                    *phase = RetainedTerminalPhase::EmitStopAttempted;
                    let events = match run.native.as_ref() {
                        Some(RetainedNative::Stopped(stopped)) => stopped.events.as_slice(),
                        _ => &[],
                    };
                    let best_effort = run.native.is_none() && run.terminal_zero_pass.is_some();
                    match publish(
                        driver,
                        Publish::Stop {
                            events,
                            now_ns: now_ns(),
                        },
                    ) {
                        Ok(()) => *phase = RetainedTerminalPhase::Complete,
                        Err(next) => {
                            failure = Some((RetainedBlock::Publication, next, best_effort))
                        }
                    }
                }
                RetainedTerminalPhase::ScopedStartupCommitAttempted
                | RetainedTerminalPhase::RetiringAttempted
                | RetainedTerminalPhase::FinalCommitAttempted
                | RetainedTerminalPhase::EmitStopAttempted => {
                    run.block = Some(RetainedBlock::Publication);
                }
                RetainedTerminalPhase::Complete => {
                    // A malformed terminal phase still cannot drop an active
                    // capture. Return its ownership for actual reconciliation.
                    if run
                        .native
                        .as_ref()
                        .is_some_and(|native| !matches!(native, RetainedNative::Stopped(_)))
                    {
                        run.block = Some(RetainedBlock::Native);
                    } else {
                        finalized = true;
                    }
                }
            },
        }
        if let Some((block, next, best_effort)) = failure {
            run.block = Some(block);
            if best_effort {
                run.terminal_callback_error.get_or_insert(next);
            } else {
                error.get_or_insert(next);
            }
        }
        if finalized {
            break;
        }
    }
    if finalized {
        let stopped = match run.native {
            Some(RetainedNative::Stopped(stopped)) => Some(stopped),
            None => None,
            // The guarded completion above retains these owners instead.
            Some(RetainedNative::Live(_)) | Some(RetainedNative::Stopping(_)) => unreachable!(),
        };
        ClassicOutcome {
            stopped,
            error,
            zero_pass: run.terminal_zero_pass,
            retained: None,
        }
    } else {
        ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        }
    }
}

/// Compatibility adapter for existing scripted successful-loop controls.
#[cfg(test)]
#[allow(clippy::result_large_err)] // A failed adapter must return the complete original owners.
pub(crate) fn run_classic<Pin, D, L>(
    driver: &mut D,
    lane: Option<NativeLane<L>>,
    clock: &LoopClock<'_>,
    publish: &mut dyn FnMut(&mut D, Publish<'_>) -> Result<()>,
) -> std::result::Result<Option<Stopped<L>>, ClassicOutcome<L>>
where
    D: PassDriver<Pin>,
    L: CaptureLane<Pin>,
{
    let outcome = run_classic_finalizing(driver, lane, clock, None, publish);
    if outcome.error.is_some() || outcome.retained.is_some() {
        Err(outcome)
    } else {
        Ok(outcome.stopped)
    }
}
