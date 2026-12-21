//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/handoff.rs

use super::*;

/// The stderr line for a started command that the run neither reaped nor
/// handed off, or `None` when there is no such child (never released, a
/// pre-exec fork the drop kills, already reaped or exited).
pub(in crate::run) fn unsettled_child_note(child: &OwnedChild) -> Option<String> {
    (child.exec_confirmed && child.still_running()).then(|| {
        format!(
            "p11scope: run ended before settling its command; left live child pid {} \
             running (still running outside this capture)",
            child.pid()
        )
    })
}

/// The observer-side handoff note: names the surviving PID so a capture
/// error (or an exhausted event budget) never exits 1 silent about the
/// command it left running.
pub(in crate::run) fn format_observer_end_handoff_note(end: CaptureEnd, pid: u32) -> String {
    let reason = match end {
        CaptureEnd::Error => "capture failed",
        CaptureEnd::LimitReached => "event budget exhausted",
        CaptureEnd::DurationExpired => "duration expired but pause cleanup failed",
        CaptureEnd::TargetExit | CaptureEnd::Signal => {
            unreachable!("observer-side settlement reached for {end:?}")
        }
    };
    format!(
        "p11scope: {reason}; handed back live child pid {pid} \
         (still running outside this capture)"
    )
}

/// Settles an observer-side end (`Error`, `LimitReached`, or an expired
/// `--duration` whose pause cleanup failed) without killing:
/// a stop the operator requested still settles through the signal path so
/// the forwarded signal reaches the child as today; anything else reaps a
/// natural exit and hands a live child back running. A pre-exec child is
/// still this process's fork, never the command: it is killed where it
/// stands so nothing can release it late. Returns the terminal handoff
/// note when a live child was handed back — `None` otherwise.
#[allow(clippy::too_many_arguments)]
pub(in crate::run) fn settle_observer_end_without_kill(
    retained: &mut Option<OwnedChild>,
    end: CaptureEnd,
    signals: &SignalState,
    pending: &mut Option<OwnedChild>,
    exit_code: &mut Option<i32>,
    requested_kill: &mut bool,
    still_running: &mut bool,
) -> Result<Option<String>> {
    *requested_kill = false;
    {
        let child = retained
            .as_mut()
            .context("owned child missing during settlement")?;
        if signals.interrupted() && child.still_running() {
            let settled = settle_after_signal(child, signals);
            return record_settlement_result(child, settled, exit_code, still_running)
                .map(|()| None);
        }
        // Resume before the liveness check, so a child the pause holds
        // stopped is handed back running, never left in T.
        child.resume_if_stopped();
        if !child.exec_confirmed {
            let settled = child
                .terminate_and_reap()
                .map(ChildOutcome::Exited)
                .map_err(|error| anyhow!("run: reaping the owned child: {error}"));
            return record_settlement_result(child, settled, exit_code, still_running)
                .map(|()| None);
        }
    }
    match stage_handoff(retained, pending)? {
        ChildOutcome::Exited(code) => {
            *exit_code = Some(code);
            *still_running = false;
            Ok(None)
        }
        ChildOutcome::TimedOutRunning => {
            commit_staged_observer_handoff(pending, end, exit_code, still_running)
        }
    }
}

pub(in crate::run) fn record_settlement_result(
    child: &OwnedChild,
    settled: Result<ChildOutcome>,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) -> Result<()> {
    match settled {
        Ok(ChildOutcome::Exited(code)) => {
            *exit_code = Some(code);
            *still_running = false;
            Ok(())
        }
        Ok(ChildOutcome::TimedOutRunning) => {
            *exit_code = None;
            *still_running = true;
            Ok(())
        }
        Err(error) => {
            if child.is_reaped() {
                *exit_code = child.reaped_exit_code;
                *still_running = false;
            }
            Err(anyhow!("run: reaping the owned child: {error}"))
        }
    }
}

pub(in crate::run) fn stage_handoff(
    retained: &mut Option<OwnedChild>,
    pending: &mut Option<OwnedChild>,
) -> Result<ChildOutcome> {
    let child = retained
        .as_mut()
        .context("owned child missing during handoff")?;
    match child
        .wait_for(Some(Duration::ZERO), false)
        .map_err(|error| anyhow!("run: waiting for the owned child: {error}"))?
    {
        outcome @ ChildOutcome::TimedOutRunning => {
            *pending = retained.take();
            Ok(outcome)
        }
        outcome => Ok(outcome),
    }
}

pub(in crate::run) fn commit_handoff(pending: &mut Option<OwnedChild>) -> Result<()> {
    let Some(child) = pending.as_mut() else {
        return Ok(());
    };
    child
        .hand_off_running()
        .map(|_| ())
        .map_err(|error| anyhow!("run: handing back the owned child: {error}"))?;
    pending.take();
    Ok(())
}

/// Commits a staged duration handoff after publication: a live child is
/// handed back running (the stored note stays for the terminal print).
/// A child that exited after the report sealed keeps the sealed
/// handed-back disposition: this reaps the zombie but records nothing
/// over the sealed claim, so the report and the exit agree, and names
/// the raced exit with its status for the terminal print. A pre-seal
/// exit never reaches here: the terminal refresh reaps it before the
/// seal, so the report and the exit carry its natural status.
pub(in crate::run) fn commit_staged_duration_handoff(
    pending: &mut Option<OwnedChild>,
    handoff_note: &mut Option<String>,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) -> Result<()> {
    if pending.is_none() {
        return Ok(());
    }
    if commit_handoff(pending).is_ok() {
        *exit_code = None;
        *still_running = true;
        return Ok(());
    }
    // The child exited after the report sealed: the sealed handed-back
    // claim stands, so this records nothing — it reaps the zombie and
    // names the raced exit with its status for the terminal print.
    let pid = pending
        .as_ref()
        .map(|child| child.pid())
        .context("owned child missing during settlement")?;
    let child = pending
        .as_mut()
        .context("owned child missing during settlement")?;
    let settled = child.terminate_and_reap();
    let reaped = child.is_reaped();
    if reaped {
        // The spent owner must not stay staged.
        drop(pending.take());
    }
    match settled {
        Ok(code) => {
            *handoff_note = Some(format_handed_back_exit_note(pid, code));
            Ok(())
        }
        Err(error) => {
            if reaped {
                // Dead, but its status is unnameable: drop the live
                // note rather than print it for a reaped child. The
                // returned error names the reaping failure instead.
                *handoff_note = None;
            }
            Err(anyhow!("run: reaping the owned child: {error}"))
        }
    }
}
