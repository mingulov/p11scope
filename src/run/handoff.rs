//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

pub(super) const EXEC_HANDOFF_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CaptureEnd {
    DurationExpired,
    TargetExit,
    Signal,
    LimitReached,
    Error,
}

impl CaptureEnd {
    pub(super) fn allows_handoff(self, kill_on_timeout: bool) -> bool {
        matches!(self, Self::DurationExpired) && !kill_on_timeout
    }

    /// The closed `LOOP_END_*` label this ending publishes (T2, G-14).
    pub(super) fn reason_label(self) -> &'static str {
        match self {
            Self::DurationExpired => render::LOOP_END_EXPIRY,
            Self::Signal => render::LOOP_END_OPERATOR_STOP,
            Self::TargetExit => render::LOOP_END_TARGET_EXIT,
            Self::LimitReached => render::LOOP_END_LIMIT_REACHED,
            Self::Error => render::LOOP_END_ERROR,
        }
    }

    /// Maps the capture end onto the pre-arm watch end cause (packet 6.13,
    /// R2-D1-7): the scope's lifetime ending normally closes watches with
    /// `scope_end`; an operator signal or capture error stops them.
    pub(super) fn prearm_end_cause(self) -> crate::render::PrearmWatchEnd {
        match self {
            Self::DurationExpired | Self::TargetExit | Self::LimitReached => {
                crate::render::PrearmWatchEnd::ScopeEnd
            }
            Self::Signal | Self::Error => crate::render::PrearmWatchEnd::Stop,
        }
    }
}

/// Modules with observed use at capture end (packet 6.13, R2-D1-4): any
/// report with completed, error or in-flight calls counts for its
/// attributed module. Ambiguous use (a shared target with no sole owner)
/// counts for every owner the target resolves to; truly unresolvable use
/// counts for every module — a quiet claim needs proven no-use, and
/// unknown association never proves it (physical counts are still
/// preserved in the reports themselves).
pub(super) fn prearm_used_modules(
    reports: &[crate::metrics::SlotReport],
    plan: &crate::plan::AttachPlan,
    pinned: &crate::discovery::identity::PinnedObjects,
) -> BTreeSet<crate::plan::ModuleId> {
    let mut used = BTreeSet::new();
    let mut unattributable = false;
    for report in reports {
        if report.calls == 0 && report.errors == 0 && report.in_flight == 0 {
            continue;
        }
        match report.module {
            Some(module) => {
                used.insert(module);
            }
            None => {
                let owners = prearm_report_owners(report, plan, pinned);
                if owners.is_empty() {
                    unattributable = true;
                } else {
                    used.extend(owners);
                }
            }
        }
    }
    if unattributable {
        used.extend(plan.modules.iter().map(|module| module.id));
    }
    used
}

/// Owner modules of one ownerless report, resolved through its recorded
/// target identity and offset back into the plan's slots.
pub(super) fn prearm_report_owners(
    report: &crate::metrics::SlotReport,
    plan: &crate::plan::AttachPlan,
    pinned: &crate::discovery::identity::PinnedObjects,
) -> BTreeSet<crate::plan::ModuleId> {
    let Some(target) = report.target_object.as_ref() else {
        return BTreeSet::new();
    };
    let mut owners = BTreeSet::new();
    for slot in &plan.slots {
        let Some(pin) = pinned.summary(slot.object) else {
            continue;
        };
        if (pin.key.device.major, pin.key.device.minor) == (target.dev.0, target.dev.1)
            && pin.key.inode == target.ino
            && slot.file_offset == report.file_offset
        {
            owners.extend(slot.module_ids.iter().copied());
        }
    }
    owners
}

/// The terminal watch-close boundary (packet 6.13 round-2, F3): the first
/// effective STOP when the gate recorded one, else the loop-end stamp. The
/// minimum wins, so a later publication sample never extends the published
/// interval past the earliest stop. A stop requested at an unknown instant
/// stays unknown (round-3 re-audit finding 2): the blind tail is never
/// backfilled with a later request or the loop-end sample.
pub(super) fn prearm_stop_ns(
    first_stop: crate::attach::FirstStop,
    loop_end_ns: Option<u64>,
) -> Option<u64> {
    use crate::attach::FirstStop;
    match (first_stop, loop_end_ns) {
        (FirstStop::Known(first), Some(loop_end)) => Some(first.min(loop_end)),
        (FirstStop::Known(first), None) => Some(first),
        (FirstStop::NotRequested, loop_end) => loop_end,
        (FirstStop::Unknown, _) => None,
    }
}

/// Terminal kernel health for pre-arm watch close (packet 6.13): sampled
/// beside the reports, before the watches close on it. This feeds watch
/// health only — the trace publication sample stays after
/// `settle_terminal_drain` (trace terminal-order contract, round-4
/// re-audit finding 2).
pub(super) fn prearm_terminal_kernel(session: &Session) -> Result<metrics::KernelEvidence> {
    metrics::kernel_evidence(session)
}

/// The pre-arm hold claim for the terminal proofs builder: whether this
/// capture owns its child (the only scope whose pre-spawn start, barrier,
/// and pause segment compose the from-start claim), plus the run's own
/// pre-spawn scope start composed with the coordinator's proven end and gap
/// flag when the pause gate proved a hold, and the barrier-release instant
/// bounding pre-release attach stamps. Captures without an owned child
/// thread `(None, false, None)`, so their windows stay disclosed.
pub(super) fn owned_prearm_hold(
    owned: Option<&Owned>,
) -> (
    Option<crate::discovery::pause::PauseGateHold>,
    bool,
    Option<u64>,
) {
    let (hold, scope_start_ns, release_ns) = match owned {
        None => (None, None, None),
        Some(owned) => (
            owned.coordinator.pause_hold(),
            owned.prearm_scope_start_ns,
            owned.prearm_release_ns,
        ),
    };
    compose_prearm_hold(hold, scope_start_ns, release_ns, owned.is_some())
}

/// Pure composition for the terminal hold claim (pinned below): only an
/// owned run forwards a hold, and the forwarded hold always carries the
/// run's pre-spawn scope start — which bridges the barrier-held prefix
/// before the pause segment — in place of the coordinator's arm bound.
/// The barrier-release bound travels alongside: the builder requires every
/// declared first-stamp at or before it, since the child may run its
/// command before the first *verified* pause stop.
pub(super) fn compose_prearm_hold(
    hold: Option<crate::discovery::pause::PauseGateHold>,
    scope_start_ns: Option<u64>,
    release_ns: Option<u64>,
    owned_run: bool,
) -> (
    Option<crate::discovery::pause::PauseGateHold>,
    bool,
    Option<u64>,
) {
    if !owned_run {
        return (None, false, None);
    }
    let Some(mut hold) = hold else {
        return (None, true, release_ns);
    };
    hold.start_ns = scope_start_ns;
    (Some(hold), true, release_ns)
}

/// Closes pre-arm watches at terminal publication (packet 6.13, R2-D1-4/7):
/// idle qualification over observed use and terminal health, the end for
/// the capture end, and the attach-key assembly merge onto the discovery
/// records — all before the evidence seals. Watches close at the frozen
/// first-stop boundary `stop_ns`, never at a later publication read, so the
/// published interval excludes the blind tail. Generic captures without
/// watches still assemble their attach/window keys.
#[allow(clippy::too_many_arguments)]
pub(super) fn finish_prearm_terminal(
    engine: &mut Engine,
    session: &impl EngineSession,
    attach_failures: &[(u32, String)],
    end: CaptureEnd,
    reports: &[metrics::SlotReport],
    kernel: &metrics::KernelEvidence,
    malformed_records: u64,
    stop_ns: Option<u64>,
    hold: Option<crate::discovery::pause::PauseGateHold>,
    owned_run: bool,
    release_ns: Option<u64>,
) {
    let used = if engine.has_prearm_watches() {
        prearm_used_modules(reports, engine.plan(), engine.pinned())
    } else {
        BTreeSet::new()
    };
    engine.finish_prearm_capture(
        session,
        end.prearm_end_cause(),
        &used,
        attach_failures,
        stop_ns,
        kernel,
        malformed_records,
        hold,
        owned_run,
        release_ns,
    );
}

/// The `-o` sink, opened by the caller *before* the attach so a bad path fails
/// early rather than after a session is loaded and probes are on. The profile
/// report is published atomically; the trace stream is appended to as lines
/// arrive.
pub(super) enum OutputSink {
    None,
    Profile(Box<AtomicFile>),
    /// Truncated only once the trace loop begins (M-2).
    Trace(crate::output::PrivateStream),
    /// Trace `-o -`: no file; stdout takes the file's role as the
    /// complete sink, so the terminal EVIDENCE stays on stdout.
    /// Bounded-wait-drop still applies under backpressure, like every
    /// stdout delivery: after a stop, a stalled reader sheds with
    /// counters instead of receiving every byte.
    TraceStdout,
}

impl OutputSink {
    pub(super) fn open(kind: Kind, out: Option<&Path>, out_is_stdout: bool) -> Result<Self> {
        match (kind, out) {
            (Kind::Trace, None) if out_is_stdout => Ok(Self::TraceStdout),
            (_, None) => Ok(Self::None),
            (Kind::Profile, Some(path)) => AtomicFile::create(path)
                .map(|file| Self::Profile(Box::new(file)))
                .map_err(anyhow::Error::msg),
            (Kind::Trace, Some(path)) => crate::output::create_private_stream(path)
                .map(Self::Trace)
                .map_err(anyhow::Error::msg)
                .context("creating trace output"),
        }
    }
}

/// What `run` reports back to its caller. `evidence` is the exact finalized
/// capture evidence the document was rendered from.
#[derive(Debug, Clone)]
pub struct OwnedRunOutcome {
    /// The child's status as a shell would report it (128 + signal when
    /// signalled). `None` exactly when the child was handed back still
    /// running: an expired `--duration` without `--kill-on-timeout`
    /// (also when its pause cleanup failed), an exhausted event budget,
    /// or a capture error.
    pub child_exit_code: Option<i32>,
    /// True when `--kill-on-timeout` was requested and the timeout kill
    /// reaped a live child by signal: a normal end, reported as
    /// success even though the child's own status is a signal death.
    pub requested_timeout_kill: bool,
    /// Mirrors `evidence.child_still_running`.
    pub child_still_running: bool,
    /// The child this run owned. A handed-back child must be nameable or the
    /// operator cannot find what `run` left alive. Not a rendered field.
    pub child_pid: u32,
    /// The capture failed and the live child was handed back: an observer
    /// failure, so the run exits 1.
    pub error_handoff: bool,
    pub evidence: render::Evidence,
}

impl OwnedRunOutcome {
    /// The process exit code for this run: a capture error that handed
    /// the child back is an observer failure (1); a requested timeout
    /// kill and any other handed-back child are observer success (0);
    /// otherwise the child's own status, as a shell would report it. A
    /// failed pause cleanup never reaches here: it returns an error, so
    /// that run exits 1 whatever was handed back.
    pub fn exit_code(&self) -> i32 {
        if self.error_handoff {
            1
        } else if self.requested_timeout_kill {
            0
        } else {
            self.child_exit_code.unwrap_or(0)
        }
    }
}

/// The stderr line for a started command that the run neither reaped nor
/// handed off, or `None` when there is no such child (never released, a
/// pre-exec fork the drop kills, already reaped or exited).
pub(super) fn unsettled_child_note(child: &OwnedChild) -> Option<String> {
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
pub(super) fn format_observer_end_handoff_note(end: CaptureEnd, pid: u32) -> String {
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
pub(super) fn settle_observer_end_without_kill(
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

pub(super) fn record_settlement_result(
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

pub(super) fn stage_handoff(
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

pub(super) fn commit_handoff(pending: &mut Option<OwnedChild>) -> Result<()> {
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
pub(super) fn commit_staged_duration_handoff(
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

/// Reaps a staged duration handoff whose child already exited, before
/// the terminal evidence seals: the sealed `child_still_running` /
/// `handoff_child_pid` and the process exit then agree on the natural
/// status. Mirrors the observer-side race arm (reap, record, clear the
/// staging, no live-handoff note) but never hands a live child back:
/// a live child — or a liveness probe that errors — stays staged for
/// the outer commit, which names a post-seal exit plainly instead of
/// recording it over the sealed claim. Infallible by design: failing
/// the seal here would drop the report the run owes.
pub(super) fn reap_exited_staged_handoff_before_seal(
    pending: &mut Option<OwnedChild>,
    handoff_note: &mut Option<String>,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) {
    let Some(child) = pending.as_mut() else {
        return;
    };
    // A signal-free probe: a zero timeout with no kill never touches a
    // live child; an exited child is reaped by this wait itself.
    let Ok(outcome) = child.wait_for(Some(Duration::ZERO), false) else {
        return;
    };
    let exited @ ChildOutcome::Exited(_) = outcome else {
        return;
    };
    let _ = record_settlement_result(child, Ok(exited), exit_code, still_running);
    debug_assert!(child.is_reaped());
    *handoff_note = None;
    drop(pending.take());
}

/// Commits a staged observer-side handoff: a live child is handed back
/// running, while a child that exited between the stage and the commit
/// keeps its natural exit, reaped here instead of failing the
/// settlement. Returns this end's terminal handoff note on a committed
/// handoff — `None` on a reaped exit — so the terminal path prints the
/// true reason exactly once.
pub(super) fn commit_staged_observer_handoff(
    pending: &mut Option<OwnedChild>,
    end: CaptureEnd,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) -> Result<Option<String>> {
    let pid = pending
        .as_ref()
        .map(|child| child.pid())
        .context("owned child missing during settlement")?;
    if commit_handoff(pending).is_ok() {
        *exit_code = None;
        *still_running = true;
        return Ok(Some(format_observer_end_handoff_note(end, pid)));
    }
    // The child exited between the stage and the commit: reap the
    // natural exit instead of failing the settlement.
    let child = pending
        .as_mut()
        .context("owned child missing during settlement")?;
    let settled = child
        .terminate_and_reap()
        .map(ChildOutcome::Exited)
        .map_err(|error| anyhow!("run: reaping the owned child: {error}"));
    let reaped = child.is_reaped();
    let outcome = record_settlement_result(child, settled, exit_code, still_running);
    if reaped {
        // The spent owner must not stay staged: the outer commit would
        // refuse the reaped child and fail an already-published run.
        drop(pending.take());
    }
    outcome.map(|()| None)
}

pub(super) fn settle_after_signal(
    child: &mut OwnedChild,
    signals: &SignalState,
) -> Result<ChildOutcome> {
    settle_after_signal_with_grace(child, signals, TERM_GRACE)
}

pub(super) fn settle_after_signal_with_grace(
    child: &mut OwnedChild,
    signals: &SignalState,
    grace: Duration,
) -> Result<ChildOutcome> {
    settle_after_signal_with_grace_and(child, signals, grace, || {})
}

pub(super) fn settle_after_signal_with_grace_and(
    child: &mut OwnedChild,
    signals: &SignalState,
    grace: Duration,
    mut after_fallback_term: impl FnMut(),
) -> Result<ChildOutcome> {
    child.begin_settlement(grace.saturating_mul(2).saturating_add(FINAL_KILL_GRACE));
    let signal = signals
        .first_signal()
        .ok_or_else(|| anyhow!("run: signal settlement lost the first signal identity"))?;
    if !child.exec_confirmed {
        // Graceful settlement is for a command that is running. A child whose
        // exec was never confirmed is still this process's pre-exec fork:
        // resuming or signalling it could let it take a written release byte
        // and run the command. Kill it where it stands.
        return child
            .kill_and_reap_tail()
            .map(ChildOutcome::Exited)
            .map_err(|error| anyhow!("run: settling after signal: {error}"));
    }
    // A child held in T (pause, or anything else) cannot observe the
    // forwarded signal; resume it first so SIGTERM can land instead of
    // pending through both grace windows into SIGKILL. Best effort and a
    // no-op on a running child.
    child.resume_if_stopped();
    let forward = child.forward_signal(signal);
    let deadline = child.settlement_deadline;
    if let Some(code) = initial_signal_forward_with(forward, deadline, || child.try_reap())
        .map_err(|error| anyhow!("run: forwarding signal {signal}: {error}"))?
    {
        return Ok(ChildOutcome::Exited(code));
    }
    let mut deadline = child.phase_deadline(grace);
    let mut second_sigint_forwarded = false;
    let mut fallback_term_forwarded = false;
    loop {
        if signal == libc::SIGINT && !second_sigint_forwarded && signals.second_sigint_seen() {
            match child.forward_signal(libc::SIGINT) {
                Ok(ForwardAction::Escalated) => {
                    return child
                        .reap_after_escalation()
                        .map(ChildOutcome::Exited)
                        .map_err(|error| anyhow!("run: settling after signal: {error}"));
                }
                Ok(ForwardAction::Forwarded) => second_sigint_forwarded = true,
                Err(error) => {
                    if let ChildOutcome::Exited(code) = child
                        .wait_for(Some(Duration::ZERO), false)
                        .map_err(|reap| anyhow!("run: waiting after signal: {reap}"))?
                    {
                        return Ok(ChildOutcome::Exited(code));
                    }
                    return Err(anyhow!("run: forwarding second SIGINT: {error}"));
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if fallback_term_forwarded {
                break;
            }
            if let Err(error) = child.forward_signal(libc::SIGTERM) {
                // A child can exit between the grace wait and fallback TERM.
                // Reap it at this phase boundary instead of reporting a
                // forwarding failure for a natural exit.
                if let ChildOutcome::Exited(code) = child
                    .wait_for(Some(Duration::ZERO), false)
                    .map_err(|reap| anyhow!("run: waiting after signal: {reap}"))?
                {
                    return Ok(ChildOutcome::Exited(code));
                }
                return Err(anyhow!("run: forwarding fallback SIGTERM: {error}"));
            }
            fallback_term_forwarded = true;
            deadline = child.phase_deadline(grace);
            after_fallback_term();
            continue;
        }
        match child
            .wait_for(Some(remaining.min(Duration::from_millis(10))), false)
            .map_err(|error| anyhow!("run: waiting after signal: {error}"))?
        {
            ChildOutcome::Exited(code) => return Ok(ChildOutcome::Exited(code)),
            ChildOutcome::TimedOutRunning => {}
        }
    }
    child
        .kill_and_reap_tail()
        .map(ChildOutcome::Exited)
        .map_err(|error| anyhow!("run: settling after signal: {error}"))
}

/// Settles a staged handoff the run could not commit. `Ok(true)` when it
/// handed the live child back (the stored note then names it), `Ok(false)`
/// when nothing was staged or the staged child had already exited and was
/// reaped instead.
pub(super) fn abort_pending_handoff(pending: &mut Option<OwnedChild>) -> Result<bool> {
    let Some(child) = pending.as_mut() else {
        return Ok(false);
    };
    // A staged child is the observed program, still owed its life: resume
    // a pause-held child and hand it back. Only a child that already
    // exited (or never ran) is reaped here instead.
    child.resume_if_stopped();
    if child.hand_off_running().is_ok() {
        pending.take();
        return Ok(true);
    }
    let mut child = pending.take().expect("pending handoff is present");
    child
        .terminate_and_reap()
        .map(|_| false)
        .map_err(|error| anyhow!("run: aborting pending handoff: {error}"))
}

/// The error-return settlement after the capture loop: aborts a staged
/// handoff and names whatever child the run handed back, whether the
/// abort handed it back just now or an observer-side end committed it
/// at settlement. A staged child the abort reaped (or failed to settle)
/// is not handed back, so its stored note is dropped, never printed.
pub(super) fn abort_pending_and_name(owned: &mut Owned) -> Result<()> {
    let had_pending = owned.pending_handoff.is_some();
    let aborted = abort_pending_handoff(&mut owned.pending_handoff);
    if had_pending && !matches!(aborted, Ok(true)) {
        owned.handoff_note = None;
    }
    emit_stored_handoff_note(owned);
    aborted.map(|_| ())
}

/// The exit status `main` reports for a failed command: 130 when a second
/// SIGINT abandoned link cleanup anywhere on the stop path (SG-I7), like a
/// shell-interrupted command; 1 otherwise.
pub fn failure_exit_code(error: &anyhow::Error) -> i32 {
    if cleanup_interrupted(error) {
        128 + libc::SIGINT
    } else {
        1
    }
}

/// Whether the second-signal abandon is the whole failure: the stop path
/// already printed the progress and "cleanup incomplete", so `main` adds
/// no error line. A primary failure behind it still gets its line.
pub fn failure_already_reported(error: &anyhow::Error) -> bool {
    error.root_cause().is::<crate::attach::CleanupInterrupted>()
}

pub(super) fn cleanup_interrupted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::attach::CleanupInterrupted>()
        .is_some()
}

/// Keeps a second-signal abandon typed when it is the secondary failure:
/// the combined error carries it as an outer context so `main` still exits
/// 130, while the primary failure keeps its message. That outer context
/// already names the abandon, so the secondary's rendering drops it rather
/// than print it twice (DR-RETRO-C6-2).
pub(super) fn also_failed(
    primary: anyhow::Error,
    secondary: anyhow::Error,
    what: &str,
) -> anyhow::Error {
    if !cleanup_interrupted(&secondary) {
        return primary.context(format!("{what} also failed: {secondary:#}"));
    }
    let abandon = crate::attach::CleanupInterrupted.to_string();
    let rest: Vec<String> = secondary
        .chain()
        .map(ToString::to_string)
        .filter(|layer| *layer != abandon)
        .collect();
    let combined = if rest.is_empty() {
        primary.context(format!("{what} also failed"))
    } else {
        primary.context(format!("{what} also failed: {}", rest.join(": ")))
    };
    if cleanup_interrupted(&combined) {
        combined
    } else {
        combined.context(crate::attach::CleanupInterrupted)
    }
}

pub(super) fn combine_handoff_failure(primary: anyhow::Error, abort: Result<()>) -> anyhow::Error {
    match abort {
        Ok(()) => primary,
        Err(abort) => also_failed(primary, abort, "aborting pending handoff"),
    }
}

pub(super) fn combine_setup_failure(
    primary: anyhow::Error,
    child: &mut OwnedChild,
) -> anyhow::Error {
    match child.terminate_and_reap() {
        Ok(_) => primary,
        Err(cleanup) => primary.context(format!(
            "settling the original child after setup failure also failed: {cleanup}"
        )),
    }
}

pub(super) fn combine_preflight_failure_with(
    primary: anyhow::Error,
    mut detach: impl FnMut() -> Result<()>,
    mut settle: impl FnMut() -> Result<()>,
) -> anyhow::Error {
    let primary = combine_detach::<()>(Err(primary), detach()).unwrap_err();
    combine_finish_errors(Err(primary), settle()).unwrap_err()
}

pub(super) fn combine_finish_errors(cleanup: Result<()>, settled: Result<()>) -> Result<()> {
    match (cleanup, settled) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(cleanup), Err(settled)) => {
            Err(also_failed(cleanup, settled, "owned child settlement"))
        }
    }
}

pub(super) fn combine_capture_failure(
    mut capture: anyhow::Error,
    finish: Result<()>,
    detach: Result<()>,
) -> anyhow::Error {
    if let Err(error) = finish {
        capture = also_failed(capture, error, "owned cleanup/settlement");
    }
    if let Err(error) = detach {
        capture = also_failed(capture, error, "detaching capture producers");
    }
    capture
}

pub(super) fn combine_detach<T>(terminal: Result<T>, detach: Result<()>) -> Result<T> {
    match (terminal, detach) {
        (result, Ok(())) => result,
        (Ok(_), Err(detach)) if cleanup_interrupted(&detach) => {
            Err(detach.context("run: detaching capture producers"))
        }
        (Ok(_), Err(detach)) => Err(anyhow!("run: detaching capture producers: {detach:#}")),
        (Err(terminal), Err(detach)) => {
            Err(also_failed(terminal, detach, "detaching capture producers"))
        }
    }
}

/// Names a handed-back survivor on stderr with the note the settlement
/// stored when it committed the handoff. Takes the note, so each
/// committed handoff prints at most once whichever path reaches here
/// first (an error path, a quiesce-error settle, an error-end loop
/// settlement, the error-return abort or the terminal block). A handoff
/// that is only staged (a duration expiry awaiting its outer commit)
/// prints nothing yet: its child is handed back by that commit or by
/// the error-return abort, and that site prints the note.
pub(super) fn emit_stored_handoff_note(owned: &mut Owned) {
    if let Some(note) = take_committed_handoff_note(&owned.pending_handoff, &mut owned.handoff_note)
    {
        emit_capture_diagnostic(&note);
    }
}

/// The stored note, taken, once its handoff is committed; `None` while a
/// handoff is still staged (the note stays for the commit's print).
pub(super) fn take_committed_handoff_note(
    pending_handoff: &Option<OwnedChild>,
    handoff_note: &mut Option<String>,
) -> Option<String> {
    if pending_handoff.is_some() {
        return None;
    }
    handoff_note.take()
}

/// Settles an owned-handoff failure (exec barrier release, post-release
/// pause revalidation, pause arm) the way a capture-loop failure settles:
/// the owned child still gets pause cleanup and policy settlement,
/// producers still detach, and every error is retained. Settlement runs
/// through context callbacks (like `finish_capture_with`) so ordinary
/// tests drive the real combiner without an attach session.
///
/// The handoff error stays the outer error; a partial report seals from
/// whatever was captured before the failure, naming the failed step. The
/// failed step rides in the report context, not in this combiner.
pub(super) fn finish_handoff_error_with<C>(
    error: anyhow::Error,
    context: &mut C,
    note_gap: impl FnOnce(&mut C),
    settle: impl FnOnce(&mut C) -> Result<()>,
    publish: impl FnOnce(&mut C) -> Result<()>,
    detach: impl FnOnce(&mut C) -> Result<()>,
) -> anyhow::Error {
    note_gap(context);
    let finish = settle(context);
    // Settlement gates the seal (the child's disposition is a fact the
    // document reports, never a guess), exactly like the loop-error and
    // quiesce-error paths. A failed settlement skips publication here;
    // the settlement-gate lane owns that report.
    let published = match &finish {
        Ok(()) => Some(publish(context)),
        Err(_) => None,
    };
    let detach = detach(context);
    // A handoff failure combines exactly like a quiesce failure: the
    // first error stays outer, settlement, publication and detach append
    // behind it in that order.
    combine_quiesce_failure(error, finish, published, detach)
}

/// Drives one owned-handoff step with its report: the fault hook `handoff`
/// runs first, and both outcomes publish — the healthy twin its full
/// report, the failure twin a partial report naming the failed step —
/// before the outcome returns. Production wires the failure arm to
/// `finish_handoff_error_with`; the healthy arm proceeds to the capture
/// loop, which seals the full report there. Test seam only.
#[cfg(test)]
pub(super) fn drive_owned_handoff_with<C>(
    context: &mut C,
    handoff: impl FnOnce(&mut C) -> Result<()>,
    note_gap: impl FnOnce(&mut C),
    settle: impl FnOnce(&mut C) -> Result<()>,
    publish_full: impl FnOnce(&mut C) -> Result<()>,
    publish_partial: impl FnOnce(&mut C) -> Result<()>,
    detach: impl FnOnce(&mut C) -> Result<()>,
) -> Result<()> {
    match handoff(context) {
        Ok(()) => {
            publish_full(context)?;
            Ok(())
        }
        Err(error) => Err(finish_handoff_error_with(
            error,
            context,
            note_gap,
            settle,
            publish_partial,
            detach,
        )),
    }
}

/// Finite handoff step names for the partial-report gap. The stderr error
/// carries the step's details; the report names the step.
pub(super) const HANDOFF_STEP_PAUSE_ARM: &str = "pause arm";

pub(super) const HANDOFF_STEP_EXEC: &str = "exec handoff";

pub(super) const HANDOFF_STEP_POST_RELEASE: &str = "post-release pause revalidation";

/// Finite owned-handoff gap vocabulary (schema v3): every reason the
/// handoff seals file in `evidence.skipped[]`, so a handoff `-o` JSON
/// validates against the published closed enum. The failed step rides
/// in `name` (one of `HANDOFF_STEP_*`); drain and read failures ride
/// under their own gap subjects below.
pub(super) const HANDOFF_REASON_STEP_PROFILE: &str = "the owned startup step failed before the capture loop; the report holds what was captured up to the failure";

pub(super) const HANDOFF_REASON_STEP_TRACE: &str = "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure";

pub(super) const HANDOFF_REASON_IDENTITY: &str =
    "the terminal identity recheck failed; provider sameness is unproven";

pub(super) const HANDOFF_REASON_TAIL_RETIRE: &str =
    "the reaped child's tail could not be retired; its events may be missing or double-counted";

pub(super) const HANDOFF_REASON_TAIL_CANCELLED: &str =
    "the reaped child's tail drain was cancelled; its events are unproven";

/// The root-tail drain deadline passed (never a cancellation: a deadline
/// is never relabeled as one).
pub(super) const HANDOFF_REASON_TAIL_DEADLINE: &str =
    "the reaped child's tail drain reached its deadline; its events are unproven";

pub(super) const HANDOFF_REASON_TAIL_DRAIN: &str =
    "the reaped child's tail drain failed; its events are unproven";

pub(super) const HANDOFF_REASON_EVENTS_DRAIN: &str =
    "the terminal event drain failed; calls past the failure are unproven";

pub(super) const HANDOFF_REASON_EVENTS_OPEN: &str =
    "the EVENTS reader could not be opened; calls are unproven";

pub(super) const HANDOFF_REASON_COUNTER: &str =
    "the terminal counter read failed; counts are unproven";

pub(super) const HANDOFF_REASON_RING_LOSS: &str =
    "the ring-loss line could not be emitted; loss is unproven";

pub(super) const HANDOFF_REASON_KERNEL: &str =
    "the terminal kernel evidence read failed; loss is unproven";

/// Gap subjects the handoff seals file under (the oracle bounds these
/// beside `discovery subject`; the failed step itself rides in `name`
/// under one of `HANDOFF_STEP_*`).
pub(super) const HANDOFF_GAP_PROVIDER_IDENTITY: &str = "provider identity";

pub(super) const HANDOFF_GAP_ORIGINAL_ROOT_TAIL: &str = "original root tail";

pub(super) const HANDOFF_GAP_EVENTS_DRAIN: &str = "events drain";

pub(super) const HANDOFF_GAP_COUNTER_COLLECTION: &str = "counter collection";

pub(super) const HANDOFF_GAP_RING_LOSS: &str = "ring loss report";

pub(super) const HANDOFF_GAP_KERNEL_EVIDENCE: &str = "kernel evidence";

/// Production context for an owned-handoff failure seal: the attached
/// session and settled child plus the report inputs the capture loop
/// would have carried into its terminal.
pub(super) struct HandoffReportContext<'a> {
    pub(super) engine: &'a mut Engine,
    pub(super) session: &'a mut Session,
    pub(super) owned: &'a mut Owned,
    pub(super) signals: &'a SignalState,
    pub(super) out: &'a mut OutputSink,
    pub(super) kind: Kind,
    pub(super) policy: CapturePolicy,
    pub(super) scope: &'a Scope,
    pub(super) ring_bytes: Option<u32>,
    pub(super) drain: Duration,
    pub(super) max_events: Option<u64>,
    pub(super) uretprobe_override: Option<render::UretprobeOverride>,
    pub(super) owned_command: Option<&'a str>,
    pub(super) resource_start: crate::timing::ResourceSample,
    pub(super) wall_start: SystemTime,
    pub(super) step: &'static str,
}

/// Settles an owned-handoff failure and seals its partial report: the
/// child still gets pause cleanup and policy settlement (kill, reap or
/// hand-back, exactly as the error path settles today), the report seals
/// from whatever was captured with the failed step named and quiescence
/// unproven, producers still detach, and the original handoff error
/// returns the run nonzero. Mirrors the loop-error and quiesce-error
/// paths; settlement gates the seal there as here.
#[allow(clippy::too_many_arguments)]
pub(super) fn finish_owned_handoff_error(
    error: anyhow::Error,
    step: &'static str,
    engine: &mut Engine,
    session: &mut Session,
    owned: &mut Owned,
    signals: &SignalState,
    out: &mut OutputSink,
    kind: Kind,
    policy: CapturePolicy,
    scope: &Scope,
    ring_bytes: Option<u32>,
    drain: Duration,
    max_events: Option<u64>,
    uretprobe_override: Option<render::UretprobeOverride>,
    owned_command: Option<&str>,
    resource_start: crate::timing::ResourceSample,
    wall_start: SystemTime,
) -> anyhow::Error {
    let mut context = HandoffReportContext {
        engine,
        session,
        owned,
        signals,
        out,
        kind,
        policy,
        scope,
        ring_bytes,
        drain,
        max_events,
        uretprobe_override,
        owned_command,
        resource_start,
        wall_start,
        step,
    };
    let error = finish_handoff_error_with(
        error,
        &mut context,
        |context| {
            let reason = match context.kind {
                Kind::Profile => HANDOFF_REASON_STEP_PROFILE,
                Kind::Trace => HANDOFF_REASON_STEP_TRACE,
            };
            context.engine.note_handoff_failure(context.step, reason)
        },
        |context| {
            let settled = context.owned.finish(
                &mut *context.engine,
                &mut *context.session,
                CaptureEnd::Error,
                context.signals,
            );
            emit_stored_handoff_note(context.owned);
            settled
        },
        seal_owned_handoff_partial,
        |context| {
            context.session.detach_producers_driven(
                || context.signals.second_sigint_seen(),
                terminal_diagnostics().as_mut(),
            )
        },
    );
    // U-19, as in `run_loop`: the handoff never reached a loop, so its
    // discovery noise flushes here, on the error return.
    context.engine.report_discovery_noise();
    error
}

/// An opened capture stdout: the sink, whether fd 1 backs it (false
/// when the run degraded to a closed null sink), and the deferred
/// failure the terminal reports after publication so a degraded run
/// still exits nonzero.
pub(super) struct OpenedCaptureStdout {
    pub(super) sink: crate::sink::SinkWriter<crate::sink::StdoutInner>,
    pub(super) open: bool,
    pub(super) deferred: Option<anyhow::Error>,
}

/// Opens the capture stdout, degrading to a closed null sink when fd 1
/// is unusable: the capture still runs (the other transports publish)
/// with a named gap, and the terminal fails after publication so the
/// run exits nonzero. Only a `/dev/null` failure itself still aborts
/// before the loop — the caller routes that through settlement.
/// Both the live sink and the degraded fallback leave here watching
/// the capture's stop flag, so a stop sheds slow flushes promptly
/// instead of waiting out budgets. Takes the token (not a bare flag),
/// so only the shared minted flag can reach either path.
pub(super) fn open_capture_stdout(
    note_gap: impl FnOnce(),
    open: impl FnOnce() -> std::io::Result<crate::sink::SinkWriter<crate::sink::StdoutInner>>,
    stop: StopToken,
) -> std::io::Result<OpenedCaptureStdout> {
    match open() {
        Ok(sink) => {
            let mut sink = sink;
            sink.watch_stop(stop);
            Ok(OpenedCaptureStdout {
                sink,
                open: true,
                deferred: None,
            })
        }
        Err(error) => {
            note_gap();
            emit_capture_diagnostic(&format!(
                "p11scope: capture stdout unavailable ({}); continuing without stdout",
                crate::render::escape_controls(&error.to_string()),
            ));
            let sink = crate::sink::watched_null_sink(stop)?;
            Ok(OpenedCaptureStdout {
                sink,
                open: false,
                deferred: Some(anyhow::Error::new(error).context("opening capture stdout")),
            })
        }
    }
}

/// The live-handoff terminal note (SYSPLAN residual F-15): names the orphan
/// PID plus the handoff state, so a duration expiry without
/// `--kill-on-timeout` never exits 0 unnamed.
pub(super) fn format_handoff_note(pid: u32) -> String {
    format!(
        "p11scope: duration expired without --kill-on-timeout; handed back live child \
         pid {pid} (handoff committed, still running outside this capture)"
    )
}

/// The raced-exit terminal note: the handed-back child exited after the
/// report sealed, so the sealed handed-back claim stands and this names
/// the exit with its status instead of recording it over the seal.
pub(super) fn format_handed_back_exit_note(pid: u32, code: i32) -> String {
    format!(
        "p11scope: duration expired without --kill-on-timeout; child pid {pid} \
         exited during hand-back with status {code} (the report already written lists it as handed back)"
    )
}

/// F-4: the final frame's flush and the last sink accounting land after the
/// verdict the frame showed. The published document is judged on that final
/// snapshot, never on the frame's: set it, then re-derive and seal. A
/// profile/metrics stdout carries display frames only, so its drops are
/// stated there but never gate (`Evidence::stdout_data_sink`).
pub(super) fn settle_terminal_scheduling(
    ev: &mut render::Evidence,
    scheduling: render::SchedulingEvidence,
    include_selection: bool,
) {
    ev.scheduling = scheduling;
    ev.settle_terminal(include_selection);
}
