//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs
//! The steps the profile and trace capture loops share: opening the
//! capture and naming its target, the initial arming, the steps of one tick,
//! the loader-readiness report, the loop end, the quiesce and detach
//! helpers, and the terminal drain and evidence steps.

use super::*;

/// Opens the capture stdout. A failure here ends the capture through the
/// one error finish, which settles an owned child.
pub(super) fn open_stdout_or_settle(
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
) -> Result<OpenedCaptureStdout> {
    match open_capture_stdout(
        || engine.note_stdout_unavailable(),
        crate::sink::stdout_sink,
        interrupted.stop_token(),
    ) {
        Ok(opened) => Ok(opened),
        Err(error) => Err(finish_capture_error(
            ObserverFatal::new(
                FatalSite::OpenStdout,
                anyhow::Error::new(error).context("opening capture stdout"),
            ),
            engine,
            session,
            owned,
            interrupted,
        )),
    }
}

/// Loads the mechanism shapes the unsafe decoders need, ending the capture
/// like any other setup failure when they cannot be loaded.
pub(super) fn load_mech_shapes_or_settle(
    state: &mut semantics::State,
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
) -> Result<()> {
    load_mech_shapes(state).map_err(|error| {
        finish_capture_error(
            ObserverFatal::new(FatalSite::LoadMechShapes, error),
            engine,
            session,
            owned,
            interrupted,
        )
    })
}

/// The scheduling record of a capture, begun with what the run used before
/// it and when the attach was done.
pub(super) fn start_scheduling(
    resource_start: crate::timing::ResourceSample,
    session: &Session,
) -> SchedulingAccumulator {
    let mut scheduling = SchedulingAccumulator::default();
    scheduling.note_resource(crate::timing::ResourcePoint::Start, resource_start);
    scheduling.note_attach(session.attach_mono_ns());
    scheduling
}

/// The pid-scope target, resolved once probes are attached (usually alive;
/// an exit between attach and the read is named via the exit reason): stderr
/// names it beside the readiness line. The read is bound to the target's
/// retained pin (the owned child's when it names this pid, else the named
/// view's), so a recycled pid never misattaches an unrelated program's exe.
/// Other scopes name no target.
pub(super) fn report_target_caller(
    engine: &Engine,
    scope: &Scope,
    owned: Option<&Owned>,
) -> Option<render::CaptureCaller> {
    match scope {
        Scope::Pid(pid) => {
            let owned_pin = owned
                .and_then(|owned| owned.child.as_ref())
                .filter(|child| child.pid() == *pid)
                .map(|child| child.pin());
            let engine_pin = engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let caller = resolve_pid_caller(*pid, pin);
            emit_capture_diagnostic(&target_caller_line(*pid, &caller));
            Some(caller)
        }
        Scope::Cgroup { .. } | Scope::System => None,
    }
}

/// With hundreds of programs, the `capturing:` line does not wait for the hooks of
/// each one longer than this.
const READY_AT_THE_LATEST: Duration = Duration::from_millis(500);

/// The deferred initial arming around the `capturing:` line (`ready`, which gets
/// the number of probes).
///
/// The arming, the plan re-sync and `armed` all come before the line, so a workload
/// gated on it is counted from its first call, and what its first call asks for is
/// seen. In a wide scope the arming can last: then the line comes after
/// [`READY_AT_THE_LATEST`]. An owned run has nothing left to arm here.
/// A stop signal or the `--duration` deadline ends the arming early and the
/// loop's own stop path still writes the report. The arming's cleanup pass can
/// change the plan without a plan-changed tick, so the semantic state and the
/// tracer re-sync here.
#[allow(clippy::too_many_arguments)]
pub(super) fn arm_around_ready<S: EngineSession>(
    engine: &mut Engine,
    session: &mut S,
    scope: &Scope,
    owned_run: bool,
    state: &mut semantics::State,
    tracer: Option<&mut trace::Tracer>,
    interrupted: &SignalState,
    duration: Option<Duration>,
    clock: Instant,
    probes: impl Fn(&S) -> usize,
    ready: impl Fn(usize),
    armed: impl FnOnce(&mut Engine, &mut S),
) -> Result<()> {
    let is_wide = !owned_run && !matches!(scope, Scope::Pid(_));
    let is_said = std::cell::Cell::new(false);
    // Nobody is asked to stop a capture that is stopped already.
    let say_ready = |probes: usize| {
        if !interrupted.interrupted() && !is_said.replace(true) {
            ready(probes);
        }
    };
    let probes_before = probes(session);
    let arming_since = crate::clock::now();
    engine
        .capture_ends_in(duration.map(|limit| limit.saturating_sub(crate::clock::elapsed(&clock))));
    // Asked before each program.
    engine.complete_initial_arming(session, &|| {
        if is_wide && crate::clock::elapsed(&arming_since) >= READY_AT_THE_LATEST {
            say_ready(probes_before);
        }
        interrupted.interrupted()
            || duration.is_some_and(|limit| crate::clock::elapsed(&clock) >= limit)
    })?;
    readers_follow(state, tracer, engine.plan());
    armed(engine, session);
    say_ready(probes(session));
    Ok(())
}

/// Arms and announces a trace capture, then hands `print` the trace header.
/// The header is read from the plan only here, after the arming, so its note
/// about unverified functions covers the libraries found while arming.
#[allow(clippy::too_many_arguments)]
pub(super) fn arm_then_print_header<S: EngineSession, T>(
    engine: &mut Engine,
    session: &mut S,
    scope: &Scope,
    owned_run: bool,
    state: &mut semantics::State,
    tracer: &mut trace::Tracer,
    interrupted: &SignalState,
    duration: Option<Duration>,
    clock: Instant,
    policy: CapturePolicy,
    probes: impl Fn(&S) -> usize,
    ready: impl Fn(usize),
    print: impl FnOnce(&str) -> T,
) -> Result<T> {
    arm_around_ready(
        engine,
        session,
        scope,
        owned_run,
        state,
        Some(tracer),
        interrupted,
        duration,
        clock,
        probes,
        ready,
        |_, _| {},
    )?;
    Ok(print(&trace::header(policy, engine.plan())))
}

/// A stop signal the loop saw: the stop is requested at once.
pub(super) fn request_stop_on_signal(
    session: &Session,
    interrupted: &SignalState,
    cancellation: &CaptureCancellation,
    ticks: u64,
) {
    session.stop_gate().request_stop();
    observe_capture_cancel(interrupted, cancellation, ticks, CancellationPhase::Capture);
}

/// Which discovery pass a tick of either loop runs, when it runs one. The
/// question whether an owned child is held for a stop is asked here, so no
/// loop can leave a held child waiting for the next frame.
pub(super) fn decide_discovery_pass(
    since_frame: Duration,
    drain: Duration,
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    owned: Option<&Owned>,
    interrupted: &SignalState,
) -> Option<DiscoveryPass> {
    // Eager, not lazy: a second gate closure would fight the stop closure for
    // the engine and session borrows, and this reads no clock.
    let backlog_pending = engine.discovery_backlog_pending(session.staged_discovery_len());
    discovery_due(
        since_frame,
        drain,
        || owned_stop_pending(engine, session, owned, interrupted),
        || backlog_pending,
    )
}

/// One gated discovery pass of a tick: counted, run on the engine, its time
/// accounted. Returns whether the plan changed and whether members are
/// stopped for a pause. `frame_clock` is for a loop whose frame is its
/// discovery pass (trace); only a frame pass moves it.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_discovery_pass(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
    frame_tick: &mut u64,
    frame_clock: Option<&mut Instant>,
    pass: DiscoveryPass,
    scheduling: &mut SchedulingAccumulator,
) -> Result<(bool, bool), ObserverFatal> {
    let phase_start = crate::clock::now();
    if let Some(frame_clock) = frame_clock {
        advance_trace_frame_clock(frame_clock, pass, phase_start);
    }
    let counted = count_discovery_pass(frame_tick, pass);
    let (plan_changed, paused) = match counted.pass {
        // Discovery passes drive the engine batch channel: a typed fatal
        // rides through, anything else is an observer-side pass failure at
        // this site.
        DiscoveryPass::Frame => {
            drain_discovery_tick(engine, session, owned, interrupted, counted.force_full)
                .map_err(|error| ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error))?
        }
        DiscoveryPass::PendingStop => service_pending_stop(engine, session, owned, interrupted)
            .map_err(|error| ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error))?,
        DiscoveryPass::Backlog => {
            // One bounded retained quantum, then yield: the outcome's
            // dispatch flag is the same resync signal a frame carries. Only
            // a pass that both progressed and left more work schedules a
            // zero sleep; a stuck pass returns to the wait.
            let outcome = engine
                .service_backlog_quantum(session)
                .map_err(|error| ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error))?;
            scheduling.note_discovery_backlog(&outcome);
            (outcome.changed, false)
        }
    };
    scheduling.add_phase(
        SchedulingPhase::Discovery,
        crate::clock::elapsed(&phase_start),
    );
    Ok((plan_changed, paused))
}

/// The end decision of a tick. A signalled end requests the stop at once.
#[allow(clippy::too_many_arguments)]
pub(super) fn decide_capture_end(
    engine: &Engine,
    session: &Session,
    owned: Option<&Owned>,
    interrupted: &SignalState,
    cancellation: &CaptureCancellation,
    ticks: u64,
    elapsed: Duration,
    duration: Option<Duration>,
) -> Result<Option<CaptureEnd>, ObserverFatal> {
    let end = capture_end(engine, owned, interrupted, elapsed, duration)
        .map_err(|error| ObserverFatal::new(FatalSite::EndDecision, error))?;
    if end == Some(CaptureEnd::Signal) {
        request_stop_on_signal(session, interrupted, cancellation, ticks);
    }
    Ok(end)
}

/// The pinned providers are checked for changes when the gate says so.
pub(super) fn check_pins_if_due(
    pinned: &crate::discovery::identity::PinnedObjects,
    pin_gate: &mut crate::timing::PinSweepGate,
    rendering: bool,
) -> Result<(), ObserverFatal> {
    if !pin_gate.should_sweep(pinned.revision(), rendering) {
        return Ok(());
    }
    pinned
        .check_unchanged()
        .map(|_| ())
        .map_err(|error| ObserverFatal::new(FatalSite::PinCheck, anyhow::Error::msg(error)))
}

/// Asks for a frame at once when the engine has work only a frame does.
pub(super) fn request_engine_recovery_frame(
    engine: &mut Engine,
    last_frame: &mut Instant,
    drain: Duration,
) {
    request_profile_recovery_frame(
        last_frame,
        drain,
        engine.take_immediate_exec_recovery_frame()
            | engine.take_learned_frame()
            | engine.take_handles_freed_frame(),
        crate::clock::now,
    );
}

/// The accounting that closes a tick.
pub(super) fn close_tick(
    stdout: &mut crate::sink::SinkWriter<crate::sink::StdoutInner>,
    scheduling: &mut SchedulingAccumulator,
    last_sink_note: &mut Option<Instant>,
    ticks: u64,
    tick_start: Instant,
) {
    crate::discovery::identity::prune_covered_layers();
    collect_sink_drops(stdout, scheduling, last_sink_note, crate::clock::now());
    scheduling.note_longrun_tick(ticks, crate::clock::elapsed(&tick_start));
    scheduling.maybe_sample_resource_periodic();
}

/// The end of a tick: stage the discovery ring, then wait for work.
///
/// Discovery is applied once per drain interval, and a busy host overflows
/// the ring in between (RB-2), so every tick stages it. Rounds drain the ring
/// to empty-or-allowance in pinned quanta, so one tick absorbs a burst
/// instead of one ninth of the ring. Staging applies nothing. The quanta and
/// the readiness poll share one allowance with what the Engine still holds
/// (H5). The session enforces the shared allowance structurally from the same
/// Engine-held count the quanta were sized from.
///
/// After a tick that took calls, new ones gather for a moment first
/// ([`READY_GATHER`]); a record in the discovery ring ends the wait at once.
pub(super) fn stage_ring_and_wait(
    engine: &Engine,
    session: &mut Session,
    paused: bool,
    scheduling: &mut SchedulingAccumulator,
    drain: Duration,
    last_frame: Instant,
    ring_bytes: u32,
) -> Result<(), ObserverFatal> {
    drain_discovery_rounds(session, engine.discovery_held_len())
        .map_err(|error| ObserverFatal::new(FatalSite::DrainRounds, error))?;
    let took_calls = scheduling.took_since_last_wait(session.ring_consumed().events);
    let sleep = ready_sleep_duration(
        paused,
        scheduling.last_drain_had_backlog() || scheduling.last_discovery_backlog(),
        drain.saturating_sub(crate::clock::elapsed(&last_frame)),
    );
    let gather = gather_duration(paused, took_calls, ring_bytes, sleep);
    let (events, others) = session.readiness_fds_with_held(engine.discovery_held_len());
    gather_then_wait(events, others.as_slice(), gather, sleep);
    Ok(())
}

/// The end of a capture whose stop was quiesced: a loop that failed before its
/// stop is a named gap in the report, then the settlement, the last drain with
/// its publication and the detach run as [`finish_capture_with`] orders them.
#[allow(clippy::type_complexity)]
pub(super) fn finish_loop<S, O, T>(
    context: &mut (&mut Engine, &mut S, &mut O),
    loop_result: Result<CaptureEnd, ObserverFatal>,
    finish: impl FnOnce(
        &mut (&mut Engine, &mut S, &mut O),
        Result<CaptureEnd, ObserverFatal>,
    ) -> Result<CaptureEnd>,
    detach: impl FnOnce(&mut (&mut Engine, &mut S, &mut O)) -> Result<()>,
    terminal: impl FnOnce(&mut (&mut Engine, &mut S, &mut O), CaptureEnd, bool) -> Result<T>,
) -> Result<T> {
    finish_capture_with(
        context,
        loop_result,
        |context| context.0.note_capture_loop_failure(),
        finish,
        detach,
        terminal,
    )
}

/// The end of a capture whose stop could not be quiesced. A loop that had
/// already failed is a named gap here too; see [`finish_quiesce_error`].
#[allow(clippy::type_complexity)]
pub(super) fn finish_unquiesced_loop<S, O>(
    error: anyhow::Error,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    context: &mut (&mut Engine, &mut S, &mut O),
    settle: impl FnOnce(&mut (&mut Engine, &mut S, &mut O), CaptureEnd) -> Result<()>,
    publish: impl FnOnce(&mut (&mut Engine, &mut S, &mut O)) -> Result<()>,
    detach: impl FnOnce(&mut (&mut Engine, &mut S, &mut O)) -> Result<()>,
) -> anyhow::Error {
    finish_quiesce_error(
        error,
        loop_result,
        context,
        |context| context.0.note_capture_loop_failure(),
        settle,
        publish,
        detach,
    )
}

/// A K0 detail window closes clean only on a complete record: the quiescence
/// proven, no discovery record past it, and no failed loop.
pub(super) fn k0_close_is_clean(proven: bool, post_q_record: bool, end: CaptureEnd) -> bool {
    proven && !post_q_record && end != CaptureEnd::Error
}

/// Where the tail records and the malformed count of a terminal drain go while
/// a K0 detail window is open.
pub(super) type K0Tail<'a> = (
    &'a std::cell::RefCell<Vec<p11scope_ebpf_common::DiscoveryRecord>>,
    &'a std::cell::Cell<u64>,
);

/// The terminal discovery drain and its accounting. A proven quiescence reads
/// only up to the quiesced position (and shows an open K0 window what it read);
/// an unproven one reads everything left. A failed drain becomes a named gap and
/// the report is still written; see [`terminal_discovery_outcome`].
pub(super) fn drain_terminal_discovery(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    quiesced: Option<TerminalQuiescence>,
    k0_tail: Option<K0Tail<'_>>,
    consumers: &mut CaptureConsumers<'_>,
    phase_start: Instant,
) -> Result<(bool, Option<ObserverFatal>)> {
    let mut post_q_discovery = false;
    let mut terminal_gap_due = false;
    let drained = seal_terminal_discovery_or_gap(
        || terminal_gap_due = true,
        || match (quiesced, k0_tail) {
            (Some(q), Some((records, malformed))) => engine
                .drain_discovery_terminal_to_position_observed(
                    session,
                    q.discovery_q,
                    &mut post_q_discovery,
                    &mut |record: &p11scope_ebpf_common::DiscoveryRecord| {
                        records.borrow_mut().push(*record);
                    },
                    &mut |count: u64| malformed.set(malformed.get().saturating_add(count)),
                ),
            (Some(q), None) => engine.drain_discovery_terminal_to_position(
                session,
                q.discovery_q,
                &mut post_q_discovery,
            ),
            (None, _) => engine.drain_discovery_terminal_from(session),
        },
    );
    terminal_discovery_outcome(
        engine,
        drained,
        terminal_gap_due,
        post_q_discovery,
        consumers,
        phase_start,
    )
}

/// How far the terminal EVENTS drain reads.
pub(super) fn terminal_events_bound(
    quiesced: Option<TerminalQuiescence>,
    post_q_record: &mut bool,
) -> EventsDrainBound<'_> {
    match quiesced {
        Some(q) => EventsDrainBound::Quiesced {
            events_q: q.events_q,
            post_q_record,
        },
        None => EventsDrainBound::Terminal,
    }
}

/// What follows the terminal EVENTS drain: the record past Q is named, and
/// the exits are transferred and retired until nothing is due (one budget
/// would strand the rest with no later drain to carry them).
pub(super) fn close_terminal_events(
    engine: &mut Engine,
    session: &mut Session,
    consumers: &mut CaptureConsumers<'_>,
    post_q_record: bool,
) {
    note_post_q_record(
        &mut consumers.stop_quiescence.post_q_events,
        crate::bpf_maps::rings::events::LABEL,
        post_q_record,
    );
    terminal_exit_reap(engine, session, consumers.state, consumers.tracker);
}

/// The loader-hook recount is gated on diagnostics and deferred past the
/// ready line (startup T2): the off path never touches the engine.
pub(super) fn report_loader_readiness(engine: &mut Engine, session: &Session) {
    let diagnostics_on = capture_diagnostics_on();
    let recount_start = if diagnostics_on {
        crate::attach::monotonic_ns()
    } else {
        None
    };
    if let Some(active_loader_hooks) =
        loader_readiness_hooks(diagnostics_on, || engine.active_loader_hook_count(session))
    {
        let hook_recount_ms = match (recount_start, crate::attach::monotonic_ns()) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        emit_capture_diagnostic(&loader_readiness_line(active_loader_hooks));
        emit_capture_diagnostic(&startup_hook_recount_line(hook_recount_ms));
    }
}

/// The time or the target of a capture ended, and it can still attach: the
/// looks that no frame will make any more are made now. An operator stop does
/// not wait for them, and a run's own child may be held.
pub(super) fn look_before_the_end(
    engine: &mut Engine,
    session: &mut Session,
    owned: bool,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    state: &mut semantics::State,
    tracer: Option<&mut trace::Tracer>,
) -> Result<CaptureEnd, ObserverFatal> {
    let end = loop_result?;
    if !owned && matches!(end, CaptureEnd::DurationExpired | CaptureEnd::TargetExit) {
        let changed = engine
            .look_before_the_end(session)
            .map_err(|error| ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error))?;
        if changed {
            readers_follow(state, tracer, engine.plan());
        }
    }
    Ok(end)
}

/// First stop observation: request the stop immediately (before child
/// waits, drains and snapshots) and emit the existing stop marker as the
/// acknowledgement, adjacent to the request. No run member stays stopped
/// past the loop: the terminal quiesce runs no stop service.
pub(super) fn stop_capture_loop(
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
    cancellation: &CaptureCancellation,
    ticks: u64,
    loop_result: &Result<CaptureEnd, ObserverFatal>,
) {
    session.stop_gate().request_stop();
    observe_capture_cancel(
        interrupted,
        cancellation,
        ticks,
        if matches!(loop_result, Ok(CaptureEnd::Signal)) {
            CancellationPhase::Capture
        } else {
            CancellationPhase::Finalization
        },
    );
    if let Some(owned) = owned {
        owned.end_member_stops(engine);
    }
}

/// Reports the end of the capture loop: the target-exit marker, the loop-end
/// stamp with the loss sampling, the final identity and newcomer sync, and
/// the findings and census lines. Returns the time the watches close: the
/// first effective stop, not this later loop-end sample.
pub(super) fn report_loop_end(
    engine: &mut Engine,
    session: &mut Session,
    owned_run: bool,
    scheduling: &mut SchedulingAccumulator,
    loop_result: &Result<CaptureEnd, ObserverFatal>,
    reads_events: bool,
) -> Option<u64> {
    if matches!(loop_result, Ok(CaptureEnd::TargetExit)) {
        // Owned runs name the child's status instead of this marker.
        if !owned_run {
            let _ = crate::sink::try_stderr_line(&target_exit_marker());
        }
        if let Some(line) = target_exit_cleanup_pending_line(engine.expected_target_exit_tripped())
        {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
    // Authoritative loop-end stamp (T2, G-14): one clock read beside the
    // loss sampling, with the loop's real ending (an Err result is an
    // error ending — the loop still ended).
    let loop_end_ns = crate::attach::monotonic_ns();
    // F3: watches close at the first effective STOP.
    let watch_stop_ns = prearm_stop_ns(session.stop_gate().first_stop(), loop_end_ns);
    let loop_end_reason = match loop_result {
        Ok(end) => end.reason_label(),
        Err(_) => render::LOOP_END_ERROR,
    };
    let loop_event_loss = if reads_events {
        metrics::lost_events(session).ok()
    } else {
        Some(0)
    };
    note_session_ring_reading(engine, session);
    scheduling.note_loop_end(
        loop_event_loss.unwrap_or(0),
        loop_end_discovery_loss(
            session
                .counter_snapshot()
                .map(|snapshot| snapshot.ring_loss),
            engine.capture_facts().discovery_losses()[0],
        ),
        loop_end_ns,
        loop_end_reason,
    );
    // Diagnostics are optional; closed/slow stderr cannot skip owned cleanup.
    scheduling.sample_resource(crate::timing::ResourcePoint::End);
    // Final identity/newcomer sync for the long-run verdict: the
    // per-tick samples are the last good state, and this
    // independent control read refreshes it without the evidence
    // cells, so an unrelated cell failure cannot discard a readable
    // spent budget. The result always lands: success refreshes the
    // sample, failure marks the tail unread so a prior healthy sample
    // cannot yield clean, and a run that never sampled identity health
    // reports it unknown, never clean.
    scheduling.sync_identity_health_result(metrics::kernel_control(session));
    scheduling.sync_newcomer_stats(engine, crate::attach::monotonic_ns());
    // Findings always warn; a clean or unavailable detector is diagnostics.
    // Measured ring loss always warns too: produced/consumed/dropped are
    // never silent.
    let ring_accounts = engine.capture_facts().ring_readings().accounts();
    if capture_diagnostics_on()
        || scheduling.longrun_has_findings(loop_event_loss.is_some())
        || ring_accounts.has_loss()
    {
        let _ = crate::sink::try_stderr_line(&scheduling.longrun_line(loop_event_loss.is_some()));
        if let Some(line) = crate::ring_accounting::loop_end_line(&ring_accounts) {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
    // The table's end-of-capture census: diagnostics only, never on
    // the findings path above.
    if capture_diagnostics_on() {
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: capture end: {}",
            engine.handle_table().diagnostic_line()
        ));
    }
    watch_stop_ns
}

/// One quiesce poll over the discovery ring: items stage in order until
/// the shared allowance is full; the first record past the cap stays unread
/// and sets `overflow`, after which the caller stops polling discovery.
pub(super) fn stage_quiesced_from_ring(
    discovery_drain: &mut crate::events::OwnedDiscoveryDrain,
    records: &mut Vec<p11scope_ebpf_common::DiscoveryRecord>,
    malformed: &mut u64,
    cap: usize,
    overflow: &mut bool,
) {
    stage_quiesced_discovery_items(
        discovery_drain,
        |drain| drain.dequeue(),
        |drain| {
            let positions = crate::events::discovery_drain_positions(drain);
            positions.producer == positions.consumer
        },
        records,
        malformed,
        cap,
        overflow,
    );
}

/// The settlement of a failed quiesce: the owned run finishes with the
/// loop's real end.
pub(super) fn settle_after_quiesce_error(
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    end: CaptureEnd,
    interrupted: &SignalState,
) -> Result<()> {
    match owned {
        Some(owned) => {
            let settled = owned.finish(engine, session, end, interrupted);
            // A quiesce failure never reaches the terminal print: name a
            // handed-back survivor here.
            emit_stored_handoff_note(owned);
            settled
        }
        None => Ok(()),
    }
}

/// Detaches the producers; a second stop cuts the wait short.
pub(super) fn detach_capture_producers(
    session: &mut Session,
    interrupted: &SignalState,
    poll_terminal_cancellation: &impl Fn(),
) -> Result<()> {
    poll_terminal_cancellation();
    let result = session.detach_producers_driven(
        || {
            poll_terminal_cancellation();
            interrupted.second_stop_seen()
        },
        terminal_diagnostics().as_mut(),
    );
    poll_terminal_cancellation();
    result
}

/// Accounts the terminal discovery drain. A typed fatal is named, the plan
/// is conservatively marked changed (earlier quanta may already have
/// committed), and the same accounting runs before the outcome (fatal
/// included) returns. A non-fatal error still stops the terminal.
pub(super) fn terminal_discovery_outcome(
    engine: &mut Engine,
    drained: Result<bool>,
    terminal_gap_due: bool,
    post_q_discovery: bool,
    consumers: &mut CaptureConsumers<'_>,
    phase_start: Instant,
) -> Result<(bool, Option<ObserverFatal>)> {
    let outcome = match drained {
        Ok(changed) => {
            if terminal_gap_due {
                engine.note_terminal_discovery_failure();
            }
            (changed, None)
        }
        Err(error) => {
            let fatal = error.downcast::<ObserverFatal>()?;
            let fatal = terminal_discovery_fatal_after_gap(engine, terminal_gap_due, fatal);
            (true, Some(fatal))
        }
    };
    note_post_q_record(
        &mut consumers.stop_quiescence.post_q_discovery,
        crate::bpf_maps::rings::discovery::LABEL,
        post_q_discovery,
    );
    consumers.scheduling.add_phase(
        SchedulingPhase::Discovery,
        crate::clock::elapsed(&phase_start),
    );
    consumers.scheduling.add_phase(
        SchedulingPhase::DiscoveryTerminal,
        crate::clock::elapsed(&phase_start),
    );
    Ok(outcome)
}

/// A staged child that already exited is reaped before the seal, so the
/// sealed disposition and the process exit agree on its natural status; a
/// live child stays staged for the outer commit.
pub(super) fn reap_staged_child_before_seal(owned: Option<&mut Owned>) {
    if let Some(owned) = owned {
        reap_exited_staged_handoff_before_seal(
            &mut owned.pending_handoff,
            &mut owned.handoff_note,
            &mut owned.exit_code,
            &mut owned.still_running,
        );
    }
}

/// The gap a failed terminal step files in the report's `skipped` list.
pub(super) fn push_discovery_unavailable(evidence: &mut render::Evidence) {
    evidence.skipped.push(crate::render::SkippedOut {
        name: "discovery subject".into(),
        reason: crate::report_reasons::DISCOVERY_UNAVAILABLE.into(),
    });
}

/// An unsettled child (settlement failed) forces PARTIAL;
/// `run_tree_handed_back` stays present (it was measured before
/// settlement) even though the child flag is absent.
pub(super) fn note_unsettled_child(
    evidence: &mut render::Evidence,
    engine: &mut Engine,
    owned: Option<&Owned>,
) {
    if owned.is_some_and(|owned| owned.settlement_unknown) {
        push_discovery_unavailable(evidence);
        evidence.run_tree_handed_back = Some(engine.run_tree_handed_back());
    }
}

/// The timing and pidcache lines that close a sealed capture.
pub(super) fn emit_seal_summaries(
    engine: &mut Engine,
    evidence: &render::Evidence,
    poll_terminal_cancellation: &impl Fn(),
) {
    let summaries = timing_summary_lines(&evidence.scheduling);
    poll_terminal_cancellation();
    emit_timing_summaries(&evidence.scheduling, &summaries);
    emit_pidcache_stats(engine);
}
