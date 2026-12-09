//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

/// `p11scope trace`: one line per completed call, printed as it arrives,
/// instead of `profile`'s periodic aggregate frame. A separate
/// subcommand rather than a `--mode` — its transport (drain-and-print
/// every tick, no periodic full-screen redraw) and time-bounding differ
/// enough that folding it into `profile`'s loop would tangle both.
#[allow(clippy::too_many_arguments)]
pub(super) fn capture_trace(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    policy: CapturePolicy,
    duration: Option<Duration>,
    max_events: Option<u64>,
    out: Option<crate::output::PrivateStream>,
    stdout_is_file: bool,
    interrupted: &SignalState,
    mut owned: Option<&mut Owned>,
    drain: Duration,
    ring_bytes: Option<u32>,
    uretprobe_override: Option<render::UretprobeOverride>,
    resource_start: crate::timing::ResourceSample,
    owned_command: Option<&str>,
) -> Result<render::Evidence> {
    let trace_limit = resolve_trace_max_events(max_events);
    let cancellation = CaptureCancellation::default();
    let mut remaining = Some(trace_limit);
    // A line stream, not a published artifact: opened by the caller before the
    // attach, then appended to as lines arrive. Only now, with the session
    // attached and the loop about to write, may a previous `-o` file be
    // truncated (M-2); every earlier failure leaves it as it was.
    let out = match out
        .map(|stream| {
            let dest = stream.final_path().to_path_buf();
            stream.begin().map(|file| (dest, file))
        })
        .transpose()
    {
        Ok(out) => out,
        Err(error) => {
            return Err(finish_capture_error(
                ObserverFatal::new(
                    "run:create-trace-output",
                    anyhow::Error::msg(error).context("creating trace output"),
                ),
                engine,
                session,
                owned.as_deref_mut(),
                interrupted,
            ));
        }
    };
    // The whole stream lifetime runs inside the scope: whatever the
    // body below returns, the sink ends with its checked finish.
    crate::output::with_trace_file_sink(
        out.map(|(dest, file)| (dest, buffered_sink(file))),
        |out_file| {
            let OpenedCaptureStdout {
                sink: mut stdout_sink,
                open: stdout_open_init,
                deferred: mut stdout_error,
            } = match open_capture_stdout(
                || engine.note_stdout_unavailable(),
                crate::sink::stdout_sink,
                interrupted.stop_token(),
            ) {
                Ok(opened) => opened,
                Err(error) => {
                    return Err(finish_capture_error(
                        ObserverFatal::new(
                            "run:open-stdout",
                            anyhow::Error::new(error).context("opening capture stdout"),
                        ),
                        engine,
                        session,
                        owned.as_deref_mut(),
                        interrupted,
                    ));
                }
            };
            let stdout: &mut crate::sink::SinkWriter<crate::sink::StdoutInner> = &mut stdout_sink;

            // Refusal disables naming only; the existing capture/count path continues.
            let mut identities = if session.enable_trace_proof().is_ok() {
                session
                    .trace_proof()
                    .cloned()
                    .map(crate::trace_identity::TraceIdentityStore::new)
            } else {
                None
            };
            let domain = session.events_domain();
            let mut state = semantics::State::for_capture(engine.plan(), policy, domain.clone());
            let mut process_tracker =
                process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
            if policy.uses_unsafe_decoders()
                && let Err(error) = load_mech_shapes(&mut state)
            {
                return Err(finish_capture_error(
                    ObserverFatal::new("run:load-mech-shapes", error),
                    engine,
                    session,
                    owned.as_deref_mut(),
                    interrupted,
                ));
            }
            let mut tracer = trace::Tracer::new(engine.plan());
            if let (Some(command), Some(owned)) = (owned_command, owned.as_deref()) {
                tracer.set_owned_command(owned.pid, command.to_string());
            }
            #[cfg(feature = "h6-reexec-diagnostic")]
            let reexec_diagnostic = session.reexec_diagnostic();

            let mut stdout_open = stdout_open_init;
            let mut malformed_records: u64 = 0;
            let capture_tracking_degraded = initial_tracking_evidence(
                scope,
                session.process_creation_tracking_unavailable().is_some(),
                session.lifecycle_tracking_unavailable().is_some(),
            );
            let mut last_reported_loss: u64 = 0;
            let mut scheduling = SchedulingAccumulator::default();
            scheduling.note_resource(crate::timing::ResourcePoint::Start, resource_start);
            scheduling.note_attach(session.attach_mono_ns());
            let mut last_sink_note = None;
            let mut last_frame = Instant::now() - drain;
            let mut frames = 0u64;
            let mut ticks = 0u64;
            let mut pin_gate = crate::timing::PinSweepGate::new();
            let clock = Instant::now();
            let mut mem_cadence = crate::memory_counters::MemoryCadence::new();
            // A0 floor row: the observer's own RSS once attach is done, before
            // the first tick grows anything (the discovery-baseline proxy A1
            // refines against smaps). Gated on diagnostics: the default path
            // pays no `/proc/self/status` read per capture (Minor 1).
            let mem_baseline_rss_kb =
                crate::memory_counters::baseline_rss_if_diagnostics(capture_diagnostics_on());
            // Authoritative loop-start stamp (T2, G-14): the last clock read before
            // the first tick.
            scheduling.note_loop_start(crate::attach::monotonic_ns());
            scheduling.sample_resource(crate::timing::ResourcePoint::Readiness);
            if let Some(line) = attach_fallback_line(session.backend_fallback()) {
                emit_capture_diagnostic(&line);
            }
            // The pid-scope target, resolved once probes are attached (usually
            // alive; an exit between attach and the read is named via the exit
            // reason): stderr names it beside the readiness line. Trace publishes
            // no JSON report, so unlike profile nothing reuses the value; the read
            // is still bound to the target's retained pin — the owned child's pin
            // when it names this pid, else the named view's — so a recycled pid
            // never misattaches an unrelated program's exe.
            let _target_caller = match scope {
                Scope::Pid(pid) => {
                    let owned_pin = owned
                        .as_ref()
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
            };
            // Per-scope arming order: a `--pid` capture finishes the deferred
            // initial arming before the `capturing:` line, so a workload gated
            // on that line is counted from its first call and no post-ready
            // window exists. Wide scopes keep the completion after the ready
            // line (the desktop startup win); their completion names a window
            // gap only when it added counting coverage (a new plan slot).
            // Failures degrade to named PARTIAL gaps; a stop between views —
            // Ctrl-C or the `--duration` deadline — ends arming early the same
            // way, and the loop's own stop path below still writes the report.
            // Owned runs never pend, so this is a no-op there. The cleanup pass
            // can change the plan silently, so the semantic state and the tracer
            // re-sync exactly as on a plan-changed tick; nothing has been
            // observed yet, so the purge is empty.
            let arm_before_ready = matches!(scope, Scope::Pid(_));
            if !arm_before_ready {
                emit_capture_diagnostic(&capture_ready_line(
                    session.attached_probes(),
                    owned.is_some(),
                ));
            }
            engine.complete_initial_arming(&mut *session, &|| {
                interrupted.interrupted() || duration.is_some_and(|limit| clock.elapsed() >= limit)
            })?;
            state.sync_plan(engine.plan());
            tracer.sync_plan(engine.plan());
            if arm_before_ready {
                emit_capture_diagnostic(&capture_ready_line(
                    session.attached_probes(),
                    owned.is_some(),
                ));
            }
            // One header assembly point (capture, identity, zone, and the
            // unverified note when the plan watches any): no per-line marker
            // repeats it. It assembles here, after the deferred initial arming
            // completes, so the unverified note reads the post-completion plan
            // exactly as when the start armed inline.
            let header = trace::header(policy, engine.plan());
            if let Err(error) = emit_trace_line(&header, stdout, &mut stdout_open, out_file) {
                return Err(finish_capture_error(
                    ObserverFatal::new("run:emit-trace-header", error),
                    engine,
                    session,
                    owned.as_deref_mut(),
                    interrupted,
                ));
            }
            // The loader-hook recount is gated on diagnostics and deferred past
            // the ready line (startup T2): the off path never touches the engine.
            {
                let diagnostics_on = capture_diagnostics_on();
                let recount_start = if diagnostics_on {
                    crate::attach::monotonic_ns()
                } else {
                    None
                };
                if let Some(active_loader_hooks) = loader_readiness_hooks(diagnostics_on, || {
                    engine.active_loader_hook_count(session)
                }) {
                    let hook_recount_ms = match (recount_start, crate::attach::monotonic_ns()) {
                        (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
                        _ => None,
                    };
                    emit_capture_diagnostic(&loader_readiness_line(active_loader_hooks));
                    emit_capture_diagnostic(&startup_hook_recount_line(hook_recount_ms));
                }
            }
            #[rustfmt::skip]
    let loop_result = (|| -> Result<CaptureEnd, ObserverFatal> {
    loop {
        stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
        ticks += 1;
        let tick_start = Instant::now();
        let elapsed = clock.elapsed();
        if interrupted.interrupted() {
            session.stop_gate().request_stop();
            observe_capture_cancel(interrupted, &cancellation, ticks, CancellationPhase::Capture);
            break Ok(CaptureEnd::Signal);
        }
        // Stopped run members first: their providers stage and attach
        // before they run (no-op without stops).
        if let Some(hooks) = owned
            .as_deref_mut()
            .and_then(|owned| owned.member_stops.as_mut())
        {
            engine.service_member_stops(hooks, session, None);
        }
        // Learned files stage before the pass decision, so a staging
        // owed this tick can expedite this tick's frame.
        engine.service_learned_files();
        engine.apply_learned_staging(session);
        // Owned-tree watch likewise: unseen members are noticed and
        // their provider files proven by direct scan every few ticks
        // (E1). No-op except on the owned run-tree scope.
        engine.owned_tree_watch(crate::attach::monotonic_ns());
        // Fresh every tick: only this tick's backlog pass may
        // schedule a zero sleep below.
        scheduling.note_discovery_backlog(false);
        // Eager, not lazy: a second gate closure would fight the stop
        // closure for the engine/session borrow, and this reads no clock.
        let discovery_pending = engine.discovery_backlog_pending(session.staged_discovery_len());
        let pass = discovery_due(last_frame.elapsed(), drain, || {
            owned_stop_pending(engine, session, owned.as_deref(), interrupted)
        }, || discovery_pending);
        let tick = with_trace_identity_frame(engine, session, pass, &mut identities, |engine, session, identities| {
            let mut context = (
                &mut *engine,
                &mut *session,
                &mut owned,
                &mut remaining,
                &mut last_reported_loss,
                &mut *stdout,
                &mut stdout_open,
                &mut *out_file,
                identities,
            );
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut process_tracker,
                tracer: Some(&mut tracer),
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            let frame_tick = &mut frames;
            let frame_clock = &mut last_frame;
            capture_tick_with(
                &mut context,
                &mut consumers,
                |context: &mut TraceTickContext<
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                >,
                    consumers: &mut CaptureConsumers<'_>,
                | {
                    let Some(pass) = pass else {
                        return Ok((false, false, context.0.plan()));
                    };
                    advance_trace_frame_clock(frame_clock, pass, Instant::now());
                    let phase_start = Instant::now();
                    let counted = count_discovery_pass(frame_tick, pass);
                    let (plan_changed, paused) = match counted.pass {
                        // Discovery passes drive the engine batch channel: a
                        // typed fatal rides through, anything else is an
                        // observer-side pass failure at this site.
                        DiscoveryPass::Frame => drain_discovery_tick(
                            context.0,
                            context.1,
                            context.2.as_deref_mut(),
                            interrupted,
                            counted.force_full,
                        )
                        .map_err(|error| {
                            ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                        })?,
                        DiscoveryPass::PendingStop => service_pending_stop(
                            context.0,
                            context.1,
                            context.2.as_deref_mut(),
                            interrupted,
                        )
                        .map_err(|error| {
                            ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                        })?,
                        DiscoveryPass::Backlog => {
                            // One bounded retained quantum, then yield: the
                            // outcome's dispatch flag is the same resync
                            // signal a frame carries. Only a pass that both
                            // progressed and left more work schedules a zero
                            // sleep; a stuck pass returns to the wait.
                            let outcome = context
                                .0
                                .service_backlog_quantum(context.1)
                                .map_err(|error| {
                                    ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                                })?;
                            consumers
                                .scheduling
                                .note_discovery_backlog(outcome.pending && outcome.progressed);
                            (outcome.changed, false)
                        }
                    };
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::Discovery, phase_start.elapsed());
                    Ok((plan_changed, paused, context.0.plan()))
                },
                |context| {
                    let end = capture_end(
                        context.0,
                        context.2.as_deref(),
                        interrupted,
                        elapsed,
                        duration,
                    )
                    .map_err(|error| ObserverFatal::new("loop:end-decision", error))?;
                    if end == Some(CaptureEnd::Signal) {
                        context.1.stop_gate().request_stop();
                        observe_capture_cancel(interrupted, &cancellation, ticks, CancellationPhase::Capture);
                    }
                    Ok(end)
                },
                |context, consumers| {
                    *consumers.malformed_records += drain_trace_events(
                        context.1,
                        context.3,
                        consumers.state,
                        consumers.tracker,
                        scope,
                        consumers.tracer.as_deref_mut().expect("trace consumer"),
                        context.8.as_ref(),
                        context.5,
                        context.6,
                        context.7,
                        consumers.scheduling,
                        &mut || {
                            interrupted.interrupted()
                                || duration.is_some_and(|d| clock.elapsed() >= d)
                        },
                        EventsDrainBound::Live,
                    )
                    .map_err(|error| ObserverFatal::new("loop:drain-events", error))?;
                    // Exit transfer after the EVENTS drain: exits the
                    // discovery pass just tapped stamp the current producer
                    // position and retire on the next drain (newly tapped
                    // exits wait one tick; the terminal transfer has no next
                    // drain, so it runs ahead instead). A positions failure
                    // skips the transfer; the drain above already ran.
                    if let Ok(positions) = context.1.event_drain_positions() {
                        transfer_exit_taps(context.0, consumers.tracker, positions.producer);
                    }
                    if !consumers.scheduling.longrun_first_loss_sampled {
                        consumers.scheduling.note_longrun_first_loss(
                            metrics::lost_events(context.1).ok(),
                            context.0.capture_facts().discovery_losses()[0],
                            true,
                        );
                    }
                    Ok((*context.3 == Some(0)).then_some(CaptureEnd::LimitReached))
                },
                |context, consumers| {
                    let phase_start = Instant::now();
                    let outcome = report_trace_loss(
                        context.1,
                        context.4,
                        context.5,
                        context.6,
                        context.7,
                    )
                    .map_err(|error| ObserverFatal::new("loop:trace-loss", error));
                    // Last-good identity sample for the long-run
                    // verdict: the trace loop takes no snapshots, so
                    // the control read stands alone beside the loss
                    // report. Best effort per tick: a failed tick keeps
                    // the last sample, while the loop-end helper records
                    // its own result.
                    if let Ok(control) = metrics::kernel_control(context.1) {
                        consumers.scheduling.sync_identity_health(&control);
                    }
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::Maps, phase_start.elapsed());
                    outcome
                },
                |context| {
                    let pinned = context.0.pinned();
                    if pin_gate.should_sweep(pinned.revision(), false) {
                        pinned.check_unchanged().map(|_| ()).map_err(|error| {
                            ObserverFatal::new(
                                "loop:pin-check",
                                anyhow::Error::msg(error),
                            )
                        })
                    } else {
                        Ok(())
                    }
                },
                // The trace-identity wrapper stays anyhow (its engine
                // machinery is observer-side); the typed tick fatal rides
                // through it and the lift below restores it exactly.
            )
            .map_err(anyhow::Error::from)
        })
        .map_err(|error| ObserverFatal::lift_loop_error("loop:trace-tick", error))?;
        let paused = match tick {
            CaptureTick::Continue { paused, snapshot: () } => paused,
            CaptureTick::End(end) => break Ok(end),
        };
        request_profile_recovery_frame(
            &mut last_frame,
            drain,
            engine.take_immediate_exec_recovery_frame()
                | engine.take_learned_frame()
                | engine.take_handles_freed_frame(),
            Instant::now,
        );
        flush_stdout(stdout, &mut stdout_open)
            .map_err(|error| ObserverFatal::new("loop:stdout", error))?;
        if let Some(f) = out_file.as_mut() {
            f.flush()
                .context("flushing trace output file")
                .map_err(|error| ObserverFatal::new("loop:trace-output", error))?;
        }
        if !stdout_open && out_file.is_none() {
            break Ok(CaptureEnd::Error);
        }
        collect_sink_drops(
            stdout,
            &mut scheduling,
            &mut last_sink_note,
            Instant::now(),
        );
        scheduling.note_longrun_tick(ticks, tick_start.elapsed());
        scheduling.maybe_sample_resource_periodic();
        maybe_emit_memory_line(&mut mem_cadence, |elapsed| {
            crate::memory_counters::MemorySnapshot::for_trace(
                elapsed,
                capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
                resolve_capture_ring_bytes(policy, false, ring_bytes),
                None,
                &tracer_memory_lens(&tracer),
            )
        });
        // Stage the discovery ring on every tick: discovery is applied once
        // per drain interval, and a busy host overflows the ring in between
        // (RB-2). Rounds drain the ring to empty-or-allowance in pinned
        // quanta, so one tick absorbs a burst instead of one ninth of the
        // ring. Staging applies nothing. The quanta and the readiness
        // poll share one allowance with what the Engine still holds (H5).
        // The session enforces the shared allowance structurally from
        // the same Engine-held count the quanta were sized from.
        drain_discovery_rounds(session, engine.discovery_held_len())
            .map_err(|error| ObserverFatal::new("loop:drain-rounds", error))?;
        wait_until_ready(
            &session.readiness_fds_with_held(engine.discovery_held_len()),
            ready_sleep_duration(
                paused,
                scheduling.last_drain_had_backlog() || scheduling.last_discovery_backlog(),
                drain.saturating_sub(last_frame.elapsed()),
            ),
        );
    }
    })();
            // First stop observation: request the stop immediately (before child
            // waits, drains and snapshots) and emit the existing stop marker as
            // the acknowledgement, adjacent to the request.
            let stop_started = Instant::now();
            session.stop_gate().request_stop();
            observe_capture_cancel(
                interrupted,
                &cancellation,
                ticks,
                if matches!(loop_result, Ok(CaptureEnd::Signal)) {
                    CancellationPhase::Capture
                } else {
                    CancellationPhase::Finalization
                },
            );
            let poll_terminal_cancellation = || {
                observe_capture_cancel(
                    interrupted,
                    &cancellation,
                    ticks,
                    CancellationPhase::Finalization,
                );
            };
            // The loop ended: no run member is stopped past it (the identity
            // stop and quiesce below run no stop service).
            if let Some(owned) = owned.as_deref_mut() {
                owned.end_member_stops(engine);
            }
            let mut terminal = None;
            begin_trace_identity_stop(
                engine,
                session,
                &mut identities,
                &mut terminal,
                STOP_QUIESCE_BUDGET.saturating_sub(stop_started.elapsed()),
            );
            if matches!(loop_result, Ok(CaptureEnd::TargetExit)) {
                // Owned runs name the child's status instead of this marker.
                if owned.is_none() {
                    let _ = crate::sink::try_stderr_line(&target_exit_marker());
                }
                if let Some(line) =
                    target_exit_cleanup_pending_line(engine.expected_target_exit_tripped())
                {
                    let _ = crate::sink::try_stderr_line(&line);
                }
            }

            // Authoritative loop-end stamp (T2, G-14): one clock read beside the
            // loss sampling, with the loop's real ending.
            let loop_end_ns = crate::attach::monotonic_ns();
            // F3: watches close at the first effective STOP, not at this later
            // loop-end sample (which follows the identity stop).
            let watch_stop_ns = prearm_stop_ns(session.stop_gate().first_stop(), loop_end_ns);
            let loop_end_reason = match &loop_result {
                Ok(end) => end.reason_label(),
                Err(_) => render::LOOP_END_ERROR,
            };
            let loop_event_loss = metrics::lost_events(session).ok();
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
            scheduling.sample_resource(crate::timing::ResourcePoint::End);
            // Final identity/newcomer sync for the long-run verdict, as on
            // the profile path: the independent control read refreshes the
            // last-good per-tick sample without the evidence cells. The result
            // always lands: a failed read marks the tail unread so a prior
            // healthy sample cannot yield clean, and a run that never sampled
            // identity health reports it unknown.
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
                let _ = crate::sink::try_stderr_line(
                    &scheduling.longrun_line(loop_event_loss.is_some()),
                );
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
            // Poll for quiescence (owner budget), servicing the drains between
            // polls without admitting producers. Discovery records stage here and
            // apply after the poll; EVENTS reduce in place. Every failure below
            // settles like a capture-loop failure (owned settlement with the
            // loop's real end, then detach): a bare `?` here would skip both and
            // SIGKILL a child `--duration` should hand back alive.
            let quiesce_outcome = match (|| -> Result<QuiesceOutcome> {
                poll_terminal_cancellation();
                let mut service_error: Option<anyhow::Error> = None;
                // Items the ticks staged left the ring first: they lead the batch.
                let (mut staged_records, mut staged_malformed) =
                    split_staged_discovery(session.take_staged_discovery());
                // Quiescence staging shares one allowance with what the Engine still
                // holds (H5); the first record past the cap stays unread and later
                // polls stop draining discovery.
                let quiesce_cap = crate::discovery::engine::DISCOVERY_HELD_CAP
                    .saturating_sub(engine.discovery_held_len());
                let mut quiesce_overflow = false;
                let stop_state = session.quiesce_terminal(
                    STOP_QUIESCE_BUDGET,
                    Some(|events_drain: &mut crate::events::OwnedDrain| {
                        poll_terminal_cancellation();
                        if service_error.is_some() {
                            return;
                        }
                        stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
                        let phase_start = Instant::now();
                        match drain_trace_events_from_with_identities(
                            events_drain,
                            (
                                &mut remaining,
                                &mut state,
                                &mut process_tracker,
                                scope,
                                &mut tracer,
                            ),
                            identities.as_ref(),
                            #[cfg(feature = "h6-reexec-diagnostic")]
                            reexec_diagnostic.as_ref(),
                            (&mut *(stdout), &mut stdout_open, &mut *(out_file)),
                            Some(crate::events::LIVE_POLL_QUANTUM),
                        ) {
                            Ok((malformed, _)) => {
                                malformed_records += malformed;
                            }
                            Err(error) => service_error = Some(error),
                        }
                        scheduling.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
                        collect_sink_drops(stdout, &mut scheduling, &mut None, Instant::now());
                    }),
                    |discovery_drain: &mut crate::events::OwnedDiscoveryDrain| {
                        poll_terminal_cancellation();
                        if quiesce_overflow {
                            return;
                        }
                        stage_quiesced_discovery_items(
                            &mut *discovery_drain,
                            |drain| drain.dequeue(),
                            |drain| {
                                let positions = crate::events::discovery_drain_positions(drain);
                                positions.producer == positions.consumer
                            },
                            &mut staged_records,
                            &mut staged_malformed,
                            quiesce_cap,
                            &mut quiesce_overflow,
                        );
                    },
                    Instant::now,
                )?;
                poll_terminal_cancellation();
                if let Some(error) = service_error {
                    return Err(error);
                }
                let quiesced = match stop_state {
                    StopState::Quiesced { .. } => Some(TerminalQuiescence {
                        events_q: session.event_drain_positions()?.producer,
                        discovery_q: session.discovery_positions()?.producer,
                    }),
                    StopState::QuiescenceUnproven { waited } => {
                        report_quiescence_unproven(waited, session.stop_gate().in_flight());
                        None
                    }
                    StopState::Running | StopState::StopRequested => None,
                };
                let stop_quiescence = stop_quiescence_for(stop_state);
                if quiesce_overflow {
                    engine.note_quiesced_discovery_overflow();
                }
                poll_terminal_cancellation();
                let discovery_result =
                    engine.apply_quiesced_discovery(session, staged_records, staged_malformed);
                poll_terminal_cancellation();
                if discovery_result? {
                    let plan = engine.plan();
                    state.sync_plan(plan);
                    tracer.sync_plan(plan);
                }
                service_trace_identity_terminal(engine, session, &mut identities, &mut terminal);
                Ok((quiesced, stop_quiescence))
            })() {
                Ok(outcome) => outcome,
                Err(error) => {
                    poll_terminal_cancellation();
                    let mut settle_context = (&mut *engine, &mut *session, &mut owned);
                    return Err(finish_quiesce_error(
                        error,
                        loop_result,
                        &mut settle_context,
                        |context| context.0.note_capture_loop_failure(),
                        |context, end| match context.2.as_deref_mut() {
                            Some(owned) => {
                                let settled = owned.finish(context.0, context.1, end, interrupted);
                                // A quiesce failure never reaches the terminal
                                // print: name a handed-back survivor here.
                                emit_stored_handoff_note(owned);
                                settled
                            }
                            None => Ok(()),
                        },
                        // Trace `-o` is a live stream, not a sealed report:
                        // quiesce-error publication stays profile-only until a
                        // trace abandon contract asks for its own terminal line.
                        // A degraded stdout still joins the union, like every
                        // other terminal, so the run names it and exits nonzero.
                        |_| combine_deferred_failure(Ok(()), stdout_error.take()),
                        |context| {
                            let result = context.1.detach_producers_driven(
                                || {
                                    poll_terminal_cancellation();
                                    interrupted.second_sigint_seen()
                                },
                                terminal_diagnostics().as_mut(),
                            );
                            poll_terminal_cancellation();
                            result
                        },
                    ));
                }
            };
            let (quiesced, stop_quiescence) = quiesce_outcome;
            let mut finish_context = (&mut *engine, &mut *session, &mut owned);
            let trace_outcome = finish_capture_with(
                &mut finish_context,
                loop_result,
                |context| context.0.note_capture_loop_failure(),
                |context, result| {
                    poll_terminal_cancellation();
                    finish_capture_loop(
                        result,
                        context.0,
                        context.1,
                        context.2.as_deref_mut(),
                        interrupted,
                    )
                },
                |context| {
                    poll_terminal_cancellation();
                    let result = context.1.detach_producers_driven(
                        || {
                            poll_terminal_cancellation();
                            interrupted.second_sigint_seen()
                        },
                        terminal_diagnostics().as_mut(),
                    );
                    poll_terminal_cancellation();
                    result
                },
                |context, end, _detached| {
                    poll_terminal_cancellation();
                    let mut terminal_context = (
                        &mut *context.0,
                        &mut *context.1,
                        &mut *context.2,
                        &mut remaining,
                        &mut last_reported_loss,
                        &mut *stdout,
                        &mut stdout_open,
                        &mut *out_file,
                        &mut identities,
                    );
                    let mut consumers = CaptureConsumers {
                        state: &mut state,
                        tracker: &mut process_tracker,
                        tracer: Some(&mut tracer),
                        malformed_records: &mut malformed_records,
                        scheduling: &mut scheduling,
                        stop_quiescence,
                    };
                    let sealed = drain_capture_terminal_with(
                        &mut terminal_context,
                        &mut consumers,
                        quiesced,
                        terminal_diagnostics().as_mut(),
                        |context: &mut TraceTickContext<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
                         consumers: &mut CaptureConsumers<'_>,
                         quiesced| {
                            poll_terminal_cancellation();
                            let phase_start = Instant::now();
                            let mut post_q_discovery = false;
                            let mut terminal_gap_due = false;
                            let outcome = match match quiesced {
                                Some(q) => seal_terminal_discovery_or_gap(
                                    || terminal_gap_due = true,
                                    || {
                                        context.0.drain_discovery_terminal_to_position(
                                            context.1,
                                            q.discovery_q,
                                            &mut post_q_discovery,
                                        )
                                    },
                                ),
                                None => seal_terminal_discovery_or_gap(
                                    || terminal_gap_due = true,
                                    || context.0.drain_discovery_terminal(context.1),
                                ),
                            } {
                                Ok(changed) => {
                                    if terminal_gap_due {
                                        context.0.note_terminal_discovery_failure();
                                    }
                                    (changed, None)
                                }
                                // One sequence: a typed fatal is named, the plan is
                                // conservatively marked changed (earlier quanta may
                                // already have committed), and the same accounting
                                // below runs before the outcome (fatal included)
                                // returns. A non-fatal error still stops the
                                // terminal.
                                Err(error) => {
                                    let fatal = error.downcast::<ObserverFatal>()?;
                                    let fatal = terminal_discovery_fatal_after_gap(
                                        context.0,
                                        terminal_gap_due,
                                        fatal,
                                    );
                                    (true, Some(fatal))
                                }
                            };
                            let (plan_changed, fatal) = outcome;
                            note_post_q_record(
                                &mut consumers.stop_quiescence.post_q_discovery,
                                "DISCOVERY",
                                post_q_discovery,
                            );
                            consumers
                                .scheduling
                                .add_phase(SchedulingPhase::Discovery, phase_start.elapsed());
                            consumers.scheduling.add_phase(
                                SchedulingPhase::DiscoveryTerminal,
                                phase_start.elapsed(),
                            );
                            // Trace identity servicing runs on the fatal path too:
                            // it only touches engine/session/identity state, never
                            // the discovery result, so skipping it would lose
                            // identity evidence the terminal still owes.
                            service_trace_identity_terminal(
                                context.0,
                                context.1,
                                context.8,
                                &mut terminal,
                            );
                            Ok(TerminalDiscoveryOutcome {
                                plan_changed,
                                plan: context.0.plan(),
                                fatal,
                            })
                        },
                        |context, consumers| {
                            poll_terminal_cancellation();
                            context.5.begin_tick(crate::sink::SINK_TICK_BUDGET);
                            let mut root_write_error = None;
                            let root_result = drain_original_root_events(
                                context.1,
                                context.2.as_deref_mut(),
                                interrupted,
                                |domain, event| {
                                    reduce_trace_event_with_identities(
                                        domain,
                                        (
                                            &mut *(context.3),
                                            &mut *(consumers.state),
                                            &mut *(consumers.tracker),
                                            scope,
                                            &mut *(consumers
                                                .tracer
                                                .as_deref_mut()
                                                .expect("trace consumer")),
                                        ),
                                        context.8.as_ref(),
                                        #[cfg(feature = "h6-reexec-diagnostic")]
                                        reexec_diagnostic.as_ref(),
                                        (&mut *(context.5), &mut *(context.6), &mut *(context.7)),
                                        &mut root_write_error,
                                        event,
                                    )
                                },
                            );
                            collect_sink_drops(
                                context.5,
                                consumers.scheduling,
                                &mut None,
                                Instant::now(),
                            );
                            (root_result, root_write_error)
                        },
                        |context| context.0.note_terminal_original_root_drain_failure(),
                        |context, consumers| {
                            poll_terminal_cancellation();
                            context.5.begin_tick(crate::sink::SINK_TICK_BUDGET);
                            let mut post_q_record = false;
                            // Terminal exit transfer ahead of the terminal EVENTS
                            // drain: exits the terminal discovery drain tapped stamp
                            // the current producer position, and the terminal drain
                            // below retires what is due (there is no next drain, so
                            // this one cannot wait a tick).
                            if let Ok(positions) = context.1.event_drain_positions() {
                                transfer_exit_taps(
                                    context.0,
                                    consumers.tracker,
                                    positions.producer,
                                );
                            }
                            *consumers.malformed_records += drain_trace_events(
                                context.1,
                                context.3,
                                consumers.state,
                                consumers.tracker,
                                scope,
                                consumers.tracer.as_deref_mut().expect("trace consumer"),
                                context.8.as_ref(),
                                context.5,
                                context.6,
                                context.7,
                                consumers.scheduling,
                                &mut || false,
                                match quiesced {
                                    Some(q) => EventsDrainBound::Quiesced {
                                        events_q: q.events_q,
                                        post_q_record: &mut post_q_record,
                                    },
                                    None => EventsDrainBound::Terminal,
                                },
                            )?;
                            note_post_q_record(
                                &mut consumers.stop_quiescence.post_q_events,
                                "EVENTS",
                                post_q_record,
                            );
                            // End-of-run reap: transfer+retire until nothing is
                            // due — one budget would strand the rest with no
                            // later drain to carry them.
                            terminal_exit_reap(
                                context.0,
                                context.1,
                                consumers.state,
                                consumers.tracker,
                            );
                            collect_sink_drops(
                                context.5,
                                consumers.scheduling,
                                &mut None,
                                Instant::now(),
                            );
                            Ok(())
                        },
                        |context| context.0.note_terminal_events_drain_failure(),
                        |context, consumers| {
                            poll_terminal_cancellation();
                            context.5.begin_tick(crate::sink::SINK_TICK_BUDGET);
                            let identity_check = context.0.pinned().check_unchanged();
                            let pinned_before_error = terminal_identity_or_gap(
                                || context.0.note_terminal_identity_check_failed(),
                                identity_check,
                            )
                            .err();
                            // A failed terminal loss report degrades like the
                            // reads below: unknown loss accounting with a named
                            // gap, never an early return that would suppress the
                            // terminal EVIDENCE (data-always).
                            let loss_error = match report_trace_loss(
                                context.1, context.4, context.5, context.6, context.7,
                            ) {
                                Ok(()) => None,
                                Err(error) => {
                                    emit_capture_diagnostic(&format!(
                                        "p11scope: terminal trace-loss report failed; sealing the trace report with unknown loss accounting: {}",
                                        crate::render::escape_controls(&format!("{error:#}")),
                                    ));
                                    Some(error)
                                }
                            };
                            let maps_start = Instant::now();
                            // A failed aggregate read seals with unknown counts
                            // (empty reports) and a named gap instead of suppressing
                            // the terminal EVIDENCE; the per-call lines the tracer
                            // already streamed stay exact.
                            let empty_reports: Vec<metrics::SlotReport> = Vec::new();
                            let (reports, reports_error) = seal_terminal_or_last_good(
                        Some(&empty_reports),
                        metrics::read(context.1, context.0.plan()),
                        |error| {
                            emit_capture_diagnostic(&format!(
                                "p11scope: terminal reports read failed; sealing the trace report with unknown aggregate counts: {}",
                                crate::render::escape_controls(&format!("{error:#}")),
                            ));
                        },
                    )
                    .expect("a synthetic empty fallback always seals");
                            consumers
                                .scheduling
                                .add_phase(SchedulingPhase::Maps, maps_start.elapsed());
                            let identity_recheck = context.0.pinned().check_unchanged();
                            // A revalidation failure files the gap once and fails
                            // closed (the latched flag keeps the report non-clean);
                            // the check itself re-reads the current pins rather
                            // than short-circuiting on that flag.
                            let pinned_after_error = if pinned_before_error.is_none() {
                                terminal_identity_or_gap(
                                    || context.0.note_terminal_identity_check_failed(),
                                    identity_recheck,
                                )
                                .err()
                            } else {
                                None
                            };
                            // Terminal observation health is sampled beside the
                            // reports, before the watches close on it. This feeds
                            // watch health only; the publication sample stays after
                            // `settle_terminal_drain` (trace terminal-order contract).
                            // A failed read seals from a default (unknown health) with
                            // a gap instead of discarding the sealed reports.
                            let default_watch = metrics::KernelEvidence::default();
                            let (watch_kernel, watch_error) = seal_terminal_or_last_good(
                        Some(&default_watch),
                        prearm_terminal_kernel(context.1),
                        |error| {
                            emit_capture_diagnostic(&format!(
                                "p11scope: terminal watch-kernel read failed; sealing the trace report with unknown watch health: {}",
                                crate::render::escape_controls(&format!("{error:#}")),
                            ));
                        },
                    )
                    .expect("a synthetic default fallback always seals");
                            let (prearm_hold, prearm_owned_run, prearm_release_ns) =
                                owned_prearm_hold(context.2.as_deref());
                            finish_prearm_terminal(
                                context.0,
                                &*context.1,
                                context.1.attach_failures(),
                                end,
                                &reports,
                                &watch_kernel,
                                *consumers.malformed_records,
                                watch_stop_ns,
                                prearm_hold,
                                prearm_owned_run,
                                prearm_release_ns,
                            );
                            let settle_start = crate::attach::monotonic_ns();
                            context.0.settle_terminal_drain();
                            consumers.scheduling.span_stage(
                                crate::timing::StageKind::Cleanup,
                                "settle_terminal_drain",
                                settle_start,
                                crate::attach::monotonic_ns(),
                            );
                            let trace_truncated =
                                end == CaptureEnd::LimitReached || *context.3 == Some(0);
                            let maps_start = Instant::now();
                            // A failed kernel-evidence read seals with unknown
                            // evidence (defaulted) and a named gap, like the reports
                            // above.
                            let default_kernel = metrics::KernelEvidence::default();
                            let (terminal_kernel, kernel_error) = seal_terminal_or_last_good(
                        Some(&default_kernel),
                        metrics::kernel_evidence(context.1),
                        |error| {
                            emit_capture_diagnostic(&format!(
                                "p11scope: terminal kernel-evidence read failed; sealing the trace report with unknown kernel evidence: {}",
                                crate::render::escape_controls(&format!("{error:#}")),
                            ));
                        },
                    )
                    .expect("a synthetic default fallback always seals");
                            consumers
                                .scheduling
                                .add_phase(SchedulingPhase::Maps, maps_start.elapsed());
                            consumers.scheduling.note_terminal(
                                terminal_kernel.ring_loss,
                                context.0.capture_facts().discovery_losses()[0],
                            );
                            // Pre-publication detach work only: the terminal
                            // callback publishes before the producers detach, so
                            // this reads 0 in every Detailed report and the
                            // post-publication teardown stays explicitly unmeasured.
                            consumers.scheduling.add_phase(
                                SchedulingPhase::Detach,
                                Duration::from_millis(context.1.detach_wall_ms()),
                            );
                            // Flush every pre-terminal byte BEFORE snapshotting, so
                            // the terminal records account all drops so far (F3:
                            // snapshotting first stranded the terminal flush's drops
                            // outside the emitted EVIDENCE).
                            flush_stdout(context.5, context.6)?;
                            collect_sink_drops(
                                context.5,
                                consumers.scheduling,
                                &mut None,
                                Instant::now(),
                            );
                            consumers.scheduling.sync_discovery_deferrals(context.0);
                            consumers.scheduling.sync_engine_stages(context.0);
                            consumers
                                .scheduling
                                .sync_newcomer_stats(context.0, crate::attach::monotonic_ns());
                            consumers.scheduling.sync_tail_stats(context.0);
                            // The reap below never drains a ring, so the terminal ring
                            // reading stays contemporaneous ahead of it, and the reap keeps
                            // sitting immediately before the seal.
                            let ring_outcome = note_terminal_ring_reading(context.0, &*context.1);
                            // A staged child that already exited is reaped before the seal,
                            // so the sealed disposition and the process exit agree on its
                            // natural status; a live child stays staged for the outer commit.
                            if let Some(owned) = context.2.as_deref_mut() {
                                reap_exited_staged_handoff_before_seal(
                                    &mut owned.pending_handoff,
                                    &mut owned.handoff_note,
                                    &mut owned.exit_code,
                                    &mut owned.still_running,
                                );
                            }
                            // The frozen consumer map pins the single-line coordinator
                            // projections below; keep them byte-stable for the marker.
                            #[rustfmt::skip]
                    let mut evidence =
                        evidence_for(
                            context.0,
                            context.0.capture_facts(),
                            context.1.attached_probes(),
                            context.1.dynamic_per_offset_attached(),
                            context.1.static_multi_attached()
                                || context.1.dynamic_multi_attached(),
                            context.1.attach_backend_evidence(),
                            context.1.object_capture_evidence(),
                            context.1.attach_failures(),
                            &reports,
                            terminal_kernel,
                            consumers.tracker.evidence(),
                            *consumers.malformed_records,
                            consumers.state,
                            context.0.pinned().provider_changed(),
                            true,
                            context.2.as_deref().map_or_else(Default::default, |owned| owned.coordinator.counters()),
                            context.2.as_deref().map_or(0, |owned| owned.coordinator.engine_incomplete_retirements()),
                            context.2.as_deref().and_then(|owned| owned.coordinator.refusal()),
                            context.2.as_deref().and_then(|owned| {
                                if owned.settlement_unknown {
                                    None
                                } else {
                                    Some(owned.still_running)
                                }
                            }),
                            capture_tracking_degraded,
                            consumers
                                .scheduling
                                .snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
                            uretprobe_override.clone(),
                            context.2.as_deref().and_then(|owned| {
                                if owned.settlement_unknown {
                                    None
                                } else {
                                    owned.still_running.then_some(owned.pid)
                                }
                            }),
                            None,
                            context.1.unpublished_mechanisms(),
                        );
                            // An unsettled child, failed terminal reads (sealed
                            // with unknown counts/evidence above), a failed loss
                            // report, and failed pinned/watch reads each force
                            // PARTIAL via the `skipped` cause, like the profile
                            // terminal.
                            let settlement_unknown = context
                                .2
                                .as_deref()
                                .is_some_and(|owned| owned.settlement_unknown);
                            if settlement_unknown {
                                evidence.skipped.push(crate::render::SkippedOut {
                                    name: "discovery subject".into(),
                                    reason: "discovery unavailable".into(),
                                });
                                evidence.run_tree_handed_back =
                                    Some(context.0.run_tree_handed_back());
                            }
                            if reports_error.is_some() || kernel_error.is_some() {
                                evidence.skipped.push(crate::render::SkippedOut {
                                    name: "discovery subject".into(),
                                    reason: "discovery unavailable".into(),
                                });
                            }
                            // A failed identity revalidation is already filed by the
                            // latch through the engine gap; the watch read and the
                            // loss report file here.
                            if watch_error.is_some() || loss_error.is_some() {
                                evidence.skipped.push(crate::render::SkippedOut {
                                    name: "discovery subject".into(),
                                    reason: "discovery unavailable".into(),
                                });
                            }
                            apply_terminal_ring_outcome(&mut evidence, ring_outcome);
                            // Trace without `-o` writes its data to stdout, so only
                            // there are slow-sink drops lost data (review F-4).
                            evidence.stdout_data_sink = context.7.is_none();
                            // DR-RETRO-C6-1: a capped trace printed no line for the
                            // events drained after the cap, so truncation is an
                            // observation cause even behind a proven drain.
                            evidence.trace_truncated = trace_truncated;
                            evidence.apply_stop_quiescence(consumers.stop_quiescence);
                            evidence.settle_terminal(true);
                            // Every seal failure is kept for the nonzero exit below;
                            // the publication combines with it instead of dropping it.
                            let snapshot_error = match (reports_error, kernel_error) {
                                (None, None) => None,
                                (Some(error), None) | (None, Some(error)) => Some(error),
                                (Some(reports), Some(kernel)) => {
                                    Some(also_failed(reports, kernel, "terminal snapshot"))
                                }
                            };
                            let pinned_error = match (pinned_before_error, pinned_after_error) {
                                (None, None) => None,
                                (Some(error), None) | (None, Some(error)) => Some(error),
                                (Some(before), Some(after)) => {
                                    Some(also_failed(before, after, "terminal pinned check"))
                                }
                            };
                            let snapshot_error = snapshot_error.map(|error| {
                                error.context(
                            "terminal snapshot failed; trace report sealed with unknown counts",
                        )
                            });
                            let watch_error = watch_error.map(|error| {
                        error.context(
                            "terminal watch-kernel read failed; trace report sealed with unknown watch health",
                        )
                    });
                            let loss_error = loss_error.map(|error| {
                        error.context(
                            "terminal trace-loss report failed; trace report sealed with unknown loss accounting",
                        )
                    });
                            let mut terminal_error = combine_terminal_errors([
                                snapshot_error,
                                pinned_error,
                                watch_error,
                                loss_error,
                            ]);
                            if *consumers.malformed_records > 0 {
                                let _ = crate::sink::try_stderr_line(&format!(
                                    "p11scope: {} malformed ring-buffer records discarded this capture",
                                    *consumers.malformed_records
                                ));
                            }
                            emit_trace_terminal_accounted(
                                &mut evidence,
                                policy,
                                trace_limit,
                                max_events.is_some(),
                                &reports,
                                consumers.tracer.as_deref().expect("trace consumer"),
                                consumers.scheduling,
                                context.5,
                                context.6,
                                context.7,
                                stdout_is_file,
                                crate::cli::text_verbosity(),
                            )
                            .map_err(|error| {
                                terminal_publication_error(terminal_error.take(), error)
                            })?;
                            crate::attach::reexec_diagnostic::terminal!(context.1, |diag| {
                                let gap = context.1.physical_gap_summary();
                                diag.finish(
                                    crate::attach::reexec_diagnostic::canary_counts(&reports),
                                    consumers
                                        .tracer
                                        .as_deref()
                                        .expect("trace consumer")
                                        .raw_calls(),
                                    [
                                        evidence.scheduling.sink_dropped_bytes,
                                        evidence.scheduling.sink_timeouts,
                                        evidence.scheduling.sink_stall_ms,
                                        u64::from(*context.6),
                                    ],
                                    [
                                        Some(gap.episodes),
                                        Some(u64::from(gap.open)),
                                        Some(u64::from(gap.unknown)),
                                        gap.max_gap_ns.map(|n| n / 1_000_000),
                                    ],
                                );
                            });
                            let summaries = timing_summary_lines(&evidence.scheduling);
                            poll_terminal_cancellation();
                            emit_timing_summaries(&evidence.scheduling, &summaries);
                            emit_pidcache_stats(context.0);
                            if let Some(error) = terminal_error {
                                return Err(error);
                            }
                            Ok(evidence)
                        },
                    );
                    combine_deferred_failure(sealed, stdout_error.take())
                },
            );
            // A0 end-of-capture line: `-v` stderr only. The trace path seals
            // no `Value` tree, so R5 stays N/A; R11 rides the live tracer.
            // Minor 3: the floor ring row honours `--ring-bytes` like profile.
            if capture_diagnostics_on() {
                crate::memory_counters::emit_line(
                    &crate::memory_counters::MemorySnapshot::for_trace(
                        clock.elapsed().as_secs(),
                        capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
                        resolve_capture_ring_bytes(policy, false, ring_bytes),
                        None,
                        &tracer_memory_lens(&tracer),
                    ),
                );
            }
            trace_outcome
        },
    )
}
