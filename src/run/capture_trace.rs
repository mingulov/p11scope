//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;
mod terminal;
use terminal::seal_trace_terminal;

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
                    FatalSite::CreateTraceOutput,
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
            } = open_stdout_or_settle(engine, session, owned.as_deref_mut(), interrupted)?;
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
            if policy.uses_unsafe_decoders() {
                load_mech_shapes_or_settle(
                    &mut state,
                    engine,
                    session,
                    owned.as_deref_mut(),
                    interrupted,
                )?;
            }
            let mut tracer = trace::Tracer::new(engine.plan());
            if let (Some(command), Some(owned)) = (owned_command, owned.as_deref()) {
                tracer.set_owned_command(owned.pid, command.to_string());
            }
            #[cfg(feature = "h6-reexec-diagnostic")]
            let reexec_diagnostic = session.reexec_diagnostic();

            let mut stdout_open = stdout_open_init;
            let mut malformed_records: u64 = 0;
            let mut last_reported_loss: u64 = 0;
            let mut scheduling = SchedulingAccumulator::default();
            scheduling.note_resource(crate::timing::ResourcePoint::Start, resource_start);
            scheduling.note_attach(session.attach_mono_ns());
            let mut last_sink_note = None;
            let mut last_frame = crate::clock::now() - drain;
            let mut frames = 0u64;
            let mut ticks = 0u64;
            let mut pin_gate = crate::timing::PinSweepGate::new();
            let clock = crate::clock::now();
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
            engine.capture_ends_in(
                duration.map(|limit| limit.saturating_sub(crate::clock::elapsed(&clock))),
            );
            engine.complete_initial_arming(&mut *session, &|| {
                interrupted.interrupted()
                    || duration.is_some_and(|limit| crate::clock::elapsed(&clock) >= limit)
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
                    ObserverFatal::new(FatalSite::EmitTraceHeader, error),
                    engine,
                    session,
                    owned.as_deref_mut(),
                    interrupted,
                ));
            }
            report_loader_readiness(engine, session);
            #[rustfmt::skip]
    let loop_result = (|| -> Result<CaptureEnd, ObserverFatal> {
    loop {
        stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
        ticks += 1;
        let tick_start = crate::clock::now();
        let elapsed = crate::clock::elapsed(&clock);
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
        let pass = discovery_due(crate::clock::elapsed(&last_frame), drain, || {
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
                    advance_trace_frame_clock(frame_clock, pass, crate::clock::now());
                    let phase_start = crate::clock::now();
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
                            ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error)
                        })?,
                        DiscoveryPass::PendingStop => service_pending_stop(
                            context.0,
                            context.1,
                            context.2.as_deref_mut(),
                            interrupted,
                        )
                        .map_err(|error| {
                            ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error)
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
                                    ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error)
                                })?;
                            consumers
                                .scheduling
                                .note_discovery_backlog(outcome.pending && outcome.progressed);
                            (outcome.changed, false)
                        }
                    };
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::Discovery, crate::clock::elapsed(&phase_start));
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
                    .map_err(|error| ObserverFatal::new(FatalSite::EndDecision, error))?;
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
                                || duration.is_some_and(|d| crate::clock::elapsed(&clock) >= d)
                        },
                        EventsDrainBound::Live,
                    )
                    .map_err(|error| ObserverFatal::new(FatalSite::DrainEvents, error))?;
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
                    let phase_start = crate::clock::now();
                    let outcome = report_trace_loss(
                        context.1,
                        context.4,
                        context.5,
                        context.6,
                        context.7,
                    )
                    .map_err(|error| ObserverFatal::new(FatalSite::TraceLoss, error));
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
                        .add_phase(SchedulingPhase::Maps, crate::clock::elapsed(&phase_start));
                    outcome
                },
                |context| {
                    let pinned = context.0.pinned();
                    if pin_gate.should_sweep(pinned.revision(), false) {
                        pinned.check_unchanged().map(|_| ()).map_err(|error| {
                            ObserverFatal::new(
                                FatalSite::PinCheck,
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
        .map_err(|error| ObserverFatal::lift_loop_error(FatalSite::TraceTick, error))?;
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
            crate::clock::now,
        );
        flush_stdout(stdout, &mut stdout_open)
            .map_err(|error| ObserverFatal::new(FatalSite::Stdout, error))?;
        if let Some(f) = out_file.as_mut() {
            f.flush()
                .context("flushing trace output file")
                .map_err(|error| ObserverFatal::new(FatalSite::TraceOutput, error))?;
        }
        if !stdout_open && out_file.is_none() {
            break Ok(CaptureEnd::Error);
        }
        collect_sink_drops(
            stdout,
            &mut scheduling,
            &mut last_sink_note,
            crate::clock::now(),
        );
        scheduling.note_longrun_tick(ticks, crate::clock::elapsed(&tick_start));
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
            .map_err(|error| ObserverFatal::new(FatalSite::DrainRounds, error))?;
        wait_until_ready(
            &session.readiness_fds_with_held(engine.discovery_held_len()),
            ready_sleep_duration(
                paused,
                scheduling.last_drain_had_backlog() || scheduling.last_discovery_backlog(),
                drain.saturating_sub(crate::clock::elapsed(&last_frame)),
            ),
        );
    }
    })();
            let loop_result =
                look_before_the_end(engine, session, owned.is_some(), loop_result, |plan| {
                    state.sync_plan(plan);
                    tracer.sync_plan(plan);
                });
            let stop_started = crate::clock::now();
            stop_capture_loop(
                engine,
                session,
                owned.as_deref_mut(),
                interrupted,
                &cancellation,
                ticks,
                &loop_result,
            );
            let poll_terminal_cancellation = || {
                observe_capture_cancel(
                    interrupted,
                    &cancellation,
                    ticks,
                    CancellationPhase::Finalization,
                );
            };
            // The identity stop takes what is left of the quiesce budget.
            let mut terminal = None;
            begin_trace_identity_stop(
                engine,
                session,
                &mut identities,
                &mut terminal,
                STOP_QUIESCE_BUDGET.saturating_sub(crate::clock::elapsed(&stop_started)),
            );
            // The watch stop precedes this loop-end sample, which follows
            // the identity stop.
            let watch_stop_ns = report_loop_end(
                engine,
                session,
                owned.is_some(),
                &mut scheduling,
                &loop_result,
                true,
            );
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
                        let phase_start = crate::clock::now();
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
                        scheduling
                            .add_phase(SchedulingPhase::Drain, crate::clock::elapsed(&phase_start));
                        collect_sink_drops(stdout, &mut scheduling, &mut None, crate::clock::now());
                    }),
                    |discovery_drain: &mut crate::events::OwnedDiscoveryDrain| {
                        poll_terminal_cancellation();
                        if quiesce_overflow {
                            return;
                        }
                        stage_quiesced_from_ring(
                            discovery_drain,
                            &mut staged_records,
                            &mut staged_malformed,
                            quiesce_cap,
                            &mut quiesce_overflow,
                        );
                    },
                    crate::clock::now,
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
                        |context, end| {
                            settle_after_quiesce_error(
                                context.0,
                                context.1,
                                context.2.as_deref_mut(),
                                end,
                                interrupted,
                            )
                        },
                        // Trace `-o` is a live stream, not a sealed report:
                        // quiesce-error publication stays profile-only until a
                        // trace abandon contract asks for its own terminal line.
                        // A degraded stdout still joins the union, like every
                        // other terminal, so the run names it and exits nonzero.
                        |_| combine_deferred_failure(Ok(()), stdout_error.take()),
                        |context| {
                            detach_capture_producers(
                                context.1,
                                interrupted,
                                &poll_terminal_cancellation,
                            )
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
                    detach_capture_producers(context.1, interrupted, &poll_terminal_cancellation)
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
                            let phase_start = crate::clock::now();
                            let mut post_q_discovery = false;
                            let mut terminal_gap_due = false;
                            let drained = match quiesced {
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
                            };
                            let (plan_changed, fatal) = terminal_discovery_outcome(
                                context.0,
                                drained,
                                terminal_gap_due,
                                post_q_discovery,
                                consumers,
                                phase_start,
                            )?;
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
                                crate::clock::now(),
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
                                crate::bpf_maps::rings::events::LABEL,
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
                                crate::clock::now(),
                            );
                            Ok(())
                        },
                        |context| context.0.note_terminal_events_drain_failure(),
                        |context, consumers| {
                            seal_trace_terminal(
                                context,
                                consumers,
                                end,
                                watch_stop_ns,
                                policy,
                                trace_limit,
                                max_events,
                                stdout_is_file,
                                &uretprobe_override,
                                &poll_terminal_cancellation,
                            )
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
                        crate::clock::elapsed(&clock).as_secs(),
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
