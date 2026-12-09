//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn capture_profile(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    policy: CapturePolicy,
    duration: Option<Duration>,
    mut output: Option<AtomicFile>,
    interrupted: &SignalState,
    mut owned: Option<&mut Owned>,
    drain: Duration,
    ring_bytes: Option<u32>,
    uretprobe_override: Option<render::UretprobeOverride>,
    resource_start: crate::timing::ResourceSample,
    counter_inputs: Option<metrics::CounterCaptureInputs>,
    select_endpoint: Option<&str>,
) -> Result<render::Evidence> {
    // Opened by the caller before the attach; published by `commit()` only
    // once the final report is written.
    let has_output = output.is_some();
    let cancellation = CaptureCancellation::default();
    let live_display = LiveDisplay::for_capture(owned.is_some());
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
    let profile = policy.uses_events();
    let mode = if profile { "profile" } else { "metrics" };
    if !profile {
        // No EVENTS consumer, no transfer: disable tap intake so exits
        // cost one branch instead of filling the bounded queue.
        engine.disable_exit_taps();
    }
    let mut collection = metrics::CaptureCollection::new(counter_inputs);

    // Only `--mode profile` decodes the event stream; `--mode metrics` never
    // drains the ring buffer, so it stays the lighter, maps-only level.
    let domain = session.events_domain();
    let mut state = semantics::State::for_capture(engine.plan(), policy, domain.clone());
    state.set_cgroup_label_root(std::path::PathBuf::from("/sys/fs/cgroup"));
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
    let clock = Instant::now();
    let mut mem_cadence = crate::memory_counters::MemoryCadence::new();
    // A0 floor row: the observer's own RSS once attach is done, before
    // the first tick grows anything (the discovery-baseline proxy A1
    // refines against smaps). Gated on diagnostics: the default path
    // pays no `/proc/self/status` read per capture (Minor 1).
    let mem_baseline_rss_kb =
        crate::memory_counters::baseline_rss_if_diagnostics(capture_diagnostics_on());
    let drain_events = |session: &mut Session,
                        state: &mut semantics::State,
                        tracker: &mut process::Tracker,
                        acc: &mut SchedulingAccumulator,
                        bound: EventsDrainBound<'_>|
     -> Result<u64> {
        let (terminal, quiesced) = match bound {
            EventsDrainBound::Live => (session.producers_detached(), None),
            EventsDrainBound::Terminal => (true, None),
            EventsDrainBound::Quiesced {
                events_q,
                post_q_record,
            } => (true, Some((events_q, post_q_record))),
        };
        let drain = session.event_drain()?;
        if let Some((events_q, post_q_record)) = quiesced {
            let phase_start = Instant::now();
            let span_start = crate::attach::monotonic_ns();
            let drained = drain_profile_events_to_position(drain, events_q, state, tracker, scope);
            acc.span_stage(
                crate::timing::StageKind::Drain,
                "drain_profile_q",
                span_start,
                crate::attach::monotonic_ns(),
            );
            let (malformed, post_q) = drained?;
            *post_q_record |= post_q;
            acc.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
            acc.note_drain_at(Instant::now());
            acc.note_terminal_drain(false);
            return Ok(malformed);
        }
        let budget = ReadyBudget::tick();
        let phase_start = Instant::now();
        let span_start = crate::attach::monotonic_ns();
        let polled = poll_ready(
            terminal,
            &budget,
            crate::events::LIVE_POLL_QUANTUM,
            &mut || interrupted.interrupted() || duration.is_some_and(|d| clock.elapsed() >= d),
            || {
                select_and_drain_events(
                    &mut *drain,
                    |_: &crate::events::OwnedDrain| crate::events::poll_quantum(terminal),
                    |drain, quantum| drain_profile_events(drain, state, tracker, scope, quantum),
                )
            },
        );
        acc.span_stage(
            crate::timing::StageKind::Drain,
            if terminal {
                "drain_profile_terminal"
            } else {
                "drain_profile_live"
            },
            span_start,
            crate::attach::monotonic_ns(),
        );
        let outcome = polled?;
        acc.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
        acc.note_drain_at(Instant::now());
        if terminal {
            acc.note_terminal_drain(outcome.may_remain);
        } else {
            acc.note_live_drain(&outcome);
        }
        Ok(outcome.malformed)
    };
    let mut malformed_records: u64 = 0;
    let capture_tracking_degraded = initial_tracking_evidence(
        scope,
        session.process_creation_tracking_unavailable().is_some(),
        session.lifecycle_tracking_unavailable().is_some(),
    );
    let mut stdout_open = stdout_open_init;
    let wall_start = SystemTime::now();
    let mut scheduling = SchedulingAccumulator::default();
    scheduling.note_resource(crate::timing::ResourcePoint::Start, resource_start);
    scheduling.note_attach(session.attach_mono_ns());
    let mut last_sink_note = None;
    let mut last_frame = Instant::now() - drain;
    let mut frames = 0u64;
    let mut ticks = 0u64;
    let mut pin_gate = crate::timing::PinSweepGate::new();
    let mut last_snapshot: Option<metrics::CaptureSnapshot> = None;
    #[cfg(test)]
    crate::first_use_probe::discovery_loss(
        crate::first_use_probe::DiscoveryStage::BeforeLoop,
        session,
    );
    // Authoritative loop-start stamp (T2, G-14): the last clock read before
    // the first tick.
    scheduling.note_loop_start(crate::attach::monotonic_ns());
    scheduling.sample_resource(crate::timing::ResourcePoint::Readiness);
    if let Some(line) = attach_fallback_line(session.backend_fallback()) {
        emit_capture_diagnostic(&line);
    }
    // The pid-scope target, resolved once probes are attached (usually
    // alive; an exit between attach and the read is named via the exit
    // reason): stderr names it beside the readiness line. The read is
    // bound to the target's retained pin — the owned child's pin on the
    // degraded run path, else the named view's — so a recycled pid never
    // misattaches an unrelated program's exe. The terminal block re-reads
    // the same pin and reconciles: a mid-capture exec replaces this
    // attach-time name with the end-of-capture executable.
    let target_caller = match scope {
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
    // Per-scope arming order: a `--pid` capture and an owned `run`
    // finish the deferred initial arming (and the endpoint selection
    // below) before the `capturing:` line, so a workload gated on that
    // line is counted from its first call and no post-ready window
    // exists — including the K0 detail window, whose selection-time
    // read must precede a gated child's first call. (An owned child
    // that ignores the line still starts before selection; its early
    // calls can fall outside the detail.) Wide scopes keep the
    // completion after the ready line (the desktop startup win); their
    // completion names a window gap only when it added counting
    // coverage (a new plan slot). Failures degrade to named PARTIAL
    // gaps; a stop between views — Ctrl-C or the `--duration` deadline
    // — ends arming early the same way, and the loop's own stop path
    // below still writes the report. Owned runs never pend, so the
    // completion is a no-op there. The cleanup pass can change the plan
    // silently, so the semantic state re-syncs exactly as on a
    // plan-changed tick; nothing has been observed yet, so the purge is
    // empty.
    let arm_before_ready = matches!(scope, Scope::Pid(_)) || owned.is_some();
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
    // 6.15: resolve the CLI endpoint selection once, against the live
    // broad plan, before the loop, and open the K0 detail window over
    // a resolution with the selection-time broad read. The attempt —
    // resolved slot or named refusal — records into the additive
    // ledger the report composes; aggregate capture is untouched on
    // every path. It resolves here, after the deferred initial arming
    // completes, so it reads the post-completion plan exactly as when
    // the start armed inline — and under `--pid` that is still before
    // the `capturing:` line, so the detail window is open before a
    // gated workload can call.
    let mut selection_ledger = metrics::selected_detail_driver::SelectionLedger::new();
    let mut k0_window: Option<metrics::selected_detail_driver::K0Window> = None;
    if let Some(name) = select_endpoint
        && let Some(resolved) = metrics::selected_detail_driver::run_metrics_selection_stage(
            name,
            engine.plan(),
            scope,
            owned.as_ref().map(|owned| owned.pid),
            &mut selection_ledger,
        )
    {
        let crate::plan::AdmissionPolicy::Counters(budget) = engine.plan().admission_policy()
        else {
            unreachable!("resolve_selection admits Counters plans only");
        };
        k0_window = metrics::selected_detail_driver::open_k0_production(
            resolved,
            budget.endpoint_limit() as usize,
            crate::attach::counter_banks::COUNTER_RV_KEY_POOL,
            engine.counter_reserver(),
            session,
            engine.plan(),
            engine.pinned(),
            session.pid_lifecycle_facts(),
            metrics::selected_detail_driver::k0_comparable_losses(&engine.capture_facts()),
            owned.is_some(),
            &mut selection_ledger,
        );
    }
    // A selection that never opened a window says so once, here:
    // the JSON ledger alone left `--select-endpoint` a silent
    // no-op. The close path stays quiet for these (no window opened).
    if let Some(name) = select_endpoint
        && k0_window.is_none()
        && let Some((_, Some(refusal))) = selection_ledger.selection_outcome()
    {
        emit_capture_diagnostic(
            &metrics::selected_detail_driver::format_selection_refused_line(
                name,
                refusal,
                owned.is_some(),
            ),
        );
    }
    if arm_before_ready {
        emit_capture_diagnostic(&capture_ready_line(
            session.attached_probes(),
            owned.is_some(),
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
    #[cfg(test)]
    crate::first_use_probe::loop_started(&session.events_domain(), scheduling.loop_start_mono_ns);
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
        // One frame-clock read decides this tick's whole frame (F-T8-1).
        let tick_frame = profile_frame_decisions(|| last_frame.elapsed(), drain);
        let tick = {
            let mut context = (&mut *engine, &mut *session, &mut owned);
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut process_tracker,
                tracer: None,
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            let frame_tick = &mut frames;
            let snapshot_cache = &mut last_snapshot;
            capture_tick_with(
                &mut context,
                &mut consumers,
                |context: &mut ProfileTickContext<'_, '_>, consumers: &mut CaptureConsumers<'_>| {
                    // Stopped run members first: their providers stage
                    // and attach before they run (no-op without stops).
                    if let Some(hooks) = context
                        .2
                        .as_deref_mut()
                        .and_then(|owned| owned.member_stops.as_mut())
                    {
                        context.0.service_member_stops(hooks, context.1, None);
                    }
                    // Learned files stage before the pass decision, so a
                    // staging owed this tick can expedite this tick's frame.
                    context.0.service_learned_files();
                    context.0.apply_learned_staging(context.1);
                    // Owned-tree watch likewise: unseen members are
                    // noticed and their provider files proven by direct
                    // scan every few ticks (E1). No-op except on the
                    // owned run-tree scope.
                    context
                        .0
                        .owned_tree_watch(crate::attach::monotonic_ns());
                    // Fresh every tick: only this tick's backlog pass may
                    // schedule a zero sleep below.
                    consumers.scheduling.note_discovery_backlog(false);
                    // Eager, not lazy: a second gate closure would fight the
                    // stop closure for the context borrow, and this reads no
                    // clock — the tick's one frame read stays the gate's.
                    let discovery_pending = context
                        .0
                        .discovery_backlog_pending(context.1.staged_discovery_len());
                    let Some(pass) = discovery_due(tick_frame.since_frame, drain, || {
                        owned_stop_pending(context.0, context.1, context.2.as_deref(), interrupted)
                    }, || discovery_pending) else {
                        return Ok((false, false, context.0.plan()));
                    };
                    #[cfg(test)]
                    crate::first_use_probe::discovery_loss(
                        crate::first_use_probe::DiscoveryStage::BeforeFirstDiscovery,
                        context.1,
                    );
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
                    #[cfg(test)]
                    crate::first_use_probe::discovery_loss(
                        crate::first_use_probe::DiscoveryStage::AfterFirstDiscovery,
                        context.1,
                    );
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
                    if profile {
                        *consumers.malformed_records += drain_events(
                            context.1,
                            consumers.state,
                            consumers.tracker,
                            consumers.scheduling,
                            EventsDrainBound::Live,
                        )
                        .map_err(|error| {
                            ObserverFatal::new("loop:drain-events", error)
                        })?;
                        // Exit transfer after the EVENTS drain, inside the
                        // same gate: exits the discovery pass just tapped
                        // stamp the current producer position and retire on
                        // the next drain (newly tapped exits wait one tick;
                        // the terminal transfer below has no next drain, so
                        // it runs ahead instead). A positions failure skips
                        // the transfer; the drain above already ran.
                        if let Ok(positions) = context.1.event_drain_positions() {
                            transfer_exit_taps(
                                context.0,
                                consumers.tracker,
                                positions.producer,
                            );
                        }
                    }
                    if !consumers.scheduling.longrun_first_loss_sampled {
                        let event_loss = if profile {
                            metrics::lost_events(context.1).ok()
                        } else {
                            None
                        };
                        consumers.scheduling.note_longrun_first_loss(
                            event_loss,
                            context.0.capture_facts().discovery_losses()[0],
                            profile,
                        );
                    }
                    Ok(None)
                },
                |context, consumers| {
                    profile_tick_snapshot(tick_frame, snapshot_cache, || {
                        let phase_start = Instant::now();
                        let snapshot = collection.fresh(
                            context.1, context.0.plan(), context.0.pinned(), profile,
                        )?;
                        consumers
                            .scheduling
                            .add_phase(SchedulingPhase::Maps, phase_start.elapsed());
                        Ok(snapshot)
                    })
                    .map_err(|error| ObserverFatal::new("loop:snapshot", error))
                },
                |context| {
                    let pinned = context.0.pinned();
                    if pin_gate.should_sweep(pinned.revision(), tick_frame.render) {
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
            )?
        };
        let (paused, snapshot) = match tick {
            CaptureTick::Continue { paused, snapshot } => (paused, snapshot),
            CaptureTick::End(end) => break Ok(end),
        };
        let reports = snapshot.reports();
        let kernel_evidence = snapshot.kernel_evidence();
        // Last-good identity sample for the long-run verdict: a tick
        // whose COOKIE_CTL cell read unknown keeps the previous
        // sample instead of overwriting it with unread zeros.
        scheduling.sync_identity_evidence(&kernel_evidence);

        if tick_frame.render {
            last_frame = Instant::now();
            let render_start = Instant::now();
            scheduling.sync_discovery_deferrals(engine);
            scheduling.sync_engine_stages(engine);
            scheduling.sync_newcomer_stats(engine, crate::attach::monotonic_ns());
            scheduling.sync_tail_stats(engine);
            note_session_ring_reading(engine, session);
            let mut ev = evidence_for(
                engine,
                engine.capture_facts(),
                session.attached_probes(),
                session.dynamic_per_offset_attached(),
                session.static_multi_attached() || session.dynamic_multi_attached(),
                session.attach_backend_evidence(),
                session.object_capture_evidence(),
                session.attach_failures(),
                reports,
                kernel_evidence,
                process_tracker.evidence(),
                malformed_records,
                &state,
                engine.pinned().provider_changed(),
                profile,
                owned.as_deref().map_or_else(Default::default, |owned| owned.coordinator.counters()),
                owned
                    .as_deref()
                    .map_or(0, |owned| owned.coordinator.engine_incomplete_retirements()),
                owned
                    .as_deref()
                    .and_then(|owned| owned.coordinator.refusal()),
                owned.as_deref().map(|owned| owned.still_running),
                capture_tracking_degraded,
                scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
                uretprobe_override.clone(),
                owned
                    .as_deref()
                    .and_then(|owned| owned.still_running.then_some(owned.pid)),
                None,
                session.unpublished_mechanisms(),
            );
            render::apply_counter_snapshot(&mut ev, &snapshot);
            render::apply_legacy_gaps(&mut ev, &snapshot);
            render::apply_snapshot_failure(&mut ev, &snapshot);
            let frame = render::live_snapshot_scoped(
                &snapshot,
                &ev,
                elapsed,
                &engine.capture_facts().heading(),
                mode,
                policy,
                scope.kind(),
                state.mechanisms(),
                target_caller.as_ref(),
                &state.sessions(),
                state.logins(),
            );
            if let Some(bytes) = live_display.frame_bytes(&frame, false) {
                write_stdout(stdout, &mut stdout_open, bytes.as_bytes())
                    .map_err(|error| ObserverFatal::new("loop:stdout", error))?;
                flush_stdout(stdout, &mut stdout_open)
                    .map_err(|error| ObserverFatal::new("loop:stdout", error))?;
            }
            // The frame freed its pin batch; hand the peak back before the
            // next frame allocates (see `reclaim_pass_heap`).
            if finish_profile_render_frame(
                &mut scheduling,
                render_start,
                stdout_open,
                has_output,
                crate::inventory::reclaim_pass_heap,
            ) {
                break Ok(CaptureEnd::Error);
            }
        }
        request_profile_recovery_frame(
            &mut last_frame,
            drain,
            engine.take_immediate_exec_recovery_frame()
                | engine.take_learned_frame()
                | engine.take_handles_freed_frame(),
            Instant::now,
        );
        collect_sink_drops(
            stdout,
            &mut scheduling,
            &mut last_sink_note,
            Instant::now(),
        );
        scheduling.note_longrun_tick(ticks, tick_start.elapsed());
        scheduling.maybe_sample_resource_periodic();
        maybe_emit_memory_line(&mut mem_cadence, |elapsed| {
            crate::memory_counters::MemorySnapshot::for_profile(
                elapsed,
                capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
                resolve_capture_ring_bytes(policy, false, ring_bytes),
                None,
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
    // The loop ended: no run member is stopped past it (the terminal
    // quiesce below runs no stop service).
    if let Some(owned) = owned.as_deref_mut() {
        owned.end_member_stops(engine);
    }
    if matches!(loop_result, Ok(CaptureEnd::TargetExit)) {
        // Owned runs name the child's status instead of this marker.
        if owned.is_none() {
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
    // F3: watches close at the first effective STOP, not at this later
    // loop-end sample.
    let watch_stop_ns = prearm_stop_ns(session.stop_gate().first_stop(), loop_end_ns);
    let loop_end_reason = match &loop_result {
        Ok(end) => end.reason_label(),
        Err(_) => render::LOOP_END_ERROR,
    };
    let loop_event_loss = if profile {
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
    // per-tick samples above are the last good state, and this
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
    // K0: snapshot the exec witness while the tap is still live.
    // Quiescence invalidates the PID lifecycle tap (and the later
    // terminal drain would too), so a snapshot past this point always
    // reads terminal and would void every window as caller-changed.
    // The close compares this against the selection-time facts.
    let mut k0_close_facts = k0_window.as_ref().map(|_| session.pid_lifecycle_facts());
    // K0 shutdown tail: discovery records drained after the snapshot —
    // quiescence-staged and terminal-drained — bypass the terminal tap,
    // so the close scans them PID-matched for exec/exit/fault.
    let k0_tail_records =
        std::cell::RefCell::<Vec<p11scope_ebpf_common::DiscoveryRecord>>::new(Vec::new());
    let k0_tail_malformed = std::cell::Cell::new(0u64);
    // A0 (R5): the sealed report `Value`'s heap, measured at the seal
    // site below; `None` without `-o` (no tree is built).
    let mut seal_value_bytes: Option<u64> = None;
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
        // K0 tail starts past the pre-snapshot staged prefix: those items
        // left the ring before the snapshot and already feed the witness.
        let k0_prefix_records = staged_records.len();
        let k0_prefix_malformed = staged_malformed;
        let k0_active = k0_window.is_some();
        // Quiescence staging shares one allowance with what the Engine still
        // holds (H5); the first record past the cap stays unread and later
        // polls stop draining discovery.
        let quiesce_cap = crate::discovery::engine::DISCOVERY_HELD_CAP
            .saturating_sub(engine.discovery_held_len());
        let mut quiesce_overflow = false;
        let stop_state = session.quiesce_terminal(
            STOP_QUIESCE_BUDGET,
            if profile {
                Some(|events_drain: &mut crate::events::OwnedDrain| {
                    poll_terminal_cancellation();
                    if service_error.is_some() {
                        return;
                    }
                    let phase_start = Instant::now();
                    match drain_profile_events(
                        events_drain,
                        &mut state,
                        &mut process_tracker,
                        scope,
                        Some(crate::events::LIVE_POLL_QUANTUM),
                    ) {
                        Ok((malformed, _)) => {
                            malformed_records += malformed;
                        }
                        Err(error) => service_error = Some(error),
                    }
                    scheduling.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
                })
            } else {
                None
            },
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
                events_q: if profile {
                    session.event_drain_positions()?.producer
                } else {
                    0
                },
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
        if k0_active {
            k0_tail_records
                .borrow_mut()
                .extend_from_slice(&staged_records[k0_prefix_records..]);
            k0_tail_malformed.set(
                k0_tail_malformed
                    .get()
                    .saturating_add(staged_malformed.saturating_sub(k0_prefix_malformed)),
            );
        }
        let discovery_result = if k0_active {
            engine.apply_quiesced_discovery_observed(
                session,
                staged_records,
                staged_malformed,
                &mut |record: &p11scope_ebpf_common::DiscoveryRecord| {
                    k0_tail_records.borrow_mut().push(*record);
                },
                &mut |count: u64| {
                    k0_tail_malformed.set(k0_tail_malformed.get().saturating_add(count));
                },
            )
        } else {
            engine.apply_quiesced_discovery(session, staged_records, staged_malformed)
        };
        poll_terminal_cancellation();
        if discovery_result? {
            let plan = engine.plan();
            state.sync_plan(plan);
        }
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
                |context| {
                    // No Q positions exist: seal from partial state with
                    // quiescence unproven. NotReached would claim the
                    // stop gate never ran; Unproven names the
                    // attempted-but-unestablished Q.
                    let mut terminal_context = (
                        &mut *context.0,
                        &mut *context.1,
                        &mut *context.2,
                        &mut *stdout,
                        &mut stdout_open,
                        &mut output,
                        &mut collection,
                    );
                    let mut consumers = CaptureConsumers {
                        state: &mut state,
                        tracker: &mut process_tracker,
                        tracer: None,
                        malformed_records: &mut malformed_records,
                        scheduling: &mut scheduling,
                        stop_quiescence: render::StopQuiescence {
                            state: render::QuiescenceState::Unproven,
                            post_q_events: false,
                            post_q_discovery: false,
                        },
                    };
                    // K0 on the quiesce-error path: no provable close
                    // boundary, so the shared close voids the window as
                    // broad-stopping.
                    let k0 =
                        k0_window
                            .take()
                            .map(|window| metrics::selected_detail_driver::K0Close {
                                window,
                                facts: terminal_context.1.pid_lifecycle_facts(),
                                clean: false,
                                tail_records: Vec::new(),
                                tail_malformed: 0,
                            });
                    let published = run_terminal(
                        &mut terminal_context,
                        &mut consumers,
                        scope,
                        profile,
                        policy,
                        mode,
                        ring_bytes,
                        clock,
                        wall_start,
                        drain,
                        &live_display,
                        &uretprobe_override,
                        capture_tracking_degraded,
                        &poll_terminal_cancellation,
                        // Sealing during a quiesce failure: the watches end
                        // stopped, never as a clean scope end.
                        CaptureEnd::Error,
                        watch_stop_ns,
                        k0,
                        select_endpoint.map(|_| &mut selection_ledger),
                        &target_caller,
                        last_snapshot.as_ref(),
                        &mut seal_value_bytes,
                    )
                    .map(|_| ());
                    combine_deferred_failure(published, stdout_error.take())
                },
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
    let k0_terminal_active = k0_window.is_some();
    let mut finish_context = (&mut *engine, &mut *session, &mut owned);
    let outcome = finish_capture_with(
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
            let mut terminal_context = (
                &mut *context.0,
                &mut *context.1,
                &mut *context.2,
                &mut *stdout,
                &mut stdout_open,
                &mut output,
                &mut collection,
            );
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut process_tracker,
                tracer: None,
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence,
            };
            let sealed = drain_capture_terminal_with(
                &mut terminal_context,
                &mut consumers,
                quiesced,
                terminal_diagnostics().as_mut(),
                |context: &mut ProfileTerminalContext<'_, '_, '_, '_, '_, '_, '_, '_>,
                 consumers: &mut CaptureConsumers<'_>,
                 quiesced| {
                    poll_terminal_cancellation();
                    let phase_start = Instant::now();
                    let mut post_q_discovery = false;
                    let mut terminal_gap_due = false;
                    let outcome = match match quiesced {
                        Some(q) if k0_terminal_active => seal_terminal_discovery_or_gap(
                            || terminal_gap_due = true,
                            || {
                                context.0.drain_discovery_terminal_to_position_observed(
                                    context.1,
                                    q.discovery_q,
                                    &mut post_q_discovery,
                                    &mut |record: &p11scope_ebpf_common::DiscoveryRecord| {
                                        k0_tail_records.borrow_mut().push(*record);
                                    },
                                    &mut |count: u64| {
                                        k0_tail_malformed
                                            .set(k0_tail_malformed.get().saturating_add(count));
                                    },
                                )
                            },
                        ),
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
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::DiscoveryTerminal, phase_start.elapsed());
                    Ok(TerminalDiscoveryOutcome {
                        plan_changed,
                        plan: context.0.plan(),
                        fatal,
                    })
                },
                |context, consumers| {
                    poll_terminal_cancellation();
                    if profile {
                        (
                            drain_original_root_events(
                                context.1,
                                context.2.as_deref_mut(),
                                interrupted,
                                |domain, event| {
                                    reduce_profile_event(
                                        domain,
                                        consumers.tracker,
                                        consumers.state,
                                        scope,
                                        event,
                                    )
                                },
                            ),
                            None,
                        )
                    } else {
                        (Ok(OriginalRootDrain::Absent), None)
                    }
                },
                |context| context.0.note_terminal_original_root_drain_failure(),
                |context, consumers| {
                    poll_terminal_cancellation();
                    context.3.begin_tick(crate::sink::SINK_TICK_BUDGET);
                    let mut post_q_record = false;
                    // Terminal exit transfer in its own gate, ahead of the
                    // terminal EVENTS drain: exits the terminal discovery
                    // drain tapped stamp the current producer position, and
                    // the terminal drain below retires what is due (there is
                    // no next drain, so this one cannot wait a tick).
                    if profile && let Ok(positions) = context.1.event_drain_positions() {
                        transfer_exit_taps(context.0, consumers.tracker, positions.producer);
                    }
                    if profile {
                        *consumers.malformed_records += drain_events(
                            context.1,
                            consumers.state,
                            consumers.tracker,
                            consumers.scheduling,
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
                        // End-of-run reap: transfer+retire until nothing
                        // is due — one budget would strand the rest with
                        // no later drain to carry them.
                        terminal_exit_reap(
                            context.0,
                            context.1,
                            consumers.state,
                            consumers.tracker,
                        );
                    }
                    collect_sink_drops(context.3, consumers.scheduling, &mut None, Instant::now());
                    Ok(())
                },
                |context| context.0.note_terminal_events_drain_failure(),
                |context, consumers| {
                    poll_terminal_cancellation();
                    // K0: the close boundary is clean only with proven
                    // quiescence and no blind post-quiescence tail. The
                    // tail records drained after the snapshot ride into
                    // the close for their PID-matched scan.
                    let k0 = k0_window.take().map(|window| {
                        let facts = k0_close_facts
                            .take()
                            .expect("K0 close facts snapshot with the window");
                        metrics::selected_detail_driver::K0Close {
                            window,
                            facts,
                            clean: quiesced.is_some()
                                && !consumers.stop_quiescence.post_q_discovery
                                && end != CaptureEnd::Error,
                            tail_records: k0_tail_records.take(),
                            tail_malformed: k0_tail_malformed.take(),
                        }
                    });
                    run_terminal(
                        context,
                        consumers,
                        scope,
                        profile,
                        policy,
                        mode,
                        ring_bytes,
                        clock,
                        wall_start,
                        drain,
                        &live_display,
                        &uretprobe_override,
                        capture_tracking_degraded,
                        &poll_terminal_cancellation,
                        end,
                        watch_stop_ns,
                        k0,
                        select_endpoint.map(|_| &mut selection_ledger),
                        &target_caller,
                        last_snapshot.as_ref(),
                        &mut seal_value_bytes,
                    )
                },
            );
            combine_deferred_failure(sealed, stdout_error.take())
        },
    );

    /// Seals the terminal profile evidence and publishes the `-o` report:
    /// the snapshot half of quiesce-then-publish, shared by the terminal
    /// callback and the quiesce-error path so a second signal during
    /// teardown keeps the "report already written" contract. Drains stay
    /// with the terminal callback; the error path seals from partial state
    /// with quiescence unproven, never reusing Q positions it never reached.
    #[allow(clippy::too_many_arguments)]
    fn run_terminal(
        context: &mut ProfileTerminalContext<'_, '_, '_, '_, '_, '_, '_, '_>,
        consumers: &mut CaptureConsumers<'_>,
        scope: &Scope,
        profile: bool,
        policy: CapturePolicy,
        mode: &str,
        ring_bytes: Option<u32>,
        clock: Instant,
        wall_start: SystemTime,
        drain: Duration,
        live_display: &LiveDisplay,
        uretprobe_override: &Option<render::UretprobeOverride>,
        capture_tracking_degraded: bool,
        poll_terminal_cancellation: &impl Fn(),
        end: CaptureEnd,
        stop_ns: Option<u64>,
        k0: Option<metrics::selected_detail_driver::K0Close>,
        mut selection_ledger: Option<&mut metrics::selected_detail_driver::SelectionLedger>,
        target_caller: &Option<render::CaptureCaller>,
        last_good: Option<&metrics::CaptureSnapshot>,
        seal_value_bytes: &mut Option<u64>,
    ) -> Result<render::Evidence> {
        poll_terminal_cancellation();
        context.3.begin_tick(crate::sink::SINK_TICK_BUDGET);
        let maps_start = Instant::now();
        let acquired = context
            .6
            .terminal(context.1, context.0.plan(), context.0.pinned(), profile);
        if acquired.is_err() {
            // K0 on the terminal-failure path (m5): the close
            // boundary is unprovable, but the opted-in debug line still
            // prints, so a quiesce-error void shows its counts instead of
            // failing the live cells with a parse error. Best-effort facts:
            // the terminal read never landed. The report still seals from
            // the last good snapshot below (when one exists).
            if let Some(close) = &k0
                && std::env::var_os("P11SCOPE_K0_DEBUG").is_some()
            {
                let failed_facts = context.0.capture_facts();
                let failed_losses =
                    metrics::selected_detail_driver::k0_comparable_losses(&failed_facts);
                emit_capture_diagnostic(&format_k0_debug_line(
                    &close.window.before_losses(),
                    &failed_facts,
                    &failed_losses,
                ));
            }
        }
        // A failed terminal read seals stale from the last good
        // snapshot, or events-only when none was ever acquired — never
        // an early return without a report (data-always).
        let (snapshot, snapshot_error) = seal_terminal_snapshot(last_good, acquired);
        let reports = snapshot.reports();
        let kernel_evidence = snapshot.kernel_evidence();
        // K0: close the detail window after the broad terminal read,
        // while the banks are still live (detach is post-publication).
        // The loss snapshot lands after the terminal drain, so growth
        // inside the window voids the detail.
        if let Some(k0) = k0 {
            let ledger = selection_ledger
                .as_mut()
                .expect("a K0 window implies a staged selection");
            let after_facts = context.0.capture_facts();
            let after_losses = metrics::selected_detail_driver::k0_comparable_losses(&after_facts);
            // Non-wire K0 debug line (T-2): the live cells set
            // `P11SCOPE_K0_DEBUG` to check comparable/exit-only counts.
            // Never in the JSON report; operators never see it unless
            // they opt in.
            if std::env::var_os("P11SCOPE_K0_DEBUG").is_some() {
                // Bounded transport, like every capture diagnostic: a
                // blocking stderr write would park the capture thread.
                emit_capture_diagnostic(&format_k0_debug_line(
                    &k0.window.before_losses(),
                    &after_facts,
                    &after_losses,
                ));
            }
            metrics::selected_detail_driver::close_k0_production(
                k0,
                context.1,
                context.0.plan(),
                context.0.pinned(),
                after_losses,
                ledger,
            );
            // A resolved selection whose detail voided at close says
            // so once, here: the JSON ledger alone left the void
            // silent. Selections refused before any window opened
            // already spoke at selection time, never here.
            if let Some((endpoint, Some(refusal))) = ledger.selection_outcome() {
                emit_capture_diagnostic(
                    &metrics::selected_detail_driver::format_selection_withheld_line(
                        endpoint, refusal,
                    ),
                );
            }
        }
        poll_terminal_cancellation();
        consumers
            .scheduling
            .add_phase(SchedulingPhase::Maps, maps_start.elapsed());
        let identity_check = context.0.pinned().check_unchanged();
        let pinned_error = terminal_identity_or_gap(
            || context.0.note_terminal_identity_check_failed(),
            identity_check,
        )
        .err();
        let (prearm_hold, prearm_owned_run, prearm_release_ns) =
            owned_prearm_hold(context.2.as_deref());
        finish_prearm_terminal(
            context.0,
            &*context.1,
            context.1.attach_failures(),
            end,
            reports,
            &kernel_evidence,
            *consumers.malformed_records,
            stop_ns,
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
        consumers.scheduling.note_terminal(
            kernel_evidence.ring_loss,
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
        let render_start = Instant::now();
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
        let mut ev = evidence_for(
            context.0,
            context.0.capture_facts(),
            context.1.attached_probes(),
            context.1.dynamic_per_offset_attached(),
            context.1.static_multi_attached() || context.1.dynamic_multi_attached(),
            context.1.attach_backend_evidence(),
            context.1.object_capture_evidence(),
            context.1.attach_failures(),
            reports,
            kernel_evidence,
            consumers.tracker.evidence(),
            *consumers.malformed_records,
            consumers.state,
            context.0.pinned().provider_changed(),
            profile,
            context
                .2
                .as_deref()
                .map_or_else(Default::default, |owned| owned.coordinator.counters()),
            context
                .2
                .as_deref()
                .map_or(0, |owned| owned.coordinator.engine_incomplete_retirements()),
            context
                .2
                .as_deref()
                .and_then(|owned| owned.coordinator.refusal()),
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
        // An unsettled child (settlement failed), a failed terminal
        // snapshot (sealed stale above, or events-only when no snapshot
        // was ever acquired), and a failed pinned-object revalidation each
        // force PARTIAL via the `skipped` cause with the existing generic
        // vocabulary; the specific failure is on stderr and in the
        // returned error. `run_tree_handed_back` stays present (it was
        // measured before settlement) even though the child flag is absent.
        let settlement_unknown = context
            .2
            .as_deref()
            .is_some_and(|owned| owned.settlement_unknown);
        if settlement_unknown {
            ev.skipped.push(crate::render::SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            });
            ev.run_tree_handed_back = Some(context.0.run_tree_handed_back());
        }
        if snapshot_error.is_some() {
            ev.skipped.push(crate::render::SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            });
        }
        apply_terminal_ring_outcome(&mut ev, ring_outcome);
        // Every seal failure is kept for the nonzero exit below; later
        // publication steps combine with it instead of dropping it. The
        // identity member already names its step ("revalidating pinned
        // provider identity") and its gap was filed by the latch.
        let snapshot_context = if last_good.is_some() {
            "terminal snapshot failed; report sealed from the last good snapshot"
        } else {
            "terminal snapshot failed with no last good snapshot; report sealed with unknown aggregate counts"
        };
        let snapshot_error = snapshot_error.map(|error| error.context(snapshot_context));
        let mut terminal_error = terminal_seal_errors(snapshot_error, &snapshot, pinned_error);
        ev.apply_stop_quiescence(consumers.stop_quiescence);
        ev.settle_terminal(profile);
        render::apply_counter_snapshot(&mut ev, &snapshot);
        render::apply_legacy_gaps(&mut ev, &snapshot);
        render::apply_snapshot_failure(&mut ev, &snapshot);
        // The end-of-capture exe re-read: a mid-capture exec keeps the
        // attach-time name (calls the first program made are never
        // relabeled) and discloses the end-of-capture program, and the
        // stderr note names both. The transition is claimed only when
        // the re-read binds the same retained pin (the owned child's,
        // else the named view's), so a recycled pid with no pin can
        // never misattach an unrelated program's exe; an unknown end
        // read keeps the attach-time identity.
        let terminal_caller: Option<render::CaptureCaller> = match (scope, target_caller) {
            (Scope::Pid(pid), Some(attach)) => {
                let owned_pin = context
                    .2
                    .as_deref()
                    .and_then(|owned| owned.child.as_ref())
                    .filter(|child| child.pid() == *pid)
                    .map(|child| child.pin());
                let engine_pin = context.0.pid_target_pin(*pid);
                let pin = owned_pin.or(engine_pin.as_deref());
                let reconciled =
                    reconcile_end_caller_exec(attach, resolve_pid_caller(*pid, pin), pin.is_some());
                if let (Some(from), Some(to)) =
                    (reconciled.exe.as_deref(), reconciled.exec_to_exe.as_deref())
                {
                    emit_capture_diagnostic(&target_exec_line(*pid, from, to));
                }
                Some(reconciled)
            }
            _ => target_caller.clone(),
        };
        let facts = context.0.capture_facts();
        let mut frame = render::live_snapshot_scoped(
            &snapshot,
            &ev,
            clock.elapsed(),
            &facts.heading(),
            mode,
            policy,
            scope.kind(),
            consumers.state.mechanisms(),
            terminal_caller.as_ref(),
            &consumers.state.sessions(),
            consumers.state.logins(),
        );
        // -v per-cgroup rows, labeled per pod/unit from the same rows
        // the JSON report carries. Final frame only: periodic frames
        // never pay for label resolution.
        if crate::cli::text_verbosity() == crate::cli::TextVerbosity::Verbose {
            frame.push_str(&render::cgroup_verbose_section(consumers.state, &ev));
        }
        // A cleanly closed --select-endpoint window names itself in the
        // report, before the hint: refused and voided selections already
        // spoke on stderr, but a success never mentioned its endpoint.
        if let Some(ledger) = selection_ledger.as_deref()
            && let Some((endpoint, calls, errors)) = ledger.closed_detail_totals()
        {
            frame = insert_before_hint(
                &frame,
                &metrics::selected_detail_driver::format_selection_closed_line(
                    endpoint, calls, errors,
                ),
            );
        }
        // The frame result is saved, not `?`-returned: a hard stdout error
        // here must not skip the `-o` write below; both combine at the end.
        let frame_error = if let Some(bytes) = live_display.frame_bytes(&frame, true) {
            write_stdout(context.3, context.4, bytes.as_bytes())
                .and_then(|()| flush_stdout(context.3, context.4))
                .err()
        } else {
            None
        };
        consumers
            .scheduling
            .add_phase(SchedulingPhase::Render, render_start.elapsed());
        collect_sink_drops(context.3, consumers.scheduling, &mut None, Instant::now());
        settle_terminal_scheduling(
            &mut ev,
            consumers
                .scheduling
                .snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
            profile,
        );
        render::apply_counter_snapshot(&mut ev, &snapshot);
        render::apply_legacy_gaps(&mut ev, &snapshot);
        render::apply_snapshot_failure(&mut ev, &snapshot);
        let summaries = timing_summary_lines(&ev.scheduling);
        poll_terminal_cancellation();
        emit_timing_summaries(&ev.scheduling, &summaries);
        emit_pidcache_stats(context.0);

        poll_terminal_cancellation();
        if let Some(out_file) = context.5.take() {
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_default()
                .trim()
                .to_string();
            let started = fmt_rfc3339(wall_start);
            let ended = fmt_rfc3339(SystemTime::now());
            let capture = render::CaptureMeta {
                started: &started,
                ended: &ended,
                kernel: &kernel,
                policy,
                scope: scope.kind(),
                caller: terminal_caller,
                // The loader's own resolver; `capture_profile` never takes a
                // journal, so the disclosure is the ring that was loaded.
                ring_bytes: resolve_capture_ring_bytes(policy, false, ring_bytes),
                drain_interval_ms: drain.as_millis() as u64,
            };
            // B2: stream sections; only the evidence envelope is
            // materialized, moved (never cloned) into the single envelope
            // builder. The main site applies the two snapshot transforms
            // unconditionally and the ledger when present, each in today's
            // order. Both sinks (file pretty, rescue compact) share the
            // one section writer per lane, with the rescue mark in sorted
            // position.
            if profile {
                let envelope = render::evidence_envelope(
                    render::VersionedEvidence::wrap(&ev).into_value(),
                    Some(&snapshot),
                    selection_ledger.as_deref(),
                );
                poll_terminal_cancellation();
                let out_path = out_file.path().to_path_buf();
                let diagnostics_on = capture_diagnostics_on();
                let streamed = render::StreamedProfileReport::new(
                    reports,
                    &ev,
                    &envelope,
                    consumers.state,
                    &capture,
                    None,
                    diagnostics_on,
                );
                // The rescue streamer is built inside the closure below;
                // its largest section rides out through this cell so R5
                // can take the larger of the two passes.
                let rescue_largest = std::cell::Cell::new(0u64);
                let published = publish_streamed_report_with_drop_accounting(
                    context.3,
                    context.4,
                    consumers.scheduling,
                    Some(&out_path),
                    || {
                        let out_file = write_streamed_report_with_recovery(out_file, &streamed)?;
                        poll_terminal_cancellation();
                        commit_streamed_report(out_file)?;
                        poll_terminal_cancellation();
                        Ok(())
                    },
                    |bytes, failed_path, out_error| {
                        let delivery = delivery_value(failed_path, out_error);
                        let rescued = render::StreamedProfileReport::new(
                            reports,
                            &ev,
                            &envelope,
                            consumers.state,
                            &capture,
                            Some(delivery),
                            diagnostics_on,
                        );
                        let result = serde_json::to_writer(&mut *bytes, &rescued);
                        rescue_largest
                            .set(rescue_largest.get().max(rescued.largest_section_bytes()));
                        result
                    },
                    frame_error,
                );
                // B2 (R5): the streamed peak — envelope plus the largest
                // section as recorded by the streamer during
                // serialization — only when diagnostics are on. Assigned
                // before the publication error propagates (a rescue always
                // returns the `-o` error), from the larger of the file and
                // rescue passes; the A0 line emits after the seal.
                *seal_value_bytes = seal_value_bytes_if_diagnostics(diagnostics_on, || {
                    crate::memory_counters::json_value_bytes(&envelope)
                        .saturating_add(streamed.largest_section_bytes().max(rescue_largest.get()))
                });
                published
                    .map_err(|error| terminal_publication_error(terminal_error.take(), error))?;
            } else {
                let envelope = render::evidence_envelope(
                    render::metrics_evidence_base_value(&ev),
                    Some(&snapshot),
                    selection_ledger.as_deref(),
                );
                poll_terminal_cancellation();
                let out_path = out_file.path().to_path_buf();
                let diagnostics_on = capture_diagnostics_on();
                let streamed = render::StreamedMetricsReport::new(
                    reports,
                    &ev,
                    &envelope,
                    &capture,
                    None,
                    diagnostics_on,
                );
                let rescue_largest = std::cell::Cell::new(0u64);
                let published = publish_streamed_report_with_drop_accounting(
                    context.3,
                    context.4,
                    consumers.scheduling,
                    Some(&out_path),
                    || {
                        let out_file = write_streamed_report_with_recovery(out_file, &streamed)?;
                        poll_terminal_cancellation();
                        commit_streamed_report(out_file)?;
                        poll_terminal_cancellation();
                        Ok(())
                    },
                    |bytes, failed_path, out_error| {
                        let delivery = delivery_value(failed_path, out_error);
                        let rescued = render::StreamedMetricsReport::new(
                            reports,
                            &ev,
                            &envelope,
                            &capture,
                            Some(delivery),
                            diagnostics_on,
                        );
                        let result = serde_json::to_writer(&mut *bytes, &rescued);
                        rescue_largest
                            .set(rescue_largest.get().max(rescued.largest_section_bytes()));
                        result
                    },
                    frame_error,
                );
                *seal_value_bytes = seal_value_bytes_if_diagnostics(diagnostics_on, || {
                    crate::memory_counters::json_value_bytes(&envelope)
                        .saturating_add(streamed.largest_section_bytes().max(rescue_largest.get()))
                });
                published
                    .map_err(|error| terminal_publication_error(terminal_error.take(), error))?;
            }
        } else if let Some(error) = frame_error {
            return Err(terminal_publication_error(terminal_error.take(), error));
        }
        // A degraded terminal snapshot publishes first, then fails: its
        // read error rides `terminal_error` (see `terminal_seal_errors`),
        // so the report names the read that never landed and the run
        // still exits nonzero naming every failed step.
        if let Some(error) = terminal_error {
            return Err(error);
        }
        Ok(ev)
    }

    // A0 end-of-capture line: `-v` stderr only, after the seal so R5
    // rides along. Error paths that never sealed keep `None` there.
    if capture_diagnostics_on() {
        crate::memory_counters::emit_line(&crate::memory_counters::MemorySnapshot::for_profile(
            clock.elapsed().as_secs(),
            capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
            resolve_capture_ring_bytes(policy, false, ring_bytes),
            seal_value_bytes,
        ));
    }
    outcome
}
