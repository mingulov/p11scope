//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;
mod quiesce;
mod terminal;
mod terminal_caller;
use quiesce::quiesce_profile;
use terminal::run_terminal;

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
    count_internal_calls: bool,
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
    } = open_stdout_or_settle(engine, session, owned.as_deref_mut(), interrupted)?;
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
    if policy.uses_unsafe_decoders() {
        load_mech_shapes_or_settle(
            &mut state,
            engine,
            session,
            owned.as_deref_mut(),
            interrupted,
        )?;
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
    report_loader_readiness(engine, session);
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
                count_internal_calls,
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
    let watch_stop_ns = report_loop_end(
        engine,
        session,
        owned.is_some(),
        &mut scheduling,
        &loop_result,
        profile,
    );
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
    // Every failure of the quiesce settles like a capture-loop failure
    // (owned settlement with the loop's real end, then detach): a bare `?`
    // here would skip both and SIGKILL a child `--duration` should hand
    // back alive.
    let quiesce_outcome = match quiesce_profile(
        engine,
        session,
        scope,
        profile,
        &mut state,
        &mut process_tracker,
        &mut malformed_records,
        &mut scheduling,
        k0_window.is_some(),
        &k0_tail_records,
        &k0_tail_malformed,
        &poll_terminal_cancellation,
    ) {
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
                        count_internal_calls,
                    )
                    .map(|_| ());
                    combine_deferred_failure(published, stdout_error.take())
                },
                |context| {
                    detach_capture_producers(context.1, interrupted, &poll_terminal_cancellation)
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
        |context| detach_capture_producers(context.1, interrupted, &poll_terminal_cancellation),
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
                    let drained = match quiesced {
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
                    };
                    let (plan_changed, fatal) = terminal_discovery_outcome(
                        context.0,
                        drained,
                        terminal_gap_due,
                        post_q_discovery,
                        consumers,
                        phase_start,
                    )?;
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
                        count_internal_calls,
                    )
                },
            );
            combine_deferred_failure(sealed, stdout_error.take())
        },
    );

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
