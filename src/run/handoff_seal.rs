//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

/// Seals the handoff partial report for the context's kind, from whatever
/// the failure left behind. Drain and read failures become named gaps,
/// never an aborted seal: the run's error already names the handoff
/// failure, and the report names what is missing or unknown.
pub(super) fn seal_owned_handoff_partial(context: &mut HandoffReportContext) -> Result<()> {
    report_attach_failures(context.session);
    match context.kind {
        Kind::Profile => seal_owned_handoff_profile(context),
        Kind::Trace => seal_owned_handoff_trace(context),
    }
}

/// Seals a profile-kind handoff report: discovery and (for event
/// policies) the EVENTS ring drain best-effort into fresh consumers,
/// counters read best-effort, and the `-o` JSON (or the stdout frame
/// when no `-o` was given) seals PARTIAL with the failed step named
/// and quiescence unproven.
pub(super) fn seal_owned_handoff_profile(context: &mut HandoffReportContext) -> Result<()> {
    let mut terminal_gap_due = false;
    // A typed terminal fatal defers like the ordinary terminal pipeline:
    // the partial report below still seals (with the gap filed by the
    // seal site), and the fatal returns after publication.
    let mut deferred_fatal: Option<anyhow::Error> = None;
    let _plan_changed = match seal_terminal_discovery_or_gap(
        || terminal_gap_due = true,
        || {
            context
                .engine
                .drain_discovery_terminal(&mut *context.session)
        },
    ) {
        Ok(changed) => {
            if terminal_gap_due {
                context.engine.note_terminal_discovery_failure();
            }
            changed
        }
        Err(error) => {
            // The seal wrapper only errs fatals, so this downcast
            // cannot fail in practice; a non-fatal here stops instead
            // of being mislabeled deferred.
            let fatal = error.downcast::<ObserverFatal>()?;
            deferred_fatal = Some(anyhow::Error::from(terminal_discovery_fatal_after_gap(
                context.engine,
                terminal_gap_due,
                fatal,
            )));
            true
        }
    };
    let profile = context.policy.uses_events();
    let mode = if profile { "profile" } else { "metrics" };
    let domain = context.session.events_domain();
    let mut state =
        semantics::State::for_capture(context.engine.plan(), context.policy, domain.clone());
    state.set_cgroup_label_root(std::path::PathBuf::from("/sys/fs/cgroup"));
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut scheduling = SchedulingAccumulator::default();
    scheduling.note_resource(crate::timing::ResourcePoint::Start, context.resource_start);
    scheduling.note_attach(context.session.attach_mono_ns());
    let mut malformed_records: u64 = 0;
    let mut handoff_gaps: Vec<render::SkippedOut> = Vec::new();
    // The pid-scope target, named once here as the loop would have named
    // it at its start; the seal below re-reads the same pin and
    // reconciles, so a mid-capture exec replaces this attach-time name
    // with the end-of-capture executable.
    let target_caller = match context.scope {
        Scope::Pid(pid) => {
            let owned_pin = context.owned.child.as_ref().map(|child| child.pin());
            let engine_pin = context.engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let caller = resolve_pid_caller(*pid, pin);
            emit_capture_diagnostic(&target_caller_line(*pid, &caller));
            Some(caller)
        }
        Scope::Cgroup { .. } | Scope::System => None,
    };
    // A held-fd fstat failure is a provider-changed gap (fail closed on
    // identity), never an aborted seal; a changed provider is already an
    // `Ok(false)` the evidence reports through its latch.
    if let Err(error) = context.engine.pinned().check_unchanged() {
        emit_capture_diagnostic(&format!(
            "p11scope: provider identity recheck failed; sealing the report from partial state: {}",
            crate::render::escape_controls(&error),
        ));
        handoff_gaps.push(render::SkippedOut {
            name: HANDOFF_GAP_PROVIDER_IDENTITY.to_string(),
            reason: HANDOFF_REASON_IDENTITY.to_string(),
        });
    }
    if profile {
        let root = drain_original_root_events(
            &mut *context.session,
            Some(&mut *context.owned),
            context.signals,
            |domain, event| {
                reduce_profile_event(domain, &mut tracker, &mut state, context.scope, event)
            },
        );
        match root {
            Ok(OriginalRootDrain::Absent) => {}
            Ok(OriginalRootDrain::Completed { malformed, tail }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                if let Err(error) = apply_original_root_retirement(&mut tracker, &mut state, *tail)
                {
                    emit_capture_diagnostic(&format!(
                        "p11scope: original-root retirement failed; sealing the report from \
                         partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_RETIRE.to_string(),
                    });
                }
            }
            Ok(OriginalRootDrain::Cancelled {
                malformed,
                remaining,
            }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_CANCELLED.to_string(),
                });
            }
            // The root-tail deadline abandons the tail: the remaining records
            // go to the ordinary terminal drain, and the unretired tail files
            // its own deadline reason (never relabeled as a cancellation).
            Ok(OriginalRootDrain::DeadlineAbandoned {
                malformed,
                remaining,
            }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_DEADLINE.to_string(),
                });
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: original-root drain failed; sealing the report from partial \
                     state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_DRAIN.to_string(),
                });
            }
        }
        match context.session.event_drain() {
            Ok(drain) => {
                match drain_profile_events(
                    drain,
                    &mut state,
                    &mut tracker,
                    context.scope,
                    Some(crate::events::TERMINAL_DRAIN_BOUND),
                ) {
                    Ok((malformed, may_remain)) => {
                        malformed_records = malformed_records.saturating_add(malformed);
                        scheduling.note_terminal_drain(may_remain);
                    }
                    Err(error) => {
                        emit_capture_diagnostic(&format!(
                            "p11scope: terminal event drain failed; sealing the report from \
                             partial state: {}",
                            crate::render::escape_controls(&format!("{error:#}")),
                        ));
                        handoff_gaps.push(render::SkippedOut {
                            name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                            reason: HANDOFF_REASON_EVENTS_DRAIN.to_string(),
                        });
                    }
                }
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal event drain failed; sealing the report from partial \
                     state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                    reason: HANDOFF_REASON_EVENTS_OPEN.to_string(),
                });
            }
        }
    }
    let mut collection =
        metrics::CaptureCollection::new(counter_inputs_for_capture(context.policy, context.engine));
    let mut snapshot_opt = None;
    let (reports, kernel_evidence) = match collection.terminal(
        context.session,
        context.engine.plan(),
        context.engine.pinned(),
        profile,
    ) {
        Ok(snapshot) => {
            let kernel = snapshot.kernel_evidence();
            let reports = snapshot.reports().to_vec();
            snapshot_opt = Some(snapshot);
            (reports, kernel)
        }
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal counter read failed; sealing the report from partial \
                 state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            handoff_gaps.push(render::SkippedOut {
                name: HANDOFF_GAP_COUNTER_COLLECTION.to_string(),
                reason: HANDOFF_REASON_COUNTER.to_string(),
            });
            (Vec::new(), metrics::KernelEvidence::default())
        }
    };
    let (prearm_hold, prearm_owned_run, prearm_release_ns) =
        owned_prearm_hold(Some(&*context.owned));
    finish_prearm_terminal(
        &mut *context.engine,
        &*context.session,
        context.session.attach_failures(),
        CaptureEnd::Error,
        &reports,
        &kernel_evidence,
        malformed_records,
        None,
        prearm_hold,
        prearm_owned_run,
        prearm_release_ns,
    );
    context.engine.settle_terminal_drain();
    scheduling.note_terminal(
        kernel_evidence.ring_loss,
        context.engine.capture_facts().discovery_losses()[0],
    );
    scheduling.sync_discovery_deferrals(context.engine);
    scheduling.sync_engine_stages(context.engine);
    scheduling.sync_newcomer_stats(context.engine, crate::attach::monotonic_ns());
    scheduling.sync_tail_stats(context.engine);
    let capture_tracking_degraded = initial_tracking_evidence(
        context.scope,
        context
            .session
            .process_creation_tracking_unavailable()
            .is_some(),
        context.session.lifecycle_tracking_unavailable().is_some(),
    );
    let ring_outcome = note_terminal_ring_reading(&mut *context.engine, &*context.session);
    let mut ev = evidence_for(
        context.engine,
        context.engine.capture_facts(),
        context.session.attached_probes(),
        context.session.dynamic_per_offset_attached(),
        context.session.static_multi_attached() || context.session.dynamic_multi_attached(),
        context.session.attach_backend_evidence(),
        context.session.object_capture_evidence(),
        context.session.attach_failures(),
        &reports,
        kernel_evidence,
        tracker.evidence(),
        malformed_records,
        &state,
        context.engine.pinned().provider_changed(),
        profile,
        context.owned.coordinator.counters(),
        context.owned.coordinator.engine_incomplete_retirements(),
        context.owned.coordinator.refusal(),
        Some(context.owned.still_running),
        capture_tracking_degraded,
        scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
        context.uretprobe_override.clone(),
        context.owned.still_running.then_some(context.owned.pid),
        None,
        context.session.unpublished_mechanisms(),
    );
    // The failed step, named in the finite vocabulary; the stderr error
    // carries the step's details. Every drain and read failure above
    // rides beside it, so the verdict stays a concrete gap.
    ev.skipped.push(render::SkippedOut {
        name: context.step.to_string(),
        reason: HANDOFF_REASON_STEP_PROFILE.to_string(),
    });
    ev.skipped.extend(handoff_gaps);
    apply_terminal_ring_outcome(&mut ev, ring_outcome);
    // No stop gate ran: quiescence is unproven, never reached.
    ev.apply_stop_quiescence(render::StopQuiescence {
        state: render::QuiescenceState::Unproven,
        post_q_events: false,
        post_q_discovery: false,
    });
    ev.settle_terminal(profile);
    if let Some(snapshot) = snapshot_opt.as_ref() {
        render::apply_counter_snapshot(&mut ev, snapshot);
        render::apply_legacy_gaps(&mut ev, snapshot);
    }
    // The end-of-capture exe re-read, mirroring the capture loop's
    // terminal: a mid-capture exec keeps the attach-time name (calls the
    // first program made are never relabeled) and discloses the
    // end-of-capture program, and the stderr note names both. The
    // transition is claimed only when the re-read binds the same
    // retained pin, so a recycled pid with no pin can never misattach
    // an unrelated program's exe.
    let terminal_caller: Option<render::CaptureCaller> = match (context.scope, &target_caller) {
        (Scope::Pid(pid), Some(attach)) => {
            let owned_pin = context.owned.child.as_ref().map(|child| child.pin());
            let engine_pin = context.engine.pid_target_pin(*pid);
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
    let facts = context.engine.capture_facts();
    let frame = render::live_scoped_with_caller(
        &reports,
        &ev,
        context.wall_start.elapsed().unwrap_or(Duration::ZERO),
        &facts.heading(),
        mode,
        context.policy,
        context.scope.kind(),
        state.mechanisms(),
        terminal_caller.as_ref(),
        crate::cli::text_verbosity(),
        &state.sessions(),
        state.logins(),
    );
    // The `-o` file is the report when one was given; the stdout frame is
    // display only then. Without `-o` the frame is the report, so its
    // write is the seal.
    let live_display = LiveDisplay::for_capture(true);
    let mut stdout_open = true;
    let stdout_result = (|| -> Result<()> {
        let mut stdout_sink = crate::sink::watched_stdout_sink(context.signals.stop_token())
            .map_err(|error| {
                anyhow::anyhow!("run: opening stdout for the handoff report: {error}")
            })?;
        stdout_sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
        if let Some(bytes) = live_display.frame_bytes(&frame, true) {
            write_stdout(&mut stdout_sink, &mut stdout_open, bytes.as_bytes())?;
            flush_stdout(&mut stdout_sink, &mut stdout_open)?;
        }
        collect_sink_drops(&mut stdout_sink, &mut scheduling, &mut None, Instant::now());
        Ok(())
    })();
    let taken = std::mem::replace(context.out, OutputSink::None);
    if let OutputSink::Profile(boxed) = taken {
        let out_file: AtomicFile = *boxed;
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        let started = fmt_rfc3339(context.wall_start);
        let ended = fmt_rfc3339(SystemTime::now());
        let capture = render::CaptureMeta {
            started: &started,
            ended: &ended,
            kernel: &kernel,
            policy: context.policy,
            scope: context.scope.kind(),
            caller: terminal_caller,
            // The loader's own resolver: an owned run takes no journal, so the
            // disclosure is the ring that was loaded (4 MiB for metrics).
            ring_bytes: resolve_capture_ring_bytes(context.policy, false, context.ring_bytes),
            drain_interval_ms: context.drain.as_millis() as u64,
        };
        // B2: stream sections; only the evidence envelope is
        // materialized, moved (never cloned) into the single envelope
        // builder. The early site applies the two snapshot transforms
        // only when a snapshot exists, never with a ledger.
        let written = if profile {
            let envelope = render::evidence_envelope(
                render::VersionedEvidence::wrap(&ev).into_value(),
                snapshot_opt.as_ref(),
                None,
            );
            let streamed = render::StreamedProfileReport::new(
                &reports, &ev, &envelope, &state, &capture, None, false,
            );
            write_streamed_report_with_recovery(out_file, &streamed)
        } else {
            let envelope = render::evidence_envelope(
                render::metrics_evidence_base_value(&ev),
                snapshot_opt.as_ref(),
                None,
            );
            let streamed =
                render::StreamedMetricsReport::new(&reports, &ev, &envelope, &capture, None, false);
            write_streamed_report_with_recovery(out_file, &streamed)
        };
        let commit = written.and_then(|file| file.commit().map_err(anyhow::Error::msg));
        // The file is the report; a display-only stdout failure never
        // fails a sealed file.
        return match (commit, deferred_fatal) {
            (Ok(()), None) => Ok(()),
            (Ok(()), Some(fatal)) => Err(fatal),
            (Err(error), None) => Err(error),
            (Err(error), Some(fatal)) => Err(also_failed(fatal, error, "handoff report commit")),
        };
    }
    // Without `-o` the frame is the report.
    match (stdout_result, deferred_fatal) {
        (Ok(()), None) => Ok(()),
        (Ok(()), Some(fatal)) => Err(fatal),
        (Err(error), None) => Err(error),
        (Err(error), Some(fatal)) => Err(also_failed(fatal, error, "handoff stdout report")),
    }
}

/// Seals a trace-kind handoff report: the `-o` stream begins (or the
/// report continues stdout-only when the stream cannot begin), the
/// header emits, the EVENTS ring drains best-effort with each line
/// streamed as it arrives, and the terminal COUNT and EVIDENCE seal
/// PARTIAL with the failed step named and quiescence unproven.
/// Streamed lines are the report; a terminal failure still returns the
/// lines' error beside the handoff error.
pub(super) fn seal_owned_handoff_trace(context: &mut HandoffReportContext) -> Result<()> {
    let taken = std::mem::replace(context.out, OutputSink::None);
    let stdout_is_file = matches!(taken, OutputSink::TraceStdout);
    let out: Option<(PathBuf, std::fs::File)> = match taken {
        OutputSink::Trace(stream) => {
            let dest = stream.final_path().to_path_buf();
            match stream.begin() {
                Ok(file) => Some((dest, file)),
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: creating trace output failed; continuing the handoff trace on \
                     stdout: {}",
                        crate::render::escape_controls(&error),
                    ));
                    None
                }
            }
        }
        OutputSink::TraceStdout | OutputSink::None => None,
        OutputSink::Profile(_) => {
            return Err(anyhow::anyhow!(
                "run: handoff report kind mismatch (profile sink for a trace)"
            ));
        }
    };
    // The whole stream lifetime runs inside the scope: whatever the
    // body below returns, the sink ends with its checked finish.
    crate::output::with_trace_file_sink(
        out.map(|(dest, file)| (dest, buffered_sink(file))),
        |out_file| {
            // A dead stdout at creation still routes through the shared emitter
            // with a fallback null sink held closed, so the file-only path keeps
            // the byte-exact terminal accounting below.
            let (mut stdout_sink, mut stdout_open) = match crate::sink::watched_stdout_sink(
                context.signals.stop_token(),
            ) {
                Ok(sink) => (sink, true),
                Err(error) => {
                    if out_file.is_none() {
                        return Err(anyhow::Error::new(error)
                            .context("run: opening stdout for the handoff trace"));
                    }
                    emit_capture_diagnostic(&format!(
                        "p11scope: stdout unavailable for the handoff trace; continuing file-only: {}",
                        crate::render::escape_controls(&error.to_string()),
                    ));
                    let fallback = crate::sink::watched_null_sink(context.signals.stop_token())
                        .map_err(|error| {
                            anyhow::anyhow!("run: opening stdout fallback: {error}")
                        })?;
                    (fallback, false)
                }
            };
            stdout_sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
            let header = trace::header(context.policy, context.engine.plan());
            if let Err(error) =
                emit_trace_line(&header, &mut stdout_sink, &mut stdout_open, out_file)
            {
                if out_file.is_some() {
                    stdout_open = false;
                    emit_trace_line(&header, &mut stdout_sink, &mut stdout_open, out_file)?;
                } else {
                    return Err(error);
                }
            }
            let trace_limit = resolve_trace_max_events(context.max_events);
            let mut remaining = Some(trace_limit);
            let domain = context.session.events_domain();
            let mut state = semantics::State::for_capture(
                context.engine.plan(),
                context.policy,
                domain.clone(),
            );
            let mut tracker =
                process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
            let mut tracer = trace::Tracer::new(context.engine.plan());
            if let Some(command) = context.owned_command {
                tracer.set_owned_command(context.owned.pid, command.to_string());
            }
            let mut scheduling = SchedulingAccumulator::default();
            scheduling.note_resource(crate::timing::ResourcePoint::Start, context.resource_start);
            scheduling.note_attach(context.session.attach_mono_ns());
            let mut malformed_records: u64 = 0;
            let mut last_reported_loss: u64 = 0;
            let mut handoff_gaps: Vec<render::SkippedOut> = Vec::new();
            if let Err(error) = report_trace_loss(
                context.session,
                &mut last_reported_loss,
                &mut stdout_sink,
                &mut stdout_open,
                out_file,
            ) {
                emit_capture_diagnostic(&format!(
                    "p11scope: trace loss report failed; continuing the handoff trace: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_RING_LOSS.to_string(),
                    reason: HANDOFF_REASON_RING_LOSS.to_string(),
                });
            }
            // The reaped child's tail drains here, exactly as the profile handoff
            // and the terminal trace drain it: tail events stream through the
            // trace reducer, a completed tail retires, and every other outcome
            // files its named gap instead of losing the tail silently.
            let mut root_write_error = None;
            #[cfg(feature = "h6-reexec-diagnostic")]
            let reexec_diagnostic = context.session.reexec_diagnostic();
            match drain_original_root_events(
                &mut *context.session,
                Some(&mut *context.owned),
                context.signals,
                |domain, event| {
                    reduce_trace_event_with_identities(
                        domain,
                        (
                            &mut remaining,
                            &mut state,
                            &mut tracker,
                            context.scope,
                            &mut tracer,
                        ),
                        None,
                        #[cfg(feature = "h6-reexec-diagnostic")]
                        reexec_diagnostic.as_ref(),
                        (&mut stdout_sink, &mut stdout_open, out_file),
                        &mut root_write_error,
                        event,
                    )
                },
            ) {
                Ok(OriginalRootDrain::Absent) => {}
                Ok(OriginalRootDrain::Completed { malformed, tail }) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                    if let Err(error) =
                        apply_original_root_retirement(&mut tracker, &mut state, *tail)
                    {
                        emit_capture_diagnostic(&format!(
                            "p11scope: original-root retirement failed; sealing the handoff trace from \
                     partial state: {}",
                            crate::render::escape_controls(&format!("{error:#}")),
                        ));
                        handoff_gaps.push(render::SkippedOut {
                            name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                            reason: HANDOFF_REASON_TAIL_RETIRE.to_string(),
                        });
                    }
                }
                Ok(OriginalRootDrain::Cancelled {
                    malformed,
                    remaining,
                }) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                    let _ = crate::sink::try_stderr_line(&format!(
                        "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_CANCELLED.to_string(),
                    });
                }
                // The root-tail deadline abandons the tail: the remaining records
                // go to the ordinary terminal drain, and the unretired tail files
                // its own deadline reason (never relabeled as a cancellation).
                Ok(OriginalRootDrain::DeadlineAbandoned {
                    malformed,
                    remaining,
                }) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                    let _ = crate::sink::try_stderr_line(&format!(
                        "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_DEADLINE.to_string(),
                    });
                }
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: original-root drain failed; sealing the handoff trace from partial \
                 state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_DRAIN.to_string(),
                    });
                }
            }
            if let Some(error) = root_write_error {
                emit_capture_diagnostic(&format!(
                    "p11scope: original-root tail lines could not be emitted; sealing the handoff \
             trace from partial state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_DRAIN.to_string(),
                });
            }
            match drain_trace_events(
                &mut *context.session,
                &mut remaining,
                &mut state,
                &mut tracker,
                context.scope,
                &mut tracer,
                None,
                &mut stdout_sink,
                &mut stdout_open,
                out_file,
                &mut scheduling,
                &mut || false,
                EventsDrainBound::Terminal,
            ) {
                Ok(malformed) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                }
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal event drain failed; sealing the handoff trace from \
                 partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                        reason: HANDOFF_REASON_EVENTS_DRAIN.to_string(),
                    });
                }
            }
            collect_sink_drops(&mut stdout_sink, &mut scheduling, &mut None, Instant::now());
            if let Err(error) = context.engine.pinned().check_unchanged() {
                emit_capture_diagnostic(&format!(
                    "p11scope: provider identity recheck failed; sealing the handoff trace from \
             partial state: {}",
                    crate::render::escape_controls(&error),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_PROVIDER_IDENTITY.to_string(),
                    reason: HANDOFF_REASON_IDENTITY.to_string(),
                });
            }
            let reports = match metrics::read(context.session, context.engine.plan()) {
                Ok(reports) => reports,
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal counter read failed; sealing the handoff trace from \
                 partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_COUNTER_COLLECTION.to_string(),
                        reason: HANDOFF_REASON_COUNTER.to_string(),
                    });
                    Vec::new()
                }
            };
            let kernel_evidence = match metrics::kernel_evidence(context.session) {
                Ok(kernel) => kernel,
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal kernel evidence read failed; sealing the handoff trace \
                 from partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_KERNEL_EVIDENCE.to_string(),
                        reason: HANDOFF_REASON_KERNEL.to_string(),
                    });
                    metrics::KernelEvidence::default()
                }
            };
            let (prearm_hold, prearm_owned_run, prearm_release_ns) =
                owned_prearm_hold(Some(&*context.owned));
            finish_prearm_terminal(
                &mut *context.engine,
                &*context.session,
                context.session.attach_failures(),
                CaptureEnd::Error,
                &reports,
                &kernel_evidence,
                malformed_records,
                None,
                prearm_hold,
                prearm_owned_run,
                prearm_release_ns,
            );
            context.engine.settle_terminal_drain();
            scheduling.note_terminal(
                kernel_evidence.ring_loss,
                context.engine.capture_facts().discovery_losses()[0],
            );
            scheduling.sync_discovery_deferrals(context.engine);
            scheduling.sync_engine_stages(context.engine);
            scheduling.sync_newcomer_stats(context.engine, crate::attach::monotonic_ns());
            scheduling.sync_tail_stats(context.engine);
            let capture_tracking_degraded = initial_tracking_evidence(
                context.scope,
                context
                    .session
                    .process_creation_tracking_unavailable()
                    .is_some(),
                context.session.lifecycle_tracking_unavailable().is_some(),
            );
            let ring_outcome = note_terminal_ring_reading(&mut *context.engine, &*context.session);
            let mut ev = evidence_for(
                context.engine,
                context.engine.capture_facts(),
                context.session.attached_probes(),
                context.session.dynamic_per_offset_attached(),
                context.session.static_multi_attached() || context.session.dynamic_multi_attached(),
                context.session.attach_backend_evidence(),
                context.session.object_capture_evidence(),
                context.session.attach_failures(),
                &reports,
                kernel_evidence,
                tracker.evidence(),
                malformed_records,
                &state,
                context.engine.pinned().provider_changed(),
                true,
                context.owned.coordinator.counters(),
                context.owned.coordinator.engine_incomplete_retirements(),
                context.owned.coordinator.refusal(),
                Some(context.owned.still_running),
                capture_tracking_degraded,
                scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
                context.uretprobe_override.clone(),
                context.owned.still_running.then_some(context.owned.pid),
                None,
                context.session.unpublished_mechanisms(),
            );
            ev.stdout_data_sink = out_file.is_none();
            ev.trace_truncated = remaining == Some(0);
            ev.skipped.push(render::SkippedOut {
                name: context.step.to_string(),
                reason: HANDOFF_REASON_STEP_TRACE.to_string(),
            });
            ev.skipped.extend(handoff_gaps);
            apply_terminal_ring_outcome(&mut ev, ring_outcome);
            ev.apply_stop_quiescence(render::StopQuiescence {
                state: render::QuiescenceState::Unproven,
                post_q_events: false,
                post_q_discovery: false,
            });
            ev.settle_terminal(true);
            if malformed_records > 0 {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: {malformed_records} malformed ring-buffer records discarded this capture"
                ));
            }
            // A terminal failure is already typed (the save happened at the
            // failing write or flush inside): no second finish, which would
            // only append a plain echo. On success the stream was finished
            // inside the accounted emission above.
            emit_trace_terminal_accounted(
                &mut ev,
                context.policy,
                trace_limit,
                context.max_events.is_some(),
                &reports,
                &tracer,
                &mut scheduling,
                &mut stdout_sink,
                &mut stdout_open,
                out_file,
                stdout_is_file,
                crate::cli::text_verbosity(),
            )?;
            Ok(())
        },
    )
}

pub(super) fn finish_capture_loop(
    result: Result<CaptureEnd, ObserverFatal>,
    engine: &mut Engine,
    session: &mut Session,
    mut owned: Option<&mut Owned>,
    signals: &SignalState,
) -> Result<CaptureEnd> {
    let end = match result {
        Ok(end) => end,
        Err(error) => return Err(finish_capture_error(error, engine, session, owned, signals)),
    };
    if let Some(owned) = owned.take() {
        if let Err(error) = owned.finish(engine, session, end, signals) {
            // A handoff the settlement committed before the failure must
            // still name its survivor. The report still seals (with child
            // status unknown when the settlement failed): detach runs after
            // the terminal in the caller, so it must not run here.
            emit_stored_handoff_note(owned);
            return Err(error);
        }
        // An error end may never reach the terminal block (a sealed
        // failed-loop report returns an error after publication), so
        // its survivor is named at settlement.
        if end == CaptureEnd::Error {
            emit_stored_handoff_note(owned);
        }
    }
    Ok(end)
}

/// Settles a quiesce-block failure the way a capture-loop failure
/// settles: the owned child still gets pause cleanup and policy
/// settlement (with the loop's real end, so a `--duration` handoff
/// survives a quiesce failure), producers still detach, and every error
/// — quiesce, loop, settlement, detach — is retained. Settlement and
/// detach run through context callbacks (like `finish_capture_with`) so
/// ordinary tests drive the real combiner without an attach session.
/// Combines a quiesce failure with the settlement, publication and detach
/// outcomes behind it, in that order. A detached-abandon keeps its typed
/// outer layer through `also_failed`, so the exit stays 130.
pub(super) fn combine_quiesce_failure(
    quiesce: anyhow::Error,
    finish: Result<()>,
    published: Option<Result<()>>,
    detach: Result<()>,
) -> anyhow::Error {
    let mut capture = quiesce;
    if let Err(error) = finish {
        capture = also_failed(capture, error, "owned cleanup/settlement");
    }
    if let Some(Err(error)) = published {
        capture = also_failed(capture, error, "terminal publication");
    }
    if let Err(error) = detach {
        capture = also_failed(capture, error, "detaching capture producers");
    }
    capture
}

pub(super) fn finish_quiesce_error<C>(
    error: anyhow::Error,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    context: &mut C,
    loop_gap: impl FnOnce(&mut C),
    settle: impl FnOnce(&mut C, CaptureEnd) -> Result<()>,
    publish: impl FnOnce(&mut C) -> Result<()>,
    detach: impl FnOnce(&mut C) -> Result<()>,
) -> anyhow::Error {
    match loop_result {
        Ok(end) => {
            let finish = settle(context, end);
            // A quiesce failure after a clean loop end still publishes: the
            // report seals from partial state (drain unproven) so a second
            // signal during teardown keeps the "report already written"
            // contract. A failed settlement seals with child status unknown
            // instead of skipping publication; every error is kept.
            let published = Some(publish(context));
            let detach = detach(context);
            combine_quiesce_failure(error, finish, published, detach)
        }
        Err(loop_error) => {
            let combined = also_failed(loop_error.into_inner(), error, "terminal quiescence");
            // The failed loop is a named gap in the sealed report, exactly
            // as on the `finish_capture_with` path: an unproven quiescence
            // alone would let the verdict read clean-but-unproven.
            loop_gap(context);
            let finish = settle(context, CaptureEnd::Error);
            // Every stop seals from partial state even behind a failed
            // loop, signalled or not: calls happened, so the report shows
            // what was captured and the error names what failed. A failed
            // settlement seals with child status unknown, exactly as above;
            // both errors stay in the returned chain.
            let published = Some(publish(context));
            let detach = detach(context);
            combine_quiesce_failure(combined, finish, published, detach)
        }
    }
}

pub(super) enum OriginalRootDrain {
    Absent,
    Completed {
        malformed: u64,
        tail: Box<crate::events::ConsumedOriginalRootTail>,
    },
    Cancelled {
        malformed: u64,
        remaining: usize,
    },
    /// The root-tail deadline passed: retirement is abandoned exactly as on
    /// a signal and the report is still published; the remaining records
    /// go to the ordinary terminal drain.
    DeadlineAbandoned {
        malformed: u64,
        remaining: usize,
    },
}

impl OriginalRootDrain {
    pub(super) fn abandoned(
        reason: crate::events::RootTailAbandon,
        malformed: u64,
        remaining: usize,
    ) -> Self {
        match reason {
            crate::events::RootTailAbandon::Cancelled => Self::Cancelled {
                malformed,
                remaining,
            },
            crate::events::RootTailAbandon::Deadline => Self::DeadlineAbandoned {
                malformed,
                remaining,
            },
        }
    }
}

/// The only production root-tail orchestration. A live handoff or an unowned
/// session has no witness. No ordinary EVENTS read occurs while this tail is
/// active, and all failure returns explicitly abandon optional retirement.
pub(super) fn drain_original_root_events(
    session: &mut Session,
    owned: Option<&mut Owned>,
    signals: &SignalState,
    reduce: impl FnMut(u64, p11scope_ebpf_common::Event) -> Result<()>,
) -> Result<OriginalRootDrain> {
    let Some(owned) = owned else {
        return Ok(OriginalRootDrain::Absent);
    };
    let mut seed = session.take_root_seed();
    let Some(exit) = OriginalRootExit::take(&mut owned.child, &mut seed)
        .context("root_tail_incomplete: original ownership")?
    else {
        return Ok(OriginalRootDrain::Absent);
    };
    let tail = crate::events::OwnedRootTail::new(
        exit,
        Instant::now() + crate::events::ROOT_TAIL_FENCE_TIMEOUT,
    );
    let drain = session
        .event_drain()
        .context("root_tail_incomplete: EVENTS reader")?;
    drain_original_root_events_from(drain, tail, signals, reduce)
}

pub(super) fn drain_original_root_events_from<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    mut tail: crate::events::OwnedRootTail,
    signals: &SignalState,
    mut reduce: impl FnMut(u64, p11scope_ebpf_common::Event) -> Result<()>,
) -> Result<OriginalRootDrain> {
    drain.begin_root_tail(&mut tail)?;
    let domain = drain.domain_id();
    loop {
        if let Some((reason, remaining)) =
            tail.abandonment(signals.interrupted(), Some(Instant::now()))?
        {
            // The original child and domain stay retained until this explicit
            // abandonment; this outcome cannot carry a retirement token.
            return Ok(OriginalRootDrain::abandoned(
                reason,
                drain.take_malformed_delta(),
                remaining,
            ));
        }
        match drain.poll_root_tail(&mut tail, crate::events::LIVE_POLL_QUANTUM, |ev| {
            reduce(domain, ev)
        })? {
            crate::events::RootTailProgress::Reached => {
                // A reached prefix ignores the deadline: completing it is
                // never worse than abandoning it.
                if let Some((reason, remaining)) = tail.abandonment(signals.interrupted(), None)? {
                    return Ok(OriginalRootDrain::abandoned(
                        reason,
                        drain.take_malformed_delta(),
                        remaining,
                    ));
                }
                return Ok(OriginalRootDrain::Completed {
                    malformed: drain.take_malformed_delta(),
                    tail: Box::new(tail.complete()?),
                });
            }
            crate::events::RootTailProgress::Yielded => {}
            crate::events::RootTailProgress::Pending => {
                std::thread::sleep(Duration::from_millis(1))
            }
        }
    }
}

/// The existing profile and trace finalization paths share this root-error gate.
pub(super) fn terminal_after_root<T>(
    root: Result<OriginalRootDrain>,
    diagnostics: &mut dyn Write,
    finalize: impl FnOnce((u64, Option<crate::events::ConsumedOriginalRootTail>)) -> Result<T>,
) -> Result<T> {
    let (malformed, completed, diagnostic) = match root? {
        OriginalRootDrain::Absent => (0, None, Ok(())),
        OriginalRootDrain::Completed { malformed, tail } => (malformed, Some(*tail), Ok(())),
        OriginalRootDrain::Cancelled {
            malformed,
            remaining,
        } => (
            malformed,
            None,
            writeln!(
                diagnostics,
                "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
            )
            .context("writing incomplete root-tail diagnostic"),
        ),
        OriginalRootDrain::DeadlineAbandoned {
            malformed,
            remaining,
        } => (
            malformed,
            None,
            writeln!(
                diagnostics,
                "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
            )
            .context("writing incomplete root-tail diagnostic"),
        ),
    };
    // Even a diagnostic write failure must not hide a concurrent genuine
    // finalization/output error. The existing finalizer owns both output paths.
    match (finalize((malformed, completed)), diagnostic) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(diagnostic)) => {
            Err(error.context(format!("root-tail diagnostic also failed: {diagnostic:#}")))
        }
    }
}
