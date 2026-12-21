//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/handoff_seal.rs

use super::*;

/// Seals a trace-kind handoff report: the `-o` stream begins (or the
/// report continues stdout-only when the stream cannot begin), the
/// header emits, the EVENTS ring drains best-effort with each line
/// streamed as it arrives, and the terminal COUNT and EVIDENCE seal
/// PARTIAL with the failed step named and quiescence unproven.
/// Streamed lines are the report; a terminal failure still returns the
/// lines' error beside the handoff error.
pub(in crate::run) fn seal_owned_handoff_trace(context: &mut HandoffReportContext) -> Result<()> {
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
            let reports =
                metrics::read(context.session, context.engine.plan()).inspect_err(|error| {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal counter read failed; sealing the handoff trace from \
                 partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_COUNTER_COLLECTION.to_string(),
                        reason: HANDOFF_REASON_COUNTER.to_string(),
                    });
                });
            let (kernel_evidence, _) =
                seal_trace_kernel(metrics::kernel_evidence(context.session), |error| {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal kernel evidence read failed; sealing the handoff trace \
                 from partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_KERNEL_EVIDENCE.to_string(),
                        reason: HANDOFF_REASON_KERNEL.to_string(),
                    });
                });
            let (prearm_hold, prearm_owned_run, prearm_release_ns) =
                owned_prearm_hold(Some(&*context.owned));
            finish_prearm_terminal(
                &mut *context.engine,
                &*context.session,
                context.session.attach_failures(),
                CaptureEnd::Error,
                metrics::PrearmRead::trace(&reports, kernel_evidence),
                malformed_records,
                None,
                prearm_hold,
                prearm_owned_run,
                prearm_release_ns,
            );
            let reports = reports.unwrap_or_default();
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
