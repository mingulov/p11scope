//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
                    reason: crate::report_reasons::HANDOFF_REASON_RING_LOSS.to_string(),
                });
            }
            // The reaped child's tail drains here, exactly as the profile handoff
            // and the terminal trace drain it: tail events stream through the
            // trace reducer, a completed tail retires, and every other outcome
            // files its named gap instead of losing the tail silently.
            let mut root_write_error = None;
            #[cfg(feature = "h6-reexec-diagnostic")]
            let reexec_diagnostic = context.session.reexec_diagnostic();
            let root = drain_original_root_events(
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
            );
            settle_handoff_root_tail(
                root,
                &mut tracker,
                &mut state,
                &mut malformed_records,
                &mut handoff_gaps,
                "handoff trace",
            );
            if let Some(error) = root_write_error {
                emit_capture_diagnostic(&format!(
                    "p11scope: original-root tail lines could not be emitted; sealing the handoff \
             trace from partial state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: crate::report_reasons::HANDOFF_REASON_TAIL_DRAIN.to_string(),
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
                        reason: crate::report_reasons::HANDOFF_REASON_EVENTS_DRAIN.to_string(),
                    });
                }
            }
            collect_sink_drops(
                &mut stdout_sink,
                &mut scheduling,
                &mut None,
                crate::clock::now(),
            );
            check_provider_files(context, "handoff trace", &mut handoff_gaps);
            let stdout_data_sink = out_file.is_none();
            let (snapshot, mut ev) = handoff_evidence(
                context,
                HandoffRead {
                    state: &state,
                    tracker: &tracker,
                    malformed_records,
                    scheduling: &mut scheduling,
                    gaps: handoff_gaps,
                },
                |ev| {
                    ev.stdout_data_sink = stdout_data_sink;
                    ev.trace_truncated = remaining == Some(0);
                },
            );
            let reports = snapshot
                .as_ref()
                .map_or(&[][..], metrics::CaptureSnapshot::reports);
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
                reports,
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
