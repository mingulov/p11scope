//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard_run.rs

use super::*;

/// Final sinks, shared by the classic and dashboard paths: the event
/// stream's `ended` marker, the atomic `-o` report, then stdout (the
/// JSON document under `--json`, the pager snapshot otherwise —
/// silent in dashboard mode, whose live view already showed it).
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_output(
    sink: Option<AtomicFile>,
    stream: &mut EventLogState,
    stream_state: &mut StreamState,
    presentation: &Presentation,
    json: bool,
    silent_text: bool,
    stdout: &mut dyn FinalStdout,
    native: Option<&LaneSummary>,
    identity: Option<&crate::inspect_system::IdentitySummary>,
) -> FinalOutputOutcome {
    let mut document = render_json_from_presentation(presentation);
    if let Some(summary) = native {
        note_native_observation(&mut document, summary);
    }
    if let Some(summary) = identity {
        note_identity_observation(&mut document, summary);
    }
    let event_requested = stream.writer.is_some() || stream.first_error().is_some();
    stream.attempt("completion", |writer| {
        // One bounded stdout wait for the whole completion tail (a
        // no-op for files, which flush per line).
        writer.begin_batch();
        // Exact repeat counts, then the final combined sweep of physical
        // edges plus both instance kinds plus key-operation rows, then
        // ended: preserve healthy ordering and the sweep's retention
        // reservation. Every kind joins before retention settles, so an
        // eviction is either repaired by the combined dump or disclosed
        // in the exact unretained counts — never silent for any kind.
        stream_state
            .gaps
            .emit(writer, &presentation.gaps, true, presentation.ended_ns)?;
        let metadata_events =
            stream_state
                .metadata
                .emit(writer, presentation, presentation.ended_ns, true)?;
        let tail = ended_tail(presentation, writer);
        let identities = IdentityIndex::new(presentation);
        let swept = stream_state.edges.sweep(
            writer,
            &presentation.edges,
            &identities,
            presentation.budgets.edges_limit,
            presentation.ended_ns,
            tail,
        )?;
        let swept_instances = stream_state.instances.sweep_exact(
            writer,
            &presentation.instances,
            &presentation.semantic_edges,
            presentation.budgets.instances_limit,
            presentation.ended_ns,
        )?;
        // The H9 third of the exact final sweep: every uncarried
        // projection row from the gated publication, before `ended`.
        stream_state
            .key_publisher
            .publish(presentation.object_observations.clone());
        let published = stream_state
            .key_publisher
            .publication()
            .expect("the publisher retains a publication")
            .clone();
        let swept_key_operations =
            stream_state
                .key_operations
                .sweep_exact(writer, &published, presentation.ended_ns)?;
        writer.reserve(tail)?;
        let mut estimate =
            combined_unretained_after(stream_state, writer, presentation, &published, tail);
        if estimate.0 + estimate.1 + estimate.2 + estimate.3 > 0
            && combined_dump_fits(
                &stream_state.edges,
                &stream_state.instances,
                &stream_state.key_operations,
                writer,
                tail,
            )
        {
            stream_state.edges.dump_all(
                writer,
                &presentation.edges,
                &identities,
                presentation.budgets.edges_limit,
                presentation.ended_ns,
            )?;
            stream_state.instances.dump_all(
                writer,
                &presentation.instances,
                &presentation.semantic_edges,
                presentation.budgets.instances_limit,
                presentation.ended_ns,
            )?;
            stream_state
                .key_operations
                .dump_all(writer, &published, presentation.ended_ns)?;
            // No second reserve: the fit bound already holds the tail.
            estimate =
                combined_unretained_after(stream_state, writer, presentation, &published, tail);
        }
        let edge_events = swept.emitted;
        let instance_events = swept_instances.instance_emitted;
        let semantic_edge_events = swept_instances.edge_emitted;
        let key_operation_events = swept_key_operations;
        let (_, payload) = settle_ended_combined(
            &stream_state.edges,
            &stream_state.instances,
            &stream_state.key_operations,
            writer,
            presentation,
            &published,
            estimate,
            presentation.ended_ns,
            |(edges_unretained, instances_unretained, semantic_unretained, key_unretained)| {
                let mut payload = ended_payload(presentation, presentation.ended_ns, writer);
                payload["caller_metadata_events"] = metadata_events.into();
                payload["edge_events"] = edge_events.into();
                payload["edges_unretained"] = edges_unretained.into();
                payload["instance_events"] = instance_events.into();
                payload["instances_unretained"] = instances_unretained.into();
                payload["semantic_edge_events"] = semantic_edge_events.into();
                payload["semantic_edges_unretained"] = semantic_unretained.into();
                payload["key_operation_events"] = key_operation_events.into();
                payload["key_operations_unretained"] = key_unretained.into();
                payload
            },
        );
        // A sync error after append still retires the writer: a visible
        // ended record is not proof that finish confirmed completion.
        writer.finish(payload, presentation.ended_ns)
    });
    // The event-log outcome is known only once completion ran: the
    // report records it, additively, when an event log was requested.
    if let Some(event_output) = stream.event_output() {
        document["event_output"] = event_output;
    }
    // Render the immutable JSON payload once. Both destinations receive
    // exactly these bytes; one transport cannot suppress the other's attempt.
    let mut document_bytes = Vec::new();
    if sink.is_some() || json {
        document_bytes = serde_json::to_vec_pretty(&document)
            .expect("an inventory document contains only serializable JSON values");
        document_bytes.push(b'\n');
    }
    let mut outcome = FinalOutputOutcome {
        diagnostics_failed: false,
        event_log_confirmed: event_requested
            .then(|| stream.first_error().is_none() && stream.stdout_loss().is_none()),
        event_log_stdout: stream.stdout_requested(),
        report_committed: None,
        stdout_result: None,
        stderr_result: None,
        failures: stream
            .first_error()
            .map(str::to_string)
            .into_iter()
            .chain(stream.stdout_loss().map(str::to_string))
            .collect(),
    };
    if let Some(mut sink) = sink {
        let result = match sink.write_document(&document_bytes) {
            Ok(()) => sink
                .commit_with_outcome()
                .map_err(|failure| failure.into_message()),
            Err(error) => Err(sink
                .fail_write_with_recovery(
                    &document_bytes,
                    format!("writing inventory report failed: {error}"),
                )
                .into_message()),
        };
        outcome.report_committed = Some(result.is_ok());
        if let Err(error) = result {
            outcome
                .failures
                .push(format!("p11scope: inventory -o report failed: {error}"));
        }
    }
    // `--event-log -` owns stdout for the event stream: the human
    // document moves to stderr instead, verbatim, so stdout stays
    // pure JSONL. The move uses stdout's own rule (give up only
    // after 5 s without progress, counting accepted bytes) under the
    // run's own signal counter and finalization baseline, so a later
    // delivered signal cancels it exactly like a stdout write; a
    // failed or partial move fails the command like a stdout failure.
    // `--json` beside `-` is refused before the run; a programmatic
    // caller that still combines them gets the document on stderr
    // too, never interleaved onto the stream.
    let stdout_requested = stream.stdout_requested();
    if (json || !silent_text) && stdout_requested {
        let text;
        let bytes = if json {
            document_bytes.as_slice()
        } else {
            text = render_snapshot(presentation);
            text.as_bytes()
        };
        let result = stdout.write_document_to(2, bytes);
        if let Err(error) = &result {
            let reason = match &error.reason {
                StdoutFailureReason::NoProgress => "no progress for 5 seconds".to_string(),
                StdoutFailureReason::Cancelled => "cancelled by a later signal".to_string(),
                StdoutFailureReason::Io(error) => format!("I/O error: {error}"),
            };
            outcome.failures.push(format!(
                "p11scope: inventory stderr failed: {reason}; accepted {} of {} bytes; remaining {} not written",
                error.accepted, error.total, error.total - error.accepted));
        }
        outcome.stderr_result = Some(result);
    }
    if (json || !silent_text) && !stdout_requested {
        let text;
        let bytes = if json {
            document_bytes.as_slice()
        } else {
            text = render_snapshot(presentation);
            text.as_bytes()
        };
        let result = stdout.write_document(bytes);
        if let Err(error) = &result {
            let reason = match &error.reason {
                StdoutFailureReason::NoProgress => "no progress for 5 seconds".to_string(),
                StdoutFailureReason::Cancelled => "cancelled by a later signal".to_string(),
                StdoutFailureReason::Io(error) => format!("I/O error: {error}"),
            };
            outcome
                .failures
                .push(format!("p11scope: inventory stdout failed: {reason}; accepted {} of {} bytes; remaining {} not written",
                    error.accepted, error.total, error.total - error.accepted));
        }
        outcome.stdout_result = Some(result);
    }
    outcome
}

/// Primary sinks and diagnostics are attempted independently. Keep this
/// inside finish_native's write closure: arming the second-signal exit or
/// dropping native ownership before export would skip useful diagnostics.
#[allow(clippy::too_many_arguments)]
pub(in crate::inventory) fn finish_runtime_output<Source: ProcessSource>(
    sink: Option<AtomicFile>,
    stream: &mut EventLogState,
    stream_state: &mut StreamState,
    presentation: &Presentation,
    json: bool,
    silent_text: bool,
    stdout: &mut dyn FinalStdout,
    native: Option<&LaneSummary>,
    identity: Option<&crate::inspect_system::IdentitySummary>,
    coordinator: &mut InventoryCoordinator<Source>,
    diagnostics: Option<DiagnosticsState>,
    diagnostic_outcome: DiagnosticOutcome,
    second_signal: &dyn Fn() -> bool,
    notice: &mut dyn FnMut(&str),
) -> FinalOutputOutcome {
    let mut outcome = finish_output(
        sink,
        stream,
        stream_state,
        presentation,
        json,
        silent_text,
        stdout,
        native,
        identity,
    );
    if let Some(diagnostics) = diagnostics {
        outcome.diagnostics_failed =
            diagnostics.finish(coordinator, diagnostic_outcome, second_signal, notice);
    }
    outcome
}

/// All four kinds' rows whose last record will not be retained
/// once the `tail` bytes still to come are written: `(physical edges,
/// instances, semantic edges, key-operation rows)`.
pub(in crate::inventory) fn combined_unretained_after(
    stream_state: &StreamState,
    writer: &EventWriter,
    presentation: &Presentation,
    key_observations: &crate::key_operation_projection::ObjectObservations,
    tail: u64,
) -> (usize, usize, usize, usize) {
    let edges_unretained = stream_state
        .edges
        .unretained_after(writer, &presentation.edges, tail);
    let (instances_unretained, semantic_unretained) = stream_state.instances.unretained_after(
        writer,
        &presentation.instances,
        &presentation.semantic_edges,
        tail,
    );
    // The key disclosure counts the SELECTED publication (N11) — the
    // same rows the sweep wrote — never the newer presentation.
    let key_unretained =
        stream_state
            .key_operations
            .unretained_after(writer, key_observations, tail);
    (
        edges_unretained,
        instances_unretained,
        semantic_unretained,
        key_unretained,
    )
}

/// Bytes the `ended` line may take: its payload as measured now plus
/// [`ENDED_TAIL_SLACK`] (the envelope and counters that may still grow).
pub(in crate::inventory) fn ended_tail(presentation: &Presentation, writer: &EventWriter) -> u64 {
    let mut payload = ended_payload(presentation, presentation.ended_ns, writer);
    payload["edge_events"] = u64::MAX.into();
    payload["edges_unretained"] = u64::MAX.into();
    payload["instance_events"] = u64::MAX.into();
    payload["instances_unretained"] = u64::MAX.into();
    payload["semantic_edge_events"] = u64::MAX.into();
    payload["semantic_edges_unretained"] = u64::MAX.into();
    payload["key_operation_events"] = u64::MAX.into();
    payload["key_operations_unretained"] = u64::MAX.into();
    (payload.to_string().len() as u64).saturating_add(crate::inventory_events::ENDED_TAIL_SLACK)
}
