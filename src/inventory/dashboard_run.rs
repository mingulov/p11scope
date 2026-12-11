//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[allow(clippy::too_many_arguments)]
pub fn run(
    scope: impl Into<crate::cli::ScopeArg>,
    modules: &[PathBuf],
    excludes: &[PathBuf],
    manifests: &[PathBuf],
    prearm_modules: &[PathBuf],
    forwarding_modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    max_endpoints: Option<u64>,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    diagnostics: Option<&Path>,
    diagnostics_pid: Option<u32>,
    identity_backend: crate::cli::IdentityBackendSelection,
    identity_backend_explicit: bool,
    caller_metadata: crate::cli::CallerMetadataMode,
    key_operations: bool,
    // `--key-sizes`: opt-in length capture and size inference beside
    // `--key-operations` (spec §10.5). Programmatic callers face the
    // same refusals as the CLI (below); the run records it on the
    // coordinator.
    key_sizes: bool,
    // `--provider-info`: opt-in provider, token and mechanism info
    // capture (spec §17). Programmatic callers face the same
    // refusals as the CLI (below); the run records it on the
    // coordinator.
    provider_info: bool,
    quiet: bool,
) -> Result<i32> {
    if !manifests.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--manifest requires --capture auto or native");
    }
    if !prearm_modules.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--prearm-module requires --capture auto or native");
    }
    // The opt-in gate before any load: a scan pairing refuses by
    // name (mirroring the parse refusal for programmatic callers).
    // A build without the journal object does NOT refuse here
    // (F-08): `start_semantic_lane` owns that refusal, naming the
    // finite build reason as a key-operations gap while broad S1
    // inventory continues. Never silently ignored.
    if key_operations && capture == CaptureMode::Scan {
        anyhow::bail!("--key-operations requires --capture auto or native");
    }
    // The opt-in gates before any load, mirroring the parse refusals
    // for programmatic callers (spec §10.5).
    if key_sizes && cfg!(feature = "stub-object-attributes") {
        anyhow::bail!("--key-sizes requires key-size capture (this build was made without it)");
    }
    if key_sizes && !key_operations {
        anyhow::bail!("--key-sizes requires --key-operations");
    }
    if provider_info && cfg!(feature = "stub-object-attributes") {
        anyhow::bail!(
            "--provider-info requires provider-info capture (this build was made without it)"
        );
    }
    if provider_info && capture == CaptureMode::Scan {
        anyhow::bail!("--provider-info requires --capture auto or native");
    }
    let scope: crate::cli::ScopeArg = scope.into();
    if identity_backend_explicit && !matches!(scope, crate::cli::ScopeArg::System) {
        anyhow::bail!(
            "--identity-backend cannot be used outside system inventory (use inventory --system)"
        );
    }
    // A named pid with no live process fails here with the one operator
    // line, before budgets, sinks, or scans: there is nothing to observe.
    // The inner run fns keep their own flows for unit-test seams.
    if let crate::cli::ScopeArg::Pid(pid) = &scope
        && crate::process::generation_gone(*pid)
    {
        return Err(crate::process::MissingNamedProcess { pid: *pid }.into());
    }
    let endpoint_budget = inventory_endpoint_budget(max_endpoints).map_err(anyhow::Error::msg)?;
    // Past the usage refusals: arm display shaping for the whole run.
    let _quiet = QuietGuard::arm(quiet);
    let stdout_tty = crate::inventory_dashboard::fd_is_tty(1);
    // SIGINT/SIGTERM/SIGHUP end the loop, classic or dashboard, through
    // its stop path (the final sinks are still written).
    let stop = StopFlag::install()?;
    let signals = || stop.signal_count();
    let mut stdout = FdStdout::new(1, &signals);
    let identity = matches!(scope, crate::cli::ScopeArg::System).then_some(identity_backend);
    run_with_terminal_budget(
        scope,
        modules,
        excludes,
        manifests,
        prearm_modules,
        forwarding_modules,
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        endpoint_budget,
        duration,
        out,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        capture,
        attach_backend,
        identity,
        caller_metadata == crate::cli::CallerMetadataMode::Cgroup,
        &|| stop.stopped(),
        &|| stop.note_outputs_attempted(),
        stdout_tty,
        &mut stdout,
        &DashboardIo::stdio(),
        DiagnosticRequest {
            path: diagnostics,
            pid_filter: diagnostics_pid,
            second_signal: &|| stop.signal_count() >= 2,
        },
        Some(stop.signal_source()),
        &crate::attach::require_multi_capable_host,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
        key_operations,
        key_sizes,
        provider_info,
        #[cfg(test)]
        None,
    )
}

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
pub(super) fn finish_runtime_output<Source: ProcessSource>(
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
pub(super) fn combined_unretained_after(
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
pub(super) fn ended_tail(presentation: &Presentation, writer: &EventWriter) -> u64 {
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

/// What the interactive dashboard run is over.
pub(super) struct DashboardRun {
    pub(super) scope: InventoryRunScope,
    pub(super) engine_scope: Scope,
    pub(super) inventory_scope: Option<InventoryScope>,
    pub(super) cgroup: Option<CgroupDriverState>,
    pub(super) scope_label: String,
    pub(super) started_ns: u64,
    pub(super) max_scan_pids: Option<usize>,
    pub(super) duration: Option<Duration>,
    pub(super) json: bool,
    pub(super) attach_backend: crate::attach::BackendSelection,
    pub(super) event_interval: Option<Duration>,
}

/// The event stream's view of a pass: the classic cumulative window, on
/// both front ends. The stream must not depend on whether `--dashboard` was
/// given (C5.3 review M2): activity is window-dependent, and C5.4's
/// `edge_observed` records carry it.
pub(super) fn stream_presentation<S: ProcessSource>(
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Presentation {
    Presentation::capture(
        coordinator,
        scope_label,
        started_ns,
        now_ns,
        coordinator.passes(),
    )
}

/// The dashboard's two views of a pass: the stream's
/// ([`stream_presentation`]) and the display's, whose activity reads
/// through the trailing [`DASHBOARD_ACTIVITY_WINDOW_NS`] (a growing window
/// would pin every historical entry as "recent" forever on screen).
pub(super) fn dashboard_pass_views<S: ProcessSource>(
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
    semantic: crate::inventory_semantics::SemanticCaptureSummary,
) -> (Presentation, Presentation) {
    let mut display = Presentation::capture_dashboard(
        coordinator,
        scope_label,
        started_ns,
        now_ns,
        coordinator.passes(),
        now_ns,
        DASHBOARD_ACTIVITY_WINDOW_NS,
    );
    display.semantic_capture = semantic;
    let mut stream_view = stream_presentation(coordinator, scope_label, started_ns, now_ns);
    stream_view.semantic_capture = semantic;
    (stream_view, display)
}

/// One dashboard pass on the stream side: the pass's events go out from the
/// classic view ([`stream_presentation`]), never the display's trailing
/// window (C5.3 re-check R2: `edge_observed` carries activity), and only
/// then is the display view handed back for the screen.
#[allow(clippy::too_many_arguments)]
pub(super) fn dashboard_stream_pass<S: ProcessSource>(
    stream: &mut EventLogState,
    state: &mut StreamState,
    report: &PassReport,
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
    semantic: crate::inventory_semantics::SemanticCaptureSummary,
) -> (Presentation, Option<String>) {
    state.last_stream_view = None;
    trim_pass_heap();
    let (stream_view, display_view) =
        dashboard_pass_views(coordinator, scope_label, started_ns, now_ns, semantic);
    let stream_view = Arc::new(stream_view);
    state.last_stream_view = Some(Arc::clone(&stream_view));
    let error = stream.attempt("pass publication", |writer| {
        emit_pass_events(writer, state, report, &stream_view, now_ns)
    });
    (display_view, error)
}

/// Whether a live read must wait: the Joint driver still owes a
/// publication, or the coordinator still holds an unfinished one
/// the driver already abandoned (a held lane owes nothing, but its
/// wedge still refuses a fresh capture). The stream and the
/// dashboard keep their prior bytes; the final reuses its prior
/// view — so a stuck publication degrades the report instead of
/// panicking past the stop.
pub(super) fn publication_pending_for_view(driver: &ClassicDriver<'_>) -> bool {
    driver.publication_pending() || driver.coordinator.publication_pending()
}

/// The stream view for one pass or stop publication: `None` while
/// a publication pends ([`publication_pending_for_view`]), so the
/// caller emits nothing and the stream keeps its prior bytes and
/// baselines (no commit, no key-operation, caller-event or baseline
/// mutation, no live registry read). Otherwise the fresh view,
/// retained as the prior for later pending views and the finals.
pub(super) fn stream_view_guarded(
    driver: &ClassicDriver<'_>,
    state: &mut StreamState,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Option<Arc<Presentation>> {
    if publication_pending_for_view(driver) {
        return None;
    }
    // Release the previous view and its pass heap before allocating the
    // next, larger one: a retained prior at the top of the heap pins every
    // freed pass block below it, so malloc_trim cannot compact (the pass
    // heap then staircases up with each growing view).
    state.last_stream_view = None;
    trim_pass_heap();
    let mut presentation = stream_presentation(driver.coordinator, scope_label, started_ns, now_ns);
    presentation.semantic_capture = driver.semantic_summary();
    let presentation = Arc::new(presentation);
    state.last_stream_view = Some(Arc::clone(&presentation));
    Some(presentation)
}

/// Count one terminal-certification unit; true when the stride
/// lapped and the stop source asks to abandon the pass. Certification
/// paces against the same INV-2 stride as fold planning.
pub(super) fn cert_unit(units: &mut u64, stop: &dyn Fn() -> bool) -> bool {
    *units = units.saturating_add(1);
    #[cfg(test)]
    crate::discovery::engine::inventory_coordinator::test_visit_hook::fire(*units);
    units.is_multiple_of(crate::discovery::engine::inventory_coordinator::FOLD_PLAN_STRIDE)
        && stop()
}

/// What one streaming-wrapper certification pass examined: the shared
/// stride units plus how far each scan reached. Tests trip the wired
/// stop source mid-pass and assert the reach freezes, the carry stays
/// intact, and the resume folds every row exactly once.
#[derive(Default)]
pub(crate) struct CertificationReport {
    /// Stride units counted before the pass stopped or completed.
    pub(crate) units: u64,
    /// Caller IDs copied from the emitted view.
    pub(crate) callers_copied: usize,
    /// The identity index completed (built only for exit candidates).
    pub(crate) identity_built: bool,
    /// Callers certified foldable when the carry stage began.
    pub(crate) certified: usize,
    /// The carry committed (replaced) this pass.
    pub(crate) committed: bool,
    /// Rows the fold retired after the commit.
    pub(crate) retired: u64,
}

/// Retire caller rows the last published pass presentation rendered and
/// whose process is proven ended. The presentation already owns the row's
/// facts; the coordinator only drops state that no later render can need.
/// The final view is captured after this, so every caller still present
/// there keeps its row. Reports how far certification reached, like the
/// explicit-query form below.
pub(super) fn retire_rendered_callers<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
    subset: Option<&crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset>,
    stream: &EventLogState,
    state: &mut StreamState,
    now_ns: u64,
) -> CertificationReport {
    // The certification below scans and hashes before the fold's own
    // entry gate runs, so it paces against the same live stop query:
    // a stopped pass certifies nothing and notes nothing.
    let stop = coordinator.stop_query();
    retire_rendered_callers_with_stop(coordinator, subset, stream, state, now_ns, stop.as_ref())
}

/// [`retire_rendered_callers`] with an explicit stop query, reporting
/// how far certification reached: tests trip the wired stop source
/// mid-pass through it. The plain entry builds the live query from
/// the wired sources itself.
pub(super) fn retire_rendered_callers_with_stop<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
    subset: Option<&crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset>,
    stream: &EventLogState,
    state: &mut StreamState,
    now_ns: u64,
    stop: &dyn Fn() -> bool,
) -> CertificationReport {
    let mut report = CertificationReport::default();
    if stop() {
        return report;
    }
    let Some(view) = state.last_stream_view.as_ref() else {
        return report;
    };
    // Every scan below counts through the one shared stride — the
    // caller-ID copy, the membership reads, the identity build with
    // its path-minimum scan, and the carry stage — so a stop abandons
    // the pass within one stride with the coordinator carry untouched.
    let mut units = 0u64;
    let mut ids: Vec<crate::discovery::caller_registry::CallerId> =
        Vec::with_capacity(view.callers.len());
    for caller in view.callers.iter() {
        if cert_unit(&mut units, stop) {
            report.units = units;
            return report;
        }
        ids.push(caller.id);
        report.callers_copied += 1;
    }
    // Fold only callers whose every edge and instance already
    // streamed (or every caller when no log runs): a
    // folded-never-streamed edge or instance would leave the stream
    // silently incomplete. Unstreamed callers wait for the FIFO to
    // serve them, then fold next pass. Exit candidates gate on the
    // exact terminal payload, never on a once-carried digest alone:
    // a stale carried record with a queued exit revision must keep
    // its row until the queued revision lands (the post-fold forget
    // drops the digest and any queued update together). A stop
    // mid-certification abandons the pass: the carry keeps only
    // fully certified rows, and still-eligible rows re-note next
    // pass.
    let foldable: Vec<crate::discovery::caller_registry::CallerId> = if stream.emits() {
        // One per-caller instance index per call, not one scan per
        // candidate: the registry holds instances in one map.
        let mut instances_by_caller: BTreeMap<
            crate::discovery::caller_registry::CallerId,
            Vec<crate::discovery::caller_registry::instance_input::RegistryInstanceId>,
        > = BTreeMap::new();
        for record in coordinator.registry().instances() {
            instances_by_caller
                .entry(record.caller)
                .or_default()
                .push(record.id);
            if cert_unit(&mut units, stop) {
                report.units = units;
                return report;
            }
        }
        // The emitted view's identity index, built once and only when
        // an exit candidate exists: only proven-ended callers pay for
        // exact payload comparisons.
        let mut identities: Option<IdentityIndex<'_>> = None;
        let mut foldable = Vec::new();
        for id in ids {
            if cert_unit(&mut units, stop) {
                report.units = units;
                return report;
            }
            let candidate = coordinator.adapter().record(id).is_some_and(|record| {
                record.retired
                    && matches!(
                        record.lifecycle,
                        crate::discovery::caller_registry::CallerLifecycle::Exited
                            | crate::discovery::caller_registry::CallerLifecycle::ExecRetired
                    )
            });
            if !candidate {
                // Live rows cannot fold this pass; keep the
                // current once-streamed noting so the set still
                // reflects the view. Each membership read counts:
                // an uncounted `all` would scan whole tables past a
                // stop.
                let mut streamed = true;
                for edge in coordinator.registry().edges_of(id) {
                    if cert_unit(&mut units, stop) {
                        report.units = units;
                        return report;
                    }
                    if !state.edges.has_record(id, edge.module) {
                        streamed = false;
                        break;
                    }
                }
                if streamed && let Some(members) = instances_by_caller.get(&id) {
                    for instance in members {
                        if cert_unit(&mut units, stop) {
                            report.units = units;
                            return report;
                        }
                        if !state.instances.has_record(*instance) {
                            streamed = false;
                            break;
                        }
                    }
                }
                if streamed {
                    foldable.push(id);
                }
                continue;
            }
            if identities.is_none() {
                // Two statements: the pacing closure borrows the
                // counter, so it must drop before the abort reads it.
                let built = IdentityIndex::new_counted(view, || cert_unit(&mut units, stop));
                let Some(built) = built else {
                    report.units = units;
                    return report;
                };
                report.identity_built = true;
                identities = Some(built);
            }
            let index = identities.as_ref().expect("built above");
            let mut edges_terminal = true;
            for edge in coordinator.registry().edges_of(id) {
                if cert_unit(&mut units, stop) {
                    report.units = units;
                    return report;
                }
                let terminal = view
                    .edges
                    .binary_search_by_key(&(edge.caller, edge.module), |row| {
                        (row.caller, row.module)
                    })
                    .ok()
                    .is_some_and(|at| {
                        state.edges.terminal_published(
                            edge.caller,
                            edge.module,
                            &view.edges[at],
                            index,
                        )
                    });
                if !terminal {
                    edges_terminal = false;
                    break;
                }
            }
            let mut instances_terminal = true;
            if let Some(members) = instances_by_caller.get(&id) {
                for instance in members {
                    if cert_unit(&mut units, stop) {
                        report.units = units;
                        return report;
                    }
                    let (Some(in_at), Some(edge_at)) = (
                        view.instances
                            .binary_search_by_key(instance, |row| row.id)
                            .ok(),
                        view.semantic_edges
                            .binary_search_by_key(instance, |row| row.instance)
                            .ok(),
                    ) else {
                        instances_terminal = false;
                        break;
                    };
                    if !state.instances.terminal_published(
                        *instance,
                        &view.instances[in_at],
                        &view.semantic_edges[edge_at],
                    ) {
                        instances_terminal = false;
                        break;
                    }
                }
            }
            if edges_terminal && instances_terminal {
                foldable.push(id);
            }
        }
        report.units = units;
        foldable
    } else {
        ids
    };
    // The carry from a credit-deferred pass must not authorize a
    // fold this pass excludes: a caller whose terminal payload changed
    // while its revision waits in the FIFO keeps its row (and its
    // queued update) until the revision lands. Still-eligible rows are
    // re-noted every pass, so a deferred row never strands. The new
    // carry stages locally through the shared stride — an abort
    // discards it with the coordinator carry untouched — and commits
    // wholesale: retain-then-note equalled the certified set exactly,
    // so the assignment changes nothing but the pacing.
    report.certified = foldable.len();
    let mut certified: BTreeSet<crate::discovery::caller_registry::CallerId> = BTreeSet::new();
    for id in foldable.iter() {
        if cert_unit(&mut units, stop) {
            report.units = units;
            return report;
        }
        certified.insert(*id);
    }
    report.units = units;
    coordinator.set_rendered_callers(certified);
    report.committed = true;
    // The fold paces its planning strides against the live stop
    // query (the local flag plus the operator counter, when wired),
    // so a stop delivered mid-fold aborts within one stride.
    let receipt = coordinator.retire_rendered_callers(now_ns, subset);
    report.retired = receipt.retired;
    // Folded rows left the snapshot: drop their stream digests so the
    // emitters stay bounded by live rows.
    for (caller, module) in receipt.folded_edges {
        state.edges.forget(caller, module);
    }
    for instance in receipt.folded_instances {
        state.instances.forget(instance);
    }
    report
}

/// The dashboard pass views: `None` while a publication pends
/// ([`publication_pending_for_view`]), so the caller skips both the
/// stream emit and the display offer and both keep their prior view.
/// Otherwise the display view with its stream error, as
/// [`dashboard_stream_pass`].
pub(super) fn dashboard_pass_guarded(
    driver: &ClassicDriver<'_>,
    stream: &mut EventLogState,
    state: &mut StreamState,
    report: &PassReport,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Option<(Presentation, Option<String>)> {
    if publication_pending_for_view(driver) {
        return None;
    }
    Some(dashboard_stream_pass(
        stream,
        state,
        report,
        driver.coordinator,
        scope_label,
        started_ns,
        now_ns,
        driver.semantic_summary(),
    ))
}

/// The final report view shared by the classic and dashboard
/// finals: the prior stream view while a publication pends
/// ([`publication_pending_for_view`], with the current lane-side
/// summary, which is not a registry read), so the report reuses the
/// last completed observation instead of a partial live read.
/// Pending without a prior (only before the opening seed, which the
/// run functions always install) falls back to a fresh capture: the
/// stop must still write its report.
pub(super) fn final_view_guarded(
    driver: &ClassicDriver<'_>,
    state: &StreamState,
    scope_label: &str,
    started_ns: u64,
    ended_ns: u64,
) -> Presentation {
    if publication_pending_for_view(driver)
        && let Some(prior) = state.last_stream_view.as_ref()
    {
        let mut view = (**prior).clone();
        view.semantic_capture = driver.semantic_summary();
        // Terminal pre-arm rows are a pure coordinator read, not a
        // registry publication: the hook already ended the watches, so
        // the pending final shows them terminal, like every fresh final.
        view.prearm = driver.coordinator.prearm_rows();
        return view;
    }
    let mut presentation = Presentation::capture(
        driver.coordinator,
        scope_label,
        started_ns,
        ended_ns,
        driver.coordinator.passes(),
    );
    presentation.semantic_capture = driver.semantic_summary();
    presentation
}

/// With no `--duration` the dashboard runs until a key or a signal: its
/// loop clock gets a deadline it never reaches.
pub(super) const DASHBOARD_UNBOUNDED: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

/// The observation deadline for a `--duration` window. `checked_add`
/// like the classic wait (`run.rs`): a window that overflows the clock
/// degrades to no deadline instead of panicking. Unreachable via the
/// CLI (`parse_duration` bounds every duration); the classic path reads
/// no deadline as a single snapshot, the dashboard as its unbounded
/// sentinel below.
pub(super) fn deadline_for_duration(duration: Option<Duration>) -> Option<Instant> {
    duration.and_then(|window| Instant::now().checked_add(window))
}

/// The dashboard's unbounded deadline: a century out, `checked_add`
/// like every other clock addition here (the fallback mirrors the
/// classic settlement deadline and is unreachable on a supported
/// host — a century never overflows the clock).
pub(super) fn unbounded_dashboard_deadline() -> Instant {
    Instant::now()
        .checked_add(DASHBOARD_UNBOUNDED)
        .unwrap_or_else(Instant::now)
}

/// The interactive dashboard (C5.3), over the `display` the caller opened:
/// the classic loop (`run_classic`) with the display on its service ticks. Passes, the native lane's
/// service ticks, witness reads and the stop run exactly as on the
/// classic path; the display only draws inside a tick, with a frame
/// writer that sheds what a stalled terminal does not take within its
/// budget, so a terminal that stops reading never delays a service tick.
/// Keys (stdin TTY only), `--duration`, or SIGINT/SIGTERM/SIGHUP end it.
/// The terminal is given back (bounded) before the native stop, so the
/// stop's notices are readable; the report follows R-C51-4 like the
/// classic path's.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_dashboard(
    run: DashboardRun,
    mut coordinator: TerminalDrains<'_>,
    lane: Option<NativeLane<FacadeLane>>,
    display: Display,
    sink: Option<AtomicFile>,
    mut stream: EventLogState,
    stop: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    stdout: &mut dyn FinalStdout,
    terminal: &DashboardIo,
    diagnostics: Option<DiagnosticsState>,
    second_signal: &dyn Fn() -> bool,
    native_available: bool,
    semantic: Option<crate::inventory_semantics::AttestedSemanticLane>,
    identity_shared: Option<crate::inspect_system::IdentityShared>,
) -> Result<i32> {
    let DashboardRun {
        scope,
        engine_scope,
        inventory_scope,
        cgroup,
        scope_label,
        started_ns,
        max_scan_pids,
        duration,
        json,
        attach_backend,
        event_interval,
    } = run;
    let quit = display.quit_flag();
    let mut stream_state = StreamState::new();
    stream_state.totals = event_interval.map(|interval| TotalsCadence::new(interval, started_ns));
    // The opening prior for pending views and the final: the same
    // pass-zero read as the prologue, so a final always has a prior
    // even when no pass completed.
    stream_state.last_stream_view = Some(Arc::new(Presentation::capture(
        &coordinator,
        &scope_label,
        started_ns,
        started_ns,
        0,
    )));
    let initial_error = start_event_log(&mut stream, &coordinator, &scope_label, started_ns);
    let initial_error = match (diagnostics.is_some(), initial_error) {
        (false, Some(error)) => return Err(error),
        (_, error) => error,
    };
    let deadline = cgroup
        .as_ref()
        .map_or_else(|| deadline_for_duration(duration), |state| state.deadline);
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope,
        scope,
        cgroup,
        max_scan_pids,
        guard: UnavailableImageGuard,
        deadline,
        attach_backend,
        display: Some(display),
        semantic,
        seal_scope: engine_scope,
        scan_seal_pending: false,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: Some(second_signal),
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
        identity: identity_shared.clone(),
    };
    driver.set_completion_source(Box::new(crate::attach::NativeCompletionMinter::new()));
    driver.initialize_joint_lane();
    // The run's promotion capture: the dashboard's DR37 control binds
    // once per run. `started_ns` is nonzero on any live clock; the max
    // closes the theoretical zero the baseline binder refuses.
    driver.enable_run_promotion(crate::inventory_promotion::CaptureId::new(
        started_ns.max(1),
    ));
    let ending = || stop() || quit.get();
    driver.prearm_stop_probe = Some(&ending);
    let clock = LoopClock {
        deadline: Some(deadline.unwrap_or_else(unbounded_dashboard_deadline)),
        stop: &ending,
        now: &Instant::now,
        interval: RESCAN_INTERVAL,
        tick: SERVICE_TICK,
        collection_tick: SERVICE_TICK,
    };
    let mut publish = |driver: &mut ClassicDriver<'_>, point: Publish<'_>| {
        match point {
            Publish::Pass { report, now_ns } => {
                let Some((display_view, event_error)) = dashboard_pass_guarded(
                    driver,
                    &mut stream,
                    &mut stream_state,
                    report,
                    &scope_label,
                    started_ns,
                    now_ns,
                ) else {
                    return Ok(());
                };
                let coordinator = &*driver.coordinator;
                if let Some(display) = driver.display.as_mut() {
                    if let Some(error) = event_error {
                        display.notice(&crate::render::escape_controls(&error));
                    }
                    // The pass line is progress; its events and gaps
                    // must outlive the screen. The attach-decision tail
                    // stays verbose-only, like on the stderr path, so
                    // admission notes cannot evict real warnings from
                    // the replay buffer at default verbosity.
                    let lines = progress_lines(coordinator, report);
                    let verbose = crate::cli::text_is_verbose();
                    for (index, line) in dashboard_visible_lines(&lines, verbose).iter().enumerate()
                    {
                        if index == 0 {
                            display.log(line);
                        } else {
                            display.warn(line);
                        }
                    }
                    display.offer(display_view);
                }
                let subset = driver.semantic.as_ref().map(|lane| lane.subset());
                retire_rendered_callers(
                    &mut *driver.coordinator,
                    subset,
                    &stream,
                    &mut stream_state,
                    now_ns,
                );
                // A0 periodic line: every loop pass publishes through
                // this arm, so the 60 s check lives here.
                driver.coordinator.maybe_emit_memory_line();
            }
            Publish::Retiring {
                attached,
                links,
                budget,
            } => {
                retiring_stdout(stdout, || {
                    // Termios and the bounded screen restore precede JSON.
                    if let Some(display) = driver.display.as_mut() {
                        display.restore();
                        display.notice(&format!(
                            "p11scope: stopping: detaching the native probes of {attached} \
                             endpoints in {links} links (up to {} s)",
                            budget.as_secs()
                        ));
                    }
                });
            }
            Publish::Stop { events, now_ns } => {
                let coordinator = &*driver.coordinator;
                let Some(presentation) = stream_view_guarded(
                    driver,
                    &mut stream_state,
                    &scope_label,
                    started_ns,
                    now_ns,
                ) else {
                    return Ok(());
                };
                if let Some(error) = stream.attempt("stop publication", |writer| {
                    emit_stop_events(
                        writer,
                        &mut stream_state,
                        events,
                        coordinator.passes(),
                        &presentation,
                        now_ns,
                    )
                }) && let Some(display) = driver.display.as_mut()
                {
                    display.notice(&crate::render::escape_controls(&error));
                }
            }
        }
        Ok(())
    };
    let running = run_classic_finalizing(&mut driver, lane, &clock, initial_error, &mut publish);
    let (stopped, capture_error, zero_pass) = driver.consume_outcome(running, &clock, &mut publish);
    // A0 end-of-run line: `-v` stderr only.
    driver.coordinator.emit_memory_end_line();
    // Terminal pre-arm close for the scan lane only, as on the classic
    // path (the dashboard quit flag is an operator-initiated end): the
    // native lane already closed before its final commit. Frozen probe
    // plus failure, never a re-read; guarded lane-aware commit. The scan
    // tail also discloses post-pass newcomers, as on the classic path.
    // The unseated-seal leg is a no-op today (the dashboard never arms
    // the seal), but the shared finish stays correct if it ever does.
    // As on the classic path, the dispatcher owns the stopped gate.
    // Snapshot the identity summary before the terminal commit: a detached
    // worker may hold its lock, and output below must never wait on it.
    // The snapshot (or its gap) commits with the disclosures.
    let identity_summary = driver.snapshot_identity_summary_for_final(identity_shared.as_ref());
    driver.commit_terminal_disclosures_for_final(stopped.is_some(), capture_error.is_some());
    let presentation =
        final_view_guarded(&driver, &stream_state, &scope_label, started_ns, now_ns());
    begin_scan_stdout(stdout, stopped.is_some());
    let mut display = driver
        .display
        .take()
        .expect("the dashboard driver keeps its display");
    let semantic_lane = driver.semantic.take();
    drop(driver);
    display.restore();
    let failure = display.take_failure();
    if let Some(stopped) = &stopped {
        display.notice(&stop_line(&stopped.summary));
    }
    if let Some(zero) = &zero_pass {
        display.notice(&zero.stderr_line());
    }
    // The terminal honesty line, from the same snapshot as the sinks below.
    // Always shown: the dashboard shows per-pass gap progress at every
    // verbosity, so the correction must appear there too, or the user sees
    // only the stale number. Within the shared notice budget (shed past it).
    if let Some(line) = final_gap_line(&presentation) {
        display.notice(&line);
    }
    // Diagnostic-only Joint-void summary (Task 0), as on the classic
    // tail: verbose text only, never in reports. The dashboard returns
    // before the classic tail, so it emits its own copy here.
    if crate::cli::text_is_verbose() {
        let voids = coordinator.joint_void_diagnosis();
        let skip_eras = semantic_lane
            .as_ref()
            .map_or(0, |lane| lane.semantic_skip_eras());
        display.notice(&crate::inventory_semantics::joint_voids_line(
            voids.break_dispose,
            voids.break_ingest,
            voids.void_audit,
            voids.void_resync,
            voids.seal_below_fence,
            voids.keys_total,
            voids.keys_refused,
            voids.keys_tainted,
            voids.keys_pending,
            voids.audit_fault_changed_chain,
            voids.audit_fault_changed_reread,
            voids.audit_h3_loss,
            voids.audit_discarded,
            voids.audit_malformed,
            voids.audit_counter_unprovable,
            voids.audit_fault_unreadable,
            voids.audit_resource_unavailable,
            voids.audit_fault_absorbed_chain,
            voids.audit_fault_absorbed_reread,
            skip_eras,
            voids.voids_ended_joint_feed,
        ));
        let decoder = resolve_joint_decoder_malformed(semantic_lane.as_ref(), &coordinator);
        display.notice(&crate::inventory_semantics::joint_decoder_line(decoder));
        let reentry = coordinator.joint_reentry_diagnosis();
        display.notice(&crate::inventory_semantics::joint_reentry_line(
            reentry.sibling_binds,
            reentry.incarnations,
            reentry.taint_lifts,
            reentry.quarantine_ends,
            reentry.uses_quorums,
        ));
        let subjects = coordinator.joint_audit_subject_diagnosis();
        display.notice(&crate::inventory_semantics::joint_audit_subjects_line(
            subjects.marks,
            subjects.audits,
            subjects.refusals_before_first_rearm,
            subjects.refusals_after_first_rearm,
        ));
        let bootstraps = coordinator.joint_seal_bootstrap_diagnosis();
        let drift_tolerated = semantic_lane
            .as_ref()
            .map_or(0, |lane| lane.take_drift_tolerated());
        let refresh_counts = semantic_lane
            .as_ref()
            .map_or_else(Default::default, |lane| lane.take_refresh_counts());
        display.notice(&crate::inventory_semantics::joint_bootstraps_line(
            &bootstraps,
            drift_tolerated,
            refresh_counts,
        ));
        let stages = coordinator.joint_seal_stage_diagnosis();
        display.notice(&crate::inventory_semantics::joint_seal_stages_line(&stages));
    }
    // Output attempts first (R-C51-4), silent text: the live view showed it.
    let previously_reported = stream.first_error().map(str::to_string);
    let diagnostic_outcome = diagnostic_outcome(
        native_available,
        capture_error.is_some(),
        diagnostics.is_some() && ending(),
    );
    let display_notices = std::cell::RefCell::new(&mut display);
    let outcome = crate::inventory_capture::finish_native(
        stopped,
        |summary| {
            finish_runtime_output(
                sink,
                &mut stream,
                &mut stream_state,
                &presentation,
                json,
                true,
                stdout,
                summary,
                identity_summary.as_ref(),
                &mut coordinator,
                diagnostics,
                diagnostic_outcome,
                second_signal,
                &mut |line| display_notices.borrow_mut().notice(line),
            )
        },
        outputs_attempted,
        &mut |line| display_notices.borrow_mut().notice(&line),
        |s| {
            ExitRetention::hold(s);
            ExitRelease::RetainedForExit
        },
    );
    coordinator.finish();
    let cleanup = finish_semantic_native_cleanup(semantic_lane, second_signal);
    // A restore the terminal shed (Ctrl-S then `q`) leaves the shell in
    // the alternate screen: after output attempts, it can wait longer.
    display.retry_restore(if outcome.stdout_cancelled() {
        Duration::ZERO
    } else {
        RESTORE_RETRY_BUDGET
    });
    outcome.notices(previously_reported.as_deref(), &mut |line| {
        display.notice(line)
    });
    if outcome.exit_code() != 0
        && let Some(error) = &failure
    {
        display.notice(&format!(
            "p11scope: writing the dashboard terminal failed: {}",
            crate::render::escape_controls(&error.to_string())
        ));
    }
    // Closing accounting describes the final restore and output notices,
    // including a retry that succeeds after the initial restore was shed.
    let passes = coordinator.passes();
    for line in dashboard_account_lines(passes, &display.account()) {
        display.notice(&line);
    }
    if let Some(slot) = &terminal.account {
        slot.set(Some(display.account()));
    }
    // Sink errors use the bounded notices above, including a simultaneous
    // display error. Preserve the existing display-only error policy and
    // carry an interrupted Detailed cleanup as a typed secondary outcome.
    let primary = capture_error.or_else(|| {
        (outcome.exit_code() == 0)
            .then_some(failure)
            .flatten()
            .map(|error| anyhow::anyhow!(error).context("writing the dashboard terminal"))
    });
    combine_semantic_terminal_errors(primary, cleanup)?;
    Ok(outcome.exit_code())
}

/// The stderr account a dashboard run ends with: its passes, the frame
/// handoff, what the terminal writer shed, and the longest gaps between
/// two service ticks, without and across a pass (C5.3: a stalled
/// terminal sheds frames, never ticks).
pub(super) fn dashboard_account_lines(passes: u64, account: &DisplayAccount) -> Vec<String> {
    let terminal = &account.terminal;
    vec![
        format!(
            "p11scope: dashboard exited after {passes} pass{}",
            if passes == 1 { "" } else { "es" }
        ),
        format!(
            "p11scope: dashboard frames: {} offered, {} consumed, {} shed (shed frames are \
             obsolete display work; capture is unaffected)",
            account.offered, account.consumed, account.superseded,
        ),
        format!(
            "p11scope: dashboard terminal: {} frames written, {} shed by a terminal that did \
             not keep up ({} cut short, {} bytes, {} ms waited); screen {}; service ticks {}, \
             longest gap {} ms ({} ms across a pass)",
            terminal.frames_written,
            terminal.frames_shed,
            terminal.frames_cut,
            terminal.bytes_shed,
            terminal.stall_ms,
            if terminal.restored {
                "restored"
            } else {
                "restore shed"
            },
            account.ticks,
            account.longest_gap.as_millis(),
            account.longest_pass_gap.as_millis(),
        ),
        dashboard_stderr_line(account),
    ]
}

/// What became of the run's stderr lines (C5.3, review M1): replayed
/// after the screen, mirrored beside it, or left alone; and what was
/// dropped or shed on the way.
pub(super) fn dashboard_stderr_line(account: &DisplayAccount) -> String {
    let stderr = &account.stderr;
    let route = match stderr.route {
        StderrRoute::Capture => format!(
            "captured from the terminal, {} lines replayed, {} dropped{}{}",
            stderr.replayed,
            stderr.dropped,
            if stderr.undrained {
                ", a helper still held the capture (its later lines are unread)"
            } else {
                ""
            },
            if stderr.restore_failed {
                ", stderr not put back"
            } else {
                ""
            },
        ),
        StderrRoute::Mirror => format!(
            "left alone, {} log lines mirrored to it, {} shed",
            stderr.mirrored, stderr.mirror_shed
        ),
        StderrRoute::Leave => "left alone".to_string(),
    };
    format!(
        "p11scope: dashboard stderr: {route}; {} closing lines shed so far",
        account.notices_shed
    )
}

/// One attach-decision note as verbose text: the branch, the target
/// path, the raw key, and the digests compared. Paths are
/// target-controlled (maps spellings), so they render escaped like
/// refusal reasons. Never matches the `pass N: M scanned` headline
/// scripts count.
pub(super) fn attach_note_text(
    note: &crate::discovery::inventory_attach_set::AttachDecisionNote,
) -> String {
    use crate::discovery::inventory_attach_set::PairLinkDirection;
    let mut text = format!(
        "attach {} {} key={}:{}:{} retained={} incoming={} pre={}",
        note.branch,
        crate::render::escape_controls(&note.path),
        note.key.device.major,
        note.key.device.minor,
        note.key.inode,
        note.retained.as_deref().unwrap_or("none"),
        note.incoming,
        if note.incoming_pre { "y" } else { "n" },
    );
    match note.direction {
        Some(PairLinkDirection::RetainedPre) => text.push_str(" dir=retained-pre"),
        Some(PairLinkDirection::RetainedPlain) => text.push_str(" dir=retained-plain"),
        None => {}
    }
    if let Some(endpoints) = note.endpoints {
        text.push_str(&format!(" endpoints={endpoints}"));
    }
    text
}

/// True for the attach-decision tail of [`progress_lines`]: the
/// per-object/module `attach …` notes and the `attach notes capped`
/// count. Pinned to the `p11scope: pass N: ` prefix with a numeric
/// pass, so a target-controlled event reason mentioning attach notes
/// can neither hide a warning nor forge a note.
pub(super) fn is_attach_progress_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("p11scope: pass ") else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || !rest[digits..].starts_with(": ") {
        return false;
    }
    rest[digits + 2..].starts_with("attach ")
}

/// True for the per-pass handle-table census line of
/// [`progress_lines`]: a routine counter, verbose-only on the
/// dashboard like the attach-decision tail, so it cannot evict real
/// gap warnings from the replay buffer at default verbosity. Pinned
/// to the `p11scope: pass N: handle table: ` prefix with a numeric
/// pass, so a target-controlled reason stays visible. The
/// stage-timings line keeps its own census suffix at every verbosity:
/// benches parse it without `-v`.
pub(super) fn is_handle_table_progress_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("p11scope: pass ") else {
        return false;
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || !rest[digits..].starts_with(": ") {
        return false;
    }
    rest[digits + 2..].starts_with("handle table: ")
}

/// The dashboard sink of [`progress_lines`]: the headline plus events
/// and gaps always; the attach-decision tail and the handle-table
/// census only when verbose, so routine progress cannot evict real
/// gap warnings from the replay buffer at default verbosity.
pub(super) fn dashboard_visible_lines(lines: &[String], verbose: bool) -> Vec<&String> {
    lines
        .iter()
        .filter(|line| {
            verbose || (!is_attach_progress_line(line) && !is_handle_table_progress_line(line))
        })
        .collect()
}

/// Per-pass `Admitted` events rendered as individual lines: past
/// this many, one counted line replaces them, like the admission
/// failure aggregation. The admitted identities stay in verbose
/// stdout (per-edge detail) and the complete JSON; stderr keeps the
/// count. Small passes stay fully detailed.
pub(super) const ADMITTED_EVENTS_SHOWN_PER_PASS: usize = 8;

/// Per-pass progress lines (stdout stays parseable): what the pass
/// scanned, which caller incarnations turned over, and what the pass
/// cost — gaps, budget refusals, and suppressed gaps are reported, so a
/// refused or partial run can never look clean. ONE computation with
/// two sinks: stderr on the classic path, the sanitized log tail on
/// the dashboard (which must never scribble beside its screen).
pub(super) fn progress_lines<Source: ProcessSource>(
    coordinator: &InventoryCoordinator<Source>,
    report: &PassReport,
) -> Vec<String> {
    let mut lines = vec![format!(
        "p11scope: pass {}: {} scanned ({} maps-matched; {} native, {} scan-pinned){}",
        report.pass,
        report.scanned,
        report.maps_matched,
        report.native_callers,
        report.scan_callers,
        if report.pending_refresh.is_empty() {
            String::new()
        } else {
            format!("; {} refresh pending", report.pending_refresh.len())
        }
    )];
    let gaps = coordinator.registry().gaps().len();
    let suppressed = coordinator.registry().gaps_suppressed();
    if gaps > 0 || suppressed > 0 {
        let refusals = coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| gap.budget.is_some())
            .count();
        lines.push(format!(
            "p11scope: pass {}: {} gap{} ({} budget refusal{}, {} suppressed)",
            report.pass,
            gaps,
            if gaps == 1 { "" } else { "s" },
            refusals,
            if refusals == 1 { "" } else { "s" },
            suppressed,
        ));
    }
    // The coordinator's own table (owner-scan pins): the per-pass
    // collector table prints its own labeled census beside this line,
    // so this line names its table instead of reading as the whole.
    lines.push(format!(
        "p11scope: pass {}: {} (coordinator)",
        report.pass,
        coordinator.handle_table().diagnostic_line()
    ));
    if crate::inspect_system::stage_timings_requested() {
        let mut timings = format!(
            "p11scope: pass {}: stage timings: {}",
            report.pass,
            report.timings.ops_line()
        );
        if let Some(high_water) = coordinator.lifecycle_high_water_bytes() {
            timings.push_str(&lifecycle_high_water_suffix(high_water));
        }
        timings.push_str("; ");
        timings.push_str(&coordinator.handle_table().diagnostic_line());
        timings.push_str(" (coordinator)");
        lines.push(timings);
    }
    // Admission failures aggregate past one per pass, like their gaps.
    let failed: Vec<(u32, &str)> = report
        .events
        .iter()
        .filter_map(|event| match event {
            CallerEvent::AdmitFailed { pid, reason, .. } => Some((*pid, reason.as_str())),
            _ => None,
        })
        .collect();
    if let [(first, reason), _, ..] = failed.as_slice() {
        lines.push(format!(
            "p11scope: pass {}: {} caller admissions failed; first: pid {first}: {}",
            report.pass,
            failed.len(),
            crate::render::escape_controls(reason)
        ));
    }
    // Admissions aggregate past ADMITTED_EVENTS_SHOWN_PER_PASS per
    // pass, like failures above: a 200-caller pass renders one
    // counted line instead of 200 per-caller lines.
    let admitted = report
        .events
        .iter()
        .filter(|event| matches!(event, CallerEvent::Admitted { .. }))
        .count();
    if admitted > ADMITTED_EVENTS_SHOWN_PER_PASS {
        lines.push(format!(
            "p11scope: pass {}: {admitted} callers admitted",
            report.pass
        ));
    }
    for event in &report.events {
        if failed.len() > 1 && matches!(event, CallerEvent::AdmitFailed { .. }) {
            continue;
        }
        if admitted > ADMITTED_EVENTS_SHOWN_PER_PASS
            && matches!(event, CallerEvent::Admitted { .. })
        {
            continue;
        }
        let line = match event {
            CallerEvent::Admitted { id } => {
                let pid = coordinator
                    .adapter()
                    .record(*id)
                    .map(|record| record.pid)
                    .map_or_else(|| "unknown".to_string(), |pid| pid.to_string());
                format!("caller {} admitted (pid {pid})", id.label())
            }
            CallerEvent::Exited { id, reason } => {
                format!(
                    "caller {} exited: {}",
                    id.label(),
                    crate::render::escape_controls(reason)
                )
            }
            CallerEvent::Retired { id, reason } => {
                format!(
                    "caller {} retired: {}",
                    id.label(),
                    crate::render::escape_controls(reason)
                )
            }
            CallerEvent::ExecRetired { old, new } => {
                format!("caller {} exec-retired, now {}", old.label(), new.label())
            }
            CallerEvent::Reused { old, new } => {
                format!("caller {} reused, now {}", old.label(), new.label())
            }
            CallerEvent::AdmitFailed { pid, reason, .. } => {
                // The reason carries error text (paths, OS messages).
                format!(
                    "caller admission failed for pid {pid}: {}",
                    crate::render::escape_controls(reason)
                )
            }
        };
        lines.push(format!("p11scope: pass {}: {line}", report.pass));
    }
    // This pass's attach decisions (verbose-only like every other
    // per-pass line past the headline): which branch decided each
    // noted object or module, and on which digests. Empty passes
    // render nothing.
    let decisions = coordinator.attach_decisions();
    for note in &decisions.notes {
        lines.push(format!(
            "p11scope: pass {}: {}",
            report.pass,
            attach_note_text(note)
        ));
    }
    if decisions.dropped > 0 {
        lines.push(format!(
            "p11scope: pass {}: attach notes capped ({} dropped)",
            report.pass, decisions.dropped
        ));
    }
    lines
}

/// The terminal honesty line: gap, budget-refusal, and suppressed counts
/// from the SAME immutable [`Presentation`] the JSON document renders,
/// emitted after the terminal disclosures commit (post-pass newcomers,
/// short-lived processes, the pre-arm close). Per-pass lines are progress
/// — cumulative when their pass published — so churn between the last pass
/// and the stop gate can leave them below the final counts; this line can
/// never disagree with the document. `None` when there is nothing to
/// disclose, like the per-pass line.
pub(super) fn final_gap_line(presentation: &Presentation) -> Option<String> {
    let gaps = presentation.gaps.len();
    let suppressed = presentation.gaps_suppressed;
    if gaps == 0 && suppressed == 0 {
        return None;
    }
    let refusals = presentation
        .gaps
        .iter()
        .filter(|gap| gap.budget.is_some())
        .count();
    Some(format!(
        "p11scope: final: {} gap{} ({} budget refusal{}, {} suppressed)",
        gaps,
        if gaps == 1 { "" } else { "s" },
        refusals,
        if refusals == 1 { "" } else { "s" },
        suppressed,
    ))
}

pub(super) fn caller_json(
    caller: &crate::inventory_present::CallerView,
    metadata: &crate::caller_metadata::runtime::MetadataFrame,
) -> serde_json::Value {
    let record = caller;
    // Private native image values never render: the schema requires a new
    // allowlist row for non-null values, so both authority variants emit
    // null snapshot keys.
    let (task_cookie, exec_id) = match record.authority {
        ImageAuthority::NativeExact { .. } | ImageAuthority::ScanPinned => {
            (serde_json::Value::Null, serde_json::Value::Null)
        }
    };
    let exe = record.exe.as_ref().map(|exe| {
        serde_json::json!({
            "dev": exe.dev,
            "ino": exe.ino,
            "mtime_secs": exe.mtime_secs,
            "mtime_nanos": exe.mtime_nanos,
            "path": exe.path,
        })
    });
    let launched_by: Vec<serde_json::Value> = collapse_launcher_chain(&record.launched_by)
        .iter()
        .map(|(ancestor, folded)| {
            let mut item = serde_json::json!({
                "pid": ancestor.pid,
                "start_time": ancestor.start_time,
                "exe": ancestor.exe,
            });
            if let Some(label) = ancestor.label.as_deref() {
                item["label"] = serde_json::Value::from(label);
            }
            if let Some(reason) = ancestor.exe_gap {
                item["exe_gap"] = serde_json::Value::from(reason);
            }
            if *folded > 0 {
                item["folded"] = serde_json::Value::from(*folded);
            }
            item
        })
        .collect();
    let launched_by_gap = record.launcher_gap.as_ref().map(|gap| {
        serde_json::json!({
            "subject": gap.subject,
            "reason": gap.reason,
        })
    });
    let mut value = serde_json::json!({
        "id": record.id.label(),
        "pid": record.pid,
        "start_time": record.start_time,
        "start_time_unit": "clock_ticks_since_boot",
        "incarnation": record.incarnation,
        "launched_by": launched_by,
        "launched_by_gap": launched_by_gap,
        "launched_by_origin": record.launched_by_origin.label(),
        "launched_by_unit": record.launched_by_unit,
        "image": {
            "authority": record.authority.label(),
            "task_cookie": task_cookie,
            "exec_id": exec_id,
            "exe": exe,
            "exec_observed": record.exec_observed,
        },
        "lifecycle": record.lifecycle.label(),
        "lifecycle_reason": record.lifecycle_reason,
        "first_seen_ns": record.first_seen_ns,
        "last_seen_ns": record.last_seen_ns,
        "retired": record.retired,
    });
    if let Some(metadata) = metadata.metadata(record.id) {
        value["metadata"] = serde_json::to_value(metadata).expect("finite metadata");
    }
    if let Some(hint) = record.app_hint.as_ref() {
        value["app_hint"] = serde_json::json!({
            "value": hint.value,
            "source": hint.source.label(),
        });
    }
    value
}

/// One `--prearm-module` input's report row (additive within v1):
/// the operator spelling, the pinned file's identity, whether any
/// scope member maps it, and the 6.13 interval keys merged from this
/// lane's own attach stamps. The watch value reuses the frozen
/// `PrearmWatch` shape (`since_ns` always present, `until_ns` /
/// `ended_by` / `changed` omitted when unset); `sha256` and
/// `attached_at_ns` render null when unknown; `unobserved_windows` is
/// absent when undisclosed (never-mapped pre-arm, unattached modules)
/// — an explicitly empty list would read as exact, which no producer
/// in this packet claims.
pub(super) fn prearm_json(
    row: &crate::discovery::engine::inventory_coordinator::PrearmReportRow,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "path": row.path,
        "identity": {
            "device": {"major": row.dev.0, "minor": row.dev.1},
            "inode": row.ino,
            "sha256": row.sha256,
        },
        "mapped": row.mapped,
        "watch": row.watch.as_ref().map(|watch| {
            serde_json::to_value(watch).expect("a pre-arm watch interval serializes")
        }),
        "attached_at_ns": row.attached_at_ns,
    });
    if let Some(windows) = row.unobserved_windows.as_ref() {
        value["unobserved_windows"] =
            serde_json::to_value(windows).expect("unobserved windows serialize");
    }
    value
}

pub(super) fn module_json(module: &crate::inventory_present::ModuleView) -> serde_json::Value {
    let record = module;
    let sha256 = record
        .sha256
        .clone()
        .map(serde_json::Value::from)
        .unwrap_or(serde_json::Value::Null);
    let mut value = serde_json::json!({
        "id": record.id.label(),
        "paths": record.paths.iter().collect::<Vec<_>>(),
        "identity": {
            "device": {"major": record.device_major, "minor": record.device_minor},
            "inode": record.inode,
            "sha256": sha256,
            "build_id": record.build_id,
            "source": record.identity_source,
        },
        "admission": {
            "state": record.admission.label(),
            "class": record.admission_class,
            "endpoints": record.admission_endpoints,
            "reasons": record.admission_reasons,
            "note": if record.admission_class.as_deref() == Some("operator") {
                crate::inspect_system::COUNT_MANIFEST_NOTE
            } else {
                crate::inspect_system::SCAN_ONLY_NOTE
            },
            // Additive (v1): admission-state changes after the first
            // verdict, in order; `[]` while the first verdict stands.
            "history": record.admission_history.iter().map(|change| serde_json::json!({
                "from": change.from.label(),
                "to": change.to.label(),
                "at_ns": change.at_ns,
            })).collect::<Vec<_>>(),
        },
        "lifecycle": record.lifecycle.label(),
        "unloaded_observed": record.unloaded_observed,
        "unbound_use": record.unbound_use.as_ref().map(|unbound| {
            let pids = unbound.pids_sorted();
            serde_json::json!({
                "first_ns": unbound.first_ns,
                "rows": unbound.rows,
                "reasons": unbound.reasons,
                "entries": unbound.entries,
                "images": unbound.images(),
                "images_saturated": unbound.images_saturated,
                "pids": pids.iter().map(|pid| serde_json::json!({
                    "pid_host": pid.pid_host,
                    "first_call_ns": pid.first_call_ns,
                })).collect::<Vec<_>>(),
                "pids_dropped": unbound.pids_dropped,
                "executables": pids.iter().map(|pid| {
                    // The EXEC-joined kernel word, published decoded like
                    // `modules[].identity.device` — never the raw word and
                    // never the stat-domain `callers[].image.exe.dev`.
                    let device =
                        p11scope_manifest::maps::Device::from_kdev(pid.exe.dev);
                    serde_json::json!({
                        "exe": pid.exe.path,
                        "dev": {"major": device.major, "minor": device.minor},
                        "ino": pid.exe.ino,
                        "resolution": pid.exe.resolution.json_label(),
                        "identity_ambiguous": pid.exe.identity_ambiguous(),
                        "identity_candidates": pid.exe.identity_candidates,
                        "pid_host": pid.pid_host,
                        "first_call_ns": pid.first_call_ns,
                        "calls_at_least": pid.calls_at_least,
                    })
                }).collect::<Vec<_>>(),
            })
        }),
        // Additive (v1): observed `C_Initialize` returns since the
        // semantic lane sealed, with the judged verdict.
        "initialize": {
            "calls": record.init.calls,
            "ok": record.init.ok,
            "already_initialized": record.init.already_initialized,
            "last_error_rv": record.init.last_error_rv.as_ref().map(|error| serde_json::json!({
                "rv": error.rv,
                "rv_hex": error.rv_hex,
                "name": error.name,
            })),
            "status": record.init.status,
            "detail": record.init.detail,
        },
        // Additive (v1, v0.8.0): this module's folded departed
        // callers (their edges and instances left the snapshot).
        // `null` until the first fold.
        "departed_use": record.departed_use.as_ref().map(departed_use_json),
    });
    // Additive (v1, Task 7 section version 8): completed `C_GetInfo`
    // facts for this module. Absent without a completed call.
    if let Some(info) = &record.provider_info {
        value["provider_info"] = crate::inventory_provider_info::provider_info_json(info);
    }
    value
}

/// One module's departed aggregate: per-module truth (one caller's
/// edges at several modules fold into each, so caller counts may
/// name one caller twice; budgets count each caller once). Counts
/// sum, distributions count per variant, mechanism rows keep the
/// edge-row shape with unioned provenance, operations keep the edge
/// keys with the settlement accounted, identities name the folded
/// callers up to the shared bounds.
pub(super) fn departed_use_json(
    departed: &crate::discovery::caller_registry::DepartedUse,
) -> serde_json::Value {
    let mechanisms = if departed.mechs.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(
            departed
                .mechs
                .iter()
                .map(|(id, row)| {
                    serde_json::json!({
                        "mechanism": id,
                        "mechanism_hex": format!("0x{id:x}"),
                        "name": crate::mechanism_names::mechanism_name(*id),
                        "operations": row.ops.iter().copied().collect::<Vec<_>>(),
                        "calls": row.calls,
                        "errors": row.errors,
                        "last_seen_ns": row.last_seen_ns,
                        "evidence": {
                            "functions": row.functions.iter().cloned().collect::<Vec<_>>(),
                            "returns": row.returns.iter().map(|rv| serde_json::json!({
                                "rv": rv,
                                "rv_hex": format!("0x{rv:x}"),
                                "name": crate::semantics_edge::rv_name(*rv),
                            })).collect::<Vec<_>>(),
                            "truncated": row.truncated,
                        },
                    })
                })
                .collect(),
        )
    };
    let operations = if departed.has_claims {
        let ops = &departed.operations;
        serde_json::json!({
            "calls": ops.calls,
            "started": ops.started,
            "completed": ops.completed,
            "cancelled": ops.cancelled,
            "failed": ops.failed,
            "unknown": ops.unknown,
            "orphans": ops.orphans,
            "dropped": ops.dropped,
            "last_seen_ns": ops.last_seen_ns,
            "active": [],
            "evidence": {
                "state_reconciliations": ops.evidence.state_reconciliations,
                "session_cancel_ambiguities": ops.evidence.session_cancel_ambiguities,
                "session_cancel_unknown_flags": ops.evidence.session_cancel_unknown_flags,
                "operation_state_imports": ops.evidence.operation_state_imports,
                "auth_state_ambiguities": ops.evidence.auth_state_ambiguities,
                "semantic_capture_failures": ops.evidence.semantic_capture_failures,
                "async_duplicates": ops.evidence.async_duplicates,
                "async_evictions": ops.evidence.async_evictions,
                "unmatched_closes": ops.evidence.unmatched_closes,
            },
            "settled_machines": ops.settled_machines,
            "settled_pending": ops.settled_pending,
            "settled_detached": ops.settled_detached,
            "settled_open": ops.settled_open,
            "settled_active": ops.settled_active.iter().map(|((category, state), count)| {
                serde_json::json!({
                    "category": category,
                    "state": state,
                    "count": count,
                })
            }).collect::<Vec<_>>(),
            "settled_active_overflow": ops.settled_active_overflow,
        })
    } else {
        serde_json::Value::Null
    };
    serde_json::json!({
        "first_ns": departed.first_ns,
        "callers": departed.callers,
        "edges": departed.edges,
        "entries": {
            "count": departed.entries,
            "saturated": departed.entries_saturated,
            "first_min_ns": departed.entries_first_min_ns,
            "last_max_ns": departed.entries_last_max_ns,
            "in_flight": departed.entries_in_flight,
            "logical": departed.logical_entries,
            "forwarding": departed.forwarding_entries,
            "observation": departed.entry_observation.iter().map(|(label, count)| (label.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "coverage": {
                "counted": departed.coverage_counted,
                "witnessed": departed.coverage_witnessed,
                "watched_no_use": departed.coverage_watched_no_use,
                "lossy": departed.coverage_lossy,
                "pid_exit": departed.coverage_pid_exit,
                "unknown": departed.coverage_unknown.iter().map(|(code, count)| (code.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
                "since_min_ns": departed.coverage_since_min_ns,
                "until_max_ns": departed.coverage_until_max_ns,
                "first_min_ns": departed.coverage_first_min_ns,
            },
        },
        "mapping": {
            "state": {
                "mapped": departed.mapping_mapped,
                "ended": departed.mapping_ended,
                "uncertain": departed.mapping_uncertain,
            },
            "evidence": {
                "deep_scan": departed.mapping_deep_scan,
                "maps_match": departed.mapping_maps_match,
            },
            "interruptions": departed.mapping_interruptions,
            "first_min_ns": departed.mapping_first_min_ns,
            "last_max_ns": departed.mapping_last_max_ns,
            "reasons": departed.mapping_reasons.iter().map(|(reason, count)| (reason.clone(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "reasons_overflow": departed.mapping_reasons_overflow,
        },
        "semantics": {
            "labels": departed.semantic_labels.iter().map(|(label, count)| (label.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
        },
        "mechanisms": mechanisms,
        "mechanisms_overflow": {
            "mechs": departed.mechs_overflow,
            "calls": departed.mechs_overflow_calls,
            "errors": departed.mechs_overflow_errors,
        },
        "operations": operations,
        "instances": {
            "folded": departed.instances_folded,
            "observed": departed.instances_observed,
            "uncertain": departed.instances_uncertain,
            "retired": departed.instances_retired,
            "settled_live": departed.instances_settled_live,
            "reasons": departed.instance_reasons.iter().map(|(reason, count)| (reason.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "null_reasons": departed.instance_null_reasons,
            "first_min_ns": departed.instance_first_min_ns,
            "last_max_ns": departed.instance_last_max_ns,
            "api_returns": departed.instance_api_returns,
            "api_returns_saturated_rows": departed.instance_api_returns_saturated_rows,
            "historical_only_returns": departed.instance_historical_only_returns,
            "lossy_rows": departed.instance_lossy_rows,
            "loss_reasons": departed.instance_loss_reasons.iter().map(|(reason, count)| (reason.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
        },
        "identities": departed.identities.values().map(|identity| {
            let exe = identity.exe.as_ref().map(|exe| {
                serde_json::json!({
                    "dev": exe.dev,
                    "ino": exe.ino,
                    "mtime_secs": exe.mtime_secs,
                    "mtime_nanos": exe.mtime_nanos,
                    "path": exe.path,
                })
            });
            serde_json::json!({
                "caller": identity.caller.label(),
                "pid": identity.pid,
                "start_time": identity.start_time,
                "incarnation": identity.incarnation,
                "exe": exe,
                "authority": identity.authority.label(),
                "lifecycle": identity.lifecycle.label(),
                "lifecycle_reason": identity.lifecycle_reason,
                "first_seen_ns": identity.first_seen_ns,
                "last_seen_ns": identity.last_seen_ns,
                "exec_observed": identity.exec_observed,
                "metadata_status": identity.metadata_status.map(|status| status.label()),
            })
        }).collect::<Vec<_>>(),
        "identities_saturated": departed.identities_saturated,
        "identities_dropped": departed.identities_dropped,
        "folded_instances": departed.folded_instances.iter().map(|(instance, caller)| {
            serde_json::json!({
                "id": instance.label(),
                "caller": caller.label(),
            })
        }).collect::<Vec<_>>(),
        "folded_instances_saturated": departed.folded_instances_saturated,
        "folded_instances_dropped": departed.folded_instances_dropped,
    })
}

pub(crate) fn edge_json(edge: &crate::inventory_present::EdgeView) -> serde_json::Value {
    serde_json::json!({
        "caller": edge.caller.label(),
        "module": edge.module.label(),
        "mapping": {
            "state": edge.mapping.label(),
            "evidence": edge.mapping_evidence.label(),
            "reason": edge.mapping_reason,
            "first_seen_ns": edge.mapping_first_seen_ns,
            "last_seen_ns": edge.mapping_last_seen_ns,
            "interruptions": edge.mapping_interruptions,
        },
        "entries": {
            "count": edge.entry_count,
            "saturated": edge.entry_saturated,
            "cap": crate::discovery::caller_registry::MAX_EDGE_ENTRY_COUNT,
            "first_seen_ns": edge.entry_first_seen_ns,
            "last_seen_ns": edge.entry_last_seen_ns,
            "in_flight": edge.entry_in_flight,
            "observation": edge.entry_observation,
            "coverage": coverage_json(&edge.coverage),
        },
        // S1: the summary label (`observed`, or the `unknown` reason),
        // plus — only when the edge holds claims — the mechanism rows
        // and operation aggregates. Unknown edges keep the exact U0
        // label with null details, never an invented state.
        "semantics": edge.semantics.label,
        "mechanisms": mechanisms_json(&edge.semantics.mechanisms),
        "operations": operations_json(edge.semantics.operations.as_ref()),
    })
}

pub(crate) fn instance_json(
    instance: &crate::inventory_present::InstanceView,
) -> serde_json::Value {
    serde_json::json!({
        "id": instance.id.label(), "caller": instance.caller.label(),
        "module": instance.module.label(), "state": instance.state.label(),
        "reason": instance.reason, "first_seen_ns": instance.first_seen_ns,
        "last_seen_ns": instance.last_seen_ns,
    })
}

pub(crate) fn instance_semantic_json(
    edge: &crate::inventory_present::InstanceSemanticView,
) -> serde_json::Value {
    serde_json::json!({
        "caller": edge.caller.label(), "module": edge.module.label(),
        "instance": edge.instance.label(),
        "entries": { "unit": "api_entries", "count": null, "observation": "unavailable" },
        "api_returns": { "unit": "api_returns", "count": edge.api_returns,
            "saturated": edge.saturated, "historical_only_returns": edge.historical_only_returns },
        "semantics": edge.semantics.label,
        "mechanisms": mechanisms_json(&edge.semantics.mechanisms),
        "operations": operations_json(edge.semantics.operations.as_ref()),
        "coverage": { "lossy": edge.lossy, "reasons": edge.reasons },
    })
}

/// Additive (v1) per-edge usage coverage: the state, its instants
/// (`since_ns` for counted and watched, `until_ns` for a watch that
/// ended — the last proven-clean instant — and `first_ns` for
/// witnessed), the lossy flag (counted only; `null` otherwise), and —
/// for unknown — the reason code plus its detail. Every key is always
/// present (`null` when it does not apply), so consumers see one shape.
pub(super) fn coverage_json(coverage: &UseCoverage) -> serde_json::Value {
    let (since_ns, until_ns, first_ns, lossy, reason, detail) = match coverage {
        UseCoverage::Counted {
            since_ns,
            lossy,
            pid_exit,
        } => (
            Some(*since_ns),
            None,
            None,
            Some(*lossy),
            None,
            pid_exit.then_some("the PID target exited"),
        ),
        UseCoverage::Witnessed { first_ns } => (None, None, Some(*first_ns), None, None, None),
        UseCoverage::WatchedNoUse { since_ns, until_ns } => {
            (Some(*since_ns), *until_ns, None, None, None, None)
        }
        UseCoverage::Unknown(reason) => {
            (None, None, None, None, Some(reason.code()), reason.detail())
        }
    };
    serde_json::json!({
        "state": coverage.state(),
        "since_ns": since_ns,
        "until_ns": until_ns,
        "first_ns": first_ns,
        "lossy": lossy,
        "reason": reason,
        "detail": detail,
    })
}

/// S1 mechanism rows: verbatim ids (+ hex), registered names (null
/// for vendor/unregistered ids), operation categories, counts,
/// recency, and provenance. `null` when no mechanism was attributed
/// (unknown edges, or operation-only evidence) — never `[]`-as-fact.
pub(super) fn mechanisms_json(
    mechanisms: &[crate::inventory_present::MechanismView],
) -> serde_json::Value {
    if mechanisms.is_empty() {
        return serde_json::Value::Null;
    }
    serde_json::Value::Array(
        mechanisms
            .iter()
            .map(|mech| {
                serde_json::json!({
                    "mechanism": mech.id,
                    "mechanism_hex": format!("0x{:x}", mech.id),
                    "name": mech.name,
                    "operations": mech.operations,
                    "calls": mech.calls,
                    "errors": mech.errors,
                    "last_seen_ns": mech.last_seen_ns,
                    "evidence": {
                        "functions": mech.functions,
                        "returns": mech.returns.iter().map(|rv| serde_json::json!({
                            "rv": rv,
                            "rv_hex": format!("0x{rv:x}"),
                            "name": crate::semantics_edge::rv_name(*rv),
                        })).collect::<Vec<_>>(),
                        "truncated": mech.truncated,
                    },
                })
            })
            .collect(),
    )
}

/// S1 operation aggregates: separate API-call and operation counts,
/// explicit end states, unknown-origin orphans, bound refusals, and
/// the live machines. `null` exactly when the edge holds no claims.
pub(super) fn operations_json(
    operations: Option<&crate::inventory_present::OperationsView>,
) -> serde_json::Value {
    let Some(operations) = operations else {
        return serde_json::Value::Null;
    };
    serde_json::json!({
        "calls": operations.calls,
        "started": operations.started,
        "completed": operations.completed,
        "cancelled": operations.cancelled,
        "failed": operations.failed,
        "unknown": operations.unknown,
        "orphans": operations.orphans,
        "dropped": operations.dropped,
        "last_seen_ns": operations.last_seen_ns,
        "active": operations.active.iter().map(|op| serde_json::json!({
            "category": op.category,
            "state": op.state,
            "count": op.count,
        })).collect::<Vec<_>>(),
        "evidence": {
            "state_reconciliations": operations.evidence.state_reconciliations,
            "session_cancel_ambiguities": operations.evidence.session_cancel_ambiguities,
            "session_cancel_unknown_flags": operations.evidence.session_cancel_unknown_flags,
            "operation_state_imports": operations.evidence.operation_state_imports,
            "auth_state_ambiguities": operations.evidence.auth_state_ambiguities,
            "semantic_capture_failures": operations.evidence.semantic_capture_failures,
            "async_duplicates": operations.evidence.async_duplicates,
            "async_evictions": operations.evidence.async_evictions,
            "unmatched_closes": operations.evidence.unmatched_closes,
        },
    })
}

/// Stages the scope-level `pid namespace` gap when `/proc` PIDs are not
/// the kernel's (nested observer or foreign `/proc`); it publishes with the
/// first pass, so the snapshot and the event stream carry it alike.
pub(super) fn stage_numbering_gap<S: ProcessSource>(
    coordinator: &mut InventoryCoordinator<S>,
    numbering: &crate::pidns::PidNumbering,
) {
    if let Some((subject, reason)) = crate::pidns::numbering_gap(numbering) {
        coordinator.note_scope_gap(subject.to_string(), reason);
    }
}

/// The JSON document from an already-captured presentation: the same
/// bytes `render_json` emits, callable wherever a snapshot is already
/// in hand (dashboard agreement checks, event emission).
pub(crate) fn render_json_from_presentation(presentation: &Presentation) -> serde_json::Value {
    debug_assert!(
        presentation.edges.iter().all(|edge| presentation
            .callers
            .iter()
            .any(|caller| caller.id == edge.caller)),
        "every rendered edge caller resolves in the presentation"
    );
    // A row's `caller` names a `callers[]` row or is null: a caller
    // folded out of the inventory (departed fold) keeps its pid and its
    // row, never a dangling caller id (v0.7.2 C1).
    let listed: std::collections::BTreeSet<_> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .collect();
    let listed_label = |caller: Option<crate::discovery::caller_registry::CallerId>| {
        caller
            .filter(|id| listed.contains(id))
            .map(|caller| caller.label())
    };
    let gaps: Vec<serde_json::Value> = presentation
        .gaps
        .iter()
        .map(|gap| {
            serde_json::json!({
                "caller": listed_label(gap.caller),
                "module": gap.module.map(|module| module.label()),
                "pid": gap.pid,
                "subject": gap.subject,
                "reason": gap.reason,
                "budget": gap.budget.map(|refusal| serde_json::json!({
                    "resource": refusal.resource,
                    "limit": refusal.limit,
                    "requested": refusal.requested,
                })).unwrap_or(serde_json::Value::Null),
                "repeats": gap.repeats,
            })
        })
        .collect();
    let mut document = serde_json::json!({
        "schema": DOC_ID,
        "caller_metadata": presentation.caller_metadata.summary.json(),
        "scope": presentation.scope_label,
        "clock": {
            "basis": crate::discovery::caller_registry::CLOCK_BASIS,
            "unit": crate::discovery::caller_registry::CLOCK_UNIT,
        },
        "observation": {
            "started_ns": presentation.started_ns,
            "ended_ns": presentation.ended_ns,
            "passes": presentation.passes,
            "usage_feed": presentation.usage_feed,
            "native_witnesses": native_witnesses_json(presentation),
            "semantic_capture": presentation.semantic_capture.json(),
        },
        "budgets": budgets_json(&presentation.budgets),
        "callers": presentation.callers.iter().map(|caller| caller_json(caller, &presentation.caller_metadata)).collect::<Vec<_>>(),
        "modules": presentation.modules.iter().map(module_json).collect::<Vec<_>>(),
        "prearm": presentation.prearm.iter().map(prearm_json).collect::<Vec<_>>(),
        "edges": presentation.edges.iter().map(edge_json).collect::<Vec<_>>(),
        "instances": presentation.instances.iter().map(instance_json).collect::<Vec<_>>(),
        "semantic_edges": presentation.semantic_edges.iter().map(instance_semantic_json).collect::<Vec<_>>(),
        "object_observations": crate::key_operation_projection::object_observations_json(&presentation.object_observations),
        "gaps": gaps,
        "gaps_suppressed": presentation.gaps_suppressed,
        // Additive (v1, DR-K8S-2): caller PIDs are this observer's /proc
        // numbering; the kernel's are the initial namespace's.
        "pid_namespace": crate::pidns::PidNamespaceEvidence::of(crate::pidns::numbering()),
    });
    // Additive (v1, Task 7 section version 8): the joined
    // provider/token/mechanism projection. Emitted exactly when Task 7
    // content is present.
    if let Some(observations) = &presentation.provider_observations
        && !observations.is_empty()
    {
        document["provider_observations"] =
            crate::inventory_provider_info::provider_observations_json(observations);
    }
    // Additive (v1, v0.7.2): typed non-loss rows (a recovered activation
    // delay, a scheduling demotion, an oversized fold kept unfolded).
    // They never count toward PARTIAL; `gaps` keeps every loss row.
    // Omitted when there are none.
    if !presentation.notes.is_empty() || presentation.notes_suppressed > 0 {
        document["notes"] = presentation
            .notes
            .iter()
            .map(|note| {
                serde_json::json!({
                    "kind": note.kind.label(),
                    "caller": listed_label(note.caller),
                    "module": note.module.map(|module| module.label()),
                    "pid": note.pid,
                    "subject": note.subject,
                    "reason": note.reason,
                    "repeats": note.repeats,
                })
            })
            .collect::<serde_json::Value>();
        document["notes_suppressed"] = presentation.notes_suppressed.into();
    }
    // Additive (v0.6.0): files skipped by `--exclude-module`, a declared
    // operator choice, never a loss. Omitted when empty.
    if !presentation.excluded_modules.is_empty() {
        document["excluded_modules"] =
            serde_json::to_value(&presentation.excluded_modules).unwrap_or_default();
    }
    if !presentation.unmatched_excludes.is_empty() {
        document["unmatched_excludes"] =
            serde_json::to_value(&presentation.unmatched_excludes).unwrap_or_default();
    }
    // Additive: `--forwarding-module` inputs that matched no mapped
    // file, in operator order. Omitted when empty.
    if !presentation.unmatched_forwarding.is_empty() {
        document["unmatched_forwarding"] =
            serde_json::to_value(&presentation.unmatched_forwarding).unwrap_or_default();
    }
    // Additive: `--module` inputs that matched no mapped file, in
    // operator order. Omitted when empty.
    if !presentation.unmatched_modules.is_empty() {
        document["unmatched_modules"] =
            serde_json::to_value(&presentation.unmatched_modules).unwrap_or_default();
    }
    // Additive: audit-subject telemetry (staging marks, audits and
    // refusals split by the first running re-arm). Omitted when the
    // run observed nothing. Counts only, never authority.
    if let Some(subjects) = &presentation.joint_audit_subjects {
        document["joint_audit_subjects"] = serde_json::json!({
            "marks": subjects.marks,
            "audits": subjects.audits,
            "refusals_before_first_rearm": subjects.refusals_before_first_rearm,
            "refusals_after_first_rearm": subjects.refusals_after_first_rearm,
        });
    }
    // Additive (B17 leg 2): the staged reload disclosure, absent without
    // a producer. One call site; the helper owns the shape.
    crate::inventory_present::reload_disclosure::insert_reload_disclosure_json(
        &mut document,
        presentation,
    );
    // Additive (v1): logical vs forwarding-layer entry totals. Provider
    // edges, plus the layer edges of callers with no entries at any
    // non-closure module or with a refused backend, are logical;
    // closure-array edges of provider-active callers without a refused
    // backend observe those same calls from the forwarding layer and are
    // never summed into logical.
    {
        let (logical, forwarding) = crate::inventory_present::layer_entry_totals(presentation);
        document["layer_totals"] = serde_json::json!({
            "logical_entries": logical,
            "forwarding_entries": forwarding,
        });
    }
    document
}

/// The native binder census (Task 6 C4): every witness row once, bound to a
/// caller incarnation or unbound with its reason, plus rows still waiting
/// for their lifecycle horizon and rows that failed validation. All zero in
/// the scan lane. The unbound ratio is `unbound / rows`.
pub(super) fn native_witnesses_json(
    presentation: &crate::inventory_present::Presentation,
) -> serde_json::Value {
    let census = &presentation.native_witnesses;
    let placement = presentation.witness_placement;
    serde_json::json!({
        "placement": {
            "edge": placement.edge,
            "module": placement.module,
            "ambiguous": placement.ambiguous,
            "unresolved": placement.unresolved,
        },
        "rows": census.rows,
        "bound": census.bound,
        "unbound": census.unbound_total(),
        "pending": census.pending,
        "integrity": census.integrity,
        "unbound_reasons": census
            .unbound
            .iter()
            .map(|(reason, count)| (reason.code().to_string(), serde_json::json!(count)))
            .collect::<serde_json::Map<_, _>>(),
        "unbound_images": presentation.unbound_images,
        "unbound_images_saturated": presentation.unbound_images_saturated,
        "identity_unavailable": presentation.identity_unavailable_refused,
        "identity_budget_exhausted": presentation.identity_budget_exhausted,
    })
}

/// Every budgeted resource with its own limit, occupancy source, and
/// loss counter. Semantic state renders its real occupancy: zero with
/// `withheld` status while the scan lane runs alone, held states with
/// `observed` status once the semantic feed materializes any.
pub(super) fn budgets_json(budgets: &crate::inventory_present::BudgetView) -> serde_json::Value {
    let resources = &budgets.instance_semantic_resources;
    let charges = resources.charges;
    let usage = resources.occupancy;
    serde_json::json!({
        "callers": {
            "limit": budgets.callers_limit,
            "occupied": budgets.callers_occupied,
            "refused": budgets.callers_refused,
            // Additive (v1, v0.8.0): proven-exited caller rows retired
            // after a presentation rendered them. Their counts are in
            // the aggregate, not silently lost; the rows no longer
            // appear in `callers[]`.
            "retired": budgets.callers_retired,
            // Additive (v1, v0.8.0): of those, rows that folded
            // attributed calls, counted once per caller. The
            // remainder exited without attributed calls.
            "retired_with_calls": budgets.callers_retired_with_calls,
            // Additive (v1, v0.8.0): late mapping notes refused for a
            // retired caller incarnation. Counted, never silently
            // merged into a fresh caller row.
            "late_refused": budgets.callers_late_refused,
        },
        "modules": {
            "limit": budgets.modules_limit,
            "occupied": budgets.modules_occupied,
            "refused": budgets.modules_refused,
        },
        "edges": {
            "limit": budgets.edges_limit,
            "occupied": budgets.edges_occupied,
            "refused": budgets.edges_refused,
            // Additive (v1, v0.8.0): edge rows folded into the
            // per-module departed aggregate with their entries.
            "folded": budgets.edges_folded,
            "folded_entries": budgets.edges_folded_entries,
        },
        "endpoints": {
            "limit": budgets.endpoints_limit,
            "occupied": budgets.endpoints_occupied,
            "refused": budgets.endpoints_refused,
        },
        // Additive (v1): the run's Inventory attach set — the
        // capture-lifetime endpoint budget its admission verdicts are
        // judged against, and the endpoints it holds.
        "inventory_endpoints": {
            "limit": budgets.inventory_endpoints_limit,
            "occupied": budgets.inventory_endpoints_occupied,
            "refused": budgets.inventory_endpoints_refused,
        },
        "inventory_attach_modules": {
            "limit": budgets.inventory_modules_limit,
            "occupied": budgets.inventory_modules_occupied,
            "refused": budgets.inventory_modules_refused,
        },
        "counters": {
            "cap": crate::discovery::caller_registry::MAX_EDGE_ENTRY_COUNT,
            "observed_edges": budgets.counters_observed,
            "saturated_edges": budgets.counters_saturated,
        },
        "semantic_state": {
            "limit": budgets.semantic_limit,
            "occupied": budgets.semantic_occupied,
            "status": crate::inventory_present::semantic_status(budgets),
            "unknown_edges": budgets.semantic_unknown_edges,
            "refused": budgets.semantic_refused,
        },
        "instances": {
            "limit": budgets.instances_limit, "occupied": budgets.instances_occupied,
            "refused": budgets.instances_refused,
            // Additive (v1, v0.8.0): instance rows folded into the
            // per-module departed aggregate.
            "folded": budgets.instances_folded,
        },
        "instance_semantic_state": {
            "limit": budgets.semantic_limit.min(budgets.instances_limit),
            "occupied": budgets.instance_semantic_occupied,
            "unknown_edges": budgets.instance_semantic_unknown_edges,
            "refused": budgets.instance_semantic_refused,
            "shared_limit": budgets.semantic_limit,
            "shared_occupied": budgets.semantic_occupied + budgets.instance_semantic_occupied,
        },
        "instance_negative_state": {
            "limit": budgets.instance_negative_limit, "occupied": budgets.instance_negative_occupied,
            "refused": budgets.instance_negative_refused, "exhausted": budgets.instance_negative_exhausted,
        },
        "instance_semantic_resources": {
            "limit_bytes": charges.limit_bytes,
            "charged_bytes": charges.charged_bytes,
            "peak_charged_bytes": charges.peak_charged_bytes,
            "refused": charges.refused,
            "occupancy": {
                "open_bindings": usage.open_bindings,
                "active_machines": usage.active_machines,
                "pending_calls": usage.pending_calls,
                "detached_calls": usage.detached_calls,
                "mechanisms": usage.mechanisms,
                "operation_categories": usage.operation_categories,
                "provenance_functions": usage.provenance_functions,
                "provenance_function_bytes": usage.provenance_function_bytes,
                "provenance_function_capacity_bytes": usage.provenance_function_capacity_bytes,
                "provenance_returns": usage.provenance_returns,
                "async_function_bytes": usage.async_function_bytes,
                "async_function_capacity_bytes": usage.async_function_capacity_bytes,
                "origin_vectors": usage.origin_vectors,
                "origin_elements": usage.origin_elements,
                "origin_capacity_elements": usage.origin_capacity_elements,
            },
        },
        "retained_history": {
            "limit": budgets.retained_limit,
            "retained": budgets.retained,
            "suppressed": budgets.retained_suppressed,
        },
        // Additive (v1, R-C51-5): the native lane's pre-admission stash;
        // absent in the scan lane.
        "native_preadmission": budgets.preadmission.map(|stash| serde_json::json!({
            "limit": stash.limit,
            "occupied": stash.held,
            "refused": stash.refused,
            "pruned": stash.pruned,
        })),
        // Additive (v1, v0.8.0): departed native retention accounting.
        // `pair_dropped_*` is the exact aggregate of pruned dropped-pair
        // rows (bases folded per key class, never forgotten silently);
        // `pair_prune_overflow` counts the rows folded past the exact
        // per-pair tombstone bound or past its keep window, which the
        // class aggregate still holds exactly once. A revival past a
        // remembered fold files a disclosed gap and rebases past the
        // current absolute instead of re-crediting; `pair_fold_memory_overflow`
        // counts remembered folds dropped past their own bound (a
        // revival past one of those re-credits, disclosed by this
        // count). `exec_prune_overflow` counts pruned EXEC stashes
        // discarded past their bound (the domain latches
        // `exec_record_lost`). Every overflow row is counted once, when
        // it leaves the map.
        "native_departed": {
            "pair_dropped_rows": budgets.native_pair_dropped_rows,
            "pair_dropped_base": budgets.native_pair_dropped_base,
            "pair_prune_overflow": budgets.native_pair_prune_overflow,
            "pair_fold_memory_overflow": budgets.native_pair_fold_memory_overflow,
            "exec_prune_overflow": budgets.native_exec_prune_overflow,
        },
        // Additive (v1, v0.8.0): run-wide departed-fold overflow
        // totals (the per-module rows carry the detail): mechanism
        // rows past the row bounds and identities past the sets.
        "departed_use": {
            "mech_overflow": budgets.departed_mech_overflow,
            "identities_dropped": budgets.departed_identities_dropped,
        },
    })
}
