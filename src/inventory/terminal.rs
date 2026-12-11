//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_with_terminal_budget(
    scope: impl Into<InventorySelection>,
    modules: &[PathBuf],
    excludes: &[PathBuf],
    manifests: &[PathBuf],
    prearm_modules: &[PathBuf],
    forwarding_modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    endpoint_budget: InventoryBudget,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    identity: Option<crate::cli::IdentityBackendSelection>,
    caller_metadata: bool,
    stop: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    stdout_tty: bool,
    stdout: &mut dyn FinalStdout,
    terminal: &DashboardIo,
    request: DiagnosticRequest<'_>,
    operator_stop_source: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    host: &dyn Fn() -> crate::attach::MultiHostVerdict,
    #[cfg(test)] event_fault: Option<crate::inventory_events::EventFault>,
    #[cfg(test)] identity_checks: Option<Box<dyn crate::inspect_system::IdentityChecks>>,
    // `--key-operations`: the semantic lane attempts a linked journal
    // start when set (scan pairings and omitted builds already refused
    // at the run entry); the run stays ordinary otherwise.
    key_operations: bool,
    // `--key-sizes`: length capture and size inference ride the linked
    // journal start when set (spec §10.5; refused without
    // `--key-operations` at the run entry). Recorded on the
    // coordinator; the lane reads it there.
    key_sizes: bool,
    // `--provider-info`: info capture for this run (spec §17.7;
    // refused under scan and P0 at the run entry). Recorded on the
    // coordinator; absorb reads it there.
    provider_info: bool,
    // Test-only identity state: when present, output reads this shared
    // handle instead of a freshly created one, so twins can hold its lock
    // (modelling a worker wedged in session creation) while output runs.
    #[cfg(test)] identity_shared_override: Option<crate::inspect_system::IdentityShared>,
) -> Result<i32> {
    let (engine_scope, numbering) = scope.into().resolve()?;
    let scope = InventoryRunScope::from(&engine_scope);
    // DR-K8S-1: the kernel-side PID filter numbers tasks in the initial PID
    // namespace; a mismatched observer's --pid would match nothing, so it
    // is refused by name before anything is opened or scanned.
    match scope {
        InventoryRunScope::Pid(pid) => {
            crate::pidns::require_numbering_agrees(&numbering, &format!("inventory --pid {pid}"))?;
        }
        InventoryRunScope::System => {
            if let Some(warning) = crate::pidns::nested_warning(&numbering) {
                inventory_diagnostic(&warning);
            }
            // Resolve the proof-stat and shard diagnostic knobs now: their
            // one stderr note each then lands before a dashboard can take the terminal,
            // never over a frame from a later pass's collection.
            let _ = crate::discovery::proof_stats::proof_stat_threads();
            let _ = crate::discovery::sweep_shards::shard_threads();
        }
        InventoryRunScope::Cgroup => crate::pidns::require_inventory_cgroup_numbering(&numbering)?,
    }
    if request.path.is_some() && capture == CaptureMode::Scan {
        anyhow::bail!("--diagnostics requires native capture or auto fallback");
    }
    if !manifests.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--manifest requires --capture auto or native");
    }
    if !prearm_modules.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--prearm-module requires --capture auto or native");
    }
    // The parser refuses these combinations; the runner repeats the
    // refusal for programmatic callers, before any pin, sink, probe
    // or scan. `--event-log -` owns stdout for the event stream, so
    // the JSON document and the dashboard (which need stdout) and
    // the file-only rotation options are refused beside it; the
    // human text summary instead moves to stderr at the end.
    let event_stdout = event_log == Some(Path::new("-"));
    if event_stdout && json {
        anyhow::bail!(
            "--event-log - owns stdout, so it cannot be combined with --json \
             (the JSON document goes to stdout)"
        );
    }
    if event_stdout && dashboard {
        anyhow::bail!(
            "--event-log - owns stdout, so it cannot be combined with --dashboard \
             (the dashboard needs the terminal)"
        );
    }
    if event_stdout && (event_rotate_bytes.is_some() || event_max_files.is_some()) {
        anyhow::bail!(
            "--event-rotate-bytes/--event-max-files cannot be combined with --event-log - \
             (stdout is not rotated)"
        );
    }
    // A cadence without a stream has nowhere to go: refused, never
    // silently ignored (the parser refuses it too; this covers
    // programmatic callers).
    if event_log.is_none() && event_interval.is_some() {
        anyhow::bail!("--event-interval requires --event-log <f.jsonl|->");
    }
    // Stdout aliases nothing on disk: the `-` stream skips the
    // report/rotation alias checks below.
    let event_log_file = event_log.filter(|_| !event_stdout);
    // F5: pin `--prearm-module` inputs before any sink, probe or scan; one
    // bad path gaps (PARTIAL) while good pins continue (never-stop).
    let prearm_pinning = if prearm_modules.is_empty() {
        None
    } else {
        Some(pin_inventory_prearm(prearm_modules, scope)?)
    };
    validate_primary_destinations(out, event_log_file)?;
    if capture != CaptureMode::Scan
        && let Err(refusal) = host()
    {
        // An auto PID capture without root falls back to the scan lane
        // (never-stop) instead of failing here: the native opening
        // below records the named fallback gap. An auto capture on a
        // host without live support (old kernels) falls back on every
        // scope the same way. Other scopes, modes and causes keep the
        // fatal host refusal before any sink exists.
        let pid_auto_fallback =
            capture == CaptureMode::Auto && matches!(scope, InventoryRunScope::Pid(_));
        let old_kernel_fallback = capture == CaptureMode::Auto && refusal.scan_fallback_eligible();
        if !(pid_auto_fallback || old_kernel_fallback) {
            return Err(refusal.into());
        }
    }
    // D3d: forced-kernel preflight before any sink exists. A refused
    // kernel is a named nonzero error, never a successful empty
    // capture; no `-o`, event, or diagnostics file is created.
    let identity_shared: Option<crate::inspect_system::IdentityShared> = match (scope, identity) {
        (InventoryRunScope::System, Some(selection)) => {
            #[cfg(test)]
            let checks: Box<dyn crate::inspect_system::IdentityChecks> = identity_checks
                .unwrap_or_else(|| Box::new(crate::inspect_system::LiveIdentityChecks));
            #[cfg(not(test))]
            let checks: Box<dyn crate::inspect_system::IdentityChecks> =
                Box::new(crate::inspect_system::LiveIdentityChecks);
            if selection == crate::cli::IdentityBackendSelection::Kernel {
                // The preflight session becomes the capture-owned session:
                // the eligibility probe ran once, before sinks existed.
                match crate::inspect_system::preflight_forced_kernel(checks.as_ref()) {
                    Ok(session) => Some(std::sync::Arc::new(std::sync::Mutex::new(
                        crate::inspect_system::IdentityRunShared::new_with_session(
                            selection, checks, session,
                        ),
                    ))),
                    Err(reason) => {
                        anyhow::bail!("{}", crate::inspect_system::forced_kernel_refusal(reason));
                    }
                }
            } else {
                Some(std::sync::Arc::new(std::sync::Mutex::new(
                    crate::inspect_system::IdentityRunShared::new(selection, checks),
                )))
            }
        }
        _ => None,
    };
    #[cfg(test)]
    let identity_shared = identity_shared_override.or(identity_shared);
    // Sol-full F2: the report commits over its destination after the
    // event stream finishes; colliding primaries would silently destroy the
    // finished stream (or a retained rotation). Refuse them before the
    // diagnostics setup and before either sink opens (the event open
    // truncates).
    let mut diagnostics = request
        .path
        .map(|path| DiagnosticsState::prepare(path, out, event_log_file))
        .transpose()?;
    // Fail fast before scanning: an unwritable `-o` or event stream
    // must not cost a pass.
    let sink = match out {
        Some(path) => Some(
            AtomicFile::create(path)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .with_context(|| format!("opening inventory report {}", path.display()))?,
        ),
        None => None,
    };
    let writer = match event_log {
        Some(_) if event_stdout => Some(
            crate::inventory_events::EventWriter::create_stdout()
                .map_err(|error| anyhow::anyhow!("{error}"))?,
        ),
        Some(path) => Some(
            crate::inventory_events::EventWriter::create(
                path,
                event_rotate_bytes.unwrap_or(crate::inventory_events::DEFAULT_ROTATE_BYTES),
                event_max_files.unwrap_or(crate::inventory_events::DEFAULT_MAX_FILES),
            )
            .map_err(|error| anyhow::anyhow!("{error}"))
            .with_context(|| format!("opening inventory event stream {}", path.display()))?,
        ),
        None => None,
    };
    if event_stdout {
        inventory_diagnostic(
            "p11scope: --event-log - owns stdout; the text summary goes to stderr",
        );
    }
    // The slow live startup (probe loads, then the scan loop) follows:
    // one stderr line first so the run never looks hung. After the
    // fast usage/host refusals and sink setup above. Scan-only runs
    // load no probes and stay silent here.
    if capture != CaptureMode::Scan {
        inventory_diagnostic(&crate::run::capture_starting_line());
    }
    let mut stream = EventLogState::new(writer);
    #[cfg(test)]
    if let Some(writer) = stream.writer.as_mut() {
        writer.fault = event_fault;
    }
    let (inventory_scope, scope_label) = match scope {
        InventoryRunScope::Pid(pid) => (Some(InventoryScope::Pid(pid)), format!("pid:{pid}")),
        InventoryRunScope::System => (Some(InventoryScope::System), "system".to_string()),
        InventoryRunScope::Cgroup => (None, "cgroup".to_string()),
    };
    let started_ns = now_ns();
    // The run owns its coordinator through the terminal-drain guard
    // (D6): every exit path, an error return included, runs the
    // caller-metadata join and the pidfd close drain before the
    // coordinator's own drop.
    let mut coordinator = TerminalDrains::new(
        InventoryCoordinator::new_with_budget(
            engine_scope.clone(),
            hooks.clone(),
            modules.to_vec(),
            excludes.to_vec(),
            OsProcessSource,
            registry_limits(max_gaps),
            endpoint_budget,
        )?,
        request.second_signal,
    );
    if caller_metadata {
        coordinator.enable_caller_metadata(started_ns)?;
    }
    coordinator.set_manifests(manifests.to_vec());
    coordinator.set_forwarding(forwarding_modules.to_vec());
    coordinator.set_key_sizes_requested(key_sizes);
    coordinator.set_key_operations_requested(key_operations);
    coordinator.set_provider_info_requested(provider_info);
    coordinator.set_info_capture(provider_info);
    // The departed-caller fold paces its planning strides against
    // the operator's live signal counter (when the run has one), so
    // a stop delivered mid-fold aborts within one stride. The
    // dashboard path moves this same coordinator, so one wiring
    // covers both loops.
    if let Some(source) = operator_stop_source.as_ref() {
        coordinator.set_stop_source(std::sync::Arc::clone(source));
    }
    // Packet 6.13 round-2 (F5): the startup pinning above is retained
    // for the run, its proved offsets lower into the run's attach set
    // before passes, and one interval row per input renders in `prearm[]`.
    if let Some(pinning) = prearm_pinning {
        coordinator.set_prearm_pinning(pinning);
        // Lower the proved offsets into the run's attach set before passes,
        // so the capture attaches them through the existing native lane.
        coordinator.absorb_prearm_plan(started_ns);
    }
    // F4 (review): a document with no `exact` flag still says, as a
    // scope-level gap, that /proc PIDs are not the kernel's here.
    stage_numbering_gap(&mut coordinator, &numbering);
    // The scan lane stages no usage coverage: every edge reads
    // `unknown (scan only)`. The native lane stages per-edge coverage
    // notes and witnesses; `auto` falls back to scan with a named gap.
    if let Some(diagnostics) = diagnostics.as_mut() {
        diagnostics.enable(&mut coordinator, capture, scope, request.pid_filter);
    }
    // The startup drain below gates its extends on the same signal
    // counter; clone it before the cgroup driver moves the original.
    let drain_stop_source = operator_stop_source.clone();
    let cgroup = matches!(scope, InventoryRunScope::Cgroup)
        .then(|| CgroupDriverState::new(deadline_for_duration(duration), operator_stop_source))
        .transpose()?;
    // One --duration deadline for the startup drain and the classic
    // loop below: both gates read the same Instant. (The dashboard
    // path recomputes its own after its move; cgroup runs read the
    // same driver deadline there.)
    let deadline = cgroup
        .as_ref()
        .map_or_else(|| deadline_for_duration(duration), |state| state.deadline);
    let mut lane = match open_native_lane(
        capture,
        attach_backend,
        engine_scope.clone(),
        &mut coordinator,
    ) {
        Ok(lane) => lane,
        Err(error) => {
            // There is no native lane to retire, but available diagnostics
            // still describe the failed startup after primary report attempts.
            if diagnostics.is_some() {
                // No collection ran on this path, so the lock is free; the
                // snapshot still never blocks, like every output read.
                let identity_summary = identity_shared
                    .as_ref()
                    .and_then(|shared| coordinator.snapshot_identity_summary(shared));
                let outcome = finish_failed_startup(
                    &mut coordinator,
                    &scope_label,
                    started_ns,
                    sink,
                    &mut stream,
                    diagnostics,
                    json,
                    stdout,
                    &error,
                    request.second_signal,
                    outputs_attempted,
                    identity_summary.as_ref(),
                );
                outcome.notices(None, &mut inventory_diagnostic);
            }
            return Err(error);
        }
    };
    if capture == CaptureMode::Auto && lane.is_none() {
        coordinator.note_diagnostics_native_unavailable();
    }
    let native_available = lane.is_some();
    // The optional Detailed lane starts beside the native lane. No
    // manifests means no Session and no semantic gap at all; a refused
    // startup keeps broad Inventory running with an honest gap.
    let semantic = if manifests.is_empty() {
        None
    } else {
        draining_lifecycle::<crate::process::PidPin, _, _, _>(
            lane.as_mut(),
            drain_stop_source.as_deref(),
            deadline,
            || {
                start_semantic_lane(
                    &mut coordinator,
                    &engine_scope,
                    attach_backend,
                    key_operations,
                    false,
                    None,
                )
            },
        )
    };
    // Interactive dashboard takes over stdout's terminal; a pipe
    // degrades honestly to snapshots/JSON below (never ANSI).
    let mut degraded = dashboard.then(|| "needs a terminal on stdout".to_string());
    if dashboard && stdout_tty {
        match Display::open(terminal, &scope_label) {
            Ok(display) => {
                return run_dashboard(
                    DashboardRun {
                        scope,
                        engine_scope: engine_scope.clone(),
                        inventory_scope,
                        cgroup,
                        scope_label,
                        started_ns,
                        max_scan_pids,
                        duration,
                        json,
                        attach_backend,
                        event_interval,
                    },
                    coordinator,
                    lane,
                    display,
                    sink,
                    stream,
                    stop,
                    outputs_attempted,
                    stdout,
                    terminal,
                    diagnostics,
                    request.second_signal,
                    native_available,
                    semantic,
                    identity_shared,
                );
            }
            // A terminal the run cannot open privately (another user's
            // tty) or put in raw mode: the classic path, honestly.
            Err(error) => {
                degraded = Some(format!(
                    "cannot take over the terminal ({})",
                    crate::render::escape_controls(&format!("{error}"))
                ));
            }
        }
    }
    if let Some(why) = degraded {
        inventory_diagnostic(&format!(
            "p11scope: --dashboard {why}; degraded to {} (no ANSI emitted)",
            if json {
                "the JSON document"
            } else {
                "pager snapshots"
            }
        ));
    }
    let initial_error = start_event_log(&mut stream, &coordinator, &scope_label, started_ns);
    let initial_error = match (diagnostics.is_some(), initial_error) {
        (false, Some(error)) => return Err(error),
        (_, error) => error,
    };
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
    // The deferred scan seal consumes per-pass mint sources the
    // coordinator only retains when told an attempt will come.
    if manifests.is_empty() && key_operations && native_available {
        coordinator.note_scan_mint_requested();
    }
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope,
        scope,
        cgroup,
        max_scan_pids,
        guard: UnavailableImageGuard,
        deadline,
        attach_backend,
        display: None,
        semantic,
        seal_scope: engine_scope.clone(),
        scan_seal_pending: manifests.is_empty() && key_operations && native_available,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: Some(request.second_signal),
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: Some(stop),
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
    // Diagnostic-only settlement latency: one env read per run;
    // unset (or anything but exactly `1`) records nothing.
    if crate::discovery::caller_registry::diagnostic_settlement_latency_by_env() {
        driver.coordinator.set_diagnostic_settlement_latency(true);
    }
    let clock = LoopClock {
        deadline,
        stop,
        now: &Instant::now,
        #[cfg(not(test))]
        interval: POLL_INTERVAL,
        #[cfg(test)]
        interval: inventory_test_poll_interval(),
        tick: SERVICE_TICK,
        collection_tick: SERVICE_TICK,
    };
    let mut publish = |driver: &mut ClassicDriver<'_>, point: Publish<'_>| {
        let coordinator = &*driver.coordinator;
        match point {
            Publish::Pass { report, now_ns } => {
                // Every loop pass publishes exactly once through this
                // arm, so tests can stop after N publications and pin
                // an exact pass count without racing the deadline.
                #[cfg(test)]
                note_classic_pass_publication_for_test();
                let Some(presentation) = stream_view_guarded(
                    driver,
                    &mut stream_state,
                    &scope_label,
                    started_ns,
                    now_ns,
                ) else {
                    return Ok(());
                };
                // The summary head already carries the coverage
                // totals; the per-pass stderr detail is verbose-only.
                // Pass 0's headline stays at every verbosity: it is the
                // capture-readiness signal scripts match (`p11scope: pass 0:`).
                // The stage-timings line stays whenever its env opt-in set
                // it: the benches parse it without -v. The match pins the
                // pass number, so a hostile event reason cannot forge it.
                let verbose = crate::cli::text_is_verbose();
                let timings_prefix = format!("p11scope: pass {}: stage timings: ", report.pass);
                for (index, line) in progress_lines(coordinator, report).iter().enumerate() {
                    if verbose
                        || (report.pass == 0 && index == 0)
                        || line.starts_with(&timings_prefix)
                    {
                        inventory_diagnostic(line);
                    }
                }
                if let Some(error) = stream.attempt("pass publication", |writer| {
                    emit_pass_events(writer, &mut stream_state, report, &presentation, now_ns)
                }) {
                    let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(&error));
                }
                drop(presentation);
                let subset = driver.semantic.as_ref().map(|lane| lane.subset());
                retire_rendered_callers(
                    &mut *driver.coordinator,
                    subset,
                    &stream,
                    &mut stream_state,
                    now_ns,
                );
                // The pass freed its pin batch and transient view; hand
                // the peak back now that both are dead (see
                // `reclaim_pass_heap`).
                reclaim_pass_heap();
                // A0 periodic line: every loop pass publishes through
                // this arm, so the 60 s check lives here.
                driver.coordinator.maybe_emit_memory_line();
            }
            Publish::Retiring {
                attached,
                links,
                budget,
            } => retiring_stdout(stdout, || {
                inventory_diagnostic(&format!(
                    "p11scope: stopping: detaching the native probes of {attached} endpoints \
                     in {links} links (up to {} s)",
                    budget.as_secs()
                ))
            }),
            Publish::Stop { events, now_ns } => {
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
                }) {
                    let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(&error));
                }
            }
        }
        Ok(())
    };
    let running = run_classic_finalizing(&mut driver, lane, &clock, initial_error, &mut publish);
    let (stopped, capture_error, zero_pass) = driver.consume_outcome(running, &clock, &mut publish);
    // A0 end-of-run line: `-v` stderr only.
    driver.coordinator.emit_memory_end_line();
    // Terminal pre-arm close for the scan lane only (no `on_lane_stopped`):
    // the native lane already closed before its final commit. The scan
    // tail also discloses post-pass newcomers here (the native lane did
    // in `on_lane_stopped`): starters no completed pass saw would
    // otherwise stay invisible in scan mode. The pre-arm close uses the
    // frozen probe result from `on_stop_requested` plus any capture failure,
    // never a re-read past retirement: an operator stop or failure ends
    // `Stop`, a deadline `ScopeEnd`. The guarded lane-aware commit publishes
    // the staged changed-identity gap; runs without pre-arm commit nothing
    // extra, and a pending publication still keeps its prior view. The
    // dispatcher owns the stopped gate (tested per shape); the reclaim
    // leg inside runs on every lane.
    // Snapshot the identity summary before the terminal commit: a detached
    // worker may hold its lock, and output below must never wait on it.
    // The snapshot (or its gap) commits with the disclosures.
    let identity_summary = driver.snapshot_identity_summary_for_final(identity_shared.as_ref());
    driver.commit_terminal_disclosures_for_final(stopped.is_some(), capture_error.is_some());
    let presentation =
        final_view_guarded(&driver, &stream_state, &scope_label, started_ns, now_ns());
    // Both owners stay alive through the final commit, the immutable
    // presentation and every sink attempt; the lane releases after
    // output, beside the native capture it never certified.
    let semantic_lane = driver.semantic.take();
    drop(driver);
    begin_scan_stdout(stdout, stopped.is_some());
    if let Some(stopped) = &stopped {
        inventory_diagnostic(&stop_line(&stopped.summary));
    }
    if let Some(zero) = &zero_pass {
        inventory_diagnostic(&zero.stderr_line());
    }
    // The terminal honesty line, from the same snapshot as the sinks below:
    // the per-pass lines predate the terminal disclosures. Verbose-only,
    // like the per-pass gap line.
    if crate::cli::text_is_verbose()
        && let Some(line) = final_gap_line(&presentation)
    {
        inventory_diagnostic(&line);
    }
    // Diagnostic-only Joint-void summary (Task 0): verbose text only,
    // never in reports. Counts which break side dominates and how many
    // endings refused below the fence, with per-key gauges. Emitted here
    // (not in the semantic stop disclosure) so -v always shows it, even
    // when no semantic lane started (zeros then). The dashboard tail
    // emits its own copy (it returns before this tail).
    if crate::cli::text_is_verbose() {
        let voids = coordinator.joint_void_diagnosis();
        let skip_eras = semantic_lane
            .as_ref()
            .map_or(0, |lane| lane.semantic_skip_eras());
        inventory_diagnostic(&crate::inventory_semantics::joint_voids_line(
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
        inventory_diagnostic(&crate::inventory_semantics::joint_decoder_line(decoder));
        let reentry = coordinator.joint_reentry_diagnosis();
        inventory_diagnostic(&crate::inventory_semantics::joint_reentry_line(
            reentry.sibling_binds,
            reentry.incarnations,
            reentry.taint_lifts,
            reentry.quarantine_ends,
            reentry.uses_quorums,
        ));
        let subjects = coordinator.joint_audit_subject_diagnosis();
        inventory_diagnostic(&crate::inventory_semantics::joint_audit_subjects_line(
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
        inventory_diagnostic(&crate::inventory_semantics::joint_bootstraps_line(
            &bootstraps,
            drift_tolerated,
            refresh_counts,
        ));
        let stages = coordinator.joint_seal_stage_diagnosis();
        inventory_diagnostic(&crate::inventory_semantics::joint_seal_stages_line(&stages));
    }
    // Output attempts first; only then may an unsettled retirement's drop
    // block (invariant 5), and a further signal then exits at once
    // (R-C51-4).
    let previously_reported = stream.first_error().map(str::to_string);
    let diagnostic_outcome = diagnostic_outcome(
        native_available,
        capture_error.is_some(),
        diagnostics.is_some() && stop(),
    );
    let outcome = crate::inventory_capture::finish_native(
        stopped,
        |summary| {
            finish_runtime_output(
                sink,
                &mut stream,
                &mut stream_state,
                &presentation,
                json,
                false,
                stdout,
                summary,
                identity_summary.as_ref(),
                &mut coordinator,
                diagnostics,
                diagnostic_outcome,
                request.second_signal,
                &mut inventory_diagnostic,
            )
        },
        outputs_attempted,
        &mut |line| {
            let _ = crate::sink::try_stderr_line(&line);
        },
        |s| {
            ExitRetention::hold(s);
            ExitRelease::RetainedForExit
        },
    );
    outcome.notices(previously_reported.as_deref(), &mut |line| {
        let _ = crate::sink::try_stderr_line(line);
    });
    coordinator.finish();
    let cleanup = finish_semantic_native_cleanup(semantic_lane, request.second_signal);
    combine_semantic_terminal_errors(capture_error, cleanup)?;
    Ok(outcome.exit_code())
}

/// The run's coordinator under its terminal-drain guard (D6): both
/// terminal drains (the caller-metadata join and the pidfd close
/// drain) run exactly once on every exit path. The success tails call
/// [`Self::finish`] at their place (after outputs, before the semantic
/// cleanup); an error return or `?` runs them from the drop instead,
/// before the coordinator's own drop could close the queue unchecked.
pub(crate) struct TerminalDrains<'a> {
    pub(super) coordinator: InventoryCoordinator<OsProcessSource>,
    pub(super) second_signal: &'a dyn Fn() -> bool,
    pub(super) finished: bool,
}

impl<'a> TerminalDrains<'a> {
    pub(crate) fn new(
        coordinator: InventoryCoordinator<OsProcessSource>,
        second_signal: &'a dyn Fn() -> bool,
    ) -> Self {
        Self {
            coordinator,
            second_signal,
            finished: false,
        }
    }

    /// Run both terminal drains now (idempotent).
    pub(crate) fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        #[cfg(test)]
        terminal_drains_test::note_run();
        finish_caller_metadata_cleanup(&mut self.coordinator, self.second_signal);
        finish_pending_close_drain(&mut self.coordinator, self.second_signal);
    }
}

impl std::ops::Deref for TerminalDrains<'_> {
    type Target = InventoryCoordinator<OsProcessSource>;
    fn deref(&self) -> &Self::Target {
        &self.coordinator
    }
}

impl std::ops::DerefMut for TerminalDrains<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.coordinator
    }
}

impl Drop for TerminalDrains<'_> {
    fn drop(&mut self) {
        // A panic unwind keeps the pre-guard teardown: running the
        // drains here would tick the metadata lane, and a second
        // panic there would abort instead of unwinding (N5).
        if std::thread::panicking() {
            return;
        }
        self.finish();
    }
}

pub(super) fn finish_caller_metadata_cleanup(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    second_signal: &dyn Fn() -> bool,
) {
    #[cfg(test)]
    terminal_drains_test::note_step(terminal_drains_test::TerminalStep::MetadataJoin);
    // Outputs have already been attempted. Join the cancelled optional job
    // through its real owner; another operator signal leaves owned custody
    // in the helper's process-lifetime slot rather than detaching its thread.
    let deadline = Instant::now() + Duration::from_millis(100);
    while !coordinator.poll_caller_metadata_stop(now_ns()) {
        if second_signal() || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Terminal pidfd-close drain: after output attempts, while the
/// coordinator is still alive, close the fold's deferred pidfd queue
/// one pin per further-stop check. A further operator signal keeps
/// the remainder in the established exit retention instead of closing
/// it in the teardown drop. Beside the caller-metadata join: both run
/// after outputs are attempted, on both the classic and dashboard
/// terminal paths.
pub(super) fn finish_pending_close_drain(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    second_signal: &dyn Fn() -> bool,
) {
    #[cfg(test)]
    terminal_drains_test::note_step(terminal_drains_test::TerminalStep::CloseDrain);
    let rest = coordinator.drain_pending_closes_for_exit(second_signal);
    if !rest.is_empty() {
        ExitRetention::hold(rest);
    }
}

pub(super) fn finish_semantic_native_cleanup(
    lane: Option<crate::inventory_semantics::AttestedSemanticLane>,
    second_signal: &dyn Fn() -> bool,
) -> Result<()> {
    #[cfg(test)]
    terminal_drains_test::note_step(terminal_drains_test::TerminalStep::SemanticCleanup);
    lane.map_or(Ok(()), |lane| {
        lane.finish_owned_terminal_cleanup(
            second_signal,
            &mut *crate::sink::bounded_stderr_writer(),
        )
    })
}

pub(super) fn combine_semantic_terminal_errors(
    primary: Option<anyhow::Error>,
    cleanup: Result<()>,
) -> Result<()> {
    match (primary, cleanup) {
        (None, result) => result,
        (Some(primary), Ok(())) => Err(primary),
        (Some(primary), Err(cleanup)) => {
            if cleanup
                .downcast_ref::<crate::attach::CleanupInterrupted>()
                .is_some()
            {
                // Keep the original failure as root cause so main still
                // reports it, and the typed interrupt so its status is 130.
                Err(primary
                    .context("Detailed cleanup also failed")
                    .context(crate::attach::CleanupInterrupted))
            } else {
                Err(primary.context(format!("Detailed cleanup also failed: {cleanup:#}")))
            }
        }
    }
}

/// A native startup failure still attempts requested final sinks. Capture
/// never started, so an event stream cannot claim a completed observation.
#[allow(clippy::too_many_arguments)]
pub(super) fn finish_failed_startup<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
    scope_label: &str,
    started_ns: u64,
    sink: Option<AtomicFile>,
    stream: &mut EventLogState,
    diagnostics: Option<DiagnosticsState>,
    json: bool,
    stdout: &mut dyn FinalStdout,
    error: &anyhow::Error,
    second_signal: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    identity: Option<&crate::inspect_system::IdentitySummary>,
) -> FinalOutputOutcome {
    // Capture failed before any driver existed, so no publication
    // can pend here; the guarded form pins the contract.
    finish_failed_startup_guarded(
        false,
        None,
        coordinator,
        scope_label,
        started_ns,
        sink,
        stream,
        diagnostics,
        json,
        stdout,
        error,
        second_signal,
        outputs_attempted,
        identity,
    )
}

/// The guarded failed-startup final: the failure bookkeeping (the
/// retired stream, the committed failure gap) always runs, but the
/// rendered report reuses the prior view while a publication pends
/// instead of a fresh live read. Pending without a prior falls
/// back to a fresh capture: the failure must still be reported.
#[allow(clippy::too_many_arguments)]
pub(super) fn finish_failed_startup_guarded<Source: ProcessSource>(
    pending: bool,
    prior: Option<&Presentation>,
    coordinator: &mut InventoryCoordinator<Source>,
    scope_label: &str,
    started_ns: u64,
    sink: Option<AtomicFile>,
    stream: &mut EventLogState,
    diagnostics: Option<DiagnosticsState>,
    json: bool,
    stdout: &mut dyn FinalStdout,
    error: &anyhow::Error,
    second_signal: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    identity: Option<&crate::inspect_system::IdentitySummary>,
) -> FinalOutputOutcome {
    if stream.writer.is_some() {
        stream.retire(
            "startup",
            format!("capture failed before event stream started: {error:#}"),
        );
    }
    // Terminal pre-arm close on failed startup: a capture failure ends
    // `Stop` (6.13 maps errors to stop, never a deadline `ScopeEnd`).
    // Staged before the failure gap so the one commit below publishes
    // both.
    coordinator.freeze_prearm_stop(crate::attach::monotonic_ns());
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::Stop, None);
    coordinator.note_scope_gap("inventory capture failed".into(), format!("{error:#}"));
    // The failed-startup tail is a terminal path too: settled
    // aggregates disclose through the one shared finish function
    // (usually a silent no-op this early) before the commit below.
    coordinator.disclose_settled_aggregates_for_final();
    if let Err(error) = coordinator.commit_batch(false) {
        coordinator.note_scope_gap(
            "failed startup terminal commit failed".into(),
            format!("{error:#}"),
        );
    }
    stdout.begin_finalization();
    let presentation = match (pending, prior) {
        (true, Some(prior)) => {
            // Pending without a fresh read still shows terminal pre-arm
            // rows (pure coordinator read, like the final-view guard).
            let mut view = prior.clone();
            view.prearm = coordinator.prearm_rows();
            view
        }
        _ => Presentation::capture(
            coordinator,
            scope_label,
            started_ns,
            now_ns(),
            coordinator.passes(),
        ),
    };
    crate::inventory_capture::finish_native::<FacadeLane, _>(
        None,
        |_| {
            finish_runtime_output(
                sink,
                stream,
                &mut StreamState::new(),
                &presentation,
                json,
                false,
                stdout,
                None,
                identity,
                coordinator,
                diagnostics,
                DiagnosticOutcome {
                    capture_outcome: CaptureOutcome::Failed,
                    capture_settlement: CaptureSettlement::Unavailable,
                },
                second_signal,
                &mut inventory_diagnostic,
            )
        },
        outputs_attempted,
        &mut |line| inventory_diagnostic(&line),
        |s| {
            ExitRetention::hold(s);
            ExitRelease::RetainedForExit
        },
    )
}

/// The retained consumer (§6.4): a finished outcome keeps
/// today's reads; a retained run drains beside its driver, and a
/// malformed mixture holds its owners and reports.
impl ClassicDriver<'_> {
    pub(super) fn consume_outcome(
        &mut self,
        outcome: ClassicOutcome<FacadeLane>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        match outcome.into_completion() {
            Ok(ClassicCompletion::Finalized {
                stopped,
                error,
                zero_pass,
            }) => {
                self.complete_published_joint_lane();
                (stopped, self.fold_retained_joint_error(error), zero_pass)
            }
            Ok(ClassicCompletion::Retained { run, error }) => {
                self.consume_retained_run(run, error, clock, publish)
            }
            Err(mixed) => {
                // Defensive: neither loop mixes retained owners with
                // stopped evidence. Hold the run for exit and report.
                if let Some(run) = mixed.retained {
                    ExitRetention::hold(run);
                }
                let error = mixed.error.or_else(|| {
                    Some(anyhow::anyhow!(
                        "retained completion mixed stopped and unfinished owners"
                    ))
                });
                (mixed.stopped, error, mixed.zero_pass)
            }
        }
    }

    /// Fold the Joint first error into a retained outcome or an abandoned
    /// terminal Finish. An earlier outcome error stays first. Ordinary
    /// completion must not revive a prior promotion-winding refusal.
    /// Overload degradation: a joint `Unavailable` finish whose first
    /// kept hold carries a typed overload cause (a staging or admission
    /// refusal, a re-arm-admittable audit-step latch, or either
    /// no-progress watchdog trip, recorded on the coordinator by the
    /// hold) and has S1 data degrades to its already-staged counted gaps
    /// with rc 0. Calls happened, so the report shows data; the gaps name
    /// the loss. Any other `Unavailable` (an internal invariant refusal),
    /// every other failure, and an overload with no observed S1 edge
    /// still end the run.
    pub(super) fn fold_retained_joint_error(
        &mut self,
        error: Option<anyhow::Error>,
    ) -> Option<anyhow::Error> {
        if self.suspended
            || (self.stop_requested && matches!(self.joint_finish, JointFinishDriver::Abandoned))
        {
            let first = self.joint_first_error.take();
            error.or_else(|| {
                let first = first?;
                if first == crate::inventory_semantics::SemanticRefusal::Unavailable.code()
                    && self.coordinator.joint_first_overload()
                    && self.coordinator.registry().counter_census().0 > 0
                {
                    return None;
                }
                Some(anyhow::anyhow!(first))
            })
        } else {
            error
        }
    }

    /// Release a Published Joint lane at the terminal consume: no
    /// further hook will reap it. Steps the wound-down on the 10 ms
    /// cadence while the detach still runs; a quick join completes
    /// with no hold. The wait mirrors the legacy owned-detach wait:
    /// it runs until the detach completes, interruptible only by the
    /// second operator signal (each waiting step escalates like the
    /// lane stop). The run deadline ends the capture window, not the
    /// stop, so a normal timed stop gains no hold past it. Polling
    /// and unbegun lanes stay seated for their hooks.
    pub(super) fn complete_published_joint_lane(&mut self) {
        while matches!(self.joint_finish, JointFinishDriver::Published) && self.semantic.is_some() {
            let started = Instant::now();
            self.step_retained_joint_finish();
            if matches!(self.joint_finish, JointFinishDriver::Published) && self.semantic.is_some()
            {
                if self.second_signal.is_some_and(|signal| signal()) {
                    self.escalate_joint_finish("second stop during joint finish");
                    return;
                }
                let elapsed = started.elapsed();
                if elapsed < Duration::from_millis(10) {
                    std::thread::sleep(Duration::from_millis(10) - elapsed);
                }
            }
        }
    }

    /// Hold a Joint commit stuck Pending past the retained wall
    /// bound: serve the hold's post-commit summary past the handoff
    /// (marked Partial, like a conversion), dropping the hold error
    /// so the run exits 0, clear the pending flag, and name the hold
    /// in its own gap plus a stderr line. The pump's next Poll then
    /// legacy-commits past the held lane and the report writes.
    pub(super) fn hold_stuck_retained_joint_publication(&mut self, stalled: Duration) {
        self.snapshot_seated_summary();
        if let Some(summary) = self.seated_summary.as_mut() {
            summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
        }
        // A standing publication, whoever owns it, goes to the one
        // terminal owner (a seated one through the stuck hold below);
        // a seated lane whose commit is stuck before any publication
        // stood is held the same way.
        self.own_terminal_joint_publications(TerminalPath::RetainedStuck);
        self.hold_seated_lane_for_retained_stuck();
        self.joint_commit_pending = false;
        self.coordinator.note_scope_gap(
            "retained joint publication timed out".to_string(),
            format!(
                "the joint publication was still pending {}s after the deadline; the semantic lane was held and the report written without its latest pass",
                stalled.as_secs(),
            ),
        );
        self.warn(&format!(
            "p11scope: the joint publication was still pending {}s after the deadline; the semantic lane is held so the report can be written",
            stalled.as_secs(),
        ));
    }

    /// The stuck bound's seated hold: hold the seated lane for exit
    /// (the hold's total abandon clears its publication) and serve
    /// the hold's post-commit summary past the handoff, marked
    /// Partial like a conversion. No seated lane: a no-op.
    pub(super) fn hold_seated_lane_for_retained_stuck(&mut self) {
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        if let Some(lane) = self.semantic.take() {
            let (_, summary) = Self::hold_joint_lane_for_exit(
                lane,
                &mut *self.coordinator,
                "retained joint publication timed out",
                "joint finish abandoned for exit",
                &mut warn,
                None,
            );
            self.seated_summary = Some(summary);
            if let Some(summary) = self.seated_summary.as_mut() {
                summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
            }
        }
    }

    /// Drain a retained run beside its driver: every 10 ms poll with
    /// a 1024-action budget until the run finalizes. An abandoned
    /// Joint finish exits through the folded first error; the lane
    /// stays held, never joined or minted.
    pub(super) fn consume_retained_run(
        &mut self,
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        self.consume_retained_run_with_bound(
            run,
            error,
            clock,
            publish,
            RETAINED_JOINT_PUBLICATION_TIMEOUT,
        )
    }

    /// The drain above with an explicit wall bound on a continuously
    /// pending Joint commit (tests pose a short one; production
    /// passes the retained publication timeout). Past the bound the
    /// drain holds the stuck lane — named gap, Partial summary, no
    /// run error — so the report still writes instead of hanging.
    pub(super) fn consume_retained_run_with_bound(
        &mut self,
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
        bound: Duration,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        self.suspended = true;
        // Freeze the pre-arm stop boundary and probe result on entry: the
        // retained drain never called `on_stop_requested`, so without this
        // the terminal close samples the probe after the detach (native: a
        // Ctrl-C during detach relabels a deadline end) or never samples it
        // at all (scan-only: an operator stop ends `scope_end` with no
        // bound). First wins; an earlier `on_stop_requested` freeze stands.
        if self.prearm_probe_stop.is_none() {
            self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
        }
        self.coordinator
            .freeze_prearm_stop(crate::attach::monotonic_ns());
        // The retained path skipped the stop hook: before any retained
        // commit, a winding or ownerless publication settles or is held
        // here. A seated one stays with the retained commit poll.
        self.own_terminal_joint_publications(TerminalPath::RetainedEntry);
        // Name a deadline-retained pending publication: a slow drain
        // is visible instead of a silent hang.
        if run.stop_cause == Some(crate::inventory_capture::ZeroPassCause::Deadline)
            && self.publication_pending()
        {
            self.warn(
                "p11scope: the deadline arrived while a joint publication was still pending; draining the retained run to write the report",
            );
        }
        let mut outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        // Start of the current continuously pending Joint commit, if
        // any; any Published, refusal or conversion resets it.
        let mut pending_since: Option<Instant> = None;
        // Start and poll count of the current begun seated finish: the
        // retained commit poll steps it, so the direct stop's settle
        // bound bounds it here as well.
        let settle_bound = terminal_settle_bound();
        let mut finish_since: Option<(Instant, u64)> = None;
        loop {
            match outcome.into_completion() {
                Ok(ClassicCompletion::Finalized {
                    stopped,
                    error,
                    zero_pass,
                }) => {
                    self.complete_published_joint_lane();
                    return (stopped, self.fold_retained_joint_error(error), zero_pass);
                }
                Ok(ClassicCompletion::Retained { run, error }) => {
                    // A begun seated finish: the machine's no-progress
                    // watchdog ends a stalled one; this total-time bound
                    // (the direct stop's settle bound) ends one that keeps
                    // making progress without completing.
                    let finish_polling = matches!(self.joint_finish, JointFinishDriver::Polling)
                        && self.semantic.as_ref().is_some_and(Self::is_joint_lane);
                    if finish_polling {
                        let now = Instant::now();
                        let (since, polls) = finish_since.get_or_insert((now, 0));
                        if now.duration_since(*since) >= settle_bound {
                            self.coordinator.note_scope_gap(
                                "joint finish settle bound reached".to_string(),
                                format!(
                                    "finish did not complete within {}s across {} retained polls; abandoning the finish for exit",
                                    now.duration_since(*since).as_secs(),
                                    polls,
                                ),
                            );
                            self.escalate_joint_finish("joint finish settle bound reached");
                            finish_since = None;
                        } else {
                            *polls += 1;
                        }
                    } else {
                        finish_since = None;
                    }
                    // The stuck bound covers every running-commit shape the
                    // fence holds, including cgroup coordinator-only pending
                    // (a tick-begun preparation with no driver flag); a
                    // polling Joint finish has the settle bound above.
                    let running_commit_owed = self.semantic.is_some()
                        && (self.joint_commit_pending
                            || (self.cgroup.is_some() && self.coordinator.publication_pending()));
                    if running_commit_owed {
                        let now = Instant::now();
                        let since = *pending_since.get_or_insert(now);
                        if now.duration_since(since) >= bound {
                            self.hold_stuck_retained_joint_publication(now.duration_since(since));
                            pending_since = None;
                        }
                    } else {
                        pending_since = None;
                    }
                    let started = Instant::now();
                    let mut budget = RetainedWorkBudget {
                        remaining_actions: 1024,
                        deadline: started + Duration::from_millis(10),
                    };
                    outcome = poll_retained_classic(self, run, error, clock, &mut budget, publish);
                    // A finalizing poll calls no driver hooks, so the
                    // consumer keeps the dashboard live once per cycle.
                    if let Some(display) = self.display.as_mut() {
                        display.tick();
                    }
                    // Pace the wait only: a terminal poll returns now.
                    if outcome.retained.is_some() {
                        let elapsed = started.elapsed();
                        if elapsed < Duration::from_millis(10) {
                            std::thread::sleep(Duration::from_millis(10) - elapsed);
                        }
                    }
                }
                Err(mixed) => {
                    if let Some(run) = mixed.retained {
                        ExitRetention::hold(run);
                    }
                    let error = mixed.error.or_else(|| {
                        Some(anyhow::anyhow!(
                            "retained completion mixed stopped and unfinished owners"
                        ))
                    });
                    return (mixed.stopped, error, mixed.zero_pass);
                }
            }
        }
    }
}

impl ClassicDriver<'_> {
    /// Linked Joint hook (§6.06): pump linked live DISCOVERY first
    /// with a guaranteed share, then service the machine on the same
    /// shared per-hook budget (R1, mirroring the unlinked rule).
    pub(super) fn service_linked_joint_hook(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut crate::inventory_semantics::JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
        tick_refusal: &mut Option<crate::inventory_semantics::SemanticRefusal>,
    ) {
        // Linked-DD pump (§6.06): pump first with a guaranteed share.
        // When the shared budget holds more than one action and the
        // hook deadline stands, pump `(remaining - 1).min(256)`
        // through the lane's owner seam and spend the drained records,
        // reserving one action for the machine below. The budget gates
        // mirror `JointWorkBudget::available`/`spend`, which stay
        // private to the machine (`machine.rs`); this arm reads and
        // spends the shared fields directly. A fault or over-work
        // answer records `Unavailable` for the fallback stop reason
        // and charges the share it was given, but never latches the
        // machine: it sets the capture's sticky discovery status, so
        // the lane's coverage fails permanently at the next audit
        // while publication proceeds with coverage failed. One-credit
        // hooks skip the pump and advance the machine, as in the
        // unlinked rule.
        let mut pump_refusal = None;
        if budget.remaining_actions > 1 && Instant::now() < budget.deadline {
            let work = (budget.remaining_actions - 1)
                .min(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM);
            match lane.service_linked_live_discovery(work, budget.deadline) {
                Ok(records) if records <= work => {
                    budget.remaining_actions = budget.remaining_actions.saturating_sub(records);
                }
                // A refused pump drained up to its share before failing,
                // so both refusal arms charge the share: `work` never
                // exceeds `remaining - 1`, so the machine keeps at least
                // one action and the hook keeps its action bound.
                Ok(_) => {
                    budget.remaining_actions -= work;
                    pump_refusal = Some(crate::inventory_semantics::SemanticRefusal::Unavailable);
                }
                Err(reason) => {
                    budget.remaining_actions -= work;
                    pump_refusal = Some(reason);
                }
            }
        }
        // Then service the machine on the same budget, whatever the
        // pump returned, so a DD fault cannot pre-empt EVENTS service.
        // The machine owns its latch and retries; a refused hook
        // simply services again on the next tick. The first refusal is
        // kept instead of dropped: the machine's refusal from this
        // hook wins over the pump's `Unavailable`, and it names the
        // lane's stop if the lane later holds with no latched reason
        // of its own.
        if let Err(reason) = lane.service_joint_for_linked_hook(
            coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            budget,
            acquisition,
        ) {
            tick_refusal.get_or_insert(reason);
        }
        if let Some(reason) = pump_refusal {
            tick_refusal.get_or_insert(reason);
        }
    }

    /// The settle above with an explicit wall bound (tests pose a
    /// short one; production passes the settle backstop). At the
    /// bound the finish abandons with its own settle-bound gap,
    /// worded as the total time it measures (never "without
    /// progress", which only the machine's stall clock may claim),
    /// and escalates with its own cause. The Polling step returns
    /// only Stayed or Abandoned, so no wound-down arm belongs here:
    /// the terminal consume reaps a Published lane through its own
    /// hook.
    pub(super) fn settle_joint_finish_with_bound(&mut self, bound: Duration) {
        let start = Instant::now();
        let mut polls = 0u64;
        while matches!(self.joint_finish, JointFinishDriver::Polling)
            && self.semantic.as_ref().is_some_and(Self::is_joint_lane)
        {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.escalate_joint_finish("second stop during joint finish");
                return;
            }
            if start.elapsed() >= bound {
                self.coordinator.note_scope_gap(
                    "joint finish settle bound reached".to_string(),
                    format!(
                        "finish did not complete within {}s across {} settle polls; abandoning the finish for exit",
                        start.elapsed().as_secs(),
                        polls,
                    ),
                );
                self.escalate_joint_finish("joint finish settle bound reached");
                return;
            }
            let started = Instant::now();
            let outcome = self.step_final_joint_finish_once();
            polls += 1;
            if !matches!(outcome, JointStepOutcome::Stayed)
                || !matches!(self.joint_finish, JointFinishDriver::Polling)
            {
                return;
            }
            let elapsed = started.elapsed();
            if elapsed < Duration::from_millis(10) {
                std::thread::sleep(Duration::from_millis(10) - elapsed);
            }
        }
    }

    /// One begun-finish step (§8.3) with the seated summary snapshot:
    /// shared by the post-retirement hook and the pre-retirement
    /// settle above.
    pub(super) fn step_final_joint_finish_once(&mut self) -> JointStepOutcome {
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        self.snapshot_seated_summary();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        Self::step_begun_joint_finish_with_warn(
            &mut self.semantic,
            &mut self.joint_finish,
            &mut *self.coordinator,
            &mut self.joint_first_error,
            &mut warn,
            None,
            &mut self.seated_summary,
        )
    }
}
