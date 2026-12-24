//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard_run.rs

use super::*;

/// With no `--duration` the dashboard runs until a key or a signal: its
/// loop clock gets a deadline it never reaches.
pub(in crate::inventory) const DASHBOARD_UNBOUNDED: Duration =
    Duration::from_secs(100 * 365 * 24 * 3600);

/// The observation deadline for a `--duration` window. `checked_add`
/// like the classic wait (`run.rs`): a window that overflows the clock
/// degrades to no deadline instead of panicking. Unreachable via the
/// CLI (`parse_duration` bounds every duration); the classic path reads
/// no deadline as a single snapshot, the dashboard as its unbounded
/// sentinel below.
pub(in crate::inventory) fn deadline_for_duration(duration: Option<Duration>) -> Option<Instant> {
    duration.and_then(|window| crate::clock::now().checked_add(window))
}

/// The dashboard's unbounded deadline: a century out, `checked_add`
/// like every other clock addition here (the fallback mirrors the
/// classic settlement deadline and is unreachable on a supported
/// host — a century never overflows the clock).
pub(in crate::inventory) fn unbounded_dashboard_deadline() -> Instant {
    crate::clock::now()
        .checked_add(DASHBOARD_UNBOUNDED)
        .unwrap_or_else(crate::clock::now)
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
pub(in crate::inventory) fn run_dashboard(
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
        scan_seal_settle: ScanSealSettle::for_run(),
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
        now: &crate::clock::now,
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
        if let Some(line) = counting_end_line(&stopped.summary) {
            display.notice(&line);
        }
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
pub(in crate::inventory) fn dashboard_account_lines(
    passes: u64,
    account: &DisplayAccount,
) -> Vec<String> {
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
pub(in crate::inventory) fn dashboard_stderr_line(account: &DisplayAccount) -> String {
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
pub(in crate::inventory) fn attach_note_text(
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
pub(in crate::inventory) fn is_attach_progress_line(line: &str) -> bool {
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
pub(in crate::inventory) fn is_handle_table_progress_line(line: &str) -> bool {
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
pub(in crate::inventory) fn dashboard_visible_lines(
    lines: &[String],
    verbose: bool,
) -> Vec<&String> {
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
pub(in crate::inventory) const ADMITTED_EVENTS_SHOWN_PER_PASS: usize = 8;

/// Per-pass progress lines (stdout stays parseable): what the pass
/// scanned, which caller incarnations turned over, and what the pass
/// cost — gaps, budget refusals, and suppressed gaps are reported, so a
/// refused or partial run can never look clean. ONE computation with
/// two sinks: stderr on the classic path, the sanitized log tail on
/// the dashboard (which must never scribble beside its screen).
pub(in crate::inventory) fn progress_lines<Source: ProcessSource>(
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
pub(in crate::inventory) fn final_gap_line(presentation: &Presentation) -> Option<String> {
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
