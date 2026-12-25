//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/capture_profile.rs

use super::super::*;
use super::terminal_caller::reconcile_terminal_caller;

/// Seals the terminal profile evidence and publishes the `-o` report:
/// the snapshot half of quiesce-then-publish, shared by the terminal
/// callback and the quiesce-error path so a second signal during
/// teardown keeps the "report already written" contract. Drains stay
/// with the terminal callback; the error path seals from partial state
/// with quiescence unproven, never reusing Q positions it never reached.
///
/// A failed read or check seals a named gap and fails the run after the
/// report is written: see [`before_publication`].
#[allow(clippy::too_many_arguments)]
pub(super) fn run_terminal(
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
    poll_terminal_cancellation: &impl Fn(),
    end: CaptureEnd,
    stop_ns: Option<u64>,
    k0: Option<metrics::selected_detail_driver::K0Close>,
    mut selection_ledger: Option<&mut metrics::selected_detail_driver::SelectionLedger>,
    target_caller: &Option<render::CaptureCaller>,
    last_good: Option<&metrics::CaptureSnapshot>,
    seal_value_bytes: &mut Option<u64>,
    count_internal_calls: bool,
) -> Result<render::Evidence> {
    let (snapshot, ev, frame_error, mut terminal_error, terminal_caller) = before_publication(
        || -> (
            metrics::CaptureSnapshot,
            render::Evidence,
            Option<anyhow::Error>,
            Option<anyhow::Error>,
            Option<render::CaptureCaller>,
        ) {
    poll_terminal_cancellation();
    context.3.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let maps_start = crate::clock::now();
    // Test scaffolding for the K0 live cells: they set the switch to read the
    // window's counts from stderr. Never in the report.
    let k0_debug = crate::env_switches::var_os("P11SCOPE_K0_DEBUG").is_some();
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
            && k0_debug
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
        // Comparable and exit-only counts.
        if k0_debug {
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
        if k0_debug {
            emit_capture_diagnostic(&ledger.k0_window_line());
        }
        // A resolved selection whose detail voided at close says
        // so once, here: the JSON ledger alone left the void
        // silent. Selections refused before any window opened
        // already spoke at selection time, never here.
        if let Some((endpoint, Some(refusal))) = ledger.selection_outcome() {
            emit_capture_diagnostic(
                &metrics::selected_detail_driver::format_selection_withheld_line(endpoint, refusal),
            );
        }
    }
    poll_terminal_cancellation();
    consumers
        .scheduling
        .add_phase(SchedulingPhase::Maps, crate::clock::elapsed(&maps_start));
    let identity_check = context.0.pinned().check_unchanged_at_end();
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
        metrics::PrearmRead::from_snapshot(Some(&snapshot)),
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
    let render_start = crate::clock::now();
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
    reap_staged_child_before_seal(context.2.as_deref_mut());
    let mut ev = evidence_for(
        context.0,
        context.0.capture_facts(),
        context.1.attached_probes(),
        context.1.dynamic_per_offset_attached(),
        context.1.static_multi_attached() || context.1.dynamic_multi_attached(),
        context.1.attach_backend_evidence(),
        context.1.object_capture_evidence(),
        context.1.attach_failures(),
        context.1.kept_hooks(),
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
        context.1.unpublished_mechanisms(),
        // A stale report goes up to the reading it took its counts from.
        counted_until(stop_ns, snapshot.read_started_ns()),
    );
    // An unsettled child, a failed terminal snapshot (sealed stale above,
    // or events-only when no snapshot was ever acquired) and a failed
    // pinned-object revalidation each force PARTIAL via the `skipped` cause
    // with the existing generic vocabulary; the specific failure is on
    // stderr and in the returned error.
    note_unsettled_child(&mut ev, context.0, context.2.as_deref());
    if snapshot_error.is_some() {
        push_discovery_unavailable(&mut ev);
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
    let terminal_error = terminal_seal_errors(snapshot_error, &snapshot, pinned_error);
    ev.apply_stop_quiescence(consumers.stop_quiescence);
    ev.settle_terminal(profile);
    render::apply_counter_snapshot(&mut ev, &snapshot);
    render::apply_legacy_gaps(&mut ev, &snapshot);
    render::apply_snapshot_failure(&mut ev, &snapshot);
    let terminal_caller = reconcile_terminal_caller(scope, target_caller, context.2, context.0);
    let facts = context.0.capture_facts();
    let mut frame = render::live_snapshot_scoped(
        &snapshot,
        &ev,
        crate::clock::elapsed(&clock),
        &facts.heading(),
        mode,
        policy,
        scope.kind(),
        consumers.state.mechanisms(),
        terminal_caller.as_ref(),
        &consumers.state.sessions(),
        consumers.state.logins(),
        count_internal_calls,
    );
    // -v per-cgroup rows, labeled per pod/unit from the same rows
    // the JSON report carries. Final frame only: periodic frames
    // never pay for label resolution.
    if crate::cli::text_verbosity() == crate::cli::TextVerbosity::Verbose {
        frame.push_str(&render::cgroup_verbose_section(
            consumers.state,
            &ev,
            crate::provider_sum::passed_on_sentence(snapshot.reports(), &ev),
        ));
    }
    // A cleanly closed --select-endpoint window names itself in the
    // report, before the hint: refused and voided selections already
    // spoke on stderr, but a success never mentioned its endpoint.
    if let Some(ledger) = selection_ledger.as_deref()
        && let Some((endpoint, calls, errors)) = ledger.closed_detail_totals()
    {
        frame = insert_before_hint(
            &frame,
            &metrics::selected_detail_driver::format_selection_closed_line(endpoint, calls, errors),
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
    consumers.scheduling.add_phase(
        SchedulingPhase::Render,
        crate::clock::elapsed(&render_start),
    );
    collect_sink_drops(
        context.3,
        consumers.scheduling,
        &mut None,
        crate::clock::now(),
    );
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
    emit_seal_summaries(context.0, &ev, poll_terminal_cancellation);
            (snapshot, ev, frame_error, terminal_error, terminal_caller)
        },
    );
    let reports = snapshot.reports();

    poll_terminal_cancellation();
    if let Some(out_file) = context.5.take() {
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        let started = fmt_rfc3339(wall_start);
        let ended = fmt_rfc3339(crate::clock::system_now());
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
                count_internal_calls,
            );
            // The rescue streamer is built inside the closure below;
            // its largest section rides out through this cell so R5
            // can take the larger of the two passes.
            let rescue_largest = std::cell::Cell::new(0u64);
            // The publication itself.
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
                        count_internal_calls,
                    );
                    let result = serde_json::to_writer(&mut *bytes, &rescued);
                    rescue_largest.set(rescue_largest.get().max(rescued.largest_section_bytes()));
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
            published.map_err(|error| terminal_publication_error(terminal_error.take(), error))?;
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
                count_internal_calls,
            );
            let rescue_largest = std::cell::Cell::new(0u64);
            // The publication itself.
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
                        count_internal_calls,
                    );
                    let result = serde_json::to_writer(&mut *bytes, &rescued);
                    rescue_largest.set(rescue_largest.get().max(rescued.largest_section_bytes()));
                    result
                },
                frame_error,
            );
            *seal_value_bytes = seal_value_bytes_if_diagnostics(diagnostics_on, || {
                crate::memory_counters::json_value_bytes(&envelope)
                    .saturating_add(streamed.largest_section_bytes().max(rescue_largest.get()))
            });
            published.map_err(|error| terminal_publication_error(terminal_error.take(), error))?;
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
