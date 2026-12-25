//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/capture_trace.rs

use super::super::*;

/// Seals the terminal trace evidence after the drains and publishes the
/// trace's closing lines. Every failed step is named in the returned error,
/// and no step can return before the closing lines: see [`before_publication`].
#[allow(clippy::too_many_arguments)]
pub(super) fn seal_trace_terminal(
    context: &mut TraceTickContext<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    consumers: &mut CaptureConsumers<'_>,
    end: CaptureEnd,
    watch_stop_ns: Option<u64>,
    policy: CapturePolicy,
    trace_limit: u64,
    max_events: Option<u64>,
    stdout_is_file: bool,
    uretprobe_override: &Option<render::UretprobeOverride>,
    poll_terminal_cancellation: &impl Fn(),
) -> Result<render::Evidence> {
    let (mut evidence, reports, mut terminal_error) = before_publication(
        || -> (
            render::Evidence,
            Vec<metrics::SlotReport>,
            Option<anyhow::Error>,
        ) {
    poll_terminal_cancellation();
    context.5.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let files_until = crate::clock::now() + crate::discovery::identity::LAST_READING_TIME;
    let identity_check = context.0.pinned().check_unchanged_by(files_until);
    let pinned_before_error = terminal_identity_or_gap(
        || context.0.note_terminal_identity_check_failed(),
        identity_check,
    )
    .err();
    // A failed terminal loss report degrades like the
    // reads below: unknown loss accounting with a named
    // gap, never an early return that would suppress the
    // terminal EVIDENCE (data-always).
    let loss_error = match report_trace_loss(context.1, context.4, context.5, context.6, context.7)
    {
        Ok(()) => None,
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal trace-loss report failed; sealing the trace report with unknown loss accounting: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            Some(error)
        }
    };
    let maps_start = crate::clock::now();
    // A failed aggregate read seals with unknown counts
    // (empty reports) and a named gap instead of suppressing
    // the terminal EVIDENCE; the per-call lines the tracer
    // already streamed stay exact.
    let reports = metrics::read(context.1, context.0.plan()).inspect_err(|error| {
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal reports read failed; sealing the trace report with unknown aggregate counts: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
            });
    consumers
        .scheduling
        .add_phase(SchedulingPhase::Maps, crate::clock::elapsed(&maps_start));
    let identity_recheck = context.0.pinned().check_unchanged_by(files_until);
    // A revalidation failure files the gap once and fails
    // closed (the latched flag keeps the report non-clean);
    // the check itself re-reads the current pins rather
    // than short-circuiting on that flag.
    let pinned_after_error = if pinned_before_error.is_none() {
        terminal_identity_or_gap(
            || context.0.note_terminal_identity_check_failed(),
            identity_recheck,
        )
        .err()
    } else {
        None
    };
    // Terminal observation health is sampled beside the
    // reports, before the watches close on it. This feeds
    // watch health only; the publication sample stays after
    // `settle_terminal_drain` (trace terminal-order contract).
    let (watch_kernel, watch_error) = seal_trace_kernel(
        prearm_terminal_kernel(context.1),
        |error| {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal watch-kernel read failed; sealing the trace report with unknown watch health: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
        },
    );
    let (prearm_hold, prearm_owned_run, prearm_release_ns) =
        owned_prearm_hold(context.2.as_deref());
    finish_prearm_terminal(
        context.0,
        &*context.1,
        context.1.attach_failures(),
        end,
        metrics::PrearmRead::trace(&reports, watch_kernel),
        *consumers.malformed_records,
        watch_stop_ns,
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
    let trace_truncated = end == CaptureEnd::LimitReached || *context.3 == Some(0);
    let maps_start = crate::clock::now();
    let (reports, reports_error) = match reports {
        Ok(rows) => (rows, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    let (terminal_kernel, kernel_error) = seal_trace_kernel(
        metrics::kernel_evidence(context.1),
        |error| {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal kernel-evidence read failed; sealing the trace report with unknown kernel evidence: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
        },
    );
    consumers
        .scheduling
        .add_phase(SchedulingPhase::Maps, crate::clock::elapsed(&maps_start));
    consumers.scheduling.note_terminal(
        terminal_kernel.ring_loss,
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
    // Flush every pre-terminal byte BEFORE snapshotting, so
    // the terminal records account all drops so far (F3:
    // snapshotting first stranded the terminal flush's drops
    // outside the emitted EVIDENCE).
    // A stdout that fails for good is closed here: the `-o` file is still
    // sealed below, and the run fails afterwards.
    let stdout_error = flush_stdout(context.5, context.6).err();
    if stdout_error.is_some() {
        *context.6 = false;
    }
    collect_sink_drops(
        context.5,
        consumers.scheduling,
        &mut None,
        crate::clock::now(),
    );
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
    // The frozen consumer map pins the single-line coordinator
    // projections below; keep them byte-stable for the marker.
    #[rustfmt::skip]
    let mut evidence =
        evidence_for(
            context.0,
            context.0.capture_facts(),
            context.1.attached_probes(),
            context.1.dynamic_per_offset_attached(),
            context.1.static_multi_attached()
                || context.1.dynamic_multi_attached(),
            context.1.attach_backend_evidence(),
            context.1.object_capture_evidence(),
            context.1.attach_failures(),
            context.1.kept_hooks(),
            &reports,
            terminal_kernel,
            consumers.tracker.evidence(),
            *consumers.malformed_records,
            consumers.state,
            context.0.pinned().provider_changed(),
            true,
            context.2.as_deref().map_or_else(Default::default, |owned| owned.coordinator.counters()),
            context.2.as_deref().map_or(0, |owned| owned.coordinator.engine_incomplete_retirements()),
            context.2.as_deref().and_then(|owned| owned.coordinator.refusal()),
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
            // The counts were read after the stop; without them none is known.
            watch_stop_ns.filter(|_| reports_error.is_none()),
        );
    // An unsettled child, failed terminal reads (sealed with unknown
    // counts/evidence above), a failed loss report, and failed pinned/watch
    // reads each force PARTIAL via the `skipped` cause, like the profile
    // terminal.
    note_unsettled_child(&mut evidence, context.0, context.2.as_deref());
    if reports_error.is_some() || kernel_error.is_some() {
        push_discovery_unavailable(&mut evidence);
    }
    // A failed identity revalidation is already filed by the latch through
    // the engine gap; the watch read and the loss report file here.
    if watch_error.is_some() || loss_error.is_some() {
        push_discovery_unavailable(&mut evidence);
    }
    apply_terminal_ring_outcome(&mut evidence, ring_outcome);
    // Trace without `-o` writes its data to stdout, so only
    // there are slow-sink drops lost data (review F-4).
    evidence.stdout_data_sink = context.7.is_none();
    // DR-RETRO-C6-1: a capped trace printed no line for the
    // events drained after the cap, so truncation is an
    // observation cause even behind a proven drain.
    evidence.trace_truncated = trace_truncated;
    evidence.apply_stop_quiescence(consumers.stop_quiescence);
    evidence.settle_terminal(true);
    // Every seal failure is kept for the nonzero exit below;
    // the publication combines with it instead of dropping it.
    let snapshot_error = match (reports_error, kernel_error) {
        (None, None) => None,
        (Some(error), None) | (None, Some(error)) => Some(error),
        (Some(reports), Some(kernel)) => Some(also_failed(reports, kernel, "terminal snapshot")),
    };
    let pinned_error = match (pinned_before_error, pinned_after_error) {
        (None, None) => None,
        (Some(error), None) | (None, Some(error)) => Some(error),
        (Some(before), Some(after)) => Some(also_failed(before, after, "terminal pinned check")),
    };
    let snapshot_error = snapshot_error.map(|error| {
        error.context("terminal snapshot failed; trace report sealed with unknown counts")
    });
    let watch_error = watch_error.map(|error| {
        error.context(
            "terminal watch-kernel read failed; trace report sealed with unknown watch health",
        )
    });
    let loss_error = loss_error.map(|error| {
        error.context(
            "terminal trace-loss report failed; trace report sealed with unknown loss accounting",
        )
    });
    let terminal_error = combine_terminal_errors([
        snapshot_error,
        pinned_error,
        watch_error,
        loss_error,
        stdout_error,
    ]);
    if *consumers.malformed_records > 0 {
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: {} malformed ring-buffer records discarded this capture",
            *consumers.malformed_records
        ));
    }
            (evidence, reports, terminal_error)
        },
    );
    // The publication itself.
    emit_trace_terminal_accounted(
        &mut evidence,
        policy,
        trace_limit,
        max_events.is_some(),
        &reports,
        consumers.tracer.as_deref().expect("trace consumer"),
        consumers.scheduling,
        context.5,
        context.6,
        context.7,
        stdout_is_file,
        crate::cli::text_verbosity(),
    )
    .map_err(|error| terminal_publication_error(terminal_error.take(), error))?;
    crate::attach::reexec_diagnostic::terminal!(context.1, |diag| {
        let gap = context.1.physical_gap_summary();
        diag.finish(
            crate::attach::reexec_diagnostic::canary_counts(&reports),
            consumers
                .tracer
                .as_deref()
                .expect("trace consumer")
                .raw_calls(),
            [
                evidence.scheduling.sink_dropped_bytes,
                evidence.scheduling.sink_timeouts,
                evidence.scheduling.sink_stall_ms,
                u64::from(*context.6),
            ],
            [
                Some(gap.episodes),
                Some(u64::from(gap.open)),
                Some(u64::from(gap.unknown)),
                gap.max_gap_ns.map(|n| n / 1_000_000),
            ],
        );
    });
    emit_seal_summaries(context.0, &evidence, poll_terminal_cancellation);
    if let Some(error) = terminal_error {
        return Err(error);
    }
    Ok(evidence)
}
