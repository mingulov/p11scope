//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs
//! The steps the profile and trace capture loops share: opening the
//! capture, the loader-readiness report, the loop end, the quiesce and
//! detach helpers, and the terminal discovery and evidence steps.

use super::*;

/// Opens the capture stdout. A failure here ends the capture through the
/// one error finish, which settles an owned child.
pub(super) fn open_stdout_or_settle(
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
) -> Result<OpenedCaptureStdout> {
    match open_capture_stdout(
        || engine.note_stdout_unavailable(),
        crate::sink::stdout_sink,
        interrupted.stop_token(),
    ) {
        Ok(opened) => Ok(opened),
        Err(error) => Err(finish_capture_error(
            ObserverFatal::new(
                FatalSite::OpenStdout,
                anyhow::Error::new(error).context("opening capture stdout"),
            ),
            engine,
            session,
            owned,
            interrupted,
        )),
    }
}

/// Loads the mechanism shapes the unsafe decoders need, ending the capture
/// like any other setup failure when they cannot be loaded.
pub(super) fn load_mech_shapes_or_settle(
    state: &mut semantics::State,
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
) -> Result<()> {
    load_mech_shapes(state).map_err(|error| {
        finish_capture_error(
            ObserverFatal::new(FatalSite::LoadMechShapes, error),
            engine,
            session,
            owned,
            interrupted,
        )
    })
}

/// The loader-hook recount is gated on diagnostics and deferred past the
/// ready line (startup T2): the off path never touches the engine.
pub(super) fn report_loader_readiness(engine: &mut Engine, session: &Session) {
    let diagnostics_on = capture_diagnostics_on();
    let recount_start = if diagnostics_on {
        crate::attach::monotonic_ns()
    } else {
        None
    };
    if let Some(active_loader_hooks) =
        loader_readiness_hooks(diagnostics_on, || engine.active_loader_hook_count(session))
    {
        let hook_recount_ms = match (recount_start, crate::attach::monotonic_ns()) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        emit_capture_diagnostic(&loader_readiness_line(active_loader_hooks));
        emit_capture_diagnostic(&startup_hook_recount_line(hook_recount_ms));
    }
}

/// The time or the target of a capture ended, and it can still attach: the
/// looks that no frame will make any more are made now. An operator stop does
/// not wait for them, and a run's own child may be held.
pub(super) fn look_before_the_end(
    engine: &mut Engine,
    session: &mut Session,
    owned: bool,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    mut sync_plan: impl FnMut(&crate::plan::AttachPlan),
) -> Result<CaptureEnd, ObserverFatal> {
    let end = loop_result?;
    if !owned && matches!(end, CaptureEnd::DurationExpired | CaptureEnd::TargetExit) {
        let changed = engine
            .look_before_the_end(session)
            .map_err(|error| ObserverFatal::lift_loop_error(FatalSite::DiscoveryPass, error))?;
        if changed {
            sync_plan(engine.plan());
        }
    }
    Ok(end)
}

/// First stop observation: request the stop immediately (before child
/// waits, drains and snapshots) and emit the existing stop marker as the
/// acknowledgement, adjacent to the request. No run member stays stopped
/// past the loop: the terminal quiesce runs no stop service.
pub(super) fn stop_capture_loop(
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
    cancellation: &CaptureCancellation,
    ticks: u64,
    loop_result: &Result<CaptureEnd, ObserverFatal>,
) {
    session.stop_gate().request_stop();
    observe_capture_cancel(
        interrupted,
        cancellation,
        ticks,
        if matches!(loop_result, Ok(CaptureEnd::Signal)) {
            CancellationPhase::Capture
        } else {
            CancellationPhase::Finalization
        },
    );
    if let Some(owned) = owned {
        owned.end_member_stops(engine);
    }
}

/// Reports the end of the capture loop: the target-exit marker, the loop-end
/// stamp with the loss sampling, the final identity and newcomer sync, and
/// the findings and census lines. Returns the time the watches close: the
/// first effective stop, not this later loop-end sample.
pub(super) fn report_loop_end(
    engine: &mut Engine,
    session: &mut Session,
    owned_run: bool,
    scheduling: &mut SchedulingAccumulator,
    loop_result: &Result<CaptureEnd, ObserverFatal>,
    reads_events: bool,
) -> Option<u64> {
    if matches!(loop_result, Ok(CaptureEnd::TargetExit)) {
        // Owned runs name the child's status instead of this marker.
        if !owned_run {
            let _ = crate::sink::try_stderr_line(&target_exit_marker());
        }
        if let Some(line) = target_exit_cleanup_pending_line(engine.expected_target_exit_tripped())
        {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
    // Authoritative loop-end stamp (T2, G-14): one clock read beside the
    // loss sampling, with the loop's real ending (an Err result is an
    // error ending — the loop still ended).
    let loop_end_ns = crate::attach::monotonic_ns();
    // F3: watches close at the first effective STOP.
    let watch_stop_ns = prearm_stop_ns(session.stop_gate().first_stop(), loop_end_ns);
    let loop_end_reason = match loop_result {
        Ok(end) => end.reason_label(),
        Err(_) => render::LOOP_END_ERROR,
    };
    let loop_event_loss = if reads_events {
        metrics::lost_events(session).ok()
    } else {
        Some(0)
    };
    note_session_ring_reading(engine, session);
    scheduling.note_loop_end(
        loop_event_loss.unwrap_or(0),
        loop_end_discovery_loss(
            session
                .counter_snapshot()
                .map(|snapshot| snapshot.ring_loss),
            engine.capture_facts().discovery_losses()[0],
        ),
        loop_end_ns,
        loop_end_reason,
    );
    // Diagnostics are optional; closed/slow stderr cannot skip owned cleanup.
    scheduling.sample_resource(crate::timing::ResourcePoint::End);
    // Final identity/newcomer sync for the long-run verdict: the
    // per-tick samples are the last good state, and this
    // independent control read refreshes it without the evidence
    // cells, so an unrelated cell failure cannot discard a readable
    // spent budget. The result always lands: success refreshes the
    // sample, failure marks the tail unread so a prior healthy sample
    // cannot yield clean, and a run that never sampled identity health
    // reports it unknown, never clean.
    scheduling.sync_identity_health_result(metrics::kernel_control(session));
    scheduling.sync_newcomer_stats(engine, crate::attach::monotonic_ns());
    // Findings always warn; a clean or unavailable detector is diagnostics.
    // Measured ring loss always warns too: produced/consumed/dropped are
    // never silent.
    let ring_accounts = engine.capture_facts().ring_readings().accounts();
    if capture_diagnostics_on()
        || scheduling.longrun_has_findings(loop_event_loss.is_some())
        || ring_accounts.has_loss()
    {
        let _ = crate::sink::try_stderr_line(&scheduling.longrun_line(loop_event_loss.is_some()));
        if let Some(line) = crate::ring_accounting::loop_end_line(&ring_accounts) {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
    // The table's end-of-capture census: diagnostics only, never on
    // the findings path above.
    if capture_diagnostics_on() {
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: capture end: {}",
            engine.handle_table().diagnostic_line()
        ));
    }
    watch_stop_ns
}

/// One quiesce poll over the discovery ring: items stage in order until
/// the shared allowance is full; the first record past the cap stays unread
/// and sets `overflow`, after which the caller stops polling discovery.
pub(super) fn stage_quiesced_from_ring(
    discovery_drain: &mut crate::events::OwnedDiscoveryDrain,
    records: &mut Vec<p11scope_ebpf_common::DiscoveryRecord>,
    malformed: &mut u64,
    cap: usize,
    overflow: &mut bool,
) {
    stage_quiesced_discovery_items(
        discovery_drain,
        |drain| drain.dequeue(),
        |drain| {
            let positions = crate::events::discovery_drain_positions(drain);
            positions.producer == positions.consumer
        },
        records,
        malformed,
        cap,
        overflow,
    );
}

/// The settlement of a failed quiesce: the owned run finishes with the
/// loop's real end.
pub(super) fn settle_after_quiesce_error(
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    end: CaptureEnd,
    interrupted: &SignalState,
) -> Result<()> {
    match owned {
        Some(owned) => {
            let settled = owned.finish(engine, session, end, interrupted);
            // A quiesce failure never reaches the terminal print: name a
            // handed-back survivor here.
            emit_stored_handoff_note(owned);
            settled
        }
        None => Ok(()),
    }
}

/// Detaches the producers; a second SIGINT cuts the wait short.
pub(super) fn detach_capture_producers(
    session: &mut Session,
    interrupted: &SignalState,
    poll_terminal_cancellation: &impl Fn(),
) -> Result<()> {
    poll_terminal_cancellation();
    let result = session.detach_producers_driven(
        || {
            poll_terminal_cancellation();
            interrupted.second_sigint_seen()
        },
        terminal_diagnostics().as_mut(),
    );
    poll_terminal_cancellation();
    result
}

/// Accounts the terminal discovery drain. A typed fatal is named, the plan
/// is conservatively marked changed (earlier quanta may already have
/// committed), and the same accounting runs before the outcome (fatal
/// included) returns. A non-fatal error still stops the terminal.
pub(super) fn terminal_discovery_outcome(
    engine: &mut Engine,
    drained: Result<bool>,
    terminal_gap_due: bool,
    post_q_discovery: bool,
    consumers: &mut CaptureConsumers<'_>,
    phase_start: Instant,
) -> Result<(bool, Option<ObserverFatal>)> {
    let outcome = match drained {
        Ok(changed) => {
            if terminal_gap_due {
                engine.note_terminal_discovery_failure();
            }
            (changed, None)
        }
        Err(error) => {
            let fatal = error.downcast::<ObserverFatal>()?;
            let fatal = terminal_discovery_fatal_after_gap(engine, terminal_gap_due, fatal);
            (true, Some(fatal))
        }
    };
    note_post_q_record(
        &mut consumers.stop_quiescence.post_q_discovery,
        crate::bpf_maps::rings::discovery::LABEL,
        post_q_discovery,
    );
    consumers.scheduling.add_phase(
        SchedulingPhase::Discovery,
        crate::clock::elapsed(&phase_start),
    );
    consumers.scheduling.add_phase(
        SchedulingPhase::DiscoveryTerminal,
        crate::clock::elapsed(&phase_start),
    );
    Ok(outcome)
}

/// A staged child that already exited is reaped before the seal, so the
/// sealed disposition and the process exit agree on its natural status; a
/// live child stays staged for the outer commit.
pub(super) fn reap_staged_child_before_seal(owned: Option<&mut Owned>) {
    if let Some(owned) = owned {
        reap_exited_staged_handoff_before_seal(
            &mut owned.pending_handoff,
            &mut owned.handoff_note,
            &mut owned.exit_code,
            &mut owned.still_running,
        );
    }
}

/// The gap a failed terminal step files in the report's `skipped` list.
pub(super) fn push_discovery_unavailable(evidence: &mut render::Evidence) {
    evidence.skipped.push(crate::render::SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    });
}

/// An unsettled child (settlement failed) forces PARTIAL;
/// `run_tree_handed_back` stays present (it was measured before
/// settlement) even though the child flag is absent.
pub(super) fn note_unsettled_child(
    evidence: &mut render::Evidence,
    engine: &mut Engine,
    owned: Option<&Owned>,
) {
    if owned.is_some_and(|owned| owned.settlement_unknown) {
        push_discovery_unavailable(evidence);
        evidence.run_tree_handed_back = Some(engine.run_tree_handed_back());
    }
}

/// The timing and pidcache lines that close a sealed capture.
pub(super) fn emit_seal_summaries(
    engine: &mut Engine,
    evidence: &render::Evidence,
    poll_terminal_cancellation: &impl Fn(),
) {
    let summaries = timing_summary_lines(&evidence.scheduling);
    poll_terminal_cancellation();
    emit_timing_summaries(&evidence.scheduling, &summaries);
    emit_pidcache_stats(engine);
}
