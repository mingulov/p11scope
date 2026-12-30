//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs

use super::*;

// Proof service follows the existing discovery cadence. Both sides of the
// complete tick share the actual frame's ticket and ordinary discovery budget.
pub(super) fn with_trace_identity_frame<S: crate::attach::detailed_identity::TraceIo, T>(
    engine: &mut Engine,
    session: &mut S,
    pass: Option<DiscoveryPass>,
    identities: &mut Option<crate::trace_identity::TraceIdentityStore>,
    tick: impl FnOnce(
        &mut Engine,
        &mut S,
        &mut Option<crate::trace_identity::TraceIdentityStore>,
    ) -> Result<T>,
) -> Result<T> {
    if !matches!(pass, Some(DiscoveryPass::Frame)) || identities.is_none() {
        return tick(engine, session, identities);
    }
    engine.with_trace_frame(session, |engine, session, work| {
        if let Some(store) = identities.as_mut() {
            engine.service_trace_images(session, work, |receipt| {
                let _ = store.admit(receipt);
            });
        }
        let result = tick(engine, session, identities);
        if let Some(store) = identities.as_mut() {
            // The scheduler refuses expired/exhausted/closed work. This second
            // service cannot create a new allowance or repair an earlier row.
            engine.service_trace_images(session, work, |receipt| {
                let _ = store.admit(receipt);
            });
        }
        result
    })
}

pub(super) fn begin_trace_identity_stop<S: crate::attach::detailed_identity::TraceIo>(
    engine: &mut Engine,
    session: &S,
    identities: &mut Option<crate::trace_identity::TraceIdentityStore>,
    terminal: &mut Option<crate::attach::detailed_identity::TraceWorkTicket>,
    remaining: Duration,
) {
    if identities.is_some() && terminal.is_none() {
        *terminal = Some(engine.begin_trace_terminal_work(remaining));
    }
    service_trace_identity_terminal(engine, session, identities, terminal);
}

pub(super) fn service_trace_identity_terminal<S: crate::attach::detailed_identity::TraceIo>(
    engine: &mut Engine,
    session: &S,
    identities: &mut Option<crate::trace_identity::TraceIdentityStore>,
    terminal: &mut Option<crate::attach::detailed_identity::TraceWorkTicket>,
) {
    if let (Some(store), Some(work)) = (identities.as_mut(), terminal.as_mut()) {
        engine.service_trace_images(session, work, |receipt| {
            let _ = store.admit(receipt);
        });
    }
}

/// An operator stop that lands inside a best-effort (`auto`) pause cycle
/// cancels it with a lifecycle error; that is a signal end, not a capture
/// failure. Returns `true` when the step hands back so the loop observes the
/// stop and still writes the report: the stop is pending, the failure is a
/// lifecycle one, and the coordinator closed the attempt as one counted
/// partial, which it does only under `auto`. Required (`always`) pauses keep
/// refusing: the caller propagates the failure. The failure text is still
/// emitted on hand-back, so a lifecycle failure that merely coincided with
/// the stop (a resume or authorization-read failure) is never dropped
/// silently.
pub(super) fn hand_back_cancelled_cycle(
    coordinator: &mut PauseCoordinator,
    error: &PauseError,
    cancelled: bool,
) -> bool {
    if !(cancelled && error.lifecycle()) || !coordinator.note_cancelled_cycle() {
        return false;
    }
    // The pause error chain can quote target-named records; escape at this
    // terminal boundary as `retire_pause_policy` does.
    emit_capture_diagnostic(&format!(
        "p11scope: pause: {}; the run ends on the stop and reports pause: partial",
        render::escape_controls(&error.to_string())
    ));
    true
}

/// The post-release revalidation step of an owned run, generic over the
/// pause I/O so `run_owned` and the held-child tests run the same code. A
/// lifecycle failure ends the run (the caller finishes the capture with the
/// error), except a stop-cancelled `auto` cycle: the first hold right after
/// release is serviced here, so the same hand-back as a capture tick applies
/// and the capture loop then ends on the stop with its report. A nonfatal
/// failure is retired as a capture tick retires it (`auto`: partial;
/// `always`: collected unpaused and counted unavailable).
pub(super) fn post_release_pass(
    coordinator: &mut PauseCoordinator,
    io: &mut impl PauseIo,
) -> Result<()> {
    if let Err(error) = coordinator.revalidate_after_release(io) {
        let cancelled = io.cancelled().unwrap_or(false);
        if hand_back_cancelled_cycle(coordinator, &error, cancelled) {
            return Ok(());
        }
        let always = error.required() && !error.lifecycle();
        if error.lifecycle() {
            coordinator.note_failed_cycle(cancelled);
        }
        retire_pause_policy(error)?;
        if always {
            coordinator.note_unavailable();
        }
    }
    Ok(())
}

/// Stashes the session's ring readings in the engine for the per-ring
/// cross-check: kernel submitted totals plus userspace consumed totals
/// and ring positions, read together so the triple is contemporaneous.
/// Best effort like every diagnostic read: a failed produced read keeps
/// the prior stash instead of zeroing it, and files the live cross-check
/// stale instead of silently keeping it.
pub(super) fn note_session_ring_reading(engine: &mut Engine, session: &Session) {
    match session.produced_snapshot() {
        Ok(produced) => {
            engine.note_ring_reading(produced, session.ring_consumed(), session.ring_positions());
        }
        Err(_) => engine.note_ring_reading_failed(),
    }
}

/// Stashes the session's terminal ring reading and reports the
/// acquisition outcome for the seal: the [`Session`] caller of
/// [`terminal_ring_outcome_from`].
pub(super) fn note_terminal_ring_reading(
    engine: &mut Engine,
    session: &Session,
) -> TerminalRingOutcome {
    terminal_ring_outcome_from(
        session.produced_snapshot(),
        engine,
        session.ring_consumed(),
        session.ring_positions(),
    )
}

/// The terminal ring acquisition's outcome: fresh measured evidence, or
/// a stale or skewed cross-check the seal files instead of certifying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TerminalRingOutcome {
    /// The final produced read was accepted and the triple conserves.
    Fresh,
    /// The final produced read failed; the stash is the prior triple,
    /// explicitly stale.
    StaleRead,
    /// The final produced snapshot regressed; the prior triple was
    /// retained instead of mixing old produced with new consumed.
    StaleRegression,
    /// The stashed triple shows consumed plus queued above produced on
    /// a measured ring: counter skew, not an unexplained count.
    Skewed,
}

/// Folds one terminal produced-read result into the engine's ring stash
/// and reports the acquisition outcome for the seal. The [`Session`]
/// wrapper is the production caller; tests inject the read result
/// directly through this seam.
pub(super) fn terminal_ring_outcome_from(
    read: Result<crate::attach::ProducedSnapshot>,
    engine: &mut Engine,
    consumed: crate::ring_accounting::RingConsumed,
    positions: crate::ring_accounting::RingPositions,
) -> TerminalRingOutcome {
    let Ok(produced) = read else {
        return TerminalRingOutcome::StaleRead;
    };
    if !engine.note_terminal_ring_reading(produced, consumed, positions) {
        return TerminalRingOutcome::StaleRegression;
    }
    if engine.terminal_ring_skewed() {
        return TerminalRingOutcome::Skewed;
    }
    TerminalRingOutcome::Fresh
}

/// Files a stale or skewed terminal ring cross-check on published
/// evidence: PARTIAL via the `skipped` cause with the existing generic
/// vocabulary, like every terminal seal failure, with the specific
/// cross-check named on stderr. A fresh outcome files nothing.
pub(super) fn apply_terminal_ring_outcome(
    evidence: &mut render::Evidence,
    outcome: TerminalRingOutcome,
) {
    let detail = match outcome {
        TerminalRingOutcome::Fresh => return,
        TerminalRingOutcome::StaleRead => {
            "the final produced-counter read failed; the published account is the prior reading"
        }
        TerminalRingOutcome::StaleRegression => {
            "the final produced snapshot regressed; the published account retains the prior triple"
        }
        TerminalRingOutcome::Skewed => {
            "userspace consumed more than the kernel submitted; the cross-check is skewed"
        }
    };
    evidence.skipped.push(render::SkippedOut {
        name: "discovery subject".into(),
        reason: crate::report_reasons::DISCOVERY_UNAVAILABLE.into(),
    });
    emit_capture_diagnostic(&format!(
        "p11scope: final ring cross-check filed stale: {detail}"
    ));
}

pub(super) fn reduce_profile_event(
    domain: u64,
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    scope: &Scope,
    ev: p11scope_ebpf_common::Event,
) -> Result<()> {
    tracker.check_root_event(domain, ev.root_affiliation)?;
    if !observe_fork(domain, tracker, state, scope, &ev)
        && let Some(process) = identify_tracked(domain, tracker, state, &ev)
        && state.observe_process(process, &ev)
    {
        stash_pseudonym_counter(tracker, state, process);
    }
    Ok(())
}

/// Per-drain cap on exit taps examined for retirement; the rest
/// carry over to the next drain, keeping retire work inside the
/// drain tick wall.
pub(super) const EXIT_RETIRE_PER_DRAIN_BUDGET: usize = 1024;

/// Moves engine-tapped exits into the tracker, stamped with the
/// EVENTS producer position read at transfer time. Only what fits
/// moves; the rest stays queued on the engine for the next tick.
pub(super) fn transfer_exit_taps(
    engine: &mut Engine,
    tracker: &mut process::Tracker,
    events_producer: usize,
) {
    let taps = engine.take_exit_taps(tracker.exit_tap_space());
    tracker.note_exit_taps(taps, events_producer);
    // The exits retired since the last transfer hand their call counts
    // to the engine's exit-rescan records.
    engine.settle_exit_rescans(tracker.take_exit_call_tallies());
}

/// Retires transferred exits due at the drain's current EVENTS ring
/// positions: past-tap exits free their processes' semantic rows in
/// one batch. Runs at the end of every profile/trace EVENTS drain,
/// live and terminal alike. `final_drain` is the end-of-run mode:
/// unmatched exits drop counted on first look, since no later record
/// can admit a match; mid-run drains retry them instead.
pub(super) fn retire_due_exits<S: crate::events::BoundedRecordSource>(
    drain: &crate::events::EventDrain<S>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    final_drain: bool,
) {
    let positions = crate::events::event_drain_positions(drain);
    let due = tracker.retire_exits_due(
        positions.consumer,
        positions.producer,
        EXIT_RETIRE_PER_DRAIN_BUDGET,
        final_drain,
    );
    if !due.is_empty() {
        state.retire_processes(&due);
    }
}

/// End-of-run retire: retires due exits until nothing is due. A single
/// 1024-budget pass would strand the rest with no later drain to carry
/// them, leaving dead processes "still open". Runs in final-drain mode,
/// so an unmatched block ahead of tracked exits drops (counted) instead
/// of stalling the loop. Stops early only when a pass makes no progress
/// (only not-yet-due exits remain). Terminal drains only; live drains
/// carry over to the next tick by design.
pub(super) fn retire_due_exits_until_quiescent<S: crate::events::BoundedRecordSource>(
    drain: &crate::events::EventDrain<S>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
) {
    loop {
        let before = (
            tracker.pending_exit_taps(),
            tracker.pending_exit_marks(),
            tracker.exit_gap_counts(),
        );
        retire_due_exits(drain, state, tracker, true);
        let after = (
            tracker.pending_exit_taps(),
            tracker.pending_exit_marks(),
            tracker.exit_gap_counts(),
        );
        if after.0 == 0 && after.1 == 0 {
            break;
        }
        // No progress: only not-yet-due exits remain (a later drain
        // owns them — at terminal, a giant backlog's; never spin).
        if after == before {
            break;
        }
    }
}

/// Terminal exit reap: after the terminal EVENTS drain, moves every
/// remaining engine-tapped exit into the tracker and retires until
/// nothing is due. Loops transfer+retire because one transfer only
/// moves what fits the tracker's free space and one retire only
/// examines one budget — with no later drain, either leftover would
/// strand dead processes "still open". Stops early only when a round
/// makes no progress (only not-yet-due exits remain). Terminal only.
pub(super) fn terminal_exit_reap(
    engine: &mut Engine,
    session: &mut Session,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
) {
    loop {
        let Ok(positions) = session.event_drain_positions() else {
            break;
        };
        let engine_before = engine.exit_tap_stats().0;
        transfer_exit_taps(engine, tracker, positions.producer);
        let Ok(drain) = session.event_drain() else {
            break;
        };
        retire_due_exits_until_quiescent(drain, state, tracker);
        if engine.exit_tap_stats().0 == 0
            && tracker.pending_exit_taps() == 0
            && tracker.pending_exit_marks() == 0
        {
            break;
        }
        // The transfer moved nothing and the retire quiesced: the
        // tracker is full of not-yet-due exits. Never spin.
        if engine.exit_tap_stats().0 == engine_before {
            break;
        }
    }
    // The final retire's tallies reach the exit-rescan records, and
    // every record still pending gets its one final exit proof.
    engine.finalize_exit_rescans(tracker.take_exit_call_tallies());
    // A CALL the EVENTS ring lost never reached any tally: with any loss
    // (or an unread loss cell) no per-process count is exact.
    if metrics::lost_events(session).map_or(true, |lost| lost > 0) {
        engine.forget_exit_rescan_counts();
    }
}

/// Whether calls may still stand in the ring after a poll. In the last reading
/// that is so behind a record that was begun and not finished: nobody comes
/// back for them. A live reading comes back, and must not spin on that record.
fn calls_may_remain<S: crate::events::BoundedRecordSource>(
    drain: &crate::events::EventDrain<S>,
    quantum: Option<usize>,
    may_remain: bool,
) -> bool {
    may_remain
        || (quantum == crate::events::poll_quantum(true)
            && crate::events::events_head_pending(drain))
}

pub(super) fn drain_profile_events<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    quantum: Option<usize>,
) -> Result<(u64, bool)> {
    let domain = drain.domain_id();
    let mut failure = None;
    let may_remain = drain.poll(quantum, |ev| {
        if let Err(error) = reduce_profile_event(domain, tracker, state, scope, ev) {
            failure = Some(error);
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    if let Some(error) = failure {
        return Err(error);
    }
    retire_due_exits(drain, state, tracker, false);
    let may_remain = calls_may_remain(drain, quantum, may_remain);
    Ok((drain.take_malformed_delta(), may_remain))
}

/// Proven-Q profile drain: reads to the producer `stop` position observed
/// at Q in bounded quanta. Returns the malformed delta and whether a
/// post-Q record was observed (the invariant violation).
pub(super) fn drain_profile_events_to_position<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    stop: usize,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
) -> Result<(u64, bool)> {
    let domain = drain.domain_id();
    let mut failure = None;
    let mut post_q_record = false;
    loop {
        let (post_q, backlog) = crate::events::poll_events_to_position(
            drain,
            stop,
            Some(crate::events::TERMINAL_DRAIN_BOUND),
            |ev| {
                if let Err(error) = reduce_profile_event(domain, tracker, state, scope, ev) {
                    failure = Some(error);
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )?;
        post_q_record |= post_q;
        if failure.is_some() || !backlog {
            break;
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    retire_due_exits(drain, state, tracker, false);
    Ok((drain.take_malformed_delta(), post_q_record))
}

/// Proven-Q trace drain: reads to the producer `stop` position observed
/// at Q in bounded quanta. The live line limit does not stop it: past the
/// limit lines are unemitted but still observed into semantics, so the
/// report covers activity up to Q. Returns the malformed delta and whether
/// a post-Q record was observed (the invariant violation).
#[allow(clippy::too_many_arguments)]
pub(super) fn drain_trace_events_to_position<S: crate::events::BoundedRecordSource, W: Write>(
    drain: &mut crate::events::EventDrain<S>,
    stop: usize,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    #[cfg(feature = "h6-reexec-diagnostic")] diagnostic: Option<
        &crate::attach::reexec_diagnostic::Diagnostic,
    >,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<(u64, bool)> {
    let mut write_error = None;
    let mut reduction_error = None;
    let mut post_q_record = false;
    let domain = drain.domain_id();
    loop {
        let (post_q, backlog) = crate::events::poll_events_to_position(
            drain,
            stop,
            Some(crate::events::TERMINAL_DRAIN_BOUND),
            |ev| {
                if let Err(error) = reduce_trace_event_with_identities(
                    domain,
                    (
                        &mut *(remaining),
                        &mut *(state),
                        &mut *(tracker),
                        scope,
                        &mut *(tracer),
                    ),
                    identities,
                    #[cfg(feature = "h6-reexec-diagnostic")]
                    diagnostic,
                    (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
                    &mut write_error,
                    ev,
                ) {
                    reduction_error = Some(error);
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            },
        )?;
        post_q_record |= post_q;
        if reduction_error.is_some() || !backlog {
            break;
        }
    }
    combine_trace_errors(reduction_error.map_or(Ok(()), Err), write_error)?;
    retire_due_exits(drain, state, tracker, false);
    Ok((drain.take_malformed_delta(), post_q_record))
}

/// Drains what the ring buffer currently holds — one quantum on the live
/// ring, whole after detach — rendering and emitting one line per completed
/// call. Returns the per-poll malformed-record delta from this drain, to
/// accumulate at the call site.
#[allow(clippy::too_many_arguments)]
pub(super) fn drain_trace_events<W: Write>(
    session: &mut Session,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    acc: &mut SchedulingAccumulator,
    should_yield: &mut impl FnMut() -> bool,
    bound: EventsDrainBound<'_>,
) -> Result<u64> {
    let (terminal, quiesced) = match bound {
        EventsDrainBound::Live => (session.producers_detached(), None),
        EventsDrainBound::Terminal => (true, None),
        EventsDrainBound::Quiesced {
            events_q,
            post_q_record,
        } => (true, Some((events_q, post_q_record))),
    };
    #[cfg(feature = "h6-reexec-diagnostic")]
    let reexec_diagnostic = session.reexec_diagnostic();
    let drain = session.event_drain()?;
    if let Some((events_q, post_q_record)) = quiesced {
        let phase_start = crate::clock::now();
        let span_start = crate::attach::monotonic_ns();
        let drained = drain_trace_events_to_position(
            drain,
            events_q,
            remaining,
            state,
            tracker,
            scope,
            tracer,
            identities,
            #[cfg(feature = "h6-reexec-diagnostic")]
            reexec_diagnostic.as_ref(),
            stdout,
            stdout_open,
            out_file,
        );
        acc.span_stage(
            crate::timing::StageKind::Drain,
            "drain_trace_q",
            span_start,
            crate::attach::monotonic_ns(),
        );
        let (malformed, post_q) = drained?;
        *post_q_record |= post_q;
        acc.add_phase(SchedulingPhase::Drain, crate::clock::elapsed(&phase_start));
        acc.note_drain_at(crate::clock::now());
        acc.note_terminal_drain(false);
        return Ok(malformed);
    }
    let budget = ReadyBudget::tick();
    let phase_start = crate::clock::now();
    let span_start = crate::attach::monotonic_ns();
    let polled = poll_ready(
        terminal,
        &budget,
        crate::events::LIVE_POLL_QUANTUM,
        should_yield,
        || {
            select_and_drain_events(
                &mut *drain,
                |_: &crate::events::OwnedDrain| crate::events::poll_quantum(terminal),
                |drain, quantum| {
                    drain_trace_events_from_with_identities(
                        drain,
                        (
                            &mut *(remaining),
                            &mut *(state),
                            &mut *(tracker),
                            scope,
                            &mut *(tracer),
                        ),
                        identities,
                        #[cfg(feature = "h6-reexec-diagnostic")]
                        reexec_diagnostic.as_ref(),
                        (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
                        quantum,
                    )
                },
            )
        },
    );
    acc.span_stage(
        crate::timing::StageKind::Drain,
        if terminal {
            "drain_trace_terminal"
        } else {
            "drain_trace_live"
        },
        span_start,
        crate::attach::monotonic_ns(),
    );
    let outcome = polled?;
    acc.add_phase(SchedulingPhase::Drain, crate::clock::elapsed(&phase_start));
    acc.note_drain_at(crate::clock::now());
    if terminal {
        acc.note_terminal_drain(outcome.may_remain);
    } else {
        acc.note_live_drain(&outcome);
    }
    Ok(outcome.malformed)
}

pub(super) fn combine_trace_errors(
    reduction: Result<()>,
    write_error: Option<anyhow::Error>,
) -> Result<()> {
    match (reduction, write_error) {
        (Ok(()), None) => Ok(()),
        (Err(error), None) | (Ok(()), Some(error)) => Err(error),
        (Err(reduction), Some(output)) => {
            Err(reduction.context(format!("trace output also failed: {output:#}")))
        }
    }
}

// Existing cfg(test) history/root-fence drivers have no identity store. Keep
// their conservative entrypoints forwarding to the same actual reducer.
pub(super) type TraceEventConsumers<'remaining, 'state, 'tracker, 'scope, 'tracer> = (
    &'remaining mut Option<u64>,
    &'state mut semantics::State,
    &'tracker mut process::Tracker,
    &'scope Scope,
    &'tracer mut trace::Tracer,
);

pub(super) type TraceEventOutputs<'stdout, 'open, 'file, W> = (
    &'stdout mut dyn Write,
    &'open mut bool,
    &'file mut Option<W>,
);

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn reduce_trace_event<W: Write>(
    domain: u64,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    write_error: &mut Option<anyhow::Error>,
    ev: p11scope_ebpf_common::Event,
) -> Result<()> {
    reduce_trace_event_with_identities(
        domain,
        (
            &mut *(remaining),
            &mut *(state),
            &mut *(tracker),
            scope,
            &mut *(tracer),
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
        write_error,
        ev,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn drain_trace_events_from<S: crate::events::BoundedRecordSource, W: Write>(
    drain: &mut crate::events::EventDrain<S>,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    quantum: Option<usize>,
) -> Result<(u64, bool)> {
    drain_trace_events_from_with_identities(
        drain,
        (
            &mut *(remaining),
            &mut *(state),
            &mut *(tracker),
            scope,
            &mut *(tracer),
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
        quantum,
    )
}

pub(super) fn reduce_trace_event_with_identities<W: Write>(
    domain: u64,
    (remaining, state, tracker, scope, tracer): TraceEventConsumers<'_, '_, '_, '_, '_>,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    #[cfg(feature = "h6-reexec-diagnostic")] diagnostic: Option<
        &crate::attach::reexec_diagnostic::Diagnostic,
    >,
    (stdout, stdout_open, out_file): TraceEventOutputs<'_, '_, '_, W>,
    write_error: &mut Option<anyhow::Error>,
    ev: p11scope_ebpf_common::Event,
) -> Result<()> {
    tracker.check_root_event(domain, ev.root_affiliation)?;
    tracer.count_raw_call(&ev);
    if observe_fork(domain, tracker, state, scope, &ev) {
        return Ok(());
    }
    let process = identify_tracked(domain, tracker, state, &ev);
    if write_error.is_some() {
        #[cfg(feature = "h6-reexec-diagnostic")]
        if ev.event_type == p11scope_ebpf_common::event_type::CALL
            && let Some(diag) = diagnostic
        {
            diag.trace_observation(process.is_some(), false, true, false, *stdout_open);
        }
        if let Some(process) = process
            && state.observe_process(process, &ev)
        {
            stash_pseudonym_counter(tracker, state, process);
        }
    } else {
        let mut moved = false;
        let (attempted, error) = emit_bounded_trace_event(
            remaining,
            || match process {
                Some(process) => {
                    let executable = identities
                        .map(|store| store.lookup(process, ev.ts_ns))
                        .unwrap_or_else(|| {
                            crate::trace_identity::TraceExecutableView::unknown(
                                crate::trace_identity::TraceIdentityUnknown::NotSeeded,
                            )
                        });
                    let (line, counter_moved) =
                        tracer.on_event_process_with_executable(&ev, process, state, executable);
                    moved = counter_moved;
                    line
                }
                None => tracer.on_rejected_history(&ev),
            },
            stdout,
            stdout_open,
            out_file,
        );
        #[cfg(feature = "h6-reexec-diagnostic")]
        if ev.event_type == p11scope_ebpf_common::event_type::CALL
            && let Some(diag) = diagnostic
        {
            diag.trace_observation(
                process.is_some(),
                attempted,
                false,
                error.is_some(),
                *stdout_open,
            );
        }
        *write_error = error;
        if let Some(process) = process {
            // A printed line already reduced inside the render closure
            // (`moved` reports whether its counter moved); an
            // unattempted line reduces here instead.
            let counter_moved =
                (attempted && moved) || (!attempted && state.observe_process(process, &ev));
            if counter_moved {
                stash_pseudonym_counter(tracker, state, process);
            }
        }
    }
    Ok(())
}

pub(super) fn drain_trace_events_from_with_identities<
    S: crate::events::BoundedRecordSource,
    W: Write,
>(
    drain: &mut crate::events::EventDrain<S>,
    (remaining, state, tracker, scope, tracer): TraceEventConsumers<'_, '_, '_, '_, '_>,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    #[cfg(feature = "h6-reexec-diagnostic")] diagnostic: Option<
        &crate::attach::reexec_diagnostic::Diagnostic,
    >,
    (stdout, stdout_open, out_file): TraceEventOutputs<'_, '_, '_, W>,
    quantum: Option<usize>,
) -> Result<(u64, bool)> {
    let mut write_error = None;
    let mut reduction_error = None;
    let domain = drain.domain_id();
    let may_remain = drain.poll(quantum, |ev| {
        if let Err(error) = reduce_trace_event_with_identities(
            domain,
            (
                &mut *(remaining),
                &mut *(state),
                &mut *(tracker),
                scope,
                &mut *(tracer),
            ),
            identities,
            #[cfg(feature = "h6-reexec-diagnostic")]
            diagnostic,
            (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
            &mut write_error,
            ev,
        ) {
            reduction_error = Some(error);
            return ControlFlow::Break(());
        }
        // Live only: the last permitted line ends the capture, and what is
        // still queued waits for the post-detach terminal drain, which reads
        // the ring whole for semantics regardless of the limit.
        if quantum.is_some() && matches!(*remaining, Some(0)) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    combine_trace_errors(reduction_error.map_or(Ok(()), Err), write_error)?;
    retire_due_exits(drain, state, tracker, false);
    // A reached live limit owns no more live work: the readiness loop must
    // not re-poll past it, and the terminal drain owns the remainder.
    let live_limited = quantum.is_some() && matches!(*remaining, Some(0));
    let may_remain = calls_may_remain(drain, quantum, may_remain && !live_limited);
    Ok((drain.take_malformed_delta(), may_remain))
}
