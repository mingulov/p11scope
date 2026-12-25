//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

/// Stop-gate quiescence state for the Detailed terminal path: the capture
/// runs, requests the stop, then either observes quiescence (Q) or exhausts
/// its owner budget without proof.
#[allow(dead_code)] // Running/StopRequested name the pre-poll phases for later stop-gate tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopState {
    Running,
    StopRequested,
    Quiesced { at: Instant },
    QuiescenceUnproven { waited: Duration },
}

impl StopGateLike for crate::attach::StopGate {
    fn request_stop(&self) {
        crate::attach::StopGate::request_stop(self);
    }
    fn quiescent(&self) -> bool {
        crate::attach::StopGate::quiescent(self)
    }
}

/// Requests the stop, then polls `quiescent()` until Q or the owner
/// `budget` elapses, running `service` (the EVENTS/DISCOVERY drains, which
/// admit no producers) between polls. The clock is injected so ordinary
/// tests drive the budget without sleeping.
pub(crate) fn quiesce_with(
    gate: &impl StopGateLike,
    budget: Duration,
    mut service: impl FnMut(),
    mut now: impl FnMut() -> Instant,
) -> StopState {
    gate.request_stop();
    let start = now();
    loop {
        if gate.quiescent() {
            return StopState::Quiesced { at: now() };
        }
        let waited = now().saturating_duration_since(start);
        if waited >= budget {
            return StopState::QuiescenceUnproven { waited };
        }
        service();
    }
}

/// Owner stop budget (plan 2026-09-23): the quiescence wait ends after 5 s
/// without proof, and the stop is reported as `QuiescenceUnproven` keeping
/// the existing PARTIAL evidence.
pub(crate) const STOP_QUIESCE_BUDGET: Duration = Duration::from_secs(5);

/// The producer positions read at Q: both terminal drains stop here, in
/// bounded quanta. `None` is unproven quiescence, which keeps today's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TerminalQuiescence {
    pub(crate) events_q: usize,
    pub(crate) discovery_q: usize,
}

/// Which bound an EVENTS drain runs under. The live tick passes `Live`;
/// the terminal drain passes `Terminal` on unproven quiescence (today's
/// path: one explicitly bounded poll) or `Quiesced` on proven Q (drain to
/// the Q positions, flagging a post-Q record through the latched bool).
pub(crate) enum EventsDrainBound<'a> {
    Live,
    Terminal,
    Quiesced {
        events_q: usize,
        post_q_record: &'a mut bool,
    },
}

/// Named reason for the post-Q invariant violation: a record past the Q
/// positions after proven quiescence. The report stays PARTIAL (the kept
/// unproven marker); this names the concrete violation on stderr.
pub(crate) const POST_Q_RECORD_REASON: &str =
    "post-quiescence record past the Q positions (ungated writer)";

/// Reports the post-Q invariant violation for one ring: PARTIAL with the
/// named reason. The terminal evidence is already PARTIAL via the kept
/// unproven marker; the reason says which ring broke quiescence.
fn report_post_q_record(ring: &str) {
    let _ = crate::sink::try_stderr_line(&format!(
        "p11scope: terminal {ring} drain: {POST_Q_RECORD_REASON}"
    ));
}

/// Routes one ring's post-Q result into the terminal evidence: the named
/// stderr reason plus the published flag that keeps `drain_proven` false
/// (owner ruling B). The flag is sticky: a later clean quantum never
/// clears it.
pub(super) fn note_post_q_record(flag: &mut bool, ring: &str, crossed: bool) {
    if crossed {
        report_post_q_record(ring);
        *flag = true;
    }
}

/// The terminal quiesce step's outcome: the Q positions (proven Q only)
/// and the published stop-gate evidence.
pub(super) type QuiesceOutcome = (Option<TerminalQuiescence>, render::StopQuiescence);

/// The published stop-gate outcome for a terminal `StopState`. Only
/// `Quiesced` is a proven Q; the post-Q flags start clear and the
/// terminal drains set them.
pub(crate) fn stop_quiescence_for(state: StopState) -> render::StopQuiescence {
    render::StopQuiescence {
        state: match state {
            StopState::Quiesced { .. } => render::QuiescenceState::Proven,
            StopState::QuiescenceUnproven { .. } => render::QuiescenceState::Unproven,
            StopState::Running | StopState::StopRequested => render::QuiescenceState::NotReached,
        },
        post_q_events: false,
        post_q_discovery: false,
    }
}

/// The operator-visible line for unproven quiescence: the stop waited
/// out its owner budget with calls still in flight (a leaked admission
/// stalls here for the full budget with no other symptom).
pub(super) fn quiescence_unproven_line(waited: Duration, in_flight: u64) -> String {
    format!(
        "p11scope: terminal quiescence unproven after {waited:?}, {in_flight} calls still in flight"
    )
}

/// Reports an unproven quiescence on the operator-visible path. No
/// report-schema change: a `stop_quiescence` report field belongs to a
/// later task.
pub(super) fn report_quiescence_unproven(waited: Duration, in_flight: u64) {
    let _ = crate::sink::try_stderr_line(&quiescence_unproven_line(waited, in_flight));
}

pub(super) fn finish_capture_with<C, T>(
    context: &mut C,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    loop_gap: impl FnOnce(&mut C),
    finish: impl FnOnce(&mut C, Result<CaptureEnd, ObserverFatal>) -> Result<CaptureEnd>,
    detach: impl FnOnce(&mut C) -> Result<()>,
    terminal: impl FnOnce(&mut C, CaptureEnd, bool) -> Result<T>,
) -> Result<T> {
    // Quiesce-then-publish: the terminal drain, snapshot and publication
    // run BEFORE the producers detach, so the report never waits on link
    // teardown. The flag says detach has not run yet; quiescence reaches
    // the terminal callback through its captured `TerminalQuiescence`.
    let loop_error = match loop_result {
        Ok(end) => {
            match finish(context, Ok(end)) {
                Ok(end) => {
                    let terminal_result = terminal(context, end, false);
                    let detach_result = detach(context);
                    return combine_detach(terminal_result, detach_result);
                }
                Err(finish_error) => {
                    // The child disposition is unknown (settlement failed)
                    // or pause cleanup failed: the report still seals from
                    // what was captured (the terminal reads the settlement
                    // flag for unknown status), then detach runs, and every
                    // error is kept for the nonzero exit.
                    let terminal_result = terminal(context, end, false);
                    let detach_result = detach(context);
                    return Err(combine_quiesce_failure(
                        finish_error,
                        Ok(()),
                        Some(terminal_result.map(|_| ())),
                        detach_result,
                    ));
                }
            }
        }
        Err(loop_error) => loop_error,
    };
    // A failed capture loop behind a successful quiescence still seals
    // what was captured, signalled or not: calls happened, so the report
    // shows them and the run's error names what failed. Settlement runs
    // as an error end first; a failed settlement seals with child status
    // unknown instead of suppressing the report. The loop error stays the
    // outer error, so the exit status still reports it.
    loop_gap(context);
    let finish_result = finish(context, Ok(CaptureEnd::Error));
    let published = terminal(context, CaptureEnd::Error, false).map(|_| ());
    let detach_result = detach(context);
    Err(combine_quiesce_failure(
        loop_error.into_inner(),
        finish_result.map(|_| ()),
        Some(published),
        detach_result,
    ))
}

/// Typed terminal-discovery outcome: one sequence for every outcome.
/// The discovery phase always returns its partial progress — whether the
/// plan changed, the plan to synchronize — plus an optional typed fatal.
/// A fatal never takes a separate early path: the wrapper synchronizes
/// the committed plan, root/event draining and publication run from
/// partial state, and the fatal returns only after publication. Only a
/// non-fatal (generic) discovery error stops the terminal, per the owner
/// 2026-11-09 ruling.
pub(super) struct TerminalDiscoveryOutcome<'a> {
    pub(super) plan_changed: bool,
    pub(super) plan: &'a crate::plan::AttachPlan,
    pub(super) fatal: Option<ObserverFatal>,
}

/// The terminal drains of a capture. A drain that fails files its named gap on
/// the engine `engine_of` hands back; a caller cannot leave that out.
#[allow(clippy::too_many_arguments)]
pub(super) fn drain_capture_terminal<'state, C, T>(
    context: &mut C,
    consumers: &mut CaptureConsumers<'state>,
    quiesced: Option<TerminalQuiescence>,
    diagnostics: &mut dyn Write,
    discovery: impl for<'phase> FnOnce(
        &'phase mut C,
        &mut CaptureConsumers<'state>,
        Option<TerminalQuiescence>,
    ) -> Result<TerminalDiscoveryOutcome<'phase>>,
    root: impl FnOnce(
        &mut C,
        &mut CaptureConsumers<'state>,
    ) -> (Result<OriginalRootDrain>, Option<anyhow::Error>),
    drain: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<()>,
    engine_of: impl for<'context> Fn(&'context mut C) -> &'context mut Engine,
    snapshot_and_publish: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<T>,
) -> Result<T> {
    drain_capture_terminal_steps(
        context,
        consumers,
        quiesced,
        diagnostics,
        discovery,
        root,
        |context| engine_of(context).note_terminal_original_root_drain_failure(),
        drain,
        |context| engine_of(context).note_terminal_events_drain_failure(),
        snapshot_and_publish,
    )
}

/// The sequence with gap recorders of the test's own.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn drain_capture_terminal_with<'state, C, T>(
    context: &mut C,
    consumers: &mut CaptureConsumers<'state>,
    quiesced: Option<TerminalQuiescence>,
    diagnostics: &mut dyn Write,
    discovery: impl for<'phase> FnOnce(
        &'phase mut C,
        &mut CaptureConsumers<'state>,
        Option<TerminalQuiescence>,
    ) -> Result<TerminalDiscoveryOutcome<'phase>>,
    root: impl FnOnce(
        &mut C,
        &mut CaptureConsumers<'state>,
    ) -> (Result<OriginalRootDrain>, Option<anyhow::Error>),
    root_gap: impl FnOnce(&mut C),
    drain: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<()>,
    drain_gap: impl FnOnce(&mut C),
    snapshot_and_publish: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<T>,
) -> Result<T> {
    drain_capture_terminal_steps(
        context,
        consumers,
        quiesced,
        diagnostics,
        discovery,
        root,
        root_gap,
        drain,
        drain_gap,
        snapshot_and_publish,
    )
}

// Explicit phase callbacks keep the terminal sequence visible at each caller.
#[allow(clippy::too_many_arguments)]
fn drain_capture_terminal_steps<'state, C, T>(
    context: &mut C,
    consumers: &mut CaptureConsumers<'state>,
    quiesced: Option<TerminalQuiescence>,
    diagnostics: &mut dyn Write,
    discovery: impl for<'phase> FnOnce(
        &'phase mut C,
        &mut CaptureConsumers<'state>,
        Option<TerminalQuiescence>,
    ) -> Result<TerminalDiscoveryOutcome<'phase>>,
    root: impl FnOnce(
        &mut C,
        &mut CaptureConsumers<'state>,
    ) -> (Result<OriginalRootDrain>, Option<anyhow::Error>),
    root_gap: impl FnOnce(&mut C),
    drain: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<()>,
    drain_gap: impl FnOnce(&mut C),
    snapshot_and_publish: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<T>,
) -> Result<T> {
    // One sequence for every outcome: the committed plan (possibly
    // changed by earlier terminal quanta) always synchronizes before
    // root/event draining and publication, and a typed fatal returns
    // only after publication so the run exits nonzero. The seal site
    // already filed and named the gap. Generic discovery failures keep
    // stopping the terminal (owner ruling 2026-11-09: only discovery
    // stops; root/drain seal).
    let outcome = discovery(context, consumers, quiesced)?;
    if outcome.plan_changed {
        consumers.state.sync_plan(outcome.plan);
        if let Some(tracer) = consumers.tracer.as_deref_mut() {
            tracer.sync_plan(outcome.plan);
        }
    }
    let discovery_error = outcome.fatal;
    let (root_result, mut root_write_error) = root(context, consumers);
    let root_result = root_result
        .map_err(|error| combine_trace_errors(Err(error), root_write_error.take()).unwrap_err());
    // A failed original-root tail drain still seals: the gap names the
    // unfinished tail, the seal proceeds with no completed tail, and the
    // error returns after publication so the run exits nonzero.
    let mut root_error = None;
    let root_result = match root_result {
        Ok(drain) => Ok(drain),
        Err(error) => {
            root_gap(context);
            emit_capture_diagnostic(&format!(
                "p11scope: terminal original-root drain failed; sealing the report from partial state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            root_error = Some(error);
            Ok(OriginalRootDrain::Absent)
        }
    };
    let sealed = terminal_after_root(root_result, diagnostics, |(malformed, completed)| {
        *consumers.malformed_records += malformed;
        let retirement = if let Some(completed) = completed {
            apply_original_root_retirement(consumers.tracker, consumers.state, completed)
        } else {
            Ok(())
        };
        combine_trace_errors(retirement, root_write_error)?;
        // A failed terminal events drain still seals: the gap names the
        // unfinished drain, publication runs from partial state, and the
        // drain error returns so the run exits nonzero.
        match drain(context, consumers) {
            Ok(()) => snapshot_and_publish(context, consumers),
            Err(drain_error) => {
                drain_gap(context);
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal events drain failed; sealing the report from partial state: {}",
                    crate::render::escape_controls(&format!("{drain_error:#}")),
                ));
                match snapshot_and_publish(context, consumers) {
                    Ok(_) => Err(drain_error),
                    Err(publish_error) => Err(also_failed(
                        drain_error,
                        publish_error,
                        "terminal publication",
                    )),
                }
            }
        }
    });
    let sealed = match (sealed, root_error) {
        (result, None) => result,
        (Ok(_), Some(error)) => Err(error),
        (Err(sealed_error), Some(root)) => Err(also_failed(root, sealed_error, "terminal seal")),
    };
    match (sealed, discovery_error) {
        (result, None) => result,
        (Ok(_), Some(fatal)) => Err(anyhow::Error::from(fatal)),
        (Err(sealed_error), Some(fatal)) => Err(also_failed(
            anyhow::Error::from(fatal),
            sealed_error,
            "terminal seal",
        )),
    }
}
