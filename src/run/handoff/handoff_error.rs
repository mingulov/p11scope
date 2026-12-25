//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/handoff.rs

use super::*;

/// Finite handoff step names for the partial-report gap. The stderr error
/// carries the step's details; the report names the step.
pub(in crate::run) const HANDOFF_STEP_PAUSE_ARM: &str = "pause arm";

pub(in crate::run) const HANDOFF_STEP_EXEC: &str = "exec handoff";

pub(in crate::run) const HANDOFF_STEP_POST_RELEASE: &str = "post-release pause revalidation";

/// Declares the reasons, and for the schema test the list of all of them.
macro_rules! handoff_reasons {
    ($($(#[$doc:meta])* $name:ident = $text:expr;)*) => {
        $($(#[$doc])* pub(in crate::run) const $name: &str = $text;)*
        #[cfg(test)]
        pub(crate) const HANDOFF_REASONS: &[&str] = &[$($name),*];
    };
}

// Finite owned-handoff gap vocabulary (schema v3): every reason the
// handoff seals file in `evidence.skipped[]`, so a handoff `-o` JSON
// validates against the published closed enum. The failed step rides
// in `name` (one of `HANDOFF_STEP_*`); drain and read failures ride
// under their own gap subjects below.
handoff_reasons! {
    HANDOFF_REASON_STEP_PROFILE = "the owned startup step failed before the capture loop; the report holds what was captured up to the failure";
    HANDOFF_REASON_STEP_TRACE = "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure";
    HANDOFF_REASON_IDENTITY =
        "the terminal identity recheck failed; provider sameness is unproven";
    HANDOFF_REASON_TAIL_RETIRE =
        "the reaped child's tail could not be retired; its events may be missing or double-counted";
    HANDOFF_REASON_TAIL_CANCELLED =
        "the reaped child's tail drain was cancelled; its events are unproven";
    /// The root-tail drain deadline passed (never a cancellation: a deadline
    /// is never relabeled as one).
    HANDOFF_REASON_TAIL_DEADLINE =
        "the reaped child's tail drain reached its deadline; its events are unproven";
    HANDOFF_REASON_TAIL_DRAIN =
        "the reaped child's tail drain failed; its events are unproven";
    HANDOFF_REASON_EVENTS_DRAIN =
        "the terminal event drain failed; calls past the failure are unproven";
    HANDOFF_REASON_EVENTS_OPEN =
        "the EVENTS reader could not be opened; calls are unproven";
    HANDOFF_REASON_COUNTER =
        "the terminal counter read failed; counts are unproven";
    HANDOFF_REASON_RING_LOSS =
        "the ring-loss line could not be emitted; loss is unproven";
    HANDOFF_REASON_KERNEL =
        "the terminal kernel evidence read failed; loss is unproven";
}

/// Gap subjects the handoff seals file under (the oracle bounds these
/// beside `discovery subject`; the failed step itself rides in `name`
/// under one of `HANDOFF_STEP_*`).
pub(in crate::run) const HANDOFF_GAP_PROVIDER_IDENTITY: &str = "provider identity";

pub(in crate::run) const HANDOFF_GAP_ORIGINAL_ROOT_TAIL: &str = "original root tail";

pub(in crate::run) const HANDOFF_GAP_EVENTS_DRAIN: &str = "events drain";

pub(in crate::run) const HANDOFF_GAP_COUNTER_COLLECTION: &str = "counter collection";

pub(in crate::run) const HANDOFF_GAP_RING_LOSS: &str = "ring loss report";

pub(in crate::run) const HANDOFF_GAP_KERNEL_EVIDENCE: &str = "kernel evidence";

/// Production context for an owned-handoff failure seal: the attached
/// session and settled child plus the report inputs the capture loop
/// would have carried into its terminal.
pub(in crate::run) struct HandoffReportContext<'a> {
    pub(in crate::run) engine: &'a mut Engine,
    pub(in crate::run) session: &'a mut Session,
    pub(in crate::run) owned: &'a mut Owned,
    pub(in crate::run) signals: &'a SignalState,
    pub(in crate::run) out: &'a mut OutputSink,
    pub(in crate::run) kind: Kind,
    pub(in crate::run) policy: CapturePolicy,
    pub(in crate::run) scope: &'a Scope,
    pub(in crate::run) ring_bytes: Option<u32>,
    pub(in crate::run) drain: Duration,
    pub(in crate::run) max_events: Option<u64>,
    pub(in crate::run) uretprobe_override: Option<render::UretprobeOverride>,
    pub(in crate::run) owned_command: Option<&'a str>,
    pub(in crate::run) resource_start: crate::timing::ResourceSample,
    pub(in crate::run) wall_start: SystemTime,
    pub(in crate::run) step: &'static str,
    pub(in crate::run) count_internal_calls: bool,
}

/// Settles an owned-handoff failure and seals its partial report: the
/// child still gets pause cleanup and policy settlement (kill, reap or
/// hand-back, exactly as the error path settles today), the report seals
/// from whatever was captured with the failed step named and quiescence
/// unproven, producers still detach, and the original handoff error
/// returns the run nonzero. Mirrors the loop-error and quiesce-error
/// paths; settlement gates the seal there as here.
#[allow(clippy::too_many_arguments)]
pub(in crate::run) fn finish_owned_handoff_error(
    error: anyhow::Error,
    step: &'static str,
    engine: &mut Engine,
    session: &mut Session,
    owned: &mut Owned,
    signals: &SignalState,
    out: &mut OutputSink,
    kind: Kind,
    policy: CapturePolicy,
    scope: &Scope,
    ring_bytes: Option<u32>,
    drain: Duration,
    max_events: Option<u64>,
    uretprobe_override: Option<render::UretprobeOverride>,
    owned_command: Option<&str>,
    resource_start: crate::timing::ResourceSample,
    wall_start: SystemTime,
    count_internal_calls: bool,
) -> anyhow::Error {
    let mut context = HandoffReportContext {
        engine,
        session,
        owned,
        signals,
        out,
        kind,
        policy,
        scope,
        ring_bytes,
        drain,
        max_events,
        uretprobe_override,
        owned_command,
        resource_start,
        wall_start,
        step,
        count_internal_calls,
    };
    let error = finish_handoff_error_with(
        error,
        &mut context,
        |context| {
            let reason = match context.kind {
                Kind::Profile => HANDOFF_REASON_STEP_PROFILE,
                Kind::Trace => HANDOFF_REASON_STEP_TRACE,
            };
            context.engine.note_handoff_failure(context.step, reason)
        },
        |context| {
            let settled = context.owned.finish(
                &mut *context.engine,
                &mut *context.session,
                CaptureEnd::Error,
                context.signals,
            );
            emit_stored_handoff_note(context.owned);
            settled
        },
        seal_owned_handoff_partial,
        |context| {
            context.session.detach_producers_driven(
                || context.signals.second_sigint_seen(),
                terminal_diagnostics().as_mut(),
            )
        },
    );
    // U-19, as in `run_loop`: the handoff never reached a loop, so its
    // discovery noise flushes here, on the error return.
    context.engine.report_discovery_noise();
    error
}
