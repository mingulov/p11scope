//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/terminal.rs

use super::*;

pub(in crate::inventory) fn finish_caller_metadata_cleanup(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    second_signal: &dyn Fn() -> bool,
) {
    #[cfg(test)]
    terminal_drains_test::note_step(terminal_drains_test::TerminalStep::MetadataJoin);
    // Outputs have already been attempted. Join the cancelled optional job
    // through its real owner; another operator signal leaves owned custody
    // in the helper's process-lifetime slot rather than detaching its thread.
    let deadline = crate::clock::now() + Duration::from_millis(100);
    while !coordinator.poll_caller_metadata_stop(now_ns()) {
        if second_signal() || crate::clock::now() >= deadline {
            return;
        }
        crate::clock::sleep(Duration::from_millis(10));
    }
}

/// Terminal pidfd-close drain: after output attempts, while the
/// coordinator is still alive, close the fold's deferred pidfd queue
/// one pin per further-stop check. A further operator signal keeps
/// the remainder in the established exit retention instead of closing
/// it in the teardown drop. Beside the caller-metadata join: both run
/// after outputs are attempted, on both the classic and dashboard
/// terminal paths.
pub(in crate::inventory) fn finish_pending_close_drain(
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

pub(in crate::inventory) fn finish_semantic_native_cleanup(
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

pub(in crate::inventory) fn combine_semantic_terminal_errors(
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
pub(in crate::inventory) fn finish_failed_startup<Source: ProcessSource>(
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
pub(in crate::inventory) fn finish_failed_startup_guarded<Source: ProcessSource>(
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
