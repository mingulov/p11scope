//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/setup.rs

use super::*;

pub(in crate::inventory) struct DiagnosticRequest<'a> {
    pub(in crate::inventory) path: Option<&'a Path>,
    pub(in crate::inventory) pid_filter: Option<u32>,
    pub(in crate::inventory) second_signal: &'a dyn Fn() -> bool,
}

impl DiagnosticRequest<'_> {
    #[cfg(test)]
    pub(in crate::inventory) fn disabled() -> Self {
        Self {
            path: None,
            pid_filter: None,
            second_signal: &|| false,
        }
    }
}

/// Destination names and filesystem errors can contain target-controlled
/// text. Keep the single diagnostic notice control-safe and bounded.
pub(in crate::inventory) fn diagnostics_notice(line: &str, notice: &mut dyn FnMut(&str)) {
    let mut end = line.len().min(512);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    let mut safe = crate::render::escape_controls(&line[..end]);
    if end < line.len() {
        safe.to_mut().push_str(" [truncated]");
    }
    notice(&safe);
}

/// Requested delivery remains independent from capture and primary sinks.
/// A refused diagnostics setup is remembered for the final exit status.
pub(in crate::inventory) struct DiagnosticsState {
    pub(in crate::inventory) path: PathBuf,
    pub(in crate::inventory) destination: Option<DiagnosticsDestination>,
    pub(in crate::inventory) failed: bool,
}

impl DiagnosticsState {
    pub(in crate::inventory) fn prepare(
        path: &Path,
        report: Option<&Path>,
        event_log: Option<&Path>,
    ) -> Result<Self> {
        let destination = match DiagnosticsDestination::prepare(path, report, event_log) {
            Ok(destination) => Some(destination),
            Err(PrepareError::Conflict(error)) => return Err(anyhow::anyhow!(error)),
            Err(PrepareError::Unavailable(error)) => {
                diagnostics_notice(
                    &format!("p11scope: diagnostics {} disabled: {error}", path.display()),
                    &mut inventory_diagnostic,
                );
                None
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            failed: destination.is_none(),
            destination,
        })
    }

    pub(in crate::inventory) fn enable<Source: ProcessSource>(
        &mut self,
        coordinator: &mut InventoryCoordinator<Source>,
        mode: CaptureMode,
        scope: impl Into<InventoryRunScope>,
        pid_filter: Option<u32>,
    ) {
        let scope = scope.into();
        if self.destination.is_none() {
            return;
        }
        let config = DiagnosticConfig {
            pid_filter,
            mode: match mode {
                CaptureMode::Native => crate::inventory_diagnostics::CaptureMode::Native,
                CaptureMode::Auto => crate::inventory_diagnostics::CaptureMode::Auto,
                CaptureMode::Scan => unreachable!("scan diagnostics are refused before setup"),
            },
            scope: match scope {
                InventoryRunScope::Pid(_) => DiagnosticScope::Pid,
                InventoryRunScope::System => DiagnosticScope::System,
                InventoryRunScope::Cgroup => DiagnosticScope::Cgroup,
            },
            ..DiagnosticConfig::default()
        };
        if let Err(error) = coordinator.enable_diagnostics(config) {
            self.destination = None;
            self.failed = true;
            diagnostics_notice(
                &format!(
                    "p11scope: diagnostics {} disabled: recorder initialization {error:?}",
                    self.path.display()
                ),
                &mut inventory_diagnostic,
            );
        }
    }

    pub(in crate::inventory) fn finish<Source: ProcessSource>(
        self,
        coordinator: &mut InventoryCoordinator<Source>,
        outcome: DiagnosticOutcome,
        second_signal: &dyn Fn() -> bool,
        notice: &mut dyn FnMut(&str),
    ) -> bool {
        let Some(destination) = self.destination else {
            return self.failed;
        };
        let Some(finished) = coordinator.take_diagnostics(outcome) else {
            diagnostics_notice(
                &format!(
                    "p11scope: diagnostics {} failed: recorder unavailable",
                    self.path.display()
                ),
                notice,
            );
            return true;
        };
        let result = destination.deliver(
            finished,
            &RetainedDiagnosticsIdentity(coordinator),
            second_signal,
        );
        match result {
            Ok(summary) => {
                let evicted = summary
                    .kinds
                    .iter()
                    .fold(0u64, |total, kind| total.saturating_add(kind.evicted));
                let settlement = match outcome.capture_settlement {
                    CaptureSettlement::Settled => "settled",
                    CaptureSettlement::Unsettled => "unsettled",
                    CaptureSettlement::Unavailable => "unavailable",
                };
                diagnostics_notice(
                    &format!(
                        "Diagnostics: {}; {} records; {evicted} older records evicted; capture {settlement}",
                        self.path.display(),
                        summary.records_written,
                    ),
                    notice,
                );
                false
            }
            Err(error) => {
                diagnostics_notice(&format!("p11scope: {error}"), notice);
                true
            }
        }
    }
}

/// Direct retained-ID lookups borrow labels without cloning catalogs or
/// rereading target processes during export.
pub(in crate::inventory) struct RetainedDiagnosticsIdentity<'a, Source: ProcessSource>(
    pub(super) &'a InventoryCoordinator<Source>,
);

impl<Source: ProcessSource> RetainedIdentityView for RetainedDiagnosticsIdentity<'_, Source> {
    fn application(&self, caller: u32) -> Option<&str> {
        self.0
            .adapter()
            .record(crate::discovery::caller_registry::CallerId(caller))?
            .exe
            .as_ref()?
            .path
            .as_deref()
    }

    fn module(&self, module: u32) -> Option<&str> {
        self.0
            .registry()
            .module(ModuleId(module))?
            .paths
            .first()
            .map(String::as_str)
    }
}

pub(in crate::inventory) fn diagnostic_outcome(
    native_available: bool,
    failed: bool,
    stopped: bool,
) -> DiagnosticOutcome {
    DiagnosticOutcome {
        capture_outcome: if failed {
            CaptureOutcome::Failed
        } else if !native_available {
            CaptureOutcome::NativeUnavailable
        } else if stopped {
            CaptureOutcome::Stopped
        } else {
            CaptureOutcome::Completed
        },
        // Link retirement cannot establish application quiescence.
        capture_settlement: if native_available {
            CaptureSettlement::Unsettled
        } else {
            CaptureSettlement::Unavailable
        },
    }
}

/// Inventory-local diagnostics must not wait on an aliased stopped terminal.
pub(in crate::inventory) fn inventory_diagnostic(line: &str) {
    let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(line));
}

/// Shared by the real classic/dashboard Retiring callbacks and scripted lane
/// controls. The boundary must precede the action that restores/notifies.
pub(crate) fn retiring_stdout(stdout: &mut dyn FinalStdout, action: impl FnOnce()) {
    stdout.begin_finalization();
    action();
}

/// Scan has no Retiring callback; native retains its earlier boundary.
pub(crate) fn begin_scan_stdout(stdout: &mut dyn FinalStdout, native_stopped: bool) {
    if !native_stopped {
        stdout.begin_finalization();
    }
}

/// An event transport failure does not invalidate captured facts. Retire
/// the writer once and keep the first error through ordinary finalization.
/// The stdout sink instead sheds with counters and never retires: each
/// batch reports its own newly shed lines immediately, while
/// `stdout_loss` keeps the refreshed running totals for the final
/// notices and the exit status.
pub(crate) struct EventLogState {
    pub(in crate::inventory) writer: Option<EventWriter>,
    pub(in crate::inventory) first_error: Option<String>,
    pub(in crate::inventory) stdout_loss: Option<String>,
    pub(in crate::inventory) stdout_requested: bool,
    /// The stdout shed totals and first reason label, kept past a
    /// retirement so the report's `event_output` stays exact.
    pub(in crate::inventory) lost: (u64, u64),
    pub(in crate::inventory) lost_kind: Option<&'static str>,
}

impl EventLogState {
    pub(crate) fn new(writer: Option<EventWriter>) -> Self {
        let stdout_requested = writer.as_ref().is_some_and(EventWriter::is_stdout);
        Self {
            writer,
            first_error: None,
            stdout_loss: None,
            stdout_requested,
            lost: (0, 0),
            lost_kind: None,
        }
    }

    pub(crate) fn attempt(
        &mut self,
        stage: &'static str,
        action: impl FnOnce(&mut EventWriter) -> Result<(), String>,
    ) -> Option<String> {
        let writer = self.writer.as_mut()?;
        let result = action(writer);
        self.lost = writer.stdout_lost();
        self.lost_kind = writer.stdout_loss_kind();
        if let Err(error) = result {
            return Some(self.retire(stage, error));
        }
        // A shed stdout batch reports its delta now; the writer stays
        // live, and the refreshed totals below fail the command at
        // the end like any other sink error.
        if let Some((lines, bytes)) = writer.take_stdout_loss_delta() {
            let (total_lines, total_bytes) = writer.stdout_lost();
            let reason = writer.stdout_loss_reason().unwrap_or("unknown");
            self.stdout_loss = Some(format!(
                "p11scope: inventory event log stdout shed {total_lines} lines \
                 ({total_bytes} bytes; first: {reason}); capture continued to its normal stop"
            ));
            return Some(format!(
                "p11scope: inventory event log stdout shed {lines} lines ({bytes} bytes) \
                 during {stage}; capture continues"
            ));
        }
        None
    }

    pub(in crate::inventory) fn retire(&mut self, stage: &'static str, error: String) -> String {
        let error = format!("p11scope: inventory event log {stage} failed: {error}");
        self.first_error.get_or_insert_with(|| error.clone());
        self.writer = None;
        error
    }

    pub(crate) fn first_error(&self) -> Option<&str> {
        self.first_error.as_deref()
    }

    /// Whether pass publications reach a live writer: without one the
    /// emitters track nothing and every edge counts as streamed.
    pub(crate) fn emits(&self) -> bool {
        self.writer.is_some()
    }

    /// The refreshed stdout shed totals, if any lines shed so far.
    pub(crate) fn stdout_loss(&self) -> Option<&str> {
        self.stdout_loss.as_deref()
    }

    /// The report's typed event-log outcome, or `None` when no event
    /// log was requested: `failed` when the writer retired with an
    /// error, else `truncated` when stdout shed lines, else `complete`.
    /// The counts are the writer's own shed totals (`totals` and
    /// `ended` carry the same `stdout_lost`).
    pub(crate) fn event_output(&self) -> Option<serde_json::Value> {
        if self.writer.is_none() && self.first_error.is_none() {
            return None;
        }
        let (lines, bytes) = self.lost;
        let (status, reason) = if self.first_error.is_some() {
            ("failed", "event_log_error")
        } else if lines > 0 || bytes > 0 {
            ("truncated", self.lost_kind.unwrap_or("unknown"))
        } else {
            ("complete", "none")
        };
        Some(serde_json::json!({
            "status": status,
            "lines_lost": lines,
            "bytes_lost": bytes,
            "reason": reason,
        }))
    }

    /// Whether this run streams events to stdout (`--event-log -`):
    /// stdout then carries events only, and the human summary moves
    /// to stderr. Pinned at construction, so a later retirement
    /// cannot reroute the summary back onto the event stream.
    pub(crate) fn stdout_requested(&self) -> bool {
        self.stdout_requested
    }

    /// Whether the event writer is still live (a shed stdout batch
    /// never retires it; a file transport error does).
    pub(crate) fn is_live(&self) -> bool {
        self.writer.is_some()
    }
}

/// The event prologue shared by classic and dashboard startup. Shared
/// with the loop-regression harness, which opens the real prologue.
pub(crate) fn start_event_log<Source: ProcessSource>(
    stream: &mut EventLogState,
    coordinator: &InventoryCoordinator<Source>,
    scope_label: &str,
    started_ns: u64,
) -> Option<anyhow::Error> {
    // No publication exists before the first pass, so startup never
    // pends; the guarded form pins the contract for reopened logs.
    start_event_log_guarded(stream, coordinator, scope_label, started_ns, false)
}

/// The guarded prologue: while a publication pends, no `started`
/// record is written and no live read runs. The stream then opens
/// with the first real pass publication, which carries the full
/// baseline; a prologue written from a partial read would mislabel
/// the run's observation baseline, and a blank one would fake an
/// empty observation, so showing nothing yet is the honest view.
pub(crate) fn start_event_log_guarded<Source: ProcessSource>(
    stream: &mut EventLogState,
    coordinator: &InventoryCoordinator<Source>,
    scope_label: &str,
    started_ns: u64,
    pending: bool,
) -> Option<anyhow::Error> {
    if pending {
        return None;
    }
    stream.writer.as_ref()?;
    let prologue = Presentation::capture(coordinator, scope_label, started_ns, started_ns, 0);
    let note = stream.attempt("startup", |writer| {
        writer.begin_batch();
        writer.append(
            "started",
            started_payload(scope_label, started_ns, &prologue),
            started_ns,
        )
    });
    // A retired file writer fails fast, as before. A shed stdout
    // `started` instead notes its loss and captures on: the stream
    // stays live for the next batch.
    if !stream.is_live() {
        return note.map(anyhow::Error::msg);
    }
    if let Some(note) = note {
        inventory_diagnostic(&note);
    }
    None
}

/// None means not requested; false means failed or not sync-confirmed.
#[derive(Debug)]
pub(crate) struct FinalOutputOutcome {
    pub(in crate::inventory) event_log_confirmed: Option<bool>,
    pub(in crate::inventory) event_log_stdout: bool,
    pub(in crate::inventory) report_committed: Option<bool>,
    pub(in crate::inventory) stdout_result: Option<StdoutResult>,
    pub(in crate::inventory) stderr_result: Option<StdoutResult>,
    pub(in crate::inventory) failures: Vec<String>,
    pub(in crate::inventory) diagnostics_failed: bool,
}
