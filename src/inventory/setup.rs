//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

pub(super) const DOC_ID: &str = "p11scope/inventory/v1";

/// Rescan interval inside a `--duration` observation window.
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Running-hook Joint budget: actions and wall bound for one service
/// hook on a live Joint lane. A saturated quantum (collect plus
/// extends), its ~40 ms seal and its phases fit one hook, so the
/// EVENTS ring drains faster than the fastest paced rate instead of
/// fragmenting cycles across hooks: a ring-full dirties the birth
/// marker and ends key attribution for the run. An engineering
/// limit: it may be raised, never lowered. Finish/stop hooks keep
/// the §8.3 1,024-action / 10 ms budget.
pub(crate) const RUNNING_HOOK_ACTIONS: usize = 8192;
pub(crate) const RUNNING_HOOK_DEADLINE: Duration = Duration::from_millis(120);

/// Maximum wait for staged semantic evidence without current receipts.
/// Receipt-bearing batches publish during the tick that stages them.
pub(super) const STAGED_SEMANTIC_MAX_AGE: Duration = Duration::from_secs(1);

// Promotion-cancel native cleanup reaps across ticks (§8.6): the
// winding lane polls its detach once per hook instead of driving it
// against a deadline, and its whole owner is retained for process
// exit on a genuine failure, never waited out indefinitely.

/// Selected preparation quantum (DR37 resolver): bounds the bootstrap
/// queries plus one joined fallback settle for a single original.
/// Generous over healthy preparation (sub-second queries, a
/// seconds-long settle); BPF loads run outside this window like the
/// manifest lane. Expiry fails closed through the existing
/// preparation checks, never a hang.
pub(super) const SELECTED_PREPARATION_WINDOW: Duration = Duration::from_secs(30);

/// One scheduled pre-view baseline acquisition's read window (DR37
/// scheduler): the single-target query shares the service tick, like
/// a metadata observation quantum (JOB_BUDGET). Expiry fails the one
/// attempt, which retries only for a new frame/pair.
pub(super) const PROMOTION_BASELINE_WINDOW: Duration = Duration::from_millis(25);

/// Wall bound on a continuously pending Joint commit inside the
/// retained drain: a healthy commit publishes in milliseconds, so a
/// commit still Pending past this is stuck and the drain holds the
/// lane (named gap, Partial summary) so the report still writes.
/// Sixty seconds aligns with the normal-stop figure; it is a
/// backstop, not a pacing target.
pub(super) const RETAINED_JOINT_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct DiagnosticRequest<'a> {
    pub(super) path: Option<&'a Path>,
    pub(super) pid_filter: Option<u32>,
    pub(super) second_signal: &'a dyn Fn() -> bool,
}

impl DiagnosticRequest<'_> {
    #[cfg(test)]
    pub(super) fn disabled() -> Self {
        Self {
            path: None,
            pid_filter: None,
            second_signal: &|| false,
        }
    }
}

/// Destination names and filesystem errors can contain target-controlled
/// text. Keep the single diagnostic notice control-safe and bounded.
pub(super) fn diagnostics_notice(line: &str, notice: &mut dyn FnMut(&str)) {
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
pub(super) struct DiagnosticsState {
    pub(super) path: PathBuf,
    pub(super) destination: Option<DiagnosticsDestination>,
    pub(super) failed: bool,
}

impl DiagnosticsState {
    pub(super) fn prepare(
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

    pub(super) fn enable<Source: ProcessSource>(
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

    pub(super) fn finish<Source: ProcessSource>(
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
pub(super) struct RetainedDiagnosticsIdentity<'a, Source: ProcessSource>(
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

pub(super) fn diagnostic_outcome(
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
pub(super) fn inventory_diagnostic(line: &str) {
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
    pub(super) writer: Option<EventWriter>,
    pub(super) first_error: Option<String>,
    pub(super) stdout_loss: Option<String>,
    pub(super) stdout_requested: bool,
    /// The stdout shed totals and first reason label, kept past a
    /// retirement so the report's `event_output` stays exact.
    pub(super) lost: (u64, u64),
    pub(super) lost_kind: Option<&'static str>,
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

    pub(super) fn retire(&mut self, stage: &'static str, error: String) -> String {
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
    pub(super) event_log_confirmed: Option<bool>,
    pub(super) event_log_stdout: bool,
    pub(super) report_committed: Option<bool>,
    pub(super) stdout_result: Option<StdoutResult>,
    pub(super) stderr_result: Option<StdoutResult>,
    pub(super) failures: Vec<String>,
    pub(super) diagnostics_failed: bool,
}

impl FinalOutputOutcome {
    pub(crate) fn exit_code(&self) -> i32 {
        i32::from(!self.failures.is_empty() || self.diagnostics_failed)
    }

    pub(crate) fn stdout_cancelled(&self) -> bool {
        matches!(
            self.stdout_result,
            Some(Err(crate::inventory_output::StdoutFailure {
                reason: StdoutFailureReason::Cancelled,
                ..
            }))
        )
    }

    /// Recorded failures (tests assert sink-failure disclosure).
    #[cfg(test)]
    pub(crate) fn failures(&self) -> &[String] {
        &self.failures
    }

    /// Whether the event stream confirmed completion (tests).
    #[cfg(test)]
    pub(crate) fn event_log_confirmed(&self) -> Option<bool> {
        self.event_log_confirmed
    }

    pub(super) fn notices(&self, previously_reported: Option<&str>, notice: &mut dyn FnMut(&str)) {
        for error in &self.failures {
            if Some(error.as_str()) != previously_reported {
                notice(&crate::render::escape_controls(error));
            }
        }
        if self.failures.is_empty() {
            return;
        }
        let mut statuses = Vec::new();
        if let Some(confirmed) = self.event_log_confirmed {
            statuses.push(if confirmed {
                if self.event_log_stdout {
                    "event log complete"
                } else {
                    "event log complete and synced"
                }
            } else if self.event_log_stdout {
                "event log incomplete"
            } else {
                "event log incomplete or sync unconfirmed"
            });
        }
        if let Some(committed) = self.report_committed {
            statuses.push(if committed {
                "-o report saved"
            } else {
                "-o report commit failed"
            });
        }
        if let Some(result) = &self.stdout_result {
            statuses.push(if result.is_ok() {
                "stdout complete"
            } else {
                "stdout incomplete (may contain a prefix)"
            });
        }
        if let Some(result) = &self.stderr_result {
            statuses.push(if result.is_ok() {
                "stderr summary complete"
            } else {
                "stderr summary incomplete (may contain a prefix)"
            });
        }
        notice(&format!(
            "p11scope: inventory outputs: {}",
            statuses.join("; ")
        ));
    }
}

/// Resolve the registry gap bound: the `--max-gaps` override when the
/// operator passed one, else the unchanged 1024 default. Every other
/// limit stays at its default either way.
pub(super) fn registry_limits(max_gaps: Option<usize>) -> RegistryLimits {
    let mut limits = RegistryLimits::default_limits();
    if let Some(max_gaps) = max_gaps {
        limits.max_gaps = max_gaps;
    }
    limits
}

/// `p11scope inventory` — observe, render, report. Exit 0 with the text
/// summary (or the JSON document under `--json`) on stdout; `-o` writes
/// the JSON document atomically. `--dashboard` runs the live read-only
/// dashboard when stdout is a terminal and degrades honestly to
/// snapshots/JSON on a pipe, never ANSI. `--event-log` appends the
/// JSONL observation-event stream. Hard failures (an unreadable
/// target, an unwritable `-o` or event stream) are errors, never
/// empty-success reports.
/// RAII display guard for `--quiet`: summary-only pager snapshots and
/// silenced scan progress for the run, restoring both on drop (all
/// exits, including unwinds). `--json`, `-o`, and logs are unaffected.
pub(super) struct QuietGuard {
    pub(super) summary_was: bool,
    pub(super) progress_was: bool,
}

impl QuietGuard {
    pub(super) fn arm(quiet: bool) -> Self {
        #[cfg(test)]
        let progress_was = crate::inspect_system::set_progress_lines_for_test(!quiet);
        #[cfg(not(test))]
        let progress_was = crate::inspect_system::set_progress_lines(!quiet);
        Self {
            summary_was: crate::inventory_present::set_snapshot_summary_only(quiet),
            progress_was,
        }
    }
}

impl Drop for QuietGuard {
    fn drop(&mut self) {
        crate::inventory_present::set_snapshot_summary_only(self.summary_was);
        #[cfg(test)]
        crate::inspect_system::set_progress_lines_for_test(self.progress_was);
        #[cfg(not(test))]
        crate::inspect_system::set_progress_lines(self.progress_was);
    }
}

// A primary-destination validation must not add an unbounded directory walk.
pub(super) const PRIMARY_ALIAS_MAX_DIRECTORY_VISITS: usize = 4096;

/// Sol-full F2: the report (`-o`) and the event stream finalize
/// independently — the stream finishes, then the report commits over its
/// destination. If both names reach one file (or the report lands in the
/// event rotation namespace), the finished JSONL stream is destroyed while
/// both sinks report success. Reject those collisions before either sink
/// opens (the event open truncates), mirroring the diagnostics alias
/// policy: lexical equality, normalized equality, existing-file identity,
/// and the exact `<live>.<canonical-u64>` rotation namespace (see
/// `inventory_events::rotated_path`). Both sinks refuse `..` and symlink
/// ancestors at open, so a side that fails normalization is refused loudly
/// by its own open below; only comparable sides can collide here. An
/// unreadable check refuses loudly rather than risking a silent overwrite.
pub(super) fn validate_primary_destinations(
    report: Option<&Path>,
    event_log: Option<&Path>,
) -> Result<()> {
    let (Some(report), Some(event_log)) = (report, event_log) else {
        return Ok(());
    };
    if report == event_log {
        return Err(primary_alias_conflict(report, "event-log", event_log));
    }
    let normalized_report = crate::output::normalize_output_path(report.to_path_buf()).ok();
    let normalized_event = crate::output::normalize_output_path(event_log.to_path_buf()).ok();
    if let (Some(normalized_report), Some(normalized_event)) =
        (normalized_report.as_deref(), normalized_event.as_deref())
    {
        if normalized_report == normalized_event {
            return Err(primary_alias_conflict(report, "event-log", event_log));
        }
        // rotated_path spells the basename through to_string_lossy, then adds
        // the canonical decimal u64 sequence. Preserve that exact namespace.
        let prefix = format!(
            "{}.",
            normalized_event.file_name().unwrap().to_string_lossy()
        );
        if normalized_report.parent() == normalized_event.parent()
            && primary_rotation_name(normalized_report.file_name().unwrap(), &prefix)
        {
            return Err(primary_alias_conflict(
                report,
                "event-log rotation",
                event_log,
            ));
        }
    }
    let report_identity = primary_existing_identity(report)?;
    let event_identity = primary_existing_identity(event_log)?;
    if let (Some(report_identity), Some(event_identity)) = (report_identity, event_identity)
        && report_identity == event_identity
    {
        return Err(primary_alias_conflict(report, "event-log", event_log));
    }
    // A report hardlinked to an existing rotation is the namespace
    // collision under an unrelated name; the commit would still replace a
    // retained rotation. A missing parent holds no rotations; anything else
    // unreadable refuses loudly.
    if let (Some(identity), Some(live)) = (report_identity, normalized_event.as_deref()) {
        let parent = live.parent().unwrap();
        let prefix = format!("{}.", live.file_name().unwrap().to_string_lossy());
        let entries = match std::fs::read_dir(parent) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "checking report {} against event-log rotations in {} failed: {error}",
                    report.display(),
                    parent.display()
                ));
            }
        };
        for (visits, entry) in entries.enumerate() {
            if visits >= PRIMARY_ALIAS_MAX_DIRECTORY_VISITS {
                return Err(anyhow::anyhow!(
                    "checking report {} against event-log rotations in {} could not complete within {PRIMARY_ALIAS_MAX_DIRECTORY_VISITS} directory visits",
                    report.display(),
                    parent.display()
                ));
            }
            let entry = entry.map_err(|error| {
                anyhow::anyhow!(
                    "checking report {} against event-log rotations in {} failed: {error}",
                    report.display(),
                    parent.display()
                )
            })?;
            if primary_rotation_name(&entry.file_name(), &prefix)
                && primary_existing_identity(&entry.path())? == Some(identity)
            {
                return Err(primary_alias_conflict(
                    report,
                    "event-log rotation",
                    &entry.path(),
                ));
            }
        }
    }
    Ok(())
}

/// Exact rotation-namespace spelling from `inventory_events::rotated_path`:
/// `<live basename>.<canonical decimal u64>`. Keep in sync with the
/// diagnostics alias check.
pub(super) fn primary_rotation_name(name: &std::ffi::OsStr, prefix: &str) -> bool {
    let Some(number) = name.to_str().and_then(|name| name.strip_prefix(prefix)) else {
        return false;
    };
    number
        .parse::<u64>()
        .is_ok_and(|sequence| sequence.to_string() == number)
}

pub(super) fn primary_existing_identity(path: &Path) -> Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(anyhow::anyhow!(
            "checking report/event-log destination aliases at {} failed: {error}",
            path.display()
        )),
    }
}

pub(super) fn primary_alias_conflict(report: &Path, kind: &str, other: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "report {} aliases {kind} destination {}",
        report.display(),
        other.display()
    )
}

/// Pins `--prearm-module` inputs for supported auto/native Inventory capture
/// (packet 6.13 round-2, F5): open-first, `(ino, size, ctime)` bracket,
/// whole-file hash; one bad path gaps (a scope gap per path, staged when
/// the coordinator retains the pinning) while good pins continue.
/// `--pid` resolves against a temporary retained view of the named pid;
/// system/cgroup resolve against the observer root. The pins live in the
/// coordinator for the run.
pub(super) fn pin_inventory_prearm(
    prearm_modules: &[PathBuf],
    scope: InventoryRunScope,
) -> Result<crate::discovery::identity::PrearmProvedPinning> {
    use crate::discovery::identity::pin_prearm_proved_in_views_with_budget;
    use crate::process::{ProcessView, ProcessViewId};
    let (views, named_pid) = match scope {
        InventoryRunScope::Pid(pid) => {
            let view = ProcessView::open(ProcessViewId(u32::MAX), pid)
                .map_err(|error| anyhow::anyhow!("--prearm-module: {error}"))?;
            (vec![view], Some(pid))
        }
        InventoryRunScope::System | InventoryRunScope::Cgroup => (Vec::new(), None),
    };
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    // Round-3 (re-audit finding 3): pre-arm pins first in inventory, so no
    // manifest usage exists to charge here. The shared capture-level
    // budget is enforced on the other side instead — the coordinator
    // retains this pinning's object/byte usage and both the semantic and
    // the count manifest readers charge it when they pin.
    let pinning = pin_prearm_proved_in_views_with_budget(
        prearm_modules,
        &views,
        named_pid,
        0,
        0,
        &mut budget,
    )
    .map_err(|error| {
        for problem in error.problems() {
            eprintln!("p11scope: {problem}");
        }
        anyhow::anyhow!("--prearm-module inputs are not usable trusted inputs; refusing to attach")
    })?;
    // Never-stop: per-path failures become gaps naming the bad path;
    // good pins continue.
    for skip in &pinning.skipped {
        eprintln!(
            "p11scope: discovery skipped {} - {}",
            crate::render::escape_controls(&skip.subject),
            crate::render::escape_controls(&skip.reason)
        );
    }
    Ok(pinning)
}

#[derive(Clone, Copy)]
pub(super) enum InventoryRunScope {
    Pid(u32),
    System,
    Cgroup,
}

pub(super) enum InventorySelection {
    Operator(crate::cli::ScopeArg),
    #[cfg(test)]
    Retained {
        scope: Scope,
        numbering: crate::pidns::PidNumbering,
    },
}

impl From<crate::cli::ScopeArg> for InventorySelection {
    fn from(scope: crate::cli::ScopeArg) -> Self {
        Self::Operator(scope)
    }
}

impl From<InspectScope> for InventorySelection {
    fn from(scope: InspectScope) -> Self {
        Self::Operator(scope.into())
    }
}

impl From<InspectScope> for InventoryRunScope {
    fn from(scope: InspectScope) -> Self {
        match scope {
            InspectScope::Pid(pid) => Self::Pid(pid),
            InspectScope::System => Self::System,
        }
    }
}

impl From<InspectScope> for Scope {
    fn from(scope: InspectScope) -> Self {
        match scope {
            InspectScope::Pid(pid) => Self::Pid(pid),
            InspectScope::System => Self::System,
        }
    }
}

impl From<&Scope> for InventoryRunScope {
    fn from(scope: &Scope) -> Self {
        match scope {
            Scope::Pid(pid) => Self::Pid(*pid),
            Scope::System => Self::System,
            Scope::Cgroup { .. } => Self::Cgroup,
        }
    }
}

impl InventorySelection {
    pub(super) fn resolve(self) -> Result<(Scope, crate::pidns::PidNumbering)> {
        match self {
            Self::Operator(scope) => {
                let numbering = crate::pidns::numbering().clone();
                let scope = match scope {
                    crate::cli::ScopeArg::Pid(pid) => Scope::Pid(pid),
                    crate::cli::ScopeArg::System => Scope::System,
                    crate::cli::ScopeArg::Cgroup(path) => {
                        crate::pidns::require_inventory_cgroup_numbering(&numbering)?;
                        crate::scope::capture_cgroup(&path).map_err(|error| {
                            anyhow::anyhow!(
                                "{}",
                                crate::render::escape_controls(&format!("{error:#}"))
                            )
                        })?
                    }
                };
                Ok((scope, numbering))
            }
            #[cfg(test)]
            Self::Retained { scope, numbering } => {
                if !matches!(scope, Scope::Cgroup { .. }) {
                    anyhow::bail!("retained cgroup test input requires an explicit cgroup scope");
                }
                crate::pidns::require_inventory_cgroup_numbering(&numbering)?;
                Ok((scope, numbering))
            }
        }
    }
}

/// The snapshot's resume grants: the single decider of whether a WorkLimit
/// pass runs again. It reads one `O(1)` [`ResumeObservation`] per accepted
/// pass; the covered ground itself is the cursor store's
/// [`ResumeHistory`], updated where each cursor is recorded inside the
/// credited scan, so publication and `finish_pass` never revisit cursors.
///
/// Termination: a WorkLimit pass is granted only by (a) the one initial
/// grant, spent by the first observation with unfinished work; (b) the
/// one settle grant; or (c) an observation whose progress rose past the
/// covered ground of an admitted (identity, layout) pair — finitely many,
/// see [`ResumeHistory`]. Work left by a stall stays the named
/// in-progress gap.
///
/// [`ResumeObservation`]: crate::discovery::scan_pass::ResumeObservation
/// [`ResumeHistory`]: crate::discovery::scan_pass::ResumeHistory
#[derive(Debug, Default)]
pub(super) struct SnapshotResumeLedger {
    /// The last observed pass left unfinished cursors.
    pub(super) unfinished: bool,
    /// The observed pass before it left unfinished cursors.
    pub(super) prev_unfinished: bool,
    /// The last observation earns a resume: it rose past covered ground
    /// or spent the initial grant.
    pub(super) advanced: bool,
    /// The initial unfinished grant was spent.
    pub(super) initial_granted: bool,
    /// The one settle pass was granted: once spent, later convergences
    /// end the snapshot instead of settling again.
    pub(super) settle_granted: bool,
    /// The posed twins' resume history, standing in for the cursor
    /// store's (production keeps it beside the cursors).
    #[cfg(test)]
    pub(super) posed: crate::discovery::scan_pass::ResumeHistory,
}

impl SnapshotResumeLedger {
    /// Observe one accepted pass's resume summary.
    pub(super) fn observe(&mut self, observation: crate::discovery::scan_pass::ResumeObservation) {
        let unfinished = observation.unfinished;
        let initial = unfinished && !self.initial_granted;
        self.initial_granted |= unfinished;
        self.prev_unfinished = self.unfinished;
        self.unfinished = unfinished;
        self.advanced = unfinished && (observation.raised || initial);
    }

    /// Whether the last pass left unfinished decode progress that earns
    /// another pass: past covered ground, or the first unfinished pass.
    /// When nothing moves past covered ground the fresh allowance moved
    /// no committed work forward, so the snapshot stops and reports the
    /// live in-progress gap honestly instead of spinning.
    pub(super) fn advancing(&self) -> bool {
        self.advanced
    }

    /// Whether the snapshot owes its one settle pass: the last pass left
    /// no unfinished decode progress, but the transaction still
    /// stopped on the work allowance — a scan that converged with
    /// no budget left to bind and publish. The settle pass re-emits
    /// the completed decode at ~zero work with a fresh allowance,
    /// so the bind runs. The grant is explicit and single-use: once
    /// spent, later convergences end the snapshot honestly instead of
    /// spinning on a bind that never fits.
    pub(super) fn settle_pending(&self, passes: u64) -> bool {
        !self.unfinished && !self.settle_granted && (self.prev_unfinished || passes == 1)
    }
}

pub(super) struct CgroupDriverState {
    pub(super) continuation: Option<crate::scope::inventory_cgroup::CgroupWalkState>,
    pub(super) limits: crate::scope::inventory_cgroup::CgroupWalkLimits,
    pub(super) control: crate::scope::inventory_cgroup::CollectionControl,
    pub(super) deadline: Option<Instant>,
    pub(super) observer: Option<crate::cgroup_stop_acceptance::Observer>,
    /// The last completion's outcome: the snapshot resume decision
    /// reads it with the resume ledger (a work stop plus an advancing
    /// ledger means another pass).
    pub(super) last_outcome:
        Option<crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome>,
    /// The single owner of the snapshot's resume termination.
    pub(super) resume: SnapshotResumeLedger,
}

impl CgroupDriverState {
    pub(super) fn new(
        deadline: Option<Instant>,
        source: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    ) -> Result<Self> {
        let control = crate::scope::inventory_cgroup::CollectionControl::new(deadline);
        let control = match source {
            Some(source) => control.with_operator_stop_source(source),
            None => control,
        };
        Ok(Self {
            continuation: Some(crate::scope::inventory_cgroup::CgroupWalkState::default()),
            limits: crate::scope::inventory_cgroup::CgroupWalkLimits::default(),
            control,
            deadline,
            observer: crate::cgroup_stop_acceptance::Observer::from_environment()?,
            last_outcome: None,
            resume: SnapshotResumeLedger::default(),
        })
    }
}

/// The classic loop's pass side over the production coordinator.
/// The promotion that installed the live slot lane: the capture and
/// request the end confirmation names, and the exact pair installed.
#[derive(Debug, Clone, Copy)]
pub(super) struct InstalledPromotion {
    pub(super) capture: crate::inventory_promotion::CaptureId,
    pub(super) request: crate::inventory_promotion::RequestId,
    pub(super) pair: crate::inventory_promotion::PromotionPair,
}

/// The Joint finish driver (§8.3): one finish per lane, begun once
/// at a stop, cancel or post-retirement hook, stepped once per
/// 10 ms hook within a 1024-action budget. Legacy lanes never leave
/// `NotBegun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JointFinishDriver {
    /// No finish begun: the begin sites begin the lane's finish once.
    NotBegun,
    /// The finish is polling toward publication.
    Polling,
    /// The finish published: only the wound-down is polled.
    Published,
    /// The finite stop abandoned the finish: nothing runs.
    Abandoned,
}

/// The terminal paths that can meet a standing Joint publication.
/// Every one goes through [`ClassicDriver::own_terminal_joint_publications`],
/// and each variant is built at exactly one call site (pinned by
/// `terminal_owner_guard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalPath {
    /// The direct stop's settle, before any terminal commit.
    DirectStop,
    /// The retained run's entry, before any retained commit.
    RetainedEntry,
    /// The retained stuck bound's hold.
    RetainedStuck,
    /// A retained publication block with no seated Joint lane.
    RetainedDispose,
    /// The final disclosure dispatcher, before its commits.
    FinalDispatch,
    /// The driver's drop, after the final view.
    Drop,
}

impl TerminalPath {
    /// The cause a hold on this path names.
    pub(crate) fn cause(self) -> &'static str {
        match self {
            TerminalPath::DirectStop
            | TerminalPath::RetainedEntry
            | TerminalPath::RetainedDispose => "joint finish settle bound reached",
            TerminalPath::RetainedStuck => "retained joint publication timed out",
            TerminalPath::FinalDispatch => "joint publication still standing at the final view",
            TerminalPath::Drop => "joint publication still standing at teardown",
        }
    }
}

/// Who owns a standing Joint publication: the seated Joint lane, a
/// winding Joint finish, or no lane at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicationOwner {
    Nothing,
    Seated,
    Winding,
    Orphan,
}

/// How the terminal owner left one standing publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalResolution {
    /// Nothing stood.
    NothingStood,
    /// The owner's finish completed the publication.
    Finished,
    /// The publication was abandoned with its counted, named gap.
    Abandoned,
    /// A retained seated publication stays with the retained seated
    /// commit poll, which resumes it (its stuck bound holds it).
    SeatedCommitResumes,
}

/// The typed record of one terminal-owner pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TerminalPublicationRecord {
    pub(crate) path: TerminalPath,
    pub(crate) owner: PublicationOwner,
    pub(crate) phase: crate::discovery::engine::inventory_coordinator::JointPublicationPhase,
    pub(crate) resolution: TerminalResolution,
}

#[cfg(test)]
thread_local! {
    pub(super) static TERMINAL_RECORDS_FOR_TEST: std::cell::RefCell<Vec<TerminalPublicationRecord>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Test only: the owner's arm is skipped, as a future arm that
    /// forgets its publication would; the backstop must still resolve.
    pub(super) static SKIP_OWNER_ARM_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The owner the arm dispatch sees: the real owner, or (test only,
/// [`SKIP_OWNER_ARM_FOR_TEST`]) none, so the backstop is exercised.
pub(super) fn owner_arm(owner: PublicationOwner) -> PublicationOwner {
    #[cfg(test)]
    if SKIP_OWNER_ARM_FOR_TEST.with(std::cell::Cell::get) {
        return PublicationOwner::Nothing;
    }
    owner
}

/// Take this thread's terminal-owner records (test only).
#[cfg(test)]
pub(crate) fn take_terminal_records_for_test() -> Vec<TerminalPublicationRecord> {
    TERMINAL_RECORDS_FOR_TEST.with(|records| std::mem::take(&mut *records.borrow_mut()))
}

/// One exit hold's run error and its typed cause: `overload` is set
/// only when the held lane's terminal latch carries a typed overload
/// cause (a staging or admission refusal, a re-arm-admittable audit-step
/// latch, or either no-progress watchdog trip), the Joint stops the
/// terminal fold may degrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldJointError {
    pub(super) error: String,
    pub(super) overload: bool,
}

/// What one finish step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JointStepOutcome {
    /// Still polling, reaping, or already abandoned.
    Stayed,
    /// The detach joined: the caller retires or completes the lane.
    WoundDown,
    /// The finite stop abandoned and held the lane.
    Abandoned,
}

/// What one NotBegun §8.3 step did: nothing without a lane, one
/// commit poll that stayed or failed, or a poll plus a begin.
pub(super) enum NotBegunStep {
    Idle,
    Stepped,
    Began,
}

/// A promotion lane winding down inside its retiring domain (§8.6):
/// the whole lane stays owned across ticks while its detach reaps
/// (legacy) or its finish steps (Joint).
pub(super) struct WindingLane {
    /// The winding lane; `None` after the typed exit held it.
    pub(super) lane: Option<crate::inventory_semantics::AttestedSemanticLane>,
    /// A's promotion finish state.
    pub(super) finish: JointFinishDriver,
    /// Whether A carries a Joint promotion finish (legacy lanes wind
    /// through the wound-down phase only).
    pub(super) joint: bool,
    /// The first WoundDown handed the session off (the take carried
    /// it away): later ticks skip the finish step — the session is
    /// gone, so reaping again would fail closed — and retry the
    /// completion/retire tail with the retained proof.
    pub(super) joined: bool,
    /// This winding's counts are already disclosed (by a stop path or
    /// a winding exit hold): later stop calls stay silent, and the
    /// join tail and the exit hold skip their own disclosure when a
    /// stray tick steps the winding past the stop. The three winding
    /// legs share the one once-gate.
    pub(super) stop_disclosed: bool,
}

/// A wound-down domain whose coordinator namespace still retires. The
/// completion minter delivers once, so a proof spent on a refused
/// attempt is retained here for the retry, never re-polled.
pub(super) struct RetiringDomain {
    pub(super) domain: crate::attach::capture::NativeDomainId,
    pub(super) completion: Option<crate::inventory_promotion::lifecycle::SessionNativeCompletion>,
    /// A lane still winding down (legacy detach or Joint promotion
    /// finish); `None` once the lane handed its session off.
    pub(super) winding: Option<WindingLane>,
}

impl RetiringDomain {
    /// Lane-less retire tail, kept for the pre-T14 tests that pin it;
    /// production always winds a lane down first (§8.6).
    #[cfg(test)]
    pub(super) fn wound_down(domain: crate::attach::capture::NativeDomainId) -> Self {
        Self {
            domain,
            completion: None,
            winding: None,
        }
    }

    /// Keep A's whole lane for its promotion wind-down (§8.6).
    pub(super) fn winding(
        lane: crate::inventory_semantics::AttestedSemanticLane,
        joint: bool,
    ) -> Self {
        let domain = lane.domain();
        Self {
            domain,
            completion: None,
            winding: Some(WindingLane {
                lane: Some(lane),
                finish: JointFinishDriver::NotBegun,
                joint,
                joined: false,
                stop_disclosed: false,
            }),
        }
    }
}

/// Reborrow an acquisition handle for one more call.
pub(super) fn reborrow_acquisition<'a, 'b: 'a>(
    acquisition: &'a mut Option<&'b mut (dyn ImageAcquisition + 'b)>,
) -> Option<&'a mut (dyn ImageAcquisition + 'a)> {
    match acquisition {
        Some(handle) => Some(&mut **handle),
        None => None,
    }
}

/// The display borrow a stop disclosure warns through. The Joint
/// finish driver is associated functions without `self`, so the
/// method call sites build this from the split display borrow and
/// pass it down to the hold.
pub(super) struct WarnSink<'a> {
    pub(super) display: &'a mut Option<Display>,
}

impl WarnSink<'_> {
    pub(super) fn emit(&mut self, line: &str) {
        ClassicDriver::warn_recorded(self.display, line);
    }
}

/// Lifetime counts for one honest stop disclosure, read from the
/// lane (plus the coordinator's binding count) before any handoff
/// that would clear them. Counts only; no identities, paths or
/// payloads.
/// Resolve the terminal decoder total for the verbose tails: the
/// seated lane's live drain while it reads, else the total retained
/// at lane release (the healthy wound-down path hands the live
/// session away before the tails print, so the live query alone
/// would read unknown on every real run). Unknown without either.
pub(super) fn resolve_joint_decoder_malformed(
    lane: Option<&crate::inventory_semantics::AttestedSemanticLane>,
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> Option<u64> {
    lane.and_then(|lane| lane.joint_decoder_malformed())
        .or_else(|| coordinator.joint_decoder_diagnosis())
}

pub(super) struct SemanticStopCounts {
    pub(super) refusals: [u64; 12],
    pub(super) overflow_refusals: u64,
    pub(super) collected: u64,
    pub(super) joined: u64,
    pub(super) shed: u64,
    pub(super) lost: u64,
    pub(super) bindings: u64,
    pub(super) refused: u64,
    pub(super) hook_misses: u64,
    pub(super) eras: u64,
    pub(super) instances: u64,
    pub(super) admitted_reported: u64,
    pub(super) admitted_attached: u64,
    pub(super) marks_attempted: u64,
    pub(super) marks_refused_dup: u64,
    pub(super) marks_refused_cap: u64,
    pub(super) admission_binding_miss: u64,
    pub(super) birth_formed: u64,
    pub(super) birth_cooled: u64,
    pub(super) birth_oversized: u64,
    pub(super) birth_stashed: u64,
    pub(super) birth_merge_refused: u64,
}

impl SemanticStopCounts {
    /// Read the lane's lifetime counts for its stop disclosure. Every
    /// stop path reads here before its funnel line, so this first
    /// drains the router's undisclosed unarmed-at-cap tally into the
    /// funnel and its counted gap row: a refusal no later Births pass
    /// took is never lost with the lane.
    pub(super) fn read(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> Self {
        coordinator.drain_retry_unarmed_at_cap(lane);
        let refusals = lane.scan_refusal_counts();
        let overflow_refusals = lane.admission_overflow_refusals();
        let (collected, joined, shed, refused) = lane.semantic_stop_call_counts();
        let lost = lane.events_ring_loss_disclosed();
        let bindings = coordinator.semantic_bindings_mut().len() as u64;
        let (hook_misses, eras, instances) = lane.semantic_era_counts();
        let (admitted_reported, admitted_attached) = lane.admitted_mint_counts();
        let (marks_attempted, marks_refused_dup, marks_refused_cap, admission_binding_miss) =
            lane.admitted_mark_funnel_counts();
        let (birth_formed, birth_cooled) = lane.birth_offer_counts();
        let birth_oversized = lane.oversized_birth_shed();
        let birth_stashed = lane.stashed_birth_shed();
        let birth_merge_refused = lane.merge_refused_births();
        Self {
            refusals,
            overflow_refusals,
            collected,
            joined,
            shed,
            lost,
            bindings,
            refused,
            hook_misses,
            eras,
            instances,
            admitted_reported,
            admitted_attached: admitted_attached as u64,
            marks_attempted,
            marks_refused_dup,
            marks_refused_cap,
            admission_binding_miss,
            birth_formed,
            birth_cooled,
            birth_oversized,
            birth_stashed,
            birth_merge_refused,
        }
    }
}

/// The single owner of the stop-time coverage-cause line: every
/// stop path calls this after its last commit that can set the
/// latch. Reads the lane shell's stop cell (never the capture,
/// never a snapshot): the cell holds the first-wins cause from
/// the H0 entry that latched it, so takes, drops and reaps of the
/// capture cannot lose it. Emits the line exactly once per lane,
/// and arms the lane's named-gate only by emitting — so an
/// unlatched call never blocks a later latch, and redundant calls
/// stay silent. Healthy lanes disclose nothing. Callers: the exit
/// hold, the legacy terminal sequence, the final handoff, the
/// join tail, the stale-staged retry, the legacy reap (joined
/// and failed arms), and the final dispatcher (seated and
/// retiring lanes).
pub(super) fn name_latched_coverage_cause(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    warn: &mut WarnSink<'_>,
) {
    if lane.coverage_cause_named() {
        return;
    }
    if let Some(cause) = lane.coverage_cell() {
        warn.emit(&crate::inventory_semantics::semantic_coverage_failed_line(
            lane.domain(),
            &cause,
        ));
        lane.mark_coverage_cause_named();
    }
}

/// One honest stop disclosure, shared by the legacy terminal
/// sequence and the Joint finish driver: the aggregate scan-refusal
/// gap (nothing recorded when nothing was refused) plus the
/// lifetime call-count line. Counts only; no identities, paths or
/// payloads. Never names coverage itself: the stop-path owner does
/// that at each path's end, reading the shell stop cell instead
/// of this snapshot.
pub(super) fn disclose_semantic_stop(
    counts: &SemanticStopCounts,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    warn: &mut WarnSink<'_>,
) {
    coordinator.record_scan_refusals_gap_with_overflow(&counts.refusals, counts.overflow_refusals);
    // Scope round: disclose audit voids the last completion never
    // drained (an unfinished publication stands in front of them).
    // Idempotent: completions already drained disclose nothing new.
    coordinator.disclose_audit_void_gaps();
    warn.emit(&crate::inventory_semantics::semantic_stop_line(
        counts.collected,
        counts.joined,
        counts.shed,
        counts.lost,
        counts.bindings,
        counts.refused,
        counts.hook_misses,
        counts.eras,
        counts.instances,
    ));
    // Diagnostic-only settlement latency rides the same disclosure:
    // cumulative since enabling, silent unless the toggle enabled it.
    if let Some(summary) = coordinator.settlement_latency_summary() {
        warn.emit(&crate::inventory_semantics::settlement_latency_line(
            &summary,
        ));
    }
    // Diagnostic-only admitted-mint counts ride it too, behind the
    // stage-timings telemetry gate.
    if crate::inspect_system::stage_timings_requested() {
        warn.emit(&crate::inventory_semantics::admitted_mints_line(
            counts.admitted_reported,
            counts.admitted_attached,
            coordinator.joint_feeds() as u64,
            counts.marks_attempted,
            counts.marks_refused_dup,
            counts.marks_refused_cap,
            counts.admission_binding_miss,
        ));
        let taints = coordinator.contradiction_diagnosis();
        warn.emit(&crate::inventory_semantics::joint_taints_line(
            taints.duplicate_begin,
            taints.terminal_before_begin,
            taints.duplicate_terminal,
            taints.sequence_regression,
            taints.no_end_completed,
            taints.end_begin_mismatch,
            taints.call_and_end,
            taints.ambiguous_return,
            taints.floor_exhausted,
            taints.refused_overflow,
            taints.unclosed_endpoint,
            taints.negative_only_invalidated,
            taints.sighting_failure,
            taints.other_caller_refused,
            taints.claim_ambiguity,
            taints.claim_unmatched,
            taints.unclaimed_invalidation,
            taints.events,
            taints.first_cause,
        ));
        let births = coordinator.first_birth_capacity();
        warn.emit(&crate::inventory_semantics::joint_births_line(
            births.map_or("none", |latched| latched.arm),
            births.map_or(0, |latched| latched.records as u64),
            births.map_or(0, |latched| latched.grants as u64),
            births.map_or(0, |latched| latched.negatives as u64),
        ));
        warn.emit(&crate::inventory_semantics::joint_birth_funnel_line(
            counts.birth_formed,
            counts.birth_cooled,
            coordinator.joint_births_installed(),
            coordinator.joint_birth_funnel(),
            counts.birth_oversized,
            counts.birth_stashed,
            counts.birth_merge_refused,
        ));
        let seals = coordinator.seal_diagnosis();
        warn.emit(&crate::inventory_semantics::joint_seals_line(
            seals.attempts,
            seals.local_pending,
            seals.await_future_input,
            seals.delivery_ready,
            seals.complete,
            seals.refused,
            seals.last_refusal,
            seals.deliver.complete,
            seals.deliver.yielded,
            seals.deliver.held,
            seals.deliver.replayed,
            seals.deliver.disposed,
            seals.deliver.entry_zero,
            seals.deliver.entry_exhausted,
            seals.deliver.f_visits,
            seals.deliver.f_cleared,
            seals.deliver.f_progress,
            seals.deliver.f_retried,
            seals.deliver.f_stuck,
            seals.deliver.f_last_gap,
            seals.deliver.d_other,
        ));
    }
}

/// The shared once-gate predicate for winding stop disclosures: a
/// disclosure is still owed unless a stop path already disclosed it.
/// The stop path, the join tail and the exit hold consult this one
/// predicate, so a future edit cannot desync the callers; arming stays
/// at the call sites (the stop path and the hold arm, the join tail
/// deliberately never does, since a later stop still owes its
/// held-for-exit gap).
pub(super) fn stop_counts_owed(disclosed: bool) -> bool {
    !disclosed
}

/// Disclose a winding lane's stop counts unless a stop path already
/// disclosed them: the join tail, the stop path and the exit hold
/// share this one gate, so each winding discloses exactly once. The
/// gate only reads the flag: the stop path arms it, and the exit hold
/// arms the flag threaded to it, while the join tail deliberately
/// never arms it (a later stop still owes its held-for-exit gap).
pub(super) fn disclose_stop_counts_once(
    winding: &mut WindingLane,
    counts: &SemanticStopCounts,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    warn: &mut WarnSink<'_>,
) {
    if !stop_counts_owed(winding.stop_disclosed) {
        return;
    }
    disclose_semantic_stop(counts, coordinator, warn);
}

/// Run `start` (the semantic lane's seconds-long BPF load) while a worker
/// keeps draining the native lane's lifecycle ring. The lifecycle
/// producers are already live, and the ring is sized for non-draining
/// spans of at most 350 ms. The worker drains and holds, exactly as
/// during a pass's collection, plus bounded backlog extends buffered for
/// the first pass: nothing reaches the coordinator until the first pass
/// stages the held quanta in drain order, bounded by the same
/// held-record and held-batch caps (past them the ring fills and its loss
/// is counted as before). Those caps are shared with pass 0's own
/// collection: what the drainer holds is no longer free there, so the
/// total absorbed before pass 0 ends stays held cap plus ring; the caps'
/// size, not the drain, sets that headroom. Without a thread for the
/// drainer, `start` runs undrained.
///
/// `stop` is the operator-stop signal counter and `deadline` the run's
/// `--duration` end: every tick extends only while the counter is still
/// zero and `now` is before the deadline, like the collection-tick
/// gate, so a stop during the load turns every later tick drain-only;
/// the backlog stays queued and the stopped run ends before pass 0
/// (F9), so nothing attaches it. The drain itself always runs. `None`
/// keeps the old always-extend behavior for seams without a stop
/// source or deadline.
pub(crate) fn draining_lifecycle<Pin, L, T, F>(
    lane: Option<&mut NativeLane<L>>,
    stop: Option<&std::sync::atomic::AtomicUsize>,
    deadline: Option<std::time::Instant>,
    start: F,
) -> T
where
    L: crate::inventory_capture::CaptureLane<Pin>,
    NativeLane<L>: Send,
    F: FnOnce() -> T,
{
    struct Done<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }
    let Some(lane) = lane else {
        return start();
    };
    let done = std::sync::atomic::AtomicBool::new(false);
    // A stop or a passed deadline during the load turns every later
    // tick drain-only; the check runs per tick, like the
    // collection-tick gate.
    let may_extend = || {
        stop.is_none_or(|stop| stop.load(std::sync::atomic::Ordering::Acquire) == 0)
            && deadline.is_none_or(|end| std::time::Instant::now() < end)
    };
    std::thread::scope(|threads| {
        let drainer = std::thread::Builder::new()
            .name("p11scope-lifecycle-drain".into())
            .spawn_scoped(threads, || {
                while !done.load(std::sync::atomic::Ordering::Acquire) {
                    lane.collecting_tick::<Pin>(may_extend());
                    std::thread::sleep(SERVICE_TICK);
                }
                // One last quantum after the load: the first pass follows.
                lane.collecting_tick::<Pin>(may_extend());
            });
        // No drainer thread: the load runs undrained, exactly as before
        // the startup drain (the ring keeps what it can and counts the
        // rest). Say so once, so the counted ring loss has a cause.
        if let Err(error) = drainer {
            eprintln!(
                "p11scope: startup lifecycle drain unavailable ({}); \
                 the semantic start runs undrained",
                error.kind()
            );
        }
        // Released on return and on unwind, so the scope never waits on
        // a drainer whose load panicked.
        let _done = Done(&done);
        start()
    })
}

/// Optional lane startup: no manifests means no Detailed Session, maps,
/// links or cursor. A refused live startup keeps the shell lane for
/// its honest `unavailable` summary; broad Inventory runs either way.
/// Under `--key-operations` the lane first attempts a linked journal
/// start; a refused journal start keeps S1 with the finite journal
/// reason and retries ordinary. Every new-start boundary below
/// rechecks the stop: the run control (cgroup) when one is handed, and
/// always the coordinator's stop query, which reads the operator's live
/// signal counter on every scope (manifest and scan paths pass no run
/// control). A stop latching during settle, mints or an earlier start
/// therefore forbids later capture work (F1, D2), and a stop after a
/// refused journal start names the retry it skipped.
pub(super) fn start_semantic_lane(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    key_operations: bool,
    scan_subset: bool,
    run_control: Option<&crate::scope::inventory_cgroup::CollectionControl>,
) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
    // Late-stop admission (F1): a stop latching after hook entry
    // still forbids new capture work (the coordinator's no-new-start
    // stop contract). An already-started attempt finishes its own
    // disposition; nothing later begins. The seal stays pending for
    // the terminal disclosure.
    let operator_stop = coordinator.stop_query();
    let stopped = || operator_stop() || run_control.is_some_and(|control| control.check().is_err());
    if stopped() {
        return None;
    }
    // Set once a journal start refused: a stop before the ordinary
    // retry then names the skipped retry (with the refusal's reason).
    let mut journal_refused: Option<String> = None;
    // The bytes rule before any semantic-lane BPF work: a stale or
    // mismatched embedded object degrades here with the plain mismatch
    // message (never the bare attachment code); broad inventory continues.
    if let Err(error) = crate::attach::checked_embedded_flavor() {
        let message = format!("{error:#}");
        coordinator.note_scope_gap(
            "semantic lane unavailable".into(),
            format!("{message}; broad inventory continues without instance semantics"),
        );
        inventory_diagnostic(&format!(
            "p11scope: {message}; broad inventory continues without instance semantics"
        ));
        return fallback_shell(coordinator, scope, backend, scan_subset);
    }
    if key_operations {
        let spec = crate::attach::journal::JournalSpec {
            key_sizes: coordinator.key_sizes_requested(),
        };
        // Guard refusals at the mints disclose and end the startup
        // here, exactly as without the flag: only a refused journal
        // *start* retries ordinary, never a refused subset. The
        // subset refusal additionally names its path's remedy (rerun
        // on the scan path, check-the-manifest when manifests were
        // supplied), since the flag asked for rows no subset can serve.
        let (attach_subset, convert_subset) =
            match seal_mint_start_subsets(coordinator, scan_subset, true) {
                Ok(pair) => pair,
                Err(refusals) => {
                    note_key_operations_subset_refused(coordinator, &refusals, scan_subset);
                    return None;
                }
            };
        // The mints above are slow: recheck before the journal start.
        if stopped() {
            return None;
        }
        match seal_start_live(
            attach_subset,
            convert_subset,
            scope,
            backend,
            Some(&spec),
            &stopped,
        ) {
            Ok(lane) => {
                note_semantic_lane_sealed(true, key_operations);
                coordinator.note_semantic_sealed();
                return Some(lane);
            }
            Err(journal_refusal) => {
                // The sizes-off and ordinary retries below are separate
                // new capture attempts: a stop latching during the
                // journal start forbids them, so neither begins; the
                // refused start still discloses its unavailability
                // first, then names the skipped retry.
                if stopped() {
                    note_retry_skipped_on_stop(
                        coordinator,
                        spec.key_sizes,
                        &journal_refusal,
                        stop_cause(run_control),
                    );
                    return None;
                }
                // A sizes-on refusal retries the journal once with
                // sizes off, so a length-program load failure (a
                // verifier budget on an untested kernel) costs only
                // sizes, never the key rows. The retry re-mints: the
                // refused start consumed its subsets.
                let mut refusal = journal_refusal;
                if spec.key_sizes {
                    let sizes_reason = key_operations_refusal_reason(&refusal);
                    match retry_journal_without_sizes(
                        coordinator,
                        scope,
                        backend,
                        scan_subset,
                        &stopped,
                    ) {
                        RetryWithoutSizes::Sealed(lane) => {
                            coordinator.note_scope_gap(
                                "key sizes unavailable".into(),
                                format!(
                                    "{sizes_reason}; key operations continue without \
                                     operation-length sizes"
                                ),
                            );
                            inventory_diagnostic(&format!(
                                "p11scope: key sizes unavailable: {sizes_reason}; key operations \
                                 continue without operation-length sizes"
                            ));
                            coordinator.note_key_sizes_unavailable();
                            note_semantic_lane_sealed(true, key_operations);
                            coordinator.note_semantic_sealed();
                            return Some(*lane);
                        }
                        RetryWithoutSizes::Refused(retry_refusal) => {
                            // The sizes failure keeps its own named
                            // gap beside the key-operations gap below.
                            // Both journal attempts refused, so the
                            // sizes-off retry is named as refused: key
                            // operations do not continue behind it.
                            let retry_reason = key_operations_refusal_reason(&retry_refusal);
                            coordinator.note_scope_gap(
                                "key sizes unavailable".into(),
                                format!(
                                    "{sizes_reason}; sizes-off retry also refused \
                                     ({retry_reason})"
                                ),
                            );
                            inventory_diagnostic(&format!(
                                "p11scope: key sizes unavailable: {sizes_reason}; sizes-off \
                                 retry also refused ({retry_reason})"
                            ));
                            refusal = retry_refusal;
                        }
                        RetryWithoutSizes::Stopped => {
                            note_retry_skipped_on_stop(
                                coordinator,
                                true,
                                &refusal,
                                stop_cause(run_control),
                            );
                            return None;
                        }
                    }
                }
                let reason = key_operations_refusal_reason(&refusal);
                note_key_operations_unavailable(coordinator, &reason);
                journal_refused = Some(reason);
            }
        }
    }
    // A refused journal start consumed its subsets above; the retry
    // re-mints here. Recheck first (a stop latching during the
    // journal start forbids the retry) and again after the mints.
    let skip_ordinary = |coordinator: &mut InventoryCoordinator<OsProcessSource>| {
        if let Some(reason) = journal_refused.as_deref() {
            coordinator.note_scope_gap(
                KEY_OPERATIONS_RETRY_SKIPPED_SUBJECT.into(),
                ordinary_retry_skipped_reason(reason, stop_cause(run_control)),
            );
        }
    };
    if stopped() {
        skip_ordinary(coordinator);
        return None;
    }
    let Ok((attach_subset, convert_subset)) =
        seal_mint_start_subsets(coordinator, scan_subset, true)
    else {
        return None;
    };
    if stopped() {
        skip_ordinary(coordinator);
        return None;
    }
    match seal_start_live(
        attach_subset,
        convert_subset,
        scope,
        backend,
        None,
        &stopped,
    ) {
        Ok(lane) => {
            note_semantic_lane_sealed(false, key_operations);
            coordinator.note_semantic_sealed();
            Some(lane)
        }
        Err(refusal) => {
            // A stop latching during the start skips even the
            // fallback shell: no new work past the stop.
            if stopped() {
                return None;
            }
            coordinator.note_scope_gap(
                "semantic lane unavailable".into(),
                format!("{refusal}; broad inventory continues without instance semantics"),
            );
            fallback_shell(coordinator, scope, backend, scan_subset)
        }
    }
}

/// Bootstrap through the Detailed owner receipt, independently of the native
/// Inventory identity facade. Cgroup uses this same preparation inside its
/// original final-sample transaction, in commit_batch_inner.
pub(super) fn bind_semantic_callers(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
) {
    bind_semantic_callers_inner(coordinator, lane, None);
}

pub(super) fn bind_semantic_callers_inner(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    collected: Option<(
        &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        &crate::attach::SessionDrainProducers,
    )>,
) {
    crate::inventory_semantics::bind_semantic_callers_inner(coordinator, lane, collected)
}

/// The wall bound of the terminal owner's settles: the finish settle
/// backstop in production; a test may pose a shorter one for its
/// thread.
pub(super) fn terminal_settle_bound() -> Duration {
    #[cfg(test)]
    if let Some(bound) = TERMINAL_SETTLE_BOUND_FOR_TEST.with(std::cell::Cell::get) {
        return bound;
    }
    crate::inventory_semantics::JOINT_FINISH_SETTLE_TIMEOUT
}

#[cfg(test)]
thread_local! {
    static TERMINAL_SETTLE_BOUND_FOR_TEST: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
}

/// Pose this thread's terminal settle bound (`None` restores the
/// production backstop).
#[cfg(test)]
pub(super) fn pose_terminal_settle_bound_for_test(bound: Option<Duration>) {
    TERMINAL_SETTLE_BOUND_FOR_TEST.with(|cell| cell.set(bound));
}

/// Opens the native usage lane `mode` asks for. `native` that cannot start
/// is an error naming why; `auto` falls back to the scan lane with the gap
/// `native usage feed unavailable` (plan ruling D1). The interactive
/// dashboard services the lane through the same loop as the classic path
/// (C5.3). In a foreign PID namespace `--system` runs native (cookies bind
/// callers, never PID numbers) but no watch is ever claimed (ruling D1:
/// the run stays lossy).
pub(super) fn open_native_lane(
    mode: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    scope: impl Into<Scope>,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) -> Result<Option<NativeLane<FacadeLane>>> {
    // The run's `--provider-info` request was recorded on the
    // coordinator before this open: the lane loads (and opens)
    // the INFO programs and ring only when it is set.
    let provider_info = coordinator.provider_info_requested();
    open_native_lane_with(
        mode,
        attach_backend,
        scope,
        coordinator,
        |scope, budget, backend| {
            #[cfg(test)]
            if let Some(prepare) = native_preparation_test::take() {
                return prepare(scope, budget, backend, provider_info);
            }
            FacadeLane::prepare(scope, budget, backend, provider_info)
        },
    )
}

/// The auto-PID scan-fallback gap reason, pure over typed facts. The
/// grant advice rides only when a `Denied` refusal meets capabilities
/// actually missing outside a proven child user namespace: in one, no
/// grant inside it counts for BPF, and the summary already names the
/// host remedy (the refusal line embeds the stable userns code, so the
/// JSON `reason` carries it).
pub(super) fn pid_fallback_gap_reason(
    denied: bool,
    lacking: bool,
    init_user_ns: Option<bool>,
    summary: &str,
) -> String {
    if denied && lacking && init_user_ns != Some(false) {
        format!(
            "live capture refused ({summary}); grant the minimal capability set for \
             full capture (see 'p11scope doctor')"
        )
    } else {
        format!("live capture refused ({summary})")
    }
}

/// The preparation boundary permits testing its actual arguments and startup
/// refusal without loading BPF. An active lane's later refusals stay native.
pub(super) fn open_native_lane_with(
    mode: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    scope: impl Into<Scope>,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    prepare: impl FnOnce(
        crate::attach::capture::CaptureScope,
        InventoryBudget,
        crate::attach::BackendSelection,
    ) -> Result<FacadeLane>,
) -> Result<Option<NativeLane<FacadeLane>>> {
    let unavailable =
        |coordinator: &mut InventoryCoordinator<OsProcessSource>, reason: String| match mode {
            CaptureMode::Native => Err(anyhow::anyhow!(
                "--capture native: the native usage lane cannot run: {reason}"
            )),
            _ => {
                inventory_diagnostic(&format!(
                    "p11scope: native usage feed unavailable, continuing with the scan lane: {}",
                    crate::render::escape_controls(&reason)
                ));
                coordinator.note_scope_gap("native usage feed unavailable".into(), reason);
                Ok(None)
            }
        };
    if mode == CaptureMode::Scan {
        return Ok(None);
    }
    let scope = scope.into();
    let pid_scope = matches!(scope, Scope::Pid(_));
    let capture_scope = match scope {
        Scope::Pid(pid) => match PidPin::open(pid) {
            Ok(pin) => crate::attach::capture::CaptureScope::Pid(pin),
            Err(reason) => return unavailable(coordinator, reason),
        },
        Scope::System => crate::attach::capture::CaptureScope::System,
        scope @ Scope::Cgroup { .. } => crate::attach::capture::CaptureScope::cgroup(scope)?,
    };
    let capture = match prepare(
        capture_scope,
        coordinator.attach_set().budget(),
        attach_backend,
    ) {
        Ok(capture) => capture,
        Err(error)
            if error
                .downcast_ref::<crate::attach::MultiHostRefusal>()
                .is_some() =>
        {
            // An auto capture on a host without live support (old
            // kernels) falls back on every scope: counting is
            // impossible there, but the inventory still answers. The
            // gap names the host (ENOSYS may be a seccomp mask rather
            // than kernel age) and carries the short host summary
            // without the scan advice the fatal refusal prints: this
            // run already continued on the scan lane.
            if mode == CaptureMode::Auto
                && let Some(summary) = error
                    .downcast_ref::<crate::attach::MultiHostRefusal>()
                    .filter(|refusal| refusal.scan_fallback_eligible())
                    .map(crate::attach::MultiHostRefusal::unsupported_host_summary)
            {
                let reason = format!("call counts unavailable on this host: {summary}");
                return unavailable(coordinator, reason);
            }
            // A host-wide BPF refusal stays fatal, except that an auto PID
            // capture without root falls back to the scan lane with a named
            // gap (never-stop): the scan still answers which providers the
            // process maps, and the gap names the missing live capture.
            if mode == CaptureMode::Auto && pid_scope {
                let summary = crate::attach::summarize_native_preparation_error(&error);
                // The grant advice is gated on the typed cause, the live
                // mask, and the live user namespace (below): only a
                // `Denied` refusal with capabilities actually missing can
                // the setcap grant fix. An old kernel, a verifier-shaped
                // refusal, a denial with the set complete (lockdown/LSM),
                // or any refusal in a proven child user namespace (no
                // grant inside it counts for BPF) points at doctor — or
                // the host remedy — through the summary itself.
                let denied = error
                    .downcast_ref::<crate::attach::MultiHostRefusal>()
                    .is_some_and(crate::attach::MultiHostRefusal::needs_privilege_hint);
                let lacking =
                    !crate::caps::missing_for_live(crate::caps::read_effective().unwrap_or(0))
                        .is_empty();
                let reason = pid_fallback_gap_reason(
                    denied,
                    lacking,
                    crate::userns::in_init_user_ns(),
                    &summary,
                );
                return unavailable(coordinator, reason);
            }
            return Err(error);
        }
        Err(error) => {
            return unavailable(
                coordinator,
                crate::attach::summarize_native_preparation_error(&error),
            );
        }
    };
    let backend = crate::inventory_capture::CaptureLane::<PidPin>::backend(&capture);
    let numbering = crate::pidns::numbering();
    let lossy = (!numbering.agrees()).then(|| {
        format!(
            "observer PID namespace {}, /proc numbering {}: native witnesses bind callers \
             through pidfd cookies, but a caller's absence of use cannot be proven \
             (pid_namespace)",
            numbering.observer.label(),
            numbering.proc_view.label()
        )
    });
    match NativeLane::start(capture, coordinator, LaneWindows::PROVISIONAL, lossy) {
        Ok(lane) => {
            // Shed the transient startup grant once attach completes,
            // mirroring `Session::drop_post_setup_capabilities`: a multi
            // lane drops `CAP_SYS_ADMIN` (no `perf_event_open` remains
            // past attach), a singles lane keeps it for dynamic perf
            // re-attach. The native lane has no perf-dynamic case (a PID
            // scope with an unproven pid filter falls back to singles
            // before this point), so multi alone decides. The sets come
            // from `capget`, never `/proc`. Sets already at keep skip
            // the drop, like the session shed. Fail-closed like the
            // startup drop.
            let multi = backend.backend == crate::attach::AttachBackend::Multi;
            if multi {
                let sets = crate::caps::read_sets_via_capget()
                    .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))?;
                // Inventory lanes are never owned `run` sessions.
                let keep = crate::caps::post_setup_keep(multi, true, false, sets.effective);
                if crate::caps::post_setup_shed_needed(keep, sets) {
                    crate::caps::drop_to_keep(keep)
                        .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))?;
                }
            }
            inventory_diagnostic(&lane_active_line(&backend));
            Ok(Some(lane))
        }
        Err((mut capture, reason)) => {
            crate::inventory_capture::retire_refused(&mut capture, Duration::from_secs(2));
            drop(capture);
            unavailable(coordinator, reason)
        }
    }
}

/// The stderr line a native lane starts with: its attach mechanism and,
/// under `auto`, why it fell back to per-offset links.
pub(super) fn lane_active_line(backend: &crate::inventory_capture::LaneBackend) -> String {
    let fallback = backend.fallback.as_deref().map_or(String::new(), |reason| {
        format!(
            "; uprobe-multi fallback: {}",
            crate::render::escape_controls(reason)
        )
    });
    format!(
        "p11scope: native usage lane active (Inventory capture activated, {} links, \
         --attach-backend {}{fallback})",
        backend.mechanism(),
        backend.selection_label()
    )
}

/// The stage-timings suffix for a lifecycle-ring high-water: bytes and
/// share of this build's ring. Timings output only, never schema.
pub(super) fn lifecycle_high_water_suffix(high_water_bytes: u64) -> String {
    let ring = u64::from(crate::attach::EXPECTED_INVENTORY_DISCOVERY_BYTES);
    let percent = high_water_bytes.saturating_mul(100) / ring.max(1);
    format!("; lifecycle ring high-water: {high_water_bytes} B ({percent}% of {ring} B)")
}

/// The stderr line a native run ends with: what it attached, how its
/// retirement ended, and its settlement (plus, under stage timings, the
/// run's lifecycle-ring high-water).
/// The INFO teardown clause for a closed retirement: nothing when
/// the scrub proved an empty stash, else the unproven flag and the
/// concrete cause beside the detach counts (spec §17.4).
pub(super) fn info_teardown_suffix(cleanup: &crate::attach::capture::CleanupSummary) -> String {
    let mut suffix = String::new();
    if cleanup.info_teardown_unproven {
        suffix.push_str("; info teardown unproven");
    }
    if let Some(error) = &cleanup.info_scrub_error {
        suffix.push_str(if cleanup.info_teardown_unproven {
            ": "
        } else {
            "; info scrub error: "
        });
        suffix.push_str(&crate::render::escape_controls(error));
    }
    suffix
}

pub(super) fn stop_line(summary: &LaneSummary) -> String {
    let retirement = match &summary.retirement {
        crate::inventory_capture::Retirement::Closed(cleanup) => format!(
            "retirement closed ({} of {} links closed{}{})",
            cleanup.closed,
            cleanup.attempted,
            if cleanup.failures.is_empty() {
                String::new()
            } else {
                format!(", {} close failures", cleanup.failures.len())
            },
            info_teardown_suffix(cleanup),
        ),
        crate::inventory_capture::Retirement::Unsettled(reason) => format!(
            "retirement unsettled: {}",
            crate::render::escape_controls(reason)
        ),
    };
    let mut line = format!(
        "p11scope: native capture stopped after {} pass{}: {} endpoints attached ({} links), \
         {} failed; {retirement}; settlement {}",
        summary.passes,
        if summary.passes == 1 { "" } else { "es" },
        summary.attached,
        summary.backend.mechanism(),
        summary.failed,
        crate::inventory_capture::SETTLEMENT,
    );
    if crate::inspect_system::stage_timings_requested()
        && let Some(high_water) = summary.lifecycle_high_water_bytes
    {
        line.push_str(&lifecycle_high_water_suffix(high_water));
    }
    line
}
