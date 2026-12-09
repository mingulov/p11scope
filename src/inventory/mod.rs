//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `p11scope inventory`: which module is used by whom.
//!
//! One snapshot pass, or a `--duration` observation window of passes,
//! over `--pid` or `--system`: every pass collects the scope, reconciles
//! caller incarnations, and publishes caller/module/edge facts through
//! the coordinator batch. The JSON document (`p11scope/inventory/v1`)
//! carries stable capture-local IDs, timestamps on the capture clock,
//! lifecycle state, and explicit gaps. `--capture` picks the usage lane:
//! the scan lane reads `/proc` only (usage columns read unknown), the
//! native lane (`inventory_capture`) adds the Inventory BPF object's
//! witnesses. Mappings are never reported as observed calls.

use crate::attach::Scope;
use crate::capacity::{InventoryBudget, inventory_endpoint_budget};
use crate::cli::{CaptureMode, InspectScope};
use crate::discovery::caller_registry::{
    CallerEvent, ImageAuthority, ModuleId, OsProcessSource, ProcessSource, RegistryLimits,
    UseCoverage, collapse_launcher_chain, now_ns,
};
#[cfg(test)]
use crate::discovery::caller_registry::{CallerId, MappingState, ModuleKey};
use crate::discovery::engine::inventory::UnavailableImageGuard;
use crate::discovery::engine::inventory::image_guard::ImageAcquisition;
use crate::discovery::engine::inventory_coordinator::{
    EXIT_STAGED_DISPOSAL_SETTLE_POLLS, InventoryCoordinator, InventoryScope, JointCommitProgress,
    PassReport,
};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::native_binding::NativeIdentity;
#[cfg(test)]
use crate::inventory_capture::run_classic;
use crate::inventory_capture::{
    BlockDisposition, CgroupJobFailure, ClassicCompletion, ClassicOutcome, CollectJob,
    CollectedPass, ExitRelease, ExitRetention, FacadeLane, LaneSummary, LaneWindows, LoopClock,
    NativeLane, PassCommitProgress, PassDriver, Publish, RetainedBlock, RetainedClassicRun,
    RetainedWorkBudget, SERVICE_TICK, Stopped, ZeroPassStop, poll_retained_classic,
    run_classic_finalizing,
};
use crate::inventory_dashboard::{
    DashboardIo, Display, DisplayAccount, RESCAN_INTERVAL, RESTORE_RETRY_BUDGET, StderrRoute,
    StopFlag,
};
use crate::inventory_diagnostics::{
    CaptureOutcome, CaptureSettlement, DiagnosticConfig, DiagnosticOutcome, DiagnosticScope,
    RetainedIdentityView,
};
use crate::inventory_diagnostics_output::{DiagnosticsDestination, PrepareError};
use crate::inventory_event_identity::IdentityIndex;
use crate::inventory_events::{
    DeferredCounts, EdgeEmitter, EventWriter, GapEmitter, InstanceEmitter, KeyOperationEmitter,
    TotalsCadence, caller_event_payload, combined_dump_fits, ended_payload, pass_payload,
    settle_ended_combined, started_payload,
};
use crate::inventory_output::{FdStdout, FinalStdout, StdoutFailureReason, StdoutResult};
#[cfg(test)]
use crate::inventory_output::{WriterStdout, WriterStdoutWithStderr};
use crate::inventory_present::{DASHBOARD_ACTIVITY_WINDOW_NS, Presentation, render_snapshot};
use crate::output::AtomicFile;
use crate::process::PidPin;
use anyhow::{Context as _, Result};
#[cfg(test)]
use p11scope_ebpf_common::ImageIdentity;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DOC_ID: &str = "p11scope/inventory/v1";

/// Rescan interval inside a `--duration` observation window.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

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

// G21's explicit engine pilot can accelerate scans without changing the
// production cadence, clock, native lane, coordinator, or recorder capacities.
// Thread-local scoped custody prevents concurrent tests from changing each other.
#[cfg(test)]
std::thread_local! {
    static TEST_INVENTORY_POLL_INTERVAL: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn inventory_test_poll_interval() -> Duration {
    TEST_INVENTORY_POLL_INTERVAL.with(|value| value.get().unwrap_or(POLL_INTERVAL))
}

// Classic pass publications through the runner closure below, counted
// on this thread only (parallel tests keep their own count, like the
// cadence above). A multi-pass test stops after N publications instead
// of racing a deadline against the cadence: the count is then exact
// whatever the host load, and the run duration stays a pure backstop
// over single-pass latency. Reset before each run; libtest reuses
// threads across tests.
#[cfg(test)]
std::thread_local! {
    static TEST_CLASSIC_PASS_PUBLICATIONS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// One more classic pass reached publication on this thread.
#[cfg(test)]
fn note_classic_pass_publication_for_test() {
    TEST_CLASSIC_PASS_PUBLICATIONS.with(|count| count.set(count.get().saturating_add(1)));
}

/// How many classic passes reached publication on this thread since
/// the last [`reset_classic_pass_publications_for_test`].
#[cfg(test)]
fn classic_pass_publications_for_test() -> u64 {
    TEST_CLASSIC_PASS_PUBLICATIONS.with(|count| count.get())
}

/// Forget this thread's classic pass publications before a run.
#[cfg(test)]
fn reset_classic_pass_publications_for_test() {
    TEST_CLASSIC_PASS_PUBLICATIONS.with(|count| count.set(0));
}

#[cfg(test)]
fn with_inventory_test_poll_interval<T>(interval: Duration, action: impl FnOnce() -> T) -> T {
    assert!(
        !interval.is_zero(),
        "the real engine pilot needs a positive cadence"
    );
    struct Restore(Option<Duration>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_INVENTORY_POLL_INTERVAL.with(|value| value.set(self.0));
        }
    }
    let _restore =
        Restore(TEST_INVENTORY_POLL_INTERVAL.with(|value| value.replace(Some(interval))));
    action()
}

#[cfg(test)]
#[test]
fn inventory_test_poll_interval_is_scoped_and_thread_local() {
    assert_eq!(inventory_test_poll_interval(), POLL_INTERVAL);
    with_inventory_test_poll_interval(Duration::from_millis(10), || {
        assert_eq!(inventory_test_poll_interval(), Duration::from_millis(10));
        assert_eq!(
            std::thread::spawn(inventory_test_poll_interval)
                .join()
                .unwrap(),
            POLL_INTERVAL
        );
        with_inventory_test_poll_interval(Duration::from_millis(20), || {
            assert_eq!(inventory_test_poll_interval(), Duration::from_millis(20));
        });
        assert_eq!(inventory_test_poll_interval(), Duration::from_millis(10));
        let failed = std::panic::catch_unwind(|| {
            with_inventory_test_poll_interval(Duration::from_millis(30), || {
                std::panic::resume_unwind(Box::new("controlled cadence unwind"));
            });
        });
        assert!(failed.is_err());
        assert_eq!(inventory_test_poll_interval(), Duration::from_millis(10));
    });
    assert_eq!(inventory_test_poll_interval(), POLL_INTERVAL);
}

/// Gate-selected inter-pass cadence for G21 legs (S lever): integer
/// milliseconds in `P11SCOPE_G21_POLL_INTERVAL_MS`, applied through the
/// same scoped override as the pilot. Unset means the production default;
/// the production `POLL_INTERVAL` itself is never changed by this knob.
#[cfg(test)]
const GATE_POLL_INTERVAL_ENV: &str = "P11SCOPE_G21_POLL_INTERVAL_MS";

/// Parse a gate cadence value: `None` (unset) is exactly the production
/// default. Anything else must be a positive integer millisecond count; an
/// invalid value is a loud error naming the variable, never a silent
/// fallback to a different cadence.
#[cfg(test)]
fn parse_gate_poll_interval(value: Option<&str>) -> Result<Duration> {
    let Some(value) = value else {
        return Ok(POLL_INTERVAL);
    };
    let millis: u64 = value.trim().parse().map_err(|_| {
        anyhow::anyhow!(
            "{GATE_POLL_INTERVAL_ENV}={value:?} is not a positive integer millisecond count"
        )
    })?;
    if millis == 0 {
        return Err(anyhow::anyhow!(
            "{GATE_POLL_INTERVAL_ENV}={value:?} is not a positive integer millisecond count"
        ));
    }
    Ok(Duration::from_millis(millis))
}

/// The honest-split declaration every gate run prints up front: the
/// cadence it runs at, the production default beside it, and whether the
/// two differ. Cost claims need this label.
#[cfg(test)]
fn declare_gate_poll_interval(source: &str, interval: Duration) -> String {
    format!(
        "G21_CADENCE_DECLARED cadence_ms={} default_ms={} accelerated={} source={source}",
        interval.as_millis(),
        POLL_INTERVAL.as_millis(),
        interval != POLL_INTERVAL,
    )
}

/// Run `action` at the gate-selected cadence, declaring it first. Split
/// from the environment read so tests pin values without touching the
/// process environment.
#[cfg(test)]
fn with_gate_poll_interval_value<T>(value: Option<&str>, action: impl FnOnce() -> T) -> Result<T> {
    let interval = parse_gate_poll_interval(value)?;
    let source = match value {
        None => format!("default(unset {GATE_POLL_INTERVAL_ENV})"),
        Some(set) => format!("{GATE_POLL_INTERVAL_ENV}={set}"),
    };
    eprintln!("{}", declare_gate_poll_interval(&source, interval));
    Ok(with_inventory_test_poll_interval(interval, action))
}

/// Run `action` at the `P11SCOPE_G21_POLL_INTERVAL_MS` cadence (unset =
/// production default), declaring it first.
#[cfg(test)]
fn with_gate_poll_interval<T>(action: impl FnOnce() -> T) -> Result<T> {
    let value = std::env::var(GATE_POLL_INTERVAL_ENV).ok();
    with_gate_poll_interval_value(value.as_deref(), action)
}

#[cfg(test)]
#[test]
fn gate_poll_interval_unset_is_production_default() {
    // The S lever never moves the production cadence: an unset gate is
    // exactly the 1s classic-loop interval.
    assert_eq!(POLL_INTERVAL, Duration::from_secs(1));
    assert_eq!(
        parse_gate_poll_interval(None).unwrap(),
        Duration::from_secs(1)
    );
}

/// The running-hook Joint budget sustains the fastest paced rate: a
/// saturated quantum, its seal and its phases fit one hook, so the
/// EVENTS ring drains instead of fragmenting cycles across hooks. An
/// engineering floor: it may be raised, never lowered.
#[test]
fn running_hook_budget_sustains_paced_rates() {
    const _: () = assert!(
        RUNNING_HOOK_ACTIONS >= 8192,
        "one hook carries a saturated quantum plus its seal"
    );
    const _: () = assert!(
        RUNNING_HOOK_DEADLINE.as_millis() >= 120,
        "one hook has wall room for the seal"
    );
}

#[cfg(test)]
#[test]
fn gate_poll_interval_parses_millis() {
    assert_eq!(
        parse_gate_poll_interval(Some("250")).unwrap(),
        Duration::from_millis(250)
    );
    assert_eq!(
        parse_gate_poll_interval(Some("10")).unwrap(),
        Duration::from_millis(10)
    );
    assert_eq!(
        parse_gate_poll_interval(Some("1000")).unwrap(),
        POLL_INTERVAL
    );
}

#[cfg(test)]
#[test]
fn gate_poll_interval_rejects_invalid_loudly() {
    for value in ["", "0", "-1", "abc", "1.5", "18446744073709551616"] {
        let message = parse_gate_poll_interval(Some(value))
            .unwrap_err()
            .to_string();
        assert!(
            message.contains(GATE_POLL_INTERVAL_ENV),
            "invalid gate value {value:?} must name its variable: {message}"
        );
    }
}

#[cfg(test)]
#[test]
fn gate_cadence_declaration_states_interval_and_default() {
    let accelerated = declare_gate_poll_interval(
        "P11SCOPE_G21_POLL_INTERVAL_MS=250",
        Duration::from_millis(250),
    );
    assert!(
        accelerated.contains("G21_CADENCE_DECLARED"),
        "{accelerated}"
    );
    assert!(accelerated.contains("cadence_ms=250"), "{accelerated}");
    assert!(accelerated.contains("default_ms=1000"), "{accelerated}");
    assert!(accelerated.contains("accelerated=true"), "{accelerated}");
    let control = declare_gate_poll_interval("default(unset)", POLL_INTERVAL);
    assert!(control.contains("cadence_ms=1000"), "{control}");
    assert!(control.contains("accelerated=false"), "{control}");
}

#[cfg(test)]
#[test]
fn gate_override_applies_configured_cadence_and_restores() {
    let inside = with_gate_poll_interval_value(Some("250"), inventory_test_poll_interval).unwrap();
    assert_eq!(inside, Duration::from_millis(250));
    assert_eq!(inventory_test_poll_interval(), POLL_INTERVAL);
    with_gate_poll_interval_value(None, || {
        assert_eq!(inventory_test_poll_interval(), POLL_INTERVAL);
    })
    .unwrap();
    assert!(with_gate_poll_interval_value(Some("0"), || {}).is_err());
}

/// Maximum wait for staged semantic evidence without current receipts.
/// Receipt-bearing batches publish during the tick that stages them.
const STAGED_SEMANTIC_MAX_AGE: Duration = Duration::from_secs(1);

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
const SELECTED_PREPARATION_WINDOW: Duration = Duration::from_secs(30);

/// One scheduled pre-view baseline acquisition's read window (DR37
/// scheduler): the single-target query shares the service tick, like
/// a metadata observation quantum (JOB_BUDGET). Expiry fails the one
/// attempt, which retries only for a new frame/pair.
const PROMOTION_BASELINE_WINDOW: Duration = Duration::from_millis(25);

/// Wall bound on a continuously pending Joint commit inside the
/// retained drain: a healthy commit publishes in milliseconds, so a
/// commit still Pending past this is stuck and the drain holds the
/// lane (named gap, Partial summary) so the report still writes.
/// Sixty seconds aligns with the normal-stop figure; it is a
/// backstop, not a pacing target.
const RETAINED_JOINT_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(60);

struct DiagnosticRequest<'a> {
    path: Option<&'a Path>,
    pid_filter: Option<u32>,
    second_signal: &'a dyn Fn() -> bool,
}

impl DiagnosticRequest<'_> {
    #[cfg(test)]
    fn disabled() -> Self {
        Self {
            path: None,
            pid_filter: None,
            second_signal: &|| false,
        }
    }
}

/// Destination names and filesystem errors can contain target-controlled
/// text. Keep the single diagnostic notice control-safe and bounded.
fn diagnostics_notice(line: &str, notice: &mut dyn FnMut(&str)) {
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
struct DiagnosticsState {
    path: PathBuf,
    destination: Option<DiagnosticsDestination>,
    failed: bool,
}

impl DiagnosticsState {
    fn prepare(path: &Path, report: Option<&Path>, event_log: Option<&Path>) -> Result<Self> {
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

    fn enable<Source: ProcessSource>(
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

    fn finish<Source: ProcessSource>(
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
struct RetainedDiagnosticsIdentity<'a, Source: ProcessSource>(&'a InventoryCoordinator<Source>);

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

fn diagnostic_outcome(native_available: bool, failed: bool, stopped: bool) -> DiagnosticOutcome {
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
fn inventory_diagnostic(line: &str) {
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
    writer: Option<EventWriter>,
    first_error: Option<String>,
    stdout_loss: Option<String>,
    stdout_requested: bool,
    /// The stdout shed totals and first reason label, kept past a
    /// retirement so the report's `event_output` stays exact.
    lost: (u64, u64),
    lost_kind: Option<&'static str>,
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

    fn retire(&mut self, stage: &'static str, error: String) -> String {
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
    event_log_confirmed: Option<bool>,
    event_log_stdout: bool,
    report_committed: Option<bool>,
    stdout_result: Option<StdoutResult>,
    stderr_result: Option<StdoutResult>,
    failures: Vec<String>,
    diagnostics_failed: bool,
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

    fn notices(&self, previously_reported: Option<&str>, notice: &mut dyn FnMut(&str)) {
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
fn registry_limits(max_gaps: Option<usize>) -> RegistryLimits {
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
struct QuietGuard {
    summary_was: bool,
    progress_was: bool,
}

impl QuietGuard {
    fn arm(quiet: bool) -> Self {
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

#[allow(clippy::too_many_arguments)]
pub fn run(
    scope: impl Into<crate::cli::ScopeArg>,
    modules: &[PathBuf],
    excludes: &[PathBuf],
    manifests: &[PathBuf],
    prearm_modules: &[PathBuf],
    forwarding_modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    max_endpoints: Option<u64>,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    diagnostics: Option<&Path>,
    diagnostics_pid: Option<u32>,
    identity_backend: crate::cli::IdentityBackendSelection,
    identity_backend_explicit: bool,
    caller_metadata: crate::cli::CallerMetadataMode,
    key_operations: bool,
    // `--key-sizes`: opt-in length capture and size inference beside
    // `--key-operations` (spec §10.5). Programmatic callers face the
    // same refusals as the CLI (below); the run records it on the
    // coordinator.
    key_sizes: bool,
    // `--provider-info`: opt-in provider, token and mechanism info
    // capture (spec §17). Programmatic callers face the same
    // refusals as the CLI (below); the run records it on the
    // coordinator.
    provider_info: bool,
    quiet: bool,
) -> Result<i32> {
    if !manifests.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--manifest requires --capture auto or native");
    }
    if !prearm_modules.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--prearm-module requires --capture auto or native");
    }
    // The opt-in gate before any load: a scan pairing refuses by
    // name (mirroring the parse refusal for programmatic callers).
    // A build without the journal object does NOT refuse here
    // (F-08): `start_semantic_lane` owns that refusal, naming the
    // finite build reason as a key-operations gap while broad S1
    // inventory continues. Never silently ignored.
    if key_operations && capture == CaptureMode::Scan {
        anyhow::bail!("--key-operations requires --capture auto or native");
    }
    // The opt-in gates before any load, mirroring the parse refusals
    // for programmatic callers (spec §10.5).
    if key_sizes && cfg!(feature = "stub-object-attributes") {
        anyhow::bail!("--key-sizes requires key-size capture (this build was made without it)");
    }
    if key_sizes && !key_operations {
        anyhow::bail!("--key-sizes requires --key-operations");
    }
    if provider_info && cfg!(feature = "stub-object-attributes") {
        anyhow::bail!(
            "--provider-info requires provider-info capture (this build was made without it)"
        );
    }
    if provider_info && capture == CaptureMode::Scan {
        anyhow::bail!("--provider-info requires --capture auto or native");
    }
    let scope: crate::cli::ScopeArg = scope.into();
    if identity_backend_explicit && !matches!(scope, crate::cli::ScopeArg::System) {
        anyhow::bail!(
            "--identity-backend cannot be used outside system inventory (use inventory --system)"
        );
    }
    // A named pid with no live process fails here with the one operator
    // line, before budgets, sinks, or scans: there is nothing to observe.
    // The inner run fns keep their own flows for unit-test seams.
    if let crate::cli::ScopeArg::Pid(pid) = &scope
        && crate::process::generation_gone(*pid)
    {
        return Err(crate::process::MissingNamedProcess { pid: *pid }.into());
    }
    let endpoint_budget = inventory_endpoint_budget(max_endpoints).map_err(anyhow::Error::msg)?;
    // Past the usage refusals: arm display shaping for the whole run.
    let _quiet = QuietGuard::arm(quiet);
    let stdout_tty = crate::inventory_dashboard::fd_is_tty(1);
    // SIGINT/SIGTERM/SIGHUP end the loop, classic or dashboard, through
    // its stop path (the final sinks are still written).
    let stop = StopFlag::install()?;
    let signals = || stop.signal_count();
    let mut stdout = FdStdout::new(1, &signals);
    let identity = matches!(scope, crate::cli::ScopeArg::System).then_some(identity_backend);
    run_with_terminal_budget(
        scope,
        modules,
        excludes,
        manifests,
        prearm_modules,
        forwarding_modules,
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        endpoint_budget,
        duration,
        out,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        capture,
        attach_backend,
        identity,
        caller_metadata == crate::cli::CallerMetadataMode::Cgroup,
        &|| stop.stopped(),
        &|| stop.note_outputs_attempted(),
        stdout_tty,
        &mut stdout,
        &DashboardIo::stdio(),
        DiagnosticRequest {
            path: diagnostics,
            pid_filter: diagnostics_pid,
            second_signal: &|| stop.signal_count() >= 2,
        },
        Some(stop.signal_source()),
        &crate::attach::require_multi_capable_host,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
        key_operations,
        key_sizes,
        provider_info,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_with_writer(
    scope: InspectScope,
    modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    stop: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    stdout_tty: bool,
    stdout: &mut dyn FinalStdout,
) -> Result<i32> {
    run_with_terminal(
        scope,
        modules,
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        duration,
        out,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        capture,
        attach_backend,
        stop,
        outputs_attempted,
        stdout_tty,
        stdout,
        &DashboardIo::stdio(),
    )
}

/// `run_with_writer` with the interactive dashboard's terminal named
/// (production: stdout and stdin; the privileged slow-terminal cell: a
/// pty).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_with_terminal(
    scope: InspectScope,
    modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    stop: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    stdout_tty: bool,
    stdout: &mut dyn FinalStdout,
    terminal: &DashboardIo,
) -> Result<i32> {
    run_with_terminal_inner(
        scope,
        modules,
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        duration,
        out,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        capture,
        attach_backend,
        stop,
        outputs_attempted,
        stdout_tty,
        stdout,
        terminal,
        #[cfg(test)]
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_with_terminal_inner(
    scope: InspectScope,
    modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    stop: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    stdout_tty: bool,
    stdout: &mut dyn FinalStdout,
    terminal: &DashboardIo,
    #[cfg(test)] event_fault: Option<crate::inventory_events::EventFault>,
) -> Result<i32> {
    run_with_terminal_diagnostics(
        scope,
        modules,
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        duration,
        out,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        capture,
        attach_backend,
        None,
        stop,
        outputs_attempted,
        stdout_tty,
        stdout,
        terminal,
        DiagnosticRequest::disabled(),
        event_fault,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_with_terminal_diagnostics(
    scope: InspectScope,
    modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    identity: Option<crate::cli::IdentityBackendSelection>,
    stop: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    stdout_tty: bool,
    stdout: &mut dyn FinalStdout,
    terminal: &DashboardIo,
    request: DiagnosticRequest<'_>,
    event_fault: Option<crate::inventory_events::EventFault>,
) -> Result<i32> {
    run_with_terminal_budget(
        scope,
        modules,
        &[],
        &[],
        &[],
        &[],
        hooks,
        json,
        max_scan_pids,
        max_gaps,
        inventory_endpoint_budget(None).map_err(anyhow::Error::msg)?,
        duration,
        out,
        dashboard,
        event_log,
        event_rotate_bytes,
        event_max_files,
        event_interval,
        capture,
        attach_backend,
        identity,
        false,
        stop,
        outputs_attempted,
        stdout_tty,
        stdout,
        terminal,
        request,
        None,
        &|| Ok(crate::attach::MultiCapableHost::for_test()),
        event_fault,
        None,
        false,
        false,
        false,
    )
}

// A primary-destination validation must not add an unbounded directory walk.
const PRIMARY_ALIAS_MAX_DIRECTORY_VISITS: usize = 4096;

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
fn validate_primary_destinations(report: Option<&Path>, event_log: Option<&Path>) -> Result<()> {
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
fn primary_rotation_name(name: &std::ffi::OsStr, prefix: &str) -> bool {
    let Some(number) = name.to_str().and_then(|name| name.strip_prefix(prefix)) else {
        return false;
    };
    number
        .parse::<u64>()
        .is_ok_and(|sequence| sequence.to_string() == number)
}

fn primary_existing_identity(path: &Path) -> Result<Option<(u64, u64)>> {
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

fn primary_alias_conflict(report: &Path, kind: &str, other: &Path) -> anyhow::Error {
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
fn pin_inventory_prearm(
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

/// Test-only count of pass-heap reclamations on any thread: each
/// classic pass publication reclaims once.
#[cfg(test)]
static RECLAIM_PASS_HEAP_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Test-only read of the pass-heap reclamation count.
#[cfg(test)]
pub(crate) fn reclaim_pass_heap_calls() -> u64 {
    RECLAIM_PASS_HEAP_CALLS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Test-only reset of the pass-heap reclamation count.
#[cfg(test)]
pub(crate) fn reset_reclaim_pass_heap_calls() {
    RECLAIM_PASS_HEAP_CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
}

/// Release pass-transient heap pages back to the kernel after a classic
/// inventory pass or a profile frame publishes. A `--system` pass pins
/// hundreds of module files and buffers the match; glibc otherwise
/// retains the freed peak (about 200 MiB here) for the rest of the run,
/// leaving the soak's 256 MiB bound no margin under load. A hint only:
/// it never frees live state. It costs ~0.4 ms per pass or frame once
/// steady (first call ~45 ms on a 210 MiB fragmented heap;
/// v060-manifest-soak-bounds round 2) — far under the ~2-4 s pass period
/// and the 1 s default profile frame; on the profile path itself the trim
/// measures p50 ~0.2 ms steady (first frame ~5 ms; 27 frames, debug
/// observer, v070-soak-leak round 2), 0.02% of a 1 s frame. At
/// `--drain-interval-ms` below ~100 ms each trim finds proportionally
/// less (p50 ~0.15 ms over 1576 frames at a 5 ms drain) and stays a small
/// fraction of the frame's own pin/snapshot/render work.
///
/// glibc only: musl provides no `malloc_trim` at all (absent from musl
/// 1.2.5 and from rustc's self-contained musl libc, so an unconditional
/// call would not link the static release observer), and the call is
/// compiled out on non-glibc targets. The static musl release observer
/// therefore keeps its allocator's default retention; three Fedora
/// 1800 s release soaks hold RSS flat at ~80 MB peak (round 2),
/// bounded without the trim.
pub(crate) fn reclaim_pass_heap() {
    #[cfg(test)]
    RECLAIM_PASS_HEAP_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    trim_pass_heap();
}

/// The trim half of [`reclaim_pass_heap`], for sites that are not a
/// pass publication boundary (no test counter).
pub(crate) fn trim_pass_heap() {
    // SAFETY: malloc_trim takes a pad length and releases free top pages;
    // it is thread-safe, takes no pointers, and cannot free live state.
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// One owned pass transient awaiting its drop on the reclaim worker.
type ReclaimItem = Box<dyn Send>;

/// Handoffs the reclaim worker may queue behind the one it is
/// dropping. A pass hands at most two transients (the catalog and the
/// lowering), and a healthy drop finishes in milliseconds, so a full
/// queue means the worker is stuck (a close blocked on a wedged FUSE
/// daemon): the next value stays in custody instead of waiting.
const RECLAIM_QUEUE_DEPTH: usize = 2;

/// Typed counts of the pass-heap reclaim (D3). `worker_busy` counts
/// the services that found the worker busy (monotonic, saturating);
/// `held` is the custody waiting now for the next pass's handoff;
/// `handed` counts values the worker took; `unavailable` counts the
/// services that retained custody because no worker was running
/// (spawn failed); the next pass retries the spawn. No value is
/// ever dropped on the calling thread.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReclaimCounts {
    pub(crate) worker_busy: u64,
    pub(crate) held: usize,
    pub(crate) handed: u64,
    pub(crate) unavailable: u64,
}

enum ReclaimWorker {
    NotStarted,
    Running(std::sync::mpsc::SyncSender<ReclaimItem>),
}

/// Pass-heap reclaim off the main loop (D3): one long-lived worker
/// thread, fed through a bounded channel, drops pass transients that
/// were allocated on the collector thread, so freeing them never
/// leaves their pages on the main thread's heap. The caller never
/// waits for the worker: a full queue keeps the value in this
/// custody, counts `worker_busy`, and the next pass hands it again,
/// so the main loop keeps servicing the rings even when a close in
/// the drop blocks (a pinned module fd on a stopped FUSE daemon).
/// The worker is long-lived, so unlike the old per-pass worker it
/// keeps its tcache across passes, and the pass trim
/// ([`trim_pass_heap`]) stays at the publication seam where it can
/// run before the worker has finished dropping: freed pages then
/// come back one pass late. This only affects glibc builds; the
/// static musl release compiles the trim out.
pub(crate) struct PassReclaim {
    worker: ReclaimWorker,
    // Behind a mutex only so the owner stays `Sync` (the values are
    // `Send` alone); every access is `get_mut`, never a lock wait.
    custody: std::sync::Mutex<std::collections::VecDeque<ReclaimItem>>,
    counts: ReclaimCounts,
    /// Handed values the worker finished dropping (FD-census tests
    /// wait for this to catch up with `handed`; production never
    /// waits).
    completed: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Fault injection (tests only): the next N worker-spawn
    /// attempts fail, so twins can prove the no-worker path
    /// retains custody instead of dropping inline.
    #[cfg(test)]
    spawn_failures_remaining: u32,
}

impl Default for PassReclaim {
    fn default() -> Self {
        Self::new()
    }
}

impl PassReclaim {
    pub(crate) fn new() -> Self {
        Self {
            worker: ReclaimWorker::NotStarted,
            custody: std::sync::Mutex::new(std::collections::VecDeque::new()),
            counts: ReclaimCounts::default(),
            completed: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            spawn_failures_remaining: 0,
        }
    }

    /// Tests only: fail the next `n` worker-spawn attempts.
    #[cfg(test)]
    fn fail_next_spawns(&mut self, n: u32) {
        self.spawn_failures_remaining = self.spawn_failures_remaining.saturating_add(n);
    }

    /// Tests only: pose a stalled reclaim (one held value, no running
    /// worker) so twins can prove the terminal stall disclosure
    /// exactly. Deterministic: the injected spawn failure keeps the
    /// worker unstarted, so no thread starts and no custody drains.
    #[cfg(test)]
    pub(crate) fn pose_stall_for_test(&mut self) {
        self.fail_next_spawns(1);
        self.hand_off(0u8);
    }

    /// Tests only: consume one injected spawn failure.
    fn injected_spawn_failure(&mut self) -> bool {
        #[cfg(test)]
        if self.spawn_failures_remaining > 0 {
            self.spawn_failures_remaining -= 1;
            return true;
        }
        false
    }

    /// Hand `value` to the reclaim worker without waiting. Earlier
    /// custody goes first; a busy worker, or no running worker at
    /// all, keeps the rest here for the next pass.
    pub(crate) fn hand_off<T: Send + 'static>(&mut self, value: T) {
        self.custody_mut().push_back(Box::new(value));
        self.service();
    }

    fn custody_mut(&mut self) -> &mut std::collections::VecDeque<ReclaimItem> {
        self.custody
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Retry the custody: one non-blocking handoff attempt per held
    /// value, in order, stopping at the first refusal (counted
    /// once). When no worker is running, the values stay in
    /// custody: dropping them here could close file descriptors on
    /// the calling thread.
    pub(crate) fn service(&mut self) {
        let mut pending = std::mem::take(self.custody_mut());
        while let Some(item) = pending.pop_front() {
            let Some(sender) = self.sender() else {
                // No worker is running (spawn failed): retain the
                // value and the rest, count the stall once, and let
                // the next pass retry the spawn. Nothing drops here:
                // these values can close file descriptors, and a
                // blocked close must not stop the calling thread.
                pending.push_front(item);
                self.counts.unavailable = self.counts.unavailable.saturating_add(1);
                break;
            };
            match sender.try_send(item) {
                Ok(()) => self.counts.handed = self.counts.handed.saturating_add(1),
                Err(std::sync::mpsc::TrySendError::Full(item)) => {
                    pending.push_front(item);
                    self.counts.worker_busy = self.counts.worker_busy.saturating_add(1);
                    break;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(item)) => {
                    // Defensive; unreachable while the sender is owned
                    // here (the worker survives panicking drops). If
                    // it ever fires, retain the value and respawn on
                    // the next service instead of dropping inline.
                    self.worker = ReclaimWorker::NotStarted;
                    pending.push_front(item);
                    break;
                }
            }
        }
        self.counts.held = pending.len();
        *self.custody_mut() = pending;
    }

    /// Typed reclaim counts: the terminal stall disclosure reads
    /// them in production, and the twins assert the busy path through
    /// them.
    pub(crate) fn counts(&self) -> ReclaimCounts {
        self.counts
    }

    /// Test quiescence for FD-census tests: the worker drops
    /// handed values asynchronously, so a census right after a pass
    /// races it. Drive the custody and wait until every handed value
    /// has dropped. False on timeout (a stuck worker). Production
    /// never waits.
    #[cfg(test)]
    pub(crate) fn wait_reclaim_idle(&mut self, timeout: std::time::Duration) -> bool {
        let end = std::time::Instant::now() + timeout;
        loop {
            if self.counts.held > 0 {
                self.service();
            }
            if self.counts.held == 0
                && self.completed.load(std::sync::atomic::Ordering::SeqCst) == self.counts.handed
            {
                return true;
            }
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn sender(&mut self) -> Option<&std::sync::mpsc::SyncSender<ReclaimItem>> {
        if matches!(self.worker, ReclaimWorker::NotStarted) && !self.injected_spawn_failure() {
            let (sender, receiver) =
                std::sync::mpsc::sync_channel::<ReclaimItem>(RECLAIM_QUEUE_DEPTH);
            let completed = std::sync::Arc::clone(&self.completed);
            self.worker = match std::thread::Builder::new()
                .name("p11scope-reclaim".into())
                .spawn(move || reclaim_worker(&receiver, &completed))
            {
                // Detached: the handle is never joined. The worker
                // exits once every sender is gone and its queue is
                // empty.
                Ok(_detached) => ReclaimWorker::Running(sender),
                // No latch: the worker stays NotStarted, so the next
                // service retries the spawn.
                Err(_) => ReclaimWorker::NotStarted,
            };
        }
        match &self.worker {
            ReclaimWorker::Running(sender) => Some(sender),
            ReclaimWorker::NotStarted => None,
        }
    }
}

impl Drop for PassReclaim {
    fn drop(&mut self) {
        self.service();
        if self.custody_mut().is_empty() {
            return;
        }
        // The worker is still busy at teardown: the remainder never
        // drops here (that is the close the worker is stuck behind).
        // A detached one-shot thread takes it; failing that, the
        // process keeps it until exit.
        let rest = std::mem::take(self.custody_mut());
        let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(rest)));
        let worker_slot = std::sync::Arc::clone(&slot);
        let spawned = std::thread::Builder::new()
            .name("p11scope-reclaim-exit".into())
            .spawn(move || {
                if let Ok(mut guard) = worker_slot.lock() {
                    drop(guard.take());
                }
            });
        if spawned.is_err()
            && let Ok(mut guard) = slot.lock()
            && let Some(rest) = guard.take()
        {
            ExitRetention::hold(rest);
        }
    }
}

/// The reclaim worker's loop: one drop per received value. A panicking
/// drop is reported and the loop continues, so the worker outlives it.
/// Every attempt counts as completed once the value is gone.
fn reclaim_worker(
    receiver: &std::sync::mpsc::Receiver<ReclaimItem>,
    completed: &std::sync::atomic::AtomicU64,
) {
    while let Ok(item) = receiver.recv() {
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(item)));
        if dropped.is_err() {
            let _ = crate::sink::try_stderr_line(
                "p11scope: pass-heap reclaim drop panicked; the worker continues",
            );
        }
        completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_with_terminal_budget(
    scope: impl Into<InventorySelection>,
    modules: &[PathBuf],
    excludes: &[PathBuf],
    manifests: &[PathBuf],
    prearm_modules: &[PathBuf],
    forwarding_modules: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    max_gaps: Option<usize>,
    endpoint_budget: InventoryBudget,
    duration: Option<Duration>,
    out: Option<&Path>,
    dashboard: bool,
    event_log: Option<&Path>,
    event_rotate_bytes: Option<u64>,
    event_max_files: Option<usize>,
    event_interval: Option<Duration>,
    capture: CaptureMode,
    attach_backend: crate::attach::BackendSelection,
    identity: Option<crate::cli::IdentityBackendSelection>,
    caller_metadata: bool,
    stop: &dyn Fn() -> bool,
    outputs_attempted: &dyn Fn() -> bool,
    stdout_tty: bool,
    stdout: &mut dyn FinalStdout,
    terminal: &DashboardIo,
    request: DiagnosticRequest<'_>,
    operator_stop_source: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    host: &dyn Fn() -> crate::attach::MultiHostVerdict,
    #[cfg(test)] event_fault: Option<crate::inventory_events::EventFault>,
    #[cfg(test)] identity_checks: Option<Box<dyn crate::inspect_system::IdentityChecks>>,
    // `--key-operations`: the semantic lane attempts a linked journal
    // start when set (scan pairings and omitted builds already refused
    // at the run entry); the run stays ordinary otherwise.
    key_operations: bool,
    // `--key-sizes`: length capture and size inference ride the linked
    // journal start when set (spec §10.5; refused without
    // `--key-operations` at the run entry). Recorded on the
    // coordinator; the lane reads it there.
    key_sizes: bool,
    // `--provider-info`: info capture for this run (spec §17.7;
    // refused under scan and P0 at the run entry). Recorded on the
    // coordinator; absorb reads it there.
    provider_info: bool,
) -> Result<i32> {
    let (engine_scope, numbering) = scope.into().resolve()?;
    let scope = InventoryRunScope::from(&engine_scope);
    // DR-K8S-1: the kernel-side PID filter numbers tasks in the initial PID
    // namespace; a mismatched observer's --pid would match nothing, so it
    // is refused by name before anything is opened or scanned.
    match scope {
        InventoryRunScope::Pid(pid) => {
            crate::pidns::require_numbering_agrees(&numbering, &format!("inventory --pid {pid}"))?;
        }
        InventoryRunScope::System => {
            if let Some(warning) = crate::pidns::nested_warning(&numbering) {
                inventory_diagnostic(&warning);
            }
            // Resolve the proof-stat and shard diagnostic knobs now: their
            // one stderr note each then lands before a dashboard can take the terminal,
            // never over a frame from a later pass's collection.
            let _ = crate::discovery::proof_stats::proof_stat_threads();
            let _ = crate::discovery::sweep_shards::shard_threads();
        }
        InventoryRunScope::Cgroup => crate::pidns::require_inventory_cgroup_numbering(&numbering)?,
    }
    if request.path.is_some() && capture == CaptureMode::Scan {
        anyhow::bail!("--diagnostics requires native capture or auto fallback");
    }
    if !manifests.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--manifest requires --capture auto or native");
    }
    if !prearm_modules.is_empty() && capture == CaptureMode::Scan {
        anyhow::bail!("--prearm-module requires --capture auto or native");
    }
    // The parser refuses these combinations; the runner repeats the
    // refusal for programmatic callers, before any pin, sink, probe
    // or scan. `--event-log -` owns stdout for the event stream, so
    // the JSON document and the dashboard (which need stdout) and
    // the file-only rotation options are refused beside it; the
    // human text summary instead moves to stderr at the end.
    let event_stdout = event_log == Some(Path::new("-"));
    if event_stdout && json {
        anyhow::bail!(
            "--event-log - owns stdout, so it cannot be combined with --json \
             (the JSON document goes to stdout)"
        );
    }
    if event_stdout && dashboard {
        anyhow::bail!(
            "--event-log - owns stdout, so it cannot be combined with --dashboard \
             (the dashboard needs the terminal)"
        );
    }
    if event_stdout && (event_rotate_bytes.is_some() || event_max_files.is_some()) {
        anyhow::bail!(
            "--event-rotate-bytes/--event-max-files cannot be combined with --event-log - \
             (stdout is not rotated)"
        );
    }
    // A cadence without a stream has nowhere to go: refused, never
    // silently ignored (the parser refuses it too; this covers
    // programmatic callers).
    if event_log.is_none() && event_interval.is_some() {
        anyhow::bail!("--event-interval requires --event-log <f.jsonl|->");
    }
    // Stdout aliases nothing on disk: the `-` stream skips the
    // report/rotation alias checks below.
    let event_log_file = event_log.filter(|_| !event_stdout);
    // F5: pin `--prearm-module` inputs before any sink, probe or scan; one
    // bad path gaps (PARTIAL) while good pins continue (never-stop).
    let prearm_pinning = if prearm_modules.is_empty() {
        None
    } else {
        Some(pin_inventory_prearm(prearm_modules, scope)?)
    };
    validate_primary_destinations(out, event_log_file)?;
    if capture != CaptureMode::Scan
        && let Err(refusal) = host()
    {
        // An auto PID capture without root falls back to the scan lane
        // (never-stop) instead of failing here: the native opening
        // below records the named fallback gap. An auto capture on a
        // host without live support (old kernels) falls back on every
        // scope the same way. Other scopes, modes and causes keep the
        // fatal host refusal before any sink exists.
        let pid_auto_fallback =
            capture == CaptureMode::Auto && matches!(scope, InventoryRunScope::Pid(_));
        let old_kernel_fallback = capture == CaptureMode::Auto && refusal.scan_fallback_eligible();
        if !(pid_auto_fallback || old_kernel_fallback) {
            return Err(refusal.into());
        }
    }
    // D3d: forced-kernel preflight before any sink exists. A refused
    // kernel is a named nonzero error, never a successful empty
    // capture; no `-o`, event, or diagnostics file is created.
    let identity_shared: Option<crate::inspect_system::IdentityShared> = match (scope, identity) {
        (InventoryRunScope::System, Some(selection)) => {
            #[cfg(test)]
            let checks: Box<dyn crate::inspect_system::IdentityChecks> = identity_checks
                .unwrap_or_else(|| Box::new(crate::inspect_system::LiveIdentityChecks));
            #[cfg(not(test))]
            let checks: Box<dyn crate::inspect_system::IdentityChecks> =
                Box::new(crate::inspect_system::LiveIdentityChecks);
            if selection == crate::cli::IdentityBackendSelection::Kernel {
                // The preflight session becomes the capture-owned session:
                // the eligibility probe ran once, before sinks existed.
                match crate::inspect_system::preflight_forced_kernel(checks.as_ref()) {
                    Ok(session) => Some(std::sync::Arc::new(std::sync::Mutex::new(
                        crate::inspect_system::IdentityRunShared::new_with_session(
                            selection, checks, session,
                        ),
                    ))),
                    Err(reason) => {
                        anyhow::bail!("{}", crate::inspect_system::forced_kernel_refusal(reason));
                    }
                }
            } else {
                Some(std::sync::Arc::new(std::sync::Mutex::new(
                    crate::inspect_system::IdentityRunShared::new(selection, checks),
                )))
            }
        }
        _ => None,
    };
    // Sol-full F2: the report commits over its destination after the
    // event stream finishes; colliding primaries would silently destroy the
    // finished stream (or a retained rotation). Refuse them before the
    // diagnostics setup and before either sink opens (the event open
    // truncates).
    let mut diagnostics = request
        .path
        .map(|path| DiagnosticsState::prepare(path, out, event_log_file))
        .transpose()?;
    // Fail fast before scanning: an unwritable `-o` or event stream
    // must not cost a pass.
    let sink = match out {
        Some(path) => Some(
            AtomicFile::create(path)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .with_context(|| format!("opening inventory report {}", path.display()))?,
        ),
        None => None,
    };
    let writer = match event_log {
        Some(_) if event_stdout => Some(
            crate::inventory_events::EventWriter::create_stdout()
                .map_err(|error| anyhow::anyhow!("{error}"))?,
        ),
        Some(path) => Some(
            crate::inventory_events::EventWriter::create(
                path,
                event_rotate_bytes.unwrap_or(crate::inventory_events::DEFAULT_ROTATE_BYTES),
                event_max_files.unwrap_or(crate::inventory_events::DEFAULT_MAX_FILES),
            )
            .map_err(|error| anyhow::anyhow!("{error}"))
            .with_context(|| format!("opening inventory event stream {}", path.display()))?,
        ),
        None => None,
    };
    if event_stdout {
        inventory_diagnostic(
            "p11scope: --event-log - owns stdout; the text summary goes to stderr",
        );
    }
    // The slow live startup (probe loads, then the scan loop) follows:
    // one stderr line first so the run never looks hung. After the
    // fast usage/host refusals and sink setup above. Scan-only runs
    // load no probes and stay silent here.
    if capture != CaptureMode::Scan {
        inventory_diagnostic(&crate::run::capture_starting_line());
    }
    let mut stream = EventLogState::new(writer);
    #[cfg(test)]
    if let Some(writer) = stream.writer.as_mut() {
        writer.fault = event_fault;
    }
    let (inventory_scope, scope_label) = match scope {
        InventoryRunScope::Pid(pid) => (Some(InventoryScope::Pid(pid)), format!("pid:{pid}")),
        InventoryRunScope::System => (Some(InventoryScope::System), "system".to_string()),
        InventoryRunScope::Cgroup => (None, "cgroup".to_string()),
    };
    let started_ns = now_ns();
    // The run owns its coordinator through the terminal-drain guard
    // (D6): every exit path, an error return included, runs the
    // caller-metadata join and the pidfd close drain before the
    // coordinator's own drop.
    let mut coordinator = TerminalDrains::new(
        InventoryCoordinator::new_with_budget(
            engine_scope.clone(),
            hooks.clone(),
            modules.to_vec(),
            excludes.to_vec(),
            OsProcessSource,
            registry_limits(max_gaps),
            endpoint_budget,
        )?,
        request.second_signal,
    );
    if caller_metadata {
        coordinator.enable_caller_metadata(started_ns)?;
    }
    coordinator.set_manifests(manifests.to_vec());
    coordinator.set_forwarding(forwarding_modules.to_vec());
    coordinator.set_key_sizes_requested(key_sizes);
    coordinator.set_key_operations_requested(key_operations);
    coordinator.set_provider_info_requested(provider_info);
    coordinator.set_info_capture(provider_info);
    // The departed-caller fold paces its planning strides against
    // the operator's live signal counter (when the run has one), so
    // a stop delivered mid-fold aborts within one stride. The
    // dashboard path moves this same coordinator, so one wiring
    // covers both loops.
    if let Some(source) = operator_stop_source.as_ref() {
        coordinator.set_stop_source(std::sync::Arc::clone(source));
    }
    // Packet 6.13 round-2 (F5): the startup pinning above is retained
    // for the run, its proved offsets lower into the run's attach set
    // before passes, and one interval row per input renders in `prearm[]`.
    if let Some(pinning) = prearm_pinning {
        coordinator.set_prearm_pinning(pinning);
        // Lower the proved offsets into the run's attach set before passes,
        // so the capture attaches them through the existing native lane.
        coordinator.absorb_prearm_plan(started_ns);
    }
    // F4 (review): a document with no `exact` flag still says, as a
    // scope-level gap, that /proc PIDs are not the kernel's here.
    stage_numbering_gap(&mut coordinator, &numbering);
    // The scan lane stages no usage coverage: every edge reads
    // `unknown (scan only)`. The native lane stages per-edge coverage
    // notes and witnesses; `auto` falls back to scan with a named gap.
    if let Some(diagnostics) = diagnostics.as_mut() {
        diagnostics.enable(&mut coordinator, capture, scope, request.pid_filter);
    }
    // The startup drain below gates its extends on the same signal
    // counter; clone it before the cgroup driver moves the original.
    let drain_stop_source = operator_stop_source.clone();
    let cgroup = matches!(scope, InventoryRunScope::Cgroup)
        .then(|| CgroupDriverState::new(deadline_for_duration(duration), operator_stop_source))
        .transpose()?;
    // One --duration deadline for the startup drain and the classic
    // loop below: both gates read the same Instant. (The dashboard
    // path recomputes its own after its move; cgroup runs read the
    // same driver deadline there.)
    let deadline = cgroup
        .as_ref()
        .map_or_else(|| deadline_for_duration(duration), |state| state.deadline);
    let mut lane = match open_native_lane(
        capture,
        attach_backend,
        engine_scope.clone(),
        &mut coordinator,
    ) {
        Ok(lane) => lane,
        Err(error) => {
            // There is no native lane to retire, but available diagnostics
            // still describe the failed startup after primary report attempts.
            if diagnostics.is_some() {
                let identity_summary = identity_shared.as_ref().map(|shared| {
                    shared
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .summary()
                });
                let outcome = finish_failed_startup(
                    &mut coordinator,
                    &scope_label,
                    started_ns,
                    sink,
                    &mut stream,
                    diagnostics,
                    json,
                    stdout,
                    &error,
                    request.second_signal,
                    outputs_attempted,
                    identity_summary.as_ref(),
                );
                outcome.notices(None, &mut inventory_diagnostic);
            }
            return Err(error);
        }
    };
    if capture == CaptureMode::Auto && lane.is_none() {
        coordinator.note_diagnostics_native_unavailable();
    }
    let native_available = lane.is_some();
    // The optional Detailed lane starts beside the native lane. No
    // manifests means no Session and no semantic gap at all; a refused
    // startup keeps broad Inventory running with an honest gap.
    let semantic = if manifests.is_empty() {
        None
    } else {
        draining_lifecycle::<crate::process::PidPin, _, _, _>(
            lane.as_mut(),
            drain_stop_source.as_deref(),
            deadline,
            || {
                start_semantic_lane(
                    &mut coordinator,
                    &engine_scope,
                    attach_backend,
                    key_operations,
                    false,
                    None,
                )
            },
        )
    };
    // Interactive dashboard takes over stdout's terminal; a pipe
    // degrades honestly to snapshots/JSON below (never ANSI).
    let mut degraded = dashboard.then(|| "needs a terminal on stdout".to_string());
    if dashboard && stdout_tty {
        match Display::open(terminal, &scope_label) {
            Ok(display) => {
                return run_dashboard(
                    DashboardRun {
                        scope,
                        engine_scope: engine_scope.clone(),
                        inventory_scope,
                        cgroup,
                        scope_label,
                        started_ns,
                        max_scan_pids,
                        duration,
                        json,
                        attach_backend,
                        event_interval,
                    },
                    coordinator,
                    lane,
                    display,
                    sink,
                    stream,
                    stop,
                    outputs_attempted,
                    stdout,
                    terminal,
                    diagnostics,
                    request.second_signal,
                    native_available,
                    semantic,
                    identity_shared,
                );
            }
            // A terminal the run cannot open privately (another user's
            // tty) or put in raw mode: the classic path, honestly.
            Err(error) => {
                degraded = Some(format!(
                    "cannot take over the terminal ({})",
                    crate::render::escape_controls(&format!("{error}"))
                ));
            }
        }
    }
    if let Some(why) = degraded {
        inventory_diagnostic(&format!(
            "p11scope: --dashboard {why}; degraded to {} (no ANSI emitted)",
            if json {
                "the JSON document"
            } else {
                "pager snapshots"
            }
        ));
    }
    let initial_error = start_event_log(&mut stream, &coordinator, &scope_label, started_ns);
    let initial_error = match (diagnostics.is_some(), initial_error) {
        (false, Some(error)) => return Err(error),
        (_, error) => error,
    };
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
    // The deferred scan seal consumes per-pass mint sources the
    // coordinator only retains when told an attempt will come.
    if manifests.is_empty() && key_operations && native_available {
        coordinator.note_scan_mint_requested();
    }
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope,
        scope,
        cgroup,
        max_scan_pids,
        guard: UnavailableImageGuard,
        deadline,
        attach_backend,
        display: None,
        semantic,
        seal_scope: engine_scope.clone(),
        scan_seal_pending: manifests.is_empty() && key_operations && native_available,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: Some(request.second_signal),
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: Some(stop),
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
    // Diagnostic-only settlement latency: one env read per run;
    // unset (or anything but exactly `1`) records nothing.
    if crate::discovery::caller_registry::diagnostic_settlement_latency_by_env() {
        driver.coordinator.set_diagnostic_settlement_latency(true);
    }
    let clock = LoopClock {
        deadline,
        stop,
        now: &Instant::now,
        #[cfg(not(test))]
        interval: POLL_INTERVAL,
        #[cfg(test)]
        interval: inventory_test_poll_interval(),
        tick: SERVICE_TICK,
        collection_tick: SERVICE_TICK,
    };
    let mut publish = |driver: &mut ClassicDriver<'_>, point: Publish<'_>| {
        let coordinator = &*driver.coordinator;
        match point {
            Publish::Pass { report, now_ns } => {
                // Every loop pass publishes exactly once through this
                // arm, so tests can stop after N publications and pin
                // an exact pass count without racing the deadline.
                #[cfg(test)]
                note_classic_pass_publication_for_test();
                let Some(presentation) = stream_view_guarded(
                    driver,
                    &mut stream_state,
                    &scope_label,
                    started_ns,
                    now_ns,
                ) else {
                    return Ok(());
                };
                // The summary head already carries the coverage
                // totals; the per-pass stderr detail is verbose-only.
                // Pass 0's headline stays at every verbosity: it is the
                // capture-readiness signal scripts match (`p11scope: pass 0:`).
                // The stage-timings line stays whenever its env opt-in set
                // it: the benches parse it without -v. The match pins the
                // pass number, so a hostile event reason cannot forge it.
                let verbose = crate::cli::text_is_verbose();
                let timings_prefix = format!("p11scope: pass {}: stage timings: ", report.pass);
                for (index, line) in progress_lines(coordinator, report).iter().enumerate() {
                    if verbose
                        || (report.pass == 0 && index == 0)
                        || line.starts_with(&timings_prefix)
                    {
                        inventory_diagnostic(line);
                    }
                }
                if let Some(error) = stream.attempt("pass publication", |writer| {
                    emit_pass_events(writer, &mut stream_state, report, &presentation, now_ns)
                }) {
                    let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(&error));
                }
                drop(presentation);
                let subset = driver.semantic.as_ref().map(|lane| lane.subset());
                retire_rendered_callers(
                    &mut *driver.coordinator,
                    subset,
                    &stream,
                    &mut stream_state,
                    now_ns,
                );
                // The pass freed its pin batch and transient view; hand
                // the peak back now that both are dead (see
                // `reclaim_pass_heap`).
                reclaim_pass_heap();
                // A0 periodic line: every loop pass publishes through
                // this arm, so the 60 s check lives here.
                driver.coordinator.maybe_emit_memory_line();
            }
            Publish::Retiring {
                attached,
                links,
                budget,
            } => retiring_stdout(stdout, || {
                inventory_diagnostic(&format!(
                    "p11scope: stopping: detaching the native probes of {attached} endpoints \
                     in {links} links (up to {} s)",
                    budget.as_secs()
                ))
            }),
            Publish::Stop { events, now_ns } => {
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
                }) {
                    let _ = crate::sink::try_stderr_line(&crate::render::escape_controls(&error));
                }
            }
        }
        Ok(())
    };
    let running = run_classic_finalizing(&mut driver, lane, &clock, initial_error, &mut publish);
    let (stopped, capture_error, zero_pass) = driver.consume_outcome(running, &clock, &mut publish);
    // A0 end-of-run line: `-v` stderr only.
    driver.coordinator.emit_memory_end_line();
    // Terminal pre-arm close for the scan lane only (no `on_lane_stopped`):
    // the native lane already closed before its final commit. The scan
    // tail also discloses post-pass newcomers here (the native lane did
    // in `on_lane_stopped`): starters no completed pass saw would
    // otherwise stay invisible in scan mode. The pre-arm close uses the
    // frozen probe result from `on_stop_requested` plus any capture failure,
    // never a re-read past retirement: an operator stop or failure ends
    // `Stop`, a deadline `ScopeEnd`. The guarded lane-aware commit publishes
    // the staged changed-identity gap; runs without pre-arm commit nothing
    // extra, and a pending publication still keeps its prior view. The
    // dispatcher owns the stopped gate (tested per shape); the reclaim
    // leg inside runs on every lane.
    driver.commit_terminal_disclosures_for_final(stopped.is_some(), capture_error.is_some());
    let presentation =
        final_view_guarded(&driver, &stream_state, &scope_label, started_ns, now_ns());
    // Both owners stay alive through the final commit, the immutable
    // presentation and every sink attempt; the lane releases after
    // output, beside the native capture it never certified.
    let semantic_lane = driver.semantic.take();
    drop(driver);
    begin_scan_stdout(stdout, stopped.is_some());
    if let Some(stopped) = &stopped {
        inventory_diagnostic(&stop_line(&stopped.summary));
    }
    if let Some(zero) = &zero_pass {
        inventory_diagnostic(&zero.stderr_line());
    }
    // The terminal honesty line, from the same snapshot as the sinks below:
    // the per-pass lines predate the terminal disclosures. Verbose-only,
    // like the per-pass gap line.
    if crate::cli::text_is_verbose()
        && let Some(line) = final_gap_line(&presentation)
    {
        inventory_diagnostic(&line);
    }
    // Diagnostic-only Joint-void summary (Task 0): verbose text only,
    // never in reports. Counts which break side dominates and how many
    // endings refused below the fence, with per-key gauges. Emitted here
    // (not in the semantic stop disclosure) so -v always shows it, even
    // when no semantic lane started (zeros then). The dashboard tail
    // emits its own copy (it returns before this tail).
    if crate::cli::text_is_verbose() {
        let voids = coordinator.joint_void_diagnosis();
        let skip_eras = semantic_lane
            .as_ref()
            .map_or(0, |lane| lane.semantic_skip_eras());
        inventory_diagnostic(&crate::inventory_semantics::joint_voids_line(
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
        inventory_diagnostic(&crate::inventory_semantics::joint_decoder_line(decoder));
        let reentry = coordinator.joint_reentry_diagnosis();
        inventory_diagnostic(&crate::inventory_semantics::joint_reentry_line(
            reentry.sibling_binds,
            reentry.incarnations,
            reentry.taint_lifts,
            reentry.quarantine_ends,
        ));
        let subjects = coordinator.joint_audit_subject_diagnosis();
        inventory_diagnostic(&crate::inventory_semantics::joint_audit_subjects_line(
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
        inventory_diagnostic(&crate::inventory_semantics::joint_bootstraps_line(
            &bootstraps,
            drift_tolerated,
            refresh_counts,
        ));
        let stages = coordinator.joint_seal_stage_diagnosis();
        inventory_diagnostic(&crate::inventory_semantics::joint_seal_stages_line(&stages));
    }
    // Output attempts first; only then may an unsettled retirement's drop
    // block (invariant 5), and a further signal then exits at once
    // (R-C51-4).
    let previously_reported = stream.first_error().map(str::to_string);
    let diagnostic_outcome = diagnostic_outcome(
        native_available,
        capture_error.is_some(),
        diagnostics.is_some() && stop(),
    );
    let identity_summary = identity_shared.as_ref().map(|shared| {
        shared
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .summary()
    });
    let outcome = crate::inventory_capture::finish_native(
        stopped,
        |summary| {
            finish_runtime_output(
                sink,
                &mut stream,
                &mut stream_state,
                &presentation,
                json,
                false,
                stdout,
                summary,
                identity_summary.as_ref(),
                &mut coordinator,
                diagnostics,
                diagnostic_outcome,
                request.second_signal,
                &mut inventory_diagnostic,
            )
        },
        outputs_attempted,
        &mut |line| {
            let _ = crate::sink::try_stderr_line(&line);
        },
        |s| {
            ExitRetention::hold(s);
            ExitRelease::RetainedForExit
        },
    );
    outcome.notices(previously_reported.as_deref(), &mut |line| {
        let _ = crate::sink::try_stderr_line(line);
    });
    coordinator.finish();
    let cleanup = finish_semantic_native_cleanup(semantic_lane, request.second_signal);
    combine_semantic_terminal_errors(capture_error, cleanup)?;
    Ok(outcome.exit_code())
}

/// The run's coordinator under its terminal-drain guard (D6): both
/// terminal drains (the caller-metadata join and the pidfd close
/// drain) run exactly once on every exit path. The success tails call
/// [`Self::finish`] at their place (after outputs, before the semantic
/// cleanup); an error return or `?` runs them from the drop instead,
/// before the coordinator's own drop could close the queue unchecked.
pub(crate) struct TerminalDrains<'a> {
    coordinator: InventoryCoordinator<OsProcessSource>,
    second_signal: &'a dyn Fn() -> bool,
    finished: bool,
}

impl<'a> TerminalDrains<'a> {
    pub(crate) fn new(
        coordinator: InventoryCoordinator<OsProcessSource>,
        second_signal: &'a dyn Fn() -> bool,
    ) -> Self {
        Self {
            coordinator,
            second_signal,
            finished: false,
        }
    }

    /// Run both terminal drains now (idempotent).
    pub(crate) fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        #[cfg(test)]
        terminal_drains_test::note_run();
        finish_caller_metadata_cleanup(&mut self.coordinator, self.second_signal);
        finish_pending_close_drain(&mut self.coordinator, self.second_signal);
    }
}

impl std::ops::Deref for TerminalDrains<'_> {
    type Target = InventoryCoordinator<OsProcessSource>;
    fn deref(&self) -> &Self::Target {
        &self.coordinator
    }
}

impl std::ops::DerefMut for TerminalDrains<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.coordinator
    }
}

impl Drop for TerminalDrains<'_> {
    fn drop(&mut self) {
        // A panic unwind keeps the pre-guard teardown: running the
        // drains here would tick the metadata lane, and a second
        // panic there would abort instead of unwinding (N5).
        if std::thread::panicking() {
            return;
        }
        self.finish();
    }
}

#[cfg(test)]
pub(crate) mod terminal_drains_test {
    //! Counts terminal-drain runs on this thread, so the D6 twins
    //! prove one run per exit path from a typed count. The step
    //! recorder pins the drain order before the semantic cleanup (N1).
    std::thread_local! {
        static RUNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static STEPS: std::cell::RefCell<Vec<TerminalStep>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    pub(crate) fn note_run() {
        RUNS.with(|runs| runs.set(runs.get() + 1));
    }
    pub(crate) fn take_runs() -> u64 {
        RUNS.with(|runs| runs.replace(0))
    }
    /// One terminal-cleanup leg, in run order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum TerminalStep {
        MetadataJoin,
        CloseDrain,
        SemanticCleanup,
    }
    pub(crate) fn note_step(step: TerminalStep) {
        STEPS.with(|steps| steps.borrow_mut().push(step));
    }
    pub(crate) fn take_steps() -> Vec<TerminalStep> {
        STEPS.with(|steps| std::mem::take(&mut *steps.borrow_mut()))
    }
}

fn finish_caller_metadata_cleanup(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    second_signal: &dyn Fn() -> bool,
) {
    #[cfg(test)]
    terminal_drains_test::note_step(terminal_drains_test::TerminalStep::MetadataJoin);
    // Outputs have already been attempted. Join the cancelled optional job
    // through its real owner; another operator signal leaves owned custody
    // in the helper's process-lifetime slot rather than detaching its thread.
    let deadline = Instant::now() + Duration::from_millis(100);
    while !coordinator.poll_caller_metadata_stop(now_ns()) {
        if second_signal() || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
pub(crate) fn finish_caller_metadata_cleanup_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    second_signal: &dyn Fn() -> bool,
) {
    finish_caller_metadata_cleanup(coordinator, second_signal);
}

/// Terminal pidfd-close drain: after output attempts, while the
/// coordinator is still alive, close the fold's deferred pidfd queue
/// one pin per further-stop check. A further operator signal keeps
/// the remainder in the established exit retention instead of closing
/// it in the teardown drop. Beside the caller-metadata join: both run
/// after outputs are attempted, on both the classic and dashboard
/// terminal paths.
fn finish_pending_close_drain(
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

fn finish_semantic_native_cleanup(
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

fn combine_semantic_terminal_errors(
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
fn finish_failed_startup<Source: ProcessSource>(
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
fn finish_failed_startup_guarded<Source: ProcessSource>(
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

#[derive(Clone, Copy)]
enum InventoryRunScope {
    Pid(u32),
    System,
    Cgroup,
}

enum InventorySelection {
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
    fn resolve(self) -> Result<(Scope, crate::pidns::PidNumbering)> {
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
struct SnapshotResumeLedger {
    /// The last observed pass left unfinished cursors.
    unfinished: bool,
    /// The observed pass before it left unfinished cursors.
    prev_unfinished: bool,
    /// The last observation earns a resume: it rose past covered ground
    /// or spent the initial grant.
    advanced: bool,
    /// The initial unfinished grant was spent.
    initial_granted: bool,
    /// The one settle pass was granted: once spent, later convergences
    /// end the snapshot instead of settling again.
    settle_granted: bool,
    /// The posed twins' resume history, standing in for the cursor
    /// store's (production keeps it beside the cursors).
    #[cfg(test)]
    posed: crate::discovery::scan_pass::ResumeHistory,
}

impl SnapshotResumeLedger {
    /// Observe one accepted pass's resume summary.
    fn observe(&mut self, observation: crate::discovery::scan_pass::ResumeObservation) {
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
    fn advancing(&self) -> bool {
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
    fn settle_pending(&self, passes: u64) -> bool {
        !self.unfinished && !self.settle_granted && (self.prev_unfinished || passes == 1)
    }
}

struct CgroupDriverState {
    continuation: Option<crate::scope::inventory_cgroup::CgroupWalkState>,
    limits: crate::scope::inventory_cgroup::CgroupWalkLimits,
    control: crate::scope::inventory_cgroup::CollectionControl,
    deadline: Option<Instant>,
    observer: Option<crate::cgroup_stop_acceptance::Observer>,
    /// The last completion's outcome: the snapshot resume decision
    /// reads it with the resume ledger (a work stop plus an advancing
    /// ledger means another pass).
    last_outcome: Option<crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome>,
    /// The single owner of the snapshot's resume termination.
    resume: SnapshotResumeLedger,
}

impl CgroupDriverState {
    fn new(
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
struct InstalledPromotion {
    capture: crate::inventory_promotion::CaptureId,
    request: crate::inventory_promotion::RequestId,
    pair: crate::inventory_promotion::PromotionPair,
}

/// The Joint finish driver (§8.3): one finish per lane, begun once
/// at a stop, cancel or post-retirement hook, stepped once per
/// 10 ms hook within a 1024-action budget. Legacy lanes never leave
/// `NotBegun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JointFinishDriver {
    /// No finish begun: the begin sites begin the lane's finish once.
    NotBegun,
    /// The finish is polling toward publication.
    Polling,
    /// The finish published: only the wound-down is polled.
    Published,
    /// The finite stop abandoned the finish: nothing runs.
    Abandoned,
}

/// One exit hold's run error and its typed cause: `overload` is set
/// only when the held lane's terminal latch carries a typed overload
/// cause (a staging or admission refusal, a re-arm-admittable audit-step
/// latch, or either no-progress watchdog trip), the Joint stops the
/// terminal fold may degrade.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldJointError {
    error: String,
    overload: bool,
}

/// Tests compare a hold's run error by its text.
#[cfg(test)]
impl PartialEq<&str> for HeldJointError {
    fn eq(&self, other: &&str) -> bool {
        self.error == *other
    }
}

/// What one finish step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JointStepOutcome {
    /// Still polling, reaping, or already abandoned.
    Stayed,
    /// The detach joined: the caller retires or completes the lane.
    WoundDown,
    /// The finite stop abandoned and held the lane.
    Abandoned,
}

/// What one NotBegun §8.3 step did: nothing without a lane, one
/// commit poll that stayed or failed, or a poll plus a begin.
enum NotBegunStep {
    Idle,
    Stepped,
    Began,
}

/// The §8.3 item-7 commit rule: storage-retryable refusals stay up
/// to 100 hooks; anything else fails the finish. Shared by the
/// winding and final-lane NotBegun steps.
fn note_commit_refusal_once(
    retries: &mut u16,
    reason: crate::inventory_semantics::SemanticRefusal,
) -> bool {
    if reason == crate::inventory_semantics::SemanticRefusal::ProviderStorage && *retries < 100 {
        *retries += 1;
        true
    } else {
        false
    }
}

/// A promotion lane winding down inside its retiring domain (§8.6):
/// the whole lane stays owned across ticks while its detach reaps
/// (legacy) or its finish steps (Joint).
struct WindingLane {
    /// The winding lane; `None` after the typed exit held it.
    lane: Option<crate::inventory_semantics::AttestedSemanticLane>,
    /// A's promotion finish state.
    finish: JointFinishDriver,
    /// Whether A carries a Joint promotion finish (legacy lanes wind
    /// through the wound-down phase only).
    joint: bool,
    /// The first WoundDown handed the session off (the take carried
    /// it away): later ticks skip the finish step — the session is
    /// gone, so reaping again would fail closed — and retry the
    /// completion/retire tail with the retained proof.
    joined: bool,
    /// This winding's counts are already disclosed (by a stop path or
    /// a winding exit hold): later stop calls stay silent, and the
    /// join tail and the exit hold skip their own disclosure when a
    /// stray tick steps the winding past the stop. The three winding
    /// legs share the one once-gate.
    stop_disclosed: bool,
}

/// A wound-down domain whose coordinator namespace still retires. The
/// completion minter delivers once, so a proof spent on a refused
/// attempt is retained here for the retry, never re-polled.
struct RetiringDomain {
    domain: crate::attach::capture::NativeDomainId,
    completion: Option<crate::inventory_promotion::lifecycle::SessionNativeCompletion>,
    /// A lane still winding down (legacy detach or Joint promotion
    /// finish); `None` once the lane handed its session off.
    winding: Option<WindingLane>,
}

impl RetiringDomain {
    /// Lane-less retire tail, kept for the pre-T14 tests that pin it;
    /// production always winds a lane down first (§8.6).
    #[cfg(test)]
    fn wound_down(domain: crate::attach::capture::NativeDomainId) -> Self {
        Self {
            domain,
            completion: None,
            winding: None,
        }
    }

    /// Keep A's whole lane for its promotion wind-down (§8.6).
    fn winding(lane: crate::inventory_semantics::AttestedSemanticLane, joint: bool) -> Self {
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

/// Deferred scan seal settle: seat after this many consecutive identical
/// scan-mint peeks. A pre-existing provider lets the first mint succeed
/// while the application's provider is still arriving (demo4
/// firefox-first: the browser's provider lands ~11s after observer
/// start); seating at once would exclude it forever. Engineering
/// constant with the measurement pinned by the settle tests;
/// genuinely-late providers (past the horizon) still miss and need
/// a re-seat follow-up.
pub(crate) const SCAN_SEAL_STABLE_PEEKS: u32 = 8;
/// Bounded settle horizon: seat over the current set after this many
/// waiting passes no matter what, so a perpetually-changing provider
/// set degrades to seating anyway instead of never seating.
pub(crate) const SCAN_SEAL_MAX_SETTLE_PASSES: u32 = 40;

/// Deferred scan seal settle, per provider (owner 2026-12-05): the seal
/// opens once ANY complete provider has stayed in the scan mint for
/// `SCAN_SEAL_STABLE_PEEKS` consecutive peeks. Unrelated providers that
/// come and go on a busy host (short-lived tools, test fixtures) never
/// reset a provider that stayed: before this rule every arrival or
/// departure anywhere restarted one whole-set run, so a desktop with
/// steady churn never seated within a 3-minute run.
///
/// Admission (controller ruling 2026-12-05, the interim before
/// per-provider admission): the start mints over ONLY the providers
/// that stayed the whole window. Providers already present but younger
/// when the seal opened (the DEMO-4 shape: the application's provider
/// arrived during the wait) are waited for until they stay the window
/// too or leave; providers that arrive after the seal opened are not
/// admitted and are disclosed as pending. A short-lived copy is
/// therefore never pinned, so its deletion cannot fail the start. The
/// whole-set run stays as a floor (an unchanged set, even an empty one,
/// seats exactly as before), and the bounded horizon still seats a set
/// that never holds (over the stayed providers, or every provider when
/// none stayed).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ScanSealSettle {
    /// Consecutive peeks each provider of the last peek has been present.
    streaks: std::collections::BTreeMap<ScanSealProvider, u32>,
    /// The last peeked set (`None` until the first successful peek); a
    /// failed peek keeps it, so a change across the failure still counts.
    last: Option<BTreeSet<ScanSealProvider>>,
    /// Consecutive identical peeks of the whole set (the floor rule).
    same_runs: u32,
    /// Passes the gate held the start back.
    waited: u32,
    /// The set changed at least once (the settle gap names the wait only
    /// when it did).
    changed: bool,
    /// Providers present but not yet stayed when the seal opened (the
    /// first peek where a provider stayed): waited for until each stays
    /// the window or leaves. `None` until the seal opens.
    settling: Option<BTreeSet<ScanSealProvider>>,
    /// The display path of each provider in the last successful peek.
    paths: std::collections::BTreeMap<ScanSealProvider, String>,
    /// The providers the last start decision admitted: the stayed set,
    /// or for an unrestricted start the whole peeked set it minted over.
    /// `None` before a start or after a failed peek (the minted set is
    /// unknown, so nothing is named pending).
    admitted: Option<BTreeSet<ScanSealProvider>>,
    /// Providers already disclosed as pending (each once per run),
    /// at most [`SCAN_SEAL_PENDING_NAMED_MAX`].
    pending_noted: BTreeSet<ScanSealProvider>,
    /// Pass sightings of unadmitted providers past the named cap: each
    /// is counted, never named (bounded state under heavy churn).
    pending_unnamed: u64,
    /// What the seated lane observes (latched at the seat): pending
    /// disclosures apply to a live lane, worded for its kind.
    seated: SeatedLane,
    /// Distinct start-refusal lines already printed this run, at most
    /// [`SCAN_SEAL_REFUSED_LINES_MAX`]: a refused start retries every
    /// pass, and each distinct cause is printed once.
    refused_lines: BTreeSet<String>,
    /// A distinct refusal line arrived past the cap (noted once).
    refused_lines_overflow: bool,
}

/// What the lane the scan seal seated observes, for the pending
/// disclosure of providers it left out.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeatedLane {
    /// No live lane (not seated, or a shell): nothing is narrowed.
    #[default]
    Inert,
    /// A live ordinary lane: instance semantics, no per-key rows.
    Ordinary,
    /// A live journal-linked lane: per-key tracking.
    KeyTracking,
}

impl SeatedLane {
    /// The pending disclosure's subject for this lane.
    pub(crate) fn pending_subject(self) -> &'static str {
        match self {
            Self::KeyTracking => SCAN_SEAL_PENDING_SUBJECT,
            Self::Ordinary | Self::Inert => SCAN_SEAL_ORDINARY_PENDING_SUBJECT,
        }
    }

    /// The pending reason for one provider path left out of this lane.
    pub(crate) fn pending_reason(self, path: &str) -> String {
        match self {
            Self::KeyTracking => scan_seal_pending_reason(path),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_pending_reason(path),
        }
    }

    /// The pending reason for an admitted provider the start mint missed.
    pub(crate) fn changed_reason(self, path: &str) -> String {
        match self {
            Self::KeyTracking => scan_seal_changed_before_start_reason(path),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_changed_before_start_reason(path),
        }
    }

    /// The aggregate pending reason past the named cap.
    pub(crate) fn unnamed_reason(self, sightings: u64) -> String {
        match self {
            Self::KeyTracking => scan_seal_pending_unnamed_reason(sightings),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_pending_unnamed_reason(sightings),
        }
    }
}

/// Distinct start-refusal lines printed per run; a further distinct
/// line is replaced by one notice (the refusal itself is still recorded
/// as the lane's unavailability gap).
pub(crate) const SCAN_SEAL_REFUSED_LINES_MAX: usize = 16;

/// Distinct pending providers named per run; later sightings are
/// counted in one aggregate disclosure instead.
pub(crate) const SCAN_SEAL_PENDING_NAMED_MAX: usize = 256;

/// A provider's identity across scan mints (see [`stable_peek_identities`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ScanSealProvider {
    /// The provider's pin and whole-file digest.
    Content(crate::discovery::identity::PinnedContentKey),
    /// A scripted stand-in for the seal twins.
    #[cfg(test)]
    Scripted(crate::discovery::identity::PinnedObjectId),
}

/// Which providers a start attempt mints over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanSealAdmission {
    /// Every complete provider in the current scan (an empty floor, a
    /// horizon with no stayed provider, or a failed peek).
    All,
    /// Only these providers: they stayed the whole settle window.
    Stayed(BTreeSet<ScanSealProvider>),
}

/// One settle decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SettleStep {
    /// Attempt the start now over the admitted providers: providers
    /// stayed (and none present at the opening is still settling), the
    /// whole set held, the horizon passed, or the peek failed (the start
    /// then discloses its own refusal).
    Start(ScanSealAdmission),
    /// Hold the start back this pass.
    Wait(SettleProgress),
}

/// What the waiting operator line reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SettleProgress {
    /// The longest consecutive presence of any provider, in peeks.
    pub(crate) longest: u32,
    /// Providers that arrived since the previous peek.
    pub(crate) arrived: usize,
    /// Providers that left since the previous peek.
    pub(crate) departed: usize,
}

impl ScanSealSettle {
    /// Feed one scan's peek (`None` = it minted no subset: the mint
    /// failed or the scan reconciled no provider) and decide.
    pub(crate) fn observe(&mut self, peek: Option<BTreeSet<ScanSealProvider>>) -> SettleStep {
        let Some(set) = peek else {
            self.streaks.clear();
            self.same_runs = 0;
            self.settling = None;
            let step = self.start(ScanSealAdmission::All);
            self.admitted = None;
            return step;
        };
        let (arrived, departed) = match &self.last {
            Some(last) => (set.difference(last).count(), last.difference(&set).count()),
            None => (0, 0),
        };
        if self.last.is_some() && arrived + departed > 0 {
            self.changed = true;
        }
        if self.last.as_ref() == Some(&set) {
            self.same_runs += 1;
        } else {
            self.same_runs = 1;
        }
        self.streaks.retain(|id, _| set.contains(id));
        for id in &set {
            *self.streaks.entry(id.clone()).or_insert(0) += 1;
        }
        self.last = Some(set.clone());
        let stayed: BTreeSet<ScanSealProvider> = self
            .streaks
            .iter()
            .filter(|(_, streak)| **streak >= SCAN_SEAL_STABLE_PEEKS)
            .map(|(id, _)| id.clone())
            .collect();
        if stayed.is_empty() {
            // The opening provider left before a start: the next opening
            // waits for its own younger providers.
            self.settling = None;
        } else {
            // The seal opens: whoever is present and younger now is
            // waited for; later arrivals are never added.
            let settling = self
                .settling
                .get_or_insert_with(|| set.difference(&stayed).cloned().collect());
            settling.retain(|id| set.contains(id) && !stayed.contains(id));
        }
        let longest = self.longest();
        if self.same_runs >= SCAN_SEAL_STABLE_PEEKS {
            // The floor: an unchanged set, every member stayed. It
            // admits exactly that set, so the start mint never plans or
            // pins a provider that appeared after the last peek (one
            // deleted before attach would refuse the start), and later
            // arrivals are named as pending. An empty set has nothing to
            // restrict and seats unrestricted as before.
            return self.start(if stayed.is_empty() {
                ScanSealAdmission::All
            } else {
                ScanSealAdmission::Stayed(stayed)
            });
        }
        if !stayed.is_empty() && self.settling.as_ref().is_some_and(BTreeSet::is_empty) {
            return self.start(ScanSealAdmission::Stayed(stayed));
        }
        // The horizon counts this pass: seat instead of waiting past it.
        if self.waited + 1 >= SCAN_SEAL_MAX_SETTLE_PASSES {
            let admission = if stayed.is_empty() {
                ScanSealAdmission::All
            } else {
                ScanSealAdmission::Stayed(stayed)
            };
            return self.start(admission);
        }
        self.waited += 1;
        SettleStep::Wait(SettleProgress {
            longest,
            arrived,
            departed,
        })
    }

    fn start(&mut self, admission: ScanSealAdmission) -> SettleStep {
        // An unrestricted start mints this pass's peeked set: later
        // arrivals are as untracked as after a restricted start.
        self.admitted = match &admission {
            ScanSealAdmission::All => self.last.clone(),
            ScanSealAdmission::Stayed(stayed) => Some(stayed.clone()),
        };
        SettleStep::Start(admission)
    }

    /// The longest consecutive presence of any provider still minted.
    pub(crate) fn longest(&self) -> u32 {
        self.streaks.values().copied().max().unwrap_or(0)
    }

    /// A peek has succeeded at least once.
    pub(crate) fn peeked(&self) -> bool {
        self.last.is_some()
    }

    /// Remember the display paths of the latest successful peek.
    fn note_paths(&mut self, paths: &std::collections::BTreeMap<ScanSealProvider, String>) {
        self.paths = paths.clone();
    }

    /// Unadmitted-provider pass sightings past the named cap, taken once.
    fn take_pending_unnamed(&mut self) -> u64 {
        std::mem::take(&mut self.pending_unnamed)
    }

    /// Providers in `present` that the last start did not admit and that
    /// were not disclosed yet, with their display paths (sorted, each
    /// once per run). Empty when the start admitted every provider.
    fn take_pending(&mut self, present: &BTreeSet<ScanSealProvider>) -> Vec<String> {
        let Some(admitted) = &self.admitted else {
            return Vec::new();
        };
        let fresh: Vec<ScanSealProvider> = present
            .iter()
            .filter(|id| !admitted.contains(*id) && !self.pending_noted.contains(*id))
            .cloned()
            .collect();
        let mut paths = Vec::new();
        for id in fresh {
            if self.pending_noted.len() >= SCAN_SEAL_PENDING_NAMED_MAX {
                self.pending_unnamed = self.pending_unnamed.saturating_add(1);
                continue;
            }
            if let Some(path) = self.paths.get(&id) {
                paths.push(path.clone());
            }
            self.pending_noted.insert(id);
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// Test priming: `runs` identical peeks of `set` already observed.
    #[cfg(test)]
    pub(crate) fn primed(
        set: BTreeSet<crate::discovery::identity::PinnedObjectId>,
        runs: u32,
    ) -> Self {
        let set: BTreeSet<_> = set.into_iter().map(ScanSealProvider::Scripted).collect();
        let mut settle = Self::default();
        for _ in 0..runs {
            let _ = settle.observe(Some(set.clone()));
        }
        settle
    }
}

/// The pending disclosure's subject: a provider the scan seal did not
/// admit (it arrived after the seal opened, or was still too young).
pub(crate) const SCAN_SEAL_PENDING_SUBJECT: &str = "key tracking pending";

/// The pending disclosure's reason for one provider path. The presenter
/// shows the first `;` segment.
pub(crate) fn scan_seal_pending_reason(path: &str) -> String {
    format!(
        "{path}: arrived after the seal (per-key tracking started without it); broad \
         inventory still records its calls, mechanisms and API results where it covers them"
    )
}

/// The pending reason for an admitted provider whose file changed
/// between the settle peek and the start mint.
pub(crate) fn scan_seal_changed_before_start_reason(path: &str) -> String {
    format!(
        "{path}: changed before per-key tracking started (not tracked in this run); broad \
         inventory still records its calls, mechanisms and API results where it covers them"
    )
}

/// The aggregate pending reason past the named cap: it counts scan
/// sightings (a provider seen on several passes counts on each), not
/// providers.
pub(crate) fn scan_seal_pending_unnamed_reason(sightings: u64) -> String {
    format!(
        "{sightings} further scan sightings of providers that arrived after the seal \
         (only the first {SCAN_SEAL_PENDING_NAMED_MAX} providers are named); broad inventory \
         still records their calls, mechanisms and API results where it covers them"
    )
}

/// The pending subject when the seated lane is an ordinary one (its
/// journal start refused): a provider it left out has no instance
/// semantics in this run.
pub(crate) const SCAN_SEAL_ORDINARY_PENDING_SUBJECT: &str = "semantic lane pending";

/// The ordinary lane's pending reason for one provider path.
pub(crate) fn scan_seal_ordinary_pending_reason(path: &str) -> String {
    format!(
        "{path}: arrived after the semantic lane started (no instance semantics for it in \
         this run); broad inventory still records its calls, mechanisms and API results where \
         it covers them"
    )
}

/// The ordinary lane's reason for an admitted provider the start mint missed.
pub(crate) fn scan_seal_ordinary_changed_before_start_reason(path: &str) -> String {
    format!(
        "{path}: changed before the semantic lane started (no instance semantics for it in \
         this run); broad inventory still records its calls, mechanisms and API results where \
         it covers them"
    )
}

/// The ordinary lane's aggregate pending reason past the named cap.
pub(crate) fn scan_seal_ordinary_pending_unnamed_reason(sightings: u64) -> String {
    format!(
        "{sightings} further scan sightings of providers that arrived after the semantic lane \
         started (only the first {SCAN_SEAL_PENDING_NAMED_MAX} providers are named); broad \
         inventory still records their calls, mechanisms and API results where it covers them"
    )
}

/// The terminal reason when providers were minted but none stayed long
/// enough. The presenter shows the first `;` segment, so the plain
/// cause and the next step share it.
pub(crate) fn unseated_scan_seal_reason(passes: u64, longest: u32) -> String {
    format!(
        "no provider stayed loaded for {SCAN_SEAL_STABLE_PEEKS} consecutive scans \
         ({passes} scans ran, longest {longest}), next: rerun with a longer --duration or \
         pass --manifest <manifest.json> for per-key rows; broad inventory continues with \
         S1 mechanisms and API results"
    )
}

/// The waiting operator line (stderr, one per held pass).
fn scan_seal_waiting_line(progress: SettleProgress) -> String {
    // A stayed provider keeps counting while a younger one settles;
    // the line shows the window, never past it.
    format!(
        "p11scope: key tracking: waiting for stable scans {}/{} (providers changing: +{} -{})",
        progress.longest.min(SCAN_SEAL_STABLE_PEEKS),
        SCAN_SEAL_STABLE_PEEKS,
        progress.arrived,
        progress.departed
    )
}

struct ClassicDriver<'a> {
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    inventory_scope: Option<InventoryScope>,
    scope: InventoryRunScope,
    cgroup: Option<CgroupDriverState>,
    max_scan_pids: Option<usize>,
    guard: UnavailableImageGuard,
    deadline: Option<Instant>,
    /// The operator's `--attach-backend`: selected preparation honors
    /// the same backend selection as the manifest lane.
    attach_backend: crate::attach::BackendSelection,
    /// D3d capture-owned identity state (`--system` only): shared with
    /// each collection job, read for the final document after the loop.
    identity: Option<crate::inspect_system::IdentityShared>,
    /// The interactive dashboard's display (C5.3): it draws on the loop's
    /// service ticks and takes the pass warnings into its log tail.
    display: Option<Display>,
    /// The optional attested Detailed lane: present when `--manifest`
    /// attested a subset. Ticks drive H0; commits finalize beside the
    /// physical evidence; the stop path owns its terminal sequence.
    semantic: Option<crate::inventory_semantics::AttestedSemanticLane>,
    /// The run's attach scope for the deferred scan-seal lane
    /// start: `Scope::from(scope)` for PID/system runs, the run's
    /// `Scope::Cgroup` for cgroup runs (which `InventoryRunScope`
    /// cannot carry). The cgroup seal starts over this, so the
    /// lane's BPF membership gate matches the run.
    seal_scope: Scope,
    /// DEMO-4 deferred scan seal: with `--key-operations` and no
    /// manifest, no subset exists before the first discovery pass,
    /// so the lane start retries after engine-changing passes until
    /// a scan-derived subset mints (then this clears). Never set
    /// when a manifest was given.
    scan_seal_pending: bool,
    /// Deferred scan seal settle, per provider (see [`ScanSealSettle`]).
    scan_seal_settle: ScanSealSettle,
    /// A lane batch is already staged ahead of the next commit: at most
    /// one ordinary collection quantum is owned at a time, so later
    /// ticks in the same pass stay quiet instead of backpressuring.
    semantic_staged: bool,
    /// The seated lane's summary at its last hold or completion: a
    /// held or completed final lane leaves no seat, but the run
    /// still serves what was seated instead of the default. Each
    /// hold or completion overwrites it with its own lane; a seated
    /// lane always reads live.
    seated_summary: Option<crate::inventory_semantics::SemanticCaptureSummary>,
    /// DR37 selected-lane lifecycle: the single-flight preparation
    /// worker service, polled every tick. Idle without promotion.
    lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService,
    /// The native completion minter (DR37 A→B): polled for a wound-down
    /// domain's genuine disposal. `None` until the native lane lands
    /// it; without it, retiring domains hold (never forced).
    completion_source:
        Option<Box<dyn crate::inventory_promotion::lifecycle::NativeCompletionSource>>,
    /// A proof-gated install handoff awaiting a free slot and a
    /// retired predecessor. Held across ticks; cancelled work is
    /// reclaimed into the service for genuine disposal, never dropped.
    pending_install: Option<crate::inventory_promotion::lifecycle::PendingInstall>,
    /// The promotion that installed the live slot lane, for
    /// operator-cancel wind-down and genuine end confirmation.
    installed_promotion: Option<InstalledPromotion>,
    /// A wound-down domain whose coordinator namespace still retires:
    /// its completion is polled every tick (a refused proof is
    /// retained for the retry) and the namespace retires before any
    /// held install runs.
    retiring: Option<RetiringDomain>,
    /// The Joint finish driver (§8.3): `NotBegun` until a begin site
    /// begins a Joint lane's finish. Legacy lanes never leave it.
    joint_finish: JointFinishDriver,
    /// A stop was already requested: the second stop escalates a
    /// begun-but-unfinished Joint finish to the typed exit instead of
    /// re-running the stop path.
    stop_requested: bool,
    /// The operator-stop probe for pre-arm terminal cause (`stop` on the
    /// classic path, `ending` on the dashboard): sampled once at
    /// `on_stop_requested`, never re-read after retirement, so a Ctrl-C
    /// during detach cannot relabel a deadline end. `None` in tests that
    /// close watches directly.
    prearm_stop_probe: Option<&'a dyn Fn() -> bool>,
    /// The frozen probe result from `on_stop_requested`: `Some(true)` is an
    /// operator stop (`Stop`), `Some(false)` a deadline/normal end
    /// (`ScopeEnd`), `None` when no probe was set (tests).
    prearm_probe_stop: Option<bool>,
    /// The second operator signal probe: when it fires at the lane
    /// stop, a begun-but-unfinished Joint finish escalates to the
    /// typed exit instead of stepping on. `None` without a signal
    /// source.
    second_signal: Option<&'a dyn Fn() -> bool>,
    /// The first Joint finish error, kept for the retained
    /// consumer's exit (§6.4): the abandon reason, the wound-down
    /// refusal, or the escalation note. Never overwritten by later
    /// best-effort work.
    joint_first_error: Option<String>,
    /// The retained consumer owns this driver (§6.3): native service
    /// stops, ticks service only the display and the Joint finish,
    /// and no new work is admitted. Set by the suspension gate and
    /// by the consumer on retention; never cleared.
    suspended: bool,
    /// A Joint commit is begun but unpublished (§6.1, §6.3): the
    /// retained finish step polls it instead of beginning.
    /// `poll_commit` sets it on begin and clears it on publication;
    /// tests pose it directly.
    joint_commit_pending: bool,
    /// The first Joint tick-service refusal, kept instead of dropped:
    /// the machine owns its latch and retries, but the reason names
    /// the lane's stop if the lane later holds with no latched reason
    /// of its own. Never cleared; later refusals keep the first.
    joint_tick_refusal: Option<crate::inventory_semantics::SemanticRefusal>,
    /// Storage-retryable commit refusals on the final lane's
    /// retained step (§8.3 item 7): ProviderStorage retries up to
    /// 100 hooks, mirroring the winding counter.
    joint_commit_retries: u16,
    /// Tests-only spies: terminal-sequence runs, reclaim takes with
    /// their end (recorded after the take, never for a bare attempt),
    /// finish-begin attempts, driver steps, joint commit polls,
    /// promotion-work takes, held-install drives, caller metadata
    /// services, classic commits.
    #[cfg(test)]
    terminal_seq_calls: usize,
    #[cfg(test)]
    reclaim_calls: Vec<crate::inventory_promotion::PromotionEnd>,
    #[cfg(test)]
    joint_begin_calls: usize,
    #[cfg(test)]
    joint_step_calls: usize,
    #[cfg(test)]
    joint_commit_polls: usize,
    #[cfg(test)]
    take_promotion_work_calls: usize,
    #[cfg(test)]
    drive_pending_install_calls: usize,
    #[cfg(test)]
    service_caller_metadata_calls: usize,
    #[cfg(test)]
    commit_calls: usize,
}

/// Exercise the actual caller refresh/admission path with substituted lane I/O.
#[cfg(test)]
pub(crate) fn bind_semantic_callers_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    producers: &crate::attach::SessionDrainProducers,
) -> Result<(), crate::semantics_objects::journal::joint_driver::RawQuantumRefusal> {
    crate::inventory_semantics::bind_collected_semantic_callers(coordinator, lane, raw, producers)
}

/// Exercise the production driver tick with substituted lane I/O.
#[cfg(test)]
pub(crate) fn classic_semantic_tick_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
) -> crate::inventory_semantics::AttestedSemanticLane {
    classic_semantic_ticks_for_test(coordinator, lane, 1, |_, _, _| {})
}

/// Repeated real service hooks while the same coordinator and lane retain a batch.
#[cfg(test)]
pub(crate) fn classic_semantic_ticks_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
    ticks: usize,
    mut inspect: impl FnMut(
        &InventoryCoordinator<OsProcessSource>,
        &crate::inventory_semantics::AttestedSemanticLane,
        bool,
    ),
) -> crate::inventory_semantics::AttestedSemanticLane {
    let mut driver = ClassicDriver {
        coordinator,
        inventory_scope: None,
        scope: InventoryRunScope::Pid(std::process::id()),
        seal_scope: Scope::Pid(std::process::id()),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        identity: None,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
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
    };
    for _ in 0..ticks {
        driver.on_tick();
        inspect(
            &*driver.coordinator,
            driver.semantic.as_ref().unwrap(),
            driver.semantic_staged,
        );
    }
    driver.semantic.take().unwrap()
}

/// Drive the real apply/commit boundary without the native loop or a worker.
/// The caller supplies a real collected catalog/owned cgroup transaction;
/// neither this seam nor its native identity can pre-bind a Detailed caller.
#[cfg(test)]
pub(crate) fn classic_semantic_pass_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
    scope: &Scope,
    collected: CollectedPass,
    identity: &mut dyn NativeIdentity<PidPin>,
) -> crate::inventory_semantics::AttestedSemanticLane {
    let mut driver = ClassicDriver {
        coordinator,
        inventory_scope: None,
        scope: scope.into(),
        seal_scope: scope.clone(),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        identity: None,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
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
    };
    let report = driver.apply(collected, identity, now_ns()).unwrap();
    driver.commit(report.engine_changed).unwrap();
    driver.on_tick();
    driver.commit(false).unwrap();
    driver.semantic.take().unwrap()
}

#[cfg(test)]
thread_local! {
    // Substitute only the fallible publication boundary, after real H0
    // Finish exists. No receipt, semantic row or native success is scripted.
    static FAIL_TERMINAL_PUBLICATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_CLASSIC_COMMIT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Arm one classic commit failure: the next `ClassicDriver::commit`
/// attempt counts, then fails with `text` instead of publishing.
/// Tests a capture-side fault without touching the commit path.
#[cfg(test)]
pub(crate) fn fail_next_classic_commit_for_test(text: &str) {
    FAIL_NEXT_CLASSIC_COMMIT.with(|fault| fault.replace(Some(text.to_string())));
}

#[cfg(test)]
fn take_classic_commit_fault_for_test() -> Option<String> {
    FAIL_NEXT_CLASSIC_COMMIT.with(|fault| fault.take())
}

#[cfg(test)]
thread_local! {
    /// Every line passed to `ClassicDriver::warn`, in order. Tests
    /// drain it through `take_warned_for_test` (thread-local, like
    /// the commit fault above: no driver field, so no literal churn).
    static WARNED_FOR_TEST: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Drain the warned-lines record (tests).
#[cfg(test)]
fn take_warned_for_test() -> Vec<String> {
    WARNED_FOR_TEST.with(|warned| warned.take())
}

/// Record one warned line (tests).
#[cfg(test)]
fn record_warned_for_test(line: &str) {
    WARNED_FOR_TEST.with(|warned| warned.borrow_mut().push(line.to_string()));
}

#[cfg(test)]
thread_local! {
    /// The acquisition domain (or recorded `None`) the last classic
    /// commit forwarded to the coordinator. Tests drain it through
    /// `take_last_commit_acquisition_for_test` (thread-local, like
    /// the commit fault above: no driver field, so no literal churn).
    static LAST_COMMIT_ACQUISITION: std::cell::Cell<Option<Option<crate::attach::capture::NativeDomainId>>> =
        const { std::cell::Cell::new(None) };
}

/// Drain the last forwarded-commit-acquisition record (tests).
#[cfg(test)]
fn take_last_commit_acquisition_for_test() -> Option<Option<crate::attach::capture::NativeDomainId>>
{
    LAST_COMMIT_ACQUISITION.with(|record| record.take())
}

/// Record the acquisition handle one classic commit forwards (tests).
#[cfg(test)]
fn record_commit_acquisition_for_test(acquisition: &Option<&mut dyn ImageAcquisition>) {
    LAST_COMMIT_ACQUISITION.with(|record| {
        record.set(Some(
            acquisition
                .as_ref()
                .map(|handle| handle.acquisition_domain()),
        ));
    });
}

/// Reborrow an acquisition handle for one more call.
fn reborrow_acquisition<'a, 'b: 'a>(
    acquisition: &'a mut Option<&'b mut (dyn ImageAcquisition + 'b)>,
) -> Option<&'a mut (dyn ImageAcquisition + 'a)> {
    match acquisition {
        Some(handle) => Some(&mut **handle),
        None => None,
    }
}

#[cfg(test)]
thread_local! {
    /// Every seal-readiness line the startup noted, in order. Tests
    /// drain it through `take_sealed_for_test` (thread-local, like
    /// the warned record above: no shared sink, so no churn in the
    /// stop twins' exact vectors).
    static SEALED_FOR_TEST: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Drain the seal-line record (tests).
#[cfg(test)]
fn take_sealed_for_test() -> Vec<String> {
    SEALED_FOR_TEST.with(|sealed| sealed.take())
}

/// Record one seal-readiness line (tests).
#[cfg(test)]
fn record_sealed_for_test(line: &str) {
    SEALED_FOR_TEST.with(|sealed| sealed.borrow_mut().push(line.to_string()));
}

#[cfg(test)]
pub(crate) fn classic_semantic_stop_refusing_publication_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
) -> crate::inventory_semantics::AttestedSemanticLane {
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    let lane = classic_semantic_stop_for_test(coordinator, lane);
    assert!(
        !FAIL_TERMINAL_PUBLICATION.with(|fail| fail.get()),
        "the real terminal commit boundary must be reached"
    );
    lane
}

/// Drive the production stop hook over real H0 with substituted native I/O.
#[cfg(test)]
pub(crate) fn classic_semantic_stop_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
) -> crate::inventory_semantics::AttestedSemanticLane {
    let mut driver = ClassicDriver {
        coordinator,
        inventory_scope: None,
        scope: InventoryRunScope::Pid(std::process::id()),
        seal_scope: Scope::Pid(std::process::id()),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        identity: None,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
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
    };
    driver.on_stop_requested();
    // Repeated stop hooks cannot submit the same native owners again.
    driver.on_lane_stopped();
    driver.semantic.take().unwrap()
}

/// Drive one promotion request through the real driver loop to Active
/// and back through cancel, wind-down and retire (DR37 privileged
/// loop): queue on a headless display, tick until the lane installs
/// via the production path (resolve, worker preparation, native CAS,
/// proof), cancel, then tick until the domain retires through the
/// genuine completion mint. Returns the installed pair plus the
/// retired domain. Bounds are wall-clock; expiry panics with the
/// stalled state. The caller supplies the qualified view (with a
/// genuine pre-view baseline) and pair; everything downstream runs
/// production code.
#[cfg(test)]
pub(crate) fn classic_promotion_full_loop_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &crate::attach::Scope,
    view: crate::inventory_promotion::PromotionView,
    caller: crate::discovery::caller_registry::CallerId,
    provider: crate::discovery::caller_registry::ModuleId,
    active_within: Duration,
    retire_within: Duration,
) -> (
    crate::inventory_promotion::PromotionPair,
    crate::attach::capture::NativeDomainId,
) {
    use crate::inventory_promotion::PromotionState;
    use std::os::fd::AsRawFd as _;
    let null = std::fs::File::open("/dev/null").expect("/dev/null opens");
    let io = DashboardIo {
        output: null.as_raw_fd(),
        input: None,
        account: None,
        stderr_fd: 2,
        stderr: StderrRoute::Leave,
    };
    let mut display = Display::open(&io, "test").expect("headless display opens");
    let capture = view.capture();
    assert!(
        display.promotion_enable(capture),
        "promotion enables for the viewed capture"
    );
    display
        .queue_promotion_request_for_test(std::sync::Arc::new(view), caller, provider)
        .expect("the qualified pair queues");
    let mut driver = ClassicDriver {
        coordinator,
        inventory_scope: None,
        scope: scope.into(),
        seal_scope: scope.clone(),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        identity: None,
        display: Some(display),
        semantic: None,
        scan_seal_pending: false,
        scan_seal_settle: ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: Some(Box::new(crate::attach::NativeCompletionMinter::new())),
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
    };
    let started = Instant::now();
    loop {
        driver.on_tick();
        match driver.display.as_ref().expect("display").promotion_state() {
            PromotionState::Active => break,
            PromotionState::Refused(refusal) => panic!(
                "live promotion refused: {refusal:?}; gaps: {:?}",
                scope_gaps_for_test(&mut driver),
            ),
            PromotionState::Ended(reason) => panic!(
                "live promotion ended before install: {reason:?}; gaps: {:?}",
                scope_gaps_for_test(&mut driver),
            ),
            other => {
                assert!(
                    started.elapsed() < active_within,
                    "live promotion stalled before install: {other:?}; gaps: {:?}",
                    scope_gaps_for_test(&mut driver),
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    let pair = driver
        .installed_promotion
        .as_ref()
        .expect("an Active display has an installed promotion")
        .pair;
    // The installed domain, read before teardown: wind-down and retire
    // can complete in the same tick the cancel lands, so inferring it
    // from the retiring slot afterwards races. Exit below implies the
    // wind-down recorded and retired exactly this domain.
    let installed_domain = driver.semantic.as_ref().map(|lane| lane.domain());
    assert_eq!(
        pair.caller(),
        caller.0,
        "the installed pair names the request"
    );
    assert_eq!(
        pair.provider(),
        provider.0,
        "the installed pair names the request"
    );
    driver
        .display
        .as_mut()
        .expect("display")
        .cancel_promotion_for_test();
    let stopping = Instant::now();
    loop {
        driver.on_tick();
        if driver.installed_promotion.is_none()
            && driver.retiring.is_none()
            && driver.lifecycle.is_idle()
        {
            break;
        }
        assert!(
            stopping.elapsed() < retire_within,
            "live promotion stalled before retire: installed={:?} retiring={:?} idle={}; gaps: {:?}",
            driver.installed_promotion.is_some(),
            driver.retiring.as_ref().map(|retiring| retiring.domain),
            driver.lifecycle.is_idle(),
            scope_gaps_for_test(&mut driver),
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    (
        pair,
        installed_domain.expect("an Active promotion installed a lane"),
    )
}

/// Drain the coordinator's scope gaps for a test failure message.
#[cfg(test)]
fn scope_gaps_for_test(driver: &mut ClassicDriver<'_>) -> Vec<(String, String)> {
    driver.coordinator.registry_mut().publish();
    driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

/// The display borrow a stop disclosure warns through. The Joint
/// finish driver is associated functions without `self`, so the
/// method call sites build this from the split display borrow and
/// pass it down to the hold.
struct WarnSink<'a> {
    display: &'a mut Option<Display>,
}

impl WarnSink<'_> {
    fn emit(&mut self, line: &str) {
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
fn resolve_joint_decoder_malformed(
    lane: Option<&crate::inventory_semantics::AttestedSemanticLane>,
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> Option<u64> {
    lane.and_then(|lane| lane.joint_decoder_malformed())
        .or_else(|| coordinator.joint_decoder_diagnosis())
}

struct SemanticStopCounts {
    refusals: [u64; 12],
    overflow_refusals: u64,
    collected: u64,
    joined: u64,
    shed: u64,
    lost: u64,
    bindings: u64,
    refused: u64,
    hook_misses: u64,
    eras: u64,
    instances: u64,
    admitted_reported: u64,
    admitted_attached: u64,
    marks_attempted: u64,
    marks_refused_dup: u64,
    marks_refused_cap: u64,
    admission_binding_miss: u64,
    birth_formed: u64,
    birth_cooled: u64,
    birth_oversized: u64,
    birth_stashed: u64,
    birth_merge_refused: u64,
}

impl SemanticStopCounts {
    fn read(
        lane: &crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> Self {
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

/// One honest stop disclosure, shared by the legacy terminal
/// sequence and the Joint finish driver: the aggregate scan-refusal
/// gap (nothing recorded when nothing was refused) plus the
/// lifetime call-count line. Counts only; no identities, paths or
/// payloads.
fn disclose_semantic_stop(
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
fn stop_counts_owed(disclosed: bool) -> bool {
    !disclosed
}

/// Disclose a winding lane's stop counts unless a stop path already
/// disclosed them: the join tail, the stop path and the exit hold
/// share this one gate, so each winding discloses exactly once. The
/// gate only reads the flag: the stop path arms it, and the exit hold
/// arms the flag threaded to it, while the join tail deliberately
/// never arms it (a later stop still owes its held-for-exit gap).
fn disclose_stop_counts_once(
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

impl ClassicDriver<'_> {
    /// A pass warning: stderr on the classic path; under the dashboard
    /// (which must never scribble beside its screen) the log tail, kept
    /// for stderr past the screen.
    fn warn(&mut self, warning: &str) {
        Self::warn_recorded(&mut self.display, warning);
    }

    /// Scan-lane terminal newcomer disclosure, shared by both run tails
    /// (the native lane discloses in `on_lane_stopped`, which scan mode
    /// skips): diff the stop-time enumeration against the completed
    /// passes. True when anything staged, so the tail can publish it;
    /// silent runs commit nothing extra.
    fn disclose_scan_terminal_newcomers(&mut self) -> bool {
        self.coordinator.enter_terminal_phase();
        let (live_at_stop, stop_lost) = crate::discovery::engine::scope_pids(&Scope::System);
        let staged = self
            .coordinator
            .note_post_pass_newcomers(&live_at_stop, stop_lost.len());
        // The counted short-lived gap stages beside the named disclosure.
        let counted = self.coordinator.note_short_lived_never_scanned();
        staged || counted
    }

    /// Publish one staged terminal disclosure; on failure stage the
    /// named gap and continue with the last published view (never
    /// abort). A later tail commit still publishes the staged
    /// failure gap; when none follows, the final-view guard reuses
    /// the last completed observation instead of a partial live read.
    fn commit_tail_disclosure(&mut self, subject: &str) {
        if let Err(error) = self.commit(false) {
            self.coordinator
                .note_scope_gap(subject.to_string(), format!("{error:#}"));
        }
    }

    /// The scan tail's scan-only terminal commits, shared by the classic
    /// and dashboard finals: close the pre-arm watches (or publish the
    /// terminal newcomer/seal disclosures). Runs only while no stop
    /// finalized (the final dispatcher below gates it); the all-lane
    /// reclaim disclosure runs unconditionally after it.
    /// `capture_failed` is the run's capture error verdict (an operator
    /// stop or failure ends `Stop`, a deadline `ScopeEnd`); the frozen
    /// probe result is never re-read past retirement.
    fn commit_scan_terminal_disclosures(&mut self, capture_failed: bool) {
        let terminal_newcomers = self.disclose_scan_terminal_newcomers();
        // A scan seal that never seated would otherwise misread as
        // "needs --manifest": disclose the terminal state, published
        // with the same commit as the newcomers.
        let unseated_seal = self.disclose_unseated_scan_seal();
        let pending = self.disclose_terminal_scan_seal_pending();
        if self.coordinator.has_prearm() {
            let stop = self.prearm_probe_stop.unwrap_or(false)
                || capture_failed
                || self.coordinator.capture_failed();
            let cause = if stop {
                crate::render::PrearmWatchEnd::Stop
            } else {
                crate::render::PrearmWatchEnd::ScopeEnd
            };
            self.coordinator.finish_prearm_watches(cause, None);
            self.commit_tail_disclosure("scan terminal prearm commit failed");
        } else if terminal_newcomers || unseated_seal || pending {
            self.commit_tail_disclosure("scan terminal disclosure commit failed");
        }
    }

    /// The pass-heap reclaim terminal disclosure (N2): unconditional, on
    /// every lane and both stopped shapes. A stalled reclaim discloses
    /// before the final view commits it even when a native lane stopped
    /// the run, unlike the scan-only legs above, which the stopped gate
    /// skips. The final dispatcher below calls this unconditionally
    /// (never inside the stopped gate).
    fn commit_reclaim_stall_disclosure(&mut self) {
        if self.coordinator.disclose_reclaim_stall() {
            self.commit_tail_disclosure("scan terminal reclaim commit failed");
        }
    }

    /// The final disclosure dispatcher shared by the classic and dashboard
    /// finals: the scan-only legs run only while no stop finalized, the
    /// reclaim disclosure always, and the settled-aggregate disclosure
    /// always (every run mode — capture, scan-only, scan-fallback —
    /// funnels here). `stopped` is whether a native-lane stop
    /// finalized this run. Both tails call this unconditionally; the gate
    /// lives HERE (tested per stopped shape) rather than at the call
    /// sites, so a misplaced gate cannot silently drop a disclosure
    /// again.
    fn commit_terminal_disclosures_for_final(&mut self, stopped: bool, capture_failed: bool) {
        if !stopped {
            self.commit_scan_terminal_disclosures(capture_failed);
        }
        self.commit_reclaim_stall_disclosure();
        self.commit_settled_aggregate_disclosure();
    }

    /// The settled-aggregate leg of the final dispatcher: every
    /// aggregated gap (shed, unrouted, exhaustion,
    /// demoted-placement, INFO lane) publishes once here with its
    /// final count, after every lane stopped, through the one shared
    /// finish function. Commits only when something staged, so an
    /// unaccumulated run keeps its commit count.
    fn commit_settled_aggregate_disclosure(&mut self) {
        if self.coordinator.disclose_settled_aggregates_for_final() {
            self.commit_tail_disclosure("settled aggregate disclosure");
        }
    }

    /// One warning through a split display borrow (the stop
    /// disclosure calls this where `warn` cannot borrow `self`):
    /// stderr on the classic path, the log tail under the dashboard.
    fn warn_recorded(display: &mut Option<Display>, warning: &str) {
        match display.as_mut() {
            Some(display) => display.warn(warning),
            None => inventory_diagnostic(warning),
        }
        #[cfg(test)]
        record_warned_for_test(warning);
    }

    /// The lane's sanitized summary for this pass's presentation:
    /// disabled without manifests, never permission-bearing.
    fn semantic_summary(&self) -> crate::inventory_semantics::SemanticCaptureSummary {
        self.semantic
            .as_ref()
            .map(|lane| lane.semantic_summary())
            .or(self.seated_summary)
            .unwrap_or_default()
    }

    /// Snapshot the seated lane's summary before a hold or
    /// completion removes it: the run serves the snapshot past the
    /// handoff instead of the default. Each removal overwrites it
    /// with its own lane.
    fn snapshot_seated_summary(&mut self) {
        if let Some(lane) = self.semantic.as_ref() {
            self.seated_summary = Some(lane.semantic_summary());
        }
    }

    /// D5 (§5): bind the seated lane's Joint machine before its first
    /// tick. Each lane reaches this exactly once: the run's lane at
    /// driver construction (classic or dashboard, never both), a
    /// promoted lane at install. Success makes the lane Joint; refusal
    /// keeps the legacy one-sided path with one disclosure gap.
    /// In v0.5.0 (R-50) the bound machine installs no key-operation feed: the lane stays S1-only with one `joint_journal_unavailable` disclosure.
    /// DEMO-4 deferred scan seal: the first pass retains the
    /// scan-discovered tables the startup mint could not see.
    /// A refused or empty mint keeps the pending flag for the
    /// next pass, bounded and honest. The attempt is NOT gated
    /// on the pass report's engine-changed flag: that flag only
    /// tracks native owner commits, so a system scan-lane pass
    /// (zero native callers) would never set it and the seal
    /// would never be attempted (fedora diag1, 2026-11-05).
    fn attempt_deferred_scan_seal(&mut self, engine_scope: Scope) {
        if self.semantic.is_some() {
            // Seated: every later pass names the unadmitted providers it
            // sees, so one that arrives and leaves between two terminal
            // snapshots is still disclosed.
            self.disclose_post_seat_scan_seal_pending();
            return;
        }
        if self.semantic.is_none() && self.scan_seal_pending {
            // Settle first: a pre-existing provider lets the first
            // mint succeed while the application's provider is still
            // arriving, and seating at once would exclude it forever.
            let Some(admission) = self.settle_scan_seal() else {
                return;
            };
            // Late-stop recheck (F1): the settle peek outlives the
            // hook-entry sample, so a stop latching during settle
            // must still forbid the start below. The cgroup run
            // control is live (a shared latch), so the startup
            // rechecks it at every new-start boundary.
            if self.stop_requested
                || self.suspended
                || self
                    .cgroup
                    .as_ref()
                    .is_some_and(|cgroup| cgroup.control.check().is_err())
            {
                return;
            }
            let run_control = self.cgroup.as_ref().map(|cgroup| cgroup.control.clone());
            // The start mints (and its retries) cover only the admitted
            // providers; the restriction lifts again below so nothing
            // else ever mints under it.
            self.coordinator
                .set_scan_mint_admission(scan_seal_admitted_keys(&admission));
            let (started, refused_lines) =
                crate::inventory_semantics::collect_start_refused_lines(|| {
                    start_semantic_lane(
                        self.coordinator,
                        &engine_scope,
                        self.attach_backend,
                        true,
                        true,
                        run_control.as_ref(),
                    )
                });
            self.coordinator.set_scan_mint_admission(None);
            for line in refused_lines {
                self.warn_start_refused_once(line);
            }
            // Defensive: the settle peek and the start mint read one
            // stashed scan, so an admitted provider is normally never
            // missing from the mint (an in-place file change refuses
            // the start instead). Should one go missing anyway, it is
            // named, never narrowed out silently.
            let missing = self.coordinator.take_scan_mint_missing();
            if let Some(lane) = started {
                // A refused live start returns the fallback shell:
                // drop it and keep the seal pending so the next
                // pass retries (a transient multi-provider moment
                // must not disable the seal for the whole run,
                // fedora cr-late-3). Only a lane that did not fail
                // startup seats and clears the pending flag.
                if !lane.startup_failed() {
                    let live = lane.is_live();
                    self.scan_seal_settle.seated = match (live, lane.key_tracking_linked()) {
                        (false, _) => SeatedLane::Inert,
                        (true, false) => SeatedLane::Ordinary,
                        (true, true) => SeatedLane::KeyTracking,
                    };
                    self.semantic = Some(lane);
                    self.scan_seal_pending = false;
                    self.disclose_scan_seal_settle();
                    if self.scan_seal_pending_applies() {
                        self.disclose_scan_seal_changed_before_start(&missing);
                        let present = self.scan_seal_settle.last.clone().unwrap_or_default();
                        self.disclose_scan_seal_pending(&present);
                    }
                    if live {
                        self.coordinator.note_scope_gap(
                            "semantic subset scan-derived".into(),
                            "key operations use scan-discovered tables without a manifest; \
                             table provenance is scan publication evidence (linked, \
                             live-returned or sole complete tables), not operator attestation"
                                .into(),
                        );
                        self.initialize_joint_lane();
                    }
                }
            }
        }
    }

    /// Settle gate: peek the current scan mint and seat once a provider
    /// stayed (see [`ScanSealSettle`]); while held, print the waiting
    /// line. A failed peek (a failed mint, or a scan that reconciled no
    /// provider) resets the runs and falls through to the ordinary start
    /// below, which mints only this pass's scan and discloses its
    /// refusals exactly as before; it keeps the last set, so a change
    /// across the failure still discloses the settle the seal outlasted.
    /// A pass without a new scan holds without counting.
    fn settle_scan_seal(&mut self) -> Option<ScanSealAdmission> {
        // A pass without a new scan holds: it neither counts nor
        // breaks a streak, and never starts over an older scan.
        let ScanSealPeek::Scan(peek) = scan_seal_peek_sets(self.coordinator) else {
            return None;
        };
        if let Some(paths) = &peek {
            self.scan_seal_settle.note_paths(paths);
        }
        match self
            .scan_seal_settle
            .observe(peek.map(|paths| paths.into_keys().collect()))
        {
            SettleStep::Start(admission) => Some(admission),
            SettleStep::Wait(progress) => {
                // Through the display when it is open (the dashboard
                // never gets raw stderr beside its screen).
                self.warn(&scan_seal_waiting_line(progress));
                None
            }
        }
    }

    /// Print one start-refusal line unless this run already printed the
    /// same text: a persistently refused start retries every pass, and
    /// the operator needs each distinct cause once, through the display
    /// when it is open. Past [`SCAN_SEAL_REFUSED_LINES_MAX`] distinct
    /// lines, one notice replaces the rest (bounded state).
    fn warn_start_refused_once(&mut self, line: String) {
        let settle = &mut self.scan_seal_settle;
        if settle.refused_lines.contains(&line) {
            return;
        }
        if settle.refused_lines.len() >= SCAN_SEAL_REFUSED_LINES_MAX {
            if !settle.refused_lines_overflow {
                settle.refused_lines_overflow = true;
                self.warn(
                    "p11scope: further distinct start refusals are not printed; each refusal \
                     is still recorded as a gap",
                );
            }
            return;
        }
        settle.refused_lines.insert(line.clone());
        self.warn(&line);
    }

    /// Name each provider in `present` the seated scan seal did not
    /// admit (once per run), in the seated lane's wording: broad
    /// inventory still records it where it covers it, the lane does not.
    /// True when anything staged.
    fn disclose_scan_seal_pending(&mut self, present: &BTreeSet<ScanSealProvider>) -> bool {
        let pending = self.scan_seal_settle.take_pending(present);
        let lane = self.scan_seal_settle.seated;
        for path in &pending {
            self.coordinator
                .note_scope_gap(lane.pending_subject().into(), lane.pending_reason(path));
        }
        !pending.is_empty()
    }

    /// Whether pending disclosures apply: an admission-restricted scan
    /// seal seated a live lane. A key-tracking lane names left-out
    /// providers as "key tracking pending"; an ordinary lane (its
    /// journal start refused) tracks no key for any provider, so it
    /// names them in its own wording ("semantic lane pending").
    fn scan_seal_pending_applies(&self) -> bool {
        self.semantic.is_some()
            && self.scan_seal_settle.admitted.is_some()
            && self.scan_seal_settle.seated != SeatedLane::Inert
    }

    /// Name each admitted provider the start mint did not find, so the
    /// start never narrows silently (defensive: peek and mint read one
    /// stashed scan, so this is normally empty). Each is marked noted,
    /// so a later sighting under its old identity is not named twice.
    fn disclose_scan_seal_changed_before_start(
        &mut self,
        missing: &BTreeSet<crate::discovery::identity::PinnedContentKey>,
    ) {
        for key in missing {
            let id = ScanSealProvider::Content(key.clone());
            let path = self
                .scan_seal_settle
                .paths
                .get(&id)
                .cloned()
                .unwrap_or_default();
            self.scan_seal_settle.pending_noted.insert(id);
            let lane = self.scan_seal_settle.seated;
            self.coordinator
                .note_scope_gap(lane.pending_subject().into(), lane.changed_reason(&path));
        }
    }

    /// One unrestricted peek after the seat: name each provider it sees
    /// that the seat did not admit (once per run; past the named cap,
    /// counted). True when anything staged.
    fn disclose_post_seat_scan_seal_pending(&mut self) -> bool {
        if !self.scan_seal_pending_applies() {
            return false;
        }
        let ScanSealPeek::Scan(Some(paths)) = scan_seal_peek_sets(self.coordinator) else {
            return false;
        };
        let present: BTreeSet<ScanSealProvider> = paths.keys().cloned().collect();
        self.scan_seal_settle.note_paths(&paths);
        self.disclose_scan_seal_pending(&present)
    }

    /// Terminal pending disclosure: the last post-seat peek, then the
    /// aggregate count of sightings past the named cap.
    fn disclose_terminal_scan_seal_pending(&mut self) -> bool {
        let named = self.disclose_post_seat_scan_seal_pending();
        let unnamed = self.scan_seal_settle.take_pending_unnamed();
        if unnamed > 0 {
            let lane = self.scan_seal_settle.seated;
            self.coordinator
                .note_scope_gap(lane.pending_subject().into(), lane.unnamed_reason(unnamed));
        }
        named || unnamed > 0
    }

    /// Terminal disclosure for a scan seal that never seated:
    /// without it the summary misreads "needs --manifest"
    /// (`present.rs`), naming a missing flag when the seal was never
    /// attempted or never found a table. True when it noted the gap
    /// (the caller publishes with a commit, like the terminal
    /// newcomers); noting clears the pending flag, so a second call —
    /// from the other terminal hook — stays silent. Silent when the
    /// seal seated, was never armed, or already disclosed its own
    /// refusal remedy.
    fn disclose_unseated_scan_seal(&mut self) -> bool {
        if !self.scan_seal_pending || self.semantic.is_some() {
            return false;
        }
        if self
            .coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "key operations unavailable")
        {
            return false;
        }
        let passes = self.coordinator.passes();
        // A peeked set exists: the settle held the start back for the
        // whole run (too few passes, or a set that never held still).
        // Every scope attempts the seal now, so `--cgroup` reads this
        // arm (or the empty-discovery one) like the rest.
        let reason = if self.scan_seal_settle.peeked() {
            unseated_scan_seal_reason(passes, self.scan_seal_settle.longest())
        // No peek ever succeeded: every mint was silent, so no table
        // was discovered to seat (or no pass ran at all).
        } else {
            format!(
                "no provider table was discovered in {passes} scans, next: rerun with a \
                 longer --duration or pass --manifest <manifest.json> for per-key rows; \
                 broad inventory continues with S1 mechanisms and API results"
            )
        };
        self.coordinator
            .note_scope_gap("key operations unavailable".into(), reason);
        // Disclosed: no later terminal hook notes it again (the staged
        // gap is invisible to the published-gap check above until the
        // final commit publishes it).
        self.scan_seal_pending = false;
        true
    }

    /// Name a settle that outlasted a set change: confirming an
    /// unchanged set is not news.
    fn disclose_scan_seal_settle(&mut self) {
        if !self.scan_seal_settle.changed {
            return;
        }
        self.coordinator.note_scope_gap(
            "scan seal settled".into(),
            format!(
                "the scan seal waited {} passes for the provider set to settle",
                self.scan_seal_settle.waited
            ),
        );
    }

    fn initialize_joint_lane(&mut self) {
        let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
        let Some(lane) = semantic.as_mut() else {
            return;
        };
        if lane.has_joint_machine() {
            return;
        }
        if let Err(reason) = lane.initialize_joint(coordinator) {
            coordinator.note_scope_gap("joint machine unavailable".into(), format!("{reason}"));
        }
    }

    /// The lane's independent terminal sequence: publish any
    /// pass-staged quantum, drain owned cursors to Q, then stop H0
    /// once. Every drained batch commits promptly during the drain,
    /// beside the lane's stop and before the Finish batch; a terminal
    /// failure records a gap instead of losing Inventory's stop. Runs
    /// at stop request (before native retirement) with the
    /// post-retirement hook as a no-op safety net.
    fn run_semantic_terminal_sequence(&mut self) {
        if !self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.is_live() && !lane.is_finished())
        {
            return;
        }
        #[cfg(test)]
        {
            self.terminal_seq_calls += 1;
        }
        // Publish any pass-staged quantum first: the terminal drain
        // must never backpressure behind it.
        if self.semantic_staged
            && let Err(error) = self.commit(false)
        {
            self.coordinator.note_scope_gap(
                "semantic terminal commit failed".into(),
                format!("{error:#}"),
            );
        }
        let pins: Vec<std::sync::Arc<PidPin>> = self
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick()
            .iter()
            .filter(|binding| binding.scope_current())
            .map(|binding| binding.pin())
            .collect();
        // Borrow-split: the drain borrows the lane per quantum and the
        // coordinator between quanta, committing every drained batch
        // while H0 still runs instead of buffering through the wait.
        // Buffering would expire drained receipts (2s pending window)
        // inside a long quiescence wait (5s budget) before validation.
        let (coordinator, semantic) = (&mut self.coordinator, &mut self.semantic);
        let Some(lane) = semantic.as_mut() else {
            return;
        };
        lane.run_semantic_drain_committing(coordinator, &pins, std::time::Instant::now);
        // H0 stops once. Finish publication must succeed before its stamp
        // clears and native retirement begins; failed commits remain gaps.
        if let Some(finish) = self
            .semantic
            .as_mut()
            .and_then(|lane| lane.finish_semantic_stop())
        {
            self.coordinator.stage_semantic_batch(finish);
            self.semantic_staged = true;
            let lane = self
                .semantic
                .as_mut()
                .expect("the live Finish lane remains owned");
            lane.note_semantic_staged();
            let publication = commit_semantic_finish(self.coordinator, lane);
            match publication {
                Ok(_) => {
                    self.semantic_staged = false;
                    lane.note_semantic_published();
                    if let Err(error) = lane.begin_owned_terminal_cleanup() {
                        self.coordinator.note_scope_gap(
                            "semantic native cleanup could not begin".into(),
                            format!("{error:#}"),
                        );
                    }
                }
                Err(error) => self.coordinator.note_scope_gap(
                    "semantic terminal commit failed".into(),
                    format!("{error:#}"),
                ),
            }
        }
        // Poll the EVENTS ring-loss counter before reading the stop
        // counts, like the exit hold: loss during the terminal drain
        // discloses on the stop line instead of staying silent past
        // it.
        if let Some(lane) = self.semantic.as_mut() {
            self.coordinator.poll_and_disclose_events_ring_loss(lane);
            self.coordinator.poll_and_disclose_length_stash_loss(lane);
        }
        // One honest stop disclosure through the shared helper: the
        // same aggregate scan-refusal gap plus lifetime call-count
        // line the Joint finish driver emits.
        let counts = self
            .semantic
            .as_ref()
            .map(|lane| SemanticStopCounts::read(lane, &mut *self.coordinator));
        if let Some(counts) = counts {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            disclose_semantic_stop(&counts, &mut *self.coordinator, &mut warn);
        }
    }

    /// DR37 promotion polling, every tick after the display tick:
    /// stopping observations, one service event, held-install drive,
    /// eager retire, then new takes. Displayless runs skip the
    /// display legs but still poll the service, installs and retire.
    fn poll_promotion(&mut self) {
        use crate::inventory_promotion::{PromotionEnd, PromotionState};
        let stopping = self
            .display
            .as_ref()
            .is_some_and(|display| display.promotion_state() == PromotionState::Stopping);
        if stopping {
            self.lifecycle.note_cancel(PromotionEnd::Cancelled);
            self.reclaim_pending_install(PromotionEnd::Cancelled);
            self.wind_down_installed_promotion(PromotionEnd::Cancelled);
        }
        let mut sink = std::io::sink();
        if let Some(event) = self.lifecycle.poll(&mut sink) {
            self.apply_lifecycle_event(event);
        }
        self.drive_pending_install();
        self.poll_retiring_domain();
        self.take_promotion_work();
    }

    /// Apply one lifecycle event: statuses go to the mailbox (stale
    /// or foreign updates apply to nothing there) with every terminal
    /// transition recorded in the bounded report path; install
    /// handoffs park until the slot is free and the predecessor
    /// retired.
    fn apply_lifecycle_event(
        &mut self,
        event: crate::inventory_promotion::lifecycle::LifecycleEvent,
    ) {
        use crate::inventory_promotion::PromotionOutcome;
        use crate::inventory_promotion::lifecycle::LifecycleEvent;
        match event {
            LifecycleEvent::Status(update) => {
                let gap = match update.outcome {
                    PromotionOutcome::Refused { reason } => {
                        Some(("selected promotion refused", reason.label().to_string()))
                    }
                    PromotionOutcome::Ended { reason } => {
                        Some(("selected promotion ended", reason.label().to_string()))
                    }
                    _ => None,
                };
                if let Some(display) = self.display.as_mut() {
                    display.set_promotion_status(update);
                }
                if let Some((subject, reason)) = gap {
                    self.coordinator.note_scope_gap(subject.into(), reason);
                }
            }
            LifecycleEvent::Install(pending) => {
                debug_assert!(
                    self.pending_install.is_none(),
                    "the service is single-flight: one handoff at a time"
                );
                self.pending_install = Some(pending);
            }
        }
    }

    /// Drive a held install handoff: install now when the slot is
    /// free and no predecessor retires, retire-then-install when a
    /// completion proves the predecessor done, hold otherwise. An
    /// occupied slot never auto-displaces: displacing a live lane
    /// (today always the manifest lane, since the control refuses
    /// takes while a promotion is active) awaits the operator
    /// displacement policy at unification; the handoff waits,
    /// cancellable, and the live lane keeps serving.
    fn drive_pending_install(&mut self) {
        #[cfg(test)]
        {
            self.drive_pending_install_calls += 1;
        }
        if self.pending_install.is_none() {
            return;
        }
        if self.semantic.is_some() {
            return;
        }
        if self.retiring.is_some() && !self.poll_retiring_domain() {
            return;
        }
        let pending = self
            .pending_install
            .take()
            .expect("held handoff checked above");
        let pair = pending.pair();
        let (proof, lane, capacity) = pending.into_parts();
        match self
            .coordinator
            .install_selected_lane(proof, lane, capacity)
        {
            Ok(live) => {
                self.semantic = Some(live);
                // D5: lane B initializes before its first service.
                self.initialize_joint_lane();
                if let Some(update) = self.lifecycle.note_installed() {
                    self.installed_promotion = Some(InstalledPromotion {
                        capture: update.capture,
                        request: update.request,
                        pair,
                    });
                    if let Some(display) = self.display.as_mut() {
                        display.set_promotion_status(update);
                    }
                }
            }
            Err(failure) => {
                use crate::inventory_promotion::lifecycle::PendingInstall;
                let reason = format!("{:?}", failure.reason);
                let pending =
                    PendingInstall::from_parts(failure.proof, failure.lane, failure.capacity);
                if self.lifecycle.reclaim_install(pending, None).is_err() {
                    debug_assert!(false, "install implies an outstanding handoff");
                }
                self.coordinator
                    .note_scope_gap("selected promotion install refused".into(), reason);
            }
        }
    }

    /// Poll a wound-down domain's genuine completion; retire on
    /// proof. Returns false while retirement still pends. No minter
    /// (or unquiesced work) holds the namespace, never forces it; a
    /// namespace that never staged clears quietly. A proof refused
    /// for pending work is retained for the next attempt: the minter
    /// delivers once, so the retry reuses it instead of re-polling.
    fn poll_retiring_domain(&mut self) -> bool {
        use crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal;
        let winding = self
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref().map(|winding| winding.joint));
        match winding {
            Some(true) => return self.poll_joint_winding(),
            Some(false) if !self.poll_legacy_winding() => return false,
            Some(false) | None => {}
        }
        let Some(retiring) = self.retiring.as_mut() else {
            return true;
        };
        let domain = retiring.domain;
        let completion = match retiring.completion.take() {
            Some(retained) => retained,
            None => {
                let Some(source) = self.completion_source.as_mut() else {
                    return false;
                };
                let Some(minted) = source.poll_completion(domain) else {
                    // A failed mint holds the namespace but reports
                    // its preserved cause once through the gap path;
                    // a merely pending poll takes nothing.
                    if let Some(failure) = source.take_first_failure() {
                        self.coordinator
                            .note_scope_gap("selected promotion completion failed".into(), failure);
                    }
                    return false;
                };
                minted
            }
        };
        match self.coordinator.retire_joint_domain(completion) {
            Ok(()) => {
                self.retiring = None;
                true
            }
            Err((_, JointRetireRefusal::NotLiveDomain)) => {
                self.retiring = None;
                true
            }
            Err((completion, JointRetireRefusal::PendingWork)) => {
                self.retiring
                    .as_mut()
                    .expect("retiring checked above")
                    .completion = Some(completion);
                false
            }
        }
    }

    /// Take one queued request: reserve install capacity, resolve the
    /// preparation bundle, run the three pre-start gates (subset
    /// shape, baseline agreement, live pair liveness plus the subset
    /// proof over the live provider key), then start the worker and
    /// report preparing. Every refusal reports through the mailbox
    /// and the bounded report path; the reservation refunds by drop.
    fn take_promotion_work(&mut self) {
        #[cfg(test)]
        {
            self.take_promotion_work_calls += 1;
        }
        use crate::inventory_promotion::PromotionRefusal;
        use crate::inventory_promotion::lifecycle::validate_subset_shape;
        // A's promotion wind-down holds B: no preparation or
        // admission until A retires (§8.6).
        if !self.lifecycle.is_idle()
            || self.pending_install.is_some()
            || self
                .retiring
                .as_ref()
                .is_some_and(|retiring| retiring.winding.is_some())
        {
            return;
        }
        let Some(display) = self.display.as_mut() else {
            return;
        };
        let Some(request) = display.take_promotion_request() else {
            return;
        };
        let capacity = match self.coordinator.reserve_promotion_install() {
            Ok(capacity) => capacity,
            Err(_) => {
                self.refuse_promotion_request(&request, PromotionRefusal::Capacity);
                return;
            }
        };
        let (bundle, source) = match self.resolve_preparation_job(&request) {
            Ok(resolved) => resolved,
            Err(reason) => {
                drop(capacity);
                self.refuse_promotion_request(&request, reason);
                return;
            }
        };
        if let Err(reason) = validate_subset_shape(bundle.convert_subset()) {
            drop(capacity);
            self.refuse_promotion_request(&request, reason);
            return;
        }
        if !bundle.baseline.matches_request(&request) {
            drop(capacity);
            self.refuse_promotion_request(&request, PromotionRefusal::StaleView);
            return;
        }
        let pair = crate::inventory_promotion::PromotionPair::new(
            request.caller().0,
            request.provider().0,
        );
        let key = match self
            .coordinator
            .validate_selected_pair_liveness(pair, &bundle.original)
        {
            Ok(key) => key,
            Err(reason) => {
                drop(capacity);
                self.refuse_promotion_request(&request, reason);
                return;
            }
        };
        let proved = bundle
            .convert_subset()
            .required()
            .keys()
            .next()
            .is_some_and(|object| {
                bundle
                    .convert_subset()
                    .proves_provider_module(*object, &key)
            });
        if !proved {
            drop(capacity);
            self.refuse_promotion_request(&request, PromotionRefusal::ProviderChanged);
            return;
        }
        let update = request.status_update(crate::inventory_promotion::PromotionOutcome::Preparing);
        self.lifecycle
            .start(request, capacity, source, || bundle.prepare())
            .expect("take requires an idle service");
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
    }

    /// Report one refusal through the mailbox and the bounded report
    /// path. Stale or foreign updates apply to nothing; the gap
    /// still records the genuine refusal.
    fn refuse_promotion_request(
        &mut self,
        request: &crate::inventory_promotion::PromotionRequest,
        reason: crate::inventory_promotion::PromotionRefusal,
    ) {
        let update =
            request.status_update(crate::inventory_promotion::PromotionOutcome::Refused { reason });
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
        self.coordinator.note_scope_gap(
            "selected promotion refused".into(),
            reason.label().to_string(),
        );
    }

    /// Reclaim a held install handoff into the service for genuine
    /// disposal. A handoff the service will not take back (never:
    /// install implies outstanding) parks again rather than stranding
    /// the lane.
    fn reclaim_pending_install(&mut self, end: crate::inventory_promotion::PromotionEnd) {
        let Some(pending) = self.pending_install.take() else {
            return;
        };
        // The spy sits after the take: it records a handoff actually
        // taken for reclaim (I4), never a bare attempt.
        #[cfg(test)]
        {
            self.reclaim_calls.push(end);
        }
        if let Err(pending) = self.lifecycle.reclaim_install(pending, Some(end)) {
            self.pending_install = Some(pending);
        }
    }

    /// Whether the lane takes the Joint finish path: a live machine
    /// or a retained frame. Production-identical to
    /// `has_joint_machine`: outside tests the frame implies the
    /// machine (`has_joint_frame` is machine && !finished), so the
    /// disjunction collapses to the machine. Tests drive the branch
    /// through the retained-frame seam, which unit tests can set.
    fn is_joint_lane(lane: &crate::inventory_semantics::AttestedSemanticLane) -> bool {
        lane.has_joint_machine() || lane.has_joint_frame()
    }

    /// Begin a Joint lane's finish once (§8.3): a begun finish
    /// polls; a refused begin on a finished lane resumes at the
    /// wound-down phase; any other refusal leaves the latch in the
    /// lane (§1.11) for the caller to abandon.
    fn begin_lane_finish(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> JointFinishDriver {
        match lane.begin_joint_finish(coordinator) {
            Ok(()) => JointFinishDriver::Polling,
            Err(_) if lane.is_finished() => JointFinishDriver::Published,
            Err(_) => JointFinishDriver::Abandoned,
        }
    }

    /// One stderr line for a held lane whose live Joint publication
    /// wedged or was abandoned: a running no-progress trip names its
    /// stall, the abandon its outcome. Counts only; no identities,
    /// paths or payloads. `None` without an abandon means the hold
    /// owes no line (no trip fired, nothing stood to abandon).
    fn held_live_publication_line(stalled_secs: Option<u64>, abandoned: bool) -> Option<String> {
        match (stalled_secs, abandoned) {
            (None, false) => None,
            (Some(secs), true) => Some(format!(
                "p11scope: live publication made no progress for {secs} s; abandoned it, coverage is partial"
            )),
            (Some(secs), false) => Some(format!(
                "p11scope: live publication made no progress for {secs} s; the lane is held for exit, coverage is partial"
            )),
            (None, true) => Some(
                "p11scope: abandoned the unfinished live publication, coverage is partial"
                    .to_string(),
            ),
        }
    }

    /// Hold a Joint lane for exit after its finish failed (item 7,
    /// §6.4): disclose the lane's stop counts once, abandon where
    /// admitted (best-effort commit, whose failure is kept as its
    /// own gap; first error kept), finish a requested but unlatched
    /// unfinished lane anyway with its remainder named, then hold
    /// the whole lane. The disclosure runs before the abandon
    /// commit so its gap rides that commit. A winding hold threads
    /// its winding's disclosed flag and joins the shared once-gate
    /// (silent past a stop, arming when it discloses); a live-lane
    /// hold passes `None` and always discloses. Each caller names
    /// the abandon gap subject: exit holds say "for exit"; a
    /// mid-run lane-stop conversion says "for lane stop", so the gap
    /// never claims the run is leaving while it continues. Returns
    /// the first error (the disposition where latched, else the
    /// trigger cause) with
    /// the post-commit lane summary, so callers serve counts the
    /// hold disclosed instead of a stale pre-hold snapshot. Callers
    /// disclose the skips (finished or unrequested holds).
    fn hold_joint_lane_for_exit(
        mut lane: crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        cause: &str,
        abandon_subject: &str,
        warn: &mut WarnSink<'_>,
        winding_disclosed: Option<&mut bool>,
    ) -> (
        HeldJointError,
        crate::inventory_semantics::SemanticCaptureSummary,
    ) {
        // A typed overload cause on the terminal latch is what the
        // terminal fold may degrade: a staging or admission refusal, a
        // re-arm-admittable audit-step latch, or either no-progress
        // watchdog trip. Read it before anything consumes the lane.
        let overload = lane.joint_overload_cause().is_some();
        // Snapshot the retained-decoder total before anything
        // consumes the lane: the hold drops the live drain, and the
        // verbose tails print after it.
        coordinator.note_joint_decoder_malformed(lane.joint_decoder_malformed());
        // Poll the EVENTS ring-loss counter before anything reads
        // the stop counts: loss since the last publish discloses
        // here, so the stop line and the served summary carry it
        // even when the lane never publishes again.
        coordinator.poll_and_disclose_events_ring_loss(&mut lane);
        coordinator.poll_and_disclose_length_stash_loss(&mut lane);
        // Settle a stranded staged disposal before anything below can
        // stage-and-apply instance work: the void machine never steps
        // again past the hold, so a pending disposal would defer
        // folds forever and trip the sync-fallback sentinels in the
        // terminal commits. The bounded drain preserves what it can;
        // the remainder abandons with a counted gap. A quiet no-op
        // without a disposal.
        coordinator.settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
        // A recorded terminal graph refusal predates any later
        // verdict, so it wins as the abandon reason (§1.9, §6.4).
        // Next the machine's latched disposition refusal, so the
        // abandon gap and the run error name the trigger; only with
        // no refusal code anywhere does the generic fallback stand.
        let reason = coordinator
            .collected_graph_refused()
            .or(lane
                .joint_disposition_reason()
                .map(crate::inventory_semantics::SemanticRefusal::code))
            .unwrap_or("joint finish disposition required");
        let latched = lane.joint_finish_disposition_required();
        // Name a tripped no-progress wedge on stderr: the wedged
        // publication stands in front of the commit, so the staged gap
        // cannot commit while the wedge stands, and this warning is the
        // user-visible name. Outside the counts once-gate: the wedge is
        // new information even past a counts disclosure.
        if let Some(trip) = lane.joint_finish_no_progress_trip() {
            // Staged calls left unsealed across the trip count
            // once as `watchdog_no_progress` at publication.
            coordinator.note_joint_watchdog_trip();
            warn.emit(&format!(
                "joint finish made no progress for {}s across {} polls; the lane is held for exit",
                trip.stalled.as_secs(),
                trip.polls,
            ));
        }
        // Abandon the unfinished Joint publication first: its prepared
        // frame can never resume past the latched machine, and every
        // later plain commit (including the abandon commit below)
        // refuses while it stands. The abandon publishes the prepared
        // physical work, resolves stranded semantic batches (their
        // shed counts land before the disclosure below), and stages
        // its named loss gap, so the abandon commit succeeds and the
        // staged gaps publish. Nothing pending is a quiet no-op.
        let publication_stood = coordinator.publication_pending();
        let frame = lane.take_joint_frame_for_abandon();
        coordinator.abandon_unfinished_joint_publication(&mut lane, frame, reason.to_string());
        // Name a wedged live publication on stderr: a running
        // no-progress trip fired, or the abandon above cleared a
        // standing publication. One line per hold: the trip latches
        // once in the machine and the hold runs once per lane, so
        // this never repeats per poll. Outside the counts once-gate,
        // beside the finish wedge above: the wedge is new
        // information even past a counts disclosure.
        let running_trip = lane.joint_audit_no_progress_trip();
        if running_trip.is_some() {
            // Same watchdog count for a running (audit) trip: the
            // lane stops, so its staged calls never seal.
            coordinator.note_joint_watchdog_trip();
        }
        let abandoned = publication_stood && !coordinator.publication_pending();
        if let Some(line) = Self::held_live_publication_line(
            running_trip.map(|trip| trip.stalled.as_secs()),
            abandoned,
        ) {
            warn.emit(&line);
        }
        let counts = SemanticStopCounts::read(&lane, coordinator);
        // The terminal commits below can apply staged calls past
        // this disclosure: snapshot the cumulative diagnostic
        // settlement summary so the hold can re-emit it when the
        // commits moved it.
        let pre_commit_settlement = coordinator.settlement_latency_summary();
        match winding_disclosed {
            // A stop path already disclosed this winding: stay silent.
            Some(disclosed) if !stop_counts_owed(*disclosed) => {}
            // A winding hold discloses through the shared once-gate and
            // arms it; a live lane always discloses, as before.
            winding => {
                disclose_semantic_stop(&counts, coordinator, warn);
                if let Some(disclosed) = winding {
                    *disclosed = true;
                }
            }
        }
        if !lane.is_finished()
            && latched
            && let Ok(batch) =
                lane.abandon_finish_with_subject(coordinator, abandon_subject, reason)
        {
            coordinator.stage_semantic_batch(batch);
            if let Err(error) = commit_semantic_finish(coordinator, &mut lane) {
                coordinator.note_scope_gap(
                    "joint abandon commit failed".to_string(),
                    format!("{error:#}"),
                );
            }
        }
        // A requested but unlatched hold (settle bound, second
        // stop) admits no abandon, but the stop must still finish:
        // the lane method runs the H0 stop on the unfinished lane
        // and names the unmatched remainder, so the served summary
        // never stalls at partial/not_requested/null. Best-effort
        // commit, whose failure is its own gap, as above.
        if !lane.is_finished()
            && let Some(batch) = lane.finish_unfinished_held_lane(coordinator, cause)
        {
            coordinator.stage_semantic_batch(batch);
            if let Err(error) = commit_semantic_finish(coordinator, &mut lane) {
                coordinator.note_scope_gap(
                    "joint forced-finish commit failed".to_string(),
                    format!("{error:#}"),
                );
            }
        }
        // Re-emit the cumulative diagnostic settlement summary when
        // the terminal commits applied calls past the disclosure:
        // the last settlement line then always carries the final
        // applied count. Silent unless the toggle enabled recording
        // and a commit applied past the disclosure (no second line
        // on clean holds). Outside the stop-counts once-gate by
        // design: the counts still disclose exactly once; only the
        // cumulative diagnostic refreshes.
        if let Some(summary) = coordinator.settlement_latency_summary()
            && Some(summary) != pre_commit_settlement
        {
            warn.emit(&crate::inventory_semantics::settlement_latency_line(
                &summary,
            ));
        }
        // Read the post-commit summary before the hold takes the
        // lane: the entry poll and the abandon commit above disclosed
        // counts a pre-hold snapshot cannot carry.
        let summary = lane.semantic_summary();
        ExitRetention::hold(lane);
        let error = if latched {
            reason.to_string()
        } else {
            cause.to_string()
        };
        (HeldJointError { error, overload }, summary)
    }

    /// Keep one hold's error as the run's first Joint error when none
    /// is kept yet, recording its typed overload cause beside it on the
    /// coordinator for the terminal fold. A later hold never replaces
    /// the first error or its cause.
    fn keep_first_joint_error(
        first_error: &mut Option<String>,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        held: HeldJointError,
    ) {
        if first_error.is_none() {
            coordinator.set_joint_first_overload(held.overload);
            *first_error = Some(held.error);
        }
    }

    /// Direct-step entrypoint for the live privileged tests, which
    /// drive the step without a driver display: the same step with a
    /// stderr disclosure sink (those drivers carry no display, so
    /// this matches their production route).
    #[cfg(test)]
    fn step_begun_joint_finish(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
    ) -> JointStepOutcome {
        let mut display = None;
        let mut warn = WarnSink {
            display: &mut display,
        };
        let mut seated_summary = None;
        Self::step_begun_joint_finish_with_warn(
            lane,
            finish,
            coordinator,
            first_error,
            &mut warn,
            None,
            &mut seated_summary,
        )
    }

    /// Step a begun Joint finish once within the 10 ms /
    /// 1024-action budget (§8.3): Polling polls the finish (a
    /// disposition abandons through the finite stop, a finished lane
    /// resumes at Published, anything else stays for the latch to
    /// bound); Published polls only the wound-down (a refusal skips
    /// the abandon per §6.4 and holds); Abandoned does nothing. A
    /// winding step threads its winding's disclosed flag to the exit
    /// hold; a live-lane step passes `None`. A hold writes its
    /// post-commit summary through `seated_summary` (winding steps
    /// pass a scratch, since a retiring lane never serves).
    fn step_begun_joint_finish_with_warn(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
        warn: &mut WarnSink<'_>,
        winding_disclosed: Option<&mut bool>,
        seated_summary: &mut Option<crate::inventory_semantics::SemanticCaptureSummary>,
    ) -> JointStepOutcome {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        match *finish {
            JointFinishDriver::NotBegun | JointFinishDriver::Abandoned => JointStepOutcome::Stayed,
            JointFinishDriver::Polling => {
                if lane
                    .as_ref()
                    .is_some_and(|lane| lane.joint_finish_disposition_required())
                {
                    if let Some(owned) = lane.take() {
                        let (error, summary) = Self::hold_joint_lane_for_exit(
                            owned,
                            coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            warn,
                            winding_disclosed,
                        );
                        *seated_summary = Some(summary);
                        Self::keep_first_joint_error(first_error, coordinator, error);
                    }
                    *finish = JointFinishDriver::Abandoned;
                    return JointStepOutcome::Abandoned;
                }
                // A finished lane has nothing left to poll: the
                // finish it began already published, so resume at
                // the wound-down phase instead of spinning on a
                // refusal the latch can never bound.
                if lane.as_ref().is_some_and(|lane| lane.is_finished()) {
                    *finish = JointFinishDriver::Published;
                    return JointStepOutcome::Stayed;
                }
                let Some(lane) = lane.as_mut() else {
                    return JointStepOutcome::Stayed;
                };
                match lane.poll_joint_finish(coordinator, &mut budget) {
                    Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_)) => {
                        *finish = JointFinishDriver::Published;
                        JointStepOutcome::Stayed
                    }
                    Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending)
                    | Err(_) => JointStepOutcome::Stayed,
                }
            }
            JointFinishDriver::Published => {
                let wound = match lane.as_mut() {
                    Some(lane) => lane
                        .poll_wound_down(coordinator, &mut *crate::sink::bounded_stderr_writer()),
                    None => return JointStepOutcome::Stayed,
                };
                match wound {
                    Ok(true) => JointStepOutcome::WoundDown,
                    Ok(false) => JointStepOutcome::Stayed,
                    Err(refusal) => {
                        // The gap carries the detach error text; the
                        // mapped refusal code is only the fallback
                        // when no detach ran, mirroring the legacy path.
                        let cause = lane
                            .as_mut()
                            .and_then(|lane| lane.take_wound_down_error_text())
                            .unwrap_or_else(|| format!("wound-down refused: {refusal}"));
                        coordinator
                            .note_scope_gap("joint wound-down failed".to_string(), cause.clone());
                        if let Some(owned) = lane.take() {
                            // The first error is kept: a pre-set
                            // disposition survives this later failure.
                            // The hold always runs; only the error keeps.
                            let (error, summary) = Self::hold_joint_lane_for_exit(
                                owned,
                                coordinator,
                                &cause,
                                "joint finish abandoned for exit",
                                warn,
                                winding_disclosed,
                            );
                            *seated_summary = Some(summary);
                            Self::keep_first_joint_error(first_error, coordinator, error);
                        }
                        *finish = JointFinishDriver::Abandoned;
                        JointStepOutcome::Abandoned
                    }
                }
            }
        }
    }

    /// Begin the live lane's Joint finish once; an abandoned begin
    /// holds the lane immediately.
    fn begin_final_joint_finish(&mut self) {
        self.snapshot_seated_summary();
        let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
        let Some(lane) = semantic.as_mut() else {
            return;
        };
        #[cfg(test)]
        {
            self.joint_begin_calls += 1;
        }
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        match Self::begin_lane_finish(lane, coordinator) {
            JointFinishDriver::Abandoned => {
                let lane = semantic.take().expect("joint lane");
                let (error, summary) = Self::hold_joint_lane_for_exit(
                    lane,
                    coordinator,
                    "joint finish disposition required",
                    "joint finish abandoned for exit",
                    &mut warn,
                    None,
                );
                self.seated_summary = Some(summary);
                Self::keep_first_joint_error(&mut self.joint_first_error, coordinator, error);
                self.joint_finish = JointFinishDriver::Abandoned;
            }
            begun => {
                self.joint_finish = begun;
            }
        }
    }

    /// Escalate a begun Joint finish to the typed exit: abandon
    /// where admitted, hold the lane for exit, keep the first error.
    /// Anything else (no lane, a legacy lane, already held) is a no-op.
    /// Each caller names its own trigger: the second operator signal
    /// passes "second stop during joint finish", the settle bound
    /// passes its own cause, so the held gap never names a signal
    /// that never happened.
    fn escalate_joint_finish(&mut self, cause: &str) {
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            return;
        }
        if matches!(self.joint_finish, JointFinishDriver::Abandoned) {
            return;
        }
        self.snapshot_seated_summary();
        let Some(lane) = self.semantic.take() else {
            return;
        };
        let latched = lane.joint_finish_disposition_required();
        let finished = lane.is_finished();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        let (error, summary) = Self::hold_joint_lane_for_exit(
            lane,
            &mut *self.coordinator,
            cause,
            "joint finish abandoned for exit",
            &mut warn,
            None,
        );
        self.seated_summary = Some(summary);
        Self::keep_first_joint_error(&mut self.joint_first_error, &mut *self.coordinator, error);
        if finished || !latched {
            self.coordinator
                .note_scope_gap("joint finish held for exit".to_string(), cause.to_string());
        }
        self.joint_finish = JointFinishDriver::Abandoned;
    }

    /// Complete a wound-down final Joint lane: take the joined
    /// session and drop it (the detach already joined), then release
    /// the lane shell. Only a handoff releases: production took its
    /// live Session, substituted lanes cleared their seams. A
    /// not-ready take (framed, or a re-polled pending detach) or a
    /// refusal keeps the lane for the next hook, whose wound-down
    /// poll re-verifies it. A handoff discloses the lane's stop
    /// counts once, before the release.
    fn complete_final_joint_lane(&mut self) {
        self.snapshot_seated_summary();
        let Some(lane) = self.semantic.as_mut() else {
            return;
        };
        // Read the lifetime counts before the take hands the live
        // Session away: after it the lane reads zeros.
        let counts = SemanticStopCounts::read(lane, &mut *self.coordinator);
        // Read the retained-decoder total with the stop counts,
        // before the take hands the live session away: the verbose
        // tails print after the release, so without the snapshot
        // they would read unknown on every real run. Stored only
        // on a successful transfer, beside the stop disclosure.
        let decoder = lane.joint_decoder_malformed();
        let handed_off = match lane.take_joined_session() {
            Ok(_) => !lane.is_finished(),
            Err(_) => return,
        };
        if handed_off {
            // Defense in depth beside the exit hold: settle a stranded
            // staged disposal before releasing the lane shell (the
            // machine publishes only past a drained disposal, so this
            // is a no-op on every genuine path).
            self.coordinator
                .settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
            self.coordinator.note_joint_decoder_malformed(decoder);
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            disclose_semantic_stop(&counts, &mut *self.coordinator, &mut warn);
            self.semantic = None;
        }
    }

    /// Reap a legacy winding lane once: Pending holds; a joined
    /// detach consumes through the synchronous boundary; a failed
    /// detach reports once and holds the owner for exit. True means
    /// the lane handed off and the shared tail may retire.
    fn poll_legacy_winding(&mut self) -> bool {
        enum Outcome {
            Pending,
            Joined,
            Failed(String),
        }
        let outcome = {
            let retiring = self.retiring.as_mut().expect("a winding lane retires");
            let winding = retiring.winding.as_mut().expect("a winding lane retires");
            let Some(lane) = winding.lane.as_mut() else {
                return false;
            };
            match lane.poll_wound_down(
                &mut *self.coordinator,
                &mut *crate::sink::bounded_stderr_writer(),
            ) {
                Ok(false) => Outcome::Pending,
                Ok(true) => Outcome::Joined,
                Err(error) => {
                    // The gap carries the detach error text; the
                    // mapped refusal code is only the fallback when
                    // no detach ran (exit-retained or unfinished).
                    let cause = lane
                        .take_wound_down_error_text()
                        .unwrap_or_else(|| format!("{error:#}"));
                    Outcome::Failed(cause)
                }
            }
        };
        match outcome {
            Outcome::Pending => false,
            Outcome::Joined => {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .lane
                    .take()
                    .expect("winding lane");
                match lane.into_wound_down_session(&|| true, &mut std::io::sink()) {
                    Ok(session) => {
                        if let Some(session) = session {
                            let domain = retiring.domain;
                            if let Some(source) = self.completion_source.as_mut() {
                                source.note_wound_down(domain, session);
                            }
                        }
                        retiring.winding = None;
                        true
                    }
                    Err(error) => {
                        // The boundary already retained the failed
                        // owner for exit; the legacy downstream
                        // retires the namespace.
                        self.coordinator.note_scope_gap(
                            "selected lane native cleanup failed".to_string(),
                            format!("{error:#}"),
                        );
                        retiring.winding = None;
                        true
                    }
                }
            }
            Outcome::Failed(cause) => {
                self.coordinator
                    .note_scope_gap("selected lane native cleanup failed".to_string(), cause);
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .lane
                    .take()
                    .expect("winding lane");
                ExitRetention::hold(lane);
                retiring.winding = None;
                true
            }
        }
    }

    /// Step A's Joint promotion finish once (§8.6): NotBegun drains
    /// the pending commit, Polling polls the finish, Published polls
    /// only the wound-down. A joined detach hands its session to the
    /// minter and retires through the seal-drained gate; only an Ok
    /// retire clears the promotion flag and releases B. True retires.
    fn poll_joint_winding(&mut self) -> bool {
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        // No NotBegun arm: the wind-down always begins or transfers
        // (§8.3), so a production winding is never NotBegun here; a
        // directly posed one stays through the begun step below. Item
        // 7's commit polls run on the retained final lane.
        let joined = self
            .retiring
            .as_ref()
            .expect("a winding lane retires")
            .winding
            .as_ref()
            .expect("a winding lane retires")
            .joined;
        if !joined {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            // A retiring lane never serves: its hold summary goes to
            // a scratch, never the seated snapshot.
            let mut scratch_summary = None;
            let outcome = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let winding = retiring.winding.as_mut().expect("a winding lane retires");
                Self::step_begun_joint_finish_with_warn(
                    &mut winding.lane,
                    &mut winding.finish,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut warn,
                    Some(&mut winding.stop_disclosed),
                    &mut scratch_summary,
                )
            };
            if !matches!(outcome, JointStepOutcome::WoundDown) {
                return false;
            }
            // Read the lifetime counts before the take hands the live
            // Session away: after it the lane reads zeros.
            let counts = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_ref()
                    .expect("winding")
                    .lane
                    .as_ref()
                    .expect("winding lane");
                SemanticStopCounts::read(lane, &mut *self.coordinator)
            };
            // Read the retained-decoder total with the stop counts,
            // before the take hands the live session away. Stored
            // only on a successful transfer, beside the stop
            // disclosure, so the tails keep proving the total after
            // the domain retires.
            let decoder = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_ref()
                    .expect("winding")
                    .lane
                    .as_ref()
                    .expect("winding lane");
                lane.joint_decoder_malformed()
            };
            let session = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .lane
                    .as_mut()
                    .expect("winding lane");
                match lane.take_joined_session() {
                    Ok(session) => session,
                    Err(_) => return false,
                }
            };
            // The take carried the session away exactly when the lane
            // no longer reads finished: production took its live
            // Session, substituted lanes cleared their seams. A
            // not-ready take (framed, or a re-polled pending detach)
            // keeps the lane finishable, so the next tick reaps
            // again; only a handoff arms the joined tail — and
            // discloses the lane's stop counts once, unless a stop
            // path already disclosed them.
            {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let winding = retiring.winding.as_mut().expect("winding");
                if winding
                    .lane
                    .as_ref()
                    .is_some_and(|lane| !lane.is_finished())
                {
                    winding.joined = true;
                    self.coordinator.note_joint_decoder_malformed(decoder);
                    // The join reads the shared once-gate but never arms
                    // it: a later stop still owes its held-for-exit gap.
                    let mut warn = WarnSink {
                        display: &mut self.display,
                    };
                    disclose_stop_counts_once(winding, &counts, &mut *self.coordinator, &mut warn);
                }
            }
            if let Some(session) = session {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let domain = retiring.domain;
                if let Some(source) = self.completion_source.as_mut() {
                    source.note_wound_down(domain, session);
                }
            }
        }
        let (completion, fresh) = {
            let retiring = self.retiring.as_mut().expect("a winding lane retires");
            match retiring.completion.take() {
                Some(retained) => (retained, false),
                None => {
                    let domain = retiring.domain;
                    match self
                        .completion_source
                        .as_mut()
                        .and_then(|source| source.poll_completion(domain))
                    {
                        Some(completion) => (completion, true),
                        None => return false,
                    }
                }
            }
        };
        let retiring = self.retiring.as_mut().expect("a winding lane retires");
        let lane = retiring
            .winding
            .as_ref()
            .expect("winding")
            .lane
            .as_ref()
            .expect("winding lane");
        match self
            .coordinator
            .retire_joint_domain_with_lane(lane, completion)
        {
            Ok(()) => {
                self.coordinator.set_promotion_finish(false);
                self.retiring = None;
                true
            }
            Err((completion, refusal)) => {
                // Only a completion for another domain is foreign:
                // A's own late completion with no live finalizer
                // state stays silent. The gap words the foreign
                // domain relationally: NativeDomainId is
                // equality-only (no Display; numeric access is
                // journal-only), so no id is printed.
                let foreign = self
                    .retiring
                    .as_ref()
                    .is_some_and(|retiring| retiring.domain != completion.domain());
                let not_live = matches!(
                    refusal,
                    crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal::NotLiveDomain
                );
                if fresh && foreign && not_live {
                    self.coordinator.note_scope_gap(
                        "selected promotion completion failed".to_string(),
                        "foreign completion for a domain with no live finalizer state".to_string(),
                    );
                }
                // An own-domain completion that finds no live
                // finalizer clears like the lane-less tail: drained
                // with nothing to retire is done, and no path can
                // make the domain's finalizer live again, so
                // holding would block the successor silently.
                if !foreign && not_live {
                    self.coordinator.set_promotion_finish(false);
                    self.retiring = None;
                    return true;
                }
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                retiring.completion = Some(completion);
                false
            }
        }
    }

    /// One running-pass Joint commit poll (§9 item 3): begin once
    /// per publication (only the first call carries the applied
    /// engine change), then poll until it publishes. A lane with no
    /// machine to begin on commits the legacy way, like D5's Err
    /// path (production Joint lanes always carry their machine
    /// here; only substituted lanes arrive machineless, and the
    /// retained pump needs their progress-or-pend, never an error it
    /// would resolve and re-raise forever). An outstanding demand
    /// without the flag repairs the flag and resumes polling. A
    /// refused begin (DispositionRequired) or a refused poll is a
    /// semantic-lane stop, never a whole-capture failure: the lane is
    /// held for exit, disclosed once, and the pass commits past it
    /// and publishes, so later passes continue on the legacy path.
    /// The classic sync commit, forwarding the loop's acquisition
    /// handle to the coordinator entry for this call only.
    fn commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<()> {
        #[cfg(test)]
        {
            self.commit_calls += 1;
            record_commit_acquisition_for_test(&acquisition);
            if let Some(text) = take_classic_commit_fault_for_test() {
                return Err(anyhow::anyhow!(text));
            }
        }
        let receipt = self.coordinator.commit_batch_with_acquisition(
            engine_changed,
            self.semantic.as_mut(),
            acquisition,
        );
        receipt.map(|_| {
            // The staged quantum published: the next tick may stage again.
            self.semantic_staged = false;
            if let Some(lane) = self.semantic.as_mut() {
                lane.note_semantic_published();
            }
        })
    }

    fn poll_joint_commit_path(
        &mut self,
        engine_changed: bool,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        use crate::inventory_semantics::JointCommitRefusal;
        if !self.joint_commit_pending {
            let begin = {
                let lane = self.semantic.as_mut().expect("a joint lane is seated");
                lane.begin_joint_commit(engine_changed)
            };
            match begin {
                Ok(()) => self.joint_commit_pending = true,
                Err(JointCommitRefusal::NotInitialized) => {
                    return self
                        .commit_with_acquisition(
                            engine_changed,
                            reborrow_acquisition(&mut acquisition),
                        )
                        .map(|()| PassCommitProgress::Published);
                }
                Err(JointCommitRefusal::OutstandingRequest) => {
                    self.joint_commit_pending = true;
                }
                Err(JointCommitRefusal::DispositionRequired) => {
                    let reason = self
                        .semantic
                        .as_ref()
                        .and_then(|lane| lane.joint_disposition_reason())
                        .or(self.joint_tick_refusal)
                        .map(|refusal| refusal.to_string())
                        .unwrap_or_else(|| "DispositionRequired".to_string());
                    return self.hold_joint_commit_lane_and_publish(
                        engine_changed,
                        &reason,
                        reborrow_acquisition(&mut acquisition),
                    );
                }
            }
        }
        #[cfg(test)]
        {
            self.joint_commit_polls += 1;
        }
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
        let lane = semantic.as_mut().expect("a joint lane is seated");
        let progress = lane.poll_joint_commit_with_acquisition(
            coordinator,
            &mut budget,
            reborrow_acquisition(&mut acquisition),
        );
        match progress {
            Ok(JointCommitProgress::Published(_)) => {
                self.joint_commit_pending = false;
                Ok(PassCommitProgress::Published)
            }
            Ok(JointCommitProgress::Pending) => Ok(PassCommitProgress::Pending),
            Err(reason) => self.hold_joint_commit_lane_and_publish(
                engine_changed,
                &reason.to_string(),
                reborrow_acquisition(&mut acquisition),
            ),
        }
    }

    /// Verbose-only audit-refusal disclosure for a latched Joint
    /// lane: when the audit step itself refused, name its internal
    /// preflight code (`Resource`, `H3Undisposed`, ...) so a soak can
    /// tell a full pool from an undisposed slot, plus which subject
    /// check disagreed with a mark for the subject check. Stderr only
    /// (never a gap or report field) and only under verbose text or
    /// capture diagnostics; silent when the refusal came from the
    /// native construction instead of the audit.
    fn disclose_joint_audit_refusal(
        warn: &mut WarnSink<'_>,
        code: Option<&str>,
        phase: Option<&str>,
        detail: Option<&str>,
    ) {
        let (Some(code), Some(phase)) = (code, phase) else {
            return;
        };
        if crate::run::capture_diagnostics_on() {
            warn.emit(&crate::inventory_semantics::joint_audit_refusal_line(
                code, phase, detail,
            ));
        }
    }

    /// The stop gap's suffix for a held Joint lane, shared by the
    /// Poll path and the terminal not-begun step: the latched phase,
    /// past re-arms, and why the last re-arm was refused. The limit
    /// sentence prints only when the spent bound refused this very
    /// re-arm: a stop at a phase that never re-arms names its own
    /// cause instead, even past earlier re-arms.
    fn joint_lane_stop_suffix(
        latched_at: Option<&str>,
        rearms: u32,
        refusal: Option<crate::inventory_semantics::RunningRearmRefusal>,
    ) -> String {
        fn interruptions(count: u32) -> String {
            if count == 1 {
                "1 interruption".to_string()
            } else {
                format!("{count} interruptions")
            }
        }
        let mut suffix = String::new();
        if let Some(phase) = latched_at {
            suffix.push_str(&format!(" at {phase}"));
        }
        match refusal {
            Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent) => {
                let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
                suffix.push_str(&format!(
                    "; the lane stops: it already continued past {} in the last 2 minutes (the limit is {} per 2 minutes)",
                    interruptions(limit),
                    interruptions(limit),
                ));
                if rearms > limit {
                    suffix.push_str(&format!("; {rearms} in this run"));
                }
            }
            Some(reason) => {
                if rearms != 0 {
                    suffix.push_str(&format!(
                        "; after continuing past {},",
                        interruptions(rearms)
                    ));
                } else {
                    suffix.push(';');
                }
                suffix.push_str(&format!(
                    " the lane could not continue: {}",
                    reason.describe()
                ));
            }
            None => {
                if rearms != 0 {
                    suffix.push_str(&format!(
                        "; the lane had already continued past {}",
                        interruptions(rearms)
                    ));
                }
            }
        }
        suffix
    }

    /// Convert a semantic-lane Joint commit refusal into a held lane
    /// plus a published pass: hold the lane for exit (its stop counts
    /// disclose once), serve its post-commit summary past the handoff
    /// (marked Partial: the lane stopped with declared loss for the
    /// rest of the run), clear the pending commit, name the stop in
    /// its own gap, and commit the pass's native evidence past the
    /// held lane. Later passes continue on the legacy path. The
    /// hold's first error is dropped on purpose: the gap carries the
    /// disclosure, and `joint_first_error` stays for the finish path,
    /// so a continued run never surfaces this stale refusal as a
    /// later retained error. A broad commit failure still fails the
    /// call; a wedged-publication failure (the machine latched after
    /// physically preparing) names the semantic cause instead of the
    /// internal message.
    fn hold_joint_commit_lane_and_publish(
        &mut self,
        engine_changed: bool,
        reason: &str,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        // Partial, never stop: a transient running refusal whose
        // quantum the abandon disposes in full re-arms the lane (that
        // quantum's loss is named), and the commit continues on it. A
        // bound demand counts the abandon as its publication (an
        // applied abandon published its work; an unapplied one kept
        // its staged facts for the next pass); an unbound or not yet
        // begun demand polls the re-armed machine.
        // Bounded by the machine's re-arm rate window; every other
        // latch holds the lane below as before.
        let coordinator = &mut *self.coordinator;
        // The verbose-only audit code, read before the re-arm attempt:
        // a success clears the latch it names.
        let (audit_code, audit_phase, audit_detail) = match self.semantic.as_ref() {
            Some(lane) => (
                lane.joint_audit_refusal(),
                lane.joint_latched_phase(),
                lane.joint_audit_refusal_detail(),
            ),
            None => (None, None, None),
        };
        let rearmed = self
            .semantic
            .as_mut()
            .and_then(|lane| lane.rearm_joint_after_running_refusal(coordinator, reason));
        if let Some(published) = rearmed {
            if self
                .semantic
                .as_ref()
                .is_some_and(|lane| lane.joint_running_rearms() == 1)
            {
                self.warn(&format!(
                    "p11scope: abandoned one unfinished live publication ({reason}); the semantic lane continues, coverage is partial"
                ));
            }
            {
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                Self::disclose_joint_audit_refusal(
                    &mut warn,
                    audit_code,
                    audit_phase,
                    audit_detail,
                );
            }
            if published {
                self.joint_commit_pending = false;
                return Ok(PassCommitProgress::Published);
            }
            return self
                .poll_joint_commit_path(engine_changed, reborrow_acquisition(&mut acquisition));
        }
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        Self::disclose_joint_audit_refusal(&mut warn, audit_code, audit_phase, audit_detail);
        let lane = self.semantic.take().expect("a joint lane is seated");
        let rearms = lane.joint_running_rearms();
        let latched_at = lane.joint_latched_phase();
        let refusal = lane.joint_rearm_refusal();
        let (_, summary) = Self::hold_joint_lane_for_exit(
            lane,
            &mut *self.coordinator,
            "joint commit disposition required",
            "joint finish abandoned for lane stop",
            &mut warn,
            None,
        );
        self.seated_summary = Some(summary);
        if let Some(summary) = self.seated_summary.as_mut() {
            summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
        }
        self.joint_commit_pending = false;
        // Name the earlier re-arms and the refused re-arm's cause
        // when the lane stops past them (the re-arm bound, or a
        // later refusal no re-arm admits).
        let rearmed = Self::joint_lane_stop_suffix(latched_at, rearms, refusal);
        self.coordinator.note_scope_gap(
            "semantic lane stopped".to_string(),
            format!(
                "{reason}{rearmed}; broad inventory continues; semantic probes stay attached until exit"
            ),
        );
        match self.commit_with_acquisition(engine_changed, acquisition) {
            Ok(()) => Ok(PassCommitProgress::Published),
            Err(error)
                if Self::commit_hit_unfinished_joint_publication(&error, &*self.coordinator) =>
            {
                // The machine latched after physically preparing the
                // commit: the coordinator still holds the unfinished
                // Joint publication, so this plain commit (and every
                // later one) refuses. Name the semantic cause on
                // stderr and in the error — never the internal
                // resume-original-frame message. A full
                // hold-and-publish past this wedge needs a coordinator
                // abandon API (no inventory-side call clears the
                // prepared publication); until then the run fails
                // honestly with its cause named.
                self.warn(&format!(
                    "p11scope: the semantic lane stopped ({reason}) but its unfinished joint publication still blocks the broad commit; the run cannot continue past it",
                ));
                Err(anyhow::anyhow!(
                    "semantic lane stopped ({reason}); the unfinished joint publication still blocks the broad commit and this run cannot continue past it"
                ))
            }
            Err(error) => Err(error),
        }
    }

    /// Whether a conversion-commit failure is the wedged-publication
    /// shape: the coordinator still holds an unfinished Joint
    /// publication, or the failure names it (fault-injected tests
    /// pose the message without preparing a real publication).
    fn commit_hit_unfinished_joint_publication(
        error: &anyhow::Error,
        coordinator: &InventoryCoordinator<OsProcessSource>,
    ) -> bool {
        coordinator.publication_pending()
            || format!("{error:#}").contains("unfinished Joint publication")
    }

    /// One NotBegun promotion step (item 7): poll the pending commit.
    /// Running passes begin through poll_commit; Published begins the
    /// finish while Pending stays (T16b refines Pending with its
    /// publication query); a retryable refusal stays, anything else
    /// notes the failure and takes the finite stop. Never retires directly.
    /// One NotBegun §8.3 step over an explicit lane slot (§6.1,
    /// §6.3): poll the pending commit — stay while it pends, begin
    /// once it publishes. A non-retryable refusal on a running
    /// commit converts like the Poll path (hold, named stop gap, no
    /// run error); only a finished lane's refusal fails the finish
    /// through I2. The conversion holds without re-arm by intent:
    /// this cursor only ever sees the final drain, and running
    /// recovery belongs to the Poll path; its stop gap still names
    /// the shared phase and re-arm suffix. The winding and
    /// final-lane retained steps share it; callers count polls and
    /// begins.
    fn step_not_begun_joint_finish(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
        commit_retries: &mut u16,
        warn: &mut WarnSink<'_>,
        seated_summary: &mut Option<crate::inventory_semantics::SemanticCaptureSummary>,
    ) -> NotBegunStep {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        enum Outcome {
            Begin,
            Stayed,
            Fail(crate::inventory_semantics::SemanticRefusal),
        }
        let outcome = match lane.as_mut() {
            None => return NotBegunStep::Idle,
            Some(lane) => match lane.poll_joint_commit(coordinator, &mut budget) {
                Ok(JointCommitProgress::Published(_)) => Outcome::Begin,
                Ok(JointCommitProgress::Pending) => Outcome::Stayed,
                Err(reason) if note_commit_refusal_once(commit_retries, reason) => Outcome::Stayed,
                Err(reason) => Outcome::Fail(reason),
            },
        };
        match outcome {
            Outcome::Stayed => NotBegunStep::Stepped,
            Outcome::Begin => {
                let begun = match lane.as_mut() {
                    Some(lane) => Self::begin_lane_finish(lane, coordinator),
                    None => return NotBegunStep::Idle,
                };
                match begun {
                    JointFinishDriver::Abandoned => {
                        let live = lane.take().expect("a begun lane holds");
                        let (error, summary) = Self::hold_joint_lane_for_exit(
                            live,
                            coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            warn,
                            None,
                        );
                        *seated_summary = Some(summary);
                        Self::keep_first_joint_error(first_error, coordinator, error);
                        *finish = JointFinishDriver::Abandoned;
                    }
                    begun => {
                        *finish = begun;
                    }
                }
                NotBegunStep::Began
            }
            Outcome::Fail(reason) => {
                let finished = match lane.as_mut() {
                    Some(inner) => inner.is_finished(),
                    None => return NotBegunStep::Idle,
                };
                // A finished lane's refusal latches a finish failure
                // and keeps the finite-stop verdict. A running-commit
                // refusal converts exactly like the Poll path (F2,
                // ruling E1): hold, name the stop, publish past it —
                // no latched finish failure, no run error. The gap
                // carries the disclosure, so whichever cursor sees
                // the refusal first, the run ends the same way.
                if finished {
                    if let Some(inner) = lane.as_mut() {
                        inner.note_joint_finish_failure(reason);
                    }
                    let live = lane.take().expect("a failed lane holds");
                    let (error, summary) = Self::hold_joint_lane_for_exit(
                        live,
                        coordinator,
                        "joint finish disposition required",
                        "joint finish abandoned for exit",
                        warn,
                        None,
                    );
                    *seated_summary = Some(summary);
                    // The held gap reuses the hold's own reason, so it
                    // cannot disagree with the first error: the hold
                    // already resolved graph refusal, machine latch,
                    // then fallback.
                    let held = error.error.clone();
                    Self::keep_first_joint_error(first_error, coordinator, error);
                    coordinator.note_scope_gap("joint finish held for exit".to_string(), held);
                } else {
                    // The terminal cursor holds without re-arm: running
                    // recovery belongs to the Poll path, and this step
                    // only ever sees the final drain. It names the same
                    // stop suffix, so the phase, any earlier re-arms
                    // and any recorded refusal stay diagnosable here
                    // too.
                    let inner = lane.as_ref().expect("a failed lane holds");
                    let suffix = Self::joint_lane_stop_suffix(
                        inner.joint_latched_phase(),
                        inner.joint_running_rearms(),
                        inner.joint_rearm_refusal(),
                    );
                    Self::disclose_joint_audit_refusal(
                        &mut *warn,
                        inner.joint_audit_refusal(),
                        inner.joint_latched_phase(),
                        inner.joint_audit_refusal_detail(),
                    );
                    let live = lane.take().expect("a failed lane holds");
                    let (_, summary) = Self::hold_joint_lane_for_exit(
                        live,
                        coordinator,
                        "joint commit disposition required",
                        "joint finish abandoned for lane stop",
                        warn,
                        None,
                    );
                    // The lane stopped with declared loss: the served
                    // post-commit summary reads Partial, like the Poll
                    // path.
                    *seated_summary = Some(summary);
                    if let Some(summary) = seated_summary.as_mut() {
                        summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
                    }
                    coordinator.note_scope_gap(
                        "semantic lane stopped".to_string(),
                        format!(
                            "{reason}{suffix}; broad inventory continues; semantic probes stay attached until exit",
                        ),
                    );
                }
                *finish = JointFinishDriver::Abandoned;
                NotBegunStep::Stepped
            }
        }
    }

    /// One retained §8.3 step for the final Joint lane (§6.1, §6.3),
    /// shared by the suspended tick and Publication disposal:
    /// NotBegun polls a pending commit or begins; a begun finish
    /// steps; an abandoned finish rests.
    fn step_retained_joint_finish(&mut self) {
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            return;
        }
        if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
            if self.joint_commit_pending {
                // Snapshot before the step: a converting refusal
                // holds the lane, and the final report serves the
                // snapshot past the handoff, like the Poll path.
                self.snapshot_seated_summary();
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                let stepped = Self::step_not_begun_joint_finish(
                    &mut self.semantic,
                    &mut self.joint_finish,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut self.joint_commit_retries,
                    &mut warn,
                    &mut self.seated_summary,
                );
                match stepped {
                    NotBegunStep::Began => {
                        self.joint_commit_pending = false;
                        #[cfg(test)]
                        {
                            self.joint_commit_polls += 1;
                            self.joint_begin_calls += 1;
                        }
                    }
                    NotBegunStep::Stepped => {
                        // A converting refusal held the lane: the
                        // commit pends nothing further, like F2.
                        if self.semantic.is_none() {
                            self.joint_commit_pending = false;
                        }
                        #[cfg(test)]
                        {
                            self.joint_commit_polls += 1;
                        }
                    }
                    NotBegunStep::Idle => {}
                }
            } else {
                self.begin_final_joint_finish();
            }
            return;
        }
        if matches!(self.joint_finish, JointFinishDriver::Abandoned) {
            return;
        }
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        self.snapshot_seated_summary();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        let outcome = Self::step_begun_joint_finish_with_warn(
            &mut self.semantic,
            &mut self.joint_finish,
            &mut *self.coordinator,
            &mut self.joint_first_error,
            &mut warn,
            None,
            &mut self.seated_summary,
        );
        if matches!(outcome, JointStepOutcome::WoundDown) {
            self.complete_final_joint_lane();
        }
    }

    /// Wind down the promotion-installed lane after an operator
    /// cancel: request stop and run the terminal sequence (whose
    /// drain is time-budgeted, never indefinite), then — once the
    /// Finish genuinely publishes with no pending semantic work left
    /// — release the lane, finish native cleanup under a bounded
    /// cancel budget with diagnostics bypassed past stderr, record
    /// the domain for completion-polled retire, and confirm the
    /// genuine end. Until publication
    /// completes the validating lane and its staged evidence stay:
    /// removing them would orphan pending work that no later
    /// publication could discharge. Joint lanes skip that gate and
    /// begin their Finish at once (the retire gate holds pending
    /// work instead). Manifest lanes are not promotion-managed and
    /// never wind down here.
    fn wind_down_installed_promotion(&mut self, end: crate::inventory_promotion::PromotionEnd) {
        use crate::inventory_promotion::{PromotionOutcome, PromotionStatusUpdate};
        let Some(installed) = self.installed_promotion else {
            return;
        };
        if let Some(lane) = self.semantic.as_mut() {
            lane.request_semantic_stop();
        }
        // Joint lanes skip the blocking terminal sequence: the finish
        // driver owns them from here (§8.3).
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            self.run_semantic_terminal_sequence();
        }
        // A staged batch that has not published yet retries through
        // the kept lane at the staleness cadence, like the tick's
        // staged commit: never gap-spamming, never dropping.
        if self.semantic_staged && self.semantic.is_some() {
            let stale = self
                .semantic
                .as_ref()
                .and_then(|lane| lane.staged_semantic_age())
                .is_some_and(|age| age >= STAGED_SEMANTIC_MAX_AGE);
            if stale && let Err(error) = self.commit(false) {
                self.coordinator.note_scope_gap(
                    "semantic terminal commit failed".into(),
                    format!("{error:#}"),
                );
                if let Some(lane) = self.semantic.as_mut() {
                    lane.note_semantic_staged();
                }
            }
        }
        let domain = self.semantic.as_ref().map(|lane| lane.domain());
        let joint = self.semantic.as_ref().is_some_and(Self::is_joint_lane);
        // Joint lanes skip the legacy staged-work gate and begin the
        // Finish at once: staged evidence cannot drain through a
        // gated lane, so holding here would wedge the wind-down
        // behind B forever. Pending work is handled by the retire
        // gate instead.
        let published = joint
            || (!self.semantic_staged
                && domain
                    .is_none_or(|domain| !self.coordinator.joint_domain_has_pending_work(domain)));
        if !published {
            // Terminal publication is incomplete: keep the validating
            // lane and its staged evidence; the next tick retries.
            // Nothing is confirmed and nothing retires yet.
            return;
        }
        self.installed_promotion = None;
        let Some(lane) = self.semantic.take() else {
            let update = PromotionStatusUpdate::new(
                installed.capture,
                installed.request,
                PromotionOutcome::Ended { reason: end },
            );
            if let Some(display) = self.display.as_mut() {
                display.set_promotion_status(update);
            }
            self.coordinator.note_scope_gap(
                "selected promotion ended".into(),
                format!(
                    "{} for c{} m{}",
                    end.label(),
                    installed.pair.caller(),
                    installed.pair.provider()
                ),
            );
            return;
        };
        if joint {
            // A's promotion finish (§8.6): the flag sets before a
            // fresh begin; the whole lane winds down in its retiring
            // domain. An in-flight finish keeps its state and
            // transfers into the winding; the flag stays clear (a
            // transferred finish is not A's promotion finish).
            let mut retiring = RetiringDomain::winding(lane, true);
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.coordinator.set_promotion_finish(true);
                #[cfg(test)]
                {
                    self.joint_begin_calls += 1;
                }
                let winding = retiring.winding.as_mut().expect("winding");
                let lane = winding.lane.as_mut().expect("winding lane");
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                match Self::begin_lane_finish(lane, &mut *self.coordinator) {
                    JointFinishDriver::Abandoned => {
                        let lane = winding.lane.take().expect("winding lane");
                        // A retiring lane never serves: its post-commit
                        // summary is dropped with the hold.
                        let (error, _) = Self::hold_joint_lane_for_exit(
                            lane,
                            &mut *self.coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            &mut warn,
                            Some(&mut winding.stop_disclosed),
                        );
                        Self::keep_first_joint_error(
                            &mut self.joint_first_error,
                            &mut *self.coordinator,
                            error,
                        );
                        winding.finish = JointFinishDriver::Abandoned;
                    }
                    begun => {
                        winding.finish = begun;
                    }
                }
            } else {
                retiring.winding.as_mut().expect("winding").finish = self.joint_finish;
                self.joint_finish = JointFinishDriver::NotBegun;
            }
            self.retiring = Some(retiring);
        } else {
            // Legacy lanes wind down at the wound-down phase; ticks
            // reap the detach and retire through the shared tail.
            let mut retiring = RetiringDomain::winding(lane, false);
            retiring.winding.as_mut().expect("winding").finish = JointFinishDriver::Published;
            self.retiring = Some(retiring);
        }
        let update = PromotionStatusUpdate::new(
            installed.capture,
            installed.request,
            PromotionOutcome::Ended { reason: end },
        );
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
        self.coordinator.note_scope_gap(
            "selected promotion ended".into(),
            format!(
                "{} for c{} m{}",
                end.label(),
                installed.pair.caller(),
                installed.pair.provider()
            ),
        );
    }

    /// The domain currently retiring, if any: tests assert through
    /// this instead of the retained proof.
    #[cfg(test)]
    fn retiring_domain(&self) -> Option<crate::attach::capture::NativeDomainId> {
        self.retiring.as_ref().map(|retiring| retiring.domain)
    }

    /// Arm the retiring winding's stop-disclosed flag: the winding was
    /// checked above at every caller.
    fn arm_winding_stop_disclosed(retiring: &mut Option<RetiringDomain>) {
        retiring
            .as_mut()
            .expect("winding checked above")
            .winding
            .as_mut()
            .expect("winding checked above")
            .stop_disclosed = true;
    }

    /// Disclose a promotion lane that never joined its wind-down: no
    /// ticks follow the stop, so the lane is held for exit at drop
    /// and this gap — recorded before the final commit — publishes
    /// that. A Joint winding that never disclosed also discloses its
    /// stop counts here, like every other hold; a lane that already
    /// disclosed (joined, held, or a legacy lane disclosed at
    /// wind-down) stays quiet. Once-only per winding: the disclosed
    /// flag keeps every later call — from any stop path — silent. The
    /// flag arms after the counts leg uses the shared once-gate, so
    /// the join tail, the stop path and the exit hold all disclose
    /// through the one gate.
    fn record_unjoined_winding_gap(&mut self) {
        let joint = self.retiring.as_ref().and_then(|retiring| {
            retiring
                .winding
                .as_ref()
                .filter(|winding| winding.lane.is_some())
                .map(|winding| winding.joint)
        });
        let Some(joint) = joint else {
            return;
        };
        if !stop_counts_owed(
            self.retiring
                .as_ref()
                .expect("winding checked above")
                .winding
                .as_ref()
                .expect("winding checked above")
                .stop_disclosed,
        ) {
            return;
        }
        self.coordinator.note_scope_gap(
            "promotion wind-down held for exit".to_string(),
            if joint {
                "stop during a Joint promotion finish; the lane is held for exit".to_string()
            } else {
                "stop during a legacy wind-down; the lane is held for exit".to_string()
            },
        );
        // The drop hold stays silent, so the stop path is an
        // undisclosed winding's only disclosure: readable counts go
        // through the shared helper before the final commit, while
        // unreadable counts name a gap instead of printing invented
        // zeros.
        let undisclosed = self.retiring.as_ref().and_then(|retiring| {
            retiring.winding.as_ref().filter(|winding| {
                winding.joint
                    && winding.lane.is_some()
                    && !winding.joined
                    && !matches!(winding.finish, JointFinishDriver::Abandoned)
            })
        });
        let Some(undisclosed) = undisclosed else {
            Self::arm_winding_stop_disclosed(&mut self.retiring);
            return;
        };
        if !undisclosed.lane.as_ref().is_some_and(|lane| lane.is_live()) {
            self.coordinator.note_scope_gap(
                "winding lane key-operation counts unknown".to_string(),
                "stop held the winding lane with its counts unreadable; \
                 its key-operation counts after the promotion began are unknown"
                    .to_string(),
            );
            Self::arm_winding_stop_disclosed(&mut self.retiring);
            return;
        }
        let counts = {
            let retiring = self
                .retiring
                .as_ref()
                .expect("undisclosed winding checked above");
            let lane = retiring
                .winding
                .as_ref()
                .expect("undisclosed winding checked above")
                .lane
                .as_ref()
                .expect("undisclosed winding checked above");
            SemanticStopCounts::read(lane, &mut *self.coordinator)
        };
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        {
            let winding = self
                .retiring
                .as_mut()
                .expect("undisclosed winding checked above")
                .winding
                .as_mut()
                .expect("undisclosed winding checked above");
            disclose_stop_counts_once(winding, &counts, &mut *self.coordinator, &mut warn);
        }
        Self::arm_winding_stop_disclosed(&mut self.retiring);
    }

    /// Bind the dashboard's promotion control to this run's capture
    /// (DR37 ordinary enable). Headless runs have no display and stay
    /// unbound; a bound display keeps its capture (a second enable
    /// never rebinds it). Returns whether the control is bound to
    /// `capture` afterwards.
    fn enable_run_promotion(&mut self, capture: crate::inventory_promotion::CaptureId) -> bool {
        self.display
            .as_mut()
            .is_some_and(|display| display.promotion_enable(capture))
    }

    /// Install the native completion minter (DR37 A→B). Run setup
    /// calls this once the native lane lands its source; until then
    /// the field stays `None` and retiring domains hold.
    fn set_completion_source(
        &mut self,
        source: Box<dyn crate::inventory_promotion::lifecycle::NativeCompletionSource>,
    ) {
        self.completion_source = Some(source);
    }

    /// Schedule one pre-view baseline acquisition (DR37 ordinary
    /// scheduling): while the display's candidate frame carries a
    /// cursor pair no batch names, acquire a single-target batch for
    /// that pair through the retained capture and stage it for the
    /// next draw, which commits it with that draw's revision. The
    /// service hook runs before the display tick, so a demand raised
    /// for a still-undrawn frame acquires ahead of its qualifying
    /// draw. At most one attempt per frame/caller (failures stay
    /// quiet until a new frame or cursor); scan-only runs (no
    /// capture), cgroup scope (the resolver refuses it) and missing
    /// custody skip without native work. Called from the
    /// capture-service hook, sharing the service tick.
    fn schedule_promotion_baseline(
        &mut self,
        capture: Option<&mut dyn crate::inventory_capture::CaptureLane<crate::process::PidPin>>,
    ) {
        let Some(display) = self.display.as_ref() else {
            return;
        };
        let Some((capture_id, frame, pair)) = display.baseline_demand() else {
            return;
        };
        // Selected preparation supports PID and system parents only;
        // the resolver fails cgroup closed, so no acquisition starts
        // for it.
        if matches!(self.scope, InventoryRunScope::Cgroup) {
            return;
        }
        let Some(lane) = capture else {
            return;
        };
        let caller = crate::discovery::caller_registry::CallerId(pair.caller());
        let Ok((original, incarnation)) = self.coordinator.prepare_selected_caller_custody(caller)
        else {
            return;
        };
        let Ok(window) =
            crate::attach::capture::ReadWindow::new(1, Instant::now() + PROMOTION_BASELINE_WINDOW)
        else {
            return;
        };
        let target = crate::attach::selected_detailed::baseline::BaselineTarget {
            caller,
            incarnation,
            original,
        };
        let registry = self.coordinator.registry();
        let mut reserve = |bytes| registry.reserve_semantic_storage(bytes);
        match lane.query_promotion_baselines(
            capture_id,
            frame,
            std::slice::from_ref(&target),
            window,
            &mut reserve,
        ) {
            Ok(batch) => {
                if let Some(display) = self.display.as_mut() {
                    display.note_baseline_batch(std::sync::Arc::new(batch), pair);
                }
            }
            Err(_) => {
                if let Some(display) = self.display.as_mut() {
                    display.note_baseline_failed(pair);
                }
            }
        }
    }

    /// Resolve one taken request into its preparation bundle plus the
    /// native CAS source (DR37 resolver): the qualified parent scope,
    /// a live run window, the clicked provider's attested subset
    /// minted twice over the same retained sources, the caller's
    /// original custody, and the pre-view baseline the viewed frame
    /// carries. Every missing input fails closed on its own axis;
    /// permission is checked before custody and baseline, so an
    /// uncovered pair reports no manifest permission even when the
    /// caller or view would also refuse.
    fn resolve_preparation_job(
        &mut self,
        request: &crate::inventory_promotion::PromotionRequest,
    ) -> Result<
        (
            crate::inventory_promotion::lifecycle::PreparationBundle,
            Box<dyn crate::inventory_promotion::lifecycle::NativeActivationSource>,
        ),
        crate::inventory_promotion::PromotionRefusal,
    > {
        use crate::inventory_promotion::PromotionRefusal;
        // Selected preparation supports PID and system parents; cgroup
        // migration is unqualified (the native owner refuses it), so
        // resolve fails closed before loading any BPF.
        let parent = match self.scope {
            InventoryRunScope::Pid(pid) => Scope::Pid(pid),
            InventoryRunScope::System => Scope::System,
            InventoryRunScope::Cgroup => return Err(PromotionRefusal::ScopeUnsupported),
        };
        // A dead run takes no new preparation: starting BPF loads for
        // it wastes seconds and can never install.
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(PromotionRefusal::ScopeEnded);
        }
        // One preparation quantum: a single original bounds the rows;
        // the deadline bounds the bootstrap queries plus one joined
        // fallback settle. BPF loads run outside this window, like the
        // manifest lane; run-end cancel still wins via the service.
        let window = crate::attach::capture::ReadWindow::new(
            1,
            Instant::now() + SELECTED_PREPARATION_WINDOW,
        )
        .map_err(|_| PromotionRefusal::ScopeEnded)?;
        // Manifest permission for the clicked provider, minted twice:
        // the attach seal consumes one mint, the other stays the
        // conversion envelope.
        let attach = self
            .coordinator
            .prepare_selected_subset(request.provider())?;
        let convert = self
            .coordinator
            .prepare_selected_subset(request.provider())?;
        let (original, incarnation) = self
            .coordinator
            .prepare_selected_caller_custody(request.caller())?;
        // Pre-view agreement: the request's immutable viewed frame
        // must carry the genuine acquisition batch for this original.
        let baseline = request
            .viewed()
            .baseline()
            .ok_or(PromotionRefusal::StaleView)
            .and_then(|batch| {
                batch
                    .for_request(request, &original, incarnation)
                    .map_err(|_| PromotionRefusal::StaleView)
            })?;
        Ok((
            crate::inventory_promotion::lifecycle::PreparationBundle {
                attach,
                convert,
                baseline,
                original,
                parent,
                backend: self.attach_backend,
                window,
            },
            Box::new(crate::attach::selected_detailed::NativeActivationMinter::new()),
        ))
    }
}

impl Drop for ClassicDriver<'_> {
    /// Teardown retention: a held install handoff reclaims into the
    /// service for genuine disposal, and the service's own drop
    /// retains it for process lifetime. A handoff the service will
    /// not take back (unreachable: install implies outstanding)
    /// retains its lane directly rather than stranding it. A
    /// promotion lane still winding down is held for exit the same
    /// way: no ticks follow the stop, so the detach would otherwise
    /// drop unjoined mid-cleanup; the stop path already recorded its
    /// gap and stop counts before the final commit.
    fn drop(&mut self) {
        if let Some(retiring) = self.retiring.as_mut()
            && let Some(winding) = retiring.winding.as_mut()
            && let Some(lane) = winding.lane.take()
        {
            // Snapshot the winding lane's decoder total before the
            // exit hold takes it out of reach: the tails print after
            // this drop. An already-joined shell skips it: the join
            // stored the total while the drain still read, and the
            // shell now reads unknown.
            if !winding.joined {
                self.coordinator
                    .note_joint_decoder_malformed(lane.joint_decoder_malformed());
            }
            ExitRetention::hold(lane);
        }
        let Some(pending) = self.pending_install.take() else {
            return;
        };
        if let Err(pending) = self.lifecycle.reclaim_install(
            pending,
            Some(crate::inventory_promotion::PromotionEnd::RunStopped),
        ) {
            let (_proof, lane, capacity) = pending.into_parts();
            drop(capacity);
            crate::inventory_promotion::lifecycle::SelectedLifecycleService::retain_lane_for_process_exit(
                lane,
            );
        }
    }
}

fn commit_semantic_finish(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
) -> Result<()> {
    #[cfg(test)]
    if FAIL_TERMINAL_PUBLICATION.with(|fail| fail.replace(false)) {
        anyhow::bail!("injected terminal publication refusal");
    }
    coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .map(|_| ())
}

/// The stderr line a sealed semantic lane starts with: from now on,
/// mechanisms and API results are recorded. Startup only: the seal runs
/// before the display opens, so the classic sink is correct on both
/// paths. A promotion seals its new lane silently (its install and
/// end already disclose through gaps); only the run's first seal
/// readies users and scripts. The key-operations parenthetical follows
/// the sealed lane: a journal lane records them, an ordinary lane
/// records them only with the flag, and a refused request says
/// unavailable (the refusal reason printed just above).
const SEMANTIC_SEAL_LINE: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded only with --key-operations)";
const SEMANTIC_SEAL_LINE_KEY_OPERATIONS: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded)";
const SEMANTIC_SEAL_LINE_KEY_OPERATIONS_REFUSED: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: unavailable)";

/// Note the lane seal once, through the classic stderr sink.
fn note_semantic_lane_sealed(recording_key_operations: bool, key_operations_requested: bool) {
    let line = if recording_key_operations {
        SEMANTIC_SEAL_LINE_KEY_OPERATIONS
    } else if key_operations_requested {
        SEMANTIC_SEAL_LINE_KEY_OPERATIONS_REFUSED
    } else {
        SEMANTIC_SEAL_LINE
    };
    inventory_diagnostic(line);
    #[cfg(test)]
    record_sealed_for_test(line);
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
fn start_semantic_lane(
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

/// Named gap subject: a stop after a refused `--key-sizes` journal
/// start skipped both the sizes-off and the ordinary retries (D2).
const KEY_SIZES_RETRY_SKIPPED_SUBJECT: &str = "key sizes retry skipped";
/// Named gap subject: a stop after a refused journal start skipped
/// the ordinary retry (D2).
const KEY_OPERATIONS_RETRY_SKIPPED_SUBJECT: &str = "key operations retry skipped";

/// The stop cause behind a latched stop, for the skipped-retry
/// wording: the run control's sticky variant when one is handed (a
/// `--duration` deadline reads as its own cause), else the operator
/// signal the coordinator counter saw.
fn stop_cause(
    run_control: Option<&crate::scope::inventory_cgroup::CollectionControl>,
) -> Option<crate::scope::inventory_cgroup::CollectionStop> {
    run_control.and_then(|control| control.check().err())
}

fn stop_cause_word(cause: Option<crate::scope::inventory_cgroup::CollectionStop>) -> &'static str {
    match cause {
        Some(crate::scope::inventory_cgroup::CollectionStop::Deadline) => "run duration ended",
        _ => "stop requested",
    }
}

fn sizes_retry_skipped_reason(
    reason: &str,
    cause: Option<crate::scope::inventory_cgroup::CollectionStop>,
) -> String {
    format!(
        "{}; the key-sizes journal start was refused ({reason}), so neither the sizes-off nor \
         the ordinary retry runs",
        stop_cause_word(cause),
    )
}

fn ordinary_retry_skipped_reason(
    reason: &str,
    cause: Option<crate::scope::inventory_cgroup::CollectionStop>,
) -> String {
    format!(
        "{}; the key-operations journal start was refused ({reason}), so the ordinary retry \
         does not run",
        stop_cause_word(cause),
    )
}

/// The standard "key operations unavailable" disclosure with its
/// stderr line: the summary's cause lookup and the scan-seal terminal
/// hook match on this exact subject. Written both when the startup
/// falls through past a refused journal start and when a stop skips
/// the retries (B1): the stop never drops the disclosure.
fn note_key_operations_unavailable(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    reason: &str,
) {
    coordinator.note_scope_gap(
        "key operations unavailable".into(),
        format!("{reason}; broad inventory continues with S1 mechanisms and API results"),
    );
    inventory_diagnostic(&format!(
        "p11scope: key operations unavailable: {reason}; broad inventory \
         continues with S1 mechanisms and API results"
    ));
}

/// A stop seen right after a refused journal start (or during the
/// sizes-off re-mint): no retry begins. The refused start still
/// discloses its unavailability first — the sizes gap when sizes were
/// requested, then the key-operations gap — and the run names which
/// retries the stop skipped, with the refusal's reason (D2, B1). The
/// cause words the skip: a run deadline reads as one (N4).
fn note_retry_skipped_on_stop(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    key_sizes: bool,
    refusal: &crate::inventory_semantics::SemanticRefusal,
    cause: Option<crate::scope::inventory_cgroup::CollectionStop>,
) {
    let reason = key_operations_refusal_reason(refusal);
    if key_sizes {
        // The sizes start was refused and the sizes-off retry never
        // ran, so there is no second refusal to quote (unlike the
        // double-refused gap below).
        let detail = format!(
            "{reason}; sizes-off retry skipped: {}",
            stop_cause_word(cause)
        );
        coordinator.note_scope_gap("key sizes unavailable".into(), detail.clone());
        inventory_diagnostic(&format!("p11scope: key sizes unavailable: {detail}"));
    }
    note_key_operations_unavailable(coordinator, &reason);
    let (subject, detail) = if key_sizes {
        (
            KEY_SIZES_RETRY_SKIPPED_SUBJECT,
            sizes_retry_skipped_reason(&reason, cause),
        )
    } else {
        (
            KEY_OPERATIONS_RETRY_SKIPPED_SUBJECT,
            ordinary_retry_skipped_reason(&reason, cause),
        )
    };
    coordinator.note_scope_gap(subject.into(), detail);
}

/// Outcome of the sizes-off journal retry: a seated lane, a second
/// refusal (the ordinary retry still follows), or a latched stop.
/// The lane rides boxed: it dwarfs the other variants.
enum RetryWithoutSizes {
    Sealed(Box<crate::inventory_semantics::AttestedSemanticLane>),
    Refused(crate::inventory_semantics::SemanticRefusal),
    Stopped,
}

/// Retry one refused sizes-on journal start without sizes: re-mint
/// (the refused start consumed its subsets) and seal the journal
/// with `key_sizes: false`. A refused re-mint refuses with its first
/// code (the mint already disclosed its subset gaps), so the
/// ordinary retry still follows; a stop latching during the re-mint
/// ends the startup with no new work. The caller checks the stop
/// immediately before this retry.
fn retry_journal_without_sizes(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    scan_subset: bool,
    stopped: &dyn Fn() -> bool,
) -> RetryWithoutSizes {
    let (attach_subset, convert_subset) =
        match seal_mint_start_subsets(coordinator, scan_subset, false) {
            Ok(pair) => pair,
            Err(refusals) => {
                return RetryWithoutSizes::Refused(
                    refusals
                        .into_iter()
                        .next()
                        .unwrap_or(crate::inventory_semantics::SemanticRefusal::Unavailable),
                );
            }
        };
    if stopped() {
        return RetryWithoutSizes::Stopped;
    }
    let spec = crate::attach::journal::JournalSpec { key_sizes: false };
    match seal_start_live(
        attach_subset,
        convert_subset,
        scope,
        backend,
        Some(&spec),
        stopped,
    ) {
        Ok(lane) => RetryWithoutSizes::Sealed(Box::new(lane)),
        Err(refusal) => RetryWithoutSizes::Refused(refusal),
    }
}

/// Mint the attach + conversion subset pair over the same retained
/// accepted sources, disclosing subset refusals when `record_gaps`;
/// `Err` with the failing mint's codes when either mint fails (the
/// retained inputs moved under the startup). The flag-on ordinary
/// retry re-mints through this after the refused journal start
/// consumed its subsets. The sizes arm's re-mint is provisional (it
/// falls through to the authoritative ordinary mint), so it stays
/// quiet: recording there would leave a `without instance semantics`
/// gap beside a lane the ordinary mint seats.
fn seal_mint_start_subsets(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scan_subset: bool,
    record_gaps: bool,
) -> Result<
    (
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
    ),
    Vec<crate::inventory_semantics::SemanticRefusal>,
> {
    let preparation = seal_prepare_subset(coordinator, scan_subset);
    if record_gaps {
        for refusal in &preparation.refusals {
            coordinator.note_scope_gap(
                "semantic subset refused".into(),
                format!("{refusal}; broad inventory continues without instance semantics"),
            );
        }
    }
    let attach_subset = match preparation.subset {
        Some(subset) => subset,
        None => return Err(preparation.refusals),
    };
    // The second mint over the same retained sources stays the lane's
    // conversion envelope; it fails only when the retained inputs
    // moved under the startup.
    let second = seal_prepare_subset(coordinator, scan_subset);
    let convert_subset = match second.subset {
        Some(subset) => subset,
        None => {
            if record_gaps {
                for refusal in &second.refusals {
                    coordinator.note_scope_gap(
                        "semantic subset refused".into(),
                        format!("{refusal}; broad inventory continues without instance semantics"),
                    );
                }
            }
            return Err(second.refusals);
        }
    };
    Ok((attach_subset, convert_subset))
}

/// `--key-operations` was requested but no semantic subset minted:
/// disclose the failing mint's codes with its path's remedy, since
/// the flag asked for rows no subset can serve. The scan path (no
/// manifests) reruns with `--manifest`; the manifest path (manifests
/// supplied) checks them, since a rerun clause would lie. Quiet when
/// the mint refused silently (nothing discovered yet — the scan mint
/// retries per pass by design). The gap repeats per attempt like its
/// subset sibling; the stderr line speaks only on its first appearance.
fn note_key_operations_subset_refused(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    refusals: &[crate::inventory_semantics::SemanticRefusal],
    scan_subset: bool,
) {
    if refusals.is_empty() {
        return;
    }
    let codes = refusals
        .iter()
        .map(|refusal| refusal.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let reason = if scan_subset {
        format!(
            "subset refused ({codes}); provider function tables cannot be verified \
             without operator attestation: rerun with --manifest <manifest.json> \
             for per-key rows; broad inventory continues with S1 mechanisms and API results"
        )
    } else {
        format!(
            "subset refused ({codes}); provider function tables cannot be verified \
             from the supplied --manifest inputs: check the manifest inputs \
             for per-key rows; broad inventory continues with S1 mechanisms and API results"
        )
    };
    let fresh = !coordinator
        .registry()
        .gaps()
        .iter()
        .any(|gap| gap.subject == "key operations unavailable" && gap.reason == reason);
    coordinator.note_scope_gap("key operations unavailable".into(), reason.clone());
    if fresh {
        inventory_diagnostic(&format!("p11scope: key operations unavailable: {reason}"));
    }
}

/// Finite reason for a refused journal start. The build gate's own
/// message is the single source for an omitted-build refusal;
/// otherwise the parsed-bytes verdict decides (see below). Static
/// causes win over the coarse live refusal so a missing pair or a
/// build without the object is never hidden behind it.
fn key_operations_refusal_reason(refusal: &crate::inventory_semantics::SemanticRefusal) -> String {
    if let Err(error) = (crate::attach::journal::JournalSpec { key_sizes: false }).prepare() {
        return format!("{error:#}");
    }
    key_operations_refusal_reason_from(crate::attach::journal_pair_preflight(), refusal)
}

/// Pure verdict behind [`key_operations_refusal_reason`]: a present,
/// flavor-clean pair names the live refusal's own code; every other
/// parsed shape names its static cause. (The omitted build reaches
/// here since F-08 removed the `run` gate; the wrapper above names
/// its build reason first, so this verdict folds it into the live
/// refusal's code only as a backstop.)
fn key_operations_refusal_reason_from(
    preflight: crate::attach::JournalPairPreflight,
    refusal: &crate::inventory_semantics::SemanticRefusal,
) -> String {
    match preflight {
        crate::attach::JournalPairPreflight::Available
        | crate::attach::JournalPairPreflight::UnavailableInBuild => refusal.plain_reason(),
        crate::attach::JournalPairPreflight::PairMissing(missing) => {
            format!("journal-pair-missing: {missing}")
        }
        crate::attach::JournalPairPreflight::LoadError(detail) => {
            format!("journal-pair-load-error: {detail}")
        }
        crate::attach::JournalPairPreflight::WrongDomain(detail) => {
            format!("journal-pair-wrong-domain: {detail}")
        }
    }
}

/// The shell lane a refused live startup keeps for its honest
/// `unavailable` summary; `None` when no subset mints.
fn fallback_shell(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    scan_subset: bool,
) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
    use crate::inventory_semantics::AttestedSemanticLane;
    seal_prepare_subset(coordinator, scan_subset)
        .subset
        .and_then(|subset| AttestedSemanticLane::start(subset, scope, backend).ok())
        .map(|mut shell| {
            shell.mark_startup_failed();
            shell
        })
}

/// One settle peek's evidence.
#[derive(Debug)]
enum ScanSealPeek {
    /// No scan was stashed since the last peek (the pass's scan failed
    /// or never reached the absorb): nothing new to count. The older
    /// stash is never re-counted as a sighting.
    NoNewScan,
    /// This pass's scan mint: its complete-provider set, or `None` when
    /// it minted no subset (the mint failed, or the scan reconciled no
    /// provider and stashed an empty list).
    Scan(Option<std::collections::BTreeMap<ScanSealProvider, String>>),
}

/// The settle peek over the current scan mint. Silent (no gaps): the
/// start path discloses refusals when it runs. Tests script peeks
/// through `seal_startup_test::with_peek`; an empty peek queue drives
/// the production mint, so twins that never peek behave exactly as
/// before.
fn scan_seal_peek_sets(coordinator: &mut InventoryCoordinator<OsProcessSource>) -> ScanSealPeek {
    #[cfg(test)]
    if let Some(scripted) = seal_startup_test::take_peek() {
        return ScanSealPeek::Scan(scripted.map(|ids| {
            ids.into_iter()
                .map(|id| {
                    (
                        ScanSealProvider::Scripted(id),
                        format!("/scripted/{}.so", id.0),
                    )
                })
                .collect()
        }));
    }
    // A run that stashes scans counts each stashed scan once. (Without
    // a stash request the mint reads the retained engine snapshot, never
    // a stash; the driver requests it whenever it arms the seal.)
    if coordinator.scan_mint_requested() && !coordinator.take_scan_mint_fresh() {
        return ScanSealPeek::NoNewScan;
    }
    // A scan that reconciled no provider stashed an empty list, which
    // mints no subset: the settle takes it as a failed peek (every
    // streak restarts), never as the older scan.
    ScanSealPeek::Scan(
        coordinator
            .peek_scan_semantic_subset()
            .subset
            .map(|subset| scan_seal_peek_identities(&subset)),
    )
}

/// One mint's providers under their stable identities, with display
/// paths: the production identity the settle compares across mints.
pub(crate) fn scan_seal_peek_identities(
    subset: &crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
) -> std::collections::BTreeMap<ScanSealProvider, String> {
    stable_peek_identities(subset.required().keys().copied(), |id| {
        let key = subset.pins().content_key(id)?;
        let path = subset
            .pins()
            .summary(id)
            .map_or_else(String::new, |summary| summary.path.to_string());
        Some((ScanSealProvider::Content(key), path))
    })
}

/// The content keys a start admission restricts the scan mint to
/// (`None` = every complete provider).
pub(crate) fn scan_seal_admitted_keys(
    admission: &ScanSealAdmission,
) -> Option<BTreeSet<crate::discovery::identity::PinnedContentKey>> {
    match admission {
        ScanSealAdmission::All => None,
        ScanSealAdmission::Stayed(stayed) => {
            let mut keys = BTreeSet::new();
            for provider in stayed {
                match provider {
                    ScanSealProvider::Content(key) => {
                        keys.insert(key.clone());
                    }
                    // Scripted twins map to a deterministic test key, so
                    // the driver's handoff to the coordinator is observed.
                    #[cfg(test)]
                    ScanSealProvider::Scripted(id) => {
                        keys.insert(crate::discovery::identity::PinnedContentKey::for_test(
                            u64::from(id.0),
                            "scripted",
                        ));
                    }
                }
            }
            Some(keys)
        }
    }
}

/// The settle's provider identities for one mint: each required object's
/// pin and whole-file digest. A mint's `PinnedObjectId`s are positions in
/// that mint's own pin store, so they shift between mints whenever any
/// other object is pinned first (live on lu26, 2026-12-05: three unchanged
/// providers peeked as [2,4,5], [0,5,6], [2,7,8], ... on successive scans);
/// comparing them made an unchanged provider set look different on every
/// scan. An object without a digest has no stable identity and is left
/// out (the custody seal refuses such an object anyway).
fn stable_peek_identities<K: Ord, V>(
    ids: impl Iterator<Item = crate::discovery::identity::PinnedObjectId>,
    key_of: impl Fn(crate::discovery::identity::PinnedObjectId) -> Option<(K, V)>,
) -> std::collections::BTreeMap<K, V> {
    ids.filter_map(key_of).collect()
}

/// The subset-mint boundary of the lane startup: the coordinator's
/// real mint in production; tests queue scripted preparations
/// through `seal_startup_test::with` instead of attesting manifests.
fn seal_prepare_subset(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scan_subset: bool,
) -> crate::discovery::engine::inventory_coordinator::semantics::SubsetPreparation {
    #[cfg(test)]
    if scan_subset {
        seal_startup_test::run_mint_hook(coordinator);
        seal_startup_test::record_prepare_admission(coordinator.scan_mint_admission_for_test());
    }
    #[cfg(test)]
    if let Some(prepared) = seal_startup_test::take_prepared() {
        return prepared;
    }
    if scan_subset {
        coordinator.prepare_scan_semantic_subset()
    } else {
        coordinator.prepare_semantic_subset()
    }
}

/// The seal boundary of the lane startup (BPF): the live lane start
/// in production; tests script the verdict through
/// `seal_startup_test::with` instead of loading BPF. A live run
/// control refuses the start before any capture work begins.
fn seal_start_live(
    attach_subset: crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
    convert_subset: crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    journal: Option<&crate::attach::journal::JournalSpec>,
    stopped: &dyn Fn() -> bool,
) -> Result<
    crate::inventory_semantics::AttestedSemanticLane,
    crate::inventory_semantics::SemanticRefusal,
> {
    // The last-line admission check (F1): immediately before new
    // capture work begins, without consuming a verdict or recording
    // a start. Callers recheck after a refusal, so this variant
    // never surfaces as a gap on its own.
    if stopped() {
        return Err(crate::inventory_semantics::SemanticRefusal::Unavailable);
    }
    #[cfg(test)]
    if let Some(verdict) = seal_startup_test::take_start_verdict() {
        seal_startup_test::record_start_pins(attach_subset.pins().clone());
        seal_startup_test::record_start(scope, journal.map(|spec| spec.key_sizes));
        seal_startup_test::record_start_journal(journal.map(|spec| spec.key_sizes));
        return verdict;
    }
    crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        scope,
        backend,
        journal,
    )
}

#[cfg(test)]
mod seal_startup_test {
    //! Scripted lane startups: queued subset preparations plus one
    //! live-start verdict, consumed in order by the startup above, so
    //! the seal twins drive the real match arms without manifests or
    //! BPF. The `with` guard clears leftovers, so a twin that returns
    //! early cannot leak scripts into the next test on its thread.
    use super::*;
    use std::collections::VecDeque;
    type Preparation =
        crate::discovery::engine::inventory_coordinator::semantics::SubsetPreparation;
    type StartVerdict = Result<
        crate::inventory_semantics::AttestedSemanticLane,
        crate::inventory_semantics::SemanticRefusal,
    >;
    /// A boundary stimulus: runs once when its scripted event is
    /// consumed, before the production caller sees the value.
    type StartupHook = Box<dyn FnOnce()>;
    /// One scripted live-start request: the attach scope plus the
    /// requested journal mode (`None` = ordinary start, `Some(sizes)`
    /// = journal start with the sizes flag as given). Twins drain
    /// these through `take_starts` to prove the retry runs the base
    /// journal (scope alone cannot tell a sizes retry from a base one).
    #[derive(Debug, Clone)]
    pub(super) struct StartRecord {
        pub(super) scope: Scope,
        pub(super) key_sizes: Option<bool>,
    }
    thread_local! {
        static PREPARE: std::cell::RefCell<VecDeque<Preparation>> =
            const { std::cell::RefCell::new(VecDeque::new()) };
        static START: std::cell::RefCell<VecDeque<StartVerdict>> =
            const { std::cell::RefCell::new(VecDeque::new()) };
        static STARTS: std::cell::RefCell<Vec<StartRecord>> =
            const { std::cell::RefCell::new(Vec::new()) };
        // The journal request per scripted start (`None` ordinary,
        // `Some(key_sizes)` journal), in order: the sizes-off retry
        // twin proves the second start re-seals the journal without
        // sizes instead of falling through to ordinary.
        static START_JOURNALS: std::cell::RefCell<Vec<Option<bool>>> =
            const { std::cell::RefCell::new(Vec::new()) };
        // Late-stop probes (F1): one hook per consumed scripted
        // boundary event, in order. A peek hook latches the run
        // control while `take_peek` returns; a start hook latches
        // while `take_start_verdict` returns. Tests queue them
        // after priming earlier events, so each fires exactly at
        // the scripted stimulus. Empty in every other test.
        static PEEK_HOOKS: std::cell::RefCell<VecDeque<StartupHook>> =
            const { std::cell::RefCell::new(VecDeque::new()) };
        static START_HOOKS: std::cell::RefCell<VecDeque<StartupHook>> =
            const { std::cell::RefCell::new(VecDeque::new()) };
        // One hook per consumed scripted preparation, in order: the
        // stop-blind retry twins (D2) latch the operator counter while
        // a mint returns, so the post-mint checks are exercised.
        static PREPARE_HOOKS: std::cell::RefCell<VecDeque<StartupHook>> =
            const { std::cell::RefCell::new(VecDeque::new()) };
    }
    type AdmissionRecord =
        Option<std::collections::BTreeSet<crate::discovery::identity::PinnedContentKey>>;
    thread_local! {
        static PREPARE_ADMISSIONS: std::cell::RefCell<Vec<AdmissionRecord>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    /// Record the coordinator's scan-mint admission each scan-subset
    /// mint reads, in order: the driver's settle-to-mint handoff.
    pub(super) fn record_prepare_admission(admission: AdmissionRecord) {
        PREPARE_ADMISSIONS.with(|recorded| recorded.borrow_mut().push(admission));
    }
    type MintHook = Box<dyn FnOnce(&mut InventoryCoordinator<OsProcessSource>)>;
    thread_local! {
        static MINT_HOOKS: std::cell::RefCell<VecDeque<MintHook>> =
            const { std::cell::RefCell::new(VecDeque::new()) };
    }
    /// Queue one stimulus for the next scan start mint: it runs on the
    /// coordinator just before that mint reads its sources.
    pub(super) fn queue_mint_hook(hook: MintHook) {
        MINT_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
    }
    pub(super) fn run_mint_hook(coordinator: &mut InventoryCoordinator<OsProcessSource>) {
        if let Some(hook) = MINT_HOOKS.with(|queued| queued.borrow_mut().pop_front()) {
            hook(coordinator);
        }
    }
    thread_local! {
        static START_PINS: std::cell::RefCell<Vec<crate::discovery::identity::PinnedObjects>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    /// Record the pins of each scripted start's attach subset.
    pub(super) fn record_start_pins(pins: crate::discovery::identity::PinnedObjects) {
        START_PINS.with(|recorded| recorded.borrow_mut().push(pins));
    }
    /// Drain the recorded start pins, in order.
    pub(super) fn take_start_pins() -> Vec<crate::discovery::identity::PinnedObjects> {
        START_PINS.with(|recorded| recorded.take())
    }
    /// Drain the recorded scan-mint admissions, in order.
    pub(super) fn take_prepare_admissions() -> Vec<AdmissionRecord> {
        PREPARE_ADMISSIONS.with(|recorded| recorded.take())
    }
    pub(super) fn take_prepared() -> Option<Preparation> {
        let prepared = PREPARE.with(|queued| queued.borrow_mut().pop_front());
        if prepared.is_some()
            && let Some(hook) = PREPARE_HOOKS.with(|queued| queued.borrow_mut().pop_front())
        {
            hook();
        }
        prepared
    }
    /// Scripted preparations not yet consumed: a twin proves no mint
    /// ran past a stop by the count left.
    pub(super) fn prepared_left() -> usize {
        PREPARE.with(|queued| queued.borrow().len())
    }
    /// Queue one preparation stimulus: it runs when the next scripted
    /// preparation is consumed.
    pub(super) fn queue_prepare_hook(hook: StartupHook) {
        PREPARE_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
    }
    pub(super) fn take_start_verdict() -> Option<StartVerdict> {
        let verdict = START.with(|queued| queued.borrow_mut().pop_front());
        if verdict.is_some() {
            run_start_hook();
        }
        verdict
    }
    /// Record one scripted start's attach scope and requested
    /// journal mode, in order. Twins drain the records through
    /// `take_starts` to prove the lane started over the run's scope
    /// (a cgroup seal must carry the cgroup's BPF membership gate,
    /// never a widened system scope) in the requested journal mode.
    pub(super) fn record_start(scope: &Scope, key_sizes: Option<bool>) {
        STARTS.with(|recorded| {
            recorded.borrow_mut().push(StartRecord {
                scope: scope.clone(),
                key_sizes,
            })
        });
    }
    pub(super) fn take_starts() -> Vec<StartRecord> {
        STARTS.with(|recorded| recorded.take())
    }
    pub(super) fn take_start_scopes() -> Vec<Scope> {
        take_starts().into_iter().map(|start| start.scope).collect()
    }
    /// Record one scripted start's journal request, in order.
    pub(super) fn record_start_journal(journal: Option<bool>) {
        START_JOURNALS.with(|recorded| recorded.borrow_mut().push(journal));
    }
    /// Drain the recorded journal requests, in order.
    pub(super) fn take_start_journals() -> Vec<Option<bool>> {
        START_JOURNALS.with(|recorded| recorded.take())
    }
    pub(super) fn with<R>(
        prepares: Vec<Preparation>,
        start: Option<StartVerdict>,
        run: impl FnOnce() -> R,
    ) -> R {
        with_start_queue(prepares, start.into_iter().collect(), run)
    }
    /// Queue several live-start verdicts, consumed in order: the
    /// fallback twin scripts the journal refusal and the ordinary
    /// retry behind it. Like `with`, leftovers are cleared.
    pub(super) fn with_start_queue<R>(
        prepares: Vec<Preparation>,
        starts: Vec<StartVerdict>,
        run: impl FnOnce() -> R,
    ) -> R {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                PREPARE.with(|queued| queued.borrow_mut().clear());
                START.with(|queued| queued.borrow_mut().clear());
                STARTS.with(|recorded| recorded.borrow_mut().clear());
                START_JOURNALS.with(|recorded| recorded.borrow_mut().clear());
                PREPARE_ADMISSIONS.with(|recorded| recorded.borrow_mut().clear());
                START_PINS.with(|recorded| recorded.borrow_mut().clear());
                MINT_HOOKS.with(|queued| queued.borrow_mut().clear());
                START_HOOKS.with(|queued| queued.borrow_mut().clear());
                PREPARE_HOOKS.with(|queued| queued.borrow_mut().clear());
            }
        }
        PREPARE.with(|queued| queued.borrow_mut().extend(prepares));
        START.with(|queued| queued.borrow_mut().extend(starts));
        let _restore = Restore;
        run()
    }
    /// One scripted settle peek per deferred-seal attempt:
    /// `Some(set)` = the mint sees `set` complete, `None` = the mint
    /// fails. Separate from the start queue: twins that never peek
    /// leave it empty and drive the production mint unchanged.
    type PeekScript =
        Option<std::collections::BTreeSet<crate::discovery::identity::PinnedObjectId>>;
    thread_local! {
        static PEEK: std::cell::RefCell<VecDeque<PeekScript>> =
            const { std::cell::RefCell::new(VecDeque::new()) };
    }
    pub(super) fn take_peek() -> Option<PeekScript> {
        let peek = PEEK.with(|queued| queued.borrow_mut().pop_front());
        if peek.is_some() {
            run_peek_hook();
        }
        peek
    }
    /// Queue settle peeks plus one start script, consumed in order;
    /// like `with`, leftovers are cleared.
    pub(super) fn with_peek<R>(
        peeks: Vec<PeekScript>,
        prepares: Vec<Preparation>,
        start: Option<StartVerdict>,
        run: impl FnOnce() -> R,
    ) -> R {
        with_peek_queue(peeks, prepares, start.into_iter().collect(), run)
    }
    /// Queue settle peeks plus several live-start verdicts, consumed
    /// in order: the failed-peek twin scripts the fall-through's
    /// journal refusal and ordinary retry behind the final seat. Like
    /// `with`, leftovers are cleared.
    pub(super) fn with_peek_queue<R>(
        peeks: Vec<PeekScript>,
        prepares: Vec<Preparation>,
        starts: Vec<StartVerdict>,
        run: impl FnOnce() -> R,
    ) -> R {
        struct RestorePeek;
        impl Drop for RestorePeek {
            fn drop(&mut self) {
                PEEK.with(|queued| queued.borrow_mut().clear());
                PEEK_HOOKS.with(|queued| queued.borrow_mut().clear());
            }
        }
        PEEK.with(|queued| queued.borrow_mut().extend(peeks));
        let _restore = RestorePeek;
        with_start_queue(prepares, starts, run)
    }
    /// Queue one peek stimulus: it runs when the next scripted
    /// peek is consumed. Queued after priming so it fires exactly
    /// at the intended settle event.
    pub(super) fn queue_peek_hook(hook: StartupHook) {
        PEEK_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
    }
    /// Queue one live-start stimulus: it runs when the next
    /// scripted start verdict is consumed.
    pub(super) fn queue_start_hook(hook: StartupHook) {
        START_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
    }
    fn run_peek_hook() {
        if let Some(hook) = PEEK_HOOKS.with(|queued| queued.borrow_mut().pop_front()) {
            hook();
        }
    }
    fn run_start_hook() {
        if let Some(hook) = START_HOOKS.with(|queued| queued.borrow_mut().pop_front()) {
            hook();
        }
    }
}

/// Test-facing selection control: physical retained provider identity, never
/// the attachment FD pathname. Production uses the bounded rotating selector.
#[cfg(test)]
pub(crate) fn refresh_target_for_candidate(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    caller: CallerId,
) -> Option<(u32, ModuleKey)> {
    for (object, slots) in lane.subset().required() {
        let slot = *slots.first()?;
        if let Some(module) = coordinator.registry().modules().find(|module| {
            lane.subset().proves_provider_module(*object, &module.key)
                && coordinator
                    .registry()
                    .edge(caller, module.id)
                    .is_some_and(|edge| edge.mapping == MappingState::Mapped)
        }) {
            return Some((slot, module.key.clone()));
        }
    }
    None
}

/// Bootstrap through the Detailed owner receipt, independently of the native
/// Inventory identity facade. Cgroup uses this same preparation inside its
/// original final-sample transaction, in commit_batch_inner.
fn bind_semantic_callers(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
) {
    bind_semantic_callers_inner(coordinator, lane, None);
}

fn bind_semantic_callers_inner(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    collected: Option<(
        &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        &crate::attach::SessionDrainProducers,
    )>,
) {
    crate::inventory_semantics::bind_semantic_callers_inner(coordinator, lane, collected)
}

/// Refresh one pass's precomputed candidates and bind every accepted
/// image through the coordinator proof. Each candidate duplicates its
/// live pin fresh, but the stored binding shares the EFFECTIVE custody
/// Arc the refresh reports: after an accepted-refresh/failed-bind pass,
/// H0 retains the first pass's Arc and the retry adopts it, so binding
/// the fresh duplicate would strand the caller behind H0's `ptr_eq`
/// gate. The refresh seam substitutes only H0's I/O in tests; all
/// decisions stay in this shared production loop.
#[cfg(test)]
pub(crate) fn bind_semantic_candidates(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: crate::attach::capture::NativeDomainId,
    identity: &mut dyn NativeIdentity<PidPin>,
    targets: &[(CallerId, u32, u32, ModuleKey)],
    mut refresh: impl FnMut(
        std::sync::Arc<PidPin>,
        u32,
    ) -> Result<
        (Vec<ImageIdentity>, std::sync::Arc<PidPin>),
        crate::inventory_semantics::SemanticRefusal,
    >,
) {
    for (caller, pid, slot, module) in targets {
        let Some(pin) = coordinator
            .adapter()
            .live_pin(*pid)
            .and_then(|(_, pin)| pin.try_clone().ok())
            .map(std::sync::Arc::new)
        else {
            continue;
        };
        // One custody Arc through refresh and binding: H0 retains the
        // effective Arc, so the stored binding must share it (H0's
        // `ptr_eq` gates refuse any re-duplication).
        let (images, effective) = match refresh(pin, *slot) {
            Ok(report) => report,
            Err(_) => continue,
        };
        for image in images {
            // The image hint is a claim only; the bind proof
            // re-verifies everything.
            let _ = coordinator.bind_semantic_caller_with_pin(
                *caller,
                module.clone(),
                domain,
                image,
                identity,
                effective.clone(),
            );
        }
    }
}

/// The retained consumer (§6.4): a finished outcome keeps
/// today's reads; a retained run drains beside its driver, and a
/// malformed mixture holds its owners and reports.
impl ClassicDriver<'_> {
    fn consume_outcome(
        &mut self,
        outcome: ClassicOutcome<FacadeLane>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        match outcome.into_completion() {
            Ok(ClassicCompletion::Finalized {
                stopped,
                error,
                zero_pass,
            }) => {
                self.complete_published_joint_lane();
                (stopped, self.fold_retained_joint_error(error), zero_pass)
            }
            Ok(ClassicCompletion::Retained { run, error }) => {
                self.consume_retained_run(run, error, clock, publish)
            }
            Err(mixed) => {
                // Defensive: neither loop mixes retained owners with
                // stopped evidence. Hold the run for exit and report.
                if let Some(run) = mixed.retained {
                    ExitRetention::hold(run);
                }
                let error = mixed.error.or_else(|| {
                    Some(anyhow::anyhow!(
                        "retained completion mixed stopped and unfinished owners"
                    ))
                });
                (mixed.stopped, error, mixed.zero_pass)
            }
        }
    }

    /// Fold the Joint first error into a retained outcome or an abandoned
    /// terminal Finish. An earlier outcome error stays first. Ordinary
    /// completion must not revive a prior promotion-winding refusal.
    /// Overload degradation: a joint `Unavailable` finish whose first
    /// kept hold carries a typed overload cause (a staging or admission
    /// refusal, a re-arm-admittable audit-step latch, or either
    /// no-progress watchdog trip, recorded on the coordinator by the
    /// hold) and has S1 data degrades to its already-staged counted gaps
    /// with rc 0. Calls happened, so the report shows data; the gaps name
    /// the loss. Any other `Unavailable` (an internal invariant refusal),
    /// every other failure, and an overload with no observed S1 edge
    /// still end the run.
    fn fold_retained_joint_error(&mut self, error: Option<anyhow::Error>) -> Option<anyhow::Error> {
        if self.suspended
            || (self.stop_requested && matches!(self.joint_finish, JointFinishDriver::Abandoned))
        {
            let first = self.joint_first_error.take();
            error.or_else(|| {
                let first = first?;
                if first == crate::inventory_semantics::SemanticRefusal::Unavailable.code()
                    && self.coordinator.joint_first_overload()
                    && self.coordinator.registry().counter_census().0 > 0
                {
                    return None;
                }
                Some(anyhow::anyhow!(first))
            })
        } else {
            error
        }
    }

    /// Release a Published Joint lane at the terminal consume: no
    /// further hook will reap it. Steps the wound-down on the 10 ms
    /// cadence while the detach still runs; a quick join completes
    /// with no hold. The wait mirrors the legacy owned-detach wait:
    /// it runs until the detach completes, interruptible only by the
    /// second operator signal (each waiting step escalates like the
    /// lane stop). The run deadline ends the capture window, not the
    /// stop, so a normal timed stop gains no hold past it. Polling
    /// and unbegun lanes stay seated for their hooks.
    fn complete_published_joint_lane(&mut self) {
        while matches!(self.joint_finish, JointFinishDriver::Published) && self.semantic.is_some() {
            let started = Instant::now();
            self.step_retained_joint_finish();
            if matches!(self.joint_finish, JointFinishDriver::Published) && self.semantic.is_some()
            {
                if self.second_signal.is_some_and(|signal| signal()) {
                    self.escalate_joint_finish("second stop during joint finish");
                    return;
                }
                let elapsed = started.elapsed();
                if elapsed < Duration::from_millis(10) {
                    std::thread::sleep(Duration::from_millis(10) - elapsed);
                }
            }
        }
    }

    /// Hold a Joint commit stuck Pending past the retained wall
    /// bound: serve the hold's post-commit summary past the handoff
    /// (marked Partial, like a conversion), dropping the hold error
    /// so the run exits 0, clear the pending flag, and name the hold
    /// in its own gap plus a stderr line. The pump's next Poll then
    /// legacy-commits past the held lane and the report writes.
    fn hold_stuck_retained_joint_publication(&mut self, stalled: Duration) {
        self.snapshot_seated_summary();
        if let Some(summary) = self.seated_summary.as_mut() {
            summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
        }
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        if let Some(lane) = self.semantic.take() {
            let (_, summary) = Self::hold_joint_lane_for_exit(
                lane,
                &mut *self.coordinator,
                "retained joint publication timed out",
                "joint finish abandoned for exit",
                &mut warn,
                None,
            );
            self.seated_summary = Some(summary);
            if let Some(summary) = self.seated_summary.as_mut() {
                summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
            }
        }
        self.joint_commit_pending = false;
        self.coordinator.note_scope_gap(
            "retained joint publication timed out".to_string(),
            format!(
                "the joint publication was still pending {}s after the deadline; the semantic lane was held and the report written without its latest pass",
                stalled.as_secs(),
            ),
        );
        self.warn(&format!(
            "p11scope: the joint publication was still pending {}s after the deadline; the semantic lane is held so the report can be written",
            stalled.as_secs(),
        ));
    }

    /// Drain a retained run beside its driver: every 10 ms poll with
    /// a 1024-action budget until the run finalizes. An abandoned
    /// Joint finish exits through the folded first error; the lane
    /// stays held, never joined or minted.
    fn consume_retained_run(
        &mut self,
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        self.consume_retained_run_with_bound(
            run,
            error,
            clock,
            publish,
            RETAINED_JOINT_PUBLICATION_TIMEOUT,
        )
    }

    /// The drain above with an explicit wall bound on a continuously
    /// pending Joint commit (tests pose a short one; production
    /// passes the retained publication timeout). Past the bound the
    /// drain holds the stuck lane — named gap, Partial summary, no
    /// run error — so the report still writes instead of hanging.
    fn consume_retained_run_with_bound(
        &mut self,
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
        clock: &LoopClock,
        publish: &mut dyn FnMut(&mut Self, Publish<'_>) -> Result<()>,
        bound: Duration,
    ) -> (
        Option<Stopped<FacadeLane>>,
        Option<anyhow::Error>,
        Option<ZeroPassStop>,
    ) {
        self.suspended = true;
        // Freeze the pre-arm stop boundary and probe result on entry: the
        // retained drain never called `on_stop_requested`, so without this
        // the terminal close samples the probe after the detach (native: a
        // Ctrl-C during detach relabels a deadline end) or never samples it
        // at all (scan-only: an operator stop ends `scope_end` with no
        // bound). First wins; an earlier `on_stop_requested` freeze stands.
        if self.prearm_probe_stop.is_none() {
            self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
        }
        self.coordinator
            .freeze_prearm_stop(crate::attach::monotonic_ns());
        // Name a deadline-retained pending publication: a slow drain
        // is visible instead of a silent hang.
        if run.stop_cause == Some(crate::inventory_capture::ZeroPassCause::Deadline)
            && self.publication_pending()
        {
            self.warn(
                "p11scope: the deadline arrived while a joint publication was still pending; draining the retained run to write the report",
            );
        }
        let mut outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        // Start of the current continuously pending Joint commit, if
        // any; any Published, refusal or conversion resets it.
        let mut pending_since: Option<Instant> = None;
        loop {
            match outcome.into_completion() {
                Ok(ClassicCompletion::Finalized {
                    stopped,
                    error,
                    zero_pass,
                }) => {
                    self.complete_published_joint_lane();
                    return (stopped, self.fold_retained_joint_error(error), zero_pass);
                }
                Ok(ClassicCompletion::Retained { run, error }) => {
                    // The stuck bound covers every running-commit shape the
                    // fence holds, including cgroup coordinator-only pending
                    // (a tick-begun preparation with no driver flag); a
                    // polling Joint finish keeps its own settle bound.
                    let running_commit_owed = self.semantic.is_some()
                        && (self.joint_commit_pending
                            || (self.cgroup.is_some() && self.coordinator.publication_pending()));
                    if running_commit_owed {
                        let now = Instant::now();
                        let since = *pending_since.get_or_insert(now);
                        if now.duration_since(since) >= bound {
                            self.hold_stuck_retained_joint_publication(now.duration_since(since));
                            pending_since = None;
                        }
                    } else {
                        pending_since = None;
                    }
                    let started = Instant::now();
                    let mut budget = RetainedWorkBudget {
                        remaining_actions: 1024,
                        deadline: started + Duration::from_millis(10),
                    };
                    outcome = poll_retained_classic(self, run, error, clock, &mut budget, publish);
                    // A finalizing poll calls no driver hooks, so the
                    // consumer keeps the dashboard live once per cycle.
                    if let Some(display) = self.display.as_mut() {
                        display.tick();
                    }
                    // Pace the wait only: a terminal poll returns now.
                    if outcome.retained.is_some() {
                        let elapsed = started.elapsed();
                        if elapsed < Duration::from_millis(10) {
                            std::thread::sleep(Duration::from_millis(10) - elapsed);
                        }
                    }
                }
                Err(mixed) => {
                    if let Some(run) = mixed.retained {
                        ExitRetention::hold(run);
                    }
                    let error = mixed.error.or_else(|| {
                        Some(anyhow::anyhow!(
                            "retained completion mixed stopped and unfinished owners"
                        ))
                    });
                    return (mixed.stopped, error, mixed.zero_pass);
                }
            }
        }
    }
}

impl PassDriver<PidPin> for ClassicDriver<'_> {
    type Host = InventoryCoordinator<OsProcessSource>;

    fn host(&mut self) -> &mut Self::Host {
        self.coordinator
    }

    /// Whether a publication is still owed: a begun-but-unpublished
    /// Joint commit, or a Joint finish mid-poll, beside a live lane.
    /// A held lane owes nothing further. A cgroup run also owes while
    /// the coordinator holds a pending publication: a tick-begun Joint
    /// preparation pends there with no driver flag, and the next cgroup
    /// collection must defer past it (its apply refuses while the
    /// previous publication retains the cgroup continuation). The legacy
    /// path keeps its proceed-and-resume shape past such
    /// coordinator-only pending.
    fn publication_pending(&self) -> bool {
        self.semantic.is_some()
            && (self.joint_commit_pending
                || matches!(self.joint_finish, JointFinishDriver::Polling)
                || (self.cgroup.is_some() && self.coordinator.publication_pending()))
    }

    /// The suspension gate (§6.2): latch only, never terminal I/O.
    fn on_publication_suspended(&mut self) {
        self.suspended = true;
    }

    /// Spend one retained hook on a blocked publication (§6.1): a
    /// Joint lane steps its §8.3 driver once, then the block holds
    /// while anything stays pending. Blocks the loop's table owns —
    /// collected, scoped completion, native — resolve with no step;
    /// the N1 wait lives in the table, not here.
    fn dispose_retained<L>(
        &mut self,
        block: RetainedBlock,
        _run: &mut RetainedClassicRun<L>,
        _budget: &mut RetainedWorkBudget,
    ) -> Result<BlockDisposition> {
        if !matches!(block, RetainedBlock::Publication)
            || !self.semantic.as_ref().is_some_and(Self::is_joint_lane)
        {
            return Ok(BlockDisposition::Resolved);
        }
        self.step_retained_joint_finish();
        if self.publication_pending() {
            Ok(BlockDisposition::Pending)
        } else {
            Ok(BlockDisposition::Resolved)
        }
    }

    fn collector(&mut self) -> crate::inventory_capture::CollectJob {
        if let Some(cgroup) = &mut self.cgroup {
            // Owner rule 2026-11-09: pass 0 completes like a sync
            // collection even past the run deadline, so a short timed
            // run still publishes what it saw. The run control keeps
            // the deadline and still gates later passes; operator
            // stops still reach this same worker control through the
            // shared source and the loop's direct latch.
            let forked = self.coordinator.passes() == 0;
            let control = if forked {
                cgroup.control.without_deadline()
            } else {
                cgroup.control.clone()
            };
            let task = cgroup
                .continuation
                .take()
                .ok_or(CgroupJobFailure::Preparation)
                .and_then(|state| {
                    self.coordinator
                        .cgroup_collector_observed(
                            state,
                            cgroup.limits.clone(),
                            control.clone(),
                            self.max_scan_pids,
                            cgroup.observer.clone(),
                        )
                        .map(|job| {
                            if !forked {
                                return Box::new(job) as crate::inventory_capture::CgroupCollectJob;
                            }
                            // Pass 0 freezes its outcome where the worker
                            // returns, before anything wrapping the job
                            // runs: a stop that lands later (operator or
                            // tick) ends the run, never this returned
                            // collection (controller ruling 2026-11-10 05:05).
                            let returned = control.clone();
                            Box::new(move || {
                                let collection = job();
                                collection.freeze_worker_return();
                                returned.mark_worker_returned();
                                collection
                            })
                                as crate::inventory_capture::CgroupCollectJob
                        })
                        .map_err(|_| CgroupJobFailure::Preparation)
                });
            return CollectJob::Cgroup { control, task };
        }
        match self.inventory_scope {
            Some(scope) => {
                let job = match (&scope, self.identity.clone()) {
                    // D3d: `--system` collections share the capture-owned
                    // identity state; `--pid` stays on the plain path.
                    (InventoryScope::System, Some(shared)) => {
                        Box::new(self.coordinator.collector_with_identity(
                            scope,
                            self.max_scan_pids,
                            shared,
                            self.semantic.as_ref().is_some_and(|lane| lane.is_live()),
                        )) as crate::inventory_capture::LegacyCollectJob
                    }
                    _ => Box::new(self.coordinator.collector(scope, self.max_scan_pids))
                        as crate::inventory_capture::LegacyCollectJob,
                };
                CollectJob::Legacy(job)
            }
            None => CollectJob::Cgroup {
                control: crate::scope::inventory_cgroup::CollectionControl::new(self.deadline),
                task: Err(CgroupJobFailure::Preparation),
            },
        }
    }

    fn collection_control(&self) -> Option<crate::scope::inventory_cgroup::CollectionControl> {
        self.cgroup.as_ref().map(|cgroup| cgroup.control.clone())
    }

    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<PidPin>,
        now_ns: u64,
    ) -> Result<PassReport> {
        let collected = match collected {
            CollectedPass::Cgroup(Ok(collection)) => {
                return self
                    .coordinator
                    .apply_cgroup_collection(*collection, now_ns);
            }
            CollectedPass::Cgroup(Err(failure)) => {
                self.coordinator
                    .note_scope_gap("cgroup collection failed".into(), failure.reason().into());
                anyhow::bail!("{}", failure.reason());
            }
            CollectedPass::Legacy(catalog) => catalog.map(|catalog| *catalog),
        };
        let scope = match self.scope {
            InventoryRunScope::Pid(pid) => InspectScope::Pid(pid),
            InventoryRunScope::System => InspectScope::System,
            InventoryRunScope::Cgroup => {
                anyhow::bail!("cgroup requires a scoped collection result")
            }
        };
        let (report, warning) = apply_one_pass(
            self.coordinator,
            collected,
            scope,
            &mut self.guard,
            self.deadline,
            identity,
            now_ns,
        )?;
        if let Some(warning) = warning {
            self.warn(&warning);
        }
        self.attempt_deferred_scan_seal(Scope::from(scope));
        if let Some(lane) = self.semantic.as_mut() {
            bind_semantic_callers(self.coordinator, lane);
        }
        Ok(report)
    }

    fn commit(&mut self, engine_changed: bool) -> Result<()> {
        self.commit_with_acquisition(engine_changed, None)
    }

    /// T18 (§9 item 3): a Joint lane publishes through its machine
    /// (begin once per publication, then poll); a legacy lane keeps
    /// today's sync commit plus Published. The loop's acquisition
    /// handle forwards to whichever step prepares the physical
    /// publication (the Joint machine's prepare, or the sync commit).
    fn poll_commit(&mut self, engine_changed: bool) -> Result<PassCommitProgress> {
        self.poll_commit_with_acquisition(engine_changed, None)
    }

    fn poll_commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        // Stop already gated this lane and transferred its publication to
        // Finish. Keep that original terminal owner: a running poll rejects
        // the gated Session before Finish can publish or detach can join.
        if matches!(
            self.joint_finish,
            JointFinishDriver::Polling | JointFinishDriver::Published
        ) && self.semantic.as_ref().is_some_and(Self::is_joint_lane)
        {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.escalate_joint_finish("second stop during joint finish");
            } else {
                let outcome = self.step_final_joint_finish_once();
                if matches!(outcome, JointStepOutcome::WoundDown) {
                    self.complete_final_joint_lane();
                }
            }
            // Published can still own a pending detach even though
            // publication_pending() is false. Only the joined handoff or
            // explicit abandonment admits the ordinary final commit below.
            if self.semantic.is_some() {
                return Ok(PassCommitProgress::Pending);
            }
        }
        if self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.has_joint_machine())
        {
            return self.poll_joint_commit_path(engine_changed, acquisition);
        }
        if let Err(error) =
            self.commit_with_acquisition(engine_changed, reborrow_acquisition(&mut acquisition))
        {
            // Terminal-commit wedge (soak shape): the lane is already
            // held but the coordinator still holds its unfinished
            // Joint publication, so the plain commit refuses. Name the
            // semantic cause — never the internal message. A live
            // lane keeps the raw failure: it is not stopped.
            if self.semantic.is_none()
                && Self::commit_hit_unfinished_joint_publication(&error, &*self.coordinator)
            {
                self.warn(
                    "p11scope: the semantic lane is held but its unfinished joint publication still blocks the broad commit; the run cannot continue past it",
                );
                return Err(anyhow::anyhow!(
                    "semantic lane held; the unfinished joint publication still blocks the broad commit and this run cannot continue past it"
                ));
            }
            return Err(error);
        }
        Ok(PassCommitProgress::Published)
    }

    fn snapshot_resume_pending(&mut self) -> bool {
        // Snapshots only: a duration run past its deadline still ends.
        // A stop anywhere above already broke the loop; the control
        // check keeps this predicate from reviving one.
        if self.deadline.is_some() || self.stop_requested {
            return false;
        }
        let passes = self.coordinator.passes();
        let Some(cgroup) = &mut self.cgroup else {
            return false;
        };
        if cgroup.control.check().is_err() {
            return false;
        }
        // Only a work stop resumes: unfinished, advancing decode
        // progress continues the scan, and a converged scan with no
        // budget left to bind gets one settle pass. Every other
        // outcome keeps its single snapshot. The settle grant is
        // recorded here, where it is issued, so a later convergence
        // after churn cannot settle again.
        let work_stop = cgroup.last_outcome
            == Some(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Incomplete(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionGap::Membership(
                        crate::scope::inventory_cgroup::CgroupIncomplete::WorkLimit,
                    ),
                ),
            );
        if !work_stop {
            return false;
        }
        if cgroup.resume.advancing() {
            return true;
        }
        if cgroup.resume.settle_pending(passes) {
            cgroup.resume.settle_granted = true;
            return true;
        }
        false
    }

    fn finish_pass(&mut self, report: &mut PassReport) -> Result<()> {
        if let Some(cgroup) = &mut self.cgroup {
            let completion = self.coordinator.take_cgroup_completion().ok_or_else(|| {
                anyhow::anyhow!("cgroup publication did not supply its owned completion")
            })?;
            let warning = completion.driver_warning();
            cgroup.continuation = Some(completion.state);
            cgroup.resume.observe(completion.resume);
            cgroup.last_outcome = Some(completion.outcome);
            report.scan_callers = completion.scan_callers;
            if let Some(warning) = warning {
                self.warn(&warning);
            }
            report.events.extend(completion.events);
        }
        // The deferred scan seal runs post-commit on the cgroup path:
        // the commit above absorbed this pass's lowering (the mint's
        // sources), so the legacy apply hook is too early there. The
        // settle, mint, start and authority rules are the same; only
        // the hook and the scope differ. Legacy passes attempt in
        // `apply` and must not attempt again here.
        // The stop boundary: the retained drain and the ordinary
        // post-publication path both reach this hook after the host
        // stopped. The owned completion above still publishes, but a
        // new seal attempt starts a new capture — allowed only while
        // the driver and the cgroup run control remain active (the
        // coordinator's no-new-start stop contract). A frozen
        // Completed outcome does not prove the run is still active.
        let seal_run_active = !self.stop_requested
            && !self.suspended
            && self
                .cgroup
                .as_ref()
                .is_some_and(|cgroup| cgroup.control.check().is_ok());
        if matches!(self.scope, InventoryRunScope::Cgroup) && seal_run_active {
            let engine_scope = self.seal_scope.clone();
            self.attempt_deferred_scan_seal(engine_scope);
        }
        Ok(())
    }

    fn on_tick(&mut self) {
        self.on_tick_with_acquisition(None);
    }

    fn on_tick_with_acquisition(&mut self, mut acquisition: Option<&mut dyn ImageAcquisition>) {
        if let Some(display) = self.display.as_mut() {
            display.tick();
        }
        // While suspended the hook services only the display above
        // and one retained step of the Joint finish (§6.3): no
        // promotion, no lane ticks, no new work.
        if self.suspended {
            self.step_retained_joint_finish();
            return;
        }
        // Item 9: while the final Joint finish polls or reaps, the
        // hook runs only the display tick above and one driver
        // step. No promotion conjunct: the promotion flag arms only
        // on a fresh wind-down begin (which leaves the driver
        // finish NotBegun) and disarms when the winding retires,
        // before any new lane seats — so a begun driver finish
        // never coincides with an armed flag (R1.4 minor ruling:
        // the old `!promotion_finish()` conjunct was dead by
        // design; mutant H is inapplicable).
        if matches!(
            self.joint_finish,
            JointFinishDriver::Polling | JointFinishDriver::Published
        ) {
            #[cfg(test)]
            {
                self.joint_step_calls += 1;
            }
            self.snapshot_seated_summary();
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            let outcome = Self::step_begun_joint_finish_with_warn(
                &mut self.semantic,
                &mut self.joint_finish,
                &mut *self.coordinator,
                &mut self.joint_first_error,
                &mut warn,
                None,
                &mut self.seated_summary,
            );
            if matches!(outcome, JointStepOutcome::WoundDown) {
                self.complete_final_joint_lane();
            }
            return;
        }
        self.poll_promotion();
        // T18 (§9 item 4): an initialized Joint lane services its
        // machine every hook instead of the staged commit and
        // `lane.tick` below. The staged flag never suppresses this
        // service: it gates only fresh legacy collection.
        if self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.has_joint_machine())
        {
            let mut budget = crate::inventory_semantics::JointWorkBudget {
                remaining_actions: RUNNING_HOOK_ACTIONS,
                deadline: Instant::now() + RUNNING_HOOK_DEADLINE,
            };
            let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
            if let Some(lane) = semantic.as_mut() {
                Self::service_linked_joint_hook(
                    lane,
                    coordinator,
                    &mut budget,
                    reborrow_acquisition(&mut acquisition),
                    &mut self.joint_tick_refusal,
                );
            }
            return;
        }
        // The classic lane's own DISCOVERY reader must flow while a semantic
        // batch waits for publication. This does not collect another EVENTS
        // prefix or change the retained batch; Joint owns its separate path.
        if let Some(lane) = self.semantic.as_mut() {
            lane.service_live_discovery();
        }
        // Bound the wait for staged evidence even when collection runs
        // long. Failed commits retry at the next staleness deadline
        // instead of gap-spamming.
        let stale = self.semantic_staged
            && self
                .semantic
                .as_ref()
                .and_then(|lane| lane.staged_semantic_age())
                .is_some_and(|age| age >= STAGED_SEMANTIC_MAX_AGE);
        if stale
            && let Err(error) =
                self.commit_with_acquisition(false, reborrow_acquisition(&mut acquisition))
        {
            self.coordinator
                .note_scope_gap("semantic staged commit failed".into(), format!("{error:#}"));
            if let Some(lane) = self.semantic.as_mut() {
                lane.note_semantic_staged();
            }
        }
        // Regular and collection-time lane ticks share this hook: the
        // loop calls it between passes and while the pass's collection
        // runs. At most one quantum stages ahead of the next commit.
        if self.semantic_staged {
            return;
        }
        let Some(lane) = self.semantic.as_mut() else {
            return;
        };
        if !lane.is_live() || lane.is_finished() {
            return;
        }
        let pins = self.coordinator.semantic_bindings_mut().bindings_for_tick();
        // The borrow ends with the tick: the batch owns its outcomes.
        let staged = match lane.tick(pins) {
            Ok(batch) => {
                // Original receipt lifetimes include time already spent
                // in the refresh stash. Publish during this tick: no
                // later service interval can guarantee timely validation.
                // A saturated collection likewise commits now: the ring
                // likely still holds more, and the next service is only
                // milliseconds away, while the next pass is a second out.
                // Idle and low-rate ticks keep today's batching.
                let publish_now = batch.has_current_receipts() || lane.last_collection_saturated();
                self.coordinator.stage_semantic_batch(batch);
                lane.note_semantic_staged();
                if publish_now {
                    match self
                        .commit_with_acquisition(false, reborrow_acquisition(&mut acquisition))
                    {
                        Ok(()) => false,
                        Err(error) => {
                            self.coordinator.note_scope_gap(
                                "semantic staged commit failed".into(),
                                format!("{error:#}"),
                            );
                            true
                        }
                    }
                } else {
                    true
                }
            }
            Err(_) => false,
        };
        self.semantic_staged = staged;
    }

    fn on_native_service(
        &mut self,
        mut capture: Option<&mut dyn crate::inventory_capture::CaptureLane<PidPin>>,
    ) {
        if self.suspended {
            return;
        }
        #[cfg(test)]
        {
            self.service_caller_metadata_calls += 1;
        }
        self.coordinator.service_caller_metadata(
            |original, window| match capture.as_mut() {
                Some(capture) => capture.observe_caller_image(original, window),
                None => Err(anyhow::anyhow!("caller image observation unavailable")),
            },
            now_ns(),
        );
        self.schedule_promotion_baseline(capture);
    }

    fn on_stop_requested(&mut self) {
        // A second stop escalates a begun-but-unfinished Joint finish
        // to the typed exit instead of re-running the stop path.
        if self.stop_requested && !matches!(self.joint_finish, JointFinishDriver::NotBegun) {
            self.escalate_joint_finish("second stop during joint finish");
            return;
        }
        let first_stop = !self.stop_requested;
        self.stop_requested = true;
        // Terminal gap phase at the stop: disclosures staged from now on
        // (including this function's own stop disclosures below) carry the
        // terminal flag and may use the stop-time headroom, never crowded
        // out by a staged per-drain flood. Idempotent; `on_lane_stopped`
        // re-enters for bare lane stops.
        self.coordinator.enter_terminal_phase();
        if first_stop {
            // Freeze the pre-arm stop boundary and probe result once: the
            // terminal close uses these, never a later re-read past the
            // detach. First wins; the native lane's `end_capture_coverage`
            // freeze (if any) stands beside this loop-end instant.
            self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
            self.coordinator
                .freeze_prearm_stop(crate::attach::monotonic_ns());
        }
        self.coordinator.stop_caller_metadata();
        if let Some(observer) = self
            .cgroup
            .as_ref()
            .and_then(|cgroup| cgroup.observer.as_ref())
        {
            observer.retiring();
        }
        // Gate Detailed immediately, before the (possibly slow) native
        // retirement: one producer's stop never certifies the other.
        if let Some(lane) = self.semantic.as_mut() {
            lane.request_semantic_stop();
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // Joint lanes skip the blocking terminal sequence: the
            // finish driver owns them from here (§8.3). An in-flight
            // finish is kept, never re-begun.
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.begin_final_joint_finish();
            }
        } else {
            // Flush staged and stashed evidence NOW, before native
            // retirement runs: retirement's 5-10s budget exceeds the 2s
            // receipt window, so evidence must finalize here instead of
            // after it. The post-retirement hook below is then a no-op.
            self.run_semantic_terminal_sequence();
        }
        // DR37: cancel promotion work and reclaim held installs, then
        // poll the service once per hook without installing: teardown
        // never starts new lanes, and later ticks drain the service.
        self.lifecycle
            .note_cancel(crate::inventory_promotion::PromotionEnd::RunStopped);
        self.reclaim_pending_install(crate::inventory_promotion::PromotionEnd::RunStopped);
        let mut sink = std::io::sink();
        if let Some(event) = self.lifecycle.poll(&mut sink) {
            self.apply_lifecycle_event(event);
            self.reclaim_pending_install(crate::inventory_promotion::PromotionEnd::RunStopped);
        }
        // A stop during A's promotion finish keeps that finish and
        // discloses once that later process exits retire nothing (§8.6).
        if first_stop
            && self.retiring.as_ref().is_some_and(|retiring| {
                retiring.winding.as_ref().is_some_and(|winding| {
                    winding.joint
                        && winding.lane.is_some()
                        && !matches!(winding.finish, JointFinishDriver::Abandoned)
                })
            })
        {
            self.coordinator.note_scope_gap(
                "terminal stop during promotion".to_string(),
                "process exits after the last inventory scan were not retired at the stop"
                    .to_string(),
            );
        }
        // A winding of either kind never joins past the stop: hold
        // it at drop and disclose that once, before the final
        // commit, so the hold publishes.
        if first_stop {
            self.record_unjoined_winding_gap();
        }
    }

    fn on_lane_stopped(&mut self) {
        // Terminal gap phase first (a stop request entered it already;
        // this covers bare lane stops): disclosures staged from now on
        // carry the terminal flag and may use the stop-time headroom,
        // never crowded out by a per-drain flood.
        self.coordinator.enter_terminal_phase();
        // Terminal coverage disclosure first: post-last-pass newcomers
        // (exec hooks plus the stop-time diff over starters no
        // completed pass saw) stage before the final commit publishes
        // them. Unlisted stop-time members count against the diff,
        // never silently covered.
        let (live_at_stop, stop_lost) = crate::discovery::engine::scope_pids(&Scope::System);
        self.coordinator
            .note_post_pass_newcomers(&live_at_stop, stop_lost.len());
        // The counted short-lived gap stages beside the named disclosure.
        self.coordinator.note_short_lived_never_scanned();
        // A scan seal that never seated would otherwise misread as
        // "needs --manifest": disclose the terminal state here for
        // native runs (the scan-only finish covers runs with no lane).
        // Staged like the newcomers above, published by the final
        // commit; idempotent across the two terminal hooks.
        self.disclose_unseated_scan_seal();
        // The counted never-admitted gap stages from stop-time
        // records: retired subset-edged callers no subset instance
        // ever covered. Its refused-admission companion counts the
        // refused-for-cause partition; its without-joins companion
        // counts retired subset-instanced callers with zero joined
        // calls. Only when a semantic lane exists (no lane, no
        // admission to miss).
        if let Some(lane) = self.semantic.as_ref() {
            self.coordinator.note_callers_never_admitted(lane);
            self.coordinator.note_callers_refused_admission(lane);
            self.coordinator.note_admitted_callers_without_joins(lane);
        }
        // Terminal pre-arm close, staged before the loop's final commit so
        // the staged changed-identity gap publishes with it (no extra plain
        // commit). Uses the frozen probe result and stop boundary from
        // `on_stop_requested`/`end_capture_coverage`, never a re-read: an
        // operator stop or failure ends `Stop`, a deadline `ScopeEnd`. A bare
        // lane stop without a stop request still freezes here (tests), but
        // never overwrites an entry freeze from the retained drain: first
        // wins, so a Ctrl-C during detach cannot relabel a deadline end.
        if !self.stop_requested {
            if self.prearm_probe_stop.is_none() {
                self.prearm_probe_stop = self.prearm_stop_probe.map(|probe| probe());
            }
            self.coordinator
                .freeze_prearm_stop(crate::attach::monotonic_ns());
        }
        if self.coordinator.has_prearm() {
            let stop = self.prearm_probe_stop.unwrap_or(false) || self.coordinator.capture_failed();
            let cause = if stop {
                crate::render::PrearmWatchEnd::Stop
            } else {
                crate::render::PrearmWatchEnd::ScopeEnd
            };
            // `None` relies on the frozen boundary (unknown if never frozen).
            self.coordinator.finish_prearm_watches(cause, None);
        }
        // A stop request already disclosed the unjoined winding; a
        // bare lane stop discloses it here instead, still once and
        // still before the final commit.
        if !self.stop_requested {
            self.record_unjoined_winding_gap();
        }
        if let Some(observer) = self
            .cgroup
            .as_ref()
            .and_then(|cgroup| cgroup.observer.as_ref())
        {
            observer.retired();
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            // The Joint finish begins once here when the stop request
            // did not begin it; a begun finish steps once (§8.3).
            // The second operator signal escalates a begun finish
            // instead of stepping it: the run is leaving, so the
            // finish is held for exit rather than reaped.
            if self.second_signal.is_some_and(|signal| signal())
                && !matches!(self.joint_finish, JointFinishDriver::NotBegun)
            {
                self.escalate_joint_finish("second stop during joint finish");
                return;
            }
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.begin_final_joint_finish();
                return;
            }
            if matches!(
                self.joint_finish,
                JointFinishDriver::Polling | JointFinishDriver::Published
            ) {
                let outcome = self.step_final_joint_finish_once();
                if matches!(outcome, JointStepOutcome::WoundDown) {
                    self.complete_final_joint_lane();
                }
            }
            return;
        }
        // Safety net for the same terminal sequence (a no-op once the
        // stop request above already ran it before native retirement).
        self.run_semantic_terminal_sequence();
    }

    /// Drive a begun (Polling) Joint finish to Published or Abandoned
    /// before the native retirement. The pre-retirement settle runs on
    /// the 10 ms cadence; a second operator signal escalates instead
    /// of stepping further: the run is leaving, so the finish is held
    /// for exit rather than reaped. An explicit wall backstop (twice
    /// the machine's Audited no-progress timeout plus a margin)
    /// escalates with its own cause even when the machine never
    /// latches, so a wedged finish always ends finitely without an
    /// operator. The machine's own trip fires first on a true stall;
    /// the settle only backstops finishes that keep progressing yet
    /// never complete. Unbegun, published, abandoned and legacy lanes
    /// are untouched: the post-retirement hook and the terminal
    /// consume own those.
    fn settle_joint_finish(&mut self) {
        self.settle_joint_finish_with_bound(
            crate::inventory_semantics::JOINT_FINISH_SETTLE_TIMEOUT,
        );
    }
}

impl ClassicDriver<'_> {
    /// Linked Joint hook (§6.06): pump linked live DISCOVERY first
    /// with a guaranteed share, then service the machine on the same
    /// shared per-hook budget (R1, mirroring the unlinked rule).
    fn service_linked_joint_hook(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        budget: &mut crate::inventory_semantics::JointWorkBudget,
        acquisition: Option<&mut dyn ImageAcquisition>,
        tick_refusal: &mut Option<crate::inventory_semantics::SemanticRefusal>,
    ) {
        // Linked-DD pump (§6.06): pump first with a guaranteed share.
        // When the shared budget holds more than one action and the
        // hook deadline stands, pump `(remaining - 1).min(256)`
        // through the lane's owner seam and spend the drained records,
        // reserving one action for the machine below. The budget gates
        // mirror `JointWorkBudget::available`/`spend`, which stay
        // private to the machine (`machine.rs`); this arm reads and
        // spends the shared fields directly. A fault or over-work
        // answer records `Unavailable` for the fallback stop reason
        // and charges the share it was given, but never latches the
        // machine: it sets the capture's sticky discovery status, so
        // the lane's coverage fails permanently at the next audit
        // while publication proceeds with coverage failed. One-credit
        // hooks skip the pump and advance the machine, as in the
        // unlinked rule.
        let mut pump_refusal = None;
        if budget.remaining_actions > 1 && Instant::now() < budget.deadline {
            let work = (budget.remaining_actions - 1)
                .min(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM);
            match lane.service_linked_live_discovery(work, budget.deadline) {
                Ok(records) if records <= work => {
                    budget.remaining_actions = budget.remaining_actions.saturating_sub(records);
                }
                // A refused pump drained up to its share before failing,
                // so both refusal arms charge the share: `work` never
                // exceeds `remaining - 1`, so the machine keeps at least
                // one action and the hook keeps its action bound.
                Ok(_) => {
                    budget.remaining_actions -= work;
                    pump_refusal = Some(crate::inventory_semantics::SemanticRefusal::Unavailable);
                }
                Err(reason) => {
                    budget.remaining_actions -= work;
                    pump_refusal = Some(reason);
                }
            }
        }
        // Then service the machine on the same budget, whatever the
        // pump returned, so a DD fault cannot pre-empt EVENTS service.
        // The machine owns its latch and retries; a refused hook
        // simply services again on the next tick. The first refusal is
        // kept instead of dropped: the machine's refusal from this
        // hook wins over the pump's `Unavailable`, and it names the
        // lane's stop if the lane later holds with no latched reason
        // of its own.
        if let Err(reason) = lane.service_joint_for_linked_hook(
            coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            budget,
            acquisition,
        ) {
            tick_refusal.get_or_insert(reason);
        }
        if let Some(reason) = pump_refusal {
            tick_refusal.get_or_insert(reason);
        }
    }

    /// The settle above with an explicit wall bound (tests pose a
    /// short one; production passes the settle backstop). At the
    /// bound the finish abandons with its own settle-bound gap,
    /// worded as the total time it measures (never "without
    /// progress", which only the machine's stall clock may claim),
    /// and escalates with its own cause. The Polling step returns
    /// only Stayed or Abandoned, so no wound-down arm belongs here:
    /// the terminal consume reaps a Published lane through its own
    /// hook.
    fn settle_joint_finish_with_bound(&mut self, bound: Duration) {
        let start = Instant::now();
        let mut polls = 0u64;
        while matches!(self.joint_finish, JointFinishDriver::Polling)
            && self.semantic.as_ref().is_some_and(Self::is_joint_lane)
        {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.escalate_joint_finish("second stop during joint finish");
                return;
            }
            if start.elapsed() >= bound {
                self.coordinator.note_scope_gap(
                    "joint finish settle bound reached".to_string(),
                    format!(
                        "finish did not complete within {}s across {} settle polls; abandoning the finish for exit",
                        start.elapsed().as_secs(),
                        polls,
                    ),
                );
                self.escalate_joint_finish("joint finish settle bound reached");
                return;
            }
            let started = Instant::now();
            let outcome = self.step_final_joint_finish_once();
            polls += 1;
            if !matches!(outcome, JointStepOutcome::Stayed)
                || !matches!(self.joint_finish, JointFinishDriver::Polling)
            {
                return;
            }
            let elapsed = started.elapsed();
            if elapsed < Duration::from_millis(10) {
                std::thread::sleep(Duration::from_millis(10) - elapsed);
            }
        }
    }

    /// One begun-finish step (§8.3) with the seated summary snapshot:
    /// shared by the post-retirement hook and the pre-retirement
    /// settle above.
    fn step_final_joint_finish_once(&mut self) -> JointStepOutcome {
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        self.snapshot_seated_summary();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        Self::step_begun_joint_finish_with_warn(
            &mut self.semantic,
            &mut self.joint_finish,
            &mut *self.coordinator,
            &mut self.joint_first_error,
            &mut warn,
            None,
            &mut self.seated_summary,
        )
    }
}

/// Opens the native usage lane `mode` asks for. `native` that cannot start
/// is an error naming why; `auto` falls back to the scan lane with the gap
/// `native usage feed unavailable` (plan ruling D1). The interactive
/// dashboard services the lane through the same loop as the classic path
/// (C5.3). In a foreign PID namespace `--system` runs native (cookies bind
/// callers, never PID numbers) but no watch is ever claimed (ruling D1:
/// the run stays lossy).
fn open_native_lane(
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

#[cfg(test)]
mod native_preparation_test {
    use super::*;
    type Prepare = Box<
        dyn FnOnce(
            crate::attach::capture::CaptureScope,
            InventoryBudget,
            crate::attach::BackendSelection,
            bool,
        ) -> Result<FacadeLane>,
    >;
    thread_local! {
        static PREPARE: std::cell::RefCell<Option<Prepare>> = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn take() -> Option<Prepare> {
        PREPARE.with(|slot| slot.borrow_mut().take())
    }
    pub(super) fn with<R>(
        prepare: impl FnOnce(
            crate::attach::capture::CaptureScope,
            InventoryBudget,
            crate::attach::BackendSelection,
            bool,
        ) -> Result<FacadeLane>
        + 'static,
        run: impl FnOnce() -> R,
    ) -> R {
        struct Restore(Option<Prepare>);
        impl Drop for Restore {
            fn drop(&mut self) {
                PREPARE.with(|slot| *slot.borrow_mut() = self.0.take());
            }
        }
        let _restore = Restore(PREPARE.with(|slot| slot.borrow_mut().replace(Box::new(prepare))));
        run()
    }
}

/// The auto-PID scan-fallback gap reason, pure over typed facts. The
/// grant advice rides only when a `Denied` refusal meets capabilities
/// actually missing outside a proven child user namespace: in one, no
/// grant inside it counts for BPF, and the summary already names the
/// host remedy (the refusal line embeds the stable userns code, so the
/// JSON `reason` carries it).
fn pid_fallback_gap_reason(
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
fn open_native_lane_with(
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
fn lane_active_line(backend: &crate::inventory_capture::LaneBackend) -> String {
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
fn lifecycle_high_water_suffix(high_water_bytes: u64) -> String {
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
fn info_teardown_suffix(cleanup: &crate::attach::capture::CleanupSummary) -> String {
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

fn stop_line(summary: &LaneSummary) -> String {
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

/// Final sinks, shared by the classic and dashboard paths: the event
/// stream's `ended` marker, the atomic `-o` report, then stdout (the
/// JSON document under `--json`, the pager snapshot otherwise —
/// silent in dashboard mode, whose live view already showed it).
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_output(
    sink: Option<AtomicFile>,
    stream: &mut EventLogState,
    stream_state: &mut StreamState,
    presentation: &Presentation,
    json: bool,
    silent_text: bool,
    stdout: &mut dyn FinalStdout,
    native: Option<&LaneSummary>,
    identity: Option<&crate::inspect_system::IdentitySummary>,
) -> FinalOutputOutcome {
    let mut document = render_json_from_presentation(presentation);
    if let Some(summary) = native {
        note_native_observation(&mut document, summary);
    }
    if let Some(summary) = identity {
        note_identity_observation(&mut document, summary);
    }
    let event_requested = stream.writer.is_some() || stream.first_error().is_some();
    stream.attempt("completion", |writer| {
        // One bounded stdout wait for the whole completion tail (a
        // no-op for files, which flush per line).
        writer.begin_batch();
        // Exact repeat counts, then the final combined sweep of physical
        // edges plus both instance kinds plus key-operation rows, then
        // ended: preserve healthy ordering and the sweep's retention
        // reservation. Every kind joins before retention settles, so an
        // eviction is either repaired by the combined dump or disclosed
        // in the exact unretained counts — never silent for any kind.
        stream_state
            .gaps
            .emit(writer, &presentation.gaps, true, presentation.ended_ns)?;
        let metadata_events =
            stream_state
                .metadata
                .emit(writer, presentation, presentation.ended_ns, true)?;
        let tail = ended_tail(presentation, writer);
        let identities = IdentityIndex::new(presentation);
        let swept = stream_state.edges.sweep(
            writer,
            &presentation.edges,
            &identities,
            presentation.budgets.edges_limit,
            presentation.ended_ns,
            tail,
        )?;
        let swept_instances = stream_state.instances.sweep_exact(
            writer,
            &presentation.instances,
            &presentation.semantic_edges,
            presentation.budgets.instances_limit,
            presentation.ended_ns,
        )?;
        // The H9 third of the exact final sweep: every uncarried
        // projection row from the gated publication, before `ended`.
        stream_state
            .key_publisher
            .publish(presentation.object_observations.clone());
        let published = stream_state
            .key_publisher
            .publication()
            .expect("the publisher retains a publication")
            .clone();
        let swept_key_operations =
            stream_state
                .key_operations
                .sweep_exact(writer, &published, presentation.ended_ns)?;
        writer.reserve(tail)?;
        let mut estimate =
            combined_unretained_after(stream_state, writer, presentation, &published, tail);
        if estimate.0 + estimate.1 + estimate.2 + estimate.3 > 0
            && combined_dump_fits(
                &stream_state.edges,
                &stream_state.instances,
                &stream_state.key_operations,
                writer,
                tail,
            )
        {
            stream_state.edges.dump_all(
                writer,
                &presentation.edges,
                &identities,
                presentation.budgets.edges_limit,
                presentation.ended_ns,
            )?;
            stream_state.instances.dump_all(
                writer,
                &presentation.instances,
                &presentation.semantic_edges,
                presentation.budgets.instances_limit,
                presentation.ended_ns,
            )?;
            stream_state
                .key_operations
                .dump_all(writer, &published, presentation.ended_ns)?;
            // No second reserve: the fit bound already holds the tail.
            estimate =
                combined_unretained_after(stream_state, writer, presentation, &published, tail);
        }
        let edge_events = swept.emitted;
        let instance_events = swept_instances.instance_emitted;
        let semantic_edge_events = swept_instances.edge_emitted;
        let key_operation_events = swept_key_operations;
        let (_, payload) = settle_ended_combined(
            &stream_state.edges,
            &stream_state.instances,
            &stream_state.key_operations,
            writer,
            presentation,
            &published,
            estimate,
            presentation.ended_ns,
            |(edges_unretained, instances_unretained, semantic_unretained, key_unretained)| {
                let mut payload = ended_payload(presentation, presentation.ended_ns, writer);
                payload["caller_metadata_events"] = metadata_events.into();
                payload["edge_events"] = edge_events.into();
                payload["edges_unretained"] = edges_unretained.into();
                payload["instance_events"] = instance_events.into();
                payload["instances_unretained"] = instances_unretained.into();
                payload["semantic_edge_events"] = semantic_edge_events.into();
                payload["semantic_edges_unretained"] = semantic_unretained.into();
                payload["key_operation_events"] = key_operation_events.into();
                payload["key_operations_unretained"] = key_unretained.into();
                payload
            },
        );
        // A sync error after append still retires the writer: a visible
        // ended record is not proof that finish confirmed completion.
        writer.finish(payload, presentation.ended_ns)
    });
    // The event-log outcome is known only once completion ran: the
    // report records it, additively, when an event log was requested.
    if let Some(event_output) = stream.event_output() {
        document["event_output"] = event_output;
    }
    // Render the immutable JSON payload once. Both destinations receive
    // exactly these bytes; one transport cannot suppress the other's attempt.
    let mut document_bytes = Vec::new();
    if sink.is_some() || json {
        document_bytes = serde_json::to_vec_pretty(&document)
            .expect("an inventory document contains only serializable JSON values");
        document_bytes.push(b'\n');
    }
    let mut outcome = FinalOutputOutcome {
        diagnostics_failed: false,
        event_log_confirmed: event_requested
            .then(|| stream.first_error().is_none() && stream.stdout_loss().is_none()),
        event_log_stdout: stream.stdout_requested(),
        report_committed: None,
        stdout_result: None,
        stderr_result: None,
        failures: stream
            .first_error()
            .map(str::to_string)
            .into_iter()
            .chain(stream.stdout_loss().map(str::to_string))
            .collect(),
    };
    if let Some(mut sink) = sink {
        let result = match sink.write_document(&document_bytes) {
            Ok(()) => sink
                .commit_with_outcome()
                .map_err(|failure| failure.into_message()),
            Err(error) => Err(sink
                .fail_write_with_recovery(
                    &document_bytes,
                    format!("writing inventory report failed: {error}"),
                )
                .into_message()),
        };
        outcome.report_committed = Some(result.is_ok());
        if let Err(error) = result {
            outcome
                .failures
                .push(format!("p11scope: inventory -o report failed: {error}"));
        }
    }
    // `--event-log -` owns stdout for the event stream: the human
    // document moves to stderr instead, verbatim, so stdout stays
    // pure JSONL. The move uses stdout's own rule (give up only
    // after 5 s without progress, counting accepted bytes) under the
    // run's own signal counter and finalization baseline, so a later
    // delivered signal cancels it exactly like a stdout write; a
    // failed or partial move fails the command like a stdout failure.
    // `--json` beside `-` is refused before the run; a programmatic
    // caller that still combines them gets the document on stderr
    // too, never interleaved onto the stream.
    let stdout_requested = stream.stdout_requested();
    if (json || !silent_text) && stdout_requested {
        let text;
        let bytes = if json {
            document_bytes.as_slice()
        } else {
            text = render_snapshot(presentation);
            text.as_bytes()
        };
        let result = stdout.write_document_to(2, bytes);
        if let Err(error) = &result {
            let reason = match &error.reason {
                StdoutFailureReason::NoProgress => "no progress for 5 seconds".to_string(),
                StdoutFailureReason::Cancelled => "cancelled by a later signal".to_string(),
                StdoutFailureReason::Io(error) => format!("I/O error: {error}"),
            };
            outcome.failures.push(format!(
                "p11scope: inventory stderr failed: {reason}; accepted {} of {} bytes; remaining {} not written",
                error.accepted, error.total, error.total - error.accepted));
        }
        outcome.stderr_result = Some(result);
    }
    if (json || !silent_text) && !stdout_requested {
        let text;
        let bytes = if json {
            document_bytes.as_slice()
        } else {
            text = render_snapshot(presentation);
            text.as_bytes()
        };
        let result = stdout.write_document(bytes);
        if let Err(error) = &result {
            let reason = match &error.reason {
                StdoutFailureReason::NoProgress => "no progress for 5 seconds".to_string(),
                StdoutFailureReason::Cancelled => "cancelled by a later signal".to_string(),
                StdoutFailureReason::Io(error) => format!("I/O error: {error}"),
            };
            outcome
                .failures
                .push(format!("p11scope: inventory stdout failed: {reason}; accepted {} of {} bytes; remaining {} not written",
                    error.accepted, error.total, error.total - error.accepted));
        }
        outcome.stdout_result = Some(result);
    }
    outcome
}

/// Primary sinks and diagnostics are attempted independently. Keep this
/// inside finish_native's write closure: arming the second-signal exit or
/// dropping native ownership before export would skip useful diagnostics.
#[allow(clippy::too_many_arguments)]
fn finish_runtime_output<Source: ProcessSource>(
    sink: Option<AtomicFile>,
    stream: &mut EventLogState,
    stream_state: &mut StreamState,
    presentation: &Presentation,
    json: bool,
    silent_text: bool,
    stdout: &mut dyn FinalStdout,
    native: Option<&LaneSummary>,
    identity: Option<&crate::inspect_system::IdentitySummary>,
    coordinator: &mut InventoryCoordinator<Source>,
    diagnostics: Option<DiagnosticsState>,
    diagnostic_outcome: DiagnosticOutcome,
    second_signal: &dyn Fn() -> bool,
    notice: &mut dyn FnMut(&str),
) -> FinalOutputOutcome {
    let mut outcome = finish_output(
        sink,
        stream,
        stream_state,
        presentation,
        json,
        silent_text,
        stdout,
        native,
        identity,
    );
    if let Some(diagnostics) = diagnostics {
        outcome.diagnostics_failed =
            diagnostics.finish(coordinator, diagnostic_outcome, second_signal, notice);
    }
    outcome
}

/// All four kinds' rows whose last record will not be retained
/// once the `tail` bytes still to come are written: `(physical edges,
/// instances, semantic edges, key-operation rows)`.
fn combined_unretained_after(
    stream_state: &StreamState,
    writer: &EventWriter,
    presentation: &Presentation,
    key_observations: &crate::key_operation_projection::ObjectObservations,
    tail: u64,
) -> (usize, usize, usize, usize) {
    let edges_unretained = stream_state
        .edges
        .unretained_after(writer, &presentation.edges, tail);
    let (instances_unretained, semantic_unretained) = stream_state.instances.unretained_after(
        writer,
        &presentation.instances,
        &presentation.semantic_edges,
        tail,
    );
    // The key disclosure counts the SELECTED publication (N11) — the
    // same rows the sweep wrote — never the newer presentation.
    let key_unretained =
        stream_state
            .key_operations
            .unretained_after(writer, key_observations, tail);
    (
        edges_unretained,
        instances_unretained,
        semantic_unretained,
        key_unretained,
    )
}

/// Bytes the `ended` line may take: its payload as measured now plus
/// [`ENDED_TAIL_SLACK`] (the envelope and counters that may still grow).
fn ended_tail(presentation: &Presentation, writer: &EventWriter) -> u64 {
    let mut payload = ended_payload(presentation, presentation.ended_ns, writer);
    payload["edge_events"] = u64::MAX.into();
    payload["edges_unretained"] = u64::MAX.into();
    payload["instance_events"] = u64::MAX.into();
    payload["instances_unretained"] = u64::MAX.into();
    payload["semantic_edge_events"] = u64::MAX.into();
    payload["semantic_edges_unretained"] = u64::MAX.into();
    payload["key_operation_events"] = u64::MAX.into();
    payload["key_operations_unretained"] = u64::MAX.into();
    (payload.to_string().len() as u64).saturating_add(crate::inventory_events::ENDED_TAIL_SLACK)
}

/// One pass's application after its collection, with the shared failure
/// policy: the collection may have run on a worker thread (C5.7); its
/// catalog, or its error, is applied here.
fn apply_one_pass(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    collected: Result<crate::inspect_system::Catalog>,
    scope: InspectScope,
    guard: &mut UnavailableImageGuard,
    deadline: Option<Instant>,
    identity: &mut dyn NativeIdentity<PidPin>,
    now: u64,
) -> Result<(PassReport, Option<String>)> {
    // The run's deadline on the pass clock, read after the collection (it
    // may have taken a while on its worker): it bounds the owner scans.
    let pass_deadline = match deadline {
        Some(end) => {
            let remaining = end.saturating_duration_since(Instant::now());
            now_ns().saturating_add(remaining.as_nanos().min(u128::from(u64::MAX)) as u64)
        }
        None => u64::MAX,
    };
    let scope_context = match scope {
        InspectScope::Pid(pid) => format!("inventory --pid {pid}"),
        InspectScope::System => "inventory --system".to_string(),
    };
    match collected.map(|catalog| {
        coordinator.apply_catalog(catalog, guard, &mut *identity, pass_deadline, now)
    }) {
        Ok(report) => Ok((report, None)),
        Err(error) if coordinator.passes() == 0 => Err(error).with_context(|| scope_context),
        Err(error) => {
            // The error text can carry target-controlled strings (paths):
            // escaped once here for stderr and the dashboard log alike.
            let warning = format!(
                "p11scope: pass failed, continuing without its scan: {}",
                crate::render::escape_controls(&format!("{error:#}"))
            );
            let report =
                coordinator.observe_empty_pass(guard, identity, &format!("{error:#}"), now);
            Ok((report, Some(warning)))
        }
    }
}

/// Incremental stream position: gaps are push-only until the bound,
/// so an index plus the suppressed counter replays exactly the new
/// loss on every pass; edges keep one digest each (bounded by the edge
/// limit) so only changes are streamed (DR-C5-EDGE); instances keep one
/// tracked record each with separate dirty flags for the two instance
/// kinds under one shared per-pass quota.
pub(crate) struct StreamState {
    gaps: GapEmitter,
    metadata: crate::caller_metadata::consumer::MetadataEmitter,
    edges: EdgeEmitter,
    instances: InstanceEmitter,
    key_operations: KeyOperationEmitter,
    key_publisher: crate::key_operation_projection::ObservationPublisher,
    /// The last stream-window view a pass published: the prior every
    /// user-visible view reuses while a Joint publication pends. The
    /// run functions seed it with the opening capture; `None` only
    /// before seeding (and in harnesses that never publish).
    last_stream_view: Option<Arc<Presentation>>,
    emitted_suppressed: u64,
    /// Unbound witness rows per (module, reason) already counted on a
    /// pass marker.
    emitted_unbound: BTreeMap<(ModuleId, &'static str), u64>,
    /// Periodic `totals` cadence (`--event-interval`); `None` ⇒ off.
    pub(crate) totals: Option<TotalsCadence>,
    /// Emitter queues still waiting after the last commit: the totals
    /// `deferred` section.
    pub(crate) last_deferred: DeferredCounts,
}

impl StreamState {
    pub(crate) fn new() -> Self {
        Self {
            gaps: GapEmitter::new(),
            metadata: crate::caller_metadata::consumer::MetadataEmitter::default(),
            edges: EdgeEmitter::new(),
            instances: InstanceEmitter::new(),
            key_operations: KeyOperationEmitter::new(),
            key_publisher: crate::key_operation_projection::ObservationPublisher::new(),
            last_stream_view: None,
            emitted_suppressed: 0,
            emitted_unbound: BTreeMap::new(),
            totals: None,
            last_deferred: DeferredCounts::default(),
        }
    }

    /// Install a pre-loaded key publisher (N11 stale-publication
    /// tests): the finish path publishes the current presentation
    /// into this publisher, which may retain an older selection.
    #[cfg(test)]
    pub(crate) fn reference_key_publisher(
        &mut self,
        publisher: crate::key_operation_projection::ObservationPublisher,
    ) {
        self.key_publisher = publisher;
    }
}

/// (module, reason) entries one pass marker lists before it sums the rest
/// as `unbound_rows_truncated`.
const UNBOUND_ROWS_PER_PASS: usize = 256;

/// R-C51-2: the unbound witness rows staged since the previous pass
/// marker, per (module, reason) — the delta of the modules' cumulative
/// `unbound_use.reasons` — listed up to `limit` entries in (module,
/// reason) order, the rest summed as truncated. Rows never name a pid.
fn unbound_rows_delta<'a>(
    state: &mut StreamState,
    modules: impl Iterator<Item = (ModuleId, &'a crate::discovery::caller_registry::UnboundUse)>,
    limit: usize,
) -> (Vec<serde_json::Value>, u64) {
    let mut listed = Vec::new();
    let mut truncated = 0u64;
    for (id, unbound) in modules {
        for (&reason, &count) in &unbound.reasons {
            let emitted = state.emitted_unbound.entry((id, reason)).or_default();
            let delta = count.saturating_sub(*emitted);
            *emitted = (*emitted).max(count);
            if delta == 0 {
                continue;
            }
            if listed.len() < limit {
                listed.push(serde_json::json!({
                    "module": id.label(),
                    "reason": reason,
                    "rows": delta,
                }));
            } else {
                truncated = truncated.saturating_add(delta);
            }
        }
    }
    (listed, truncated)
}

/// Adds this pass's unbound witness rows to a pass marker.
fn add_unbound_rows(
    payload: &mut serde_json::Value,
    state: &mut StreamState,
    presentation: &Presentation,
) {
    let (rows, truncated) = unbound_rows_delta(
        state,
        presentation.modules.iter().filter_map(|module| {
            module
                .unbound_use
                .as_ref()
                .map(|unbound| (module.id, unbound))
        }),
        UNBOUND_ROWS_PER_PASS,
    );
    payload["unbound_rows"] = serde_json::Value::from(rows);
    payload["unbound_rows_truncated"] = serde_json::Value::from(truncated);
}

/// Append one committed pass to the event stream: caller turnover,
/// every new gap verbatim, then the pass marker with this pass's loss
/// accounting. A refused capture produces stream gaps identical in
/// meaning to snapshot gaps (same subject/reason/budget). Shared with
/// the loop-regression harness, which streams through the real emitters.
pub(crate) fn emit_pass_events(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report: &PassReport,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<(), String> {
    emit_commit(writer, state, report, presentation, false, now_ns)
}

/// The one commit emitter (C5.9's single gap emitter): caller events, the
/// fresh gaps through `state.gaps` (unflushed: the classic path's
/// `finish_output` flushes), the changed edges through `state.edges`
/// (capped per pass; `finish_output` sweeps the rest), then the pass
/// marker with its loss accounting, edge record counts and unbound row
/// counts; `final` marks the native stop's commit.
/// Append one `totals` event when the `--event-interval` cadence is
/// due at this pass (pass commits only: the stop commit's `ended`
/// and the final report already carry the final counts). Returns
/// whether a line was appended. Rides the existing pass tick — one
/// small append inside the pass's own commit batch — so there is no
/// new thread and stop never waits for it.
fn emit_totals_if_due(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report_pass: u64,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<bool, String> {
    let due = state
        .totals
        .as_ref()
        .is_some_and(|cadence| cadence.due(now_ns));
    if !due {
        return Ok(false);
    }
    let payload = crate::inventory_events::totals_payload(
        report_pass,
        presentation,
        &state.last_deferred,
        writer,
    );
    writer.append("totals", payload, now_ns)?;
    if let Some(cadence) = state.totals.as_mut() {
        cadence.mark_emitted(now_ns);
    }
    Ok(true)
}

fn emit_commit(
    writer: &mut EventWriter,
    state: &mut StreamState,
    report: &PassReport,
    presentation: &Presentation,
    stop: bool,
    now_ns: u64,
) -> Result<(), String> {
    // One bounded stdout wait for the whole commit (a no-op for
    // files, which flush per line).
    writer.begin_batch();
    let identities = IdentityIndex::new(presentation);
    for event in &report.events {
        writer.append(
            "caller_event",
            caller_event_payload(event, &identities),
            now_ns,
        )?;
    }
    let metadata_events = state.metadata.emit(writer, presentation, now_ns, false)?;
    // The presentation-synthesized bootstrap row is not a retained
    // recording: it vanishes once a real Joint-birth refusal lands, which
    // breaks the gap emitter's append-only index space (a vanished row
    // swallows the next real row and shifts every later index). Stream
    // retained rows only; the final flush carries a still-silent
    // synthesized row at its tail index.
    let filtered: Option<Vec<crate::inventory_present::GapView>> = presentation
        .gaps
        .iter()
        .any(crate::inventory_present::is_synthetic_bootstrap_gap)
        .then(|| {
            presentation
                .gaps
                .iter()
                .filter(|gap| !crate::inventory_present::is_synthetic_bootstrap_gap(gap))
                .cloned()
                .collect()
        });
    let fresh = state.gaps.emit(
        writer,
        filtered.as_deref().unwrap_or(&presentation.gaps),
        false,
        now_ns,
    )?;
    let edges = state.edges.emit(
        writer,
        &presentation.edges,
        &identities,
        presentation.budgets.edges_limit,
        now_ns,
    )?;
    let instances = state.instances.emit(
        writer,
        &presentation.instances,
        &presentation.semantic_edges,
        presentation.budgets.instances_limit,
        now_ns,
    )?;
    // H9 rows ride from the gated publication (stale-aware), never
    // straight from the fresh presentation: the stream must freeze
    // with a retained publication, not skip ahead of it.
    state
        .key_publisher
        .publish(presentation.object_observations.clone());
    let published = state
        .key_publisher
        .publication()
        .expect("the publisher retains a publication")
        .clone();
    let key_operations = state.key_operations.emit(writer, &published, now_ns)?;
    let suppressed_delta = presentation
        .gaps_suppressed
        .saturating_sub(state.emitted_suppressed);
    state.emitted_suppressed = presentation.gaps_suppressed;
    let mut payload = pass_payload(report, presentation, &published, fresh, suppressed_delta);
    payload["caller_metadata_events"] = metadata_events.into();
    payload["caller_metadata"] = presentation.caller_metadata.summary.json();
    payload["edge_events"] = edges.emitted.into();
    payload["edge_events_deferred"] = edges.deferred.into();
    payload["instance_events"] = instances.instance_emitted.into();
    payload["instance_events_deferred"] = instances.instance_deferred.into();
    payload["semantic_edge_events"] = instances.edge_emitted.into();
    payload["semantic_edge_events_deferred"] = instances.edge_deferred.into();
    payload["key_operation_events"] = key_operations.emitted.into();
    payload["key_operation_events_deferred"] = key_operations.deferred.into();
    add_unbound_rows(&mut payload, state, presentation);
    if stop {
        payload["final"] = serde_json::Value::Bool(true);
    }
    writer.append("pass_committed", payload, now_ns)?;
    // The queues still waiting after this commit: the totals
    // snapshot of this commit reports them as `deferred`.
    state.last_deferred = DeferredCounts {
        edge_events: edges.deferred as u64,
        instance_events: instances.instance_deferred as u64,
        semantic_edge_events: instances.edge_deferred as u64,
        key_operation_events: key_operations.deferred as u64,
    };
    if !stop {
        emit_totals_if_due(writer, state, report.pass, presentation, now_ns)?;
    }
    Ok(())
}

/// Append the native stop's commit to the event stream: the incarnation
/// events and fresh gaps its final staging produced, then one
/// `pass_committed` marked `final` (it commits after the last pass and
/// scans nothing), so the stream's gap accounting stays exact.
pub(crate) fn emit_stop_events(
    writer: &mut EventWriter,
    state: &mut StreamState,
    events: &[CallerEvent],
    passes: u64,
    presentation: &Presentation,
    now_ns: u64,
) -> Result<(), String> {
    let report = PassReport {
        pass: passes.saturating_sub(1),
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: events.to_vec(),
        timings: crate::timing::StageTimings::new(),
    };
    emit_commit(writer, state, &report, presentation, true, now_ns)
}

/// A native run's observation statement: the lane, its settlement (always
/// `unsettled`, ruling D3), how its retirement ended, and the lifecycle
/// feed's own account (C5.7). Absent in the scan lane, whose document is
/// unchanged.
fn note_native_observation(document: &mut serde_json::Value, summary: &LaneSummary) {
    let observation = &mut document["observation"];
    observation["lane"] = "native".into();
    observation["settlement"] = crate::inventory_capture::SETTLEMENT.into();
    observation["retirement"] = summary.retirement.label().into();
    // C5.11: the attach mechanism, as the classic `attach_mechanisms`
    // spells it, the operator's selection, and any `auto` fallback reason.
    observation["attach"] = serde_json::json!({
        "selection": summary.backend.selection_label(),
        "mechanism": summary.backend.mechanism(),
        "fallback": summary.backend.fallback,
        "scope_filter": summary.backend.scope_filter.label(),
    });
    let lifecycle = &summary.lifecycle;
    observation["lifecycle"] = serde_json::json!({
        "records": lifecycle.records,
        "ring_loss": lifecycle.ring_loss,
        "malformed": lifecycle.malformed,
        "failed_quanta": lifecycle.failed_quanta,
        "recovery_rescans": lifecycle.recovery_rescans,
    });
}

/// A system run's identity statement (D3d): the resolved sweep proof
/// backend and its first finite fallback, or null. Absent under
/// `--pid`/`--cgroup`, whose implicit default loads nothing.
fn note_identity_observation(
    document: &mut serde_json::Value,
    summary: &crate::inspect_system::IdentitySummary,
) {
    document["observation"]["identity"] = summary.json();
}

/// What the interactive dashboard run is over.
struct DashboardRun {
    scope: InventoryRunScope,
    engine_scope: Scope,
    inventory_scope: Option<InventoryScope>,
    cgroup: Option<CgroupDriverState>,
    scope_label: String,
    started_ns: u64,
    max_scan_pids: Option<usize>,
    duration: Option<Duration>,
    json: bool,
    attach_backend: crate::attach::BackendSelection,
    event_interval: Option<Duration>,
}

/// The event stream's view of a pass: the classic cumulative window, on
/// both front ends. The stream must not depend on whether `--dashboard` was
/// given (C5.3 review M2): activity is window-dependent, and C5.4's
/// `edge_observed` records carry it.
fn stream_presentation<S: ProcessSource>(
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Presentation {
    Presentation::capture(
        coordinator,
        scope_label,
        started_ns,
        now_ns,
        coordinator.passes(),
    )
}

/// The dashboard's two views of a pass: the stream's
/// ([`stream_presentation`]) and the display's, whose activity reads
/// through the trailing [`DASHBOARD_ACTIVITY_WINDOW_NS`] (a growing window
/// would pin every historical entry as "recent" forever on screen).
fn dashboard_pass_views<S: ProcessSource>(
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
    semantic: crate::inventory_semantics::SemanticCaptureSummary,
) -> (Presentation, Presentation) {
    let mut display = Presentation::capture_dashboard(
        coordinator,
        scope_label,
        started_ns,
        now_ns,
        coordinator.passes(),
        now_ns,
        DASHBOARD_ACTIVITY_WINDOW_NS,
    );
    display.semantic_capture = semantic;
    let mut stream_view = stream_presentation(coordinator, scope_label, started_ns, now_ns);
    stream_view.semantic_capture = semantic;
    (stream_view, display)
}

/// One dashboard pass on the stream side: the pass's events go out from the
/// classic view ([`stream_presentation`]), never the display's trailing
/// window (C5.3 re-check R2: `edge_observed` carries activity), and only
/// then is the display view handed back for the screen.
#[allow(clippy::too_many_arguments)]
fn dashboard_stream_pass<S: ProcessSource>(
    stream: &mut EventLogState,
    state: &mut StreamState,
    report: &PassReport,
    coordinator: &InventoryCoordinator<S>,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
    semantic: crate::inventory_semantics::SemanticCaptureSummary,
) -> (Presentation, Option<String>) {
    state.last_stream_view = None;
    trim_pass_heap();
    let (stream_view, display_view) =
        dashboard_pass_views(coordinator, scope_label, started_ns, now_ns, semantic);
    let stream_view = Arc::new(stream_view);
    state.last_stream_view = Some(Arc::clone(&stream_view));
    let error = stream.attempt("pass publication", |writer| {
        emit_pass_events(writer, state, report, &stream_view, now_ns)
    });
    (display_view, error)
}

/// Whether a live read must wait: the Joint driver still owes a
/// publication, or the coordinator still holds an unfinished one
/// the driver already abandoned (a held lane owes nothing, but its
/// wedge still refuses a fresh capture). The stream and the
/// dashboard keep their prior bytes; the final reuses its prior
/// view — so a stuck publication degrades the report instead of
/// panicking past the stop.
fn publication_pending_for_view(driver: &ClassicDriver<'_>) -> bool {
    driver.publication_pending() || driver.coordinator.publication_pending()
}

/// The stream view for one pass or stop publication: `None` while
/// a publication pends ([`publication_pending_for_view`]), so the
/// caller emits nothing and the stream keeps its prior bytes and
/// baselines (no commit, no key-operation, caller-event or baseline
/// mutation, no live registry read). Otherwise the fresh view,
/// retained as the prior for later pending views and the finals.
fn stream_view_guarded(
    driver: &ClassicDriver<'_>,
    state: &mut StreamState,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Option<Arc<Presentation>> {
    if publication_pending_for_view(driver) {
        return None;
    }
    // Release the previous view and its pass heap before allocating the
    // next, larger one: a retained prior at the top of the heap pins every
    // freed pass block below it, so malloc_trim cannot compact (the pass
    // heap then staircases up with each growing view).
    state.last_stream_view = None;
    trim_pass_heap();
    let mut presentation = stream_presentation(driver.coordinator, scope_label, started_ns, now_ns);
    presentation.semantic_capture = driver.semantic_summary();
    let presentation = Arc::new(presentation);
    state.last_stream_view = Some(Arc::clone(&presentation));
    Some(presentation)
}

/// Count one terminal-certification unit; true when the stride
/// lapped and the stop source asks to abandon the pass. Certification
/// paces against the same INV-2 stride as fold planning.
fn cert_unit(units: &mut u64, stop: &dyn Fn() -> bool) -> bool {
    *units = units.saturating_add(1);
    #[cfg(test)]
    crate::discovery::engine::inventory_coordinator::test_visit_hook::fire(*units);
    units.is_multiple_of(crate::discovery::engine::inventory_coordinator::FOLD_PLAN_STRIDE)
        && stop()
}

/// What one streaming-wrapper certification pass examined: the shared
/// stride units plus how far each scan reached. Tests trip the wired
/// stop source mid-pass and assert the reach freezes, the carry stays
/// intact, and the resume folds every row exactly once.
#[derive(Default)]
pub(crate) struct CertificationReport {
    /// Stride units counted before the pass stopped or completed.
    pub(crate) units: u64,
    /// Caller IDs copied from the emitted view.
    pub(crate) callers_copied: usize,
    /// The identity index completed (built only for exit candidates).
    pub(crate) identity_built: bool,
    /// Callers certified foldable when the carry stage began.
    pub(crate) certified: usize,
    /// The carry committed (replaced) this pass.
    pub(crate) committed: bool,
    /// Rows the fold retired after the commit.
    pub(crate) retired: u64,
}

/// Retire caller rows the last published pass presentation rendered and
/// whose process is proven ended. The presentation already owns the row's
/// facts; the coordinator only drops state that no later render can need.
/// The final view is captured after this, so every caller still present
/// there keeps its row. Reports how far certification reached, like the
/// explicit-query form below.
fn retire_rendered_callers<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
    subset: Option<&crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset>,
    stream: &EventLogState,
    state: &mut StreamState,
    now_ns: u64,
) -> CertificationReport {
    // The certification below scans and hashes before the fold's own
    // entry gate runs, so it paces against the same live stop query:
    // a stopped pass certifies nothing and notes nothing.
    let stop = coordinator.stop_query();
    retire_rendered_callers_with_stop(coordinator, subset, stream, state, now_ns, stop.as_ref())
}

/// [`retire_rendered_callers`] with an explicit stop query, reporting
/// how far certification reached: tests trip the wired stop source
/// mid-pass through it. The plain entry builds the live query from
/// the wired sources itself.
fn retire_rendered_callers_with_stop<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
    subset: Option<&crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset>,
    stream: &EventLogState,
    state: &mut StreamState,
    now_ns: u64,
    stop: &dyn Fn() -> bool,
) -> CertificationReport {
    let mut report = CertificationReport::default();
    if stop() {
        return report;
    }
    let Some(view) = state.last_stream_view.as_ref() else {
        return report;
    };
    // Every scan below counts through the one shared stride — the
    // caller-ID copy, the membership reads, the identity build with
    // its path-minimum scan, and the carry stage — so a stop abandons
    // the pass within one stride with the coordinator carry untouched.
    let mut units = 0u64;
    let mut ids: Vec<crate::discovery::caller_registry::CallerId> =
        Vec::with_capacity(view.callers.len());
    for caller in view.callers.iter() {
        if cert_unit(&mut units, stop) {
            report.units = units;
            return report;
        }
        ids.push(caller.id);
        report.callers_copied += 1;
    }
    // Fold only callers whose every edge and instance already
    // streamed (or every caller when no log runs): a
    // folded-never-streamed edge or instance would leave the stream
    // silently incomplete. Unstreamed callers wait for the FIFO to
    // serve them, then fold next pass. Exit candidates gate on the
    // exact terminal payload, never on a once-carried digest alone:
    // a stale carried record with a queued exit revision must keep
    // its row until the queued revision lands (the post-fold forget
    // drops the digest and any queued update together). A stop
    // mid-certification abandons the pass: the carry keeps only
    // fully certified rows, and still-eligible rows re-note next
    // pass.
    let foldable: Vec<crate::discovery::caller_registry::CallerId> = if stream.emits() {
        // One per-caller instance index per call, not one scan per
        // candidate: the registry holds instances in one map.
        let mut instances_by_caller: BTreeMap<
            crate::discovery::caller_registry::CallerId,
            Vec<crate::discovery::caller_registry::instance_input::RegistryInstanceId>,
        > = BTreeMap::new();
        for record in coordinator.registry().instances() {
            instances_by_caller
                .entry(record.caller)
                .or_default()
                .push(record.id);
            if cert_unit(&mut units, stop) {
                report.units = units;
                return report;
            }
        }
        // The emitted view's identity index, built once and only when
        // an exit candidate exists: only proven-ended callers pay for
        // exact payload comparisons.
        let mut identities: Option<IdentityIndex<'_>> = None;
        let mut foldable = Vec::new();
        for id in ids {
            if cert_unit(&mut units, stop) {
                report.units = units;
                return report;
            }
            let candidate = coordinator.adapter().record(id).is_some_and(|record| {
                record.retired
                    && matches!(
                        record.lifecycle,
                        crate::discovery::caller_registry::CallerLifecycle::Exited
                            | crate::discovery::caller_registry::CallerLifecycle::ExecRetired
                    )
            });
            if !candidate {
                // Live rows cannot fold this pass; keep the
                // current once-streamed noting so the set still
                // reflects the view. Each membership read counts:
                // an uncounted `all` would scan whole tables past a
                // stop.
                let mut streamed = true;
                for edge in coordinator.registry().edges_of(id) {
                    if cert_unit(&mut units, stop) {
                        report.units = units;
                        return report;
                    }
                    if !state.edges.has_record(id, edge.module) {
                        streamed = false;
                        break;
                    }
                }
                if streamed && let Some(members) = instances_by_caller.get(&id) {
                    for instance in members {
                        if cert_unit(&mut units, stop) {
                            report.units = units;
                            return report;
                        }
                        if !state.instances.has_record(*instance) {
                            streamed = false;
                            break;
                        }
                    }
                }
                if streamed {
                    foldable.push(id);
                }
                continue;
            }
            if identities.is_none() {
                // Two statements: the pacing closure borrows the
                // counter, so it must drop before the abort reads it.
                let built = IdentityIndex::new_counted(view, || cert_unit(&mut units, stop));
                let Some(built) = built else {
                    report.units = units;
                    return report;
                };
                report.identity_built = true;
                identities = Some(built);
            }
            let index = identities.as_ref().expect("built above");
            let mut edges_terminal = true;
            for edge in coordinator.registry().edges_of(id) {
                if cert_unit(&mut units, stop) {
                    report.units = units;
                    return report;
                }
                let terminal = view
                    .edges
                    .binary_search_by_key(&(edge.caller, edge.module), |row| {
                        (row.caller, row.module)
                    })
                    .ok()
                    .is_some_and(|at| {
                        state.edges.terminal_published(
                            edge.caller,
                            edge.module,
                            &view.edges[at],
                            index,
                        )
                    });
                if !terminal {
                    edges_terminal = false;
                    break;
                }
            }
            let mut instances_terminal = true;
            if let Some(members) = instances_by_caller.get(&id) {
                for instance in members {
                    if cert_unit(&mut units, stop) {
                        report.units = units;
                        return report;
                    }
                    let (Some(in_at), Some(edge_at)) = (
                        view.instances
                            .binary_search_by_key(instance, |row| row.id)
                            .ok(),
                        view.semantic_edges
                            .binary_search_by_key(instance, |row| row.instance)
                            .ok(),
                    ) else {
                        instances_terminal = false;
                        break;
                    };
                    if !state.instances.terminal_published(
                        *instance,
                        &view.instances[in_at],
                        &view.semantic_edges[edge_at],
                    ) {
                        instances_terminal = false;
                        break;
                    }
                }
            }
            if edges_terminal && instances_terminal {
                foldable.push(id);
            }
        }
        report.units = units;
        foldable
    } else {
        ids
    };
    // The carry from a credit-deferred pass must not authorize a
    // fold this pass excludes: a caller whose terminal payload changed
    // while its revision waits in the FIFO keeps its row (and its
    // queued update) until the revision lands. Still-eligible rows are
    // re-noted every pass, so a deferred row never strands. The new
    // carry stages locally through the shared stride — an abort
    // discards it with the coordinator carry untouched — and commits
    // wholesale: retain-then-note equalled the certified set exactly,
    // so the assignment changes nothing but the pacing.
    report.certified = foldable.len();
    let mut certified: BTreeSet<crate::discovery::caller_registry::CallerId> = BTreeSet::new();
    for id in foldable.iter() {
        if cert_unit(&mut units, stop) {
            report.units = units;
            return report;
        }
        certified.insert(*id);
    }
    report.units = units;
    coordinator.set_rendered_callers(certified);
    report.committed = true;
    // The fold paces its planning strides against the live stop
    // query (the local flag plus the operator counter, when wired),
    // so a stop delivered mid-fold aborts within one stride.
    let receipt = coordinator.retire_rendered_callers(now_ns, subset);
    report.retired = receipt.retired;
    // Folded rows left the snapshot: drop their stream digests so the
    // emitters stay bounded by live rows.
    for (caller, module) in receipt.folded_edges {
        state.edges.forget(caller, module);
    }
    for instance in receipt.folded_instances {
        state.instances.forget(instance);
    }
    report
}

/// The dashboard pass views: `None` while a publication pends
/// ([`publication_pending_for_view`]), so the caller skips both the
/// stream emit and the display offer and both keep their prior view.
/// Otherwise the display view with its stream error, as
/// [`dashboard_stream_pass`].
fn dashboard_pass_guarded(
    driver: &ClassicDriver<'_>,
    stream: &mut EventLogState,
    state: &mut StreamState,
    report: &PassReport,
    scope_label: &str,
    started_ns: u64,
    now_ns: u64,
) -> Option<(Presentation, Option<String>)> {
    if publication_pending_for_view(driver) {
        return None;
    }
    Some(dashboard_stream_pass(
        stream,
        state,
        report,
        driver.coordinator,
        scope_label,
        started_ns,
        now_ns,
        driver.semantic_summary(),
    ))
}

/// The final report view shared by the classic and dashboard
/// finals: the prior stream view while a publication pends
/// ([`publication_pending_for_view`], with the current lane-side
/// summary, which is not a registry read), so the report reuses the
/// last completed observation instead of a partial live read.
/// Pending without a prior (only before the opening seed, which the
/// run functions always install) falls back to a fresh capture: the
/// stop must still write its report.
fn final_view_guarded(
    driver: &ClassicDriver<'_>,
    state: &StreamState,
    scope_label: &str,
    started_ns: u64,
    ended_ns: u64,
) -> Presentation {
    if publication_pending_for_view(driver)
        && let Some(prior) = state.last_stream_view.as_ref()
    {
        let mut view = (**prior).clone();
        view.semantic_capture = driver.semantic_summary();
        // Terminal pre-arm rows are a pure coordinator read, not a
        // registry publication: the hook already ended the watches, so
        // the pending final shows them terminal, like every fresh final.
        view.prearm = driver.coordinator.prearm_rows();
        return view;
    }
    let mut presentation = Presentation::capture(
        driver.coordinator,
        scope_label,
        started_ns,
        ended_ns,
        driver.coordinator.passes(),
    );
    presentation.semantic_capture = driver.semantic_summary();
    presentation
}

/// With no `--duration` the dashboard runs until a key or a signal: its
/// loop clock gets a deadline it never reaches.
const DASHBOARD_UNBOUNDED: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

/// The observation deadline for a `--duration` window. `checked_add`
/// like the classic wait (`run.rs`): a window that overflows the clock
/// degrades to no deadline instead of panicking. Unreachable via the
/// CLI (`parse_duration` bounds every duration); the classic path reads
/// no deadline as a single snapshot, the dashboard as its unbounded
/// sentinel below.
fn deadline_for_duration(duration: Option<Duration>) -> Option<Instant> {
    duration.and_then(|window| Instant::now().checked_add(window))
}

/// The dashboard's unbounded deadline: a century out, `checked_add`
/// like every other clock addition here (the fallback mirrors the
/// classic settlement deadline and is unreachable on a supported
/// host — a century never overflows the clock).
fn unbounded_dashboard_deadline() -> Instant {
    Instant::now()
        .checked_add(DASHBOARD_UNBOUNDED)
        .unwrap_or_else(Instant::now)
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
fn run_dashboard(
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
        scan_seal_settle: ScanSealSettle::default(),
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
        now: &Instant::now,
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
    let identity_summary = identity_shared.as_ref().map(|shared| {
        shared
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .summary()
    });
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
fn dashboard_account_lines(passes: u64, account: &DisplayAccount) -> Vec<String> {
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
fn dashboard_stderr_line(account: &DisplayAccount) -> String {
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
fn attach_note_text(note: &crate::discovery::inventory_attach_set::AttachDecisionNote) -> String {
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
fn is_attach_progress_line(line: &str) -> bool {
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
fn is_handle_table_progress_line(line: &str) -> bool {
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
fn dashboard_visible_lines(lines: &[String], verbose: bool) -> Vec<&String> {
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
const ADMITTED_EVENTS_SHOWN_PER_PASS: usize = 8;

/// Per-pass progress lines (stdout stays parseable): what the pass
/// scanned, which caller incarnations turned over, and what the pass
/// cost — gaps, budget refusals, and suppressed gaps are reported, so a
/// refused or partial run can never look clean. ONE computation with
/// two sinks: stderr on the classic path, the sanitized log tail on
/// the dashboard (which must never scribble beside its screen).
fn progress_lines<Source: ProcessSource>(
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
fn final_gap_line(presentation: &Presentation) -> Option<String> {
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

fn caller_json(
    caller: &crate::inventory_present::CallerView,
    metadata: &crate::caller_metadata::runtime::MetadataFrame,
) -> serde_json::Value {
    let record = caller;
    // Private native image values never render: the schema requires a new
    // allowlist row for non-null values, so both authority variants emit
    // null snapshot keys.
    let (task_cookie, exec_id) = match record.authority {
        ImageAuthority::NativeExact { .. } | ImageAuthority::ScanPinned => {
            (serde_json::Value::Null, serde_json::Value::Null)
        }
    };
    let exe = record.exe.as_ref().map(|exe| {
        serde_json::json!({
            "dev": exe.dev,
            "ino": exe.ino,
            "mtime_secs": exe.mtime_secs,
            "mtime_nanos": exe.mtime_nanos,
            "path": exe.path,
        })
    });
    let launched_by: Vec<serde_json::Value> = collapse_launcher_chain(&record.launched_by)
        .iter()
        .map(|(ancestor, folded)| {
            let mut item = serde_json::json!({
                "pid": ancestor.pid,
                "start_time": ancestor.start_time,
                "exe": ancestor.exe,
            });
            if let Some(label) = ancestor.label.as_deref() {
                item["label"] = serde_json::Value::from(label);
            }
            if let Some(reason) = ancestor.exe_gap {
                item["exe_gap"] = serde_json::Value::from(reason);
            }
            if *folded > 0 {
                item["folded"] = serde_json::Value::from(*folded);
            }
            item
        })
        .collect();
    let launched_by_gap = record.launcher_gap.as_ref().map(|gap| {
        serde_json::json!({
            "subject": gap.subject,
            "reason": gap.reason,
        })
    });
    let mut value = serde_json::json!({
        "id": record.id.label(),
        "pid": record.pid,
        "start_time": record.start_time,
        "start_time_unit": "clock_ticks_since_boot",
        "incarnation": record.incarnation,
        "launched_by": launched_by,
        "launched_by_gap": launched_by_gap,
        "launched_by_origin": record.launched_by_origin.label(),
        "launched_by_unit": record.launched_by_unit,
        "image": {
            "authority": record.authority.label(),
            "task_cookie": task_cookie,
            "exec_id": exec_id,
            "exe": exe,
            "exec_observed": record.exec_observed,
        },
        "lifecycle": record.lifecycle.label(),
        "lifecycle_reason": record.lifecycle_reason,
        "first_seen_ns": record.first_seen_ns,
        "last_seen_ns": record.last_seen_ns,
        "retired": record.retired,
    });
    if let Some(metadata) = metadata.metadata(record.id) {
        value["metadata"] = serde_json::to_value(metadata).expect("finite metadata");
    }
    if let Some(hint) = record.app_hint.as_ref() {
        value["app_hint"] = serde_json::json!({
            "value": hint.value,
            "source": hint.source.label(),
        });
    }
    value
}

/// One `--prearm-module` input's report row (additive within v1):
/// the operator spelling, the pinned file's identity, whether any
/// scope member maps it, and the 6.13 interval keys merged from this
/// lane's own attach stamps. The watch value reuses the frozen
/// `PrearmWatch` shape (`since_ns` always present, `until_ns` /
/// `ended_by` / `changed` omitted when unset); `sha256` and
/// `attached_at_ns` render null when unknown; `unobserved_windows` is
/// absent when undisclosed (never-mapped pre-arm, unattached modules)
/// — an explicitly empty list would read as exact, which no producer
/// in this packet claims.
fn prearm_json(
    row: &crate::discovery::engine::inventory_coordinator::PrearmReportRow,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "path": row.path,
        "identity": {
            "device": {"major": row.dev.0, "minor": row.dev.1},
            "inode": row.ino,
            "sha256": row.sha256,
        },
        "mapped": row.mapped,
        "watch": row.watch.as_ref().map(|watch| {
            serde_json::to_value(watch).expect("a pre-arm watch interval serializes")
        }),
        "attached_at_ns": row.attached_at_ns,
    });
    if let Some(windows) = row.unobserved_windows.as_ref() {
        value["unobserved_windows"] =
            serde_json::to_value(windows).expect("unobserved windows serialize");
    }
    value
}

fn module_json(module: &crate::inventory_present::ModuleView) -> serde_json::Value {
    let record = module;
    let sha256 = record
        .sha256
        .clone()
        .map(serde_json::Value::from)
        .unwrap_or(serde_json::Value::Null);
    let mut value = serde_json::json!({
        "id": record.id.label(),
        "paths": record.paths.iter().collect::<Vec<_>>(),
        "identity": {
            "device": {"major": record.device_major, "minor": record.device_minor},
            "inode": record.inode,
            "sha256": sha256,
            "build_id": record.build_id,
            "source": record.identity_source,
        },
        "admission": {
            "state": record.admission.label(),
            "class": record.admission_class,
            "endpoints": record.admission_endpoints,
            "reasons": record.admission_reasons,
            "note": if record.admission_class.as_deref() == Some("operator") {
                crate::inspect_system::COUNT_MANIFEST_NOTE
            } else {
                crate::inspect_system::SCAN_ONLY_NOTE
            },
            // Additive (v1): admission-state changes after the first
            // verdict, in order; `[]` while the first verdict stands.
            "history": record.admission_history.iter().map(|change| serde_json::json!({
                "from": change.from.label(),
                "to": change.to.label(),
                "at_ns": change.at_ns,
            })).collect::<Vec<_>>(),
        },
        "lifecycle": record.lifecycle.label(),
        "unloaded_observed": record.unloaded_observed,
        "unbound_use": record.unbound_use.as_ref().map(|unbound| {
            let pids = unbound.pids_sorted();
            serde_json::json!({
                "first_ns": unbound.first_ns,
                "rows": unbound.rows,
                "reasons": unbound.reasons,
                "entries": unbound.entries,
                "images": unbound.images(),
                "images_saturated": unbound.images_saturated,
                "pids": pids.iter().map(|pid| serde_json::json!({
                    "pid_host": pid.pid_host,
                    "first_call_ns": pid.first_call_ns,
                })).collect::<Vec<_>>(),
                "pids_dropped": unbound.pids_dropped,
                "executables": pids.iter().map(|pid| {
                    // The EXEC-joined kernel word, published decoded like
                    // `modules[].identity.device` — never the raw word and
                    // never the stat-domain `callers[].image.exe.dev`.
                    let device =
                        p11scope_manifest::maps::Device::from_kdev(pid.exe.dev);
                    serde_json::json!({
                        "exe": pid.exe.path,
                        "dev": {"major": device.major, "minor": device.minor},
                        "ino": pid.exe.ino,
                        "resolution": pid.exe.resolution.json_label(),
                        "identity_ambiguous": pid.exe.identity_ambiguous(),
                        "identity_candidates": pid.exe.identity_candidates,
                        "pid_host": pid.pid_host,
                        "first_call_ns": pid.first_call_ns,
                        "calls_at_least": pid.calls_at_least,
                    })
                }).collect::<Vec<_>>(),
            })
        }),
        // Additive (v1): observed `C_Initialize` returns since the
        // semantic lane sealed, with the judged verdict.
        "initialize": {
            "calls": record.init.calls,
            "ok": record.init.ok,
            "already_initialized": record.init.already_initialized,
            "last_error_rv": record.init.last_error_rv.as_ref().map(|error| serde_json::json!({
                "rv": error.rv,
                "rv_hex": error.rv_hex,
                "name": error.name,
            })),
            "status": record.init.status,
            "detail": record.init.detail,
        },
        // Additive (v1, v0.8.0): this module's folded departed
        // callers (their edges and instances left the snapshot).
        // `null` until the first fold.
        "departed_use": record.departed_use.as_ref().map(departed_use_json),
    });
    // Additive (v1, Task 7 section version 8): completed `C_GetInfo`
    // facts for this module. Absent without a completed call.
    if let Some(info) = &record.provider_info {
        value["provider_info"] = crate::inventory_provider_info::provider_info_json(info);
    }
    value
}

/// One module's departed aggregate: per-module truth (one caller's
/// edges at several modules fold into each, so caller counts may
/// name one caller twice; budgets count each caller once). Counts
/// sum, distributions count per variant, mechanism rows keep the
/// edge-row shape with unioned provenance, operations keep the edge
/// keys with the settlement accounted, identities name the folded
/// callers up to the shared bounds.
fn departed_use_json(
    departed: &crate::discovery::caller_registry::DepartedUse,
) -> serde_json::Value {
    let mechanisms = if departed.mechs.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(
            departed
                .mechs
                .iter()
                .map(|(id, row)| {
                    serde_json::json!({
                        "mechanism": id,
                        "mechanism_hex": format!("0x{id:x}"),
                        "name": crate::mechanism_names::mechanism_name(*id),
                        "operations": row.ops.iter().copied().collect::<Vec<_>>(),
                        "calls": row.calls,
                        "errors": row.errors,
                        "last_seen_ns": row.last_seen_ns,
                        "evidence": {
                            "functions": row.functions.iter().cloned().collect::<Vec<_>>(),
                            "returns": row.returns.iter().map(|rv| serde_json::json!({
                                "rv": rv,
                                "rv_hex": format!("0x{rv:x}"),
                                "name": crate::semantics_edge::rv_name(*rv),
                            })).collect::<Vec<_>>(),
                            "truncated": row.truncated,
                        },
                    })
                })
                .collect(),
        )
    };
    let operations = if departed.has_claims {
        let ops = &departed.operations;
        serde_json::json!({
            "calls": ops.calls,
            "started": ops.started,
            "completed": ops.completed,
            "cancelled": ops.cancelled,
            "failed": ops.failed,
            "unknown": ops.unknown,
            "orphans": ops.orphans,
            "dropped": ops.dropped,
            "last_seen_ns": ops.last_seen_ns,
            "active": [],
            "evidence": {
                "state_reconciliations": ops.evidence.state_reconciliations,
                "session_cancel_ambiguities": ops.evidence.session_cancel_ambiguities,
                "session_cancel_unknown_flags": ops.evidence.session_cancel_unknown_flags,
                "operation_state_imports": ops.evidence.operation_state_imports,
                "auth_state_ambiguities": ops.evidence.auth_state_ambiguities,
                "semantic_capture_failures": ops.evidence.semantic_capture_failures,
                "async_duplicates": ops.evidence.async_duplicates,
                "async_evictions": ops.evidence.async_evictions,
                "unmatched_closes": ops.evidence.unmatched_closes,
            },
            "settled_machines": ops.settled_machines,
            "settled_pending": ops.settled_pending,
            "settled_detached": ops.settled_detached,
            "settled_open": ops.settled_open,
            "settled_active": ops.settled_active.iter().map(|((category, state), count)| {
                serde_json::json!({
                    "category": category,
                    "state": state,
                    "count": count,
                })
            }).collect::<Vec<_>>(),
            "settled_active_overflow": ops.settled_active_overflow,
        })
    } else {
        serde_json::Value::Null
    };
    serde_json::json!({
        "first_ns": departed.first_ns,
        "callers": departed.callers,
        "edges": departed.edges,
        "entries": {
            "count": departed.entries,
            "saturated": departed.entries_saturated,
            "first_min_ns": departed.entries_first_min_ns,
            "last_max_ns": departed.entries_last_max_ns,
            "in_flight": departed.entries_in_flight,
            "logical": departed.logical_entries,
            "forwarding": departed.forwarding_entries,
            "observation": departed.entry_observation.iter().map(|(label, count)| (label.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "coverage": {
                "counted": departed.coverage_counted,
                "witnessed": departed.coverage_witnessed,
                "watched_no_use": departed.coverage_watched_no_use,
                "lossy": departed.coverage_lossy,
                "pid_exit": departed.coverage_pid_exit,
                "unknown": departed.coverage_unknown.iter().map(|(code, count)| (code.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
                "since_min_ns": departed.coverage_since_min_ns,
                "until_max_ns": departed.coverage_until_max_ns,
                "first_min_ns": departed.coverage_first_min_ns,
            },
        },
        "mapping": {
            "state": {
                "mapped": departed.mapping_mapped,
                "ended": departed.mapping_ended,
                "uncertain": departed.mapping_uncertain,
            },
            "evidence": {
                "deep_scan": departed.mapping_deep_scan,
                "maps_match": departed.mapping_maps_match,
            },
            "interruptions": departed.mapping_interruptions,
            "first_min_ns": departed.mapping_first_min_ns,
            "last_max_ns": departed.mapping_last_max_ns,
            "reasons": departed.mapping_reasons.iter().map(|(reason, count)| (reason.clone(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "reasons_overflow": departed.mapping_reasons_overflow,
        },
        "semantics": {
            "labels": departed.semantic_labels.iter().map(|(label, count)| (label.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
        },
        "mechanisms": mechanisms,
        "mechanisms_overflow": {
            "mechs": departed.mechs_overflow,
            "calls": departed.mechs_overflow_calls,
            "errors": departed.mechs_overflow_errors,
        },
        "operations": operations,
        "instances": {
            "folded": departed.instances_folded,
            "observed": departed.instances_observed,
            "uncertain": departed.instances_uncertain,
            "retired": departed.instances_retired,
            "settled_live": departed.instances_settled_live,
            "reasons": departed.instance_reasons.iter().map(|(reason, count)| (reason.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "null_reasons": departed.instance_null_reasons,
            "first_min_ns": departed.instance_first_min_ns,
            "last_max_ns": departed.instance_last_max_ns,
            "api_returns": departed.instance_api_returns,
            "api_returns_saturated_rows": departed.instance_api_returns_saturated_rows,
            "historical_only_returns": departed.instance_historical_only_returns,
            "lossy_rows": departed.instance_lossy_rows,
            "loss_reasons": departed.instance_loss_reasons.iter().map(|(reason, count)| (reason.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
        },
        "identities": departed.identities.values().map(|identity| {
            let exe = identity.exe.as_ref().map(|exe| {
                serde_json::json!({
                    "dev": exe.dev,
                    "ino": exe.ino,
                    "mtime_secs": exe.mtime_secs,
                    "mtime_nanos": exe.mtime_nanos,
                    "path": exe.path,
                })
            });
            serde_json::json!({
                "caller": identity.caller.label(),
                "pid": identity.pid,
                "start_time": identity.start_time,
                "incarnation": identity.incarnation,
                "exe": exe,
                "authority": identity.authority.label(),
                "lifecycle": identity.lifecycle.label(),
                "lifecycle_reason": identity.lifecycle_reason,
                "first_seen_ns": identity.first_seen_ns,
                "last_seen_ns": identity.last_seen_ns,
                "exec_observed": identity.exec_observed,
                "metadata_status": identity.metadata_status.map(|status| status.label()),
            })
        }).collect::<Vec<_>>(),
        "identities_saturated": departed.identities_saturated,
        "identities_dropped": departed.identities_dropped,
        "folded_instances": departed.folded_instances.iter().map(|(instance, caller)| {
            serde_json::json!({
                "id": instance.label(),
                "caller": caller.label(),
            })
        }).collect::<Vec<_>>(),
        "folded_instances_saturated": departed.folded_instances_saturated,
        "folded_instances_dropped": departed.folded_instances_dropped,
    })
}

pub(crate) fn edge_json(edge: &crate::inventory_present::EdgeView) -> serde_json::Value {
    serde_json::json!({
        "caller": edge.caller.label(),
        "module": edge.module.label(),
        "mapping": {
            "state": edge.mapping.label(),
            "evidence": edge.mapping_evidence.label(),
            "reason": edge.mapping_reason,
            "first_seen_ns": edge.mapping_first_seen_ns,
            "last_seen_ns": edge.mapping_last_seen_ns,
            "interruptions": edge.mapping_interruptions,
        },
        "entries": {
            "count": edge.entry_count,
            "saturated": edge.entry_saturated,
            "cap": crate::discovery::caller_registry::MAX_EDGE_ENTRY_COUNT,
            "first_seen_ns": edge.entry_first_seen_ns,
            "last_seen_ns": edge.entry_last_seen_ns,
            "in_flight": edge.entry_in_flight,
            "observation": edge.entry_observation,
            "coverage": coverage_json(&edge.coverage),
        },
        // S1: the summary label (`observed`, or the `unknown` reason),
        // plus — only when the edge holds claims — the mechanism rows
        // and operation aggregates. Unknown edges keep the exact U0
        // label with null details, never an invented state.
        "semantics": edge.semantics.label,
        "mechanisms": mechanisms_json(&edge.semantics.mechanisms),
        "operations": operations_json(edge.semantics.operations.as_ref()),
    })
}

pub(crate) fn instance_json(
    instance: &crate::inventory_present::InstanceView,
) -> serde_json::Value {
    serde_json::json!({
        "id": instance.id.label(), "caller": instance.caller.label(),
        "module": instance.module.label(), "state": instance.state.label(),
        "reason": instance.reason, "first_seen_ns": instance.first_seen_ns,
        "last_seen_ns": instance.last_seen_ns,
    })
}

pub(crate) fn instance_semantic_json(
    edge: &crate::inventory_present::InstanceSemanticView,
) -> serde_json::Value {
    serde_json::json!({
        "caller": edge.caller.label(), "module": edge.module.label(),
        "instance": edge.instance.label(),
        "entries": { "unit": "api_entries", "count": null, "observation": "unavailable" },
        "api_returns": { "unit": "api_returns", "count": edge.api_returns,
            "saturated": edge.saturated, "historical_only_returns": edge.historical_only_returns },
        "semantics": edge.semantics.label,
        "mechanisms": mechanisms_json(&edge.semantics.mechanisms),
        "operations": operations_json(edge.semantics.operations.as_ref()),
        "coverage": { "lossy": edge.lossy, "reasons": edge.reasons },
    })
}

/// Additive (v1) per-edge usage coverage: the state, its instants
/// (`since_ns` for counted and watched, `until_ns` for a watch that
/// ended — the last proven-clean instant — and `first_ns` for
/// witnessed), the lossy flag (counted only; `null` otherwise), and —
/// for unknown — the reason code plus its detail. Every key is always
/// present (`null` when it does not apply), so consumers see one shape.
fn coverage_json(coverage: &UseCoverage) -> serde_json::Value {
    let (since_ns, until_ns, first_ns, lossy, reason, detail) = match coverage {
        UseCoverage::Counted {
            since_ns,
            lossy,
            pid_exit,
        } => (
            Some(*since_ns),
            None,
            None,
            Some(*lossy),
            None,
            pid_exit.then_some("the PID target exited"),
        ),
        UseCoverage::Witnessed { first_ns } => (None, None, Some(*first_ns), None, None, None),
        UseCoverage::WatchedNoUse { since_ns, until_ns } => {
            (Some(*since_ns), *until_ns, None, None, None, None)
        }
        UseCoverage::Unknown(reason) => {
            (None, None, None, None, Some(reason.code()), reason.detail())
        }
    };
    serde_json::json!({
        "state": coverage.state(),
        "since_ns": since_ns,
        "until_ns": until_ns,
        "first_ns": first_ns,
        "lossy": lossy,
        "reason": reason,
        "detail": detail,
    })
}

/// S1 mechanism rows: verbatim ids (+ hex), registered names (null
/// for vendor/unregistered ids), operation categories, counts,
/// recency, and provenance. `null` when no mechanism was attributed
/// (unknown edges, or operation-only evidence) — never `[]`-as-fact.
fn mechanisms_json(mechanisms: &[crate::inventory_present::MechanismView]) -> serde_json::Value {
    if mechanisms.is_empty() {
        return serde_json::Value::Null;
    }
    serde_json::Value::Array(
        mechanisms
            .iter()
            .map(|mech| {
                serde_json::json!({
                    "mechanism": mech.id,
                    "mechanism_hex": format!("0x{:x}", mech.id),
                    "name": mech.name,
                    "operations": mech.operations,
                    "calls": mech.calls,
                    "errors": mech.errors,
                    "last_seen_ns": mech.last_seen_ns,
                    "evidence": {
                        "functions": mech.functions,
                        "returns": mech.returns.iter().map(|rv| serde_json::json!({
                            "rv": rv,
                            "rv_hex": format!("0x{rv:x}"),
                            "name": crate::semantics_edge::rv_name(*rv),
                        })).collect::<Vec<_>>(),
                        "truncated": mech.truncated,
                    },
                })
            })
            .collect(),
    )
}

/// S1 operation aggregates: separate API-call and operation counts,
/// explicit end states, unknown-origin orphans, bound refusals, and
/// the live machines. `null` exactly when the edge holds no claims.
fn operations_json(
    operations: Option<&crate::inventory_present::OperationsView>,
) -> serde_json::Value {
    let Some(operations) = operations else {
        return serde_json::Value::Null;
    };
    serde_json::json!({
        "calls": operations.calls,
        "started": operations.started,
        "completed": operations.completed,
        "cancelled": operations.cancelled,
        "failed": operations.failed,
        "unknown": operations.unknown,
        "orphans": operations.orphans,
        "dropped": operations.dropped,
        "last_seen_ns": operations.last_seen_ns,
        "active": operations.active.iter().map(|op| serde_json::json!({
            "category": op.category,
            "state": op.state,
            "count": op.count,
        })).collect::<Vec<_>>(),
        "evidence": {
            "state_reconciliations": operations.evidence.state_reconciliations,
            "session_cancel_ambiguities": operations.evidence.session_cancel_ambiguities,
            "session_cancel_unknown_flags": operations.evidence.session_cancel_unknown_flags,
            "operation_state_imports": operations.evidence.operation_state_imports,
            "auth_state_ambiguities": operations.evidence.auth_state_ambiguities,
            "semantic_capture_failures": operations.evidence.semantic_capture_failures,
            "async_duplicates": operations.evidence.async_duplicates,
            "async_evictions": operations.evidence.async_evictions,
            "unmatched_closes": operations.evidence.unmatched_closes,
        },
    })
}

/// Render the published snapshot as `p11scope/inventory/v1` from the
/// ONE presentation model. Every edge endpoint resolves: a dangling
/// reference is a coordinator bug, and the debug assertion names it
/// instead of emitting a partial document. Generic over the process
/// source so scripted scale workloads render through this same path —
/// never a second renderer. Test-gated: the in-crate harness renders
/// through here; production captures once and renders JSON, snapshot,
/// dashboard, and stream from the shared [`Presentation`].
#[cfg(test)]
pub(crate) fn render_json<Source: ProcessSource>(
    coordinator: &InventoryCoordinator<Source>,
    scope_label: &str,
    started_ns: u64,
    ended_ns: u64,
    passes: u64,
) -> serde_json::Value {
    let presentation =
        Presentation::capture(coordinator, scope_label, started_ns, ended_ns, passes);
    render_json_from_presentation(&presentation)
}

/// Stages the scope-level `pid namespace` gap when `/proc` PIDs are not
/// the kernel's (nested observer or foreign `/proc`); it publishes with the
/// first pass, so the snapshot and the event stream carry it alike.
fn stage_numbering_gap<S: ProcessSource>(
    coordinator: &mut InventoryCoordinator<S>,
    numbering: &crate::pidns::PidNumbering,
) {
    if let Some((subject, reason)) = crate::pidns::numbering_gap(numbering) {
        coordinator.note_scope_gap(subject.to_string(), reason);
    }
}

/// The JSON document from an already-captured presentation: the same
/// bytes `render_json` emits, callable wherever a snapshot is already
/// in hand (dashboard agreement checks, event emission).
pub(crate) fn render_json_from_presentation(presentation: &Presentation) -> serde_json::Value {
    debug_assert!(
        presentation.edges.iter().all(|edge| presentation
            .callers
            .iter()
            .any(|caller| caller.id == edge.caller)),
        "every rendered edge caller resolves in the presentation"
    );
    // A row's `caller` names a `callers[]` row or is null: a caller
    // folded out of the inventory (departed fold) keeps its pid and its
    // row, never a dangling caller id (v0.7.2 C1).
    let listed: std::collections::BTreeSet<_> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .collect();
    let listed_label = |caller: Option<crate::discovery::caller_registry::CallerId>| {
        caller
            .filter(|id| listed.contains(id))
            .map(|caller| caller.label())
    };
    let gaps: Vec<serde_json::Value> = presentation
        .gaps
        .iter()
        .map(|gap| {
            serde_json::json!({
                "caller": listed_label(gap.caller),
                "module": gap.module.map(|module| module.label()),
                "pid": gap.pid,
                "subject": gap.subject,
                "reason": gap.reason,
                "budget": gap.budget.map(|refusal| serde_json::json!({
                    "resource": refusal.resource,
                    "limit": refusal.limit,
                    "requested": refusal.requested,
                })).unwrap_or(serde_json::Value::Null),
                "repeats": gap.repeats,
            })
        })
        .collect();
    let mut document = serde_json::json!({
        "schema": DOC_ID,
        "caller_metadata": presentation.caller_metadata.summary.json(),
        "scope": presentation.scope_label,
        "clock": {
            "basis": crate::discovery::caller_registry::CLOCK_BASIS,
            "unit": crate::discovery::caller_registry::CLOCK_UNIT,
        },
        "observation": {
            "started_ns": presentation.started_ns,
            "ended_ns": presentation.ended_ns,
            "passes": presentation.passes,
            "usage_feed": presentation.usage_feed,
            "native_witnesses": native_witnesses_json(presentation),
            "semantic_capture": presentation.semantic_capture.json(),
        },
        "budgets": budgets_json(&presentation.budgets),
        "callers": presentation.callers.iter().map(|caller| caller_json(caller, &presentation.caller_metadata)).collect::<Vec<_>>(),
        "modules": presentation.modules.iter().map(module_json).collect::<Vec<_>>(),
        "prearm": presentation.prearm.iter().map(prearm_json).collect::<Vec<_>>(),
        "edges": presentation.edges.iter().map(edge_json).collect::<Vec<_>>(),
        "instances": presentation.instances.iter().map(instance_json).collect::<Vec<_>>(),
        "semantic_edges": presentation.semantic_edges.iter().map(instance_semantic_json).collect::<Vec<_>>(),
        "object_observations": crate::key_operation_projection::object_observations_json(&presentation.object_observations),
        "gaps": gaps,
        "gaps_suppressed": presentation.gaps_suppressed,
        // Additive (v1, DR-K8S-2): caller PIDs are this observer's /proc
        // numbering; the kernel's are the initial namespace's.
        "pid_namespace": crate::pidns::PidNamespaceEvidence::of(crate::pidns::numbering()),
    });
    // Additive (v1, Task 7 section version 8): the joined
    // provider/token/mechanism projection. Emitted exactly when Task 7
    // content is present.
    if let Some(observations) = &presentation.provider_observations
        && !observations.is_empty()
    {
        document["provider_observations"] =
            crate::inventory_provider_info::provider_observations_json(observations);
    }
    // Additive (v1, v0.7.2): typed non-loss rows (a recovered activation
    // delay, a scheduling demotion, an oversized fold kept unfolded).
    // They never count toward PARTIAL; `gaps` keeps every loss row.
    // Omitted when there are none.
    if !presentation.notes.is_empty() || presentation.notes_suppressed > 0 {
        document["notes"] = presentation
            .notes
            .iter()
            .map(|note| {
                serde_json::json!({
                    "kind": note.kind.label(),
                    "caller": listed_label(note.caller),
                    "module": note.module.map(|module| module.label()),
                    "pid": note.pid,
                    "subject": note.subject,
                    "reason": note.reason,
                    "repeats": note.repeats,
                })
            })
            .collect::<serde_json::Value>();
        document["notes_suppressed"] = presentation.notes_suppressed.into();
    }
    // Additive (v0.6.0): files skipped by `--exclude-module`, a declared
    // operator choice, never a loss. Omitted when empty.
    if !presentation.excluded_modules.is_empty() {
        document["excluded_modules"] =
            serde_json::to_value(&presentation.excluded_modules).unwrap_or_default();
    }
    if !presentation.unmatched_excludes.is_empty() {
        document["unmatched_excludes"] =
            serde_json::to_value(&presentation.unmatched_excludes).unwrap_or_default();
    }
    // Additive: `--forwarding-module` inputs that matched no mapped
    // file, in operator order. Omitted when empty.
    if !presentation.unmatched_forwarding.is_empty() {
        document["unmatched_forwarding"] =
            serde_json::to_value(&presentation.unmatched_forwarding).unwrap_or_default();
    }
    // Additive: `--module` inputs that matched no mapped file, in
    // operator order. Omitted when empty.
    if !presentation.unmatched_modules.is_empty() {
        document["unmatched_modules"] =
            serde_json::to_value(&presentation.unmatched_modules).unwrap_or_default();
    }
    // Additive: audit-subject telemetry (staging marks, audits and
    // refusals split by the first running re-arm). Omitted when the
    // run observed nothing. Counts only, never authority.
    if let Some(subjects) = &presentation.joint_audit_subjects {
        document["joint_audit_subjects"] = serde_json::json!({
            "marks": subjects.marks,
            "audits": subjects.audits,
            "refusals_before_first_rearm": subjects.refusals_before_first_rearm,
            "refusals_after_first_rearm": subjects.refusals_after_first_rearm,
        });
    }
    // Additive (B17 leg 2): the staged reload disclosure, absent without
    // a producer. One call site; the helper owns the shape.
    crate::inventory_present::reload_disclosure::insert_reload_disclosure_json(
        &mut document,
        presentation,
    );
    // Additive (v1): logical vs forwarding-layer entry totals. Provider
    // edges, plus the layer edges of callers with no entries at any
    // non-closure module or with a refused backend, are logical;
    // closure-array edges of provider-active callers without a refused
    // backend observe those same calls from the forwarding layer and are
    // never summed into logical.
    {
        let (logical, forwarding) = crate::inventory_present::layer_entry_totals(presentation);
        document["layer_totals"] = serde_json::json!({
            "logical_entries": logical,
            "forwarding_entries": forwarding,
        });
    }
    document
}

/// The native binder census (Task 6 C4): every witness row once, bound to a
/// caller incarnation or unbound with its reason, plus rows still waiting
/// for their lifecycle horizon and rows that failed validation. All zero in
/// the scan lane. The unbound ratio is `unbound / rows`.
fn native_witnesses_json(
    presentation: &crate::inventory_present::Presentation,
) -> serde_json::Value {
    let census = &presentation.native_witnesses;
    let placement = presentation.witness_placement;
    serde_json::json!({
        "placement": {
            "edge": placement.edge,
            "module": placement.module,
            "ambiguous": placement.ambiguous,
            "unresolved": placement.unresolved,
        },
        "rows": census.rows,
        "bound": census.bound,
        "unbound": census.unbound_total(),
        "pending": census.pending,
        "integrity": census.integrity,
        "unbound_reasons": census
            .unbound
            .iter()
            .map(|(reason, count)| (reason.code().to_string(), serde_json::json!(count)))
            .collect::<serde_json::Map<_, _>>(),
        "unbound_images": presentation.unbound_images,
        "unbound_images_saturated": presentation.unbound_images_saturated,
        "identity_unavailable": presentation.identity_unavailable_refused,
        "identity_budget_exhausted": presentation.identity_budget_exhausted,
    })
}

/// Every budgeted resource with its own limit, occupancy source, and
/// loss counter. Semantic state renders its real occupancy: zero with
/// `withheld` status while the scan lane runs alone, held states with
/// `observed` status once the semantic feed materializes any.
fn budgets_json(budgets: &crate::inventory_present::BudgetView) -> serde_json::Value {
    let resources = &budgets.instance_semantic_resources;
    let charges = resources.charges;
    let usage = resources.occupancy;
    serde_json::json!({
        "callers": {
            "limit": budgets.callers_limit,
            "occupied": budgets.callers_occupied,
            "refused": budgets.callers_refused,
            // Additive (v1, v0.8.0): proven-exited caller rows retired
            // after a presentation rendered them. Their counts are in
            // the aggregate, not silently lost; the rows no longer
            // appear in `callers[]`.
            "retired": budgets.callers_retired,
            // Additive (v1, v0.8.0): of those, rows that folded
            // attributed calls, counted once per caller. The
            // remainder exited without attributed calls.
            "retired_with_calls": budgets.callers_retired_with_calls,
            // Additive (v1, v0.8.0): late mapping notes refused for a
            // retired caller incarnation. Counted, never silently
            // merged into a fresh caller row.
            "late_refused": budgets.callers_late_refused,
        },
        "modules": {
            "limit": budgets.modules_limit,
            "occupied": budgets.modules_occupied,
            "refused": budgets.modules_refused,
        },
        "edges": {
            "limit": budgets.edges_limit,
            "occupied": budgets.edges_occupied,
            "refused": budgets.edges_refused,
            // Additive (v1, v0.8.0): edge rows folded into the
            // per-module departed aggregate with their entries.
            "folded": budgets.edges_folded,
            "folded_entries": budgets.edges_folded_entries,
        },
        "endpoints": {
            "limit": budgets.endpoints_limit,
            "occupied": budgets.endpoints_occupied,
            "refused": budgets.endpoints_refused,
        },
        // Additive (v1): the run's Inventory attach set — the
        // capture-lifetime endpoint budget its admission verdicts are
        // judged against, and the endpoints it holds.
        "inventory_endpoints": {
            "limit": budgets.inventory_endpoints_limit,
            "occupied": budgets.inventory_endpoints_occupied,
            "refused": budgets.inventory_endpoints_refused,
        },
        "inventory_attach_modules": {
            "limit": budgets.inventory_modules_limit,
            "occupied": budgets.inventory_modules_occupied,
            "refused": budgets.inventory_modules_refused,
        },
        "counters": {
            "cap": crate::discovery::caller_registry::MAX_EDGE_ENTRY_COUNT,
            "observed_edges": budgets.counters_observed,
            "saturated_edges": budgets.counters_saturated,
        },
        "semantic_state": {
            "limit": budgets.semantic_limit,
            "occupied": budgets.semantic_occupied,
            "status": crate::inventory_present::semantic_status(budgets),
            "unknown_edges": budgets.semantic_unknown_edges,
            "refused": budgets.semantic_refused,
        },
        "instances": {
            "limit": budgets.instances_limit, "occupied": budgets.instances_occupied,
            "refused": budgets.instances_refused,
            // Additive (v1, v0.8.0): instance rows folded into the
            // per-module departed aggregate.
            "folded": budgets.instances_folded,
        },
        "instance_semantic_state": {
            "limit": budgets.semantic_limit.min(budgets.instances_limit),
            "occupied": budgets.instance_semantic_occupied,
            "unknown_edges": budgets.instance_semantic_unknown_edges,
            "refused": budgets.instance_semantic_refused,
            "shared_limit": budgets.semantic_limit,
            "shared_occupied": budgets.semantic_occupied + budgets.instance_semantic_occupied,
        },
        "instance_negative_state": {
            "limit": budgets.instance_negative_limit, "occupied": budgets.instance_negative_occupied,
            "refused": budgets.instance_negative_refused, "exhausted": budgets.instance_negative_exhausted,
        },
        "instance_semantic_resources": {
            "limit_bytes": charges.limit_bytes,
            "charged_bytes": charges.charged_bytes,
            "peak_charged_bytes": charges.peak_charged_bytes,
            "refused": charges.refused,
            "occupancy": {
                "open_bindings": usage.open_bindings,
                "active_machines": usage.active_machines,
                "pending_calls": usage.pending_calls,
                "detached_calls": usage.detached_calls,
                "mechanisms": usage.mechanisms,
                "operation_categories": usage.operation_categories,
                "provenance_functions": usage.provenance_functions,
                "provenance_function_bytes": usage.provenance_function_bytes,
                "provenance_function_capacity_bytes": usage.provenance_function_capacity_bytes,
                "provenance_returns": usage.provenance_returns,
                "async_function_bytes": usage.async_function_bytes,
                "async_function_capacity_bytes": usage.async_function_capacity_bytes,
                "origin_vectors": usage.origin_vectors,
                "origin_elements": usage.origin_elements,
                "origin_capacity_elements": usage.origin_capacity_elements,
            },
        },
        "retained_history": {
            "limit": budgets.retained_limit,
            "retained": budgets.retained,
            "suppressed": budgets.retained_suppressed,
        },
        // Additive (v1, R-C51-5): the native lane's pre-admission stash;
        // absent in the scan lane.
        "native_preadmission": budgets.preadmission.map(|stash| serde_json::json!({
            "limit": stash.limit,
            "occupied": stash.held,
            "refused": stash.refused,
            "pruned": stash.pruned,
        })),
        // Additive (v1, v0.8.0): departed native retention accounting.
        // `pair_dropped_*` is the exact aggregate of pruned dropped-pair
        // rows (bases folded per key class, never forgotten silently);
        // `pair_prune_overflow` counts the rows folded past the exact
        // per-pair tombstone bound or past its keep window, which the
        // class aggregate still holds exactly once. A revival past a
        // remembered fold files a disclosed gap and rebases past the
        // current absolute instead of re-crediting; `pair_fold_memory_overflow`
        // counts remembered folds dropped past their own bound (a
        // revival past one of those re-credits, disclosed by this
        // count). `exec_prune_overflow` counts pruned EXEC stashes
        // discarded past their bound (the domain latches
        // `exec_record_lost`). Every overflow row is counted once, when
        // it leaves the map.
        "native_departed": {
            "pair_dropped_rows": budgets.native_pair_dropped_rows,
            "pair_dropped_base": budgets.native_pair_dropped_base,
            "pair_prune_overflow": budgets.native_pair_prune_overflow,
            "pair_fold_memory_overflow": budgets.native_pair_fold_memory_overflow,
            "exec_prune_overflow": budgets.native_exec_prune_overflow,
        },
        // Additive (v1, v0.8.0): run-wide departed-fold overflow
        // totals (the per-module rows carry the detail): mechanism
        // rows past the row bounds and identities past the sets.
        "departed_use": {
            "mech_overflow": budgets.departed_mech_overflow,
            "identities_dropped": budgets.departed_identities_dropped,
        },
    })
}

/// Test-gated companion to [`render_json`]: the pager snapshot from a
/// live coordinator. Production renders from the shared
/// [`Presentation`] via [`render_snapshot`].
#[cfg(test)]
pub(crate) fn render_text<Source: ProcessSource>(
    coordinator: &InventoryCoordinator<Source>,
    scope_label: &str,
    started_ns: u64,
    ended_ns: u64,
    passes: u64,
) -> String {
    // The pager-friendly snapshot IS the text summary: the same
    // presentation model the JSON renders, in diffable text form.
    let presentation =
        Presentation::capture(coordinator, scope_label, started_ns, ended_ns, passes);
    render_snapshot(&presentation)
}

/// [`render_text`] at an explicit verbosity: the tests' race-free
/// handle for full-detail text pins.
#[cfg(test)]
pub(crate) fn render_text_with_verbosity<Source: ProcessSource>(
    coordinator: &InventoryCoordinator<Source>,
    scope_label: &str,
    started_ns: u64,
    ended_ns: u64,
    passes: u64,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    let presentation =
        Presentation::capture(coordinator, scope_label, started_ns, ended_ns, passes);
    crate::inventory_present::render_snapshot_with_verbosity(&presentation, verbosity)
}

#[cfg(test)]
#[path = "privileged_tests.rs"]
mod privileged_tests;

#[cfg(test)]
mod joint_stop_races_privileged_tests;

#[cfg(test)]
mod nullable_pairs_tests;

#[cfg(test)]
#[path = "manifest_e2e_tests.rs"]
mod manifest_e2e_tests;

#[cfg(test)]
#[path = "edge_stream_tests.rs"]
mod edge_stream_tests;

#[cfg(test)]
#[path = "diagnostics_runtime_tests.rs"]
mod diagnostics_runtime_tests;

#[cfg(test)]
#[path = "cgroup_runtime_tests.rs"]
mod cgroup_runtime_tests;

#[cfg(test)]
mod module_init_render_tests;
#[cfg(test)]
mod pass_reclaim_tests;
#[cfg(test)]
mod promotion_driver_tests;
#[cfg(test)]
mod seal_readiness_tests;
#[cfg(test)]
mod tests;
