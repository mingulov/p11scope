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

mod dashboard_run;
mod driver;
mod pass;
mod seal;
mod setup;
mod terminal;

pub use self::dashboard_run::run;
pub(crate) use self::dashboard_run::*;
pub(crate) use self::pass::*;
pub(crate) use self::seal::*;
pub(crate) use self::setup::*;
pub(crate) use self::terminal::*;
// The driver child holds only inventory-private items, so a pub(crate)
// re-export would re-export nothing; the private glob keeps the names
// available to this module and its test children.
use self::driver::*;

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
        None,
    )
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

#[cfg(test)]
pub(crate) fn finish_caller_metadata_cleanup_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    second_signal: &dyn Fn() -> bool,
) {
    finish_caller_metadata_cleanup(coordinator, second_signal);
}

/// Tests compare a hold's run error by its text.
#[cfg(test)]
impl PartialEq<&str> for HeldJointError {
    fn eq(&self, other: &&str) -> bool {
        self.error == *other
    }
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
pub(crate) use promotion_driver_tests::{
    TerminalSeatForTest, drop_abandon_line_for_test, run_terminal_path_for_test,
};

#[cfg(test)]
#[path = "terminal_owner_guard_tests.rs"]
mod terminal_owner_guard;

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
