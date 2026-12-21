//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn run_with_writer(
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
pub(super) fn run_with_terminal(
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
pub(super) fn run_with_terminal_inner(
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
pub(super) fn run_with_terminal_diagnostics(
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
pub(super) static RECLAIM_PASS_HEAP_CALLS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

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
        pub(super) static RUNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        pub(super) static STEPS: std::cell::RefCell<Vec<TerminalStep>> =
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
    pub(super) static FAIL_TERMINAL_PUBLICATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_NEXT_CLASSIC_COMMIT: std::cell::RefCell<Option<String>> =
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
pub(super) fn take_classic_commit_fault_for_test() -> Option<String> {
    FAIL_NEXT_CLASSIC_COMMIT.with(|fault| fault.take())
}

#[cfg(test)]
thread_local! {
    /// Every line passed to `ClassicDriver::warn`, in order. Tests
    /// drain it through `take_warned_for_test` (thread-local, like
    /// the commit fault above: no driver field, so no literal churn).
    pub(super) static WARNED_FOR_TEST: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Drain the warned-lines record (tests).
#[cfg(test)]
pub(super) fn take_warned_for_test() -> Vec<String> {
    WARNED_FOR_TEST.with(|warned| warned.take())
}

/// Record one warned line (tests).
#[cfg(test)]
pub(super) fn record_warned_for_test(line: &str) {
    WARNED_FOR_TEST.with(|warned| warned.borrow_mut().push(line.to_string()));
}

#[cfg(test)]
thread_local! {
    /// The acquisition domain (or recorded `None`) the last classic
    /// commit forwarded to the coordinator. Tests drain it through
    /// `take_last_commit_acquisition_for_test` (thread-local, like
    /// the commit fault above: no driver field, so no literal churn).
    pub(super) static LAST_COMMIT_ACQUISITION: std::cell::Cell<Option<Option<crate::attach::capture::NativeDomainId>>> =
        const { std::cell::Cell::new(None) };
}

/// Drain the last forwarded-commit-acquisition record (tests).
#[cfg(test)]
pub(super) fn take_last_commit_acquisition_for_test()
-> Option<Option<crate::attach::capture::NativeDomainId>> {
    LAST_COMMIT_ACQUISITION.with(|record| record.take())
}

/// Record the acquisition handle one classic commit forwards (tests).
#[cfg(test)]
pub(super) fn record_commit_acquisition_for_test(acquisition: &Option<&mut dyn ImageAcquisition>) {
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
    pub(super) static SEALED_FOR_TEST: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Drain the seal-line record (tests).
#[cfg(test)]
pub(super) fn take_sealed_for_test() -> Vec<String> {
    SEALED_FOR_TEST.with(|sealed| sealed.take())
}

/// Record one seal-readiness line (tests).
#[cfg(test)]
pub(super) fn record_sealed_for_test(line: &str) {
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
pub(super) fn scope_gaps_for_test(driver: &mut ClassicDriver<'_>) -> Vec<(String, String)> {
    driver.coordinator.registry_mut().publish();
    driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}
