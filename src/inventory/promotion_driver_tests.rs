//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

//! DR37 driver wiring: takes refuse honestly behind the resolver
//! seam, service statuses apply to the mailbox with gap records,
//! operator cancel winds work down to a confirmed end, retiring
//! domains poll the completion minter, and the stop path drains
//! bounded without installing.
use super::*;
use crate::attach::capture::{
    CaptureScopeCoverage, CaptureTargets, CleanupSummary, CookieQuery, DiscoveryBatch,
    ExtendReceipt, ExtendWindow, NativeDomainId, ReadWindow, WitnessBatch,
};
use crate::attach::selected_detailed::baseline::{BaselineTarget, PromotionBaselineBatch};
use crate::discovery::caller_registry::{
    CallerId, ImageAuthority, ModuleId, ModuleKey, OsProcessSource, RegistryLimits,
};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::inventory_attach_set::TargetDelta;
use crate::inventory_capture::CaptureLane;
use crate::inventory_dashboard::{DashboardIo, StderrRoute};
use crate::inventory_promotion::lifecycle::{
    NativeActivationRefusal, NativeActivationSource, NativeCasReceipt, NativeCompletionSource,
    PreparationOutcome, SelectedActivationBinding, SessionNativeCompletion,
};
use crate::inventory_promotion::{CaptureId, PromotionEnd, PromotionRefusal, PromotionState};
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::os::fd::AsRawFd as _;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

fn coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .expect("test coordinator builds")
}

/// A headless display: frames go to /dev/null, no keys, stderr
/// left alone. The file stays alive with the display.
pub(crate) struct HeadlessDisplay {
    _null: std::fs::File,
    pub(crate) display: Display,
}

pub(crate) fn headless_display() -> HeadlessDisplay {
    let null = std::fs::File::open("/dev/null").expect("/dev/null opens");
    let io = DashboardIo {
        output: null.as_raw_fd(),
        input: None,
        account: None,
        stderr_fd: 2,
        stderr: StderrRoute::Leave,
    };
    let display = Display::open(&io, "test").expect("headless display opens");
    HeadlessDisplay {
        _null: null,
        display,
    }
}

pub(crate) fn driver_with_display<'a>(
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    display: Display,
) -> ClassicDriver<'a> {
    ClassicDriver {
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
        display: Some(display),
        semantic: None,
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
    }
}

pub(crate) fn queue_request(display: &mut Display) {
    use crate::inventory_promotion::lifecycle::scripted_promotion_view_for_test;
    assert!(display.promotion_enable(CaptureId::new(11)));
    display
        .queue_promotion_request_for_test(
            scripted_promotion_view_for_test(),
            CallerId(3),
            ModuleId(5),
        )
        .expect("exact pair queues");
}

struct StubActivationSource;

impl NativeActivationSource for StubActivationSource {
    fn activate(
        &mut self,
        _session: &crate::attach::Session,
        expected: &SelectedActivationBinding,
    ) -> Result<NativeCasReceipt, NativeActivationRefusal> {
        Ok(NativeCasReceipt::scripted(*expected))
    }
}

struct StubCompletionSource(Option<SessionNativeCompletion>);

impl NativeCompletionSource for StubCompletionSource {
    fn poll_completion(
        &mut self,
        _domain: crate::attach::capture::NativeDomainId,
    ) -> Option<SessionNativeCompletion> {
        self.0.take()
    }

    fn note_wound_down(
        &mut self,
        _domain: crate::attach::capture::NativeDomainId,
        _session: crate::attach::Session,
    ) {
        // Driver twins deliver scripted completions directly and
        // never wind down a live Session.
    }
}

/// A completion source whose mint failed: polls pending like the
/// production minter after a failed mint, with the preserved
/// first failure available once for the gap path.
struct FailingCompletionSource {
    failure: Option<String>,
}

impl NativeCompletionSource for FailingCompletionSource {
    fn poll_completion(
        &mut self,
        _domain: crate::attach::capture::NativeDomainId,
    ) -> Option<SessionNativeCompletion> {
        None
    }

    fn note_wound_down(
        &mut self,
        _domain: crate::attach::capture::NativeDomainId,
        _session: crate::attach::Session,
    ) {
    }

    fn take_first_failure(&mut self) -> Option<String> {
        self.failure.take()
    }
}

/// Scripted terminal cleanup beneath the wind-down stub: the
/// predicate observes interruption.
type WindDownCleanup = Box<dyn FnMut(&dyn Fn() -> bool) -> anyhow::Result<()>>;

/// Minimal substituted lane I/O for wind-down tests: quiescent,
/// quiet ticks, an empty Finish unless `nonempty_finish` scripts a
/// Stopped position. Cleanup behavior is scripted per test; receipt
/// validation honestly refuses (no batch here carries receipts).
/// The detach reaps beneath the wound-down poll: completing
/// variants join at once, a gated one stays Pending until its
/// gate releases. Shared counters observe submits, polls, joins
/// and drops without disturbing the substituted verdicts.
pub(crate) struct WindDownIo {
    cleanup: WindDownCleanup,
    nonempty_finish: bool,
    gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    release_after_polls: Option<usize>,
    pub(crate) fail_poll: bool,
    quiescent: bool,
    submits: Rc<Cell<usize>>,
    pub(crate) polls: Rc<Cell<usize>>,
    completes: Rc<Cell<usize>>,
    pub(crate) ticks: Rc<Cell<usize>>,
    threads: Rc<RefCell<Vec<std::thread::ThreadId>>>,
    pub(crate) drop_spy: Option<Rc<Cell<usize>>>,
    /// Live-discovery services through the substituted lane: the
    /// linked-DD pump twin counts them here.
    pub(crate) discovery: Rc<Cell<usize>>,
    submitted: bool,
    /// Scripted EVENTS ring-loss counter reads (cumulative).
    pub(crate) ring_loss: std::collections::VecDeque<u64>,
    /// Scripted audit refusal that latches coverage when the lane
    /// validates a current receipt through it: the exit-hold
    /// late-latch twins pose their first cause here. `None` keeps
    /// the legacy Attachment refusal and never latches.
    pub(crate) validate_audit_latch: Option<crate::semantic_capture::CoverageFailureCause>,
    /// Whether the scripted audit refusal above already latched.
    /// Shared so the test observes the latch past the hold.
    pub(crate) audit_latched: Rc<Cell<bool>>,
}

impl Drop for WindDownIo {
    fn drop(&mut self) {
        if let Some(spy) = &self.drop_spy {
            spy.set(spy.get() + 1);
        }
    }
}

impl WindDownIo {
    pub(crate) fn completing() -> Self {
        Self {
            cleanup: Box::new(|_| Ok(())),
            nonempty_finish: false,
            discovery: Rc::new(Cell::new(0)),
            gate: None,
            release_after_polls: None,
            fail_poll: false,
            quiescent: true,
            submits: Rc::new(Cell::new(0)),
            polls: Rc::new(Cell::new(0)),
            completes: Rc::new(Cell::new(0)),
            ticks: Rc::new(Cell::new(0)),
            threads: Rc::new(RefCell::new(Vec::new())),
            drop_spy: None,
            submitted: false,
            ring_loss: std::collections::VecDeque::new(),
            validate_audit_latch: None,
            audit_latched: Rc::new(Cell::new(false)),
        }
    }

    /// A completing cleanup beneath a nonempty Finish (Stopped at
    /// 7): the uncertainty twin's terminal loss, which must stay
    /// disposable without restoring positives.
    pub(crate) fn nonempty_completing() -> Self {
        Self {
            cleanup: Box::new(|_| Ok(())),
            nonempty_finish: true,
            discovery: Rc::new(Cell::new(0)),
            gate: None,
            release_after_polls: None,
            fail_poll: false,
            quiescent: true,
            submits: Rc::new(Cell::new(0)),
            polls: Rc::new(Cell::new(0)),
            completes: Rc::new(Cell::new(0)),
            ticks: Rc::new(Cell::new(0)),
            threads: Rc::new(RefCell::new(Vec::new())),
            drop_spy: None,
            submitted: false,
            ring_loss: std::collections::VecDeque::new(),
            validate_audit_latch: None,
            audit_latched: Rc::new(Cell::new(false)),
        }
    }

    /// A gated cleanup: the detach stays Pending until the test
    /// releases the gate, then joins. The synchronous consume
    /// boundary refuses while held, so only the poll path retires.
    pub(crate) fn gated() -> (Self, Arc<(Mutex<bool>, Condvar)>) {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let mut io = Self::completing();
        io.gate = Some(Arc::clone(&gate));
        (io, gate)
    }
}

/// Release a gated cleanup: later polls join.
fn release_gate(gate: &Arc<(Mutex<bool>, Condvar)>) {
    let (lock, waker) = &**gate;
    *lock.lock().unwrap_or_else(|poison| poison.into_inner()) = true;
    waker.notify_all();
}

/// Whether a gated cleanup is released.
fn gate_released(gate: &Arc<(Mutex<bool>, Condvar)>) -> bool {
    let (lock, _) = &**gate;
    *lock.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl crate::inventory_semantics::LaneTestIo for WindDownIo {
    fn begin_terminal_cleanup(&mut self) -> anyhow::Result<()> {
        // The production begin submits once and idles after: only
        // the first call counts as a submit.
        if !self.submitted {
            self.submitted = true;
            self.submits.set(self.submits.get() + 1);
        }
        Ok(())
    }

    fn finish_terminal_cleanup(
        &mut self,
        second_signal: &dyn Fn() -> bool,
        _out: &mut dyn std::io::Write,
    ) -> anyhow::Result<()> {
        if let Some(gate) = &self.gate
            && !gate_released(gate)
        {
            anyhow::bail!("scripted cleanup still gated");
        }
        (self.cleanup)(second_signal)
    }

    fn poll_terminal_detach(
        &mut self,
        _out: &mut dyn std::io::Write,
    ) -> anyhow::Result<crate::attach::ProducerDetachProgress> {
        use crate::attach::ProducerDetachProgress;
        self.polls.set(self.polls.get() + 1);
        self.threads.borrow_mut().push(std::thread::current().id());
        if self.fail_poll {
            anyhow::bail!("scripted genuine Unproved detach");
        }
        // A detach that joins mid-wait: release the gate once the
        // poll count reaches the scripted step, so the same poll
        // observes the join deterministically, with no thread.
        if self
            .release_after_polls
            .is_some_and(|at| self.polls.get() >= at)
            && let Some(gate) = &self.gate
        {
            release_gate(gate);
        }
        match &self.gate {
            None => {
                self.completes.set(self.completes.get() + 1);
                Ok(ProducerDetachProgress::Complete)
            }
            Some(gate) if gate_released(gate) => {
                self.completes.set(self.completes.get() + 1);
                Ok(ProducerDetachProgress::Complete)
            }
            Some(_) => Ok(ProducerDetachProgress::Pending),
        }
    }

    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        // The scripted audit latch reads back only once validation
        // ran through it; unscripted lanes report none, as before.
        if self.audit_latched.get() {
            self.validate_audit_latch.clone()
        } else {
            None
        }
    }

    fn validate_current(
        &mut self,
        _receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        _report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        if self.validate_audit_latch.is_some() {
            // The production receipt re-read latches the permanent
            // cause before the validation refuses; the scripted
            // twin latches its posed cause the same way.
            self.audit_latched.set(true);
            return Err(crate::semantic_capture::CurrentReceiptRefusal::Audit);
        }
        Err(crate::semantic_capture::CurrentReceiptRefusal::Attachment)
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.ticks.set(self.ticks.get() + 1);
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<PidPin>,
        _slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok((Vec::new(), pin))
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        if self.nonempty_finish {
            use crate::semantic_capture::{
                Invalidation, InvalidationScope, TickOutcome, TickReport,
            };
            let outcome = TickOutcome::Invalidation(Invalidation::scripted(
                domain,
                InvalidationScope::Stopped,
                Some(7),
            ));
            let report = TickReport::scripted(vec![outcome], Vec::new());
            crate::inventory_semantics::SemanticBatch::from_tick_report(
                domain,
                report,
                Vec::new(),
                0,
            )
            .expect("scripted nonempty Finish respects lane bounds")
        } else {
            crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
        }
    }

    fn quiescent(&mut self) -> bool {
        // A blocked H0 drain never settles: any terminal
        // sequence that runs this lane burns its time budget.
        self.quiescent
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        Some([(0, 0), (0, 0)])
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }

    fn events_ring_loss(&mut self) -> Option<u64> {
        self.ring_loss.pop_front()
    }

    fn service_live_discovery(&mut self) {
        self.discovery.set(self.discovery.get() + 1);
    }
}

/// A shell lane carrying the wind-down stub: the subset is only
/// ever carried (empty batches stage nothing provable), so a
/// single-slot envelope suffices. Shared with the D5 init tests,
/// which need a fresh lane without the Joint seams.
pub(crate) fn wind_down_lane(io: WindDownIo) -> crate::inventory_semantics::AttestedSemanticLane {
    use crate::discovery::identity::PinnedObjectId;
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let subset =
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![slot]),
            crate::discovery::identity::PinnedObjects::empty(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0]),
            )]),
        );
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts");
    lane.install_test_io(Box::new(io));
    lane
}

/// Record a promotion-installed lane on the driver: queue and
/// cancel a request (the display observes `Stopping`), then note
/// the install the wind-down confirms. Returns the lane domain.
fn install_promotion_for_wind_down(
    driver: &mut ClassicDriver<'_>,
) -> crate::attach::capture::NativeDomainId {
    use crate::inventory_promotion::lifecycle::scripted_promotion_view_for_test;
    let display = driver.display.as_mut().expect("display");
    assert!(display.promotion_enable(CaptureId::new(11)));
    display
        .queue_promotion_request_for_test(
            scripted_promotion_view_for_test(),
            CallerId(3),
            ModuleId(5),
        )
        .expect("exact pair queues");
    let taken = display.take_promotion_request().expect("mailbox holds it");
    display.cancel_promotion_for_test();
    assert_eq!(
        display.promotion_state(),
        PromotionState::Stopping,
        "cancel parks the control in Stopping"
    );
    let domain = driver.semantic.as_ref().expect("lane").domain();
    driver.installed_promotion = Some(InstalledPromotion {
        capture: CaptureId::new(11),
        request: taken.id(),
        pair: crate::inventory_promotion::PromotionPair::new(3, 5),
    });
    domain
}

/// Publish staged mutations, then read the committed gaps:
/// gap records stage and apply at publication, like production.
pub(crate) fn gaps(driver: &mut ClassicDriver<'_>) -> Vec<(String, String)> {
    driver.coordinator.registry_mut().publish();
    driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

fn tick_until_idle(driver: &mut ClassicDriver<'_>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        driver.on_tick();
        if driver.lifecycle.is_idle() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "driver did not settle the service within the bound"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A completion source that counts polls and wound-down notes:
/// "no mint" is zero polls, a handed session is one note.
pub(crate) struct CountingSource {
    inner: StubCompletionSource,
    polls: Arc<AtomicUsize>,
    notes: Arc<AtomicUsize>,
}

impl CountingSource {
    pub(crate) fn scripted(
        completion: Option<SessionNativeCompletion>,
    ) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        let notes = Arc::new(AtomicUsize::new(0));
        (
            Self {
                inner: StubCompletionSource(completion),
                polls: Arc::clone(&polls),
                notes: Arc::clone(&notes),
            },
            polls,
            notes,
        )
    }
}

impl NativeCompletionSource for CountingSource {
    fn poll_completion(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Option<SessionNativeCompletion> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        self.inner.poll_completion(domain)
    }

    fn note_wound_down(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        session: crate::attach::Session,
    ) {
        self.notes.fetch_add(1, Ordering::SeqCst);
        self.inner.note_wound_down(domain, session);
    }
}

/// A Joint lane for the driver tests: a substituted lane with the
/// retained-frame seam set (production jointness is the live
/// machine, which unit tests cannot build; the seam drives the
/// same driver branch). Finished when asked through the real H0
/// stop; the scaffolding Finish batch is dropped unstaged.
pub(crate) fn joint_lane(
    io: WindDownIo,
    finished: bool,
) -> crate::inventory_semantics::AttestedSemanticLane {
    let mut lane = wind_down_lane(io);
    if finished {
        let _ = lane.finish_semantic_stop();
        assert!(lane.is_finished(), "the H0 stop finishes the lane");
    }
    lane.set_test_joint_frame(true);
    lane.set_test_joint_machine(true);
    assert!(lane.has_joint_frame(), "the seam marks a Joint lane");
    lane
}

/// A completed machine has no retained Joint frame in production.
/// The held-frame fixture above deliberately overrides that query for
/// ownership negatives; healthy terminal consumers must clear only that
/// override. The original detach still has to poll and join before take.
pub(crate) fn completed_joint_lane(
    io: WindDownIo,
) -> crate::inventory_semantics::AttestedSemanticLane {
    let mut lane = joint_lane(io, true);
    lane.set_test_joint_frame(false);
    lane
}

/// Live, quiescent finalizer state for `domain` through the real
/// stage/finalize path, with the seal evidence drained: a
/// retire-Ok scene. Returns nothing; the coordinator holds it.
fn quiesce_domain_for_retire(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: crate::attach::capture::NativeDomainId,
) {
    use crate::inventory_semantics::SemanticBatch;
    coordinator.stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 1));
    coordinator.finalize_semantic_batches(None);
    let _ = coordinator.take_h3_disposition();
    assert!(
        !coordinator.joint_domain_has_pending_work(domain),
        "the quiesced domain holds no pending work"
    );
}

#[test]
fn run_promotion_enable_binds_a_fresh_dashboard() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver
            .display
            .as_ref()
            .expect("display")
            .promotion_enabled(),
        "a fresh dashboard starts unbound"
    );
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .promotion_enabled(),
        "the ordinary enable binds the run capture"
    );
}

#[test]
fn run_promotion_enable_twins() {
    // Headless runs have no display and stay unbound; a bound
    // display keeps its capture (a foreign run never rebinds it).
    let mut bare = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut bare, headless.display);
    driver.display = None;
    assert!(!driver.enable_run_promotion(CaptureId::new(7)));

    let mut rebound = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut rebound, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    assert!(!driver.enable_run_promotion(CaptureId::new(9)));
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .promotion_enabled(),
        "the refused rebind keeps the first capture"
    );
}

/// Scripted baseline lane: delegates every pass-service method to
/// an inner scripted lane and answers baseline acquisition from
/// the pairing-only test batch, recording calls and the demanded
/// (capture, caller).
type BaselineCallCount = Rc<Cell<usize>>;
type BaselineSeenPairs = Rc<RefCell<Vec<(CaptureId, CallerId)>>>;

struct BaselineStub<L> {
    inner: L,
    calls: BaselineCallCount,
    fail: bool,
    seen: BaselineSeenPairs,
}

impl<L: NativeIdentity<PidPin>> NativeIdentity<PidPin> for BaselineStub<L> {
    fn owner_image(&mut self, pid: u32) -> Option<crate::discovery::native_binding::BoundImage> {
        self.inner.owner_image(pid)
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        self.inner.query_cookie(domain, pin)
    }
}

impl<L: CaptureLane<PidPin>> CaptureLane<PidPin> for BaselineStub<L> {
    fn domain(&self) -> NativeDomainId {
        self.inner.domain()
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.inner.scope_coverage()
    }

    fn extend(
        &mut self,
        delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        self.inner.extend(delta, targets, window)
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        self.inner.service_discovery(window)
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        self.inner.read_witnesses(window)
    }

    fn begin_stop(&mut self) {
        self.inner.begin_stop()
    }

    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
        self.inner.poll_retirement(deadline)
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        self.inner.cleanup()
    }

    fn query_promotion_baselines(
        &mut self,
        capture: CaptureId,
        presentation: std::sync::Arc<Presentation>,
        targets: &[BaselineTarget],
        window: ReadWindow,
        _reserve: &mut dyn FnMut(
            usize,
        ) -> std::result::Result<
            crate::semantics_edge::resources::ResourceLease,
            crate::semantics_edge::resources::SemanticResourceRefusal,
        >,
    ) -> Result<PromotionBaselineBatch> {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(
            targets.len(),
            1,
            "the scheduler acquires one pair at a time"
        );
        assert_eq!(
            window.max_rows(),
            1,
            "the scheduler bounds its read to one row"
        );
        self.seen.borrow_mut().push((capture, targets[0].caller));
        if self.fail {
            return Err(anyhow::anyhow!("scripted baseline failure"));
        }
        Ok(PromotionBaselineBatch::scripted_for_test(
            capture,
            presentation,
        ))
    }
}

fn baseline_stub<L>(
    inner: L,
    fail: bool,
) -> (BaselineStub<L>, BaselineCallCount, BaselineSeenPairs) {
    let calls = Rc::new(Cell::new(0));
    let seen = Rc::new(RefCell::new(Vec::new()));
    (
        BaselineStub {
            inner,
            calls: Rc::clone(&calls),
            fail,
            seen: Rc::clone(&seen),
        },
        calls,
        seen,
    )
}

/// A coordinator that admitted this process through the real
/// reconcile path, with a scripted provider edge for its caller:
/// custody is genuine, only the edge is scripted.
fn admitted_self_with_edge() -> (InventoryCoordinator<OsProcessSource>, CallerId) {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let started_ns = crate::attach::monotonic_ns().expect("monotonic clock");
    let observed = BTreeSet::from([pid]);
    let events = coordinator.adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        started_ns,
    );
    coordinator.apply_reconcile_events(&events, started_ns);
    let caller = coordinator.adapter().live_id(pid).expect("self admits");
    let key = ModuleKey::physical(
        8,
        1,
        975_001,
        Some("dr37sched".to_string()),
        "/sched/provider.so",
    );
    coordinator.registry_mut().scripted_module_edge(key, caller);
    (coordinator, caller)
}

/// A demanded frame: the coordinator admitted self with an edge,
/// so the captured presentation carries a cursor pair.
fn demanded_frame() -> (
    InventoryCoordinator<OsProcessSource>,
    Presentation,
    CallerId,
) {
    let (coordinator, caller) = admitted_self_with_edge();
    let started_ns = crate::attach::monotonic_ns().expect("monotonic clock");
    let ended_ns = crate::attach::monotonic_ns().expect("monotonic clock");
    let frame = Presentation::capture(&coordinator, "pid", started_ns, ended_ns, 1);
    assert!(!frame.edges.is_empty(), "the edge scripts the cursor pair");
    (coordinator, frame, caller)
}

/// Offer a frame and repaint past it: the headless terminal
/// takes every frame whole, so the repaint commits a viewed frame
/// with demand.
fn offer_and_tick(display: &mut Display, frame: Presentation) {
    display.offer(frame);
    display.repaint_for_test();
    assert!(
        display.baseline_demand().is_some(),
        "the repaint commits a viewed frame with demand"
    );
}

#[test]
fn native_service_schedules_baseline_for_viewed_pair() {
    let (mut coordinator, frame, caller) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, seen) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1, "one demand schedules one acquisition");
    assert_eq!(*seen.borrow(), vec![(CaptureId::new(7), caller)]);
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_none(),
        "the staged batch suppresses its own demand"
    );
    // A staged frame schedules nothing more, and only the repaint
    // commits the staged batch with the draw's revision.
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1);
    driver.display.as_mut().expect("display").repaint_for_test();
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_none(),
        "the committed batch satisfies demand"
    );
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1);
}

#[test]
fn baseline_schedule_skips_while_disabled() {
    let (mut coordinator, frame, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.display.as_mut().expect("display").offer(frame);
    driver.display.as_mut().expect("display").tick();
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "disabled schedules nothing");
}

#[test]
fn baseline_schedule_skips_without_capture() {
    let (mut coordinator, frame, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    driver.on_native_service(None);
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_some(),
        "a skipped demand persists for the next tick"
    );
}

#[test]
fn baseline_schedule_skips_cgroup_scope() {
    let (mut coordinator, frame, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "cgroup schedules nothing");
}

#[test]
fn baseline_schedule_skips_headless() {
    let (mut coordinator, _, _) = demanded_frame();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.display = None;
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "headless schedules nothing");
}

#[test]
fn baseline_schedule_skips_unknown_custody() {
    let (other, frame, _) = demanded_frame();
    drop(other);
    let mut fresh = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut fresh, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, false);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 0, "missing custody acquires nothing");
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_some(),
        "a skipped demand persists for the next tick"
    );
}

#[test]
fn baseline_schedule_failure_retries_on_new_frame_only() {
    let (mut coordinator, frame, _) = demanded_frame();
    let second = Presentation::capture(
        &coordinator,
        "pid",
        crate::attach::monotonic_ns().expect("monotonic clock"),
        crate::attach::monotonic_ns().expect("monotonic clock"),
        2,
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    offer_and_tick(driver.display.as_mut().expect("display"), frame);
    let (inner, _) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let (mut stub, calls, _) = baseline_stub(inner, true);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1, "the first attempt runs");
    assert!(
        driver
            .display
            .as_ref()
            .expect("display")
            .baseline_demand()
            .is_none(),
        "a failed attempt stays quiet for its frame"
    );
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 1, "no retry for the same frame");
    offer_and_tick(driver.display.as_mut().expect("display"), second);
    driver.on_native_service(Some(&mut stub));
    assert_eq!(calls.get(), 2, "a new frame retries");
}

#[test]
fn take_refuses_unloaded_provider_and_records_gap() {
    // The scripted pair names module 5, which a fresh coordinator
    // never saw: the resolver reports the provider axis, not a
    // blanket manifest refusal.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ProviderUnloaded),
        "takes refuse honestly behind the resolver seam"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, reason)| subject == "selected promotion refused"
                && reason == PromotionRefusal::ProviderUnloaded.label()),
        "terminal refusal records a gap: {:?}",
        gaps(&mut driver)
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn take_refuses_without_manifest_permission_and_records_gap() {
    // Module 5 is live with a physical key, but no manifest was
    // ever retained: no permission covers the pair, and no worker
    // starts.
    use crate::discovery::caller_registry::ModuleKey;
    let mut coordinator = coordinator();
    for ino in 100..106 {
        coordinator.registry_mut().scripted_module_edge(
            ModuleKey::physical(8, 1, ino, Some(format!("sha-{ino}")), "/lib/x.so"),
            CallerId(3),
        );
    }
    assert!(
        coordinator.registry().module(ModuleId(5)).is_some(),
        "the scripted provider exists for the permission lookup"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ManifestUnavailable),
        "an uncovered pair refuses on the permission axis"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, reason)| subject == "selected promotion refused"
                && reason == PromotionRefusal::ManifestUnavailable.label()),
        "terminal refusal records a gap: {:?}",
        gaps(&mut driver)
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn take_refuses_when_parent_scope_is_cgroup() {
    // Selected cgroup preparation is unqualified: the resolver
    // fails closed before loading any BPF, and names the live
    // scope unsupported instead of misreporting it ended.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scope = InventoryRunScope::Cgroup;
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ScopeUnsupported),
        "an unqualified parent scope refuses"
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn take_refuses_when_run_deadline_passed() {
    // Starting BPF preparation for a dead run can never install:
    // the resolver refuses instead of wasting the load.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.deadline = Some(Instant::now() - Duration::from_secs(1));
    queue_request(driver.display.as_mut().expect("display"));
    driver.on_tick();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ScopeEnded),
        "an expired run refuses new preparation"
    );
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
}

#[test]
fn service_status_applies_to_display_and_gaps() {
    use crate::attach::selected_detailed::SelectedPreparationFailure;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    let request = driver
        .display
        .as_mut()
        .expect("display")
        .take_promotion_request()
        .expect("mailbox holds it");
    let capacity = driver
        .coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    driver
        .lifecycle
        .start(request, capacity, Box::new(StubActivationSource), || {
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("service starts");
    tick_until_idle(&mut driver);
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::PreparationFailed)
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "selected promotion refused"),
        "terminal status records a gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn stopping_cancels_service_work_and_confirms_cancelled() {
    use crate::attach::selected_detailed::SelectedPreparationFailure;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    let request = driver
        .display
        .as_mut()
        .expect("display")
        .take_promotion_request()
        .expect("mailbox holds it");
    let capacity = driver
        .coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    let (release, gate) = std::sync::mpsc::channel::<()>();
    driver
        .lifecycle
        .start(
            request,
            capacity,
            Box::new(StubActivationSource),
            move || {
                gate.recv().expect("test releases the worker");
                PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
            },
        )
        .expect("service starts");
    driver
        .display
        .as_mut()
        .expect("display")
        .cancel_promotion_for_test();
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Stopping
    );
    release.send(()).expect("test releases the worker");
    tick_until_idle(&mut driver);
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, reason)| subject == "selected promotion ended"
                && reason == PromotionEnd::Cancelled.label()),
        "confirmed end records a gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn eager_retire_polls_completion_source() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::SemanticBatch;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = NativeDomainId::try_mint().expect("domain mints");
    // A live namespace, quiesced through the real drain path.
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 1));
    driver.coordinator.finalize_semantic_batches(None);
    driver.retiring = Some(RetiringDomain::wound_down(domain));
    // Without a minter the namespace holds, never forced.
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), Some(domain));
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "proven completion retires");
    // The domain stays refused: staging it again is audited.
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 2));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "retired domain refuses through the audited path: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn refused_retire_preserves_completion_across_attempts() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::SemanticBatch;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = NativeDomainId::try_mint().expect("domain mints");
    // Pending work holds the first retire attempt; the minter
    // delivers its proof once, so the retry must reuse the
    // retained completion, never a second delivery.
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 1));
    driver.retiring = Some(RetiringDomain::wound_down(domain));
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "pending work holds retirement"
    );
    // Drain the pending work through the audited path; the empty
    // batch leaves no drop shadow, so the namespace quiesces.
    driver.coordinator.finalize_semantic_batches(None);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the retained proof retires once the work drains"
    );
}

#[test]
fn failed_completion_mint_reports_once_and_holds_retirement() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::SemanticBatch;
    // A failed mint must surface its cause without retiring the
    // namespace: one gap, take-once, and the domain still held.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = NativeDomainId::try_mint().expect("domain mints");
    driver
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(domain, Vec::new(), 1));
    driver.coordinator.finalize_semantic_batches(None);
    driver.retiring = Some(RetiringDomain::wound_down(domain));
    driver.completion_source = Some(Box::new(FailingCompletionSource {
        failure: Some("detach never joined".to_owned()),
    }));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "a failed mint holds the namespace"
    );
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "selected promotion completion failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "the first failure reports exactly once: {:?}",
        gaps(&mut driver)
    );
    assert!(
        failures[0].1.contains("detach never joined"),
        "the gap carries the mint cause: {:?}",
        failures[0].1
    );
    // A second tick reports nothing further: take-once, never
    // gap-spam, and the namespace still held.
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "the namespace still holds after the report"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "selected promotion completion failed")
            .count(),
        1,
        "no duplicate gap on later ticks"
    );
}

#[test]
fn failed_finish_publication_keeps_lane_until_published() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        !FAIL_TERMINAL_PUBLICATION.with(|fail| fail.get()),
        "the refusal hit the real terminal commit boundary"
    );
    assert!(
        driver.semantic.is_some(),
        "the validating lane stays until terminal publication completes"
    );
    assert!(
        driver.installed_promotion.is_some(),
        "no end is confirmed before publication"
    );
    assert!(
        driver.semantic_staged,
        "the unpublished Finish stays staged"
    );
    assert_eq!(
        driver.retiring_domain(),
        None,
        "nothing retires before publication"
    );
    // The retry publishes through the kept lane and the wind-down
    // completes: lane released, domain retiring, end confirmed,
    // and no evidence orphaned without its validator.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(driver.semantic.is_none(), "publication releases the lane");
    assert!(driver.installed_promotion.is_none());
    assert_eq!(driver.retiring_domain(), Some(domain));
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "semantic batch dropped without lane authority"),
        "no evidence orphaned: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn failed_nonempty_finish_with_uncertainty_still_winds_down() {
    // The nonempty-uncertainty twin: after a failed Finish (H0
    // finished), physical uncertainty refuses its cut, ends the
    // domain, and turns the nonempty Finish into a drop shadow.
    // Terminal loss must stay disposable without restoring
    // positives: the wind-down completes and the retire disposes.
    // Fails pre-fix stranded in Stopping with the lane kept.
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::nonempty_completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.semantic.is_some() && driver.semantic_staged,
        "the failed Finish stays staged behind its lane"
    );
    assert!(
        driver.semantic.as_ref().expect("lane").is_finished(),
        "H0 finished before the retry"
    );
    // Physical uncertainty arrives before the retry: a bound,
    // proven caller turns tail-uncertain, and the finished H0
    // refuses its cut.
    let caller = CallerId(9);
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 42,
    };
    let pin = std::sync::Arc::new(PidPin::test_proc_only(std::process::id()));
    let module = crate::discovery::caller_registry::ModuleKey::physical(
        8,
        1,
        100,
        Some("sha-100".into()),
        "/lib/x.so",
    );
    driver
        .coordinator
        .semantic_bindings_mut()
        .insert_for_test(SemanticCallerBinding::scripted(
            caller, module, domain, image, pin,
        ))
        .expect("uncertain caller binds");
    driver.coordinator.reference_prove_image(domain, image);
    driver.coordinator.reference_mark_tail(caller);
    driver.semantic.as_mut().expect("lane").fail_cut_once();
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.semantic.is_none(),
        "terminal loss disposes: the lane releases despite the refused cut"
    );
    assert!(driver.installed_promotion.is_none());
    assert_eq!(driver.retiring_domain(), Some(domain));
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    let subjects: Vec<String> = gaps(&mut driver)
        .iter()
        .map(|(subject, _)| subject.clone())
        .collect();
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic authority ended for domain"),
        "the failed cut ends the domain loudly: {subjects:?}"
    );
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic batch refused for an ended domain"),
        "the nonempty Finish refuses through the audited path: {subjects:?}"
    );
    // The retire disposes the refused shadow without restoring
    // positives: the proof retires, and the domain still refuses.
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the refused shadow retires instead of stranding"
    );
    driver
        .coordinator
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            3,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "no positive authority returns: {subjects:?}"
    );
}

#[test]
fn refused_finish_terminates_open_operations_before_shadow_disposal() {
    // The open-operation twin of the nonempty-uncertainty flow: an
    // admitted instance holds an open operation when its Finish
    // fails and the cut refuses the domain. Refusing future
    // positives must not strand existing claims: the refused
    // Finish still publishes its Stopped negative, ending the
    // open operation unknown before the shadow/namespace dispose.
    // Fails pre-fix with the namespace disposed while claims stay
    // clean.
    use crate::discovery::caller_registry::instance_input::{
        InstanceLifecycle, InstanceReason, call as instance_call, key as instance_key,
        position as instance_position, registration as instance_registration,
    };
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo, ModuleKey};
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
    use crate::discovery::instances::InstanceId;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::nonempty_completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    // Admit one instance with an open operation before the
    // terminal sequence: mapping, binding, registration, then a
    // current Init call.
    let caller = CallerId(9);
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 42,
    };
    let pid = std::process::id();
    let module = ModuleKey::physical(8, 1, 100, Some("sha-100".into()), "/lib/x.so");
    driver.coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/x.so".into(),
            key: module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("twin".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        60,
    );
    driver.coordinator.registry_mut().publish();
    let pin = std::sync::Arc::new(PidPin::test_proc_only(pid));
    driver
        .coordinator
        .semantic_bindings_mut()
        .insert_for_test(SemanticCallerBinding::scripted(
            caller,
            module.clone(),
            domain,
            image,
            pin,
        ))
        .expect("open-operation caller binds");
    let key = instance_key(domain, image, InstanceId::from_raw(1), module);
    driver
        .coordinator
        .registry_mut()
        .note_instance(instance_registration(key.clone(), caller, 100, None));
    driver.coordinator.registry_mut().publish();
    let facts = crate::semantics_edge::SemanticCall {
        function: "C_SignInit".into(),
        session: 7,
        mechanism: 0x000d,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ts_ns: 110,
        ..Default::default()
    };
    driver
        .coordinator
        .registry_mut()
        .observe_instance_semantic(instance_call(
            key,
            caller,
            instance_position(domain, 1),
            facts,
            None,
        ));
    driver.coordinator.registry_mut().publish();
    let (lossy, started, completed, unknown, state) = {
        let registry = driver.coordinator.registry();
        let edge = registry
            .instance_semantic_edges()
            .next()
            .expect("one admitted edge");
        let semantics = edge.semantics.as_ref().expect("open operation reduces");
        (
            edge.lossy,
            semantics.started(),
            semantics.completed(),
            semantics.unknown(),
            registry.instances().next().expect("one instance").state,
        )
    };
    assert!(
        !lossy && started == 1 && completed == 0 && unknown == 0,
        "the operation opens clean: lossy={lossy} started={started} completed={completed} unknown={unknown}"
    );
    assert_eq!(state, InstanceLifecycle::Observed);
    // The terminal sequence: the Finish fails, then physical
    // uncertainty refuses its cut and ends the domain.
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.semantic.is_some() && driver.semantic_staged,
        "the failed Finish stays staged behind its lane"
    );
    driver.coordinator.reference_prove_image(domain, image);
    driver.coordinator.reference_mark_tail(caller);
    driver.semantic.as_mut().expect("lane").fail_cut_once();
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.semantic.is_none(),
        "terminal loss disposes: the lane releases despite the refused cut"
    );
    // The refused Stopped still terminates existing claims: the
    // open operation ends unknown while the namespace still stands.
    // This state check runs BEFORE gaps(): that helper publishes
    // staged mutations, so the twin must observe the production
    // publication order — never perform the publication whose
    // ordering it verifies.
    let (lossy, stopped, started, completed, unknown, state) = {
        let registry = driver.coordinator.registry();
        let edge = registry
            .instance_semantic_edges()
            .next()
            .expect("one admitted edge");
        let semantics = edge.semantics.as_ref().expect("reduced operation stands");
        (
            edge.lossy,
            edge.reasons.contains(&InstanceReason::CaptureStopped),
            semantics.started(),
            semantics.completed(),
            semantics.unknown(),
            registry.instances().next().expect("one instance").state,
        )
    };
    assert!(
        lossy && stopped,
        "the refused Finish publishes its Stopped negative: lossy={lossy} stopped={stopped}"
    );
    assert!(
        started == 1 && completed == 0 && unknown == 1,
        "the open operation ends unknown, never silently completed: started={started} completed={completed} unknown={unknown}"
    );
    assert_eq!(
        state,
        InstanceLifecycle::Uncertain,
        "the claim is unknown before its namespace disposes"
    );
    let subjects: Vec<String> = gaps(&mut driver)
        .iter()
        .map(|(subject, _)| subject.clone())
        .collect();
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic batch refused for an ended domain"),
        "the nonempty Finish refuses through the audited path: {subjects:?}"
    );
    // The retire then disposes the refused shadow without
    // restoring positives — over claims already unknown.
    driver.completion_source = Some(Box::new(StubCompletionSource(Some(
        SessionNativeCompletion::scripted(domain),
    ))));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the refused shadow retires instead of stranding"
    );
    let (lossy, unknown, state) = {
        let registry = driver.coordinator.registry();
        let edge = registry
            .instance_semantic_edges()
            .next()
            .expect("one admitted edge");
        (
            edge.lossy,
            edge.semantics
                .as_ref()
                .expect("reduced operation stands")
                .unknown(),
            registry.instances().next().expect("one instance").state,
        )
    };
    assert!(
        lossy && unknown == 1 && state == InstanceLifecycle::Uncertain,
        "disposal never revives terminated claims: lossy={lossy} unknown={unknown} state={}",
        state.label()
    );
}

#[test]
fn reclaim_without_handoff_records_no_take() {
    // The reclaim spy sits after the take: a stop with no held
    // handoff records nothing (mutant B — reclaim does nothing —
    // must be indistinguishable from this only when no handoff
    // exists; with one, the take must record).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.pending_install.is_none(), "no handoff held");
    driver.on_stop_requested();
    assert_eq!(
        driver.reclaim_calls,
        Vec::<PromotionEnd>::new(),
        "no handoff means no take recorded"
    );
}

#[test]
fn wind_down_io_threads_spy_records_the_polling_thread() {
    // The OQ-2 "same worker thread" check is only as good as
    // its spy: poll a gated cleanup twice on a worker thread
    // (the I/O is built inside, so nothing !Send crosses) and
    // prove the recorded ids are the worker's, not the test
    // thread's.
    use crate::inventory_semantics::LaneTestIo;
    let test_thread = std::thread::current().id();
    let (recorded, worker) = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let (mut io, _gate) = WindDownIo::gated();
                let mut sink = std::io::sink();
                for _ in 0..2 {
                    let _ = io.poll_terminal_detach(&mut sink);
                }
                (io.threads.borrow().clone(), std::thread::current().id())
            })
            .join()
            .expect("the worker polls twice")
    });
    assert_ne!(worker, test_thread, "the worker is not the test thread");
    assert_eq!(
        recorded,
        vec![worker, worker],
        "the spy records the polling thread"
    );
}

#[test]
fn wind_down_cancel_returns_promptly_and_retains_pending_cleanup() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let submits = Rc::clone(&io.submits);
    let polls = Rc::clone(&io.polls);
    let completes = Rc::clone(&io.completes);
    let threads = Rc::clone(&io.threads);
    driver.semantic = Some(wind_down_lane(io));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let start = Instant::now();
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "cancel returns within its tick budget: {:?}",
        start.elapsed()
    );
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::Cancelled)
    );
    assert_eq!(driver.retiring_domain(), Some(domain));
    {
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("the pending lane winds down in place");
        assert!(!winding.joint, "a legacy wind-down carries no finish");
        assert_eq!(
            winding.lane.as_ref().expect("lane").domain(),
            domain,
            "the same lane winds down"
        );
    }
    // B queues while A winds down: preparation must wait for A.
    queue_request(driver.display.as_mut().expect("display"));
    let (source, mint_polls, _) =
        CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    for _ in 0..3 {
        let start = Instant::now();
        driver.on_tick();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "every pending tick returns within budget: {:?}",
            start.elapsed()
        );
    }
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "selected lane native cleanup failed"),
        "no failure gap while the cleanup pends: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        0,
        "no mint while the detach pends"
    );
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "no retire while the detach pends"
    );
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Queued,
        "B waits while A winds down"
    );
    assert!(
        driver.lifecycle.is_idle(),
        "B prepares nothing while A winds down"
    );
    assert!(
        driver.semantic.is_none(),
        "B installs nothing while A winds down"
    );
    assert_eq!(submits.get(), 1, "the cleanup submits once");
    assert!(polls.get() >= 3, "every tick reaps without joining");
    {
        // The reaps run on the tick thread with no hop; the
        // spy itself is proved faithful on a worker thread by
        // `wind_down_io_threads_spy_records_the_polling_thread`.
        // Running full ticks on a worker thread needs the
        // driver (Rc spies, `Box<dyn LaneTestIo>`) to turn
        // Send — refused as fixture churn for this minor
        // (R1.4 minor ruling).
        let threads = threads.borrow();
        assert!(
            threads.len() >= 3 && threads.iter().all(|id| *id == threads[0]),
            "the same worker thread reaps every poll"
        );
        assert_eq!(
            threads[0],
            std::thread::current().id(),
            "the reaps run on the tick thread"
        );
    }
    release_gate(&gate);
    driver.on_tick();
    assert_eq!(completes.get(), 1, "one joined receipt");
    assert_eq!(driver.retiring_domain(), None, "one retire after the join");
    // The retired domain refuses through the audited path.
    driver
        .coordinator
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            9,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "the retired domain stays refused: {:?}",
        gaps(&mut driver)
    );
    // B's request is processed only after A retires (refused: the
    // bare coordinator holds no manifest permission; installing B
    // needs native preparation, which the privileged loop covers).
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Refused(PromotionRefusal::ProviderUnloaded),
        "B is taken once A retired"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "selected promotion refused"),
        "B's refusal records honestly: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn wind_down_real_cleanup_stays_pending_without_failure_gap() {
    // Sustained pending cleanup: many ticks hold without a gap,
    // then the release joins and retires exactly once.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, gate) = WindDownIo::gated();
        let submits = Rc::clone(&io.submits);
        let polls = Rc::clone(&io.polls);
        let completes = Rc::clone(&io.completes);
        driver.semantic = Some(wind_down_lane(io));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        for _ in 0..10 {
            let start = Instant::now();
            driver.on_tick();
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "every pending tick returns within budget: {:?}",
                start.elapsed()
            );
        }
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the cleanup stays pending"
        );
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            0,
            "no mint while pending"
        );
        assert_eq!(submits.get(), 1, "one submit across sustained polls");
        assert_eq!(polls.get(), 10, "every tick reaps");
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "selected lane native cleanup failed"),
            "no failure gap across sustained pending: {:?}",
            gaps(&mut driver)
        );
        release_gate(&gate);
        driver.on_tick();
        assert_eq!(completes.get(), 1, "one joined receipt");
        assert_eq!(driver.retiring_domain(), None, "one retire after the join");
    }
    // Genuine-Err twin: a truly failed detach reports one gap,
    // stays Unproved with its owner kept, and still retires the
    // namespace through the legacy downstream.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(wind_down_lane(io));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "selected lane native cleanup failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "exactly one failure gap: {:?}",
        gaps(&mut driver)
    );
    assert!(
        failures[0].1.contains("Unproved"),
        "the gap carries the detach error text: {:?}",
        failures[0].1
    );
    assert_eq!(polls.get(), 1, "a failed detach is never re-polled");
    assert_eq!(drops.get(), 0, "the failed owner is kept, never dropped");
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the namespace still retires through the legacy downstream"
    );
    driver
        .coordinator
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            9,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "the retired domain stays refused: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn joint_stop_latches_without_blocking_terminal_sequence() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.quiescent = false;
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(joint_lane(io, false));
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    let start = Instant::now();
    driver.on_stop_requested();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "the Joint stop latches without blocking: {elapsed:?}"
    );
    assert_eq!(
        driver.terminal_seq_calls, 0,
        "the blocking terminal sequence never runs for Joint lanes"
    );
    assert_eq!(driver.joint_begin_calls, 1, "the finish begins once");
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "a begin refusal abandons through the finite stop"
    );
    assert!(driver.semantic.is_none(), "the abandoned lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "joint finish abandoned for exit"),
        "the abandon records honestly: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        0,
        "no mint on the finite stop"
    );
    // A second stop never re-begins.
    driver.on_stop_requested();
    assert_eq!(driver.joint_begin_calls, 1, "the finish begins once");
    assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
}

#[test]
fn joint_lane_stopped_polls_finish_then_wound_down() {
    // Begin-once through the post-retirement hook.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
        driver.on_lane_stopped();
        assert_eq!(driver.joint_begin_calls, 1, "the hook begins once");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "a finished lane resumes at the wound-down phase"
        );
        driver.on_lane_stopped();
        assert_eq!(driver.joint_begin_calls, 1, "a second hook never re-begins");
    }
    // Polling polls the finish: the attempt latches, the state stays.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.joint_finish = JointFinishDriver::Polling;
        driver.on_lane_stopped();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Polling,
            "one poll stays polling"
        );
        assert!(
            driver
                .semantic
                .as_ref()
                .expect("lane")
                .joint_finish_disposition_required(),
            "the step polled the finish"
        );
    }
    // Published polls only the wound-down: the detach reaps.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, gate) = WindDownIo::gated();
        let polls = Rc::clone(&io.polls);
        driver.semantic = Some(joint_lane(io, true));
        driver.joint_finish = JointFinishDriver::Published;
        driver.on_lane_stopped();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "a pending detach stays published"
        );
        assert_eq!(polls.get(), 1, "the step reaped the detach");
        assert_eq!(driver.joint_step_calls, 1, "the hook stepped once");
        // The joined detach completes the final lane.
        release_gate(&gate);
        // The seal drains before the completion, as in production.
        driver
            .semantic
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        driver.on_lane_stopped();
        assert!(driver.semantic.is_none(), "the wound-down lane completes");
    }
    // Published implies finished: an unfinished lane fails closed
    // through the wound-down poll (a finish poll would have
    // latched and stayed, so the divergence proves which poll ran).
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, false));
        driver.joint_finish = JointFinishDriver::Published;
        driver.on_lane_stopped();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "an unfinished Published lane abandons through the wound-down poll"
        );
        assert!(driver.semantic.is_none(), "the lane is held");
        assert_eq!(drops.get(), 0, "held means never dropped");
        assert!(
            driver.joint_first_error.is_some(),
            "the first error is kept"
        );
    }
}

#[test]
fn joint_driver_after_published_polls_only_wound_down() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    driver.semantic = Some(joint_lane(io, true));
    driver.joint_finish = JointFinishDriver::Published;
    queue_request(driver.display.as_mut().expect("display"));
    let ticks_before = driver.display.as_ref().expect("display").account().ticks;
    for _ in 0..8 {
        driver.on_tick();
    }
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "a pending detach never triggers the finite stop"
    );
    assert_eq!(polls.get(), 8, "every hook reaped the detach");
    assert_eq!(driver.joint_step_calls, 8, "every hook stepped once");
    assert_eq!(
        driver.display.as_ref().expect("display").account().ticks,
        ticks_before + 8,
        "every hook still ticked the display"
    );
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Queued,
        "no hook took promotion work"
    );
    assert!(
        driver.lifecycle.is_idle(),
        "the finite stop never triggered"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane")
            .finish_poll_calls_for_test(),
        0,
        "5a: no hook polled the finish past Published"
    );
    release_gate(&gate);
    // The seal drains before the completion, as in production.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert!(
        driver.semantic.is_none(),
        "the joined detach completes the lane"
    );
}

#[test]
fn joint_driver_disposition_required_triggers_finite_stop() {
    use crate::inventory_semantics::SemanticRefusal;
    for reason in [
        SemanticRefusal::Unavailable,
        SemanticRefusal::ProviderStorage,
    ] {
        // The Q-mismatch twin latches Unavailable, the
        // storage-bound twin ProviderStorage; both abandon.
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let mut lane = joint_lane(io, false);
        lane.note_joint_finish_failure(reason);
        driver.semantic = Some(lane);
        driver.joint_finish = JointFinishDriver::Polling;
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "a dispositioned Polling abandons: {reason:?}"
        );
        assert!(driver.semantic.is_none(), "the lane is held: {reason:?}");
        assert_eq!(drops.get(), 0, "held means never dropped: {reason:?}");
        assert!(
            driver.joint_first_error.is_some(),
            "the first error is kept: {reason:?}"
        );
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            0,
            "no mint on abandon: {reason:?}"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish abandoned for exit"),
            "the abandon records honestly ({reason:?}): {:?}",
            gaps(&mut driver)
        );
    }
}

#[test]
fn joint_begin_ok_reaches_polling_without_latch() {
    // The begin-Ok arm runs unprivileged through the scripted
    // begin: a begun finish polls, latches nothing and keeps
    // its lane. A begin that never reaches Polling fails here.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(driver.joint_begin_calls, 1, "the finish begins once");
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    assert!(driver.semantic.is_some(), "the begun lane is kept");
    assert!(
        !driver
            .semantic
            .as_ref()
            .expect("lane")
            .joint_finish_disposition_required(),
        "begin Ok latches nothing"
    );
}

#[test]
fn joint_poll_published_reaches_published_and_counts_once() {
    // The Polling-to-Published arm runs unprivileged through the
    // scripted poll: one poll publishes, and the lane counts
    // exactly that call. A poll that never publishes fails here.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.on_tick();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "poll Published reaches Published"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane")
            .finish_poll_calls_for_test(),
        1,
        "the poll ran once through the lane"
    );
}

#[test]
fn settle_joint_finish_completes_multi_poll_finish() {
    // man-1 Cause 2: a begun finish needing two polls (Pending
    // then Published, the live shape) must reach Published: the
    // classic stop path runs no post-loop hooks, so the
    // pre-retirement settle drives every step itself.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Published(BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        })),
    ]);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.settle_joint_finish();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the settle drives every scripted poll to Published"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane")
            .finish_poll_calls_for_test(),
        2,
        "both polls ran through the lane"
    );
}

fn retained_at_lane_stopped(
    driver: &mut ClassicDriver<'_>,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    use crate::inventory_capture::{RetainedPass, RetainedTerminalPhase, ZeroPassCause};
    let mut outcome = super::tests::retain_with_cause(driver, ZeroPassCause::OperatorStop, None);
    outcome
        .retained
        .as_mut()
        .expect("Finish keeps the run")
        .pass = RetainedPass::Terminal {
        phase: RetainedTerminalPhase::LaneStopped,
    };
    outcome
}

fn poll_one_retained_action(
    driver: &mut ClassicDriver<'_>,
    outcome: crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane>,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    let (run, error) = super::tests::retained_run_of(outcome);
    let stop = || false;
    let clock = super::tests::consume_clock(&stop);
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1,
        deadline: Instant::now() + Duration::from_millis(10),
    };
    poll_retained_classic(driver, run, error, &clock, &mut budget, &mut |_, _| Ok(()))
}

#[test]
fn retained_final_commit_keeps_polling_original_finish() {
    // The native stop has completed, but Detailed Finish needs more
    // than the one poll allowed by on_lane_stopped. The real retained
    // pump must keep the same terminal owner instead of polling Running
    // on a Session which stop has already gated.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let mut lane = joint_lane(io, false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    // A real machine with Finish owns an outstanding request. Leave
    // poll_joint_commit unscripted: a wrong running poll really refuses
    // at its Session boundary, rather than receiving a fabricated Err.
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(driver.joint_finish, JointFinishDriver::Polling);
    let outcome = retained_at_lane_stopped(&mut driver);
    let outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .unwrap()
            .finish_poll_calls_for_test(),
        1,
        "LaneStopped spends one bounded Finish poll"
    );
    let mut outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver.joint_commit_polls, 0,
        "FinalCommit never polls Running"
    );
    assert_eq!(driver.joint_finish, JointFinishDriver::Polling);
    assert_eq!(driver.commit_calls, 0, "no broad commit overtakes Finish");
    assert!(outcome.retained.is_some(), "the original run stays owned");
    for _ in 0..3 {
        outcome = poll_one_retained_action(&mut driver, outcome);
    }
    assert!(
        driver
            .semantic
            .as_ref()
            .unwrap()
            .finish_poll_calls_for_test()
            > 1,
        "the same lane receives subsequent Finish polls"
    );
    assert_eq!(driver.joint_commit_polls, 0);
    assert_eq!(driver.commit_calls, 0);
    assert_eq!(drops.get(), 0, "pending Finish retains the original I/O");
    assert!(driver.joint_first_error.is_none());
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "normal terminal waiting must not become a running-lane failure"
    );
}

#[test]
fn retained_final_commit_waits_for_published_detach_handoff() {
    // Published is not publication_pending(), yet its actual detach
    // still owns the Session. FinalCommit must wait for that join too.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (mut io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let mut lane = joint_lane(io, true);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.on_stop_requested();
    let outcome = retained_at_lane_stopped(&mut driver);
    let outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(driver.joint_finish, JointFinishDriver::Published);
    assert!(
        !driver.publication_pending(),
        "publication alone is complete"
    );
    let mut outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver.joint_commit_polls, 0,
        "a published Finish never polls Running"
    );
    for _ in 0..3 {
        outcome = poll_one_retained_action(&mut driver, outcome);
    }
    assert!(polls.get() > 0, "the actual detach remains pending");
    assert_eq!(driver.commit_calls, 0, "no commit overtakes the detach");
    assert_eq!(drops.get(), 0);
    assert!(driver.semantic.is_some());
    assert!(outcome.retained.is_some());

    release_gate(&gate);
    driver
        .semantic
        .as_mut()
        .unwrap()
        .set_test_joint_frame(false);
    for _ in 0..12 {
        if outcome.retained.is_none() {
            break;
        }
        outcome = poll_one_retained_action(&mut driver, outcome);
    }
    assert!(
        outcome.retained.is_none(),
        "joined handoff completes the run"
    );
    assert!(outcome.error.is_none());
    assert!(
        driver.semantic.is_none(),
        "only the joined take releases the lane"
    );
    assert_eq!(drops.get(), 1, "the original I/O releases once");
    assert_eq!(driver.joint_commit_polls, 0);
    assert_eq!(
        driver.commit_calls, 1,
        "the final broad commit follows handoff"
    );
    assert!(driver.joint_first_error.is_none());
}

#[test]
fn retained_finished_modes_keep_frame_and_detach_ownership() {
    // A completed machine can still owe a native detach. Separately,
    // deliberate held-frame fixtures (with or without a machine seam)
    // must stay owned even after their detach completes. Never repair a
    // healthy consumer by weakening either of those terminal gates.
    for (machine, held_frame) in [(true, false), (true, true), (false, true)] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (mut io, gate) = if held_frame {
            (WindDownIo::completing(), None)
        } else {
            let (io, gate) = WindDownIo::gated();
            (io, Some(gate))
        };
        let polls = Rc::clone(&io.polls);
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let mut lane = if held_frame {
            joint_lane(io, true)
        } else {
            completed_joint_lane(io)
        };
        lane.set_test_joint_machine(machine);
        driver.semantic = Some(lane);
        driver.joint_finish = JointFinishDriver::Polling;
        let mut outcome = retained_at_lane_stopped(&mut driver);
        for _ in 0..8 {
            outcome = poll_one_retained_action(&mut driver, outcome);
        }
        assert!(outcome.retained.is_some(), "the original run stays owned");
        assert!(driver.semantic.is_some());
        assert_eq!(driver.joint_finish, JointFinishDriver::Published);
        assert!(!driver.publication_pending());
        assert!(polls.get() > 0, "the actual detach has been polled");
        assert_eq!(drops.get(), 0);
        assert_eq!(driver.joint_commit_polls, 0);
        assert_eq!(driver.commit_calls, 0);
        assert!(driver.joint_first_error.is_none());

        if held_frame {
            // This negative has no frame-completion proof. Only the
            // existing typed abandon can finish it, with an error and
            // the original owner held, rather than a joined handoff.
            driver.escalate_joint_finish("owned held-frame disposition");
        } else {
            // The frame is already gone; release only this test's
            // original detach gate and let the real take verify it.
            release_gate(gate.as_ref().unwrap());
        }
        let stop = || false;
        let clock = super::tests::consume_clock(&stop);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(driver.semantic.is_none());
        if held_frame {
            assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
            assert!(
                error
                    .unwrap()
                    .to_string()
                    .contains("owned held-frame disposition")
            );
            assert_eq!(
                drops.get(),
                0,
                "an abandoned frame never releases its owner"
            );
        } else {
            assert_eq!(driver.joint_finish, JointFinishDriver::Published);
            assert!(error.is_none());
            assert_eq!(drops.get(), 1, "joined handoff releases the original owner");
        }
    }
}

#[test]
fn retained_final_commit_second_signal_preserves_first_error() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let mut lane = joint_lane(io, false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    let outcome = retained_at_lane_stopped(&mut driver);
    let outcome = poll_one_retained_action(&mut driver, outcome);
    driver.joint_first_error = Some("the earlier terminal failure".into());
    driver.second_signal = Some(&|| true);
    let outcome = poll_one_retained_action(&mut driver, outcome);
    assert_eq!(
        driver.joint_commit_polls, 0,
        "second stop never polls Running"
    );
    assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
    assert!(
        driver.semantic.is_none(),
        "second stop holds the original lane"
    );
    assert_eq!(polls.get(), 0, "the held Session never joins");
    assert_eq!(drops.get(), 0, "the held Session never drops");
    let stop = || false;
    let clock = super::tests::consume_clock(&stop);
    let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        error
            .unwrap()
            .to_string()
            .contains("the earlier terminal failure"),
        "terminal completion keeps the first failure nonzero"
    );
    assert!(gaps(&mut driver).iter().any(|gap| {
        gap.0 == "joint finish held for exit" && gap.1 == "second stop during joint finish"
    }));
}

#[test]
fn settle_joint_finish_single_poll_completes() {
    // Healthy twin: a finish that publishes on its first poll
    // settles in one step, like the post-retirement hook.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.settle_joint_finish();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "one poll publishes"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane")
            .finish_poll_calls_for_test(),
        1,
        "the poll ran once through the lane"
    );
}

#[test]
fn settle_joint_finish_escalates_on_second_signal() {
    // Healthy twin: a second operator signal holds the begun
    // finish for exit instead of stepping it: the run is leaving.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.second_signal = Some(&|| true);
    driver.settle_joint_finish();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second signal holds the finish for exit"
    );
    assert!(driver.semantic.is_none(), "the held lane leaves the driver");
}

#[test]
fn settle_joint_finish_ignores_unbegun_and_legacyless() {
    // Healthy twin: unbegun finishes and drivers without a Joint
    // lane are untouched; the post-retirement hook owns those.
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.joint_finish = JointFinishDriver::NotBegun;
        driver.settle_joint_finish();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::NotBegun,
            "an unbegun finish stays unbegun"
        );
        assert_eq!(
            driver.joint_step_calls, 0,
            "nothing steps an unbegun finish"
        );
    }
    {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.semantic = None;
        driver.joint_finish = JointFinishDriver::Polling;
        driver.settle_joint_finish();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Polling,
            "no lane means no finish to settle"
        );
        assert_eq!(driver.joint_step_calls, 0, "nothing steps without a lane");
    }
}

#[test]
fn scan_stop_settles_begun_joint_finish() {
    // The scan-fallback (lane == None) post-loop path must drive a
    // begun Joint finish exactly like the native-lane path: the
    // stop begins it (Polling), the settle drains every poll, and
    // the terminal consume reaps a Published lane instead of
    // stranding a Polling one.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Published(BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        })),
    ]);
    driver.semantic = Some(lane);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    assert!(outcome.retained.is_none(), "the stopped scan run finalizes");
    assert!(outcome.error.is_none(), "the stop carries no error");
    assert!(outcome.zero_pass.is_some(), "a zero-pass stop is reported");
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the scan path settles the begun finish"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane")
            .finish_poll_calls_for_test(),
        2,
        "both polls ran through the lane"
    );
}

#[test]
fn scan_stop_settle_escalation_publishes_held_gap() {
    // Scan-path twin: a second operator signal during the settle
    // holds the begun finish for exit, and the held gap publishes
    // with the stop instead of stranding a Polling finish.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.second_signal = Some(&|| true);
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    assert!(outcome.retained.is_none(), "the stopped scan run finalizes");
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second signal holds the scan-path finish"
    );
    assert!(driver.semantic.is_none(), "the held lane leaves the driver");
    let held = committed_gaps_by_subject(&mut driver, "joint finish held for exit");
    assert_eq!(held.len(), 1, "the held gap publishes with the stop");
    assert_eq!(
        held[0].1, "second stop during joint finish",
        "the gap names the escalation"
    );
}

#[test]
fn settle_joint_finish_bound_abandons_never_latching_finish() {
    // A begun finish whose polls never latch (sticky Pending, no
    // disposition) still ends within an explicit wall bound: at
    // the bound it abandons with its own settle-bound gap (total
    // time, never "without progress": the settle measures no
    // progress) and its own held cause (never "second stop": no
    // second signal happened). The short test bound stands in
    // for the production settle backstop.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    let started = Instant::now();
    driver.settle_joint_finish_with_bound(Duration::from_millis(120));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the settle ends within the bound"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the bound abandons a never-latching finish"
    );
    assert!(driver.semantic.is_none(), "the held lane leaves the driver");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish settle bound reached"),
        "the bound keeps its own cause, not a second stop"
    );
    driver.commit(false).expect("the stop commit runs");
    let stalled = committed_gaps_by_subject(&mut driver, "joint finish settle bound reached");
    assert_eq!(stalled.len(), 1, "the bound discloses the wedge");
    assert!(
        stalled[0].1.contains("did not complete within")
            && stalled[0]
                .1
                .contains("settle polls; abandoning the finish for exit"),
        "the gap words total time, never progress it never measured: {:?}",
        stalled[0].1
    );
    let held = committed_gaps_by_subject(&mut driver, "joint finish held for exit");
    assert_eq!(held.len(), 1, "the escalation discloses the hold");
    assert_eq!(
        held[0].1, "joint finish settle bound reached",
        "the held gap names the bound cause, not a second stop"
    );
    let machine_trips = committed_gaps_by_subject(&mut driver, "joint finish made no progress");
    assert!(
        machine_trips.is_empty(),
        "the settle never borrows the machine trip's gap: {:?}",
        machine_trips
    );
}

#[test]
fn settle_joint_finish_latch_mid_settle_abandons() {
    // A finish that latches mid-settle (Pending, then a refused
    // poll) ends Abandoned with the lane held and the first error
    // kept: the next step observes the latch and abandons.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Err(crate::inventory_semantics::SemanticRefusal::Unavailable),
    ]);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.settle_joint_finish();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the mid-settle latch abandons the finish"
    );
    assert!(driver.semantic.is_none(), "the held lane leaves the driver");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert_eq!(
        driver.joint_step_calls, 3,
        "Pending, refusal, then the latch-observing step"
    );
}

#[test]
fn normal_first_stop_finish_refusal_returns_nonzero_without_retained_publication() {
    for (refused, prior_winding_error) in [(false, false), (false, true), (true, false)] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        if prior_winding_error {
            driver.joint_first_error = Some("earlier promotion winding refusal".into());
        }
        if refused {
            let mut lane = joint_lane(WindDownIo::completing(), false);
            lane.set_scripted_finish_begin_for_test(Some(Ok(())));
            lane.set_scripted_finish_poll_queue_for_test(vec![Err(
                crate::inventory_semantics::SemanticRefusal::Unavailable,
            )]);
            driver.semantic = Some(lane);
            driver.coordinator.note_scope_gap(
                "global native retirement".into(),
                "original static ownership remains uncertain; replacement admission is blocked"
                    .into(),
            );
        }
        driver.second_signal = Some(&|| false);
        assert!(!driver.suspended);
        assert_eq!(driver.joint_finish, JointFinishDriver::NotBegun);
        let stop_now = || true;
        let clock = super::tests::consume_clock(&stop_now);
        let outcome: ClassicOutcome<FacadeLane> =
            run_classic_finalizing(&mut driver, None, &clock, None, &mut |_, _| Ok(()));
        assert!(
            outcome.retained.is_none(),
            "the actual normal stop finalized"
        );
        assert!(!driver.suspended, "no posed retained publication");
        let (stopped, error, zero_pass) =
            driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(stopped.is_none(), "no native completion was manufactured");
        assert!(
            zero_pass.is_some(),
            "the informational pass-zero fact stays"
        );
        if refused {
            assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
            assert!(
                driver.semantic.is_none(),
                "uncertain custody is held for exit"
            );
            assert_eq!(driver.joint_begin_calls, 1);
            assert_eq!(driver.joint_step_calls, 2, "no second signal or backstop");
        }
        let terminal = combine_semantic_terminal_errors(error, Ok(()));
        assert_eq!(
            terminal.is_err(),
            refused,
            "a refused normal first stop must return its terminal error"
        );
        if let Err(error) = terminal {
            assert_eq!(crate::run::failure_exit_code(&error), 1);
        }
        if prior_winding_error {
            assert_eq!(
                driver.joint_first_error.as_deref(),
                Some("earlier promotion winding refusal"),
                "a normal stop without terminal abandonment leaves the prior refusal alone"
            );
        }
    }
}

#[test]
fn terminal_finish_refusal_completes_first_stop_without_second_signal_or_backstop() {
    struct TerminalWriter {
        bytes: Vec<u8>,
        fail: bool,
        report: PathBuf,
        drops: Rc<Cell<usize>>,
        order: Rc<RefCell<Vec<&'static str>>>,
    }
    impl std::io::Write for TerminalWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            assert_eq!(self.drops.get(), 0, "custody survives output attempts");
            assert!(
                self.report.exists(),
                "the independent report committed first"
            );
            self.order.borrow_mut().push("stdout attempted");
            if self.fail {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // The separate actual-worker regression owns Refused, the original
    // ticket and replacement refusal. This composed consumer proof maps
    // that failure through the existing substituted Finish seam; it does
    // not construct a Session/Q/native domain or a native completion.
    for (refused, normal) in [(true, false), (false, false), (true, true), (false, true)] {
        for json in [true, false] {
            for stdout_fails in [false, true] {
                let case = format!(
                    "refused={refused}, normal={normal}, json={json}, stdout_fails={stdout_fails}"
                );
                let mut coordinator = coordinator();
                let mut stream_state = StreamState::new();
                // Production installs this opening view before any
                // refusal/publication staging. A pending final must reuse
                // it instead of taking a fresh read through the guard.
                stream_state.last_stream_view = Some(Arc::new(Presentation::capture(
                    &coordinator,
                    "system",
                    1,
                    1,
                    0,
                )));
                let headless = headless_display();
                let mut driver = driver_with_display(&mut coordinator, headless.display);
                let drops = Rc::new(Cell::new(0));
                let custody = if refused {
                    let mut io = WindDownIo::completing();
                    io.drop_spy = Some(Rc::clone(&drops));
                    let counts = (
                        Rc::clone(&io.submits),
                        Rc::clone(&io.polls),
                        Rc::clone(&io.completes),
                    );
                    let mut lane = joint_lane(io, false);
                    if normal {
                        lane.set_scripted_finish_begin_for_test(Some(Ok(())));
                    }
                    lane.set_scripted_finish_poll_queue_for_test(vec![Err(
                        crate::inventory_semantics::SemanticRefusal::Unavailable,
                    )]);
                    driver.semantic = Some(lane);
                    if !normal {
                        driver.joint_finish = JointFinishDriver::Polling;
                    }
                    driver.coordinator.note_scope_gap(
                            "global native retirement".into(),
                            "original static ownership remains uncertain; replacement admission is blocked".into(),
                        );
                    Some(counts)
                } else {
                    None
                };
                driver.second_signal = Some(&|| false);
                let stop_now = || normal;
                let clock = super::tests::consume_clock(&stop_now);
                let mut publish = |driver: &mut ClassicDriver<'_>, point: Publish<'_>| {
                    match point {
                        Publish::Pass { now_ns, .. } | Publish::Stop { now_ns, .. } => {
                            let _ =
                                stream_view_guarded(driver, &mut stream_state, "system", 1, now_ns);
                        }
                        Publish::Retiring { .. } => {}
                    }
                    Ok(())
                };
                let mut outcome = if normal {
                    assert!(!driver.suspended);
                    assert_eq!(driver.joint_finish, JointFinishDriver::NotBegun);
                    run_classic_finalizing(&mut driver, None, &clock, None, &mut publish)
                } else {
                    super::tests::retain_with_cause(
                        &mut driver,
                        crate::inventory_capture::ZeroPassCause::OperatorStop,
                        None,
                    )
                };
                if normal {
                    assert!(outcome.retained.is_none(), "real normal first stop: {case}");
                    assert!(!driver.suspended, "no posed retained publication: {case}");
                }
                if refused && !normal {
                    let run = outcome
                        .retained
                        .as_mut()
                        .expect("the stop retains its owner");
                    assert_eq!(
                        run.stop_cause,
                        Some(crate::inventory_capture::ZeroPassCause::OperatorStop)
                    );
                    // The existing I2 disposal row: same run and owners,
                    // never a fabricated completion receipt.
                    run.block = Some(RetainedBlock::Publication);
                }
                let (stopped, error, zero_pass) =
                    driver.consume_outcome(outcome, &clock, &mut publish);
                assert!(stopped.is_none(), "no native completion: {case}");
                let zero = zero_pass.expect("the scan-only fixture completed zero passes");
                assert_eq!(
                    zero.cause,
                    crate::inventory_capture::ZeroPassCause::OperatorStop
                );
                assert_eq!(zero.discarded, 0);
                assert!(
                    zero.stderr_line()
                        .contains("stopped with 0 completed passes")
                );
                if refused {
                    assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
                    assert!(driver.semantic.is_none(), "the lane is held for exit");
                    assert_eq!(driver.joint_step_calls, 2, "no signal or backstop: {case}");
                    assert!(
                        error.as_ref().is_some_and(|error| error
                            .to_string()
                            .contains("joint finish disposition required")),
                        "the consumer returned its original failure: {case}"
                    );
                } else {
                    assert!(error.is_none(), "healthy zero-pass twin: {case}");
                }

                // Read the real guarded publication. In particular, do
                // not use the gaps() helper: it publishes staged registry
                // work and would hide a missing terminal publication.
                let presentation = final_view_guarded(&driver, &stream_state, "system", 1, 2);
                let directory = tempfile::tempdir().unwrap();
                std::fs::set_permissions(
                    directory.path(),
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                )
                .unwrap();
                let report = directory.path().join("terminal.json");
                let sink = AtomicFile::create(&report).unwrap();
                let order = Rc::new(RefCell::new(Vec::new()));
                let mut stdout = TerminalWriter {
                    bytes: Vec::new(),
                    fail: stdout_fails,
                    report: report.clone(),
                    drops: Rc::clone(&drops),
                    order: Rc::clone(&order),
                };
                let output = crate::inventory_capture::finish_native(
                    stopped,
                    |native| {
                        assert!(native.is_none(), "no detach/drain evidence: {case}");
                        order.borrow_mut().push("output begins");
                        let output = finish_output(
                            Some(sink),
                            &mut EventLogState::new(None),
                            &mut stream_state,
                            &presentation,
                            json,
                            false,
                            &mut WriterStdout(&mut stdout),
                            native,
                            None,
                        );
                        order.borrow_mut().push("output returned");
                        output
                    },
                    &|| {
                        assert_eq!(order.borrow().last(), Some(&"output returned"));
                        assert!(report.exists());
                        assert_eq!(drops.get(), 0, "no release before output: {case}");
                        order.borrow_mut().push("outputs attempted");
                        false
                    },
                    &mut |_| panic!("no invented detach progress: {case}"),
                    |_| panic!("no stopped native owner to release: {case}"),
                );
                assert_eq!(output.report_committed, Some(true), "{case}");
                assert_eq!(output.exit_code(), i32::from(stdout_fails), "{case}");
                assert_eq!(order.borrow().last(), Some(&"outputs attempted"));
                assert!(order.borrow().contains(&"stdout attempted"), "{case}");
                if stdout_fails {
                    assert!(
                        output.failures().iter().any(|failure| {
                            failure.contains("stdout failed") && failure.contains("accepted 0 of")
                        }),
                        "the independent sink failure is disclosed: {case}"
                    );
                }
                let bytes = std::fs::read(&report).unwrap();
                let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(document["observation"]["passes"], 0);
                for field in ["lane", "settlement", "retirement", "attach", "lifecycle"] {
                    assert!(
                        document["observation"].get(field).is_none(),
                        "no native completion receipt: {field}, {case}"
                    );
                }
                assert_ne!(
                    document["observation"]["semantic_capture"]["final_drain"],
                    true
                );
                assert_ne!(
                    document["observation"]["semantic_capture"]["stop_quiescence"],
                    "quiesced"
                );
                let gaps = document["gaps"].as_array().unwrap();
                assert!(
                    gaps.iter().any(|gap| {
                        gap["subject"] == crate::inventory_capture::ZERO_PASS_GAP_SUBJECT
                    }),
                    "the actual report retains the pass-0 fact: {case}"
                );
                for subject in [
                    "global native retirement",
                    "joint finish abandoned for exit",
                ] {
                    assert_eq!(
                        gaps.iter().any(|gap| gap["subject"] == subject),
                        refused,
                        "uncertainty is reported exactly when present: {subject}, {case}"
                    );
                }
                if refused {
                    assert!(gaps.iter().any(|gap| {
                            gap["subject"] == "global native retirement"
                                && gap["reason"].as_str().unwrap().contains(
                                    "original static ownership remains uncertain; replacement admission is blocked"
                                )
                        }));
                }
                assert!(
                    gaps.iter().all(|gap| {
                        gap["subject"] != "joint finish settle bound reached"
                            && !gap["reason"]
                                .as_str()
                                .unwrap()
                                .contains("second stop during joint finish")
                    }),
                    "no second signal/backstop: {case}"
                );
                if !stdout_fails {
                    if json {
                        assert_eq!(stdout.bytes, bytes, "both sinks agree: {case}");
                    } else {
                        // Concise text carries the PARTIAL coverage, the
                        // gap summary (F1: plain subjects with counts),
                        // and the `-v` hint; per-gap `gap [` lines stay
                        // verbose-only (the JSON above pins every gap).
                        // The zero-pass subject is always present here;
                        // the other two subjects vary by case (refused
                        // vs clean stop), so only the always-present one
                        // is pinned in concise.
                        let text = String::from_utf8(stdout.bytes).unwrap();
                        assert!(
                            text.contains("coverage: partial"),
                            "concise zero-pass coverage: {case}: {text}"
                        );
                        assert!(
                            text.contains(crate::cli::VERBOSE_HINT),
                            "concise zero-pass hint: {case}: {text}"
                        );
                        assert!(
                            text.contains("gaps: "),
                            "concise gap summary present: {case}: {text}"
                        );
                        assert!(
                            text.contains(crate::inventory_capture::ZERO_PASS_GAP_SUBJECT),
                            "concise gap summary names the zero-pass gap: {case}: {text}"
                        );
                        assert!(
                            !text.contains("gap ["),
                            "per-gap lines stay verbose-only: {case}: {text}"
                        );
                    }
                }
                // The command combines its primary error AFTER output;
                // a truthful pass-0 disclosure cannot make it successful.
                let terminal = combine_semantic_terminal_errors(error, Ok(()));
                let status = match &terminal {
                    Err(error) => crate::run::failure_exit_code(error),
                    Ok(()) => output.exit_code(),
                };
                assert_eq!(terminal.is_err(), refused, "{case}");
                assert_eq!(status, i32::from(refused || stdout_fails), "{case}");
                if let Some((submits, polls, completes)) = custody {
                    assert_eq!(submits.get(), 0, "no terminal cleanup invented");
                    assert_eq!(polls.get(), 0, "no detach join attempted");
                    assert_eq!(completes.get(), 0, "no native completion minted");
                }
                assert_eq!(
                    drops.get(),
                    0,
                    "uncertain custody survives final output: {case}"
                );
            }
        }
    }
}

/// Nonzero live-derived stop counts for the disclosure twins: the
/// live-run shape (a burst collected, refresh scans refused),
/// scripted because substituted lanes carry no live Session.
/// Shed stays real and is noted per test.
fn scripted_nonzero_stop_counts() -> crate::inventory_semantics::ScriptedStopCounts {
    use crate::attach::image_query::ImageQueryRefusal;
    let mut refusal_counts = [0u64; 12];
    for _ in 0..10 {
        crate::inventory_semantics::count_scan_refusals(
            &mut refusal_counts,
            &[ImageQueryRefusal::Unknown],
        );
    }
    for _ in 0..2 {
        crate::inventory_semantics::count_scan_refusals(
            &mut refusal_counts,
            &[ImageQueryRefusal::Custody],
        );
    }
    crate::inventory_semantics::ScriptedStopCounts {
        refusal_counts,
        collected_calls: 68,
        joined_calls: 5,
        scan_refusals: 12,
        overflow_refusals: 0,
    }
}

/// The stop line the disclosure twins expect: scripted
/// collected/joined/refused, real shed, no bound callers in the
/// scene.
fn expected_stop_line() -> String {
    crate::inventory_semantics::semantic_stop_line(68, 5, 7, 0, 0, 12, 0, 0, 0)
}

#[test]
fn semantic_stop_counts_carry_ring_loss_as_lost() {
    // Ring loss rides the stop line as its own `lost` term in
    // records, never folded into the shed call count: the
    // conservation identity stays collected == joined + shed.
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_shed_calls(7);
    lane.note_events_ring_loss(11);
    let mut coordinator = coordinator();
    let counts = SemanticStopCounts::read(&mut lane, &mut coordinator);
    assert_eq!(counts.shed, 7, "shed counts drained calls only");
    assert_eq!(counts.lost, 11, "ring loss reads as lost records");
    assert_eq!(
        crate::inventory_semantics::semantic_stop_line(68, 5, 7, 11, 0, 12, 3, 2, 1),
        "p11scope: semantic calls: collected 68, joined 5, shed 7, lost 11, bindings 0, refused 12, \
             hook misses 3, eras 2, instances 1"
    );
}

/// The deferred unarmed-retry rows' repeats, after a publish.
fn unarmed_retry_rows(coordinator: &mut InventoryCoordinator<OsProcessSource>) -> Vec<u64> {
    coordinator.registry_mut().publish();
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| {
            gap.subject == crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT
                && gap.reason == crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON
        })
        .map(|(_, repeats)| *repeats)
        .collect()
}

/// Every stop path reads its counts through the one reader, which
/// first drains the lane's undisclosed unarmed-at-cap tally: the
/// funnel (read by the stop line just after) and the counted row
/// carry the exact count, and a second read adds nothing.
#[test]
fn semantic_stop_counts_drain_the_unarmed_retry_tally() {
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.pose_retry_unarmed_for_test(37);
    let mut coordinator = coordinator();
    let _ = SemanticStopCounts::read(&mut lane, &mut coordinator);
    assert_eq!(coordinator.joint_birth_funnel().retry_unarmed_at_cap, 37);
    assert_eq!(unarmed_retry_rows(&mut coordinator), vec![37]);
    let _ = SemanticStopCounts::read(&mut lane, &mut coordinator);
    assert_eq!(
        coordinator.joint_birth_funnel().retry_unarmed_at_cap,
        37,
        "drained once, never double counted"
    );
    assert_eq!(unarmed_retry_rows(&mut coordinator), vec![37]);
}

/// The final dispatcher drains a still-seated lane's tally (one
/// that armed past its stop disclosure, or never reached one)
/// with one commit, before the final view; an empty tally commits
/// nothing.
#[test]
fn final_dispatcher_drains_a_seated_lane_unarmed_tally() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.commit_calls, 0, "nothing to drain commits nothing");
    driver
        .semantic
        .as_mut()
        .expect("seated")
        .pose_retry_unarmed_for_test(9);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.commit_calls, 1, "the unarmed leg commits once");
    assert_eq!(
        driver.coordinator.joint_birth_funnel().retry_unarmed_at_cap,
        9
    );
    assert_eq!(
        committed_unarmed_retry_rows(driver.coordinator),
        vec![9],
        "the final commit itself published the row"
    );
}

/// A failed final unarmed commit is named, never silent: the
/// commit error stages as its own gap and the row stays staged
/// (nothing claims it published).
#[test]
fn final_dispatcher_names_a_failed_unarmed_commit() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.pose_retry_unarmed_for_test(9);
    driver.semantic = Some(lane);
    fail_next_classic_commit_for_test("posed final commit failure");
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.commit_calls, 1, "the unarmed leg tried once");
    assert!(
        committed_unarmed_retry_rows(driver.coordinator).is_empty(),
        "a failed commit published nothing"
    );
    assert_eq!(
        driver
            .coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(subject, _)| subject == "unarmed retry disclosure commit failed")
            .map(|(_, reason)| reason)
            .collect::<Vec<_>>(),
        vec!["posed final commit failure".to_string()],
        "the failed commit is named with its error"
    );
    assert_eq!(
        unarmed_retry_rows(driver.coordinator),
        vec![9],
        "the row stays staged for a later commit"
    );
}

/// The deferred unarmed-retry rows' repeats already committed:
/// reads the published registry without publishing.
fn committed_unarmed_retry_rows(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<u64> {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| {
            gap.subject == crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT
                && gap.reason == crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON
        })
        .map(|(_, repeats)| *repeats)
        .collect()
}

/// Committed gaps for one subject on a bare coordinator, read
/// without publishing.
fn committed_subject_count(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> usize {
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == subject)
        .count()
}

/// Where the cross-module terminal fixture seats its lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalSeatForTest {
    /// The seated lane, its finish begun (Polling).
    Seated,
    /// A Joint promotion winding, its finish begun (Polling).
    Winding,
    /// No lane: the publication stands with no owner (the lane is
    /// held for exit beside the driver).
    Orphan,
}

/// The operator line a drop-path abandon warns.
pub(crate) fn drop_abandon_line_for_test() -> String {
    ClassicDriver::held_live_publication_line(None, true).expect("an abandon is owed a line")
}

/// Drive one terminal path of a headless driver over `coordinator`
/// with `lane` seated as asked (test only): the real-machine fixtures
/// hand in a coordinator whose publication a real machine left in a
/// given phase. The settle bound is zero, so a settling path holds at
/// once. The direct stop runs its real settle hook, the stuck path
/// its real hold, the final path the real dispatcher and the drop
/// path the real drop; the retained entry and block call the owner
/// with their path (their call sites are pinned by the owner guard).
/// Returns the owner's typed records and the warned lines.
pub(crate) fn run_terminal_path_for_test(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    mut lane: crate::inventory_semantics::AttestedSemanticLane,
    seat: TerminalSeatForTest,
    path: TerminalPath,
) -> (Vec<TerminalPublicationRecord>, Vec<String>) {
    lane.set_test_joint_machine(true);
    let headless = headless_display();
    let _ = take_terminal_records_for_test();
    let _ = take_warned_for_test();
    pose_terminal_settle_bound_for_test(Some(Duration::ZERO));
    {
        let mut driver = driver_with_display(coordinator, headless.display);
        match seat {
            TerminalSeatForTest::Seated => {
                driver.semantic = Some(lane);
                driver.joint_finish = JointFinishDriver::Polling;
                driver.joint_commit_pending = true;
            }
            TerminalSeatForTest::Winding => {
                driver.retiring = Some(RetiringDomain {
                    domain: lane.domain(),
                    completion: None,
                    winding: Some(WindingLane {
                        lane: Some(lane),
                        finish: JointFinishDriver::Polling,
                        joint: true,
                        joined: false,
                        stop_disclosed: false,
                    }),
                });
            }
            TerminalSeatForTest::Orphan => ExitRetention::hold(lane),
        }
        match path {
            TerminalPath::DirectStop => driver.settle_joint_finish(),
            TerminalPath::RetainedStuck => {
                driver.hold_stuck_retained_joint_publication(Duration::from_secs(1))
            }
            TerminalPath::FinalDispatch => {
                driver.commit_terminal_disclosures_for_final(true, false)
            }
            TerminalPath::RetainedEntry | TerminalPath::RetainedDispose => {
                driver.own_terminal_joint_publications(path)
            }
            TerminalPath::Drop => {}
        }
    }
    pose_terminal_settle_bound_for_test(None);
    (take_terminal_records_for_test(), take_warned_for_test())
}

/// The owner's backstop: an arm that leaves its publication
/// standing (posed by skipping the arm) is still resolved before
/// the path commits, named "its owner left it standing", and the
/// record says Abandoned.
#[test]
fn terminal_owner_backstop_resolves_a_skipped_arm() {
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let _ = take_terminal_records_for_test();
    SKIP_OWNER_ARM_FOR_TEST.with(|skip| skip.set(true));
    driver.own_terminal_joint_publications(TerminalPath::FinalDispatch);
    SKIP_OWNER_ARM_FOR_TEST.with(|skip| skip.set(false));
    assert!(
        !driver.coordinator.publication_pending(),
        "the backstop resolved it"
    );
    let records = take_terminal_records_for_test();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].owner, PublicationOwner::Orphan);
    assert_eq!(records[0].resolution, TerminalResolution::Abandoned);
    let named: Vec<String> = driver
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "unfinished joint publication abandoned")
        .map(|(_, reason)| reason)
        .collect();
    assert_eq!(
        named,
        vec![format!(
            "{}; its owner left it standing",
            TerminalPath::FinalDispatch.cause()
        )]
    );
}

/// The drop's operator line warns only for an abandon: a drop with
/// nothing standing records NothingStood and warns no abandon line
/// (the condition's true direction; the cells pin the abandon side).
#[test]
fn drop_with_nothing_standing_warns_no_abandon_line() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let _ = take_terminal_records_for_test();
    let _ = take_warned_for_test();
    {
        let driver = driver_with_display(&mut coordinator, headless.display);
        assert!(!driver.coordinator.publication_pending());
    }
    let records = take_terminal_records_for_test();
    let drops: Vec<_> = records
        .iter()
        .filter(|record| record.path == TerminalPath::Drop)
        .collect();
    assert_eq!(drops.len(), 1, "{records:?}");
    assert_eq!(drops[0].owner, PublicationOwner::Nothing);
    assert_eq!(drops[0].resolution, TerminalResolution::NothingStood);
    let line = drop_abandon_line_for_test();
    let warned = take_warned_for_test();
    assert_eq!(
        warned.iter().filter(|warned| **warned == line).count(),
        0,
        "no abandon, no drop line: {warned:?}"
    );
}

/// The total abandon over every combination of the publication's
/// phase flags, posed (the real-machine cells pin the reachable
/// ones; the context-only, registry-only and unapplied-bound
/// shapes have no real fixture): the lane-owned and the ownerless
/// abandon both leave nothing pending, the arm is the expected
/// one, a resolved phase stages exactly one named gap, and the
/// plain commit after it succeeds.
#[test]
fn joint_abandon_is_total_over_every_phase_combination() {
    use crate::discovery::engine::inventory_coordinator::{
        JointAbandonOutcome, RegistryJointPhase,
    };
    let mut cells = 0;
    for ownerless in [false, true] {
        for context in [false, true] {
            for registry in [
                RegistryJointPhase::Absent,
                RegistryJointPhase::UnappliedUnbound,
                RegistryJointPhase::UnappliedBound,
                RegistryJointPhase::AppliedUnbound,
                RegistryJointPhase::AppliedBound,
            ] {
                let cell = format!("ownerless={ownerless} context={context} {registry:?}");
                let mut coordinator = coordinator();
                if context {
                    coordinator.pose_pending_joint_publication_for_test();
                }
                let flags = match registry {
                    RegistryJointPhase::Absent => None,
                    RegistryJointPhase::UnappliedUnbound => Some((false, false)),
                    RegistryJointPhase::UnappliedBound => Some((false, true)),
                    RegistryJointPhase::AppliedUnbound => Some((true, false)),
                    RegistryJointPhase::AppliedBound => Some((true, true)),
                };
                if let Some((applied, bound)) = flags {
                    coordinator
                        .registry_mut()
                        .pose_joint_phase_for_test(applied, bound);
                }
                let phase = coordinator.joint_publication_phase();
                assert_eq!(
                    (phase.context, phase.registry),
                    (context, registry),
                    "{cell}"
                );
                let record = if ownerless {
                    coordinator.abandon_ownerless_joint_publication("posed".to_string())
                } else {
                    let mut lane = joint_lane(WindDownIo::completing(), false);
                    coordinator.abandon_unfinished_joint_publication(
                        &mut lane,
                        None,
                        "posed".to_string(),
                    )
                };
                let expected = match (context, registry) {
                    (false, RegistryJointPhase::Absent) => JointAbandonOutcome::NothingPending,
                    (true, RegistryJointPhase::Absent) => JointAbandonOutcome::ContextReleased,
                    (
                        _,
                        RegistryJointPhase::UnappliedUnbound | RegistryJointPhase::UnappliedBound,
                    ) => JointAbandonOutcome::CancelledUnapplied,
                    (_, RegistryJointPhase::AppliedUnbound | RegistryJointPhase::AppliedBound) => {
                        JointAbandonOutcome::FinishedFromRecord
                    }
                };
                assert_eq!(record.outcome, expected, "{cell}");
                assert_eq!(record.lane_owned, !ownerless, "{cell}");
                assert!(!coordinator.publication_pending(), "{cell}: nothing pends");
                let named = coordinator
                    .registry()
                    .staged_scope_gaps_for_test()
                    .into_iter()
                    .filter(|(subject, _)| subject == "unfinished joint publication abandoned")
                    .count();
                let resolved = usize::from(expected != JointAbandonOutcome::NothingPending);
                assert_eq!(named, resolved, "{cell}: one named gap per resolved phase");
                coordinator
                    .commit_batch(false)
                    .unwrap_or_else(|error| panic!("{cell}: plain commit: {error:#}"));
                cells += 1;
            }
        }
    }
    assert_eq!(cells, 20);
}

/// The retained path's terminal owner: a retained run (the real
/// loop suspended it) drains beside a winding whose finish still
/// owns an unfinished publication. The retained entry settles or
/// holds the winding before any retained commit, so the drain
/// ends with the hold's named cause (no refused commit), the
/// drained unarmed-retry row and the abandon publish exactly
/// once, and nothing pends.
#[test]
fn retained_path_resolves_a_winding_publication_before_its_commits() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut seated = joint_lane(WindDownIo::completing(), false);
    seated.set_scripted_joint_begin_for_test(Some(Ok(())));
    seated.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(seated);
    driver.joint_commit_pending = true;
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, error) = super::tests::retained_run_of(outcome);
    // The lane that suspended the loop leaves; a winding whose
    // finish strands its publication stays beside the run.
    if let Some(lane) = driver.semantic.take() {
        ExitRetention::hold(lane);
    }
    driver.joint_commit_pending = false;
    winding_with_pending_publication(&mut driver, None, true);
    let _ = take_terminal_records_for_test();
    pose_terminal_settle_bound_for_test(Some(Duration::from_millis(120)));
    let stop_now = || false;
    let clock = super::tests::consume_clock(&stop_now);
    let (_stopped, error, _zero_pass) = driver.consume_retained_run_with_bound(
        run,
        error,
        &clock,
        &mut |_, _| Ok(()),
        Duration::from_secs(5),
    );
    pose_terminal_settle_bound_for_test(None);
    // The held winding keeps its typed cause as the run error, as
    // on the direct stop's bound hold.
    assert_eq!(
        error.map(|error| error.to_string()).as_deref(),
        Some("joint finish settle bound reached"),
        "the hold names its cause"
    );
    assert!(!driver.coordinator.publication_pending(), "nothing pends");
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false)
    );
    let records = take_terminal_records_for_test();
    let entry: Vec<_> = records
        .iter()
        .filter(|record| record.path == TerminalPath::RetainedEntry)
        .collect();
    assert_eq!(entry.len(), 1, "{records:?}");
    assert_eq!(entry[0].owner, PublicationOwner::Winding);
    assert_eq!(entry[0].resolution, TerminalResolution::Abandoned);
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        1
    );
}

/// The winding settle's completion: a winding whose begun finish
/// publishes after two pending polls completes its publication on
/// every path that settles a winding (the direct stop, the
/// retained entry and the retained block). The owner records
/// Finished, the finish is Published with its lane still owned by
/// the winding, no hold, abandon or bound gap stages, and the
/// commit after it publishes none of them.
#[test]
fn winding_settle_completes_a_publishing_finish() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    for path in [
        TerminalPath::DirectStop,
        TerminalPath::RetainedEntry,
        TerminalPath::RetainedDispose,
    ] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let receipt = BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        };
        winding_with_pending_publication(
            &mut driver,
            Some(vec![
                Ok(JointCommitProgress::Pending),
                Ok(JointCommitProgress::Pending),
                Ok(JointCommitProgress::Published(receipt)),
            ]),
            true,
        );
        let polls_before = winding_polls(&driver);
        let _ = take_terminal_records_for_test();
        pose_terminal_settle_bound_for_test(Some(Duration::from_secs(5)));
        crate::inventory_semantics::scripted_finish_completes_posed_for_test(true);
        match path {
            TerminalPath::DirectStop => {
                driver.on_stop_requested();
                driver.settle_joint_finish();
            }
            _ => driver.own_terminal_joint_publications(path),
        }
        crate::inventory_semantics::scripted_finish_completes_posed_for_test(false);
        pose_terminal_settle_bound_for_test(None);
        let records = take_terminal_records_for_test();
        let owned: Vec<_> = records
            .iter()
            .filter(|record| record.path == path)
            .collect();
        assert_eq!(owned.len(), 1, "{path:?}: {records:?}");
        assert_eq!(owned[0].owner, PublicationOwner::Winding, "{path:?}");
        assert_eq!(
            owned[0].resolution,
            TerminalResolution::Finished,
            "{path:?}: the settle completed the winding's publication"
        );
        assert!(!driver.coordinator.publication_pending(), "{path:?}");
        assert_eq!(
            winding_state(&driver),
            (JointFinishDriver::Published, true),
            "{path:?}: published, never held"
        );
        assert_eq!(
            winding_polls(&driver) - polls_before,
            3,
            "{path:?}: the settle stepped every scripted poll"
        );
        assert_eq!(driver.joint_first_error, None, "{path:?}");
        driver
            .coordinator
            .commit_batch(false)
            .expect("the commit after the completed publication runs");
        for subject in [
            "unfinished joint publication abandoned",
            "joint finish settle bound reached",
            "joint finish held for exit",
        ] {
            assert_eq!(
                committed_subject_count(driver.coordinator, subject),
                0,
                "{path:?}: {subject}"
            );
        }
    }
}

/// The winding lane's finish polls so far.
fn winding_polls(driver: &ClassicDriver<'_>) -> usize {
    driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .and_then(|winding| winding.lane.as_ref())
        .expect("the winding holds its lane")
        .finish_poll_calls_for_test()
}

/// The retained drain bounds a begun seated finish that keeps
/// polling Pending without completing, a shape the machine's
/// no-progress watchdog does not end (a scripted poll bypasses
/// it, as a finish that keeps making progress would reset it):
/// past the settle bound the drain escalates the finish, the hold
/// abandons the standing publication with its named gap, and the
/// drain ends with the bound's cause long before the stuck bound.
/// A late second signal is the test's fail-safe, so a missing
/// bound fails on the cause instead of hanging.
#[test]
fn retained_drain_bounds_a_finish_that_never_completes() {
    let started = Instant::now();
    let fail_safe = move || started.elapsed() > Duration::from_secs(20);
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut seated = joint_lane(WindDownIo::completing(), false);
    seated.set_scripted_joint_begin_for_test(Some(Ok(())));
    seated.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(seated);
    driver.joint_commit_pending = true;
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, error) = super::tests::retained_run_of(outcome);
    // The seated finish is begun and never completes; its
    // publication stands.
    driver.joint_commit_pending = false;
    driver.joint_finish = JointFinishDriver::Polling;
    driver
        .semantic
        .as_mut()
        .expect("the seated lane")
        .set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.coordinator.pose_pending_joint_publication_for_test();
    driver.second_signal = Some(&fail_safe);
    let _ = take_terminal_records_for_test();
    pose_terminal_settle_bound_for_test(Some(Duration::from_millis(150)));
    let stop_now = || false;
    let clock = super::tests::consume_clock(&stop_now);
    let (_stopped, error, _zero_pass) = driver.consume_retained_run_with_bound(
        run,
        error,
        &clock,
        &mut |_, _| Ok(()),
        Duration::from_secs(60),
    );
    pose_terminal_settle_bound_for_test(None);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the drain ends at the settle bound"
    );
    assert_eq!(
        error.map(|error| error.to_string()).as_deref(),
        Some("joint finish settle bound reached"),
        "the bound names its cause"
    );
    assert!(!driver.coordinator.publication_pending(), "nothing pends");
    assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
    assert!(driver.semantic.is_none(), "the lane is held for exit");
    for (subject, count) in [
        ("joint finish settle bound reached", 1),
        ("unfinished joint publication abandoned", 1),
        ("retained joint publication timed out", 0),
    ] {
        assert_eq!(
            committed_subject_count(driver.coordinator, subject),
            count,
            "{subject}"
        );
    }
}

/// A Joint promotion wind-down whose finish is Polling with its
/// unfinished publication standing, a posed unarmed tally of 5,
/// and a scripted finish poll (`None` keeps the lane's default).
fn winding_with_pending_publication(
    driver: &mut ClassicDriver<'_>,
    poll: Option<Vec<Result<JointCommitProgress, crate::inventory_semantics::SemanticRefusal>>>,
    pending: bool,
) {
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    match poll {
        Some(queue) => lane.set_scripted_finish_poll_queue_for_test(queue),
        None => lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending))),
    }
    lane.pose_retry_unarmed_for_test(5);
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    let winding = driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .expect("the promotion winds down");
    assert_eq!(
        winding.finish,
        JointFinishDriver::Polling,
        "the finish is begun"
    );
    if pending {
        driver.coordinator.pose_pending_joint_publication_for_test();
    }
}

/// The winding's finish state and whether its lane is still held
/// by the winding (not by the exit retention).
fn winding_state(driver: &ClassicDriver<'_>) -> (JointFinishDriver, bool) {
    let winding = driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .expect("the winding stays retiring");
    (winding.finish, winding.lane.is_some())
}

/// The stop owns a winding finish stranded mid-publication: the
/// settle steps it, the bound holds the winding lane for exit,
/// the hold abandons the publication, and the stop's final
/// commit publishes the drained unarmed row with the abandon and
/// the bound, each exactly once.
#[test]
fn stop_during_winding_pending_publication_publishes_the_unarmed_row() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(&mut driver, None, true);
    pose_terminal_settle_bound_for_test(Some(Duration::from_millis(120)));
    let started = Instant::now();
    driver.on_stop_requested();
    driver.settle_joint_finish();
    pose_terminal_settle_bound_for_test(None);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the settle ends at its bound"
    );
    assert!(
        !driver.coordinator.publication_pending(),
        "the hold abandoned the winding's publication"
    );
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false),
        "the winding lane is held for exit"
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish settle bound reached"),
        "the bound keeps its own cause"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the stop's final commit runs past the abandoned publication");
    assert_eq!(
        driver.coordinator.joint_birth_funnel().retry_unarmed_at_cap,
        5
    );
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    for subject in [
        "unfinished joint publication abandoned",
        "joint finish settle bound reached",
        "joint finish held for exit",
    ] {
        assert_eq!(
            committed_subject_count(driver.coordinator, subject),
            1,
            "{subject} publishes once"
        );
    }
}

/// A second operator signal holds the stranded winding at once:
/// same abandon and row, its own cause, no bound gap.
#[test]
fn stop_during_winding_pending_publication_second_signal_holds_at_once() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(&mut driver, None, true);
    driver.second_signal = Some(&|| true);
    driver.on_stop_requested();
    driver.settle_joint_finish();
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false)
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("second stop during joint finish")
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        1
    );
    assert_eq!(
        committed_subject_count(driver.coordinator, "joint finish settle bound reached"),
        0,
        "no bound was reached"
    );
}

/// A winding finish whose own step latches a disposition holds
/// through the step's abandon path, before any bound: the
/// publication abandons and the row publishes.
#[test]
fn stop_during_winding_pending_publication_latched_step_abandons() {
    use crate::inventory_semantics::SemanticRefusal;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(
        &mut driver,
        Some(vec![Err(SemanticRefusal::Unavailable)]),
        true,
    );
    pose_terminal_settle_bound_for_test(Some(Duration::from_secs(30)));
    let started = Instant::now();
    driver.on_stop_requested();
    driver.settle_joint_finish();
    pose_terminal_settle_bound_for_test(None);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the latch ends the settle long before its bound"
    );
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Abandoned, false)
    );
    assert!(!driver.coordinator.publication_pending());
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        1
    );
    assert_eq!(
        committed_subject_count(driver.coordinator, "joint finish settle bound reached"),
        0
    );
}

/// Healthy twin: a Polling winding with no publication pending
/// blocks no commit, so the stop leaves it to the drop hold as
/// before (never stepped), and the stop disclosure's row
/// publishes with the final commit.
#[test]
fn stop_during_winding_without_publication_keeps_the_drop_hold() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    winding_with_pending_publication(&mut driver, None, false);
    driver.on_stop_requested();
    driver.settle_joint_finish();
    assert_eq!(
        winding_state(&driver),
        (JointFinishDriver::Polling, true),
        "the winding stays for the drop hold"
    );
    let polls = driver
        .retiring
        .as_ref()
        .and_then(|retiring| retiring.winding.as_ref())
        .and_then(|winding| winding.lane.as_ref())
        .expect("winding lane")
        .finish_poll_calls_for_test();
    assert_eq!(polls, 0, "nothing steps a winding with no publication");
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert_eq!(committed_unarmed_retry_rows(driver.coordinator), vec![5]);
    assert_eq!(
        committed_subject_count(driver.coordinator, "promotion wind-down held for exit"),
        1
    );
    assert_eq!(
        committed_subject_count(driver.coordinator, "unfinished joint publication abandoned"),
        0
    );
}

/// Committed gaps for one subject, read without publishing:
/// proves what a commit already published (order against it).
fn committed_gaps_by_subject(
    driver: &mut ClassicDriver<'_>,
    subject: &str,
) -> Vec<(String, String)> {
    driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .filter(|(candidate, _)| candidate == subject)
        .collect()
}

#[test]
fn joint_stop_publish_discloses_before_final_commit() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A Joint stop that publishes ends with the same honest stop
    // disclosure as the legacy path: exactly one scan-refusal gap
    // plus exactly one call-count line with the lane's lifetime
    // counts, both before the final commit.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure before the finish publishes"
    );
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the poll publishes"
    );
    // Production marks the lane finished at publication; the
    // scripted poll only answers progress, so the scaffolding H0
    // stop runs here (its batch drops unstaged, as in joint_lane).
    let _ = driver
        .semantic
        .as_mut()
        .expect("lane")
        .finish_semantic_stop();
    // The seal drains before the completion, as in production: a
    // framed take stays not-ready and the lane never completes.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(driver.semantic.is_none(), "the wound-down lane completes");
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one stop line, before the final commit"
    );
    // The final commit publishes the staged scan-refusal gap.
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
}

#[test]
fn legacy_stop_disclosure_is_unchanged() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Healthy twin: the legacy stop keeps its one gap plus one
    // line with the lane's lifetime counts. Passes before and
    // after the shared-helper refactor.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    driver.on_lane_stopped();
    assert_eq!(
        driver.terminal_seq_calls, 1,
        "the terminal sequence runs once; the safety-net hook discloses nothing further"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one legacy stop line"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one legacy scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
}

#[test]
fn legacy_stop_disclosure_names_unsettled_ledger_overflow() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Failure twin of legacy_stop_disclosure_is_unchanged: a run
    // that hit the settle-ledger cap says so on its stop
    // scan-refusal gap, naming the unsettled share.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    let mut counts = scripted_nonzero_stop_counts();
    counts.overflow_refusals = 3;
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    driver.on_lane_stopped();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one legacy stop line"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one legacy scan-refusal gap");
    assert_eq!(
        scans[0].1, "12 scan refusals (custody=2 unknown=10) (3 not settled: ledger full)",
        "the gap names the unsettled overflow share"
    );
}

#[test]
fn joint_stop_disposition_abandon_discloses_once() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A disposition-required hold discloses exactly once, before
    // the abandon commit: both gaps are already committed when
    // the hold returns, with no further publish.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "disposition holds through the finite stop"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        committed_gaps_by_subject(&mut driver, "joint finish abandoned for exit").len(),
        1,
        "the abandon recorded once"
    );
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(
        scans.len(),
        1,
        "the disclosure ran before the abandon commit published it"
    );
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one stop line"
    );
    // A further hook reaps nothing further.
    driver.on_lane_stopped();
    assert!(
        take_warned_for_test().is_empty(),
        "the line printed once: a further hook warns nothing more"
    );
    assert_eq!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").len(),
        1,
        "the gap records once"
    );
}

#[test]
fn joint_stop_wound_down_failure_discloses_once() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A Published finish whose detach fails holds with the same
    // one disclosure. The lane is finished, so no abandon batch
    // is admitted — but the counts are still disclosed.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let mut lane = joint_lane(io, false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the poll publishes"
    );
    let _ = driver
        .semantic
        .as_mut()
        .expect("lane")
        .finish_semantic_stop();
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the failed detach abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    // No abandon commit runs here (a finished lane admits no
    // abandon batch), so both gaps stage until the final publish
    // — while the line already printed, before that commit.
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "exactly one stop line, before the final commit"
    );
    let published = gaps(&mut driver);
    assert_eq!(
        published
            .iter()
            .filter(|(subject, _)| subject == "joint wound-down failed")
            .count(),
        1,
        "the wound-down failure records once"
    );
    assert!(
        published
            .iter()
            .all(|(subject, _)| subject != "joint finish abandoned for exit"),
        "a finished lane admits no abandon batch"
    );
    let scans: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "semantic scan refused")
        .collect();
    assert_eq!(scans.len(), 1, "the counts are still disclosed once");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    assert!(
        take_warned_for_test().is_empty(),
        "the publish warns nothing further"
    );
}

#[test]
fn joint_second_stop_while_polling_abandons_once_and_discloses() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Exit while a finish is Polling: the second stop escalates
    // to the typed exit — the abandon runs once and the stop
    // disclosure still prints. A repeat escalation is a no-op
    // (the lane is held; a second abandon would refuse per the
    // abandon contract).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "begin Ok reaches Polling"
    );
    // The disposition admits the abandon at the hold.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure before the exit"
    );
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second stop escalates"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    let abandons = committed_gaps_by_subject(&mut driver, "joint finish abandoned for exit");
    assert_eq!(abandons.len(), 1, "the abandon ran once");
    assert_eq!(
        abandons[0].1, "joint finish disposition required",
        "the abandon records its reason"
    );
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(
        scans.len(),
        1,
        "the disclosure ran before the abandon commit published it"
    );
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop disclosure still prints"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "a repeat escalation warns nothing more"
    );
    assert_eq!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").len(),
        1,
        "a repeat escalation records nothing more"
    );
}

#[test]
fn joint_stop_without_refusals_prints_line_without_gap() {
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Zero refusals on the Joint path: no gap, the line still
    // prints (match legacy).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Published(
        BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        },
    ))));
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    driver.on_lane_stopped();
    let _ = driver
        .semantic
        .as_mut()
        .expect("lane")
        .finish_semantic_stop();
    // The seal drains before the completion, as in production: a
    // framed take stays not-ready and the lane never completes.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(driver.semantic.is_none(), "the wound-down lane completes");
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )],
        "the line still prints with zero counts"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").is_empty(),
        "zero refusals record no gap"
    );
}

#[test]
fn legacy_stop_without_refusals_prints_line_without_gap() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // Zero refusals on the legacy path: no gap, the line still
    // prints. Passes before and after the refactor.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    driver.on_stop_requested();
    driver.on_lane_stopped();
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )],
        "the line still prints with zero counts"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    assert!(
        committed_gaps_by_subject(&mut driver, "semantic scan refused").is_empty(),
        "zero refusals record no gap"
    );
}

#[test]
fn joint_winding_complete_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A Joint promotion wind-down that completes discloses the
    // lane once, like its hold twin: the finished lane's counts
    // are read before the take hands the session away.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure at wind-down start"
    );
    // The seal drains before the completion, as in production.
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the completed winding discloses once"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("a commit publishes the staged gap");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the lane's per-reason counts"
    );
    driver.on_tick();
    assert!(
        take_warned_for_test().is_empty(),
        "a further tick discloses nothing more"
    );
}

/// A shell lane over a scripted subset, without substituted I/O:
/// no live session, so its stop counts are unreadable.
fn shell_lane_for_wind_down() -> crate::inventory_semantics::AttestedSemanticLane {
    use crate::discovery::identity::PinnedObjectId;
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let subset =
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![slot]),
            crate::discovery::identity::PinnedObjects::empty(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0]),
            )]),
        );
    crate::inventory_semantics::AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts")
}

/// Stop counts for the final lane twin, distinct from the
/// winding lane's in every field.
fn distinct_final_stop_counts() -> crate::inventory_semantics::ScriptedStopCounts {
    use crate::attach::image_query::ImageQueryRefusal;
    let mut refusal_counts = [0u64; 12];
    for _ in 0..3 {
        crate::inventory_semantics::count_scan_refusals(
            &mut refusal_counts,
            &[ImageQueryRefusal::Unknown],
        );
    }
    crate::inventory_semantics::ScriptedStopCounts {
        refusal_counts,
        collected_calls: 11,
        joined_calls: 3,
        scan_refusals: 5,
        overflow_refusals: 0,
    }
}

/// The stop line the final-lane twin expects: its own scripted
/// collected/joined/refused, its own real shed, no bound callers.
fn expected_final_stop_line() -> String {
    crate::inventory_semantics::semantic_stop_line(11, 3, 4, 0, 0, 5, 0, 0, 0)
}

#[test]
fn joint_stop_during_winding_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A stop while A's promotion finish still winds discloses A's
    // stop counts before the final commit: the drop hold stays
    // silent, so the stop path is the winding lane's only honest
    // disclosure.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        let counts = scripted_nonzero_stop_counts();
        lane.set_scripted_stop_counts_for_test(Some(counts));
        lane.note_shed_calls(7);
        driver.semantic = Some(lane);
        install_promotion_for_wind_down(&mut driver);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        assert!(
            take_warned_for_test().is_empty(),
            "no disclosure at wind-down start"
        );
        driver.on_stop_requested();
        assert_eq!(
            take_warned_for_test(),
            vec![expected_stop_line()],
            "the stop discloses the winding lane once"
        );
        driver
            .coordinator
            .commit_batch(false)
            .expect("the final commit runs");
        let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
        assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
        assert_eq!(
            scans[0].1,
            crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
                .expect("nonzero refusals name a reason"),
            "the gap carries the winding lane's per-reason counts"
        );
        // A further stop and the lane-stop hook disclose nothing
        // more; the driver drops below with the winding held.
        driver.on_stop_requested();
        driver.on_lane_stopped();
        assert!(
            take_warned_for_test().is_empty(),
            "the winding lane discloses exactly once"
        );
    }
    assert!(
        take_warned_for_test().is_empty(),
        "the drop hold stays silent"
    );
}

#[test]
fn joint_stop_during_winding_reversed_order_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A bare lane stop before the stop request discloses the
    // winding lane; the later stop request must not disclose it
    // again: the stop disclosure stays once-only from any stop
    // path, in any order.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        let counts = scripted_nonzero_stop_counts();
        lane.set_scripted_stop_counts_for_test(Some(counts));
        lane.note_shed_calls(7);
        driver.semantic = Some(lane);
        install_promotion_for_wind_down(&mut driver);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        assert!(
            take_warned_for_test().is_empty(),
            "no disclosure at wind-down start"
        );
        driver.on_lane_stopped();
        assert_eq!(
            take_warned_for_test(),
            vec![expected_stop_line()],
            "the bare lane stop discloses the winding lane once"
        );
        driver.on_stop_requested();
        assert!(
            take_warned_for_test().is_empty(),
            "the stop request discloses nothing more"
        );
        driver
            .coordinator
            .commit_batch(false)
            .expect("the final commit runs");
        let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
        assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
        assert_eq!(
            scans[0].1,
            crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
                .expect("nonzero refusals name a reason"),
            "the gap carries the winding lane's per-reason counts"
        );
        let held = committed_gaps_by_subject(&mut driver, "promotion wind-down held for exit");
        assert_eq!(held.len(), 1, "the held-for-exit gap records once");
        // A further lane stop discloses nothing more; the driver
        // drops below with the winding held.
        driver.on_lane_stopped();
        assert!(
            take_warned_for_test().is_empty(),
            "the winding lane discloses exactly once"
        );
    }
    assert!(
        take_warned_for_test().is_empty(),
        "the drop hold stays silent"
    );
}

#[test]
fn joint_stop_during_winding_tick_after_stop_discloses_once() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A tick after the stop still reaps the winding join, but the
    // join must not disclose the lane again: the stop already
    // did. Production never ticks past the stop; the disclosed
    // flag keeps even a stray tick silent.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure at wind-down start"
    );
    driver.on_stop_requested();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop discloses the winding lane once"
    );
    // The seal drains before the completion, as in production.
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert!(
        take_warned_for_test().is_empty(),
        "the stray tick discloses nothing more for the stopped winding"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the winding lane's per-reason counts"
    );
    let held = committed_gaps_by_subject(&mut driver, "promotion wind-down held for exit");
    assert_eq!(held.len(), 1, "the held-for-exit gap records once");
}

#[test]
fn joint_stop_during_winding_disposition_tick_after_stop_discloses_once() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A disposition latched on the winding lane before the stop, then
    // a stray tick past the stop: the tick's exit hold must not
    // disclose the lane's counts again — the stop already did.
    // Production never ticks past the stop; the disclosed flag keeps
    // even a stray tick silent on the hold path too.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure at wind-down start"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Polling,
        "the scripted begin leaves the winding finish polling"
    );
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.on_stop_requested();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop discloses the winding lane once"
    );
    driver.on_tick();
    assert!(
        take_warned_for_test().is_empty(),
        "the stray tick discloses nothing more for the stopped winding"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Abandoned,
        "the stray tick holds the winding lane for exit"
    );
    assert!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .lane
            .is_none(),
        "the hold takes the winding lane"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap carries the winding lane's per-reason counts"
    );
    let held = committed_gaps_by_subject(&mut driver, "promotion wind-down held for exit");
    assert_eq!(held.len(), 1, "the held-for-exit gap records once");
}

#[test]
fn joint_stop_during_winding_after_join_discloses_nothing_more() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A winding that already handed its session off disclosed at
    // the join; a later stop must not print its counts again.
    // After the take the lane reads zeros, so a second line would
    // invent them.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    let counts = scripted_nonzero_stop_counts();
    lane.set_scripted_stop_counts_for_test(Some(counts));
    lane.note_shed_calls(7);
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    // The seal drains before the completion, as in production.
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the join discloses once"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "the stop discloses nothing more for a joined winding"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 1, "still exactly one scan-refusal gap");
    assert_eq!(
        scans[0].1,
        crate::inventory_semantics::scan_refusals_gap_reason(&counts.refusal_counts)
            .expect("nonzero refusals name a reason"),
        "the gap still carries the join's per-reason counts"
    );
}

#[test]
fn joint_stop_winding_and_final_lane_both_disclose_once() {
    use crate::inventory_semantics::SemanticRefusal;
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A stop with A's finish winding and B seated discloses both
    // lanes, each once with its own counts: A at the stop, B at
    // its exit hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane_a = joint_lane(WindDownIo::completing(), true);
    let counts_a = scripted_nonzero_stop_counts();
    lane_a.set_scripted_stop_counts_for_test(Some(counts_a));
    lane_a.note_shed_calls(7);
    driver.semantic = Some(lane_a);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    let mut lane_b = joint_lane(WindDownIo::completing(), false);
    let counts_b = distinct_final_stop_counts();
    lane_b.set_scripted_stop_counts_for_test(Some(counts_b));
    lane_b.note_shed_calls(4);
    lane_b.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane_b);
    assert!(
        take_warned_for_test().is_empty(),
        "no disclosure before the stop"
    );
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "the final lane begins at the stop"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop discloses the winding lane once"
    );
    // The disposition admits B's abandon at the exit hold.
    driver
        .semantic
        .as_mut()
        .expect("final lane")
        .note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second stop escalates the final lane"
    );
    assert!(driver.semantic.is_none(), "the final lane is held");
    assert_eq!(
        take_warned_for_test(),
        vec![expected_final_stop_line()],
        "the exit hold discloses the final lane once, with its own counts"
    );
    // Neither lane discloses twice.
    driver.on_lane_stopped();
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "neither lane discloses twice"
    );
    driver
        .coordinator
        .commit_batch(false)
        .expect("the final commit runs");
    let scans = committed_gaps_by_subject(&mut driver, "semantic scan refused");
    assert_eq!(scans.len(), 2, "one scan-refusal gap per lane");
    let mut reasons: Vec<String> = scans.into_iter().map(|(_, reason)| reason).collect();
    reasons.sort();
    let mut expected = vec![
        crate::inventory_semantics::scan_refusals_gap_reason(&counts_a.refusal_counts)
            .expect("A refused"),
        crate::inventory_semantics::scan_refusals_gap_reason(&counts_b.refusal_counts)
            .expect("B refused"),
    ];
    expected.sort();
    assert_eq!(
        reasons, expected,
        "each gap carries its own lane's per-reason counts"
    );
}

#[test]
fn joint_stop_counts_once_gate_agrees_across_callers() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // The stop path and the exit hold consult the one shared
    // once-gate: both stay silent past a disclosure, both disclose
    // exactly once when it is still owed, and the hold arms the
    // flag it discloses through.
    let scripted_lane = || {
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
        lane.note_shed_calls(7);
        lane
    };
    let mut coordinator = coordinator();
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    // Already disclosed: both callers stay silent.
    let mut probe = scripted_lane();
    let counts = SemanticStopCounts::read(&mut probe, &mut coordinator);
    let mut winding = WindingLane {
        lane: None,
        finish: JointFinishDriver::NotBegun,
        joint: true,
        joined: false,
        stop_disclosed: true,
    };
    disclose_stop_counts_once(&mut winding, &counts, &mut coordinator, &mut warn);
    let mut held = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "already disclosed",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    assert!(
        take_warned_for_test().is_empty(),
        "both callers stay silent past a disclosure"
    );
    assert!(held, "a silent hold leaves the armed flag armed");
    // Still owed: both callers disclose exactly once, and the
    // hold arms the flag so the next hold stays silent.
    winding.stop_disclosed = false;
    disclose_stop_counts_once(&mut winding, &counts, &mut coordinator, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the stop path discloses the owed counts once"
    );
    let mut held = false;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "owed",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the exit hold discloses the owed counts once"
    );
    assert!(held, "the disclosing hold arms the flag");
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "owed",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    assert!(
        take_warned_for_test().is_empty(),
        "the armed hold stays silent"
    );
}

#[test]
fn escalate_hold_discloses_ring_loss_on_stop_line_and_summary() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A not-latched Joint lane held for exit (settle bound): the
    // hold polls the ring-loss counter before it reads the stop
    // counts, stages the named gap, and serves the post-hold
    // summary past the handoff — even though no abandon commit
    // runs on this path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.ring_loss = std::collections::VecDeque::from([9]);
    let mut lane = joint_lane(io, false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_shed_calls(7);
    assert!(
        !lane.joint_finish_disposition_required(),
        "the twin holds a not-latched lane"
    );
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.escalate_joint_finish("joint finish settle bound reached");
    assert!(driver.semantic.is_none(), "the lane is held for exit");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish settle bound reached"),
        "a not-latched hold keeps the trigger cause"
    );
    let staged: Vec<_> = driver
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "native capture events lost")
        .collect();
    assert_eq!(staged.len(), 1, "the hold stages the named gap: {staged:?}");
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            68, 5, 7, 9, 0, 12, 0, 0, 0
        )],
        "the stop line carries the hold-polled loss"
    );
    let summary = driver.semantic_summary();
    assert_eq!(
        (summary.unrouted_returns, summary.events_lost),
        (0, 9),
        "the served summary counts the loss past the handoff"
    );
}

#[test]
fn escalate_hold_finishes_an_unlatched_lane_with_a_named_gap() {
    // A requested but not-latched Joint lane held for exit
    // (settle bound): the request disabled the H0 stop, so the
    // hold must still finish the lane instead of leaving
    // live.finished=false behind, and the unmatched remainder
    // gets its own named gap. Live shape:
    // partial/not_requested/null becomes
    // stopped/not_requested/false with the remainder named
    // (this shell twin keeps Disabled while proving the same
    // finished flag through final_drain).
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.mark_collected_finish_requested();
    assert!(
        !lane.joint_finish_disposition_required(),
        "the twin holds a not-latched lane"
    );
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.escalate_joint_finish("joint finish settle bound reached");
    assert!(driver.semantic.is_none(), "the lane is held for exit");
    let summary = driver.semantic_summary();
    assert_eq!(
        summary.status,
        crate::inventory_semantics::SemanticCaptureStatus::Disabled,
        "the shell lane keeps its shape (live lanes report Stopped on the same flag)"
    );
    assert_eq!(
        summary.final_drain,
        Some(false),
        "the held lane finished instead of stalling with null"
    );
    let gaps: Vec<_> = driver
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "joint finish abandoned for exit")
        .collect();
    assert_eq!(gaps.len(), 1, "the remainder is named: {gaps:?}");
    assert!(
        gaps[0].reason.contains("remainder unstaged"),
        "the gap names the unmatched remainder: {}",
        gaps[0].reason
    );
}

#[test]
fn disclose_prints_settlement_line_while_diagnostic_enabled() {
    // The diagnostic settlement line rides the stop disclosure
    // only while the toggle enabled recording; the format pins
    // the 1 ms-bucket cumulative shape the throughput campaign
    // scrapes. Default silence is pinned by every exact warned
    // assertion without it.
    take_warned_for_test();
    let mut coordinator = coordinator();
    coordinator.set_diagnostic_settlement_latency(true);
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    let counts = SemanticStopCounts {
        refusals: [0; 12],
        overflow_refusals: 0,
        collected: 5,
        joined: 5,
        shed: 0,
        lost: 0,
        bindings: 1,
        refused: 0,
        hook_misses: 0,
        eras: 0,
        instances: 0,
        admitted_reported: 0,
        admitted_attached: 0,
        marks_attempted: 0,
        marks_refused_dup: 0,
        marks_refused_cap: 0,
        admission_binding_miss: 0,
        birth_formed: 0,
        birth_cooled: 0,
        birth_oversized: 0,
        birth_stashed: 0,
        birth_merge_refused: 0,
    };
    disclose_semantic_stop(&counts, &mut coordinator, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![
            crate::inventory_semantics::semantic_stop_line(5, 5, 0, 0, 1, 0, 0, 0, 0),
            "p11scope: settlement latency: samples=0 p50=- p99=- \
                 max=0ms overflow=0 unknown_ts=0 (1ms buckets, entry-based)"
                .to_string(),
        ]
    );
}

#[test]
fn stop_disclosure_drains_audit_voids_whose_completion_never_ran() {
    // The stop disclosure drains audit voids no completion ever
    // drained (an unfinished publication stood in front of them):
    // one counted scope gap per void, staged exactly once. A
    // mutant dropping the stop-time drain call records nothing.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let carried = crate::semantics_objects::journal::JointVoidCounts {
        break_dispose: 0,
        break_ingest: 0,
        void_audit: 1,
        void_resync: 0,
        seal_below_fence: 0,
        audit_fault_changed_chain: 0,
        audit_fault_changed_reread: 0,
        audit_h3_loss: 0,
        audit_discarded: 0,
        audit_malformed: 1,
        audit_counter_unprovable: 0,
        audit_fault_unreadable: 0,
        audit_resource_unavailable: 0,
        audit_fault_absorbed_chain: 0,
        audit_fault_absorbed_reread: 0,
        voids_ended_joint_feed: 0,
    };
    coordinator
        .joint_capture_mut()
        .adapter_mut()
        .carry_joint_void_counts(&carried);
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .is_empty(),
        "no completion drained before the stop"
    );
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    let counts = SemanticStopCounts {
        refusals: [0; 12],
        overflow_refusals: 0,
        collected: 0,
        joined: 0,
        shed: 0,
        lost: 0,
        bindings: 0,
        refused: 0,
        hook_misses: 0,
        eras: 0,
        instances: 0,
        admitted_reported: 0,
        admitted_attached: 0,
        marks_attempted: 0,
        marks_refused_dup: 0,
        marks_refused_cap: 0,
        admission_binding_miss: 0,
        birth_formed: 0,
        birth_cooled: 0,
        birth_oversized: 0,
        birth_stashed: 0,
        birth_merge_refused: 0,
    };
    disclose_semantic_stop(&counts, &mut coordinator, &mut warn);
    assert_eq!(
        coordinator.registry().staged_scope_gaps_for_test(),
        [(
            "Joint key operations unavailable; retained S1".to_string(),
            "joint_void_malformed_history_loss".to_string(),
        )],
        "the stop disclosure records the undrained void"
    );
    let _ = take_warned_for_test();
}

#[test]
fn hold_rediscloses_settlement_after_terminal_commit_applies_calls() {
    // The exit hold discloses the stop counts (with the
    // diagnostic settlement line) BEFORE the terminal abandon
    // commit; that commit can apply staged calls, whose
    // ENTRY-to-application samples land after the printed line.
    // The hold must re-emit the cumulative settlement summary
    // when the commit moved it, so the last settlement line
    // always carries the final applied count. The pre-staged
    // Joined call below commits during the hold's abandon
    // commit through the production stage/finalize/commit path
    // (the same path the live finish batch takes).
    use crate::attach::{BackendSelection, Scope};
    use crate::discovery::caller_registry::instance_input::admit_registration_from_coverage;
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    use crate::discovery::engine::inventory_coordinator::semantics::{
        AttestedSubset, SemanticCallerBinding,
    };
    use crate::discovery::identity::PinnedObjectId;
    use crate::discovery::instances::{InstanceId, Route};
    use crate::inventory_semantics::{
        AttestedSemanticLane, LaneCoverage, SemanticBatch, SemanticRefusal,
    };
    use crate::semantic_capture::{Endpoint, RoutedCall, TickOutcome, TickReport};
    use p11scope_ebpf_common::instance::STAMP_VALID;
    use p11scope_ebpf_common::{Event, InstanceStamp, capture};
    use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
    use p11scope_manifest::manifest::{
        Acquisition, FunctionRecord, Manifest, ObjectRecord, ProvenanceObject, Resolution, SCHEMA,
        SurfaceRecord, SurfaceSource, Version, WalkOutcome,
    };
    take_warned_for_test();
    let mut coordinator = coordinator();
    coordinator.set_diagnostic_settlement_latency(true);
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .expect("caller admits");
    // A pinned provider object: the call admission below proves
    // the provider module through the subset pins, so the lane
    // starts on a scripted subset carrying one real pin (the
    // manifest needs no function table: only pinning runs).
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/true", &provider).unwrap();
    let file = open_object(&provider).unwrap();
    let inspected = inspect_file(&file).unwrap();
    let mapping = mapping_file_key(&file).unwrap();
    let path = provider.to_str().unwrap().to_string();
    // The canonical 68-function table, all unresolved: pinning
    // only checks object identity, but validation requires the
    // full ordered table.
    let functions = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) {
        pkcs11_module::TableSet::Walk(spans) => spans
            .iter()
            .flat_map(|span| span.fields())
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::NullPointer,
            })
            .collect(),
        _ => panic!("2.40 is a full standard table"),
    };
    let manifest = Manifest {
        schema: SCHEMA.into(),
        module_path: path.clone(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.clone(),
            identity: inspected.identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path,
            device_major: mapping.device_major,
            device_minor: mapping.device_minor,
            inode: mapping.inode,
            identity: inspected.identity,
        }],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions,
        }],
        vendor_interfaces: Vec::new(),
        alias_groups: Vec::new(),
        selection_evidence: Default::default(),
        getters: Vec::new(),
    };
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
    assert!(pinning.stale.is_empty());
    let pin = pinning.pins.pinned().next().expect("one pin");
    assert_eq!(pin.id, PinnedObjectId(0), "the pin names object 0");
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let subset = AttestedSubset::scripted(
        crate::plan::AttachPlan::from_slots(vec![slot]),
        pinning.pins.clone(),
        std::collections::BTreeMap::from([(
            PinnedObjectId(0),
            std::collections::BTreeSet::from([0]),
        )]),
    );
    let mut lane = AttestedSemanticLane::start(subset, &Scope::Pid(pid), BackendSelection::Auto)
        .expect("pinned shell lane starts");
    lane.set_test_joint_frame(true);
    lane.set_test_joint_machine(true);
    assert!(lane.has_joint_frame(), "the seam marks a Joint lane");
    let detailed = lane.domain();
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/stub-provider.so".into(),
            key: module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("f2-twin".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        60,
    );
    coordinator.commit_batch(false).unwrap();
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };
    coordinator
        .semantic_bindings_mut()
        .insert_for_test(SemanticCallerBinding::scripted(
            caller,
            module.clone(),
            detailed,
            image,
            Arc::new(PidPin::test_proc_only(pid)),
        ))
        .unwrap();
    let endpoint = Endpoint {
        object: PinnedObjectId(0),
        file_slot: 0,
        offset: 0x1200,
    };
    // A tests-only reference id: admission only requires the
    // coverage to list it (production ids come from the router).
    let r0 = InstanceId::from_raw(1);
    let coverage = LaneCoverage::scripted(detailed, image, endpoint, vec![r0]);
    let input = {
        let binding = coordinator.semantic_bindings().get(caller).unwrap();
        admit_registration_from_coverage(&coverage, binding, lane.subset(), r0, 100, None)
            .expect("scripted coverage registers")
    };
    coordinator.registry_mut().note_instance(input);
    coordinator.commit_batch(false).unwrap();
    let stamp = InstanceStamp {
        epoch: 1,
        file_slot_plus1: 1,
        flags: STAMP_VALID,
        ..InstanceStamp::default()
    };
    let routed = RoutedCall::scripted(
        detailed,
        crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                Event {
                    slot: 0,
                    session: 7,
                    mechanism: 0x000d,
                    capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
                    rv: 0,
                    ts_ns: 110,
                    image,
                    ..Default::default()
                },
                stamp,
                0x2200,
            ),
            object: None,
        },
        Route::Joined(r0),
        Some(endpoint),
        Some(1),
    );
    let batch = SemanticBatch::from_tick_report(
        detailed,
        TickReport::scripted(vec![TickOutcome::Call(routed)], Vec::new()),
        Vec::new(),
        130,
    )
    .unwrap();
    coordinator.stage_semantic_batch(batch);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    // Non-vacuity: the terminal commit applied the staged call
    // through the probe (api_returns and the sample share the
    // post-refusal population).
    let final_summary = coordinator
        .settlement_latency_summary()
        .expect("diagnostic still enabled");
    assert_eq!(
        final_summary.samples, 1,
        "the staged call applied during the hold"
    );
    let warned = take_warned_for_test();
    let settlement: Vec<&str> = warned
        .iter()
        .filter(|line| line.contains("settlement latency"))
        .map(String::as_str)
        .collect();
    assert!(
        !settlement.is_empty(),
        "the hold discloses a settlement line: {warned:?}"
    );
    let expected = format!("samples={} ", final_summary.samples);
    assert!(
        settlement
            .last()
            .is_some_and(|line| line.contains(&expected)),
        "the last settlement line carries the post-commit {expected:?}: {settlement:?}"
    );
}

#[test]
fn clean_hold_prints_exactly_one_settlement_line() {
    // The negative twin of the re-disclosure above: a held lane
    // whose terminal commit applies nothing prints the diagnostic
    // settlement line once, beside its one stop line.
    take_warned_for_test();
    let io = WindDownIo::completing();
    let mut lane = joint_lane(io, false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut coordinator = coordinator();
    coordinator.set_diagnostic_settlement_latency(true);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    let summary = coordinator
        .settlement_latency_summary()
        .expect("diagnostic enabled");
    assert_eq!(summary.samples, 0, "nothing applied during the hold");
    let warned = take_warned_for_test();
    let settlement = warned
        .iter()
        .filter(|line| line.contains("settlement latency"))
        .count();
    let stop = warned
        .iter()
        .filter(|line| line.starts_with("p11scope: semantic calls:"))
        .count();
    assert_eq!(settlement, 1, "one settlement line: {warned:?}");
    assert_eq!(stop, 1, "one stop line: {warned:?}");
}

#[test]
fn latched_abandon_hold_discloses_ring_loss_on_its_stop_line() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A latched Joint lane held for exit: the abandon commit
    // runs and publishes, but the hold polls the ring-loss
    // counter before it reads the stop counts, so the stop line
    // carries the loss instead of missing it.
    let mut io = WindDownIo::completing();
    io.ring_loss = std::collections::VecDeque::from([9]);
    let mut lane = joint_lane(io, false);
    lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
    lane.note_shed_calls(7);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut coordinator = coordinator();
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let (error, summary) = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        error, "joint finish disposition required",
        "a latched hold keeps the disposition reason"
    );
    assert_eq!(
        (summary.unrouted_returns, summary.events_lost),
        (0, 9),
        "the hold returns the post-commit counts"
    );
    let gaps: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native capture events lost")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the abandon commit publishes the loss gap: {gaps:?}"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            68, 5, 7, 9, 0, 12, 0, 0, 0
        )],
        "the stop line carries the hold-polled loss"
    );
}

#[test]
fn held_tripped_finish_names_wedge_on_stderr() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A lane whose finish tripped the no-progress bound names the
    // wedge on stderr when the exit hold takes it: the wedged
    // publication stands in front of the commit, so the staged gap
    // cannot commit, and the hold's warning is the user-visible
    // name. The untripped control discloses only its stop line.
    let scripted_lane = || {
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
        lane.note_shed_calls(7);
        lane
    };
    let mut coordinator = coordinator();
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    // Clear the posed trip even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedTrip;
    impl Drop for ClearPosedTrip {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_no_progress_trip_for_test(None);
        }
    }
    let _clear = ClearPosedTrip;
    // Substituted lanes carry no live machine to trip, so the
    // trip is posed (like the lane's `scripted_*` seams stage
    // machine behavior); the hold still reads it through the
    // production accessor.
    crate::inventory_semantics::AttestedSemanticLane::pose_no_progress_trip_for_test(Some((
        612,
        std::time::Duration::from_secs(6),
    )));
    let staged = scripted_lane()
        .joint_finish_no_progress_trip()
        .expect("the posed trip is observable");
    assert_eq!(staged.polls, 612, "the posed poll count is observable");
    assert_eq!(
        staged.stalled,
        std::time::Duration::from_secs(6),
        "the posed stall duration is observable"
    );
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "tripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            "joint finish made no progress for 6s across 612 polls; \
                 the lane is held for exit"
                .to_string(),
            expected_stop_line(),
        ],
        "the hold names the wedge before the stop line"
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_no_progress_trip_for_test(None);
    assert_eq!(
        scripted_lane().joint_finish_no_progress_trip(),
        None,
        "clearing the pose records no trip"
    );
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "untripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the untripped hold discloses only its stop line"
    );
}

/// The exit hold notes the watchdog trip on the coordinator (so
/// staged calls left unsealed count once as
/// `watchdog_no_progress`) on each trip arm: the finish wedge,
/// the running-audit trip, both, and never without a trip.
/// Deleting either hold call site fails its arm here.
#[test]
fn hold_joint_lane_for_exit_notes_the_watchdog_on_each_trip_arm() {
    use crate::inventory_semantics::AttestedSemanticLane;
    struct ClearPosedTrips;
    impl Drop for ClearPosedTrips {
        fn drop(&mut self) {
            AttestedSemanticLane::pose_no_progress_trip_for_test(None);
            AttestedSemanticLane::pose_audit_no_progress_trip_for_test(None);
        }
    }
    let _clear = ClearPosedTrips;
    let trip = Some((9, std::time::Duration::from_secs(4)));
    for (finish, audit, want) in [
        (false, false, 0),
        (true, false, 1),
        (false, true, 1),
        (true, true, 2),
    ] {
        AttestedSemanticLane::pose_no_progress_trip_for_test(finish.then_some(trip).flatten());
        AttestedSemanticLane::pose_audit_no_progress_trip_for_test(audit.then_some(trip).flatten());
        let mut coordinator = coordinator();
        let mut display = None;
        let mut warn = WarnSink {
            display: &mut display,
        };
        let _ = ClassicDriver::hold_joint_lane_for_exit(
            joint_lane(WindDownIo::completing(), false),
            &mut coordinator,
            "watchdog arm",
            "joint finish abandoned for exit",
            &mut warn,
            None,
        );
        assert_eq!(
            coordinator.joint_watchdog_notes_for_test(),
            want,
            "finish trip {finish}, audit trip {audit}: watchdog notes"
        );
        let _ = take_warned_for_test();
    }
}

/// The exit hold types its error: `overload` on each trip arm (the
/// finish wedge, the running-audit trip, both) and never without a
/// trip; the first kept error records that cause on the coordinator
/// and a later hold changes neither.
#[test]
fn hold_joint_lane_for_exit_types_overload_on_each_trip_arm() {
    use crate::inventory_semantics::AttestedSemanticLane;
    struct ClearPosedTrips;
    impl Drop for ClearPosedTrips {
        fn drop(&mut self) {
            AttestedSemanticLane::pose_no_progress_trip_for_test(None);
            AttestedSemanticLane::pose_audit_no_progress_trip_for_test(None);
        }
    }
    let _clear = ClearPosedTrips;
    let trip = Some((9, std::time::Duration::from_secs(4)));
    let hold = |finish: bool, audit: bool, coordinator: &mut InventoryCoordinator<_>| {
        AttestedSemanticLane::pose_no_progress_trip_for_test(finish.then_some(trip).flatten());
        AttestedSemanticLane::pose_audit_no_progress_trip_for_test(audit.then_some(trip).flatten());
        let mut display = None;
        let mut warn = WarnSink {
            display: &mut display,
        };
        let (held, _) = ClassicDriver::hold_joint_lane_for_exit(
            joint_lane(WindDownIo::completing(), false),
            coordinator,
            "watchdog arm",
            "joint finish abandoned for exit",
            &mut warn,
            None,
        );
        let _ = take_warned_for_test();
        held
    };
    for (finish, audit, want) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        let mut coordinator = coordinator();
        let held = hold(finish, audit, &mut coordinator);
        assert_eq!(
            held.overload, want,
            "finish trip {finish}, audit trip {audit}: typed overload"
        );
        let mut first = None;
        ClassicDriver::keep_first_joint_error(&mut first, &mut coordinator, held.clone());
        assert_eq!(first.as_deref(), Some(held.error.as_str()));
        assert_eq!(coordinator.joint_first_overload(), want);
        let later = hold(!finish, !audit, &mut coordinator);
        ClassicDriver::keep_first_joint_error(&mut first, &mut coordinator, later);
        assert_eq!(
            (first.as_deref(), coordinator.joint_first_overload()),
            (Some(held.error.as_str()), want),
            "a later hold keeps the first error and its cause"
        );
    }
}

#[test]
fn held_wedged_live_publication_names_stall_and_abandon_on_stderr() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A lane whose live publication tripped the running
    // no-progress bound, or whose unfinished publication the hold
    // abandons, names it on stderr: the wedged publication stands
    // in front of the commit, so the staged gap cannot commit,
    // and the hold's warning is the user-visible name. One line
    // per trip: the hold runs once per lane and the trip latches
    // once in the machine, so the line never repeats per poll.
    // The expectations read the real formatter; the literals pin
    // its wording.
    assert_eq!(
        ClassicDriver::held_live_publication_line(Some(6), true).as_deref(),
        Some(
            "p11scope: live publication made no progress for 6 s; abandoned it, coverage is partial"
        ),
        "the formatter names the stall and the abandon"
    );
    assert_eq!(
        ClassicDriver::held_live_publication_line(Some(6), false).as_deref(),
        Some(
            "p11scope: live publication made no progress for 6 s; the lane is held for exit, coverage is partial"
        ),
        "the formatter claims no abandon it did not run"
    );
    assert_eq!(
        ClassicDriver::held_live_publication_line(None, true).as_deref(),
        Some("p11scope: abandoned the unfinished live publication, coverage is partial"),
        "the formatter names a bare abandon"
    );
    assert_eq!(
        ClassicDriver::held_live_publication_line(None, false),
        None,
        "a quiet hold owes no line"
    );
    let scripted_lane = || {
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_stop_counts_for_test(Some(scripted_nonzero_stop_counts()));
        lane.note_shed_calls(7);
        lane
    };
    // Clear the posed trip even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedAuditTrip;
    impl Drop for ClearPosedAuditTrip {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_audit_no_progress_trip_for_test(
                None,
            );
        }
    }
    let _clear = ClearPosedAuditTrip;
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    // Substituted lanes carry no live machine to trip, so the
    // trip is posed (like the lane's `scripted_*` seams stage
    // machine behavior); the hold still reads it through the
    // production accessor. Posing the audit trip names nothing
    // through the finish accessor.
    crate::inventory_semantics::AttestedSemanticLane::pose_audit_no_progress_trip_for_test(Some((
        1163,
        std::time::Duration::from_secs(6),
    )));
    let staged = scripted_lane()
        .joint_audit_no_progress_trip()
        .expect("the posed trip is observable");
    assert_eq!(staged.polls, 1163, "the posed poll count is observable");
    assert_eq!(
        staged.stalled,
        std::time::Duration::from_secs(6),
        "the posed stall duration is observable"
    );
    assert_eq!(
        scripted_lane().joint_finish_no_progress_trip(),
        None,
        "the audit pose stays out of the finish accessor"
    );
    // Trip plus a standing publication: the hold abandons it and
    // names both exactly once, before the stop line.
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "tripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.publication_pending(),
        "the hold abandons the posed publication"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            ClassicDriver::held_live_publication_line(Some(6), true).expect("a line is owed"),
            expected_stop_line(),
        ],
        "the hold names the wedge once, before the stop line"
    );
    // Trip with nothing standing: the hold names the stall
    // without claiming an abandon, exactly once. The coordinator
    // carries over: the first hold cleared its posed publication.
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "tripped",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            ClassicDriver::held_live_publication_line(Some(6), false).expect("a line is owed"),
            expected_stop_line(),
        ],
        "a tripped hold without an abandon names only the stall"
    );
    // A bare abandon (no trip): the hold names what it cleared,
    // exactly once.
    crate::inventory_semantics::AttestedSemanticLane::pose_audit_no_progress_trip_for_test(None);
    assert_eq!(
        scripted_lane().joint_audit_no_progress_trip(),
        None,
        "clearing the pose records no trip"
    );
    coordinator.pose_pending_joint_publication_for_test();
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "wedged",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.publication_pending(),
        "the hold abandons the posed publication"
    );
    assert_eq!(
        take_warned_for_test(),
        vec![
            ClassicDriver::held_live_publication_line(None, true).expect("a line is owed"),
            expected_stop_line(),
        ],
        "an abandoned hold without a trip names the abandon"
    );
    // Neither: the hold discloses only its stop line. The
    // coordinator carries over: the third hold cleared its pose.
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        scripted_lane(),
        &mut coordinator,
        "quiet",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected_stop_line()],
        "the quiet hold discloses only its stop line"
    );
}

#[test]
fn joint_stop_winding_without_live_session_names_unknown_counts() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A winding whose counts are unreadable (no live session left
    // to read) still discloses: a named gap says its
    // key-operation counts after the promotion began are unknown.
    // Never a silent hold, never an invented zero line.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = shell_lane_for_wind_down();
    assert!(!lane.is_live(), "the shell lane owns no session");
    lane.set_test_joint_machine(true);
    lane.set_scripted_finish_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Polling,
        "the scripted begin keeps the winding lane"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "no invented zero line for unreadable counts"
    );
    let unknown: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "winding lane key-operation counts unknown")
        .collect();
    assert_eq!(unknown.len(), 1, "exactly one unknown-counts gap");
    assert_eq!(
        unknown[0].1,
        "stop held the winding lane with its counts unreadable; \
             its key-operation counts after the promotion began are unknown",
        "the gap names the unknown post-promotion counts"
    );
}

#[test]
fn legacy_stop_during_winding_warns_nothing_new() {
    // Isolate from lines other tests on this thread warned: the
    // recorder is thread-local and every read drains.
    take_warned_for_test();
    // A legacy winding disclosed at wind-down through the terminal
    // sequence; the stop holds it with its gap only and warns no
    // second stop line.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        take_warned_for_test(),
        vec![crate::inventory_semantics::semantic_stop_line(
            0, 0, 0, 0, 0, 0, 0, 0, 0
        )],
        "the wind-down discloses the legacy lane once"
    );
    driver.on_stop_requested();
    assert!(
        take_warned_for_test().is_empty(),
        "the stop warns no second line for a legacy winding"
    );
}

#[test]
fn joint_driver_wound_down_error_exits_retained() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let polls = Rc::clone(&io.polls);
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(joint_lane(io, true));
    driver.joint_finish = JointFinishDriver::Published;
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "an Unproved detach abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert!(
        driver.joint_first_error.is_some(),
        "the first error is kept"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
    assert_eq!(polls.get(), 1, "a failed detach is never re-polled");
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint wound-down failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "exactly one wound-down gap: {:?}",
        gaps(&mut driver)
    );
    assert!(
        failures[0].1.contains("Unproved"),
        "the gap carries the detach text: {:?}",
        failures[0].1
    );
}

#[test]
fn joint_driver_commit_refusal_converts_within_one_hook() {
    use crate::inventory_semantics::SemanticRefusal;
    // Item 7 runs on the retained final lane: the winding always
    // begins or transfers, so no winding polls a commit. A
    // non-retryable commit refusal in NotBegun converts within one
    // hook (controller ruling E1, like the Poll path): the step
    // holds the lane and names the stop, keeping no run error,
    // instead of beginning or failing.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(joint_lane(io, false));
    driver.joint_commit_pending = true;
    driver.suspended = true;
    driver.on_tick();
    assert_eq!(driver.joint_begin_calls, 0, "a refused commit never begins");
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "a non-retryable commit refusal abandons within one hook"
    );
    assert!(driver.semantic.is_none(), "the abandoned lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert!(
        driver.joint_first_error.is_none(),
        "a converted refusal keeps no run error"
    );
    assert_eq!(
        gaps(&mut driver)
            .into_iter()
            .filter(|gap| gap.0 == "semantic lane stopped")
            .count(),
        1,
        "the conversion discloses the stop once"
    );
    // B stays blocked behind an abandoned winding: a
    // dispositioned lane winds down into a held Abandoned finish
    // that gates B.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
        driver.semantic = Some(lane);
        install_promotion_for_wind_down(&mut driver);
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("the abandoned finish stays winding");
        assert!(winding.joint, "A carries a promotion finish");
        assert_eq!(
            winding.finish,
            JointFinishDriver::Abandoned,
            "the dispositioned wind-down abandons"
        );
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..2 {
            driver.on_tick();
        }
        assert_eq!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Queued,
            "B waits behind the abandoned finish"
        );
        assert!(
            driver.lifecycle.is_idle(),
            "B prepares nothing behind the abandoned finish"
        );
    }
    // The retryable counter: ProviderStorage stays through 100
    // hooks and fails on the 101st; anything else fails at once.
    let mut retries = 0u16;
    for _ in 0..100 {
        assert!(
            note_commit_refusal_once(&mut retries, SemanticRefusal::ProviderStorage),
            "storage refusals retry through 100 hooks"
        );
    }
    assert!(
        !note_commit_refusal_once(&mut retries, SemanticRefusal::ProviderStorage),
        "the 101st storage refusal fails"
    );
    let mut retries = 0u16;
    assert!(
        !note_commit_refusal_once(&mut retries, SemanticRefusal::Unavailable),
        "a non-retryable refusal fails at once"
    );
}

#[test]
fn joint_polling_on_finished_lane_publishes_without_spinning() {
    // A finished lane in Polling has nothing left to poll: one
    // hook resumes at the wound-down phase instead of spinning
    // on a refusal the latch can never bound.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    driver.joint_finish = JointFinishDriver::Polling;
    driver.on_tick();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "a finished lane in Polling publishes at once"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane")
            .finish_poll_calls_for_test(),
        0,
        "no spin: the shortcut polls nothing"
    );
}

#[test]
fn winding_fresh_begin_arms_promotion_finish_with_joint_finish_not_begun() {
    // The item-9 gate needs no promotion conjunct: a fresh
    // wind-down begin arms the promotion flag while the driver
    // finish stays NotBegun (the begun state lives on the
    // winding), and the flag disarms only when the winding
    // retires — before any new lane seats.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let _ = install_promotion_for_wind_down(&mut driver);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::NotBegun,
        "the begun state lives on the winding, not the driver"
    );
    assert!(
        driver.semantic.is_none(),
        "the winding carries the lane while the flag is armed"
    );
}

#[test]
fn winding_transfer_keeps_promotion_finish_disarmed_and_resets_joint_finish() {
    // An in-flight seated finish transfers into the winding
    // without arming the promotion flag; the driver finish
    // resets to NotBegun.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    let _ = install_promotion_for_wind_down(&mut driver);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        !driver.coordinator.promotion_finish(),
        "a transferred finish is not A's promotion finish"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::NotBegun,
        "the transfer resets the driver finish"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Polling,
        "the winding keeps the in-flight state"
    );
}

#[test]
fn joint_final_finish_tick_runs_only_driver() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let io = WindDownIo::completing();
    let lane_ticks = Rc::clone(&io.ticks);
    // In-flight through the scripted poll: the finish polls on
    // without latching while the item-9 gate holds.
    let mut lane = joint_lane(io, false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    assert!(
        !driver.coordinator.promotion_finish(),
        "the final finish runs outside any promotion"
    );
    queue_request(driver.display.as_mut().expect("display"));
    driver.semantic_staged = true;
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    let epoch = driver.coordinator.graph_inputs_epoch_for_test();
    let ticks_before = driver.display.as_ref().expect("display").account().ticks;
    for _ in 0..8 {
        driver.on_tick();
    }
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "an in-flight lane polls without latching"
    );
    assert_eq!(driver.joint_step_calls, 8, "every hook stepped the driver");
    assert_eq!(
        driver.display.as_ref().expect("display").account().ticks,
        ticks_before + 8,
        "every hook still ticked the display"
    );
    // The epoch pins "driver ticks never dirty the graph
    // inputs" as a tripwire, not as the gate killer: no
    // on_tick-reachable path bumps it (a full-path probe moves
    // takes and commits but leaves the epoch at 0), and the
    // contract's due scan / pending exec transition are
    // serviced only by the collection loop, so planting them
    // here would sit unserviced in both paths (R1.4 minor
    // ruling: fixture theater refused). The take and commit
    // spies below are the gate killers (mutant A).
    assert_eq!(
        driver.coordinator.graph_inputs_epoch_for_test(),
        epoch,
        "no hook moved the graph inputs"
    );
    assert_eq!(
        driver.take_promotion_work_calls, 0,
        "no hook took promotion work"
    );
    assert_eq!(
        driver.commit_calls, 0,
        "no hook attempted the staged commit"
    );
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Queued,
        "no hook took promotion work"
    );
    assert!(
        driver.lifecycle.is_idle(),
        "no hook ran the promotion service"
    );
    assert_eq!(lane_ticks.get(), 0, "no hook ticked the lane");
    assert!(
        driver.semantic_staged,
        "no hook committed the staged quantum"
    );
}

#[test]
fn joint_winding_empty_mint_then_mint_retries_and_retires() {
    // The first retire attempt after the handoff does not mint;
    // the retry retires A instead of abandoning it. The joined
    // retry never re-polls the wound-down: the session is gone,
    // so reaping again would fail closed and strand B.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let io = WindDownIo::completing();
    let polls = Rc::clone(&io.polls);
    driver.semantic = Some(joint_lane(io, true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    // The seal drains before the first retire poll, as in
    // production (a finished lane retains no frame past the take).
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "an empty mint holds A without abandoning it"
    );
    assert_eq!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .finish,
        JointFinishDriver::Published,
        "the held retry never abandons"
    );
    assert_eq!(polls.get(), 1, "the wind-down reaped once");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "joint wound-down failed"),
        "no wound-down failure on the held mint: {:?}",
        gaps(&mut driver)
    );
    let (source, mint_polls, _) =
        CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "the retry mint retires A");
    assert!(
        !driver.coordinator.promotion_finish(),
        "the flag clears only after A's retire"
    );
    assert_eq!(
        polls.get(),
        1,
        "the joined retry never re-polls the wound-down"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 1, "the retry mints once");
}

#[test]
fn promotion_join_and_retire_retains_the_decoder_total_for_the_tail() {
    // The healthy promotion path hands the live session away at
    // join and retires the domain: the join snapshots the posed
    // healthy zero while the drain still reads, so the tails
    // prove zero after retirement instead of unknown (codex fix2
    // residual).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    driver.semantic = Some(lane);
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    // The seal drains before the first retire poll, as in
    // production (a finished lane retains no frame past the take).
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert!(
        driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding")
            .joined,
        "the first tick joins the promotion lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(0),
        "the join retains the posed healthy zero"
    );
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(driver.retiring_domain(), None, "the retry mint retires A");
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(0),
        "retirement keeps the joined total for the tails"
    );
}

#[test]
fn promotion_not_ready_join_keeps_the_old_decoder_total() {
    // A promotion lane whose take is not ready (framed lane)
    // joins nothing and stores nothing: the older snapshot
    // stands while the posed readable total waits on the held
    // lane. The retry transfers and stores the new total only
    // after the take, and the joined shell reads unknown (the
    // take carried the posed total away, pinning the seam
    // separately from the Drop guard) (codex fix3 residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_decoder_malformed_for_test(Some(5));
    driver.semantic = Some(lane);
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, polls, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    // The frame stays set: the first tick reaches the take but
    // the framed lane reports not-ready, so no join arms.
    driver.on_tick();
    {
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding");
        assert!(!winding.joined, "the not-ready take arms no join");
        let lane = winding.lane.as_ref().expect("the lane stays held");
        assert!(lane.is_finished(), "the lane stays finished");
        assert!(lane.has_joint_frame(), "the frame still holds the take");
        assert_eq!(
            lane.joint_decoder_malformed(),
            Some(5),
            "the posed total stays readable on the held lane"
        );
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        1,
        "the first tick reaches the take and its completion poll"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(7),
        "the not-ready join keeps the older snapshot"
    );
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    {
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("winding");
        assert!(winding.joined, "the retry transfers the session");
        assert_eq!(
            winding
                .lane
                .as_ref()
                .expect("the joined shell stays")
                .joint_decoder_malformed(),
            None,
            "the joined shell reads unknown past the take"
        );
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        2,
        "the retry runs the take path again"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(5),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn dropped_joined_winding_lane_keeps_the_decoder_total_for_the_tail() {
    // A promotion lane that joined but still awaits its mint at
    // driver drop: the join snapshot stands, and the drop must
    // not overwrite it with the shell's unknown (the take
    // cleared the posed total, as production loses its live
    // drain). Codex fix2 residual.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        lane.set_scripted_decoder_malformed_for_test(Some(4));
        driver.semantic = Some(lane);
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .lane
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        driver.on_tick();
        assert!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .joined,
            "the tick joins but the empty mint holds retirement"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "retirement stays pending without a mint"
        );
    }
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(4),
        "the drop keeps the join snapshot instead of the shell unknown"
    );
}

#[test]
fn joint_winding_retire_refused_then_ok_retries_without_reaping() {
    // A refused retire retains its proof; the retry retires on
    // the drained seal without reaping the wound-down again. The
    // hold is staged h9 ledger work (the seal drain); the frame
    // is already gone, as in production past the take.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let io = WindDownIo::completing();
    let polls = Rc::clone(&io.polls);
    driver.semantic = Some(joint_lane(io, true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, mint_polls, _) =
        CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver
        .coordinator
        .joint_capture_mut()
        .ledger_mut()
        .charge(7, 64)
        .expect("one h9 entry stages");
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "a refused retire holds A with its proof retained"
    );
    assert_eq!(polls.get(), 1, "the wind-down reaped once");
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        1,
        "the refused proof minted once"
    );
    // The seal drains; the retry retires on the retained proof.
    driver
        .coordinator
        .joint_capture_mut()
        .ledger_mut()
        .release(7, 64);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the drained retry retires A"
    );
    assert!(
        !driver.coordinator.promotion_finish(),
        "the flag clears only after A's retire"
    );
    assert_eq!(
        polls.get(),
        1,
        "the joined retry never re-polls the wound-down"
    );
    assert_eq!(
        mint_polls.load(Ordering::SeqCst),
        1,
        "the retained proof is reused, never re-polled"
    );
}

#[test]
fn foreign_completion_for_another_domain_reports_without_debug_id() {
    use crate::attach::capture::NativeDomainId;
    // A completion for another domain with no live finalizer
    // state is genuinely foreign: one gap, worded without the
    // opaque domain id (NativeDomainId is equality-only; no
    // Display exists and numeric access is journal-only).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let foreign = NativeDomainId::try_mint().expect("domain mints");
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(foreign)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "the foreign proof holds A"
    );
    let failures: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "selected promotion completion failed")
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "the foreign completion reports exactly once: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        failures[0].1, "foreign completion for a domain with no live finalizer state",
        "the gap words the foreign domain without a Debug id"
    );
    assert!(
        !failures[0].1.contains("NativeDomainId"),
        "no Debug domain id leaks: {:?}",
        failures[0].1
    );
}

#[test]
fn own_domain_completion_without_live_finalizer_stays_silent() {
    // A's own late completion with no live finalizer state is
    // not foreign: no gap fires, and the drained winding
    // clears like the lane-less tail instead of holding: no
    // production path can make a finalizer for A's domain
    // live again (the slot stays empty until B installs, B
    // waits behind the retire, and the joined winding stages
    // nothing), so holding would block B silently forever.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let domain = install_promotion_for_wind_down(&mut driver);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "A clears once drained with no live finalizer"
    );
    assert!(
        !driver.coordinator.promotion_finish(),
        "the clear releases B's gate"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|(subject, _)| subject != "selected promotion completion failed"),
        "A's own domain never reports a foreign completion: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn promotion_wind_down_scopes_promotion_finish_to_a() {
    for _ in 0..3 {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        assert!(
            !driver.coordinator.promotion_finish(),
            "the flag starts clear"
        );
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        assert!(
            driver.coordinator.promotion_finish(),
            "the flag sets before A's begin"
        );
        // A's frame still held: the retire holds with the flag set.
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "A holds while its frame stays live"
        );
        assert!(
            driver.coordinator.promotion_finish(),
            "the flag stays set until A retires"
        );
        // The frame drains; A retires and clears the flag.
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .lane
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        driver.on_tick();
        assert_eq!(driver.retiring_domain(), None, "A retires once drained");
        assert!(
            !driver.coordinator.promotion_finish(),
            "the flag clears only after A's retire"
        );
        assert_eq!(
            driver.coordinator.engine_collected_finish_calls(),
            0,
            "no promotion finish enters the Engine"
        );
        // B is seated after A retires (installing B needs native
        // preparation, which the privileged loop covers; the unit
        // test pins the flag discipline around B's finish).
        driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
        driver.on_stop_requested();
        assert!(
            !driver.coordinator.promotion_finish(),
            "B's later final finish runs with the flag clear"
        );
        assert_eq!(driver.joint_finish, JointFinishDriver::Published);
        assert_eq!(
            driver.coordinator.engine_collected_finish_calls(),
            0,
            "no view ID is retained across the promotion"
        );
    }
}

#[test]
fn stop_during_promotion_finish_discloses_once() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    driver.semantic = Some(joint_lane(io, true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    // A stop during the finish keeps it and discloses once.
    driver.on_stop_requested();
    {
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("A's finish is kept");
        assert!(winding.joint, "A keeps its promotion finish");
        assert_eq!(winding.finish, JointFinishDriver::Published);
        assert!(winding.lane.is_some(), "A's lane is kept");
    }
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "terminal stop during promotion")
        .collect();
    assert_eq!(
        stops.len(),
        1,
        "exactly one terminal-stop gap: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        stops[0].1, "process exits after the last inventory scan were not retired at the stop",
        "the gap carries the exact reason"
    );
    // The kept finish still completes: polls continue, the join
    // retires, and no second gap appears.
    driver.on_tick();
    assert!(polls.get() >= 1, "the kept finish still polls");
    driver
        .retiring
        .as_mut()
        .expect("retiring")
        .winding
        .as_mut()
        .expect("winding")
        .lane
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    release_gate(&gate);
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the kept finish still retires"
    );
    driver.on_stop_requested();
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "terminal stop during promotion")
            .count(),
        1,
        "a second stop discloses nothing further"
    );
}

#[test]
fn stop_during_legacy_winding_holds_lane_and_records_one_gap() {
    // A stop during a legacy wind-down never reaps it (no ticks
    // follow the stop): the driver holds the lane for exit
    // instead of dropping it, and the stop path records exactly
    // one gap before the final commit publishes it.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let drops = Rc::new(Cell::new(0));
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, _gate) = WindDownIo::gated();
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(wind_down_lane(io));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the gated detach holds the winding"
        );
        driver.on_stop_requested();
        let holds: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "promotion wind-down held for exit")
            .collect();
        assert_eq!(
            holds.len(),
            1,
            "exactly one unjoined-winding gap: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            holds[0].1, "stop during a legacy wind-down; the lane is held for exit",
            "the gap names the unjoined legacy winding"
        );
        // The driver drops here with the winding still held.
    }
    assert_eq!(drops.get(), 0, "a hold, not a drop");
}

#[test]
fn stop_during_joint_winding_holds_lane_and_records_one_gap() {
    // The Joint twin: a stop during A's promotion finish holds
    // the winding lane for exit with exactly one gap (beside the
    // pre-existing terminal-stop-during-promotion disclosure).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let drops = Rc::new(Cell::new(0));
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let (io, _gate) = WindDownIo::gated();
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the gated finish holds the winding"
        );
        driver.on_stop_requested();
        let holds: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "promotion wind-down held for exit")
            .collect();
        assert_eq!(
            holds.len(),
            1,
            "exactly one unjoined-winding gap: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            holds[0].1, "stop during a Joint promotion finish; the lane is held for exit",
            "the gap names the unjoined Joint winding"
        );
        // The driver drops here with the winding still held.
    }
    assert_eq!(drops.get(), 0, "a hold, not a drop");
}

#[test]
fn legacy_h3_staged_lane_winds_down_and_retires_on_cancel() {
    use crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal;
    // A legacy lane (no Joint seam) whose finalized batch staged
    // seal evidence still winds down and retires on cancel: the
    // shared gate does not hold h3, and the legacy retire drops
    // it with the namespace.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(driver.retiring_domain(), Some(domain));
    // The terminal commit staged h3: the seal-drained retire
    // holds on it while the shared gate does not.
    assert!(
        !driver.coordinator.joint_domain_has_pending_work(domain),
        "h3 does not hold the shared wind-down gate"
    );
    let lane = driver
        .retiring
        .as_ref()
        .expect("retiring")
        .winding
        .as_ref()
        .expect("winding")
        .lane
        .as_ref()
        .expect("lane");
    assert!(!lane.has_joint_frame(), "a legacy lane stays frameless");
    let (completion, refusal) = driver
        .coordinator
        .retire_joint_domain_with_lane(lane, SessionNativeCompletion::scripted(domain))
        .expect_err("h3 is staged");
    assert_eq!(refusal, JointRetireRefusal::PendingWork);
    assert_eq!(completion.domain(), domain);
    let (source, _, _) = CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
    driver.completion_source = Some(Box::new(source));
    driver.on_tick();
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the legacy lane retires with its h3 dropped"
    );
    driver
        .coordinator
        .stage_semantic_batch(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            9,
        ));
    assert!(
        gaps(&mut driver)
            .iter()
            .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
        "the retired domain stays refused: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn held_joint_lane_keeps_its_summary() {
    // A held final lane leaves no seat, but its summary stays:
    // the hold snapshots the seated lane and the run serves it.
    // A later hold overwrites with its own lane.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let mut lane = joint_lane(io, false);
    lane.mark_startup_failed();
    let seated = lane.semantic_summary();
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the failed detach holds"
    );
    assert!(driver.semantic.is_none(), "the hold takes the seat");
    assert_eq!(
        driver.semantic_summary(),
        seated,
        "the hold serves the seated summary, not the default"
    );
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    let lane = joint_lane(io, false);
    let reseated = lane.semantic_summary();
    assert_ne!(reseated, seated, "the second lane reads distinctly");
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.on_lane_stopped();
    assert_eq!(
        driver.semantic_summary(),
        reseated,
        "the later hold overwrites with its own lane"
    );
}

#[test]
fn completed_joint_lane_keeps_its_summary() {
    // A completed final lane releases its seat, but the run
    // still serves the seated summary past the handoff.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.mark_startup_failed();
    let seated = lane.semantic_summary();
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    // The seal drains before the completion, as in production.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(
        driver.semantic.is_none(),
        "the joined detach completes the lane"
    );
    assert_eq!(
        driver.semantic_summary(),
        seated,
        "the completion serves the seated summary, not the default"
    );
}

#[test]
fn joint_wind_down_skips_staged_gate_and_begins() {
    // A Joint lane with staged evidence winds down and begins
    // its finish at once; the retire gate handles pending work,
    // so staged work never wedges the wind-down behind B.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    let domain = install_promotion_for_wind_down(&mut driver);
    quiesce_domain_for_retire(&mut *driver.coordinator, domain);
    driver.semantic_staged = true;
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        driver.joint_begin_calls, 1,
        "the Joint finish begins despite staged work"
    );
    assert!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish runs"
    );
    assert_eq!(
        driver.retiring_domain(),
        Some(domain),
        "the Joint lane winds down"
    );
}

#[test]
fn legacy_wind_down_holds_while_staged() {
    // The legacy gate is untouched: staged work keeps the
    // validating lane until the normal staged path commits it.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    lane.finish_semantic_stop();
    driver.semantic = Some(lane);
    install_promotion_for_wind_down(&mut driver);
    driver.semantic_staged = true;
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert_eq!(
        driver.retiring_domain(),
        None,
        "the legacy lane holds its staged work"
    );
    assert!(driver.semantic.is_some(), "the validating lane is kept");
    assert!(
        !driver.coordinator.promotion_finish(),
        "no promotion finish runs"
    );
    assert_eq!(driver.joint_begin_calls, 0, "nothing begins");
}

#[test]
fn second_signal_at_lane_stop_escalates_the_begun_finish() {
    // The second operator signal reaches the driver at the lane
    // stop: a begun-but-unfinished Joint finish escalates to the
    // typed exit instead of stepping on.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.second_signal = Some(&|| true);
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second signal escalates the begun finish"
    );
    assert!(driver.semantic.is_none(), "the escalation holds its lane");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("second stop during joint finish"),
        "the escalation keeps its cause"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "joint finish held for exit")
            .count(),
        1,
        "the escalation discloses its hold: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn lane_stop_without_second_signal_steps_the_begun_finish() {
    // Control: without a second signal the lane stop steps the
    // begun finish normally instead of escalating.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    driver.second_signal = Some(&|| false);
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "no signal means no escalation"
    );
    assert!(driver.semantic.is_some(), "the polling lane is kept");
    assert!(
        driver.joint_first_error.is_none(),
        "no error without escalation"
    );
}

#[test]
fn completed_framed_lane_waits_for_the_seal() {
    // A Published final lane whose seal has not drained keeps
    // its seat through the wound-down: the not-ready take
    // holds, and the drained retry completes it.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    driver.semantic = Some(joint_lane(io, true));
    driver.joint_finish = JointFinishDriver::Published;
    driver.on_lane_stopped();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the framed lane never abandons"
    );
    assert!(
        driver.semantic.is_some(),
        "the not-ready take keeps the lane"
    );
    assert!(driver.joint_first_error.is_none(), "no error while waiting");
    assert_eq!(drops.get(), 0, "kept means never dropped");
    // The seal drains; the retry completes it.
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .set_test_joint_frame(false);
    driver.on_lane_stopped();
    assert!(
        driver.semantic.is_none(),
        "the drained retry completes the lane"
    );
    assert_eq!(drops.get(), 1, "completion drops the shell");
}

#[test]
fn joint_first_error_keeps_first_across_holds() {
    // Two sequential holds keep the first error, never the
    // latest: the second hold's reason must not overwrite it.
    use crate::inventory_semantics::SemanticRefusal;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first hold keeps the default reason"
    );
    // A later hold carries a graph refusal; the first error stays.
    driver
        .coordinator
        .seed_collected_graph_refusal_for_test("terminal graph refused before native mutation");
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::NotBegun;
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second hold abandons again"
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error wins across holds"
    );
}

#[test]
fn joint_published_wound_down_failure_keeps_preset_first_error() {
    // A pre-set first error survives a Published lane whose
    // wound-down fails: the later cause must not overwrite it,
    // and the failure gap still records.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.fail_poll = true;
    driver.semantic = Some(joint_lane(io, true));
    driver.joint_finish = JointFinishDriver::Published;
    driver.joint_first_error = Some("the earlier disposition".to_string());
    driver.on_tick();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "a failed wound-down abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("the earlier disposition"),
        "the pre-set first error survives the wound-down failure"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "joint wound-down failed")
            .count(),
        1,
        "the failure gap still records: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn consume_gated_published_lane_escalates_on_second_signal() {
    // The terminal consume waits for the Published detach, but
    // a second operator signal escalates at once instead of
    // hanging: Abandoned, held, one gap, first error kept.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, _gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, true);
    lane.set_test_joint_frame(false);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.second_signal = Some(&|| true);
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = super::tests::consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error: None,
        zero_pass: None,
        retained: None,
    };
    let start = Instant::now();
    let (_stopped, _error, _zero) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the second signal returns the consume promptly"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the signal escalates the Published wait"
    );
    assert!(driver.semantic.is_none(), "the escalation holds its lane");
    assert_eq!(polls.get(), 1, "one poll, then the escalation");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("second stop during joint finish"),
        "the escalation keeps its cause"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "joint finish held for exit")
            .count(),
        1,
        "the escalation discloses its hold: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn consume_published_lane_past_run_deadline_completes_without_gap() {
    // The run deadline (--duration end) is not a stop budget: a
    // Published detach that needs several 10 ms steps still joins
    // past the deadline with no hold, no gap and no first error.
    // Only the second operator signal interrupts the wait, like
    // the legacy owned-detach wait.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (mut io, _gate) = WindDownIo::gated();
    io.release_after_polls = Some(3);
    let polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, true);
    lane.set_test_joint_frame(false);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    driver.deadline = Some(Instant::now() - Duration::from_secs(1));
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = super::tests::consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error: None,
        zero_pass: None,
        retained: None,
    };
    let start = Instant::now();
    let (_stopped, _error, _zero) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the past-deadline wait joins promptly"
    );
    assert_eq!(
        polls.get(),
        3,
        "three steps run past the deadline without a hold"
    );
    assert!(
        driver.semantic.is_none(),
        "the joined lane releases at the consume"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "no hold abandons the joined finish"
    );
    assert!(
        driver.joint_first_error.is_none(),
        "no error on a clean join past the deadline"
    );
    assert!(
        gaps(&mut driver).iter().all(|(subject, _)| {
            subject != "joint finish held for exit" && subject != "joint wound-down failed"
        }),
        "a normal stop past the deadline gains no gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn consume_released_published_lane_completes_without_gap() {
    // Control: a Published detach that joins completes through
    // the terminal consume with no hold and no gap.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (io, gate) = WindDownIo::gated();
    let polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, true);
    lane.set_test_joint_frame(false);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Published;
    release_gate(&gate);
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = super::tests::consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error: None,
        zero_pass: None,
        retained: None,
    };
    let (_stopped, _error, _zero) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        driver.semantic.is_none(),
        "the joined lane releases at the consume"
    );
    assert_eq!(polls.get(), 1, "one poll joins the detach");
    assert!(
        driver.joint_first_error.is_none(),
        "no error on a clean join"
    );
    assert!(
        gaps(&mut driver).iter().all(|(subject, _)| {
            subject != "joint finish held for exit" && subject != "joint wound-down failed"
        }),
        "a quick stop gains no gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn repeated_stop_request_escalates_polling_finish() {
    // A second stop request escalates a begun-but-unfinished
    // Joint finish to the typed exit instead of re-running
    // the stop path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.joint_finish = JointFinishDriver::Polling;
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Polling,
        "the first stop keeps a begun finish"
    );
    assert!(driver.semantic.is_some(), "the first stop keeps the lane");
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the second stop escalates the begun finish"
    );
    assert!(driver.semantic.is_none(), "the escalation holds its lane");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("second stop during joint finish"),
        "the escalation keeps its cause"
    );
    assert_eq!(
        gaps(&mut driver)
            .iter()
            .filter(|(subject, _)| subject == "joint finish held for exit")
            .count(),
        1,
        "the escalation discloses its hold: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn joint_abandon_commit_failure_is_kept_as_a_gap() {
    // The abandon's best-effort terminal commit fails: the
    // abandon reason stays the first error, and the commit
    // failure is kept as its own gap instead of dropped.
    use crate::inventory_semantics::SemanticRefusal;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.on_stop_requested();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the abandon proceeds past the commit failure"
    );
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the abandon reason stays the first error"
    );
    let commits: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint abandon commit failed")
        .collect();
    assert_eq!(
        commits.len(),
        1,
        "the commit failure is kept: {:?}",
        gaps(&mut driver)
    );
    assert!(
        commits[0]
            .1
            .contains("injected terminal publication refusal"),
        "the gap carries the commit error text: {:?}",
        commits[0].1
    );
}

#[test]
fn stop_drains_service_without_installing() {
    use crate::attach::selected_detailed::SelectedPreparationFailure;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    queue_request(driver.display.as_mut().expect("display"));
    let request = driver
        .display
        .as_mut()
        .expect("display")
        .take_promotion_request()
        .expect("mailbox holds it");
    let capacity = driver
        .coordinator
        .reserve_promotion_install()
        .expect("capacity reserves");
    driver
        .lifecycle
        .start(request, capacity, Box::new(StubActivationSource), || {
            PreparationOutcome::Failed(SelectedPreparationFailure::scripted_settled())
        })
        .expect("service starts");
    driver.on_stop_requested();
    // The stop polls once; later hooks drain the service.
    tick_until_idle(&mut driver);
    assert!(driver.lifecycle.is_idle());
    assert!(driver.pending_install.is_none());
    assert!(driver.semantic.is_none(), "teardown never installs");
    assert_eq!(
        driver.display.as_ref().expect("display").promotion_state(),
        PromotionState::Ended(PromotionEnd::RunStopped)
    );
}

#[test]
fn quiet_tick_without_display_is_noop() {
    let mut coordinator = coordinator();
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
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
        semantic: None,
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
    driver.on_tick();
    assert!(driver.lifecycle.is_idle());
    assert!(gaps(&mut driver).is_empty(), "quiet tick records nothing");
}

/// Substituted lane I/O whose scripted coverage cause becomes
/// visible only while an H0 entry drives through it — never
/// before, like a production latch landing mid-call. The
/// order-sensitive sync pins use this: a sync moved before
/// driving reads nothing and loses the latch.
struct LatchDuringIo {
    scripted: Option<crate::semantic_capture::CoverageFailureCause>,
    exposed: Cell<bool>,
}

impl LatchDuringIo {
    fn expose(&self) {
        if self.scripted.is_some() {
            self.exposed.set(true);
        }
    }
}

impl crate::inventory_semantics::LaneTestIo for LatchDuringIo {
    fn coverage_failure_cause(&self) -> Option<crate::semantic_capture::CoverageFailureCause> {
        if self.exposed.get() {
            self.scripted.clone()
        } else {
            None
        }
    }

    fn validate_collected_preparation(
        &self,
        _raw: &crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<(), crate::inventory_semantics::SemanticRefusal> {
        // The gate only; preparation itself latches nothing.
        Ok(())
    }

    fn validate_current(
        &mut self,
        _receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        _report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        self.expose();
        Ok(())
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.expose();
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn tick_collected(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        _raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.expose();
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn physical_gaps(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        _gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.expose();
        Some(Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        )))
    }

    fn physical_gaps_collected(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        _gaps: &mut Vec<crate::semantic_capture::PhysicalSemanticGap>,
        _raw: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> Option<
        Result<
            crate::inventory_semantics::SemanticBatch,
            crate::inventory_semantics::SemanticRefusal,
        >,
    > {
        self.expose();
        Some(Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        )))
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        _slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        self.expose();
        Ok((Vec::new(), pin))
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        None
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }
}

/// Substituted lane I/O without a coverage cause: no override, so
/// the trait default reports none.
struct NoCauseOwner;

impl crate::inventory_semantics::LaneTestIo for NoCauseOwner {
    fn validate_current(
        &mut self,
        _receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        _report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        Ok(())
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        _slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok((Vec::new(), pin))
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        None
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }
}

fn coverage_stop_shell_lane() -> crate::inventory_semantics::AttestedSemanticLane {
    use crate::discovery::identity::PinnedObjectId;
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let subset =
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset::scripted(
            crate::plan::AttachPlan::from_slots(vec![slot]),
            crate::discovery::identity::PinnedObjects::empty(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0]),
            )]),
        );
    crate::inventory_semantics::AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
    )
    .expect("shell lane starts")
}

/// The owner unit twins' posed cause: a fault-cell read failed
/// with EIO, fixed time for exact assertions.
fn owner_unit_cause() -> crate::semantic_capture::CoverageFailureCause {
    use crate::semantic_capture::{
        CoverageFailureCause, CoverageFailureTrigger, HealthReadError, MapCellError,
    };
    CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::FaultCell(MapCellError {
                errno: Some(libc::EIO),
            }),
        },
        at_ns: 4242,
    }
}

#[test]
fn owner_names_latched_cause_once_and_marks_named() {
    // The single owner reads the shell stop cell, emits the line,
    // and arms the lane's named-gate: a second call stays silent.
    // The latch lands through real H0 validation first, so the
    // cell holds it before the owner ever runs.
    take_warned_for_test();
    let mut lane = coverage_stop_shell_lane();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(owner_unit_cause());
    lane.install_test_io(Box::new(io));
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    let domain = lane.domain();
    let latched_line = format!(
        "p11scope: semantic coverage failed: domain={domain:?} {}",
        owner_unit_cause()
    );
    assert_eq!(
        latched_line,
        format!(
            "p11scope: semantic coverage failed: domain={domain:?} health-read read=fault-cell errno=5 at=4242"
        )
    );
    assert!(
        !lane.coverage_cause_named(),
        "a fresh lane owes its cause line"
    );
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![latched_line],
        "the owner names the latched trigger on its own line"
    );
    assert!(
        lane.coverage_cause_named(),
        "the emission arms the named-gate"
    );
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert!(
        take_warned_for_test().is_empty(),
        "the armed owner stays silent"
    );
}

#[test]
fn owner_silent_without_latch_and_names_later_latch() {
    // An unlatched owner call emits nothing and arms nothing: a
    // latch that lands after still gets named exactly once.
    take_warned_for_test();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = coverage_stop_shell_lane();
    lane.install_test_io(Box::new(io));
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert!(
        take_warned_for_test().is_empty(),
        "a healthy owner call stays silent"
    );
    assert!(
        !lane.coverage_cause_named() && !latched.get(),
        "the silent call arms neither gate nor latch"
    );
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the later validation latches through real H0"
    );
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the later latch is still named once"
    );
    assert!(
        lane.coverage_cause_named(),
        "the emission arms the named-gate"
    );
}

#[test]
fn owner_silent_when_lane_already_named() {
    // A lane whose gate is already armed stays silent even with a
    // filled cell: an earlier stop path named it, so this owner
    // owes nothing. The latch lands through real H0 first, so a
    // gate that stopped checking would emit here.
    take_warned_for_test();
    let mut lane = coverage_stop_shell_lane();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(owner_unit_cause());
    lane.install_test_io(Box::new(io));
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    assert!(
        lane.coverage_cell().is_some(),
        "the cell holds the latch before the gate arms"
    );
    lane.mark_coverage_cause_named();
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(&mut lane, &mut warn);
    assert!(
        take_warned_for_test().is_empty(),
        "an armed lane stays silent through the owner"
    );
    // An owner without the override reports none through the default.
    let mut lane = coverage_stop_shell_lane();
    lane.install_test_io(Box::new(NoCauseOwner));
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the default reports no cause"
    );
}

/// The late-latch twins' posed first cause: a terminal validation
/// that fails its receipt re-read, fixed time for exact assertions.
fn terminal_commit_latch_cause() -> crate::semantic_capture::CoverageFailureCause {
    use crate::semantic_capture::{CoverageFailureCause, CoverageFailureTrigger};
    CoverageFailureCause {
        trigger: CoverageFailureTrigger::ReceiptRead {
            refusal: crate::semantic_capture::CurrentReceiptRefusal::Audit,
        },
        at_ns: 4242,
    }
}

/// One scripted current receipt in the lane's domain, for direct
/// validation or staging.
fn scripted_current_receipt(
    domain: crate::attach::capture::NativeDomainId,
) -> crate::semantic_capture::CurrentPartitionReceipt {
    use crate::attach::image_query::CompleteEpochs;
    use crate::discovery::identity::PinnedObjectId;
    use crate::semantic_capture::{CurrentPartitionReceipt, Endpoint};
    let pid = std::process::id();
    let pins = crate::discovery::identity::test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
    CurrentPartitionReceipt::scripted(
        domain,
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 9,
            exec_id: 9,
        },
        std::sync::Arc::new(crate::process::PidPin::open(pid).unwrap()),
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
        0,
        watched,
        CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        0,
        std::time::Instant::now() + std::time::Duration::from_secs(60),
        Vec::new(),
    )
}

/// Stage one unvalidated current receipt in the lane's domain: the
/// hold's terminal commits finalize it, so its validation (and the
/// scripted latch) runs past the stop disclosure.
fn stage_unvalidated_current_receipt(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: crate::attach::capture::NativeDomainId,
) {
    use crate::semantic_capture::TickReport;
    let receipt = scripted_current_receipt(domain);
    let batch = crate::inventory_semantics::SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(Vec::new(), vec![receipt]),
        Vec::new(),
        0,
    )
    .expect("one receipt respects lane bounds");
    coordinator.stage_semantic_batch(batch);
}

/// Latch the lane through its real validation entry: the scripted
/// audit refusal fails H0 validation, which is the production latch
/// path the shell cell records. Returns the refusal for the caller
/// to assert.
fn latch_lane_through_validate(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
) -> Result<crate::inventory_semantics::LaneCoverage, crate::semantic_capture::CurrentReceiptRefusal>
{
    use crate::semantic_capture::TickReport;
    let receipt = scripted_current_receipt(lane.domain());
    let mut report = TickReport::default();
    lane.validate_current(&receipt, &mut report)
}

/// The refused receipt rows the terminal commit recorded.
fn refused_receipt_rows(
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> Vec<(String, String)> {
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "semantic receipt refused")
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

#[test]
fn hold_names_coverage_latched_by_terminal_commit() {
    // The exit hold discloses from a pre-commit snapshot, then its
    // terminal commits finalize the staged receipt: the validation
    // latches there, and the hold must still name it at stop.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    assert!(
        !latched.get(),
        "the latch is still unset at hold entry: {latched:?}"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        latched.get(),
        "the terminal commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    let stop = warned
        .iter()
        .position(|line| line.starts_with("p11scope: semantic calls:"));
    let coverage: Vec<usize> = warned
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("semantic coverage failed"))
        .map(|(index, _)| index)
        .collect();
    assert!(
        stop.is_some(),
        "the live hold still discloses its stop line: {warned:?}"
    );
    assert_eq!(
        coverage.len(),
        1,
        "the hold names the late latch exactly once: {warned:?}"
    );
    assert_eq!(warned[coverage[0]], expected, "the line names the cause");
    assert!(
        stop < coverage.first().copied(),
        "the coverage line follows the pre-commit stop line: {warned:?}"
    );
    assert_eq!(
        refused_receipt_rows(&coordinator),
        vec![(
            "semantic receipt refused".to_string(),
            format!("audit coverage-cause={cause}"),
        )],
        "the terminal commit's receipt row names the latch"
    );
}

#[test]
fn hold_names_terminal_commit_latch_for_already_disclosed_winding() {
    // The winding twin: a stop path already disclosed (and armed the
    // once-gate) while unlatched, so the later hold stays silent on
    // counts; its terminal commits latch, and the coverage line must
    // still go out exactly once.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let mut disclosed = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut disclosed),
    );
    assert!(
        latched.get(),
        "the terminal commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    assert!(
        !warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the already-disclosed hold stays silent on counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the hold still names the late latch once: {warned:?}"
    );
    assert_eq!(
        refused_receipt_rows(&coordinator),
        vec![(
            "semantic receipt refused".to_string(),
            format!("audit coverage-cause={cause}"),
        )],
        "the terminal commit's receipt row names the latch"
    );
}

#[test]
fn unlatched_hold_names_terminal_commit_latch() {
    // The second terminal-commit arm: a requested but unlatched hold
    // (settle bound, second stop) admits no abandon, but its forced
    // finish still commits, still finalizes the staged receipt, and
    // must still name the latch it sets.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    lane.mark_collected_finish_requested();
    assert!(
        !lane.joint_finish_disposition_required(),
        "the twin holds a not-latched lane"
    );
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "settle bound",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        latched.get(),
        "the forced-finish commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the unlatched hold names its commit latch once: {warned:?}"
    );
    assert_eq!(
        refused_receipt_rows(&coordinator),
        vec![(
            "semantic receipt refused".to_string(),
            format!("audit coverage-cause={cause}"),
        )],
        "the terminal commit's receipt row names the latch"
    );
}

#[test]
fn hold_does_not_repeat_pre_latched_coverage_cause() {
    // The negative twin: a cause latched before the hold is named
    // once by the stop-path owner from the shell stop cell at the
    // hold's end; the armed named-gate keeps every later owner
    // call silent.
    take_warned_for_test();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches before the hold"
    );
    let mut coordinator = coordinator();
    stage_unvalidated_current_receipt(&mut coordinator, lane.domain());
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        None,
    );
    let warned = take_warned_for_test();
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "a pre-latched hold names its cause exactly once: {warned:?}"
    );
}

/// The fix-2 repro twins: a latch the counts once-gate never saw
/// (set after an already-disclosed winding, or after the last
/// disclosure on a path) must still be named exactly once, by the
/// stop-path owner at the end.
fn expected_terminal_commit_latch_line(domain: crate::attach::capture::NativeDomainId) -> String {
    let cause = terminal_commit_latch_cause();
    let expected = format!("p11scope: semantic coverage failed: domain={domain:?} {cause}");
    assert_eq!(
        expected,
        format!(
            "p11scope: semantic coverage failed: domain={domain:?} receipt-read refusal=audit at=4242"
        )
    );
    expected
}

#[test]
fn hold_names_prelatched_cause_for_already_disclosed_winding() {
    // Ember/savant repro: the winding disclosure ran while
    // unlatched and armed the counts gate; the latch landed after,
    // before the hold snapshot. The silent hold must still name it
    // exactly once.
    take_warned_for_test();
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = joint_lane(io, false);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    let mut coordinator = coordinator();
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::ProviderStorage);
    assert!(
        lane.joint_finish_disposition_required(),
        "the twin latches the lane"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let mut disclosed = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "joint finish disposition required",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut disclosed),
    );
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the silent hold still names the between-disclosure latch once"
    );
}

#[test]
fn winding_stop_then_hold_names_between_disclosure_latch() {
    // The end-to-end between-disclosure twin: a real winding stop
    // discloses while unlatched, a commit then latches through the
    // retiring lane, and the later hold names it exactly once.
    take_warned_for_test();
    let cause = terminal_commit_latch_cause();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(cause.clone());
    let latched = Rc::clone(&io.audit_latched);
    let lane = joint_lane(io, false);
    let domain = lane.domain();
    let expected = expected_terminal_commit_latch_line(domain);
    driver.retiring = Some(RetiringDomain::winding(lane, true));
    driver.record_unjoined_winding_gap();
    assert!(
        !latched.get(),
        "the winding stop discloses while still unlatched"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    let winding_lane = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .lane
        .as_mut();
    driver
        .coordinator
        .commit_batch_with_semantics(false, winding_lane)
        .expect("the between-disclosure commit finalizes");
    assert!(
        latched.get(),
        "the between-disclosure commit latched the lane"
    );
    let lane = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .lane
        .take()
        .expect("winding lane");
    let disclosed = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .stop_disclosed;
    assert!(disclosed, "the winding stop armed the counts gate");
    let mut warn = WarnSink {
        display: &mut driver.display,
    };
    let mut held = true;
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut *driver.coordinator,
        "joint finish abandoned for exit",
        "joint finish abandoned for exit",
        &mut warn,
        Some(&mut held),
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the winding stop still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the later hold names the between-disclosure latch once: {warned:?}"
    );
}

#[test]
fn join_tail_names_prelatched_cause_for_already_disclosed_winding() {
    // Savant join-tail twin: the winding disclosure ran while
    // unlatched; the latch landed after; the join tail (no hold on
    // this path) must still name it exactly once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = completed_joint_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(lane, true));
    let winding = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane");
    winding.finish = JointFinishDriver::Published;
    winding.stop_disclosed = true;
    let mut sink = Vec::new();
    let wound_down = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .lane
        .as_mut()
        .expect("winding lane")
        .poll_wound_down(&mut *driver.coordinator, &mut sink);
    assert_eq!(
        wound_down,
        Ok(true),
        "the twin completes the wound-down phase"
    );
    assert!(!driver.poll_joint_winding(), "the tail stops at completion");
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the join tail names the between-disclosure latch once"
    );
}

#[test]
fn retry_names_coverage_latched_by_retry_commit() {
    // Ember site-1 retry twin: the terminal sequence discloses while
    // unlatched, its finish commit fails, and the stale retry commit
    // latches through the kept lane. The retry must name it once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.semantic = Some(wind_down_lane(io));
    let domain = driver.semantic.as_ref().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.semantic.is_some() && driver.semantic_staged,
        "the failed Finish stays staged behind its kept lane"
    );
    assert!(
        !latched.get(),
        "nothing latched before the retry: the disclosure ran healthy"
    );
    // Drain the failed Finish batch #1 left pending (receiptless, so
    // it validates nothing): the retry must finalize the receipt.
    let kept = driver.semantic.as_mut().expect("kept lane");
    driver
        .coordinator
        .commit_batch_with_semantics(false, Some(kept))
        .expect("the drain finalizes the receiptless batch");
    assert!(!latched.get(), "the receiptless drain latches nothing");
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        latched.get(),
        "the retry commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the retry names its commit latch once: {warned:?}"
    );
}

#[test]
fn final_disclosures_name_prelatched_seated_lane() {
    // Savant backstop twin (seated): a pre-latched seated lane at
    // run end is named exactly once by the final dispatcher.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.semantic = Some(lane);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the final dispatcher names the seated latch once"
    );
}

#[test]
fn final_disclosures_name_prelatched_retiring_lane() {
    // Savant backstop twin (retiring): a pre-latched retiring lane
    // at run end is named exactly once by the final dispatcher.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(lane, false));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the final dispatcher names the retiring latch once"
    );
}

#[test]
fn terminal_sequence_names_prelatched_cause_once() {
    // Site-1 pre-latched twin: the terminal sequence discloses its
    // counts, the owner names the latch right after, and the later
    // final dispatcher stays silent through the armed gate.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.semantic = Some(lane);
    driver.run_semantic_terminal_sequence();
    let warned = take_warned_for_test();
    let stop = warned
        .iter()
        .position(|line| line.starts_with("p11scope: semantic calls:"));
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert!(
        stop.is_some(),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    assert_eq!(
        coverage,
        vec![&expected],
        "the sequence names the pre-latched cause once: {warned:?}"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "the armed dispatcher stays silent for the named lane"
    );
}

#[test]
fn terminal_sequence_names_cause_latched_by_terminal_commit() {
    // Site-1 commit twin: a staged receipt validates during the
    // sequence's own commits, latching past nothing the disclosure
    // saw; the owner names it once right after the stop line.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.semantic = Some(wind_down_lane(io));
    let domain = driver.semantic.as_ref().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver.run_semantic_terminal_sequence();
    assert!(
        latched.get(),
        "the terminal commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    let stop = warned
        .iter()
        .position(|line| line.starts_with("p11scope: semantic calls:"));
    let coverage: Vec<usize> = warned
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("semantic coverage failed"))
        .map(|(index, _)| index)
        .collect();
    assert!(
        stop.is_some(),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    assert_eq!(
        coverage.len(),
        1,
        "the sequence names its commit latch exactly once: {warned:?}"
    );
    assert_eq!(warned[coverage[0]], expected, "the line names the cause");
    assert!(
        stop < coverage.first().copied(),
        "the coverage line follows the stop line: {warned:?}"
    );
}

#[test]
fn final_handoff_names_prelatched_cause_once() {
    // Site-3 twin: a pre-latched finished lane hands off; the
    // handoff discloses its counts and the owner names the latch
    // before the lane shell releases.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = completed_joint_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.semantic = Some(lane);
    let mut sink = Vec::new();
    let wound_down = driver
        .semantic
        .as_mut()
        .expect("lane")
        .poll_wound_down(&mut *driver.coordinator, &mut sink);
    assert_eq!(
        wound_down,
        Ok(true),
        "the twin completes the wound-down phase"
    );
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the handoff still releases the lane"
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the handoff still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the handoff names the pre-latched cause once: {warned:?}"
    );
}

#[test]
fn join_tail_names_prelatched_cause_with_counts() {
    // Join-tail undisclosed twin: the winding never disclosed, the
    // lane is pre-latched, and the join names counts and cause
    // together, exactly once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = completed_joint_lane(io);
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(lane, true));
    driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .finish = JointFinishDriver::Published;
    let mut sink = Vec::new();
    let wound_down = driver
        .retiring
        .as_mut()
        .expect("winding")
        .winding
        .as_mut()
        .expect("winding lane")
        .lane
        .as_mut()
        .expect("winding lane")
        .poll_wound_down(&mut *driver.coordinator, &mut sink);
    assert_eq!(
        wound_down,
        Ok(true),
        "the twin completes the wound-down phase"
    );
    assert!(!driver.poll_joint_winding(), "the tail stops at completion");
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the undisclosed join still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the join names the pre-latched cause once: {warned:?}"
    );
}

#[test]
fn final_disclosures_stay_silent_without_latch() {
    // Dispatcher healthy twin: a run that never latches prints no
    // cause line for either the seated or the retiring lane.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    driver.retiring = Some(RetiringDomain::winding(
        wind_down_lane(WindDownIo::completing()),
        false,
    ));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "a healthy dispatcher stays silent"
    );
}

#[test]
fn final_disclosures_name_latch_after_first_dispatch() {
    // Dispatcher late-latch twin: an unlatched first dispatch arms
    // nothing, so a commit that latches after still gets named once
    // by the second dispatch.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.semantic = Some(wind_down_lane(io));
    let domain = driver.semantic.as_ref().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "the unlatched first dispatch stays silent"
    );
    assert!(
        !driver
            .semantic
            .as_ref()
            .expect("lane")
            .coverage_cause_named(),
        "the silent dispatch arms no gate"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    let lane = driver.semantic.as_mut().expect("lane");
    driver
        .coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .expect("the late commit finalizes");
    assert!(latched.get(), "the late commit latched the lane");
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the second dispatch names the late latch once"
    );
}

#[test]
fn final_disclosures_name_capture_commit_latch() {
    // Savant site-1 tail twin end to end: the terminal sequence
    // discloses healthy, a later tail commit validates a surviving
    // receipt and latches, and the final dispatcher names it once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.semantic = Some(wind_down_lane(io));
    let domain = driver.semantic.as_ref().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    driver.run_semantic_terminal_sequence();
    assert!(
        !latched.get(),
        "the terminal sequence discloses while still unlatched"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver.commit_tail_disclosure("settled aggregate disclosure");
    assert!(latched.get(), "the tail commit latched the lane");
    driver.commit_terminal_disclosures_for_final(true, false);
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the dispatcher names the tail-commit latch once: {warned:?}"
    );
}

#[test]
fn legacy_reap_names_latched_cause_on_join() {
    // Ember F2 Joined twin: a latched legacy winding reaps through
    // into_wound_down_session, which consumes the lane. The reap
    // must name the latch before consuming it; the later dispatcher
    // stays silent.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut lane = wind_down_lane(io);
    lane.finish_semantic_stop();
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(lane, false));
    assert!(
        driver.poll_legacy_winding(),
        "the healthy winding reaps through the join"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the reap names the latch once and the dispatcher stays silent"
    );
}

#[test]
fn legacy_reap_names_latched_cause_on_failure() {
    // Ember F2 Failed twin: a latched legacy winding whose detach
    // fails is exit-held; the reap still names the latch first.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    io.fail_poll = true;
    let mut lane = wind_down_lane(io);
    lane.finish_semantic_stop();
    let expected = expected_terminal_commit_latch_line(lane.domain());
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    driver.retiring = Some(RetiringDomain::winding(lane, false));
    assert!(
        driver.poll_legacy_winding(),
        "the failing winding reaps through the hold"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![expected],
        "the failed reap names the latch once and the dispatcher stays silent"
    );
}

#[test]
fn legacy_reap_stays_silent_without_latch() {
    // Reap healthy twin: an unlatched legacy winding reaps and the
    // dispatcher runs with no cause line anywhere.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = wind_down_lane(WindDownIo::completing());
    lane.finish_semantic_stop();
    driver.retiring = Some(RetiringDomain::winding(lane, false));
    assert!(
        driver.poll_legacy_winding(),
        "the healthy winding reaps through the join"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    assert!(
        take_warned_for_test().is_empty(),
        "a healthy reap and dispatcher stay silent"
    );
}

#[test]
fn legacy_reap_names_tick_commit_latch() {
    // Ember F2 end-to-end chain: the terminal sequence discloses
    // healthy, a later tick commit validates a surviving receipt
    // and latches, the retry finds nothing staged, the wind-down
    // transfers the lane, and the reap names the latch once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.semantic = Some(wind_down_lane(io));
    let domain = driver.semantic.as_ref().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    install_promotion_for_wind_down(&mut driver);
    driver.run_semantic_terminal_sequence();
    assert!(
        !latched.get(),
        "the terminal sequence discloses while still unlatched"
    );
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver
        .commit_with_acquisition(false, None)
        .expect("the tick commit finalizes");
    assert!(latched.get(), "the tick commit latched the lane");
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.semantic.is_none(),
        "the wind-down transfers the lane to retiring"
    );
    assert!(
        driver.poll_legacy_winding(),
        "the transferred winding reaps through the join"
    );
    driver.commit_terminal_disclosures_for_final(true, false);
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the reap names the tick-commit latch once: {warned:?}"
    );
}

/// Script a coverage cause on a fresh shell lane for the
/// stop-cell sync pins: the cause stays invisible until an H0
/// entry drives through the I/O, like a production latch
/// landing mid-call.
fn latch_during_pin_lane() -> (
    crate::inventory_semantics::AttestedSemanticLane,
    crate::semantic_capture::CoverageFailureCause,
    String,
) {
    let cause = owner_unit_cause();
    let mut lane = coverage_stop_shell_lane();
    let expected = format!(
        "p11scope: semantic coverage failed: domain={:?} {cause}",
        lane.domain()
    );
    lane.install_test_io(Box::new(LatchDuringIo {
        scripted: Some(cause.clone()),
        exposed: Cell::new(false),
    }));
    (lane, cause, expected)
}

/// Drop the cause carrier (reinstall healthy I/O over the
/// latching one, the way a take drops the live capture), then
/// prove the stop-path owner still names the synced cause
/// exactly once.
fn reinstall_carrier_and_expect_named(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    cause: &crate::semantic_capture::CoverageFailureCause,
    expected: &str,
) {
    assert_eq!(
        lane.coverage_cell(),
        Some(cause.clone()),
        "the H0 close synced the cause into the shell cell"
    );
    lane.install_test_io(Box::new(NoCauseOwner));
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the reinstalled carrier holds no cause"
    );
    let headless = headless_display();
    let mut display = Some(headless.display);
    let mut warn = WarnSink {
        display: &mut display,
    };
    name_latched_coverage_cause(lane, &mut warn);
    assert_eq!(
        take_warned_for_test(),
        vec![expected.to_string()],
        "the owner names the synced cause after the carrier drop"
    );
    assert!(
        lane.coverage_cause_named(),
        "the emission arms the named-gate"
    );
}

#[test]
fn stop_cell_syncs_on_tick() {
    // The tick wrapper syncs the capture's latch into the shell
    // cell at its close: dropping the carrier after the tick
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let bindings: Vec<
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    > = Vec::new();
    lane.tick(&bindings).expect("the scripted tick succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_refresh() {
    // The refresh wrapper syncs the capture's latch into the shell
    // cell at its close: dropping the carrier after the refresh
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let pin = std::sync::Arc::new(PidPin::test_proc_only(std::process::id()));
    lane.refresh_candidate(pin, 0)
        .expect("the scripted refresh succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_physical_gaps() {
    // The cut wrapper syncs the capture's latch into the shell
    // cell at its close: dropping the carrier after the cut
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    lane.apply_physical_gaps(Vec::new())
        .expect("the scripted cut succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_validate_ok() {
    // The validate wrapper syncs on its Ok exit too: a latch an
    // earlier H0 set is still the stop's cause when this receipt
    // validates cleanly.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let receipt = scripted_current_receipt(lane.domain());
    let mut report = crate::semantic_capture::TickReport::default();
    lane.validate_current(&receipt, &mut report)
        .expect("the posed validation succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_terminal_quantum() {
    // The terminal-quantum wrapper syncs the capture's latch into
    // the shell cell at its close, covering the drain backend's
    // direct capture tick: dropping the carrier after the quantum
    // still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let mut coordinator = coordinator();
    lane.service_terminal_quantum_committing(&mut coordinator, &[])
        .expect("the scripted quantum services");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

/// One real (empty) collected quantum for the collected-entry
/// pins: built through the production collector over scripted
/// records, like the joint-driver probe scenes. The pins only
/// thread it through the production wrappers; the double
/// answers without inspecting it. Never ingested or disposed,
/// so the dropped setup ledger is fine.
fn collected_quantum_for_test() -> crate::semantics_objects::journal::joint_driver::RawJointQuantum
{
    use crate::attach::SessionDrainProducers;
    use crate::attach::capture::NativeDomainId;
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::JournalLimits;
    use crate::semantics_objects::journal::joint_driver::{JointCaptureOwner, RawJointQuantum};
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    struct SteadyTestFault;
    impl crate::semantics_objects::journal::FaultEpoch for SteadyTestFault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    let events = EventsDomain::test_standin(0xC011);
    let producers = SessionDrainProducers::test_pair(NativeDomainId::mint(), events.clone());
    let pool = SemanticResourcePool::default();
    let mut owner = JointCaptureOwner::new(JournalLimits::policy(), pool.reserver());
    let mut drain = EventDrain::over_domain(ScriptedRecords::records([], 4), events);
    RawJointQuantum::collect_with_adapter(
        &mut drain,
        &publish_object_descriptors(),
        4,
        &SteadyTestFault,
        &producers,
        |bytes| pool.reserve(bytes),
        owner.adapter_mut(),
    )
    .expect("an empty quantum collects")
}

#[test]
fn stop_cell_syncs_on_tick_collected() {
    // The collected-tick wrapper syncs the capture's latch into
    // the shell cell at its close: dropping the carrier after
    // the tick still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let bindings: Vec<
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    > = Vec::new();
    let mut raw = collected_quantum_for_test();
    lane.tick_collected_for_test(&bindings, &mut raw)
        .expect("the scripted collected tick succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_syncs_on_physical_gaps_collected() {
    // The collected-cut wrapper syncs the capture's latch into
    // the shell cell at its close: dropping the carrier after
    // the cut still leaves the cause for the stop-path owner.
    take_warned_for_test();
    let (mut lane, cause, expected) = latch_during_pin_lane();
    assert_eq!(
        lane.coverage_failure_cause(),
        None,
        "the scripted cause is invisible before driving"
    );
    let mut raw = collected_quantum_for_test();
    lane.apply_physical_gaps_collected(Vec::new(), &mut raw)
        .expect("the scripted collected cut succeeds");
    reinstall_carrier_and_expect_named(&mut lane, &cause, &expected);
}

#[test]
fn stop_cell_keeps_first_latch() {
    // First-wins: a later H0 that observes a different cause must
    // not overwrite the cell; the stop names the first latch.
    take_warned_for_test();
    let first = terminal_commit_latch_cause();
    let mut lane = coverage_stop_shell_lane();
    let expected = expected_terminal_commit_latch_line(lane.domain());
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(first.clone());
    lane.install_test_io(Box::new(io));
    assert!(
        matches!(
            latch_lane_through_validate(&mut lane),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the twin latches through real validation"
    );
    lane.install_test_io(Box::new(LatchDuringIo {
        scripted: Some(owner_unit_cause()),
        exposed: Cell::new(false),
    }));
    let bindings: Vec<
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
    > = Vec::new();
    lane.tick(&bindings).expect("the scripted tick succeeds");
    assert_eq!(
        lane.coverage_cell(),
        Some(first.clone()),
        "the later H0 leaves the first latch in place"
    );
    reinstall_carrier_and_expect_named(&mut lane, &first, &expected);
}

#[test]
fn retry_names_coverage_latched_by_failing_retry_commit() {
    // Ember F4 failure-arm twin: the retry commit finalizes the
    // staged receipt (latching first, since finalization precedes
    // publication) but its publication fails. The retry owner
    // still names the latch exactly once.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut io = WindDownIo::completing();
    io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let latched = Rc::clone(&io.audit_latched);
    driver.semantic = Some(wind_down_lane(io));
    let domain = driver.semantic.as_ref().expect("lane").domain();
    let expected = expected_terminal_commit_latch_line(domain);
    install_promotion_for_wind_down(&mut driver);
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        driver.semantic.is_some() && driver.semantic_staged,
        "the failed Finish stays staged behind its kept lane"
    );
    assert!(
        !latched.get(),
        "nothing latched before the retry: the disclosure ran healthy"
    );
    // Drain the failed Finish batch #1 left pending (receiptless, so
    // it validates nothing): the retry must finalize the receipt.
    let kept = driver.semantic.as_mut().expect("kept lane");
    driver
        .coordinator
        .commit_batch_with_semantics(false, Some(kept))
        .expect("the drain finalizes the receiptless batch");
    assert!(!latched.get(), "the receiptless drain latches nothing");
    stage_unvalidated_current_receipt(&mut *driver.coordinator, domain);
    driver
        .semantic
        .as_mut()
        .expect("lane")
        .age_staged_for_test(Instant::now() - Duration::from_secs(5));
    // The one-shot flag was consumed by the first failure: arm it
    // again so the retry's own publication fails past finalization.
    FAIL_TERMINAL_PUBLICATION.with(|fail| fail.set(true));
    driver.wind_down_installed_promotion(PromotionEnd::Cancelled);
    assert!(
        latched.get(),
        "the failing retry commit validated the staged receipt"
    );
    let warned = take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.starts_with("p11scope: semantic calls:")),
        "the terminal sequence still discloses its counts: {warned:?}"
    );
    let coverage: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("semantic coverage failed"))
        .collect();
    assert_eq!(
        coverage,
        vec![&expected],
        "the failed retry names its commit latch once: {warned:?}"
    );
}

#[test]
fn final_disclosures_name_both_latched_lanes() {
    // Ember F4 / savant-2 both-latched twin: the once-gate lives
    // on the lane (a per-driver gate would drop the second lane's
    // latch), so a seated and a retiring lane latched in the same
    // run each get their own line from the final dispatcher. Each
    // line names its lane's domain, so the two lines are
    // distinguishable even when both lanes latched the same cause.
    take_warned_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut seated_io = WindDownIo::completing();
    seated_io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut seated = wind_down_lane(seated_io);
    assert!(
        matches!(
            latch_lane_through_validate(&mut seated),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the seated twin latches through real validation"
    );
    let seated_line = expected_terminal_commit_latch_line(seated.domain());
    let mut retiring_io = WindDownIo::completing();
    retiring_io.validate_audit_latch = Some(terminal_commit_latch_cause());
    let mut retiring = wind_down_lane(retiring_io);
    assert!(
        matches!(
            latch_lane_through_validate(&mut retiring),
            Err(crate::semantic_capture::CurrentReceiptRefusal::Audit)
        ),
        "the retiring twin latches through real validation"
    );
    let retiring_line = expected_terminal_commit_latch_line(retiring.domain());
    assert_ne!(
        seated_line, retiring_line,
        "the two lanes' lines name different domains"
    );
    driver.semantic = Some(seated);
    driver.retiring = Some(RetiringDomain::winding(retiring, false));
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(
        take_warned_for_test(),
        vec![seated_line, retiring_line],
        "the dispatcher names each latched lane once, on its own line"
    );
}

// `#[path]` cannot escape an inline module's virtual directory,
// so the Driver home file joins through `include!` under the
// contract's `joint_cells` module (§8.7).
mod joint_cells {
    // SPDX-License-Identifier: GPL-3.0-or-later
    // SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
    // Driver home of the Joint state×event cells (§8.7): J0–J11 ×
    // {cancel, promote, held_install, replace_foreign, sigint2}, J9/J11 ×
    // {stop, deadline, capture_error, sink_failure}, J16 × retire_own,
    // J12/J13 × {stop, deadline, cancel, promote, replace_foreign,
    // capture_error, sink_failure, held_install, sigint2} = 87 cells.
    //
    // Scenes are driver-level: a substituted lane with the retained-frame
    // seam set (production jointness is the live machine, which unit
    // tests cannot build; the seam drives the same driver branch),
    // finished through the real H0 stop where the cell needs a
    // completable finish, latched where the cell needs a disposition.
    // J0–J8 share the pre-finish scene (machine phases are
    // Machine-home detail); J9/J11 share the dispositioned scene with
    // per-state latch reasons; J10 presets the in-flight finish; J16
    // presets the post-publish retire. J12/J13 retain a publication
    // through the real loop — pending (flag) or failed (flag plus the
    // retention error) — and drive the event against the suspended
    // driver; cells whose codes exclude U retain through a polling
    // finish or clear the flag once the pending commit publishes, so
    // the substituted commit refusal (which unit lanes always raise)
    // never invents a finite stop the codes do not claim. Every cell
    // asserts its codes from the §8.7 table: R (begin once, publish
    // once, retire once), O (kept until joined, held after), N (the
    // wound-down chain), E (first error kept), B (B untouched), X
    // (proof retained unchanged), H (reclaim once with RunStopped,
    // never installs), T (typed exit: held, no join, no mint), U (the
    // finite stop), P (no commit replay, attempt 1), G (the suspension
    // gate does no terminal I/O).

    use super::*;

    /// The contract cell macro: the test name is passed as an argument
    /// (no `paste`). Each invocation builds its state with `scene_for`
    /// and runs its body against the built scene and event.
    macro_rules! joint_cell {
        ($name:ident, $state:expr, $event:expr, $body:expr) => {
            #[test]
            fn $name() {
                $body(scene_for($state), $event)
            }
        };
    }

    /// The Driver home's states: J0–J11 plus the retiring J16 and the
    /// retained publications J12/J13.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum JointState {
        J0,
        J1,
        J2,
        J3,
        J4,
        J5,
        J6,
        J7,
        J8,
        J9,
        J10,
        J11,
        J12,
        J13,
        J16,
    }

    /// The Driver home's events.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum JointEvent {
        Stop,
        Deadline,
        Cancel,
        Promote,
        RetireOwn,
        ReplaceForeign,
        CaptureError,
        SinkFailure,
        HeldInstall,
        Sigint2,
    }

    /// The cell scene: an owned coordinator and display plus the state.
    /// Bodies seat the lane the state prescribes and build the driver.
    struct Scene {
        coordinator: InventoryCoordinator<OsProcessSource>,
        display: Display,
        state: JointState,
    }

    fn scene_for(state: JointState) -> Scene {
        Scene {
            coordinator: coordinator(),
            display: headless_display().display,
            state,
        }
    }

    /// What seating a lane observes: its domain plus the shared
    /// drop, poll and join counters.
    struct Seat {
        domain: NativeDomainId,
        drops: Rc<Cell<usize>>,
        polls: Rc<Cell<usize>>,
        completes: Rc<Cell<usize>>,
    }

    /// The J11 graph refusal planted in the engine: the hold prefers a
    /// recorded terminal graph refusal over the default abandon reason
    /// (§6.4), so J11's first error is this text, not the default.
    const GRAPH_REFUSAL_J11: &str = "terminal graph refused before native mutation";

    /// The exact first error a dispositioned (J9/J11) abandon keeps:
    /// J9 the default reason, J11 its recorded graph refusal.
    fn expected_disp_first_error(state: JointState) -> &'static str {
        match state {
            JointState::J11 => GRAPH_REFUSAL_J11,
            _ => "joint finish disposition required",
        }
    }

    /// Seat the state-prescribed lane on a fresh driver: pre-finish
    /// lanes finished with the frame held, dispositioned lanes
    /// unfinished with the per-state latch, J10 unfinished with a
    /// scripted in-flight finish (begin Ok, polls Pending), J16
    /// finished with the frame held. Every namespace is quiesced
    /// retire-ready through the real path. Cells needing another
    /// detach script build their lane by hand.
    fn seat_state_lane(driver: &mut ClassicDriver<'_>, state: JointState) -> Seat {
        use crate::inventory_semantics::SemanticRefusal;
        let io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        let polls = Rc::clone(&io.polls);
        let completes = Rc::clone(&io.completes);
        let finished = !matches!(state, JointState::J9 | JointState::J10 | JointState::J11);
        let mut lane = joint_lane(io, finished);
        // The kept-lane spy watches the shell, not the I/O: a take
        // legitimately releases the substituted I/O (production
        // drops the live capture the same way) while keeping the
        // shell, so an I/O spy cannot tell kept from dropped.
        lane.set_drop_spy_for_test(Rc::clone(&drops));
        match state {
            JointState::J9 => lane.note_joint_finish_failure(SemanticRefusal::Unavailable),
            JointState::J10 => {
                lane.set_scripted_finish_begin_for_test(Some(Ok(())));
                lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
            }
            JointState::J11 => {
                lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
                // J11 is a real engine graph refusal, not just a latch:
                // the machine latched from its failed progress, and the
                // hold prefers the recorded refusal text (§6.4).
                driver
                    .coordinator
                    .seed_collected_graph_refusal_for_test(GRAPH_REFUSAL_J11);
            }
            _ => {}
        }
        let domain = lane.domain();
        driver.semantic = Some(lane);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        Seat {
            domain,
            drops,
            polls,
            completes,
        }
    }

    /// Flip the winding lane's retained frame (the seal drain).
    fn set_winding_frame(driver: &mut ClassicDriver<'_>, on: bool) {
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .lane
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(on);
    }

    /// Record a promotion-installed lane without cancelling: the
    /// promotion stays active for stop-with-install cells.
    fn install_promotion_active(driver: &mut ClassicDriver<'_>) -> NativeDomainId {
        use crate::inventory_promotion::lifecycle::scripted_promotion_view_for_test;
        let display = driver.display.as_mut().expect("display");
        assert!(display.promotion_enable(CaptureId::new(11)));
        display
            .queue_promotion_request_for_test(
                scripted_promotion_view_for_test(),
                CallerId(3),
                ModuleId(5),
            )
            .expect("exact pair queues");
        let taken = display.take_promotion_request().expect("mailbox holds it");
        let domain = driver.semantic.as_ref().expect("lane").domain();
        driver.installed_promotion = Some(InstalledPromotion {
            capture: CaptureId::new(11),
            request: taken.id(),
            pair: crate::inventory_promotion::PromotionPair::new(3, 5),
        });
        domain
    }

    /// Plant a real held install handoff (I4): B's request through a live
    /// promoter, a baseline genuinely derived for the live self-pin, a proof
    /// minted over the lane's binding through the real validator, a really
    /// reserved capacity, and a sealed lane over a unit shell — posed as the
    /// Installing handoff the stop reclaims. The only scripted atoms are the
    /// native image observations (cookie/exec) and fresh counters,
    /// unobservable unprivileged; every checkable relation holds through the
    /// production constructors and validators. The sealed lane's shell domain
    /// is its own (nothing on the reclaim path joins it to the binding).
    fn plant_held_install(driver: &mut ClassicDriver<'_>) {
        use crate::attach::selected_detailed::SelectedConstructionPermit;
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        use crate::inventory_promotion::lifecycle::{
            NativeCasReceipt, PendingInstall, SelectedActivationBinding, SelectedActivationProof,
            scripted_promotion_view_with_baseline_for_test,
        };
        use crate::inventory_promotion::{CaptureId, Promoter};
        use crate::inventory_semantics::selected::ProvisionalSelectedLane;
        use p11scope_ebpf_common::ImageIdentity;
        use std::sync::Arc;

        let pin = Arc::new(crate::process::PidPin::open(std::process::id()).expect("self pins"));
        let custody = crate::process::WeakProcessCustody::pinned_for_test(&pin);
        let incarnation = 1u32;
        let (cookie, exec_id) = (0xC00u64, 0xE9Eu64);
        let view = scripted_promotion_view_with_baseline_for_test(
            pin.pid(),
            pin.start_time(),
            incarnation,
            custody,
            cookie,
            exec_id,
        );
        let mut promoter = Promoter::new();
        assert!(promoter.enable(CaptureId::new(11)));
        promoter
            .request(Arc::clone(&view), CallerId(3), ModuleId(5))
            .expect("exact pair queues");
        let request = promoter.take_request().expect("mailbox holds it");
        let baseline = view
            .baseline()
            .expect("paired")
            .for_request(&request, &pin, incarnation)
            .expect("genuine derivation");
        let domain = crate::attach::capture::NativeDomainId::try_mint().expect("domain mints");
        let generation = 7u64;
        let image = ImageIdentity {
            task_cookie: cookie,
            exec_id,
        };
        let binding = SelectedActivationBinding::new(domain, generation, image);
        let receipt = NativeCasReceipt::scripted(binding);
        let proof =
            SelectedActivationProof::mint(&request, binding, receipt).expect("receipt matches");
        let capacity = driver
            .coordinator
            .reserve_promotion_install()
            .expect("capacity reserves");
        let permit = SelectedConstructionPermit::scripted_for_test(
            crate::events::EventsDomain::test_standin(pin.pid() as u64),
            Arc::clone(&pin),
            crate::attach::Scope::Pid(pin.pid()),
            domain,
            image,
            generation,
            baseline,
        );
        let lane = wind_down_lane(WindDownIo::completing());
        let sealed = ProvisionalSelectedLane::scripted_for_test(lane, permit);
        assert!(
            proof.matches_lane(sealed.activation_binding()),
            "the proof authorizes exactly this lane"
        );
        driver.lifecycle.seed_installing_for_test(request);
        driver.pending_install = Some(PendingInstall::from_parts(proof, sealed, capacity));
    }

    /// The H aftermath (I4): the stop took the planted handoff, the service
    /// genuinely disposed it through the real poll path and now idles, and
    /// the terminal end is honestly reported.
    fn assert_reclaim_settled(driver: &mut ClassicDriver<'_>) {
        assert!(
            driver.lifecycle.is_idle(),
            "H: the disposal settles the service"
        );
        assert!(
            gaps(driver)
                .iter()
                .any(|(subject, _)| subject == "selected promotion ended"),
            "H: the terminal end reports honestly: {:?}",
            gaps(driver)
        );
    }

    /// B waits: queued, idle, nothing parked (B).
    fn assert_b_untouched(driver: &mut ClassicDriver<'_>) {
        assert_eq!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Queued,
            "B waits (B)"
        );
        assert!(driver.lifecycle.is_idle(), "B prepares nothing (B)");
        assert!(driver.pending_install.is_none(), "B parks nothing (B)");
    }

    /// J0–J8 × cancel (R O): the cancel winds A down through the real
    /// stopping leg; the finish begins once, completes once, retires
    /// once, and the lane is kept until joined.
    fn cancel_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            ..
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        // Gated detach: the cancel winds A down through the real
        // stopping leg while the seal drains; the drained retry retires
        // on one joined receipt.
        let (io, gate) = WindDownIo::gated();
        let submits = Rc::clone(&io.submits);
        let completes = Rc::clone(&io.completes);
        let drops = Rc::new(Cell::new(0));
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "R: the finish begins once");
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .finish,
            JointFinishDriver::Published,
            "R: the finish publishes"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "the pending detach holds the retire"
        );
        assert_eq!(drops.get(), 0, "O: the lane is kept until joined");
        set_winding_frame(&mut driver, false);
        release_gate(&gate);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            None,
            "R: the finish completes once"
        );
        assert_eq!(completes.get(), 1, "N: one joined receipt across the hold");
        assert_eq!(submits.get(), 1, "N: one submit across the hold");
        assert_eq!(drops.get(), 1, "O: released after the join");
        assert_eq!(
            driver.joint_begin_calls, 1,
            "R: a further cancel never re-begins"
        );
        driver.coordinator.stage_semantic_batch(
            crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 9),
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
            "R: the retired domain stays refused: {:?}",
            gaps(&mut driver)
        );
    }

    /// J0–J8 × promote (R O B): A completes while the queued B waits
    /// untouched; B is processed only after A retires.
    fn promote_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            ..
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        // Gated detach: the cancel winds A down through the real
        // stopping leg while the seal drains; the drained retry retires
        // on one joined receipt.
        let (io, gate) = WindDownIo::gated();
        let submits = Rc::clone(&io.submits);
        let completes = Rc::clone(&io.completes);
        let drops = Rc::new(Cell::new(0));
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let domain = install_promotion_for_wind_down(&mut driver);
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        let (source, _, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(domain)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "R: the finish begins once");
        queue_request(driver.display.as_mut().expect("display"));
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "A holds while its detach stays pending"
        );
        assert_b_untouched(&mut driver);
        assert!(
            driver.semantic.is_none(),
            "B installs nothing while A winds down (B)"
        );
        assert_eq!(drops.get(), 0, "O: the lane is kept until joined");
        set_winding_frame(&mut driver, false);
        release_gate(&gate);
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            None,
            "R: the finish completes once"
        );
        assert_eq!(completes.get(), 1, "N: one joined receipt across the hold");
        assert_eq!(submits.get(), 1, "N: one submit across the hold");
        assert_eq!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Refused(PromotionRefusal::ProviderUnloaded),
            "B is taken once A retired (B)"
        );
    }

    /// J0–J8 × held_install (R O N H): the stop begins the active
    /// finish once, reclaims once with RunStopped without installing,
    /// and the wound-down chain completes the lane.
    fn heldinstall_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        driver.on_stop_requested();
        assert_eq!(driver.joint_begin_calls, 1, "R: the finish begins once");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "R: the finish publishes"
        );
        assert_eq!(
            driver.reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            driver.pending_install.is_none(),
            "H: nothing installs after the stop"
        );
        assert!(
            driver
                .semantic
                .as_ref()
                .is_some_and(|lane| lane.domain() == seat.domain),
            "H: the live lane stays A"
        );
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept until joined");
        // The seal drains before the completion, as in production.
        driver
            .semantic
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        driver.on_lane_stopped();
        assert_eq!(seat.completes.get(), 1, "N: one joined receipt");
        assert!(
            driver.semantic.is_none(),
            "N: the wound-down lane completes"
        );
        assert_eq!(seat.drops.get(), 1, "O: released after the join");
        assert_eq!(driver.joint_begin_calls, 1, "R: never re-begun");
        assert_reclaim_settled(&mut driver);
    }

    /// J0–J8 × sigint2 (O T): the second stop holds the lane through
    /// the typed exit: no join, no mint.
    fn sigint2_pre_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
        ));
        let Scene {
            mut coordinator,
            display,
            ..
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let (io, gate) = WindDownIo::gated();
        let polls = Rc::clone(&io.polls);
        let drops = Rc::new(Cell::new(0));
        let mut io = io;
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "the first stop publishes"
        );
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the second stop takes the typed exit"
        );
        assert!(driver.semantic.is_none(), "O: the lane is held");
        assert_eq!(drops.get(), 0, "O: held means never dropped");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "T: no mint");
        let polls_at_hold = polls.get();
        release_gate(&gate);
        driver.on_tick();
        driver.on_tick();
        assert_eq!(
            polls.get(),
            polls_at_hold,
            "T: nothing joins after the hold"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish held for exit"),
            "T: the typed exit records honestly: {:?}",
            gaps(&mut driver)
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a finished lane skips the abandon: {:?}",
            gaps(&mut driver)
        );
    }

    /// J9/J11 × cancel (O E): the cancel abandons the dispositioned
    /// finish and holds its owner with the first error kept.
    fn cancel_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("the abandoned finish stays winding");
        assert_eq!(
            winding.finish,
            JointFinishDriver::Abandoned,
            "a dispositioned begin abandons"
        );
        assert!(winding.lane.is_none(), "O: the lane is held");
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
        let abandons: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish abandoned for exit")
            .collect();
        assert_eq!(
            abandons.len(),
            1,
            "exactly one abandon gap: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            abandons[0].1,
            expected_disp_first_error(state),
            "E: the gap carries the first error"
        );
    }

    /// J9/J11 × promote (O E B): the dispositioned finish abandons
    /// while the queued B waits untouched.
    fn promote_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        driver.on_tick();
        let winding = driver
            .retiring
            .as_ref()
            .expect("retiring")
            .winding
            .as_ref()
            .expect("the abandoned finish stays winding");
        assert_eq!(winding.finish, JointFinishDriver::Abandoned);
        assert!(winding.lane.is_none(), "O: the lane is held");
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..3 {
            driver.on_tick();
        }
        assert_b_untouched(&mut driver);
        assert!(
            driver.semantic.is_none(),
            "B installs nothing behind the abandoned finish (B)"
        );
    }

    /// J9/J11 × held_install (U H): the stop abandons through the
    /// finite stop and reclaims once with RunStopped.
    fn heldinstall_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the dispositioned stop abandons"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(seat.drops.get(), 0, "U: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "U: the first error is kept"
        );
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "U: no mint");
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish abandoned for exit"),
            "U: the abandon records honestly: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            driver.reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            driver.pending_install.is_none(),
            "H: nothing installs after the stop"
        );
        assert_reclaim_settled(&mut driver);
    }

    /// J9/J11 × sigint2 (O T E): the first stop already abandons; the
    /// second changes nothing: held, unjoined, unminted, first error.
    fn sigint2_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
        assert!(driver.semantic.is_none(), "O: the lane is held");
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the second stop changes nothing"
        );
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(seat.polls.get(), 0, "T: the detach is never even reaped");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "T: no mint");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
    }

    /// J9/J11 × stop (U E): the bare stop abandons the dispositioned
    /// finish with the first error kept.
    fn stop_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Stop));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the dispositioned stop abandons"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(seat.drops.get(), 0, "U: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "U: no mint");
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish abandoned for exit"),
            "U: the abandon records honestly: {:?}",
            gaps(&mut driver)
        );
    }

    /// J9/J11 × deadline (U E): the expired deadline is really
    /// applied — the Driver records it as the retention cause through
    /// the real loop helper (F1: cause ownership is driver-side,
    /// never machine-owned) — then the suspended tick abandons the
    /// dispositioned finish with the first error kept.
    fn deadline_disp_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Deadline));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        let (run, _) = retain_publication(&mut driver, state, event, false);
        assert_eq!(
            run.stop_cause,
            Some(ZeroPassCause::Deadline),
            "the Driver records the deadline cause (F1)"
        );
        driver.on_tick();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the dispositioned finish abandons under the deadline"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(seat.drops.get(), 0, "U: held means never dropped");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
    }

    /// J9/J11 × capture_error (U E): the capture failure is really
    /// applied — the begin refuses with the attachment error and
    /// latches it — then the stop abandons with the first error kept.
    fn capture_disp_body(scene: Scene, event: JointEvent) {
        use crate::inventory_semantics::SemanticRefusal;
        assert!(matches!(event, JointEvent::CaptureError));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        if state == JointState::J11 {
            driver
                .coordinator
                .seed_collected_graph_refusal_for_test(GRAPH_REFUSAL_J11);
        }
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_finish_begin_for_test(Some(Err(SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::JointDomain,
        ))));
        driver.semantic = Some(lane);
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the capture failure abandons"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        let abandons: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish abandoned for exit")
            .collect();
        assert_eq!(
            abandons.len(),
            1,
            "exactly one abandon gap: {:?}",
            gaps(&mut driver)
        );
    }

    /// J9/J11 × sink_failure (U E): the sink failure is really
    /// applied — the begin refuses with the storage error and latches
    /// it — then the stop abandons with the first error kept.
    fn sink_disp_body(scene: Scene, event: JointEvent) {
        use crate::inventory_semantics::SemanticRefusal;
        assert!(matches!(event, JointEvent::SinkFailure));
        assert!(matches!(scene.state, JointState::J9 | JointState::J11));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        if state == JointState::J11 {
            driver
                .coordinator
                .seed_collected_graph_refusal_for_test(GRAPH_REFUSAL_J11);
        }
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_finish_begin_for_test(Some(Err(SemanticRefusal::ProviderStorage)));
        driver.semantic = Some(lane);
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "U: the sink failure abandons"
        );
        assert!(driver.semantic.is_none(), "U: the lane is held");
        assert_eq!(
            driver.joint_first_error.as_deref(),
            Some(expected_disp_first_error(state)),
            "E: the first error is kept"
        );
        let abandons: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish abandoned for exit")
            .collect();
        assert_eq!(
            abandons.len(),
            1,
            "exactly one abandon gap: {:?}",
            gaps(&mut driver)
        );
    }

    /// J10 × cancel (O): a re-cancel during A's in-flight promotion
    /// finish is a no-op; the finish is kept, never re-begun, never
    /// completed, never abandoned. (A cancel cannot reach a preset
    /// in-flight final finish through ticks: item 9 gates those hooks,
    /// so the in-flight promotion finish is the coherent reading.)
    fn cancel_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "A's finish begins once");
        assert!(
            driver.coordinator.promotion_finish(),
            "A's promotion finish holds its flag"
        );
        // In-flight through the scripted begin: the finish polls on.
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .finish,
            JointFinishDriver::Polling,
            "the scripted begin reaches Polling"
        );
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        assert_eq!(
            driver
                .display
                .as_mut()
                .expect("display")
                .cancel_promotion_for_test(),
            crate::inventory_promotion::PromotionCancel::NothingToCancel,
            "the re-cancel during the wind-down is a no-op"
        );
        for _ in 0..3 {
            driver.on_tick();
        }
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "O: the lane is kept, never completed"
        );
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .finish,
            JointFinishDriver::Polling,
            "O-only: never abandoned"
        );
        assert_eq!(driver.joint_begin_calls, 1, "never re-begun");
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "O-only: no mint");
        // The transfer arm: a wind-down that meets an in-flight finish
        // moves its state into the winding untouched (called directly:
        // item 9 would gate its ticks, so this arm is begin-once safety,
        // not tick flow).
        {
            let mut coordinator2 = super::coordinator();
            let headless2 = super::headless_display();
            let mut driver2 = super::driver_with_display(&mut coordinator2, headless2.display);
            let _ = seat_state_lane(&mut driver2, state);
            driver2.joint_finish = JointFinishDriver::Polling;
            install_promotion_for_wind_down(&mut driver2);
            driver2.wind_down_installed_promotion(PromotionEnd::Cancelled);
            assert_eq!(driver2.joint_begin_calls, 0, "the transfer never re-begins");
            assert_eq!(
                driver2
                    .retiring
                    .as_ref()
                    .expect("retiring")
                    .winding
                    .as_ref()
                    .expect("winding")
                    .finish,
                JointFinishDriver::Polling,
                "the in-flight state transfers into the winding"
            );
            assert_eq!(
                driver2.joint_finish,
                JointFinishDriver::NotBegun,
                "the driver state resets for full ticks"
            );
            assert!(
                !driver2.coordinator.promotion_finish(),
                "the transfer preserves the flag"
            );
        }
    }

    /// J10 × promote (O B): the in-flight finish is kept while B waits.
    fn promote_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        install_promotion_for_wind_down(&mut driver);
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "A's finish begins once");
        // In-flight through the scripted begin: the finish polls on.
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .finish,
            JointFinishDriver::Polling,
            "the scripted begin reaches Polling"
        );
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..3 {
            driver.on_tick();
        }
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "O: the lane is kept, never completed"
        );
        assert_eq!(
            driver
                .retiring
                .as_ref()
                .expect("retiring")
                .winding
                .as_ref()
                .expect("winding")
                .finish,
            JointFinishDriver::Polling,
            "O-only: never abandoned"
        );
        assert_eq!(driver.joint_begin_calls, 1, "never re-begun");
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept");
        assert_b_untouched(&mut driver);
        assert!(
            driver.semantic.is_none(),
            "B installs nothing while A winds down (B)"
        );
    }

    /// J10 × held_install (O H): the stop keeps the in-flight finish
    /// and reclaims once with RunStopped.
    fn heldinstall_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        driver.joint_finish = JointFinishDriver::Polling;
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_begin_calls, 0,
            "an in-flight finish never re-begins"
        );
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Polling,
            "O: the in-flight finish stays polling"
        );
        assert!(
            driver
                .semantic
                .as_ref()
                .is_some_and(|lane| lane.domain() == seat.domain),
            "O: the lane is kept"
        );
        assert_eq!(seat.drops.get(), 0, "O: held means kept");
        assert_eq!(
            driver.reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            driver.pending_install.is_none(),
            "H: nothing installs after the stop"
        );
        assert_reclaim_settled(&mut driver);
    }

    /// J10 × sigint2 (O T): the second stop holds the in-flight
    /// finish: no join, no mint, no abandon on a finished lane.
    fn sigint2_graph_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
        assert!(matches!(scene.state, JointState::J10));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        driver.joint_finish = JointFinishDriver::Polling;
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_begin_calls, 0,
            "an in-flight finish never re-begins"
        );
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Polling,
            "the first stop keeps polling"
        );
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the second stop takes the typed exit"
        );
        assert!(driver.semantic.is_none(), "O: the lane is held");
        assert_eq!(seat.drops.get(), 0, "O: held means never dropped");
        assert_eq!(seat.polls.get(), 0, "T: the detach is never reaped");
        assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "T: no mint");
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "joint finish held for exit"),
            "T: the typed exit records honestly: {:?}",
            gaps(&mut driver)
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a finished lane skips the abandon: {:?}",
            gaps(&mut driver)
        );
    }

    /// J0–J11 × replace_foreign (X O): a foreign proof for a live
    /// winding holds with the completion retained unchanged; the lane
    /// is kept. The retire poll runs post-publish, where no latch is
    /// consulted, so all twelve states share this body.
    fn replace_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::ReplaceForeign));
        assert!(matches!(
            scene.state,
            JointState::J0
                | JointState::J1
                | JointState::J2
                | JointState::J3
                | JointState::J4
                | JointState::J5
                | JointState::J6
                | JointState::J7
                | JointState::J8
                | JointState::J9
                | JointState::J10
                | JointState::J11
        ));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        // The retire poll runs post-publish: finish the lane through the
        // real stop. J9/J11 keep their latch: Published never consults
        // it, which the absent abandon gap pins.
        let mut lane = driver.semantic.take().expect("lane");
        if !lane.is_finished() {
            let _ = lane.finish_semantic_stop();
        }
        driver.retiring = Some(RetiringDomain::winding(lane, true));
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .finish = JointFinishDriver::Published;
        set_winding_frame(&mut driver, false);
        let foreign = NativeDomainId::try_mint().expect("a foreign domain");
        assert_ne!(foreign, seat.domain, "the proof names another domain");
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(foreign)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "a foreign proof holds the live winding"
        );
        driver.on_tick();
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            1,
            "X: the completion is retained unchanged, never re-polled"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(seat.domain),
            "the winding still holds"
        );
        assert_eq!(seat.drops.get(), 0, "O: the lane is kept");
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "Published never consults the latch: {:?}",
            gaps(&mut driver)
        );
        let failures: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "selected promotion completion failed")
            .collect();
        assert_eq!(
            failures.len(),
            1,
            "exactly one foreign-proof gap: {:?}",
            gaps(&mut driver)
        );
        assert!(
            failures[0].1.contains("foreign"),
            "the gap names the foreign proof: {:?}",
            failures[0].1
        );
    }

    /// J16 × retire_own (ok once, then X): the drained retire succeeds
    /// once; a later foreign proof for a live winding holds with its
    /// proof retained unchanged.
    fn retire_own_16_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::RetireOwn));
        assert!(matches!(scene.state, JointState::J16));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let seat = seat_state_lane(&mut driver, state);
        // The retire event applies post-publish with the frame drained.
        let lane = driver.semantic.take().expect("lane");
        driver.retiring = Some(RetiringDomain::winding(lane, true));
        {
            let winding = driver
                .retiring
                .as_mut()
                .expect("retiring")
                .winding
                .as_mut()
                .expect("winding");
            winding.finish = JointFinishDriver::Published;
        }
        set_winding_frame(&mut driver, false);
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(seat.domain)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        assert_eq!(
            driver.retiring_domain(),
            None,
            "the drained retire succeeds"
        );
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            1,
            "ok once: one poll, one retire"
        );
        driver.coordinator.stage_semantic_batch(
            crate::inventory_semantics::SemanticBatch::scripted(seat.domain, Vec::new(), 9),
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .any(|(subject, _)| subject == "semantic batch refused for an ended domain"),
            "the retired domain stays refused: {:?}",
            gaps(&mut driver)
        );
        // Then X: a foreign proof for another live winding holds with
        // its proof retained unchanged.
        let io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        let mut lane = joint_lane(io, true);
        // The kept-lane spy watches the shell, not the I/O: the
        // take releases the substituted I/O while keeping the shell.
        lane.set_drop_spy_for_test(Rc::clone(&drops));
        lane.set_test_joint_frame(false);
        let domain = lane.domain();
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        driver.retiring = Some(RetiringDomain::winding(lane, true));
        driver
            .retiring
            .as_mut()
            .expect("retiring")
            .winding
            .as_mut()
            .expect("winding")
            .finish = JointFinishDriver::Published;
        let foreign = NativeDomainId::try_mint().expect("a foreign domain");
        let (source, mint_polls, _) =
            CountingSource::scripted(Some(SessionNativeCompletion::scripted(foreign)));
        driver.completion_source = Some(Box::new(source));
        driver.on_tick();
        driver.on_tick();
        assert_eq!(
            mint_polls.load(Ordering::SeqCst),
            1,
            "X: the completion is retained unchanged, never re-polled"
        );
        assert_eq!(
            driver.retiring_domain(),
            Some(domain),
            "then X: the live winding holds"
        );
        assert_eq!(drops.get(), 0, "the winding lane is kept");
    }

    use super::super::tests::{consume_clock, retain_with_cause, retained_run_of};
    use crate::inventory_capture::{
        ClassicOutcome, FacadeLane, Publish, RetainedBlock, RetainedClassicRun, ZeroPassCause,
    };

    /// Retain a J12/J13 publication scene through the real loop: the
    /// caller seats the lane, then the pending commit flag (or a
    /// polling finish for cells whose codes exclude U) suspends before
    /// any collection. J13 adds the retention error of the failed
    /// publication. Returns the retained run beside its error after
    /// pinning the suspension gate (G).
    fn retain_publication(
        driver: &mut ClassicDriver<'_>,
        state: JointState,
        event: JointEvent,
        via_flag: bool,
    ) -> (RetainedClassicRun<FacadeLane>, Option<anyhow::Error>) {
        if via_flag {
            driver.joint_commit_pending = true;
        } else {
            driver.joint_finish = JointFinishDriver::Polling;
        }
        let cause = if event == JointEvent::Deadline {
            ZeroPassCause::Deadline
        } else {
            ZeroPassCause::OperatorStop
        };
        let initial =
            (state == JointState::J13).then(|| anyhow::anyhow!("the publication failure"));
        let outcome = retain_with_cause(driver, cause, initial);
        assert!(driver.suspended, "G: retention suspends the driver");
        assert_eq!(
            driver.terminal_seq_calls, 0,
            "G: the gate runs no terminal I/O"
        );
        assert_eq!(driver.joint_begin_calls, 0, "G: the gate begins nothing");
        assert_eq!(driver.joint_step_calls, 0, "G: the gate steps nothing");
        assert_eq!(driver.joint_commit_polls, 0, "G: the gate polls nothing");
        assert_eq!(driver.commit_calls, 0, "G: the gate commits nothing");
        retained_run_of(outcome)
    }

    /// Rebuild a consumable outcome from a retained run and its error.
    /// The publication scene owes its publication row: without a live
    /// lane the real loop retains no block, so the test plants the owed
    /// Publication the live closer would carry.
    fn consumable(
        run: RetainedClassicRun<FacadeLane>,
        error: Option<anyhow::Error>,
    ) -> ClassicOutcome<FacadeLane> {
        let mut run = run;
        run.block = Some(RetainedBlock::Publication);
        ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        }
    }

    /// J12/J13 × stop, deadline: J12 (O P G, N after publish) records
    /// its cause once and runs the wound-down chain after the pending
    /// commit publishes; J13 (O E P, then U) keeps its first error and
    /// takes the finite stop through the refused commit.
    fn stopdead_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Stop | JointEvent::Deadline));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let polls = Rc::clone(&io.polls);
        driver.semantic = Some(joint_lane(io, state == JointState::J12));
        let (run, error) = retain_publication(&mut driver, state, event, true);
        let cause = if event == JointEvent::Deadline {
            ZeroPassCause::Deadline
        } else {
            ZeroPassCause::OperatorStop
        };
        assert_eq!(
            run.stop_cause,
            Some(cause),
            "the run records the event cause"
        );
        assert!(driver.semantic.is_some(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
        assert_eq!(driver.commit_calls, 0, "P: nothing attempted yet");
        if state == JointState::J13 {
            {
                let error = error.as_ref().expect("J13 retains its failure");
                assert!(
                    format!("{error:#}").contains("the publication failure"),
                    "E: the failed publication keeps its error: {error:#}"
                );
            }
            // The failed commit's poll refuses; the finite stop takes it.
            let stop = Cell::new(false);
            let stop_now = || stop.get();
            let clock = consume_clock(&stop_now);
            let (_, error, _) =
                driver.consume_outcome(consumable(run, error), &clock, &mut |_, _| Ok(()));
            assert_eq!(
                driver.joint_finish,
                JointFinishDriver::Abandoned,
                "U: the refused commit takes the finite stop"
            );
            assert!(driver.semantic.is_none(), "U: the lane is held");
            assert_eq!(drops.get(), 0, "O: held means never dropped");
            assert_eq!(polls.get(), 0, "U: the abandon never joins");
            let error = error.expect("U: the finite stop exits with an error");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the first error predates the finite stop: {error:#}"
            );
            assert_eq!(
                driver.commit_calls, 1,
                "P: the abandon commits once; the error run stays markerless"
            );
            // A running-commit refusal converts without abandoning: no
            // finish was begun, so nothing abandons, and the conversion
            // discloses the stop once.
            let abandons: Vec<(String, String)> = gaps(&mut driver)
                .into_iter()
                .filter(|(subject, _)| subject == "joint finish abandoned for exit")
                .collect();
            assert_eq!(
                abandons.len(),
                0,
                "U: no finish was begun, so nothing abandons: {:?}",
                gaps(&mut driver)
            );
            let stops: Vec<(String, String)> = gaps(&mut driver)
                .into_iter()
                .filter(|(subject, _)| subject == "semantic lane stopped")
                .collect();
            assert_eq!(stops.len(), 1, "U: the conversion discloses the stop once");
            return;
        }
        assert!(error.is_none(), "J12 retains no error");
        // The pending commit publishes; the wound-down chain runs after.
        driver.joint_commit_pending = false;
        // The seal drains before the completion, as in production.
        driver
            .semantic
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        // A stop clock during the drain: the recorded cause survives it.
        let stop = Cell::new(true);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) =
            driver.consume_outcome(consumable(run, error), &clock, &mut |_, _| Ok(()));
        assert!(error.is_none(), "no error on the publish path");
        let zero = zero_pass.expect("zero passes report once");
        assert_eq!(
            zero.cause, cause,
            "the recorded cause reaches presentation once"
        );
        assert_eq!(driver.joint_begin_calls, 1, "N: the finish begins once");
        assert!(polls.get() >= 1, "N: the detach reaps: {}", polls.get());
        assert!(
            driver.semantic.is_none(),
            "N: the wound-down lane completes"
        );
        assert_eq!(drops.get(), 1, "O: released after the join");
        assert!(
            driver.joint_first_error.is_none(),
            "no error on the publish path"
        );
        assert_eq!(
            driver.commit_calls, 1,
            "P: the delivered stop commits once; the substituted resolve stages nothing"
        );
    }

    /// J12/J13 × cancel (O P / O E): the cancel parks but never winds
    /// down while suspended: the install waits, the lane is kept, and
    /// nothing commits or begins.
    fn cancel_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Cancel));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        // In-flight through the scripted poll: the finish polls on
        // without latching while the cancel waits.
        let mut lane = joint_lane(io, false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.semantic = Some(lane);
        let (_, error) = retain_publication(&mut driver, state, event, false);
        install_promotion_for_wind_down(&mut driver);
        for _ in 0..8 {
            driver.on_tick();
        }
        assert!(
            driver.installed_promotion.is_some(),
            "the install waits while suspended"
        );
        assert!(
            driver.retiring.is_none(),
            "no wind-down starts while suspended"
        );
        assert!(driver.semantic.is_some(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Polling,
            "no latch, no finite stop"
        );
        assert_eq!(driver.joint_begin_calls, 0, "P: nothing begins");
        assert_eq!(driver.commit_calls, 0, "P: nothing commits");
        assert!(driver.joint_first_error.is_none(), "no error is invented");
        if state == JointState::J13 {
            let error = error.as_ref().expect("J13 retains its failure");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the failed publication keeps its error: {error:#}"
            );
        } else {
            assert!(error.is_none(), "J12 retains no error");
        }
    }

    /// J12/J13 × promote (O P B / O E B): the queued request waits
    /// untouched while suspended; the lane is kept and nothing commits.
    fn promote_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Promote));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        // In-flight through the scripted poll: the finish polls on
        // without latching while B waits.
        let mut lane = joint_lane(io, false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.semantic = Some(lane);
        let (_, error) = retain_publication(&mut driver, state, event, false);
        queue_request(driver.display.as_mut().expect("display"));
        for _ in 0..8 {
            driver.on_tick();
        }
        assert_b_untouched(&mut driver);
        assert!(driver.semantic.is_some(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
        assert_eq!(driver.commit_calls, 0, "P: nothing commits");
        assert!(driver.joint_first_error.is_none(), "no error is invented");
        if state == JointState::J13 {
            let error = error.as_ref().expect("J13 retains its failure");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the failed publication keeps its error: {error:#}"
            );
        } else {
            assert!(error.is_none(), "J12 retains no error");
        }
    }

    /// J12/J13 × replace_foreign (X O): a foreign completion refuses
    /// with its proof unchanged; the retained lane is kept.
    fn replace_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::ReplaceForeign));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let mut lane = joint_lane(io, true);
        let domain = lane.domain();
        quiesce_domain_for_retire(&mut *driver.coordinator, domain);
        lane.set_test_joint_frame(false);
        driver.semantic = Some(lane);
        let (_, _) = retain_publication(&mut driver, state, event, false);
        let foreign = NativeDomainId::try_mint().expect("mintable");
        let offered = SessionNativeCompletion::scripted(foreign);
        let lane = driver.semantic.as_ref().expect("lane");
        match driver
        .coordinator
        .retire_joint_domain_with_lane(lane, offered)
    {
        Err((returned, crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal::NotLiveDomain)) => {
            assert_eq!(
                returned.domain(),
                foreign,
                "X: the refusal returns the completion unchanged"
            );
        }
        outcome => panic!("a foreign completion refuses, got {outcome:?}"),
    }
        assert!(driver.semantic.is_some(), "O: the lane is kept");
        assert_eq!(drops.get(), 0, "O: kept means never dropped");
    }

    /// J12/J13 × capture_error (O P E / O E): a capture commit fails
    /// once during the drain; nothing replays, and the lane joins
    /// normally. J13 keeps its retention error; J12's failure strikes
    /// the best-effort terminal commit (the fault is consumed) and the
    /// F9 rule swallows it, like the sink.
    fn capture_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::CaptureError));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let (run, error) = retain_publication(&mut driver, state, event, true);
        // The pending commit publishes; the capture error strikes the drain.
        driver.joint_commit_pending = false;
        // The seal drains before the completion, as in production.
        driver
            .semantic
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        super::super::fail_next_classic_commit_for_test("the capture failure");
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) =
            driver.consume_outcome(consumable(run, error), &clock, &mut |_, _| Ok(()));
        if state == JointState::J13 {
            assert!(
                zero_pass.is_none(),
                "no zero-pass report beside a retention error"
            );
        } else {
            let zero = zero_pass.expect("the stop delivered before the capture failure");
            assert_eq!(zero.cause, ZeroPassCause::OperatorStop, "cause kept");
        }
        if state == JointState::J13 {
            let error = error.expect("the capture error is kept");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the first error predates the capture failure: {error:#}"
            );
        } else {
            assert!(
                error.is_none(),
                "E: the best-effort terminal commit swallows the capture failure"
            );
            assert!(
                super::super::take_classic_commit_fault_for_test().is_none(),
                "E: the capture failure struck once"
            );
        }
        assert_eq!(
            driver.commit_calls, 1,
            "P: the drain commits once, never replayed"
        );
        let failures: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "inventory capture failed")
            .collect();
        if state == JointState::J13 {
            assert_eq!(
                failures.len(),
                1,
                "E: one failure gap: {:?}",
                gaps(&mut driver)
            );
        } else {
            assert!(
                failures.is_empty(),
                "E: the swallowed failure records nothing: {:?}",
                gaps(&mut driver)
            );
        }
        assert_eq!(driver.joint_begin_calls, 1, "O: the finish begins once");
        assert!(
            driver.semantic.is_none(),
            "O: the wound-down lane completes"
        );
        assert_eq!(drops.get(), 1, "O: released after the join");
        assert!(
            driver.joint_first_error.is_none(),
            "no finish error beside the capture failure"
        );
    }

    /// J12/J13 × sink_failure (E P): the stop sink fails once during
    /// the drain; the error is kept, the stop is never re-emitted.
    fn sink_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::SinkFailure));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
        let (run, error) = retain_publication(&mut driver, state, event, true);
        // The pending commit publishes; the sink fails on the stop.
        driver.joint_commit_pending = false;
        // The seal drains before the completion, as in production.
        driver
            .semantic
            .as_mut()
            .expect("lane")
            .set_test_joint_frame(false);
        let mut stops = 0;
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) =
            driver.consume_outcome(consumable(run, error), &clock, &mut |_, point| {
                if matches!(point, Publish::Stop { .. }) {
                    stops += 1;
                    return Err(anyhow::anyhow!("the sink failure"));
                }
                Ok(())
            });
        if state == JointState::J13 {
            assert_eq!(
                stops, 0,
                "P: the retained error suppresses the stop; the sink never strikes"
            );
        } else {
            assert_eq!(stops, 1, "P: the failed stop is never re-emitted");
        }
        if state == JointState::J13 {
            let error = error.expect("E: the first error is kept");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the first error predates the sink failure: {error:#}"
            );
        } else {
            assert!(
                error.is_none(),
                "E: the best-effort sink failure keeps the run-status channel"
            );
        }
    }

    /// J12/J13 × held_install (O P H / O E H): the stop begins the
    /// active finish once and reclaims the held install once with
    /// RunStopped; nothing installs, the lane stays live.
    fn heldinstall_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::HeldInstall));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        driver.semantic = Some(joint_lane(io, true));
        let domain = driver.semantic.as_ref().expect("lane").domain();
        let (_, error) = retain_publication(&mut driver, state, event, false);
        install_promotion_active(&mut driver);
        plant_held_install(&mut driver);
        driver.on_stop_requested();
        assert_eq!(
            driver.reclaim_calls,
            vec![PromotionEnd::RunStopped],
            "H: the held install reclaims once with RunStopped"
        );
        assert!(
            driver.pending_install.is_none(),
            "H: nothing installs after the stop"
        );
        assert!(
            driver
                .semantic
                .as_ref()
                .is_some_and(|lane| lane.domain() == domain),
            "H: the live lane stays"
        );
        assert_eq!(drops.get(), 0, "O: the lane is kept until joined");
        assert_eq!(driver.commit_calls, 0, "P: the stop commits nothing");
        assert_eq!(
            driver.terminal_seq_calls, 0,
            "the joint stop runs no terminal sequence"
        );
        if state == JointState::J13 {
            let error = error.as_ref().expect("J13 retains its failure");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the failed publication keeps its error: {error:#}"
            );
        } else {
            assert!(error.is_none(), "J12 retains no error");
        }
        assert_reclaim_settled(&mut driver);
    }

    /// J12/J13 × sigint2 (O T G / O T E): the second stop holds the
    /// retained lane through the typed exit: no join, no mint.
    fn sigint2_pub_body(scene: Scene, event: JointEvent) {
        assert!(matches!(event, JointEvent::Sigint2));
        assert!(matches!(scene.state, JointState::J12 | JointState::J13));
        let Scene {
            mut coordinator,
            display,
            state,
        } = scene;
        let mut driver = driver_with_display(&mut coordinator, display);
        let mut io = WindDownIo::completing();
        let drops = Rc::new(Cell::new(0));
        io.drop_spy = Some(Rc::clone(&drops));
        let polls = Rc::clone(&io.polls);
        driver.semantic = Some(joint_lane(io, true));
        let (source, mint_polls, _) = CountingSource::scripted(None);
        driver.completion_source = Some(Box::new(source));
        let (_, error) = retain_publication(&mut driver, state, event, false);
        driver.on_stop_requested();
        driver.on_stop_requested();
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "T: the second stop abandons"
        );
        assert!(driver.semantic.is_none(), "T: the lane is held");
        assert_eq!(drops.get(), 0, "O: held means never dropped");
        assert_eq!(polls.get(), 0, "T: the typed exit never joins");
        assert_eq!(
            mint_polls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "T: the typed exit never mints"
        );
        assert_eq!(
            driver.terminal_seq_calls, 0,
            "G: the stops run no terminal I/O"
        );
        let holds: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint finish held for exit")
            .collect();
        assert_eq!(
            holds.len(),
            1,
            "T: exactly one hold gap: {:?}",
            gaps(&mut driver)
        );
        if state == JointState::J13 {
            let error = error.as_ref().expect("J13 retains its failure");
            assert!(
                format!("{error:#}").contains("the publication failure"),
                "E: the failed publication keeps its error: {error:#}"
            );
        } else {
            assert!(error.is_none(), "J12 retains no error");
        }
    }

    joint_cell!(
        joint_cell_j0_cancel,
        JointState::J0,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j0_promote,
        JointState::J0,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j0_held_install,
        JointState::J0,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j0_replace_foreign,
        JointState::J0,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j0_sigint2,
        JointState::J0,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j1_cancel,
        JointState::J1,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j1_promote,
        JointState::J1,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j1_held_install,
        JointState::J1,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j1_replace_foreign,
        JointState::J1,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j1_sigint2,
        JointState::J1,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j2_cancel,
        JointState::J2,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j2_promote,
        JointState::J2,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j2_held_install,
        JointState::J2,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j2_replace_foreign,
        JointState::J2,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j2_sigint2,
        JointState::J2,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j3_cancel,
        JointState::J3,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j3_promote,
        JointState::J3,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j3_held_install,
        JointState::J3,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j3_replace_foreign,
        JointState::J3,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j3_sigint2,
        JointState::J3,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j4_cancel,
        JointState::J4,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j4_promote,
        JointState::J4,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j4_held_install,
        JointState::J4,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j4_replace_foreign,
        JointState::J4,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j4_sigint2,
        JointState::J4,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j5_cancel,
        JointState::J5,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j5_promote,
        JointState::J5,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j5_held_install,
        JointState::J5,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j5_replace_foreign,
        JointState::J5,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j5_sigint2,
        JointState::J5,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j6_cancel,
        JointState::J6,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j6_promote,
        JointState::J6,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j6_held_install,
        JointState::J6,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j6_replace_foreign,
        JointState::J6,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j6_sigint2,
        JointState::J6,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j7_cancel,
        JointState::J7,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j7_promote,
        JointState::J7,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j7_held_install,
        JointState::J7,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j7_replace_foreign,
        JointState::J7,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j7_sigint2,
        JointState::J7,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j8_cancel,
        JointState::J8,
        JointEvent::Cancel,
        cancel_pre_body
    );
    joint_cell!(
        joint_cell_j8_promote,
        JointState::J8,
        JointEvent::Promote,
        promote_pre_body
    );
    joint_cell!(
        joint_cell_j8_held_install,
        JointState::J8,
        JointEvent::HeldInstall,
        heldinstall_pre_body
    );
    joint_cell!(
        joint_cell_j8_replace_foreign,
        JointState::J8,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j8_sigint2,
        JointState::J8,
        JointEvent::Sigint2,
        sigint2_pre_body
    );
    joint_cell!(
        joint_cell_j9_cancel,
        JointState::J9,
        JointEvent::Cancel,
        cancel_disp_body
    );
    joint_cell!(
        joint_cell_j9_promote,
        JointState::J9,
        JointEvent::Promote,
        promote_disp_body
    );
    joint_cell!(
        joint_cell_j9_held_install,
        JointState::J9,
        JointEvent::HeldInstall,
        heldinstall_disp_body
    );
    joint_cell!(
        joint_cell_j9_replace_foreign,
        JointState::J9,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j9_sigint2,
        JointState::J9,
        JointEvent::Sigint2,
        sigint2_disp_body
    );
    joint_cell!(
        joint_cell_j9_stop,
        JointState::J9,
        JointEvent::Stop,
        stop_disp_body
    );
    joint_cell!(
        joint_cell_j9_deadline,
        JointState::J9,
        JointEvent::Deadline,
        deadline_disp_body
    );
    joint_cell!(
        joint_cell_j9_capture_error,
        JointState::J9,
        JointEvent::CaptureError,
        capture_disp_body
    );
    joint_cell!(
        joint_cell_j9_sink_failure,
        JointState::J9,
        JointEvent::SinkFailure,
        sink_disp_body
    );
    joint_cell!(
        joint_cell_j11_cancel,
        JointState::J11,
        JointEvent::Cancel,
        cancel_disp_body
    );
    joint_cell!(
        joint_cell_j11_promote,
        JointState::J11,
        JointEvent::Promote,
        promote_disp_body
    );
    joint_cell!(
        joint_cell_j11_held_install,
        JointState::J11,
        JointEvent::HeldInstall,
        heldinstall_disp_body
    );
    joint_cell!(
        joint_cell_j11_replace_foreign,
        JointState::J11,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j11_sigint2,
        JointState::J11,
        JointEvent::Sigint2,
        sigint2_disp_body
    );
    joint_cell!(
        joint_cell_j11_stop,
        JointState::J11,
        JointEvent::Stop,
        stop_disp_body
    );
    joint_cell!(
        joint_cell_j11_deadline,
        JointState::J11,
        JointEvent::Deadline,
        deadline_disp_body
    );
    joint_cell!(
        joint_cell_j11_capture_error,
        JointState::J11,
        JointEvent::CaptureError,
        capture_disp_body
    );
    joint_cell!(
        joint_cell_j11_sink_failure,
        JointState::J11,
        JointEvent::SinkFailure,
        sink_disp_body
    );
    joint_cell!(
        joint_cell_j10_cancel,
        JointState::J10,
        JointEvent::Cancel,
        cancel_graph_body
    );
    joint_cell!(
        joint_cell_j10_promote,
        JointState::J10,
        JointEvent::Promote,
        promote_graph_body
    );
    joint_cell!(
        joint_cell_j10_held_install,
        JointState::J10,
        JointEvent::HeldInstall,
        heldinstall_graph_body
    );
    joint_cell!(
        joint_cell_j10_replace_foreign,
        JointState::J10,
        JointEvent::ReplaceForeign,
        replace_body
    );
    joint_cell!(
        joint_cell_j10_sigint2,
        JointState::J10,
        JointEvent::Sigint2,
        sigint2_graph_body
    );
    joint_cell!(
        joint_cell_j16_retire_own,
        JointState::J16,
        JointEvent::RetireOwn,
        retire_own_16_body
    );
    joint_cell!(
        joint_cell_j12_stop,
        JointState::J12,
        JointEvent::Stop,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j12_deadline,
        JointState::J12,
        JointEvent::Deadline,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j12_cancel,
        JointState::J12,
        JointEvent::Cancel,
        cancel_pub_body
    );
    joint_cell!(
        joint_cell_j12_promote,
        JointState::J12,
        JointEvent::Promote,
        promote_pub_body
    );
    joint_cell!(
        joint_cell_j12_replace_foreign,
        JointState::J12,
        JointEvent::ReplaceForeign,
        replace_pub_body
    );
    joint_cell!(
        joint_cell_j12_capture_error,
        JointState::J12,
        JointEvent::CaptureError,
        capture_pub_body
    );
    joint_cell!(
        joint_cell_j12_sink_failure,
        JointState::J12,
        JointEvent::SinkFailure,
        sink_pub_body
    );
    joint_cell!(
        joint_cell_j12_held_install,
        JointState::J12,
        JointEvent::HeldInstall,
        heldinstall_pub_body
    );
    joint_cell!(
        joint_cell_j12_sigint2,
        JointState::J12,
        JointEvent::Sigint2,
        sigint2_pub_body
    );
    joint_cell!(
        joint_cell_j13_stop,
        JointState::J13,
        JointEvent::Stop,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j13_deadline,
        JointState::J13,
        JointEvent::Deadline,
        stopdead_pub_body
    );
    joint_cell!(
        joint_cell_j13_cancel,
        JointState::J13,
        JointEvent::Cancel,
        cancel_pub_body
    );
    joint_cell!(
        joint_cell_j13_promote,
        JointState::J13,
        JointEvent::Promote,
        promote_pub_body
    );
    joint_cell!(
        joint_cell_j13_replace_foreign,
        JointState::J13,
        JointEvent::ReplaceForeign,
        replace_pub_body
    );
    joint_cell!(
        joint_cell_j13_capture_error,
        JointState::J13,
        JointEvent::CaptureError,
        capture_pub_body
    );
    joint_cell!(
        joint_cell_j13_sink_failure,
        JointState::J13,
        JointEvent::SinkFailure,
        sink_pub_body
    );
    joint_cell!(
        joint_cell_j13_held_install,
        JointState::J13,
        JointEvent::HeldInstall,
        heldinstall_pub_body
    );
    joint_cell!(
        joint_cell_j13_sigint2,
        JointState::J13,
        JointEvent::Sigint2,
        sigint2_pub_body
    );
}
