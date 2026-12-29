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
    ClassicDriver::new(DriverSetup {
display: Some(display),
..DriverSetup::for_test(coordinator)
})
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

/// A completion source whose mint fails on every poll: pending like the
/// production minter, with `failure` preserved for the first poll and the
/// minter's refusal of a spent Session for every later one.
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
        Some(
            self.failure
                .take()
                .unwrap_or_else(|| "a prior mint attempt failed".to_owned()),
        )
    }
}

/// The completion-failure rows with the times each was recorded.
fn completion_failures(driver: &mut ClassicDriver<'_>) -> Vec<(String, u64)> {
    driver.coordinator_mut().registry_mut().publish();
    let registry = driver.coordinator().registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| gap.subject == "selected promotion completion failed")
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect()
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
    /// The lane's cause cell, where the scripted latch is written.
    pub(crate) coverage_cell: crate::semantic_capture::CoverageCauseCell,
    /// The calls that stand in the event ring at a forced end, and whether
    /// its end can be reached.
    pub(crate) left_in_ring: (u64, bool),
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
            coverage_cell: Default::default(),
            left_in_ring: (0, true),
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
            coverage_cell: Default::default(),
            left_in_ring: (0, true),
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

    fn adopt_coverage_cell(&mut self, cell: crate::semantic_capture::CoverageCauseCell) {
        self.coverage_cell = cell;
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
            if let Some(cause) = self.validate_audit_latch.clone() {
                let _ = self.coverage_cell.set(cause);
            }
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
        // What is left stands unread in the event ring.
        Some([(0, self.left_in_ring.0 as usize), (0, 0)])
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

    fn read_ring_to_end(&mut self) -> (u64, bool) {
        std::mem::replace(&mut self.left_in_ring, (0, true))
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
    let display = driver.display_mut().expect("display");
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
    let domain = driver.seat().lane().expect("lane").domain();
    driver.selected_mut().pose_installed(InstalledPromotion {
        capture: CaptureId::new(11),
        request: taken.id(),
        pair: crate::inventory_promotion::PromotionPair::new(3, 5),
    });
    domain
}

/// Publish staged mutations, then read the committed gaps:
/// gap records stage and apply at publication, like production.
pub(crate) fn gaps(driver: &mut ClassicDriver<'_>) -> Vec<(String, String)> {
    driver.coordinator_mut().registry_mut().publish();
    driver
        .coordinator()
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
        if driver.selected().is_idle() {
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
            .display()
            .expect("display")
            .promotion_enabled(),
        "a fresh dashboard starts unbound"
    );
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    assert!(
        driver
            .display()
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
    driver.set_display(None);
    assert!(!driver.enable_run_promotion(CaptureId::new(7)));

    let mut rebound = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut rebound, headless.display);
    assert!(driver.enable_run_promotion(CaptureId::new(7)));
    assert!(!driver.enable_run_promotion(CaptureId::new(9)));
    assert!(
        driver
            .display()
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
    fn backend(&self) -> crate::attach::AttachWay {
        self.inner.backend()
    }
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
