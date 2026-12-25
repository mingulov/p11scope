use crate::attach::capture::{
    AttachedEndpoint, CallerCountUpdate, CaptureHealth, CapturePhase, DomainCookie, ExecCoverage,
    InfoBatch, WitnessRow,
};
use crate::capacity::InventoryBudget;
use crate::discovery::caller_registry::tests::ScriptedSource;
use crate::discovery::caller_registry::{CallerId, ExeIdentity, RegistryLimits, UseCoverage};
use crate::discovery::engine::inventory::UnavailableImageGuard;
use crate::discovery::engine::inventory::image_guard::{ImageAcquisition, ScriptedAcquisition};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::inventory_attach_set::AttachEndpoint;
use crate::discovery::inventory_attach_set::InventoryAttachSet;
use crate::discovery::inventory_attach_set::tests as fx;
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use crate::discovery::native_binding::UnboundReason;
use crate::fixture_guard::DieWithParent as _;
use crate::plan::AdmissionPolicy;
use p11scope_ebpf_common::ImageIdentity;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;

#[test]
fn host_refusal_precedes_every_inventory_backend_and_preparation() {
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = prepare_scoped_on_backend::<()>(
                Err(refusal),
                selection,
                &CaptureScope::System,
                |_| panic!("scoped probe after failed host admission"),
                |_, _| panic!("capture preparation after failed host admission"),
            )
            .unwrap_err();
            assert_eq!(error.downcast_ref::<MultiHostRefusal>(), Some(&refusal));
        }
    }
}

type Pin = (u32, u64);
type Log = Rc<RefCell<Vec<String>>>;

const PID: u32 = 7;
const START: u64 = 500;
const TICKET: u64 = 41;
/// A failure bound only: a gated collection that is never serviced fails
/// after this instead of hanging.
const GATE_TIMEOUT: Duration = Duration::from_secs(5);
/// No collection tick fires in the exact-order tests: their collections
/// return at once.
const NO_COLLECTION_TICK: Duration = Duration::from_secs(3600);

/// The owned release hook under test: the production finalizer calls it
/// after outputs are attempted, instead of dropping the full capture.
fn exit_finalizer_under_test<L, T>(
    stopped: Option<Stopped<L>>,
    write: impl FnOnce(Option<&LaneSummary>) -> T,
    outputs_attempted: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(String),
    release: impl FnOnce(Stopped<L>) -> ExitRelease,
) -> T {
    finish_native(stopped, write, outputs_attempted, progress, release)
}

struct HostExitPacket {
    capture: RetiringCapture,
    reader: crate::events::DiscoveryDrain<crate::events::ScriptedRecords>,
    _reader_fd: std::fs::File,
    drop_started: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for HostExitPacket {
    fn drop(&mut self) {
        // Observe actual owning destruction; no close/settlement is credited.
        self.drop_started
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn exit_finalizer_control(completed: bool) {
    use std::os::fd::AsRawFd as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let log = Arc::new(Mutex::new(Vec::new()));
    let actor_log = Arc::clone(&log);
    let drop_started = Arc::new(AtomicUsize::new(0));
    let actor_drop = Arc::clone(&drop_started);
    let (made, owner_receiver) = mpsc::sync_channel(1);
    let (returned, result_receiver) = mpsc::sync_channel(1);
    let caller = std::thread::Builder::new()
        .spawn(move || {
            // The full facade envelope is created on its owning caller thread;
            // its native types are not required to be Send by the exit API.
            let case = RetiringCapture::host_exit_case("pending");
            let reader_fd = std::fs::File::open("/dev/null").unwrap();
            let raw_reader = reader_fd.as_raw_fd();
            let observation = case.observation();
            let release = case.release_on_unwind();
            let packet = HostExitPacket {
                capture: case.capture,
                reader: crate::events::DiscoveryDrain::over(
                    crate::events::ScriptedRecords::records([vec![0], vec![1]], 2),
                ),
                _reader_fd: reader_fd,
                drop_started: actor_drop,
            };
            // Declared after packet, so unwind releases its gate before the
            // packet's real owning destructor can join the pending job.
            let _release = release;
            // Actual queued decoder data; never a fabricated kernel row.
            let queued = packet.reader.source().remaining() == 2;
            let _domain = packet.capture.domain();
            made.send((observation, raw_reader)).unwrap();
            let saw_complete = if completed {
                case.gate
                    .wait_for(Duration::from_secs(1), |state| state.completed.contains(&0))
            } else {
                true
            };
            let summary = LaneSummary {
                retirement: if completed {
                    Retirement::Closed(CleanupSummary {
                        attempted: 1,
                        closed: 1,
                        failures: Vec::new(),
                        retained_links: 0,
                        info_teardown_unproven: false,
                        info_scrub_error: None,
                    })
                } else {
                    Retirement::Unsettled("actual host retirement close is still gated".into())
                },
                backend: LaneBackend::singles(),
                passes: 0,
                attached: 1,
                failed: 0,
                lifecycle: LifecycleTally::default(),
                lifecycle_high_water_bytes: None,
                removal: std::time::Duration::ZERO,
            };
            let write_log = Arc::clone(&actor_log);
            let arm_log = Arc::clone(&actor_log);
            let progress_log = Arc::clone(&actor_log);
            let release_log = Arc::clone(&actor_log);
            let result = exit_finalizer_under_test(
                Some(Stopped {
                    events: Vec::new(),
                    summary,
                    capture: packet,
                }),
                move |summary| {
                    write_log
                        .lock()
                        .unwrap()
                        .push(format!("output:{}", summary.unwrap().retirement.label()));
                    7
                },
                &move || {
                    arm_log.lock().unwrap().push("armed".into());
                    false
                },
                &mut move |line| progress_log.lock().unwrap().push(line),
                move |stopped| {
                    if completed {
                        drop(stopped);
                        release_log.lock().unwrap().push("reclaimed".into());
                        ExitRelease::Reclaimed
                    } else {
                        // The generic hook must pass the complete owner. This
                        // host packet includes actual job, root, File lease,
                        // reader fd and queued decoder data, not native maps.
                        std::mem::forget(stopped);
                        release_log.lock().unwrap().push("retained".into());
                        ExitRelease::RetainedForExit
                    }
                },
            );
            // SAFETY: inspect the control's original reader descriptor only;
            // no descriptor opens occur after the owning finalizer returned.
            let reader_open = unsafe { libc::fcntl(raw_reader, libc::F_GETFD) } >= 0;
            returned
                .send((result, reader_open, queued && saw_complete))
                .unwrap();
        })
        .unwrap();
    let (owner, _raw_reader) = owner_receiver.recv_timeout(Duration::from_secs(2)).unwrap();
    let entered = owner
        .gate
        .wait_for(Duration::from_secs(1), |state| state.started.contains(&0));
    if completed {
        owner.gate.release_all();
    }
    let early = result_receiver
        .recv_timeout(Duration::from_millis(100))
        .ok();
    let root_held = owner.root.upgrade().is_some();
    let pin_held = owner.pin.upgrade().is_some();
    owner.gate.release_all();
    caller.join().unwrap();
    let after = early.unwrap_or_else(|| {
        result_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
    });
    let finished = owner
        .gate
        .wait_for(Duration::from_secs(1), |state| state.completed.contains(&0));
    let log = log.lock().unwrap().clone();
    assert!(
        entered && finished,
        "actual worker did not settle after release"
    );
    assert!(owner.gate.snapshot().failures.is_empty());
    assert_eq!(after.0, 7, "output result changed during ownership handoff");
    assert!(
        after.2,
        "queued decoder or completed close observation changed"
    );
    assert!(
        log[0].starts_with("output:") && log[1] == "armed",
        "{log:?}"
    );
    if completed {
        assert!(!after.1);
        assert_eq!(drop_started.load(Ordering::SeqCst), 1);
        assert!(owner.root.upgrade().is_none() && owner.pin.upgrade().is_none());
        assert!(
            !log.iter().any(|entry| entry.contains("detaching")),
            "{log:?}"
        );
    } else {
        assert!(
            early.is_some(),
            "post-output finalizer joined the pending actual job"
        );
        assert!(root_held && pin_held && after.1);
        assert_eq!(drop_started.load(Ordering::SeqCst), 0);
        assert!(log.iter().any(|entry| entry == "retained"), "{log:?}");
        assert!(
            !log.iter()
                .any(|entry| entry.contains("native probes detached")),
            "{log:?}"
        );
    }
}

#[test]
fn inventory_exit_retention_finalizer_keeps_full_owner_after_output_attempts() {
    RetiringCapture::run_host_exit_child(
        "inventory_capture::tests::inventory_exit_retention_finalizer_keeps_full_owner_after_output_attempts",
        || exit_finalizer_control(false),
    );
}

#[test]
fn inventory_exit_retention_completed_finalizer_still_reclaims_normally() {
    RetiringCapture::run_host_exit_child(
        "inventory_capture::tests::inventory_exit_retention_completed_finalizer_still_reclaims_normally",
        || exit_finalizer_control(true),
    );
}

#[test]
fn exit_retention_holds_without_drop() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DropSpy {
        drops: std::sync::Arc<AtomicUsize>,
    }
    impl Drop for DropSpy {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct HeldOwner {
        _spy: DropSpy,
        _file: std::sync::Arc<std::fs::File>,
    }

    let drops = std::sync::Arc::new(AtomicUsize::new(0));
    let file = std::sync::Arc::new(tempfile::tempfile().unwrap());
    let pin = std::sync::Arc::downgrade(&file);
    ExitRetention::hold(HeldOwner {
        _spy: DropSpy {
            drops: std::sync::Arc::clone(&drops),
        },
        _file: file,
    });
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert!(pin.upgrade().is_some());
}

/// The existing scripted capture through the real PID-pin runtime seam.
/// It supplies no kernel identity or privileged capture evidence.
pub(crate) fn cgroup_runtime_lane() -> (
    impl CaptureLane<crate::process::PidPin>,
    Rc<RefCell<Vec<String>>>,
) {
    cgroup_runtime_lane_with_exec(None)
}

pub(crate) fn cgroup_runtime_exec_lane(
    pid: u32,
) -> (
    impl CaptureLane<crate::process::PidPin>,
    Rc<RefCell<Vec<String>>>,
) {
    cgroup_runtime_lane_with_exec(Some(pid))
}

fn cgroup_runtime_lane_with_exec(
    pid: Option<u32>,
) -> (
    impl CaptureLane<crate::process::PidPin>,
    Rc<RefCell<Vec<String>>>,
) {
    struct OsLane(ScriptedLane, Option<u32>, u64);
    impl NativeIdentity<crate::process::PidPin> for OsLane {
        fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
            None
        }
        fn query_cookie(
            &mut self,
            domain: NativeDomainId,
            pin: &crate::process::PidPin,
        ) -> CookieQuery {
            if domain == self.0.domain && self.1 == Some(pin.pid()) {
                CookieQuery::Cookie(DomainCookie::scripted(domain, TICKET))
            } else {
                CookieQuery::NoCookie
            }
        }
    }
    impl CaptureLane<crate::process::PidPin> for OsLane {
        fn domain(&self) -> NativeDomainId {
            self.0.domain()
        }
        fn scope_coverage(&self) -> CaptureScopeCoverage {
            self.0.scope_coverage()
        }
        fn extend(
            &mut self,
            delta: TargetDelta,
            targets: &dyn CaptureTargets,
            window: ExtendWindow,
        ) -> ExtendReceipt {
            self.0.extend(delta, targets, window)
        }
        fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
            self.0.service_discovery(window)
        }
        fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
            let mut batch = self.0.read_witnesses(window);
            if let Some(pid) = self.1
                && let Some(endpoint) = self.0.attached.first()
            {
                self.2 = self.2.saturating_add(1);
                // Each new image row needs a later empty read's health
                // horizon, alongside a later lifecycle drain, before binding.
                let exec = match self.2 {
                    1 => Some(1),
                    3 => Some(2),
                    _ => None,
                };
                if let Some(exec) = exec {
                    batch.rows.push(WitnessRow::scripted(
                        self.0.domain,
                        TICKET,
                        exec,
                        endpoint.object,
                        endpoint.id,
                        pid,
                        batch.rows_read_ns,
                    ));
                }
            }
            batch
        }
        fn begin_stop(&mut self) {
            self.0.begin_stop();
        }
        fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
            self.0.poll_retirement(deadline)
        }
        fn cleanup(&self) -> Option<CleanupSummary> {
            self.0.cleanup()
        }
    }
    let log = Log::default();
    let mut lane = ScriptedLane::new(&log);
    lane.scope_coverage = CaptureScopeCoverage::Cgroup;
    (OsLane(lane, pid, 0), log)
}

/// Strictly increasing CLOCK_MONOTONIC stamps: each facade batch follows
/// the one before it, and every stamp follows the real clock.
#[derive(Default)]
struct Stamps(u64);

impl Stamps {
    fn next(&mut self) -> u64 {
        self.0 = now_ns().max(self.0 + 1);
        self.0
    }
}

/// One row the scripted capture reports: the attached endpoint's index (in
/// attach order), the caller tgid, and its ticket.
#[derive(Clone, Copy)]
struct RowSpec {
    endpoint: usize,
    tgid: u32,
    ticket: u64,
}

/// One refreshed count the scripted capture reports: the attached endpoint's
/// index (for its object), the caller image, and the re-read count.
#[derive(Clone, Copy)]
struct CountSpec {
    endpoint: usize,
    ticket: u64,
    exec: u64,
    count: u64,
}

/// Scripted attach-side INFO counts for the next extends: the tick-carry
/// tests set this on `lane.capture` before a tick (like `attach_ns_max`)
/// and reset it after, so exactly one extend produces INFO counts.
#[derive(Clone, Copy, Default)]
struct ScriptedExtendInfo {
    deferred: u64,
    refused_hazard: u64,
    revoked: u64,
    revoke_failed: u64,
}

/// A scripted facade: records every call, activates on the first extend,
/// attaches what it is given (minus a scripted deferral), reports scripted
/// rows per read, answers scripted cookies, and retires after a scripted
/// number of polls (never, when `None`).
struct ScriptedLane {
    log: Log,
    scope_coverage: CaptureScopeCoverage,
    domain: NativeDomainId,
    stamps: Stamps,
    activated: bool,
    refuse_activation: bool,
    /// Endpoints the next non-activating extend defers (from the end).
    defer_next: usize,
    attached: Vec<AttachEndpoint>,
    reads: VecDeque<Vec<RowSpec>>,
    /// Refreshed counts per read, popped in read order like `reads`.
    refreshes: VecDeque<Vec<CountSpec>>,
    /// Health instants of every read, in order.
    read_stamps: Vec<u64>,
    cookies: HashMap<Pin, u64>,
    stopping: bool,
    polls: u32,
    retire_after: Option<u32>,
    retirement_error: bool,
    retired: bool,
    /// The first this many reads cannot prove health.
    unproven_reads: usize,
    /// Reads (1-based) that stop mid-sweep.
    partial_reads: HashSet<usize>,
    /// When true, every read after `begin_stop` stops mid-sweep
    /// (the phased stop's post-stop reads, whatever their indices).
    post_stop_partial_witness: bool,
    /// Every count refresh after `begin_stop` stays incomplete.
    post_stop_partial_refresh: bool,
    /// Reads (1-based) whose witness sweep completes with gaps.
    gappy_reads: HashSet<usize>,
    /// Reads (1-based) whose count-refresh sweep does not complete.
    partial_refresh_reads: HashSet<usize>,
    /// Reads (1-based) whose count-refresh sweep completes with gaps.
    gappy_refresh_reads: HashSet<usize>,
    /// Reads (1-based) that leave calls waiting for their library file.
    waiting_reads: HashSet<usize>,
    /// Whether each read was one of the last ones, in order.
    last_reads: Vec<bool>,
    /// How long each read takes.
    read_delay: Duration,
    /// After this many reads, the next `.1` discovery quanta stop at their
    /// record bound (the ring still holds records).
    undrained_after_reads: Option<(usize, usize)>,
    /// Before this many reads no discovery quantum empties the ring.
    undrained_until_reads: usize,
    /// The start of the last complete lifecycle drain (the facade's
    /// `lifecycle_proven_ns`).
    drained_ns: u64,
    /// Signalled on every discovery service (the collection gate's tap).
    serviced: Option<mpsc::Sender<()>>,
    /// Every serviced quantum's start stamp, in drain order.
    service_stamps: Rc<RefCell<Vec<u64>>>,
    /// Records each discovery quantum returns (non-exec, binder-neutral).
    records_per_service: usize,
    /// The first this many INFO services return incomplete quanta
    /// (the ring still holds records); later ones complete.
    info_incomplete_services: usize,
    /// Scripted INFO quanta, popped per INFO service in order
    /// (empty: the default empty quantum, honoring
    /// `info_incomplete_services`).
    staged_info: VecDeque<InfoBatch>,
    /// Scripted INFO ring contents (D1 twins): when `info_ring_cap`
    /// is set, INFO services drain from this bounded ring instead of
    /// `staged_info`, and arrivals past the cap drop with counted
    /// ring loss, like the kernel ring under a burst.
    info_ring: VecDeque<[u8; 176]>,
    info_ring_cap: Option<usize>,
    /// INFO records dropped on ring overflow (typed ring loss).
    info_ring_loss: u64,
    /// Cumulative INFO triple over the ring model: arrived, drained.
    info_produced: u64,
    info_consumed: u64,
    /// The stop-time cleanup reports retained links (failed closes):
    /// retirement transferred but never settled clean.
    dirty_cleanup: bool,
    /// Every link had its close attempt, even though the transfer
    /// never completed (the INFO scrub blocks it).
    detach_done: bool,
    /// The INFO stash teardown outcome the stop reports.
    teardown: InfoTeardown,
    /// EXEC pids each discovery service returns, in service order (the
    /// post-last-pass coverage fixture): popped per service call, so the
    /// first service drains the head entry. Empty: no EXEC records.
    staged_execs: VecDeque<Vec<u32>>,
    /// EXEC (pid, task ticket) pairs each discovery service returns, in
    /// service order (the pid-reuse twin of the fixture above): popped
    /// per service call. Empty: no ticketed EXEC records.
    staged_ticketed_execs: VecDeque<Vec<(u32, u64)>>,
    /// The DISCOVERY ring-loss counter each read reports, in read order
    /// (the last one repeats; empty: 0).
    ring_loss: VecDeque<u64>,
    /// The malformed-record count each read reports, as `ring_loss`.
    malformed: VecDeque<u64>,
    /// Discovery services (1-based) whose quantum fails on an undecodable
    /// record.
    failed_services: HashSet<usize>,
    /// The drain high-water each discovery quantum reports, by service
    /// (1-based: the first entry is the first service); `None` past it.
    drain_high_water_bytes: Vec<Option<u64>>,
    services: usize,
    /// The actual deadlines passed through the native I/O boundary.
    io_deadlines: Rc<RefCell<Vec<(&'static str, Instant)>>>,
    /// Every INFO service window's deadline, in call order (mid-run
    /// quanta first, then the stop's terminal cut).
    info_windows: Rc<RefCell<Vec<Instant>>>,
    /// Scripted image acquisition handed to the driver while
    /// `acquisition_active` (the production facade's Active state).
    acquisition: Option<ScriptedAcquisition>,
    acquisition_active: bool,
    /// The attach backend this scripted lane reports (Singles by default).
    backend: LaneBackend,
    /// Fail closed when an extend's targets resolve no pin for an endpoint
    /// (the collection-tick cache path): a broken pin cache then fails the
    /// test instead of attaching blindly.
    check_targets: bool,
    /// Refuse every non-activating extend (the mid-run refusal twin): the
    /// receipt carries the refusal and defers the whole delta, like the
    /// production facade's sticky refusal arm.
    refuse_extends: bool,
    /// The worst single-attach wall time this lane reports per extend
    /// (the flush-fold twin varies it across ticks).
    attach_ns_max: u64,
    /// Hit EMFILE on every non-activating extend (the descriptor twin):
    /// the receipt carries `fd_exhausted` and defers the whole delta,
    /// like the production facade's exhaustion arm.
    exhaust_fds: bool,
    /// Attach-side INFO counts every extend reports (the tick-carry
    /// twin sets this before one extend and resets it after).
    extend_info: ScriptedExtendInfo,
}

impl Drop for ScriptedLane {
    fn drop(&mut self) {
        self.note("drop");
    }
}

impl ScriptedLane {
    fn new(log: &Log) -> Self {
        let mut cookies = HashMap::new();
        cookies.insert((PID, START), TICKET);
        Self {
            log: Rc::clone(log),
            scope_coverage: CaptureScopeCoverage::System,
            domain: NativeDomainId::mint(),
            stamps: Stamps::default(),
            activated: false,
            refuse_activation: false,
            defer_next: 0,
            attached: Vec::new(),
            reads: VecDeque::new(),
            refreshes: VecDeque::new(),
            read_stamps: Vec::new(),
            cookies,
            stopping: false,
            polls: 0,
            retire_after: Some(1),
            retirement_error: false,
            retired: false,
            unproven_reads: 0,
            partial_reads: HashSet::new(),
            post_stop_partial_witness: false,
            post_stop_partial_refresh: false,
            gappy_reads: HashSet::new(),
            partial_refresh_reads: HashSet::new(),
            gappy_refresh_reads: HashSet::new(),
            waiting_reads: HashSet::new(),
            last_reads: Vec::new(),
            read_delay: Duration::ZERO,
            undrained_after_reads: None,
            undrained_until_reads: 0,
            drained_ns: 0,
            serviced: None,
            service_stamps: Rc::default(),
            records_per_service: 0,
            info_incomplete_services: 0,
            staged_info: VecDeque::new(),
            info_ring: VecDeque::new(),
            info_ring_cap: None,
            info_ring_loss: 0,
            info_produced: 0,
            info_consumed: 0,
            dirty_cleanup: false,
            detach_done: false,
            teardown: InfoTeardown::Proven,
            staged_execs: VecDeque::new(),
            staged_ticketed_execs: VecDeque::new(),
            ring_loss: VecDeque::new(),
            malformed: VecDeque::new(),
            failed_services: HashSet::new(),
            drain_high_water_bytes: Vec::new(),
            services: 0,
            io_deadlines: Rc::default(),
            info_windows: Rc::default(),
            acquisition: None,
            acquisition_active: false,
            backend: LaneBackend::singles(),
            check_targets: false,
            refuse_extends: false,
            attach_ns_max: 0,
            exhaust_fds: false,
            extend_info: ScriptedExtendInfo::default(),
        }
    }

    fn note(&self, entry: impl Into<String>) {
        self.log.borrow_mut().push(entry.into());
    }

    fn custody(&self) -> ScopeCustody {
        match self.scope_coverage {
            CaptureScopeCoverage::System => ScopeCustody::System,
            CaptureScopeCoverage::Pid(_) => ScopeCustody::PidHeld,
            CaptureScopeCoverage::Cgroup => ScopeCustody::CgroupHeld,
        }
    }

    /// Inject `n` INFO records into the scripted ring (D1 twins):
    /// arrivals past the cap drop with counted ring loss.
    fn arrive_info(&mut self, n: usize) {
        let records = vec![[0xAB; 176]; n];
        self.arrive_info_records(records);
    }

    /// Inject exact record bytes into the scripted ring (NB1: one
    /// valid witness-bound record among malformed traffic), with the
    /// same cap and loss accounting.
    fn arrive_info_records(&mut self, records: Vec<[u8; 176]>) {
        let cap = self.info_ring_cap.expect("the INFO ring model is armed");
        for record in records {
            self.info_produced += 1;
            if self.info_ring.len() >= cap {
                self.info_ring_loss += 1;
            } else {
                self.info_ring.push_back(record);
            }
        }
    }
}

/// One writer-built INFO record for capture-level ingest tests (NB1):
/// the production return adapter packs the struct bytes and the
/// shared encoder emits the 176-byte record (spec §17.4). Mirrors
/// the coordinator ingest helper; this module cannot reach it.
fn info_record_bytes(
    kind: u8,
    struct_bytes: &[u8],
    endpoint: u32,
    cookie: u64,
    exec: u64,
    slot: u64,
    mechanism: u64,
) -> [u8; 176] {
    use p11scope_ebpf_common::inventory_info::{
        INFO_LAYOUT_LP64, INFO_RECORD_LEN, INFO_STATUS_OK, InfoHeader, encode_info_record,
    };
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    let base = 0x4000u64;
    let stash = InfoStart {
        info_ptr: base,
        slot,
        mechanism,
        kind,
        layout: INFO_LAYOUT_LP64,
        reserved: [0; 6],
    };
    let mut reader = FnByteReader(|address: u64, _: LinuxLayout, out: &mut [u8]| {
        let start = usize::try_from(address.wrapping_sub(base)).map_err(|_| ())?;
        out.copy_from_slice(struct_bytes.get(start..start + out.len()).ok_or(())?);
        Ok(())
    });
    let mut payload = [0u8; 120];
    assert!(matches!(
        adapter_info_return(&stash, 0, LinuxLayout::Lp64, &mut payload, &mut reader),
        InfoReturnVerdict::Emit(_)
    ));
    let header = InfoHeader {
        endpoint,
        kind,
        layout: INFO_LAYOUT_LP64,
        reserved0: 0,
        host_tgid: 7,
        reserved1: 0,
        task_cookie: cookie,
        exec_id: exec,
        slot,
        mechanism,
    };
    let mut out = [0u8; INFO_RECORD_LEN];
    assert!(encode_info_record(
        &mut out,
        &header,
        INFO_STATUS_OK,
        &payload
    ));
    out
}

fn scripted_token_struct() -> Vec<u8> {
    let mut bytes = vec![0u8; 208];
    bytes[32..64].copy_from_slice(&[b'M'; 32]);
    bytes[64..80].copy_from_slice(&[b'X'; 16]);
    bytes[96..104].copy_from_slice(&0x06u64.to_le_bytes());
    bytes[136..144].copy_from_slice(&255u64.to_le_bytes());
    bytes[144..152].copy_from_slice(&4u64.to_le_bytes());
    bytes[184..186].copy_from_slice(&[2, 6]);
    bytes[186..188].copy_from_slice(&[2, 7]);
    bytes
}

impl NativeIdentity<Pin> for ScriptedLane {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &Pin) -> CookieQuery {
        if domain != self.domain {
            return CookieQuery::Unavailable("another domain".into());
        }
        match self.cookies.get(pin) {
            Some(ticket) => CookieQuery::Cookie(DomainCookie::scripted(domain, *ticket)),
            None => CookieQuery::NoCookie,
        }
    }
}
