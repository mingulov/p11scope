//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The native lane over a scripted facade and a real coordinator (scripted
//! process source, scripted catalogs): the exact call order of startup,
//! passes and stop, and what each ordering rule buys end to end.

use super::*;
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
    /// Reads (1-based) whose witness sweep completes with gaps.
    gappy_reads: HashSet<usize>,
    /// Reads (1-based) whose count-refresh sweep does not complete.
    partial_refresh_reads: HashSet<usize>,
    /// Reads (1-based) whose count-refresh sweep completes with gaps.
    gappy_refresh_reads: HashSet<usize>,
    /// How long each read takes.
    read_delay: Duration,
    /// After this many reads, the next `.1` discovery quanta stop at their
    /// record bound (the ring still holds records).
    undrained_after_reads: Option<(usize, usize)>,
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
            gappy_reads: HashSet::new(),
            partial_refresh_reads: HashSet::new(),
            gappy_refresh_reads: HashSet::new(),
            read_delay: Duration::ZERO,
            undrained_after_reads: None,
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

impl CaptureLane<Pin> for ScriptedLane {
    fn domain(&self) -> NativeDomainId {
        self.domain
    }

    fn image_acquisition(&mut self) -> Option<&mut dyn ImageAcquisition> {
        if self.acquisition_active {
            self.acquisition
                .as_mut()
                .map(|acquisition| acquisition as &mut dyn ImageAcquisition)
        } else {
            None
        }
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.scope_coverage
    }

    fn backend(&self) -> LaneBackend {
        self.backend.clone()
    }

    fn extend(
        &mut self,
        mut delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        let ids: Vec<String> = delta
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0.to_string())
            .collect();
        self.note(format!("extend[{}]", ids.join(",")));
        let mut receipt = ExtendReceipt {
            custody: Some(self.custody()),
            ..ExtendReceipt::default()
        };
        receipt.attach_ns_max = self.attach_ns_max;
        receipt.info_return_deferred = self.extend_info.deferred;
        receipt.info_return_refused_hazard = self.extend_info.refused_hazard;
        receipt.info_revoked = self.extend_info.revoked;
        receipt.info_revoke_failed = self.extend_info.revoke_failed;
        if self.check_targets {
            for endpoint in &delta.endpoints {
                assert!(
                    targets.target(endpoint.object).is_some(),
                    "the extend's targets hold a pin for object {:?} (endpoint {})",
                    endpoint.object,
                    endpoint.id.0,
                );
            }
        }
        if self.refuse_extends && self.activated {
            receipt.refused = Some("scripted mid-run extend refusal".into());
            receipt.deferred = delta;
            return receipt;
        }
        if self.exhaust_fds && self.activated {
            receipt.fd_exhausted = true;
            receipt.deferred = delta;
            return receipt;
        }
        if !self.activated {
            if self.refuse_activation {
                receipt.refused = Some("scripted activation refusal".into());
                receipt.deferred = delta;
                return receipt;
            }
            self.activated = true;
            receipt.activated_roots = true;
            receipt.exec_coverage = Some(ExecCoverage::scripted(self.domain, self.stamps.next()));
        }
        // Honor the lane's window like production: at most `max_entries`
        // attach attempts per extend; the rest defer in order. Scripted
        // time never advances, so the deadline never binds here.
        if delta.endpoints.len() > window.max_entries() {
            receipt.deferred.endpoints = delta.endpoints.split_off(window.max_entries());
        }
        let keep = delta.endpoints.len().saturating_sub(self.defer_next);
        if self.defer_next > 0 && !delta.endpoints.is_empty() {
            receipt
                .deferred
                .endpoints
                .extend(delta.endpoints.split_off(keep));
            self.defer_next = 0;
        }
        // Like the production facade, the deferred objects list every
        // deferred endpoint's object exactly once.
        let deferred = receipt.deferred.endpoints.clone();
        for endpoint in deferred {
            if !receipt.deferred.objects.contains(&endpoint.object) {
                receipt.deferred.objects.push(endpoint.object);
            }
        }
        for endpoint in delta.endpoints {
            receipt.attached.push(AttachedEndpoint {
                id: endpoint.id,
                object: endpoint.object,
                at_ns: self.stamps.next(),
            });
            self.attached.push(endpoint);
        }
        receipt
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        self.io_deadlines
            .borrow_mut()
            .push(("discovery", window.deadline()));
        self.note("service");
        self.services += 1;
        // SAFETY: `DiscoveryRecord` is a plain `repr(C)` integer record; all
        // zeroes is a valid value (kind 0: no exec, the binder ignores it).
        let mut records: Vec<p11scope_ebpf_common::DiscoveryRecord> =
            (0..self.records_per_service.min(window.max_rows()))
                .map(|_| unsafe { std::mem::zeroed() })
                .collect();
        // Staged EXEC hooks (same wire shape, scripted pid and hook
        // stamps): the post-last-pass newcomers the coordinator counts.
        for pid in self.staged_execs.pop_front().unwrap_or_default() {
            // SAFETY: as above.
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.pid_tgid = ((pid as u64) << 32) | (pid as u64);
            record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
            record.hook_ts_ns = self.stamps.next();
            records.push(record);
        }
        // Staged ticketed EXEC hooks: same, with a scripted producer
        // task ticket (within the identity limit), so pid reuse across
        // the window carries distinct task identities.
        for (pid, ticket) in self.staged_ticketed_execs.pop_front().unwrap_or_default() {
            // SAFETY: as above.
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.pid_tgid = ((pid as u64) << 32) | (pid as u64);
            record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
            record.hook_ts_ns = self.stamps.next();
            record.binding_id = ticket;
            records.push(record);
        }
        let mut batch = DiscoveryBatch::scripted(self.domain, records, self.stamps.next());
        batch.drain_high_water_bytes = self
            .drain_high_water_bytes
            .get(self.services - 1)
            .copied()
            .flatten();
        // A quantum that fills its window stops at its record bound.
        batch.record_bound_reached = self.records_per_service >= window.max_rows();
        if self.failed_services.contains(&self.services) {
            batch.failure = Some("scripted undecodable record".into());
        }
        self.service_stamps.borrow_mut().push(batch.started_ns);
        if let Some(serviced) = &self.serviced {
            let _ = serviced.send(());
        }
        if let Some((after, left)) = self.undrained_after_reads.as_mut()
            && self.read_stamps.len() >= *after
            && *left > 0
        {
            *left -= 1;
            batch.record_bound_reached = true;
        }
        if batch.drained() {
            self.drained_ns = batch.started_ns;
        }
        batch
    }

    fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        self.info_windows.borrow_mut().push(window.deadline());
        if self.info_ring_cap.is_some() {
            let take = self.info_ring.len().min(window.max_rows());
            let records: Vec<[u8; 176]> = self.info_ring.drain(..take).collect();
            self.info_consumed += records.len() as u64;
            let mut batch = InfoBatch::empty(self.domain);
            batch.records = records;
            batch.produced = self.info_produced;
            batch.consumed = self.info_consumed;
            batch.loss = self.info_produced - self.info_consumed;
            batch.complete = self.info_ring.is_empty();
            batch.produced_fresh = true;
            return batch;
        }
        if let Some(batch) = self.staged_info.pop_front() {
            return batch;
        }
        let mut batch = InfoBatch::empty(self.domain);
        if self.info_incomplete_services > 0 {
            self.info_incomplete_services -= 1;
            batch.complete = false;
        }
        batch
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        self.io_deadlines.borrow_mut().push((
            if self.stopping {
                "post-read"
            } else {
                "pre-read"
            },
            window.deadline(),
        ));
        self.note("read");
        std::thread::sleep(self.read_delay);
        let health_read_ns = self.stamps.next();
        self.read_stamps.push(health_read_ns);
        let rows = self
            .reads
            .pop_front()
            .unwrap_or_default()
            .into_iter()
            .map(|spec| {
                let endpoint = self.attached[spec.endpoint];
                WitnessRow::scripted(
                    self.domain,
                    spec.ticket,
                    1,
                    endpoint.object,
                    endpoint.id,
                    spec.tgid,
                    health_read_ns,
                )
            })
            .collect();
        let counts = self
            .refreshes
            .pop_front()
            .unwrap_or_default()
            .into_iter()
            .map(|spec| {
                let endpoint = self.attached[spec.endpoint];
                CallerCountUpdate {
                    image: ImageIdentity {
                        task_cookie: spec.ticket,
                        exec_id: spec.exec,
                    },
                    object: endpoint.object,
                    count: spec.count,
                }
            })
            .collect();
        let rows_read_ns = self.stamps.next();
        let health_unproven = (self.read_stamps.len() <= self.unproven_reads)
            .then(|| "scripted unreadable health".to_string());
        let scripted = |counts: &mut VecDeque<u64>| match counts.len() {
            0 => 0,
            1 => counts[0],
            _ => counts.pop_front().unwrap(),
        };
        let ring_loss = scripted(&mut self.ring_loss);
        let malformed = scripted(&mut self.malformed);
        WitnessBatch {
            domain: self.domain,
            phase: if self.stopping {
                CapturePhase::Retiring
            } else {
                CapturePhase::Active
            },
            rows,
            integrity: Vec::new(),
            integrity_total: 0,
            visited: 0,
            sweep_completed: !self.partial_reads.contains(&self.read_stamps.len())
                && !(self.post_stop_partial_witness && self.stopping),
            sweeps_completed: 1,
            row_bound_reached: false,
            deadline_reached: false,
            read_failures: Vec::new(),
            unrecorded_rows: 0,
            sweep_gaps: self.gappy_reads.contains(&self.read_stamps.len()),
            counts,
            refresh_sweep_completed: !self.partial_refresh_reads.contains(&self.read_stamps.len()),
            refresh_sweep_gaps: self.gappy_refresh_reads.contains(&self.read_stamps.len()),
            refresh_deadline_reached: false,
            refresh_sweeps_completed: 1,
            seen_rows: 0,
            pair_limit: 64,
            lifecycle_loss: None,
            lifecycle_proven_ns: self.drained_ns,
            health: CaptureHealth {
                discovery_counters: Some([ring_loss, 0, 0, 0, 0]),
                malformed_discovery: malformed,
                ..CaptureHealth::default()
            },
            health_regression: None,
            health_unproven,
            health_baseline_ns: 0,
            health_read_ns,
            rows_anchor_ns: rows_read_ns,
            rows_read_ns,
            counts_read_ns: rows_read_ns,
            changed_objects: Vec::new(),
            custody: self.custody(),
            custody_proven_ns: None,
            unsettled: self.stopping,
        }
    }

    fn begin_stop(&mut self) {
        self.note("begin_stop");
        self.stopping = true;
    }

    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
        self.io_deadlines
            .borrow_mut()
            .push(("retirement", deadline));
        self.note("poll");
        self.polls += 1;
        if self.retirement_error {
            return Err(anyhow!("controlled retirement poll failure"));
        }
        if self.retire_after.is_some_and(|after| self.polls >= after) {
            self.retired = true;
        }
        Ok(self.retired)
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        self.retired.then(|| {
            if self.dirty_cleanup {
                CleanupSummary {
                    attempted: self.attached.len() + 2,
                    closed: self.attached.len() + 1,
                    failures: vec!["scripted close failure".into()],
                    retained_links: 1,
                    info_teardown_unproven: false,
                    info_scrub_error: None,
                }
            } else {
                CleanupSummary {
                    attempted: self.attached.len() + 2,
                    closed: self.attached.len() + 2,
                    failures: Vec::new(),
                    retained_links: 0,
                    info_teardown_unproven: false,
                    info_scrub_error: None,
                }
            }
        })
    }

    fn detach_completed(&self) -> bool {
        self.detach_done
    }

    fn info_teardown(&self) -> InfoTeardown {
        self.teardown.clone()
    }
}

/// A real coordinator over a scripted process source (pid 7, start 500,
/// mapping one two-endpoint provider) that records every call the lane and
/// the loop make on it.
struct Scene {
    _dir: tempfile::TempDir,
    path: PathBuf,
    source: ScriptedSource,
    coordinator: InventoryCoordinator<ScriptedSource>,
    log: Log,
    /// The loop's per-tick hook notes `display` (C5.3: the dashboard).
    display_ticks: bool,
    /// Exercise the serialized optional-job hook without native proof.
    native_service_ticks: bool,
    /// A second caller (pid, start) that maps the provider from this scan
    /// (1-based) on.
    joiner: Option<(u32, u64, usize)>,
    /// The joiner's observation carries decoded provider tables (the
    /// stop-discard fixture): the dropped catalog then holds a provider
    /// newcomer.
    joiner_tables: bool,
    /// The joiner arrives maps-matched against the pinned provider
    /// instead of deep-scanned (the maps-match arm of the same seam).
    joiner_maps_matched: bool,
    /// The joiner's observation carries one decoded provider interface
    /// and no tables (the interfaces arm of the same seam).
    joiner_interfaces: bool,
    /// An old process (pid, start) present in every scan: `NotSelected`
    /// (past the cap, never admitted) in scan 1, then `Scanned` with
    /// decoded provider tables from scan 2 on. The discarded scan then
    /// holds a never-admitted provider member that is old, not new.
    straggler: Option<(u32, u64)>,
    /// Forces the straggler's member status in every scan instead of
    /// the default above. A forced unscanned status carries no decoded
    /// tables: the discarded scan then holds an unscanned
    /// never-admitted member for the dropped-coverage mark.
    straggler_status: Option<crate::inspect_system::MemberStatus>,
    /// A process (pid, start) present while `scans < until`, then gone
    /// from every later catalog (the stop-diff leaver fixture): always
    /// `NotSelected`, never admitted. A leaver the first pass saw but
    /// the latest missed still reports in the stop diff.
    leaver: Option<(u32, u64, usize)>,
    scans: usize,
    /// Host stops the run loop requested (the abandonment twin's
    /// exactly-once latch pin).
    stops: usize,
    /// The first collection waits for this many discovery services (C5.7
    /// threading boundary): it cannot finish unless the loop services the
    /// ring while it runs.
    collect_gate: Option<(mpsc::Receiver<()>, usize)>,
    /// Every staged lifecycle quantum's start stamp, in staging order.
    staged_lifecycle: Vec<u64>,
    /// Every staged witness batch's refreshed-count size, in staging order.
    staged_counts: Vec<usize>,
    /// Every staged INFO batch's terminal mark, in staging order.
    staged_info_terminal: Vec<bool>,
    /// Every staged INFO batch's retired mark, in staging order.
    staged_info_retired: Vec<bool>,
    /// Every staged INFO batch's record count, in staging order.
    staged_info_records: Vec<usize>,
    /// Every staged INFO batch's evidence delta, in staging order.
    staged_info_evidence: Vec<[u64; 5]>,
    /// Acquisition domains the loop forwarded to commit polls, in order.
    poll_acquisitions: Vec<Option<NativeDomainId>>,
    /// Acquisition domains the loop forwarded to ticks, in order.
    tick_acquisitions: Vec<Option<NativeDomainId>>,
}

impl Scene {
    fn new(log: &Log) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = fx::provider(&dir, "a.so", "provider-a");
        let source = ScriptedSource::default();
        source.spawn(PID, START);
        let coordinator = InventoryCoordinator::new(
            crate::attach::Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            source.clone(),
            RegistryLimits::default_limits(),
        )
        .unwrap();
        Self {
            _dir: dir,
            path,
            source,
            coordinator,
            log: Rc::clone(log),
            display_ticks: false,
            native_service_ticks: false,
            joiner: None,
            joiner_tables: false,
            joiner_maps_matched: false,
            joiner_interfaces: false,
            straggler: None,
            straggler_status: None,
            leaver: None,
            scans: 0,
            stops: 0,
            collect_gate: None,
            staged_lifecycle: Vec::new(),
            staged_counts: Vec::new(),
            staged_info_terminal: Vec::new(),
            staged_info_retired: Vec::new(),
            staged_info_records: Vec::new(),
            staged_info_evidence: Vec::new(),
            poll_acquisitions: Vec::new(),
            tick_acquisitions: Vec::new(),
        }
    }

    fn note(&self, entry: impl Into<String>) {
        self.log.borrow_mut().push(entry.into());
    }

    /// One decoded provider function table for the stop-discard joiner.
    /// An all-NULL table is still provider evidence (OD35), so the
    /// fixture carries its names in `null_entries` rather than entries.
    fn provider_table_for_test() -> crate::discovery::scan::ScannedTable {
        crate::discovery::scan::ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: Vec::new(),
            null_entries: vec!["C_GetFunctionList"],
            unpinned: Vec::new(),
            address: 0x1000,
            file_offset: Some(0x200),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }
    }

    /// One decoded provider interface for the stop-discard joiner. The
    /// predicate only checks evidence presence (non-empty), not table
    /// linkage; production pairs interfaces with decoded tables today,
    /// so the interfaces-only shape is synthetic by design.
    fn provider_interface_for_test() -> crate::discovery::scan::ScannedInterface {
        crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "other",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: None,
        }
    }

    /// The pass's catalog: pid 7 maps the provider, plus the Inventory
    /// lowering the attach set absorbs.
    fn catalog(&self) -> crate::inspect_system::Catalog {
        let pins = fx::pass_pins(&[(&self.path, "sha-a")]);
        let module = fx::module(&pins, &self.path, &fx::offsets(2));
        let policy =
            crate::plan::AdmissionPolicy::Inventory(self.coordinator.attach_set().budget());
        let plan = fx::lower_named(std::slice::from_ref(&module), &pins, policy);
        let path = self.path.to_str().unwrap().to_string();
        let mut members = vec![(PID, START)];
        if let Some((pid, start, from)) = self.joiner
            && self.scans >= from
        {
            members.push((pid, start));
        }
        if let Some((pid, start)) = self.straggler {
            members.push((pid, start));
        }
        if let Some((pid, start, until)) = self.leaver
            && self.scans < until
        {
            members.push((pid, start));
        }
        let (key, sha256) = {
            let summary = pins.pinned().find(|summary| summary.path == path).unwrap();
            (summary.key, summary.sha256.to_string())
        };
        let object = crate::inspect_system::CatalogObject {
            path: path.clone(),
            key,
            sha256: Some(sha256),
            build_id: None,
            identity_source: Some("mountinfo"),
            note: None,
            pre_copy_up: false,
            mappings: Vec::new(),
            observations: members
                .iter()
                .map(|(pid, _)| {
                    let is_joiner = self.joiner.is_some_and(|joiner| joiner.0 == *pid);
                    let is_straggler = self.straggler.is_some_and(|straggler| straggler.0 == *pid);
                    let straggler_scanned =
                        is_straggler && self.scans >= 2 && self.straggler_status.is_none();
                    crate::inspect_system::Observation {
                        pid: *pid,
                        path: path.clone(),
                        exports: Vec::new(),
                        tables: if (is_joiner && self.joiner_tables) || straggler_scanned {
                            vec![Self::provider_table_for_test()]
                        } else {
                            Vec::new()
                        },
                        interfaces: if is_joiner && self.joiner_interfaces {
                            vec![Self::provider_interface_for_test()]
                        } else {
                            Vec::new()
                        },
                        double_loaded: false,
                        evidence: if is_joiner && self.joiner_maps_matched {
                            crate::inspect_system::ObservationEvidence::MapsMatch
                        } else {
                            crate::inspect_system::ObservationEvidence::DeepScan
                        },
                    }
                })
                .collect(),
            admission: crate::inspect_system::AdmissionRecord::Admitted {
                class: "exact",
                endpoints: 2,
            },
        };
        crate::inspect_system::Catalog {
            scan_status: "complete",
            lowering: Some(crate::inspect_system::CatalogLowering {
                plan,
                pins,
                modules: Vec::new(),
            }),
            enumerated: 1,
            selected: 1,
            scanned: 1,
            maps_matched: 0,
            unexamined: 0,
            unexamined_objects: 0,
            snapshots_unavailable: 0,
            attribution_losses: std::collections::BTreeMap::new(),
            cap: 1,
            scan_ms: 0,
            wall_ms: None,
            processes: members
                .iter()
                .map(|(pid, start)| {
                    let is_joiner = self.joiner.is_some_and(|joiner| joiner.0 == *pid);
                    let is_straggler = self.straggler.is_some_and(|straggler| straggler.0 == *pid);
                    let is_leaver = self.leaver.is_some_and(|leaver| leaver.0 == *pid);
                    crate::inspect_system::ProcessRecord {
                        application: crate::inspect_identity::InspectApplicationResult::Unknown(
                            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                        ),
                        complete_scan: None,
                        hints_examined: true,
                        pid: *pid,
                        status: if is_joiner && self.joiner_maps_matched {
                            crate::inspect_system::MemberStatus::MapsMatched
                        } else if is_straggler && let Some(forced) = self.straggler_status.as_ref()
                        {
                            forced.clone()
                        } else if (is_straggler && self.scans < 2) || is_leaver {
                            crate::inspect_system::MemberStatus::NotSelected { loss: None }
                        } else {
                            crate::inspect_system::MemberStatus::Scanned
                        },
                        work_disposition:
                            crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                        own_work: 0,
                        objects: vec![0],
                        generation: Some(crate::inspect_system::MemberGeneration {
                            start_time: Some(*start),
                            exe: Some(ExeIdentity {
                                dev: 1,
                                ino: 100,
                                mtime_secs: 10,
                                mtime_nanos: 0,
                                path: Some("/bin/driver".into()),
                            }),
                        }),
                    }
                })
                .collect(),
            objects: vec![object],
            relationships: Vec::new(),
            admission: crate::inspect_system::AdmissionSummary {
                uncorroborated_candidates: 0,
                module_ambiguous: 0,
                admitted: 1,
                partial: 0,
                refused: 0,
                unresolved: 0,
            },
            admission_scope: crate::plan::AdmissionScope::Shared,
            skipped: Vec::new(),
            notes: Vec::new(),
            explanation: None,
            excluded: Vec::new(),
            exclude_inputs: Vec::new(),
            stage_timings: crate::timing::StageTimings::new(),
            sweep_digests: std::collections::BTreeMap::new(),
        }
    }

    fn caller(&self, pid: u32) -> CallerId {
        self.coordinator
            .adapter()
            .records()
            .find(|record| record.pid == pid)
            .map(|record| record.id)
            .expect("the pid was admitted")
    }

    fn coverage(&self) -> UseCoverage {
        self.coverage_of(PID)
    }

    fn coverage_of(&self, pid: u32) -> UseCoverage {
        let caller = self.caller(pid);
        let registry = self.coordinator.registry();
        let edge = registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("pid 7 has its edge");
        registry.coverage(edge)
    }

    fn gap_subjects(&self) -> Vec<String> {
        self.coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect()
    }
}

impl LaneHost<Pin> for Scene {
    fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
        self.note("begin_capture_coverage");
        self.coordinator.begin_capture_coverage(scope);
    }

    fn abandon_capture_coverage(&mut self) {
        self.note("abandon_capture_coverage");
        self.coordinator.abandon_capture_coverage();
    }

    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        self.note(if matches!(kind, ReceiptKind::Activation) {
            "note_extend_receipt(activating)"
        } else {
            "note_extend_receipt"
        });
        self.coordinator.note_extend_receipt(receipt, kind);
    }

    fn note_capture_custody(&mut self, custody: &ScopeCustody) {
        self.note("note_capture_custody");
        self.coordinator.note_capture_custody(custody);
    }

    fn take_target_delta(&mut self) -> TargetDelta {
        self.note("take_target_delta");
        self.coordinator.take_target_delta()
    }

    fn has_pending_targets(&self) -> bool {
        self.coordinator.has_pending_targets()
    }

    fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        self.coordinator.note_stop_backlog(backlog);
    }

    fn drain_stop_backlog(&mut self) -> bool {
        self.coordinator.drain_stop_backlog()
    }

    fn capture_targets(&self) -> &dyn CaptureTargets {
        self.coordinator.attach_set()
    }

    fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        self.note(match &batch {
            NativeBatch::Witness(_) => "stage:witness",
            NativeBatch::Lifecycle(_) => "stage:lifecycle",
            NativeBatch::Finish { .. } => "stage:finish",
            NativeBatch::Semantic(_) => "stage:semantic",
            NativeBatch::Info(_) => "stage:info",
        });
        if let NativeBatch::Lifecycle(lifecycle) = &batch {
            self.staged_lifecycle.push(lifecycle.started_ns);
        }
        if let NativeBatch::Witness(witness) = &batch {
            self.staged_counts.push(witness.counts.len());
        }
        if let NativeBatch::Info(info) = &batch {
            self.staged_info_terminal.push(info.terminal);
            self.staged_info_retired.push(info.retired);
            self.staged_info_records.push(info.records.len());
            self.staged_info_evidence.push(info.evidence_delta);
        }
        self.coordinator.stage_native(batch, identity, now_ns)
    }

    fn end_capture_coverage(&mut self, at_ns: u64) {
        self.note("end_capture_coverage");
        self.coordinator.end_capture_coverage(at_ns);
    }

    fn note_native_lane(&mut self) {
        self.note("note_native_lane");
        LaneHost::<Pin>::note_native_lane(&mut self.coordinator);
    }

    fn note_scope_gap(&mut self, subject: String, reason: String) {
        self.note(format!("gap:{subject}"));
        self.coordinator.note_scope_gap(subject, reason);
    }

    fn note_refresh_loss(&mut self, reason: String) {
        self.note(format!("refresh-loss:{reason}"));
        self.coordinator.note_refresh_loss(reason);
    }

    fn stop_coordinator(&mut self) {
        // Counted, never noted: exact log-sequence assertions elsewhere
        // must not see a new entry.
        self.stops += 1;
    }
}

impl PassDriver<Pin> for Scene {
    type Host = Self;

    fn host(&mut self) -> &mut Self {
        self
    }

    fn collector(&mut self) -> CollectJob {
        self.note("collect");
        self.scans += 1;
        let catalog = self.catalog();
        let gate = self.collect_gate.take();
        CollectJob::Legacy {
            job: Box::new(move || {
                if let Some((serviced, wanted)) = gate {
                    for _ in 0..wanted {
                        serviced.recv_timeout(GATE_TIMEOUT).map_err(|_| {
                            anyhow!("the ring was not serviced during the collection")
                        })?;
                    }
                }
                Ok(catalog)
            }),
            progress: crate::scope::inventory_cgroup::CollectionProgress::new(),
        }
    }

    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> Result<PassReport> {
        self.note("scan");
        Ok(self.coordinator.apply_catalog(
            collected.legacy()?,
            &mut UnavailableImageGuard,
            identity,
            u64::MAX,
            now_ns,
        ))
    }

    fn commit(&mut self, engine_changed: bool) -> Result<()> {
        self.note("commit");
        self.coordinator.commit_batch(engine_changed).map(|_| ())
    }

    fn poll_commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        self.poll_acquisitions
            .push(acquisition.map(|handle| handle.acquisition_domain()));
        self.commit(engine_changed)?;
        Ok(PassCommitProgress::Published)
    }

    fn on_tick_with_acquisition(&mut self, acquisition: Option<&mut dyn ImageAcquisition>) {
        self.tick_acquisitions
            .push(acquisition.map(|handle| handle.acquisition_domain()));
        self.on_tick();
    }

    fn on_tick(&mut self) {
        if self.display_ticks {
            self.note("display");
        }
    }

    fn on_native_service(&mut self, capture: Option<&mut dyn CaptureLane<Pin>>) {
        if self.native_service_ticks {
            self.note(if capture.is_some() {
                "native-service"
            } else {
                "native-unavailable"
            });
        }
    }
}

fn windows() -> LaneWindows {
    LaneWindows {
        retirement_base: Duration::from_millis(200),
        retirement_per_link: Duration::from_millis(50),
        ..LaneWindows::PROVISIONAL
    }
}

/// Runs `passes` passes (no pause between them), then the stop.
fn run(
    scene: &mut Scene,
    lane: ScriptedLane,
    passes: usize,
) -> (Stopped<ScriptedLane>, Vec<CallerEvent>) {
    run_ticking(scene, lane, passes, NO_COLLECTION_TICK)
}

/// `run` with a collection tick.
fn run_ticking(
    scene: &mut Scene,
    lane: ScriptedLane,
    passes: usize,
    collection_tick: Duration,
) -> (Stopped<ScriptedLane>, Vec<CallerEvent>) {
    let log = Rc::clone(&scene.log);
    let started = NativeLane::start(lane, scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Completed passes stop after publication (F9): counting scans
    // would fire during the Nth apply, before its native half, and the
    // restored post-apply split would skip its extension.
    let publishes = move || {
        log.borrow()
            .iter()
            .filter(|entry| *entry == "publish:pass")
            .count()
    };
    let stop = move || publishes() >= passes;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick,
    };
    let mut published = Vec::new();
    let stopped = run_classic(
        scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { report, .. } => {
                    scene.note("publish:pass");
                    published.extend(report.events.iter().cloned());
                }
                Publish::Retiring {
                    attached, budget, ..
                } => {
                    scene.note(format!(
                        "publish:retiring {attached} {}",
                        budget.as_millis()
                    ));
                }
                Publish::Stop { events, .. } => {
                    scene.note("publish:stop");
                    published.extend(events.iter().cloned());
                }
            }
            Ok(())
        },
    )
    .unwrap()
    .expect("a native run stops its lane");
    (stopped, published)
}

fn entries(log: &Log) -> Vec<String> {
    log.borrow().clone()
}

const STARTUP: [&str; 4] = [
    "begin_capture_coverage",
    "extend[]",
    "note_extend_receipt(activating)",
    "note_native_lane",
];

fn pass(extend: &str) -> Vec<String> {
    [
        "collect",
        "scan",
        "take_target_delta",
        extend,
        "note_extend_receipt",
        "service",
        "stage:lifecycle",
        "read",
        "stage:witness",
        // Keymeta Task 7 (spec §17.4): one INFO quantum per pass,
        // staged after the witnesses its join resolves against.
        "stage:info",
        "commit",
        "publish:pass",
    ]
    .map(String::from)
    .to_vec()
}

const STOP: [&str; 16] = [
    // Two endpoints: the 200 ms base and 50 ms for each.
    "publish:retiring 2 300",
    // A complete lifecycle drain right before the terminal read.
    "service",
    "stage:lifecycle",
    "read",
    "stage:witness",
    "end_capture_coverage",
    "begin_stop",
    "poll",
    "service",
    "stage:lifecycle",
    "read",
    "stage:witness",
    // Keymeta Task 7 (spec §17.4): the terminal INFO drain over the
    // quiescent ring, certifying the cross-check.
    "stage:info",
    "stage:finish",
    "commit",
    "publish:stop",
];

/// Invariants 1, 2 and 4 as one exact call sequence: activation before the
/// I3: the activation extend carries the host's pending delta (pre-arm
/// proved offsets absorbed before passes), not an empty delta. A host with
/// two pending pre-arm endpoints sees them in the activating extend, so the
/// module is watched before it is mapped; an empty host still activates
/// empty (the contract order below is unchanged).
#[test]
fn activation_extend_carries_pending_prearm_delta() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    // Real pre-arm pinning: two proved standard-name exports.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("prearm-act.c");
    std::fs::write(
        &src,
        "unsigned long C_Initialize(void *p){(void)p;return 0;}\n\
         unsigned long C_GetFunctionList(void *l){(void)l;return 0;}\n",
    )
    .unwrap();
    let so = dir.path().join("prearm-act.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let pinning = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &[so],
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    scene.coordinator.set_prearm_pinning(pinning);
    scene.coordinator.absorb_prearm_plan(1_000);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(started.attached, 2, "activation attaches the pre-arm delta");
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[0,1]"),
        "the activating extend carries the pending pre-arm endpoints, not empty: {log_entries:?}"
    );
}

/// A provider .so with the given standard-name exports, for pre-arm
/// pinning with an exact endpoint count.
fn prearm_provider_with_exports(dir: &tempfile::TempDir, name: &str, exports: &[&str]) -> PathBuf {
    let src = dir.path().join(format!("{name}.c"));
    let mut body = String::new();
    for export in exports {
        body.push_str(&format!(
            "unsigned long {export}(void *p){{(void)p;return 0;}}\n"
        ));
    }
    std::fs::write(&src, body).unwrap();
    let so = dir.path().join(format!("{name}.so"));
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    so
}

/// A scene with pre-armed endpoints pending plus a started lane whose
/// activation window attaches exactly one of them: the activation
/// defers the rest, before pass one runs. The tempdir outlives the
/// lane through the returned handle.
fn prearmed_start_with_single_entry_window(
    log: &Log,
    exports: &[&str],
) -> (Scene, NativeLane<ScriptedLane>, tempfile::TempDir) {
    let mut scene = Scene::new(log);
    let dir = tempfile::tempdir().unwrap();
    let so = prearm_provider_with_exports(&dir, "prearm-span", exports);
    let pinning = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &[so],
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    scene.coordinator.set_prearm_pinning(pinning);
    scene.coordinator.absorb_prearm_plan(1_000);
    let mut lane_windows = windows();
    lane_windows.extend_entries = 1;
    let lane = NativeLane::start(ScriptedLane::new(log), &mut scene, lane_windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    (scene, lane, dir)
}

/// Activation deferrals are not scan passes: a zero-pass startup stop
/// whose activation deferred summarizes without a pass span — never
/// `deferred over 1 pass` for zero passes. The activation receipt still
/// stages its per-receipt row.
#[test]
fn zero_pass_activation_deferral_summarizes_without_a_pass_span() {
    use crate::discovery::engine::inventory_coordinator::{
        DEFERRED_ATTACH_SUBJECT, is_deferral_receipt_reason,
    };
    let log = Log::default();
    let (mut scene, started, _dir) =
        prearmed_start_with_single_entry_window(&log, &["C_Initialize", "C_GetFunctionList"]);
    assert_eq!(started.attached, 1, "activation attaches one of two");
    assert_eq!(
        started.backlog.endpoints.len(),
        1,
        "activation defers one of two"
    );
    assert_eq!(started.passes, 0, "no scan pass ran");
    started.stop_cancelled_unscoped_startup(&mut scene);
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let rows = gaps
        .iter()
        .filter(|gap| {
            gap.subject == DEFERRED_ATTACH_SUBJECT && is_deferral_receipt_reason(&gap.reason)
        })
        .count();
    assert_eq!(rows, 1, "the activation receipt stages its row: {gaps:?}");
    let summary = gaps.iter().find(|gap| {
        gap.subject == DEFERRED_ATTACH_SUBJECT
            && gap.reason.contains("1 endpoint(s)")
            && gap.reason.contains("still deferred at stop")
    });
    assert!(
        summary.is_some(),
        "the stop summarizes the activation deferral: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach unfinished at stop: 1 endpoint(s) deferred at stop (1 still deferred at stop); \
         counted uses are lower bounds",
        "zero passes never render as a pass span"
    );
}

/// Only scan passes count toward the pass span: activation deferrals
/// join the distinct total, but the span counts the one pass receipt
/// that deferred, with the per-pass peak beside it.
#[test]
fn post_activation_pass_counts_only_scan_passes() {
    let log = Log::default();
    let (mut scene, mut lane, _dir) = prearmed_start_with_single_entry_window(
        &log,
        &["C_Initialize", "C_GetFunctionList", "C_GetInfo"],
    );
    assert_eq!(lane.backlog.endpoints.len(), 2);
    lane.after_pass(&mut scene);
    lane.stop(&mut scene);
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let summary = gaps.iter().find(|gap| {
        gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
            && gap.reason.contains("2 endpoint(s)")
            && gap.reason.contains("still deferred at stop")
    });
    assert!(
        summary.is_some(),
        "the stop summarizes activation plus pass deferrals: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach unfinished at stop: 2 endpoint(s) deferred over 1 pass (peak 1 in one pass; 1 \
         attached by stop; 1 still deferred at stop); counted uses are lower bounds",
        "the activation receipt is not a pass"
    );
}

/// Activation deferrals all attached by later passes finish late
/// without a pass span: no pass receipt ever deferred them.
#[test]
fn activation_deferrals_attached_by_passes_finish_late_without_a_pass_span() {
    use crate::discovery::engine::inventory_coordinator::{
        DEFERRED_ATTACH_SUBJECT, is_deferral_folded_reason,
    };
    let log = Log::default();
    let (mut scene, mut lane, _dir) =
        prearmed_start_with_single_entry_window(&log, &["C_Initialize", "C_GetFunctionList"]);
    lane.after_pass(&mut scene);
    lane.stop(&mut scene);
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry().gaps();
    let summary = gaps.iter().find(|gap| {
        gap.subject == DEFERRED_ATTACH_SUBJECT && is_deferral_folded_reason(&gap.reason)
    });
    assert!(
        summary.is_some(),
        "the stop summarizes the late-attached activation deferral: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach finished late: 1 endpoint(s) deferred at stop (all attached by stop); counted \
         uses are lower bounds",
        "a pass span needs a pass receipt behind it"
    );
}

/// A host that reverses every extend window: the lane must send the
/// host's drain order, not the merged delta order.
struct ReverseOrderHost {
    set: InventoryAttachSet,
    delta: TargetDelta,
    start_pending: bool,
}

impl LaneHost<Pin> for ReverseOrderHost {
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_extend_receipt(&mut self, _receipt: &ExtendReceipt, _kind: ReceiptKind) {}
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn has_pending_targets(&self) -> bool {
        self.start_pending
    }
    fn take_target_delta(&mut self) -> TargetDelta {
        std::mem::take(&mut self.delta)
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.set
    }
    fn stage_native(
        &mut self,
        _batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<Pin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        NativeReceipt::default()
    }
    fn end_capture_coverage(&mut self, _at_ns: u64) {}
    fn note_native_lane(&mut self) {}
    fn note_scope_gap(&mut self, _subject: String, _reason: String) {}
    fn note_refresh_loss(&mut self, _reason: String) {}
    fn order_drain_targets(&self, endpoints: &mut [AttachEndpoint], _backend: AttachBackend) {
        endpoints.reverse();
    }
}

#[test]
fn extend_sends_the_host_drain_order() {
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut set = InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap());
    let policy = AdmissionPolicy::Inventory(set.budget());
    let modules = [fx::module(&pins, &a, &[0x1000, 0x1010, 0x1020, 0x1030])];
    let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 4);
    let log = Log::default();
    let mut host = ReverseOrderHost {
        set,
        delta: absorbed.delta,
        start_pending: false,
    };
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[3,2,1,0]"),
        "the pass extend carries the host-ordered endpoints: {log_entries:?}"
    );
}

/// The activation extend carries the host's drain order over its pending
/// pre-arm delta, not endpoint-ID order: a big pre-arm must not delay
/// smallest-module-first by a window.
#[test]
fn activation_extend_uses_the_host_drain_order() {
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut set = InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap());
    let policy = AdmissionPolicy::Inventory(set.budget());
    let modules = [fx::module(&pins, &a, &[0x1000, 0x1010, 0x1020, 0x1030])];
    let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 4);
    let log = Log::default();
    let mut host = ReverseOrderHost {
        set,
        delta: absorbed.delta,
        start_pending: true,
    };
    NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[3,2,1,0]"),
        "the activating extend carries the host-ordered pending delta: {log_entries:?}"
    );
}

/// A workload born mid-run sorts into the merged window: the pass extend
/// orders the deferred backlog plus the fresh delta together, not the
/// fresh arrivals behind the whole old backlog.
#[test]
fn mid_run_arrivals_merge_with_the_deferred_backlog_in_host_order() {
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let mut set = InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap());
    let policy = AdmissionPolicy::Inventory(set.budget());
    let modules = [fx::module(&pins, &a, &[0x1000, 0x1010, 0x1020, 0x1030])];
    let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
    assert_eq!(absorbed.delta.endpoints.len(), 4);
    let mut first = absorbed.delta.endpoints;
    let fresh = first.split_off(2);
    let log = Log::default();
    let mut host = ReverseOrderHost {
        set,
        delta: TargetDelta {
            endpoints: first,
            objects: Vec::new(),
            info_revoked: Vec::new(),
        },
        start_pending: false,
    };
    let mut scripted = ScriptedLane::new(&log);
    scripted.defer_next = 1;
    let mut lane = NativeLane::start(scripted, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert!(
        entries(&log).iter().any(|entry| entry == "extend[1,0]"),
        "the first pass orders its window and defers one endpoint: {:?}",
        entries(&log)
    );
    host.delta = TargetDelta {
        endpoints: fresh,
        objects: Vec::new(),
        info_revoked: Vec::new(),
    };
    lane.after_pass(&mut host);
    let log_entries = entries(&log);
    assert!(
        log_entries.iter().any(|entry| entry == "extend[3,2,0]"),
        "the second pass orders the deferred backlog and fresh arrivals together: {log_entries:?}"
    );
}

/// A host that serves one delta and records every extend receipt as
/// (attached, deferred), so the twins below observe the pass quantum the
/// lane actually sends. Drain order is ID order: these tests isolate the
/// quantum, not the ordering.
struct ReceiptHost {
    _dir: Option<tempfile::TempDir>,
    set: InventoryAttachSet,
    delta: TargetDelta,
    receipts: Vec<(usize, usize)>,
    /// Every receipt's worst single-attach wall time, in receipt order.
    receipt_max: Vec<u64>,
    /// Every receipt's attach-side INFO counts, in receipt order:
    /// (`info_return_deferred`, `info_return_refused_hazard`,
    /// `info_revoked`, `info_revoke_failed`).
    receipt_info: Vec<(u64, u64, u64, u64)>,
    /// Every terminal stop-backlog note, in order.
    stop_backlogs: Vec<TargetDelta>,
    /// Stop-backlog drain calls served, in order.
    drain_calls: usize,
    /// Scripted drain answers remaining: the drain reports more work
    /// this many times, then reports empty (the cooperative resume
    /// twin scripts this).
    drain_true_remaining: usize,
    /// Terminal call order (`note_stop_backlog`, `drain_stop_backlog`
    /// per call, `end_capture_coverage`).
    order: Vec<&'static str>,
    gaps: Vec<(String, String)>,
}

impl ReceiptHost {
    fn with_delta(delta: TargetDelta) -> Self {
        Self {
            _dir: None,
            set: InventoryAttachSet::new(InventoryBudget::new(32768, 32768 * 8).unwrap()),
            delta,
            receipts: Vec::new(),
            receipt_max: Vec::new(),
            receipt_info: Vec::new(),
            stop_backlogs: Vec::new(),
            drain_calls: 0,
            drain_true_remaining: 0,
            order: Vec::new(),
            gaps: Vec::new(),
        }
    }

    /// One provider with `count` endpoints absorbed through the real attach
    /// set, so the set retains a pin per object: the lane's collection-tick
    /// cache clones them, and the targets-checking lane fails closed when a
    /// lookup misses. The fabricated delta (empty set) cannot serve that
    /// path — every cached lookup would miss.
    fn with_absorbed_provider(count: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = fx::provider(&dir, "tick.so", "tick-provider");
        let pins = fx::pass_pins(&[(&path, "sha-tick")]);
        let limit = count + 128;
        let mut set = InventoryAttachSet::new(InventoryBudget::new(limit, limit * 8).unwrap());
        let policy = AdmissionPolicy::Inventory(set.budget());
        let modules = [fx::module(&pins, &path, &fx::offsets(count))];
        let absorbed = set.absorb(&fx::lower_named(&modules, &pins, policy), &pins);
        assert_eq!(
            absorbed.delta.endpoints.len(),
            count as usize,
            "the attach set admits the whole {count}-endpoint provider"
        );
        Self {
            _dir: Some(dir),
            set,
            delta: absorbed.delta,
            receipts: Vec::new(),
            receipt_max: Vec::new(),
            receipt_info: Vec::new(),
            stop_backlogs: Vec::new(),
            drain_calls: 0,
            drain_true_remaining: 0,
            order: Vec::new(),
            gaps: Vec::new(),
        }
    }
}

impl LaneHost<Pin> for ReceiptHost {
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        self.stop_backlogs.push(backlog);
        self.order.push("note_stop_backlog");
    }
    fn drain_stop_backlog(&mut self) -> bool {
        self.drain_calls += 1;
        self.order.push("drain_stop_backlog");
        if self.drain_true_remaining > 0 {
            self.drain_true_remaining -= 1;
            true
        } else {
            false
        }
    }
    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, _kind: ReceiptKind) {
        self.receipts
            .push((receipt.attached.len(), receipt.deferred.endpoints.len()));
        self.receipt_max.push(receipt.attach_ns_max);
        self.receipt_info.push((
            receipt.info_return_deferred,
            receipt.info_return_refused_hazard,
            receipt.info_revoked,
            receipt.info_revoke_failed,
        ));
    }
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn take_target_delta(&mut self) -> TargetDelta {
        std::mem::take(&mut self.delta)
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.set
    }
    fn stage_native(
        &mut self,
        _batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<Pin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        NativeReceipt::default()
    }
    fn end_capture_coverage(&mut self, _at_ns: u64) {
        self.order.push("end_capture_coverage");
    }
    fn note_native_lane(&mut self) {}
    fn note_scope_gap(&mut self, subject: String, reason: String) {
        self.gaps.push((subject, reason));
    }
    fn note_refresh_loss(&mut self, _reason: String) {}
}

/// `count` fabricated endpoints of one scripted object, in ID order: the
/// scripted lane attaches blindly, so no catalog lowering is needed to
/// observe the pass quantum.
fn fabricated_delta(count: u32) -> TargetDelta {
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    TargetDelta {
        endpoints: (0..count)
            .map(|id| AttachEndpoint {
                id: EndpointId(id),
                object: AttachObjectId::scripted(0),
                file_offset: 0x1000 + u64::from(id) * 16,
                abi: p11scope_manifest::elf::ElfAbi::Lp64,
                info_kind: None,
            })
            .collect(),
        objects: Vec::new(),
        info_revoked: Vec::new(),
    }
}

/// `per_object` endpoints each of two scripted objects, in ID order: the
/// first object's endpoints drain first, so a partial tick drain leaves
/// one object fully drained while the other still queues.
fn two_object_delta(per_object: u32) -> TargetDelta {
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    TargetDelta {
        endpoints: (0..2 * per_object)
            .map(|id| AttachEndpoint {
                id: EndpointId(id),
                object: AttachObjectId::scripted(id / per_object),
                file_offset: 0x1000 + u64::from(id) * 16,
                abi: p11scope_manifest::elf::ElfAbi::Lp64,
                info_kind: None,
            })
            .collect(),
        objects: vec![AttachObjectId::scripted(0), AttachObjectId::scripted(1)],
        info_revoked: vec![],
    }
}

fn multi_lane(log: &Log) -> ScriptedLane {
    let mut lane = ScriptedLane::new(log);
    lane.backend = LaneBackend {
        selection: BackendSelection::Multi,
        backend: AttachBackend::Multi,
        fallback: None,
        scope_filter: ScopeFilter::None,
    };
    lane
}

/// A targets-checking lane on `backend`: every extend fails closed when its
/// targets resolve no pin, so the collection-tick cache path is pinned, not
/// just the pass path over host targets.
fn checking_lane(log: &Log, backend: AttachBackend) -> ScriptedLane {
    let mut lane = ScriptedLane::new(log);
    lane.backend = LaneBackend {
        selection: match backend {
            AttachBackend::Multi => BackendSelection::Multi,
            AttachBackend::Singles => BackendSelection::Singles,
        },
        backend,
        fallback: None,
        scope_filter: ScopeFilter::None,
    };
    lane.check_targets = true;
    lane
}

/// How many extends the scripted lane ran: activation, passes, and ticks.
/// Ticks that skip (empty backlog, latched refusal) run no extend, so this
/// count pins exactly how many tick extends drained the backlog.
fn extend_calls(log: &Log) -> usize {
    entries(log)
        .iter()
        .filter(|entry| entry.starts_with("extend["))
        .count()
}

/// p11-kit's shape on the busy desktop: 6734 endpoints of the most-mapped
/// provider. One Multi pass must carry the whole provider, not 512 of it:
/// coverage stays unknown until every endpoint is attached.
#[test]
fn multi_lane_attaches_a_whole_provider_in_one_pass() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(6734));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts.len(),
        2,
        "activation plus one pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipts[1],
        (6734, 0),
        "one Multi pass attaches the whole 6734-endpoint provider"
    );
}

/// Old kernels keep the exact provisional Singles quantum: 512 attach
/// attempts per pass, the rest deferred in order.
#[test]
fn singles_lane_keeps_the_512_entry_pass_quantum() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(6734));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts.len(),
        2,
        "activation plus one pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipts[1],
        (512, 6222),
        "one Singles pass still attempts 512 and defers the rest"
    );
}

/// Owner run 2026-11-13: 20167 demand, 2 passes, 8192 per pass, 3783
/// deferred at stop (pass0 11975 = 20167-8192; stop 3783 = 20167-2*8192).
/// The fix raises the Multi per-pass bound to the 32768 endpoint ceiling
/// (wall binds, measured ~1.8 s for 20167) and drains any remainder on
/// ticks. This test uses 40000 demand (past the raised bound) so one pass
/// still defers (32768 attached, 7232 deferred, entry-bound with wall
/// remaining — scripted time never advances, so the deadline never binds)
/// and ticks must drain the rest. The drain is observed BEFORE the second
/// pass — an empty backlog plus 8 tick extends — so a neutered tick path
/// fails here even though the second pass could drain the rest alone. The
/// targets-checking lane fails closed on a missing pin, so the
/// collection-tick cache path is pinned too.
#[test]
fn multi_lane_tick_cadence_drains_backlog_within_wall_budget() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    assert_eq!(
        windows().multi_extend_budget,
        Duration::from_secs(4),
        "the wall budget binds, not the test clock"
    );
    assert_eq!(
        windows().multi_extend_entries,
        32768,
        "the raised per-pass bound is the endpoint ceiling"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (32768, 7232),
        "one Multi pass attaches 32768 and defers the rest (entry-bound, wall remains)"
    );
    for _ in 0..200 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert!(
        lane.backlog.endpoints.is_empty(),
        "ticks drain the 7232-endpoint backlog with no second pass: {} left",
        lane.backlog.endpoints.len(),
    );
    assert_eq!(
        extend_calls(&log),
        10,
        "activation plus one pass plus 8 tick extends of 1024 drain 7232 \
         (7 full plus one partial); the rest of the 200 tick pairs skip"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (7232, 0), (0, 0)],
        "the buffered tick progress forwards as its own receipt ahead of the \
         pass receipt; a neutered tick path forwards nothing and the second \
         pass receipt reads (7232, 0) instead: {:?}",
        host.receipts,
    );
    let total_attached: usize = host.receipts.iter().map(|(attached, _)| *attached).sum();
    assert_eq!(
        total_attached, 40000,
        "all demand attaches across passes plus ticks: {:?}",
        host.receipts
    );
}

/// The owner demand (20167) now attaches in one pass under the raised
/// 32768 bound (wall binds, ~1.8 s measured); ticks are unneeded but
/// harmless.
#[test]
fn multi_lane_raised_bound_carries_owner_demand_in_one_pass() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(20167));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (20167, 0),
        "one Multi pass carries the full 20167-endpoint owner demand"
    );
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    lane.after_pass(&mut host);
    assert_eq!(host.receipts.last().copied().unwrap(), (0, 0));
}

/// The owner run's exact shape (2026-11-13): 20167 demand over two passes.
/// On the old 8192 bound the receipts read [(0,0),(8192,11975),(8192,3783)]
/// — 11975 deferred after pass 0, 3783 still deferred at stop. Under the
/// raised bound one pass carries the whole demand and the second pass is
/// empty; no ticks are needed.
#[test]
fn multi_lane_owner_two_pass_shape_ends_zero_deferred() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(20167));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (20167, 0), (0, 0)],
        "two passes over the 20167-endpoint owner demand end with zero \
         deferred: {:?}",
        host.receipts,
    );
}

/// Healthy twin: demand within one pass stays attached; ticks with an
/// empty backlog start no new extends.
#[test]
fn multi_lane_ticks_keep_a_whole_provider_attached() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(6734));
    let mut lane = NativeLane::start(multi_lane(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (6734, 0));
    let receipts_before = host.receipts.len();
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        host.receipts.len(),
        receipts_before,
        "ticks with an empty backlog start no new extends: {:?}",
        host.receipts
    );
    lane.after_pass(&mut host);
    assert_eq!(host.receipts.last().copied().unwrap(), (0, 0));
}

/// Failure twin: demand past passes AND ticks still defers honestly
/// (attached plus deferred sums to demand, nothing lost or hidden). 100000
/// demand: one pass defers 67232, 10 tick pairs drain 20480, the second
/// pass attaches 32768 more and still defers 13984.
#[test]
fn multi_lane_over_ceiling_demand_still_defers_honestly() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(100000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (32768, 67232),
        "one Multi pass attaches 32768 and defers the rest: {:?}",
        host.receipts
    );
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        lane.backlog.endpoints.len(),
        46752,
        "10 tick pairs drain exactly 20 windows of 1024 from the 67232 backlog"
    );
    assert_eq!(
        extend_calls(&log),
        22,
        "activation plus one pass plus 20 tick extends before the second pass"
    );
    lane.after_pass(&mut host);
    let (attached, deferred) = host.receipts.last().copied().unwrap();
    assert_eq!(
        (attached, deferred),
        (32768, 13984),
        "the second pass attaches a full window and still defers honestly: {:?}",
        host.receipts
    );
    let total_attached: usize = host.receipts.iter().map(|(attached, _)| *attached).sum();
    assert_eq!(
        total_attached + deferred,
        100000,
        "every endpoint lands in exactly one bucket: {:?}",
        host.receipts
    );
}

/// Stop-path twin: the tick cadence plus the bounded stop ends with zero
/// deferred when demand is past one pass but within tick reach (40000:
/// one pass defers 7232, ticks drain it before the second pass).
#[test]
fn multi_lane_stop_after_tick_cadence_reports_zero_deferred() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    for _ in 0..200 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert!(
        lane.backlog.endpoints.is_empty(),
        "ticks drain the backlog before the second pass: {} left",
        lane.backlog.endpoints.len(),
    );
    lane.after_pass(&mut host);
    let stopped = lane.stop(&mut host);
    assert_eq!(
        stopped.summary.attached, 40000,
        "ticks plus passes attach all demand before stop: {:?}",
        host.receipts
    );
    assert_eq!(stopped.summary.failed, 0);
    assert_eq!(
        host.receipts.last().copied().unwrap().1,
        0,
        "zero deferred at stop: {:?}",
        host.receipts
    );
    assert_eq!(
        extend_calls(&log),
        11,
        "the stop runs no further extends past activation, two passes and 8 ticks"
    );
}

/// The Singles arm of the cadence (64 entries / 10 ms per tick): 2000
/// demand, one pass attaches 512 and defers 1488, 24 ticks of 64 drain the
/// rest before the second pass. Same tick-before-pass observation as the
/// Multi twin, over host targets and cached pins alike.
#[test]
fn singles_lane_tick_cadence_drains_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(2000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Singles),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (512, 1488),
        "one Singles pass still attempts 512 and defers the rest: {:?}",
        host.receipts
    );
    for _ in 0..200 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert!(
        lane.backlog.endpoints.is_empty(),
        "ticks drain the 1488-endpoint backlog with no second pass: {} left",
        lane.backlog.endpoints.len(),
    );
    assert_eq!(
        extend_calls(&log),
        26,
        "activation plus one pass plus 24 tick extends of 64 drain 1488 \
         (23 full plus one partial); the rest of the 200 tick pairs skip"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (512, 1488), (1488, 0), (0, 0)],
        "the buffered tick progress forwards as its own receipt ahead of the \
         pass receipt: {:?}",
        host.receipts,
    );
}

/// Drain-only collection ticks (F9): with `extend` false the tick still
/// drains the ring but starts no extend, so a 1488-endpoint backlog sits
/// untouched until an extending tick runs.
#[test]
fn collection_tick_without_extend_drains_but_leaves_the_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(2000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Singles),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 1488));
    assert_eq!(extend_calls(&log), 2, "activation plus one pass");
    let services = || {
        entries(&log)
            .iter()
            .filter(|entry| *entry == "service")
            .count()
    };
    let drained_before = services();
    for _ in 0..3 {
        lane.collecting_tick(false);
    }
    assert_eq!(
        extend_calls(&log),
        2,
        "drain-only ticks start no extends: {:?}",
        entries(&log)
    );
    assert_eq!(
        lane.backlog.endpoints.len(),
        1488,
        "the backlog sits untouched while the stop pends"
    );
    assert_eq!(
        services(),
        drained_before + 3,
        "each drain-only tick still drains the ring: {:?}",
        entries(&log)
    );
    lane.collecting_tick(true);
    assert_eq!(
        extend_calls(&log),
        3,
        "an extending tick resumes the cadence"
    );
    assert_eq!(
        lane.backlog.endpoints.len(),
        1424,
        "one 64-entry Singles tick drains the backlog head"
    );
}

/// Refusal twin: a mid-run extend refusal stops the cadence — later ticks
/// skip (no extends), the flush reports the gap once, and the refused pass
/// receipt keeps the remainder honestly deferred. 40000 demand: one pass
/// attaches 32768, two tick pairs attach 4096, then the refusal latches
/// with 3136 still deferred.
#[test]
fn multi_lane_tick_refusal_skips_later_ticks_and_reports_one_gap() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (32768, 7232));
    for _ in 0..2 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        lane.backlog.endpoints.len(),
        3136,
        "two tick pairs drain 4096 before the refusal latches"
    );
    lane.capture.refuse_extends = true;
    for _ in 0..10 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        lane.backlog.endpoints.len(),
        3136,
        "ticks after the refusal attach nothing and lose nothing"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        extend_calls(&log),
        8,
        "activation plus one pass plus 4 draining ticks plus the refused tick \
         plus the refused pass: every later tick skips without extending"
    );
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (4096, 0), (0, 3136)],
        "the flush forwards the 4096 pre-refusal tick attaches with the \
         latched refusal, and the refused pass keeps the 3136 remainder \
         deferred: {:?}",
        host.receipts,
    );
    let total_attached: usize = host.receipts.iter().map(|(attached, _)| *attached).sum();
    assert_eq!(
        total_attached, 36864,
        "one pass plus two tick pairs attach 36864 before the refusal: {:?}",
        host.receipts
    );
    assert_eq!(
        host.gaps.len(),
        1,
        "the refusal is reported once, by the flush, not again by the pass: {:?}",
        host.gaps
    );
    assert_eq!(host.gaps[0].0, "native capture refused an extend");
}

/// Descriptor twin: after EMFILE the ticks latch — one exhausting extend,
/// then no more until the next pass — and each pass re-probes once. 40000
/// demand: one pass attaches 32768, one tick pair attaches 2048, then the
/// exhaustion latches with 5184 still deferred; the pass re-probes and
/// defers honestly, and exhaustion reports no refusal gap.
#[test]
fn multi_lane_tick_exhaustion_latches_until_the_next_pass() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (32768, 7232));
    lane.tick(&mut host);
    lane.collecting_tick(true);
    assert_eq!(
        lane.backlog.endpoints.len(),
        5184,
        "one tick pair drains 2048 before the exhaustion"
    );
    lane.capture.exhaust_fds = true;
    for _ in 0..5 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        extend_calls(&log),
        5,
        "activation plus one pass plus the draining pair plus one exhausting \
         tick: every later tick skips without extending"
    );
    assert_eq!(
        lane.backlog.endpoints.len(),
        5184,
        "latched ticks attach nothing and lose nothing"
    );
    lane.after_pass(&mut host);
    assert_eq!(
        extend_calls(&log),
        6,
        "the next pass re-probes descriptors once"
    );
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (2048, 0), (0, 5184)],
        "the flush forwards the 2048 pre-exhaustion tick attaches, and the \
         exhausted pass keeps the 5184 remainder deferred: {:?}",
        host.receipts
    );
    assert!(
        host.gaps.is_empty(),
        "exhaustion defers without a refusal gap: {:?}",
        host.gaps
    );
    for _ in 0..3 {
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    assert_eq!(
        extend_calls(&log),
        6,
        "the exhausted pass latches the ticks again until the next pass"
    );
    assert_eq!(lane.backlog.endpoints.len(), 5184);
}

/// Ticks that drain one object fully keep the backlog objects as a
/// superset: after two Singles ticks the 560 queued endpoints all belong
/// to the second object, while the objects still list the drained first
/// one — no per-tick rebuild over the whole backlog.
#[test]
fn tick_drains_keep_backlog_objects_as_a_superset() {
    use crate::discovery::inventory_attach_set::AttachObjectId;
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(two_object_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts[1],
        (512, 688),
        "one Singles pass attaches 512 and defers the rest: {:?}",
        host.receipts
    );
    assert_eq!(
        lane.backlog.objects,
        vec![AttachObjectId::scripted(0), AttachObjectId::scripted(1),],
        "the pass receipt lists the deferred objects exactly"
    );
    lane.collecting_tick(true);
    lane.collecting_tick(true);
    assert_eq!(
        lane.backlog.endpoints.len(),
        560,
        "two 64-entry ticks drain 128 endpoints"
    );
    assert!(
        lane.backlog
            .endpoints
            .iter()
            .all(|endpoint| endpoint.object == AttachObjectId::scripted(1)),
        "the first object's 88 deferred endpoints drained fully"
    );
    assert_eq!(
        lane.backlog.objects,
        vec![AttachObjectId::scripted(0), AttachObjectId::scripted(1),],
        "the drained first object stays listed: a superset, not a rebuild"
    );
}

/// The flush folds the buffered ticks' worst single-attach wall time into
/// the forwarded receipt (a max over ticks, not last-wins): three tick
/// pairs report 1000, 3000, 2000 and the flush carries 3000, while the
/// pass receipts keep their own per-extend values.
#[test]
fn flush_carries_the_buffered_ticks_worst_attach_wall_time() {
    let log = Log::default();
    let mut host = ReceiptHost::with_absorbed_provider(40000);
    let mut lane = NativeLane::start(
        checking_lane(&log, AttachBackend::Multi),
        &mut host,
        windows(),
        None,
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (32768, 7232));
    for max in [1000, 3000, 2000] {
        lane.capture.attach_ns_max = max;
        lane.tick(&mut host);
        lane.collecting_tick(true);
    }
    lane.capture.attach_ns_max = 0;
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (32768, 7232), (6144, 0), (1088, 0)],
        "three tick pairs drain 6144 before the second pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipt_max,
        vec![0, 0, 3000, 0],
        "the flush folds the ticks' worst wall time; pass receipts keep \
         their own: {:?}",
        host.receipt_max
    );
}

/// A real coordinator over a scripted process source for the tick-carry
/// seam tests: the lane drives it directly (no catalog flow), so the
/// attach set stays empty and every endpoint reads unclaimed.
fn info_coordinator() -> InventoryCoordinator<ScriptedSource> {
    let source = ScriptedSource::default();
    source.spawn(PID, START);
    InventoryCoordinator::new(
        crate::attach::Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        source,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

/// The lane's backlog stands in for endpoints a pass deferred: the lane's
/// own extends always pre-fold their deferrals, so the preset isolates
/// what the stop itself must still gap.
fn preset_backlog<L>(lane: &mut NativeLane<L>, count: u32) {
    lane.backlog = fabricated_delta(count);
}

/// A tick-produced `info_return_deferred` count reaches the coordinator's
/// join through the pass flush: one tick reports three EMFILE-deferred
/// info returns, the pass forwards them, and the join counts three.
#[test]
fn tick_produced_info_return_deferred_reaches_the_coordinator_join() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.deferred = 3;
    lane.tick(&mut coordinator);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 3,
        "the tick's deferred info returns reach the join"
    );
}

/// A tick-produced `info_return_refused_hazard` count reaches the
/// coordinator's join through the pass flush, beside the deferred gap.
#[test]
fn tick_produced_info_return_refused_hazard_reaches_the_coordinator_join() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.refused_hazard = 2;
    lane.tick(&mut coordinator);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_refused_hazard, 2,
        "the tick's refused-hazard info returns reach the join"
    );
}

/// Tick-produced `info_revoke_failed` counts reach the registry gaps: the
/// stale INFO_KIND cells keep authorizing probe reads until the retry, so
/// each failure still reaches the operator with its count.
#[test]
fn tick_produced_info_revoke_failures_reach_the_registry_gaps() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.revoke_failed = 2;
    lane.tick(&mut coordinator);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info revocation failed for 2 endpoint(s)")),
        "the tick's revocation failures note a gap: {gaps:?}"
    );
}

/// The flush carries every attach-side INFO count a tick produced, in one
/// forwarded receipt: deferred, refused-hazard, revoked and revoke-failed
/// alike. The pass receipt keeps its own (zero) counts.
#[test]
fn flush_carries_every_info_count_a_tick_produced() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    lane.capture.extend_info = ScriptedExtendInfo {
        deferred: 3,
        refused_hazard: 2,
        revoked: 5,
        revoke_failed: 1,
    };
    lane.tick(&mut host);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (512, 88), (64, 0), (24, 0)],
        "one 64-entry tick drains before the second pass: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipt_info,
        vec![(0, 0, 0, 0), (0, 0, 0, 0), (3, 2, 5, 1), (0, 0, 0, 0)],
        "the flush forwards the tick's INFO counts; the pass receipt keeps \
         its own: {:?}",
        host.receipt_info
    );
}

/// Tick and pass receipts treat `info_revoked` alike: no coordinator fold
/// consumes the revocation-completion count on any path (revocation loss
/// is disclosed once at absorb time via `info_aliased_endpoint`), so the
/// assertion is receipt parity — the flush carries exactly what a pass
/// receipt carries — not a gap.
#[test]
fn tick_and_pass_carry_info_revoked_alike() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    lane.capture.extend_info.revoked = 2;
    lane.tick(&mut host);
    lane.after_pass(&mut host);
    assert_eq!(
        host.receipt_info[2],
        (0, 0, 2, 0),
        "the flush carries the tick's revocation count: {:?}",
        host.receipt_info
    );
    assert_eq!(
        host.receipt_info[3],
        (0, 0, 2, 0),
        "the pass receipt carries its own revocation count: {:?}",
        host.receipt_info
    );
}

/// Healthy twin: a tick that produces no INFO counts stages no INFO gaps —
/// the carry forwards only what ticks produced, never invented counts.
#[test]
fn tick_without_info_stages_no_info_gaps() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.tick(&mut coordinator);
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(observations.gaps.return_deferred, 0);
    assert_eq!(observations.gaps.return_refused_hazard, 0);
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        !gaps.iter().any(|gap| gap.subject.contains("provider info")),
        "no revocation gap without revocation failures: {gaps:?}"
    );
}

/// Healthy twin: the pass path already folds INFO counts into the join —
/// the tick fix must not disturb it.
#[test]
fn pass_produced_info_still_folds_into_the_join() {
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    preset_backlog(&mut lane, 128);
    lane.capture.extend_info.deferred = 4;
    lane.after_pass(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 4,
        "the pass receipt's deferred info returns reach the join"
    );
}

/// Healthy twin: a stop with an empty backlog stages no deferral gaps —
/// the stop note fires only for endpoints still deferred when it lands.
#[test]
fn stop_without_backlog_stages_no_deferral_summary() {
    use crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT;
    let log = Log::default();
    let mut coordinator = info_coordinator();
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut coordinator, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut coordinator);
    assert!(lane.backlog.endpoints.is_empty());
    lane.stop(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        !gaps
            .iter()
            .any(|gap| gap.subject == DEFERRED_ATTACH_SUBJECT),
        "no deferral gaps without deferred endpoints: {gaps:?}"
    );
}

/// Carrier completeness: the tick merge handles every receipt field and
/// every deferred-delta field explicitly (no `..` rest anywhere, here or
/// in the merge), so a new field fails to compile until it chooses its
/// merge. Rows accumulate in order, counts saturate-add, the wall-time
/// max folds, the first refusal wins and the last custody wins; the
/// tick's deferred re-queues into the backlog (objects keep their
/// superset) and never accumulates in the buffer.
#[test]
fn merge_tick_receipt_carries_every_field() {
    use crate::attach::capture::EndpointFailure;
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    use p11scope_manifest::elf::ElfAbi;
    let domain = NativeDomainId::mint();
    let endpoint = |id: u32| AttachEndpoint {
        id: EndpointId(id),
        object: AttachObjectId::scripted(0),
        file_offset: 0x1000 + u64::from(id) * 16,
        abi: ElfAbi::Lp64,
        info_kind: None,
    };
    let mut buffer = ExtendReceipt {
        attached: vec![AttachedEndpoint {
            id: EndpointId(1),
            object: AttachObjectId::scripted(0),
            at_ns: 10,
        }],
        info_return_deferred: 10,
        info_lane_unavailable: 1,
        info_lane_reason: Some("first lane cause".into()),
        refused: Some("first refusal".into()),
        custody: Some(ScopeCustody::PidHeld),
        attach_ns_total: 50,
        attach_ns_max: 100,
        exec_coverage: Some(ExecCoverage::scripted(domain, 7)),
        ..ExtendReceipt::default()
    };
    let tick = ExtendReceipt {
        activated_roots: true,
        exec_coverage: Some(ExecCoverage::scripted(domain, 9)),
        attached: vec![AttachedEndpoint {
            id: EndpointId(2),
            object: AttachObjectId::scripted(0),
            at_ns: 20,
        }],
        failed: vec![EndpointFailure {
            id: EndpointId(3),
            object: AttachObjectId::scripted(0),
            reason: "tick failure".into(),
            link_retained: false,
        }],
        known: vec![EndpointId(4)],
        deferred: TargetDelta {
            endpoints: vec![endpoint(200), endpoint(201)],
            objects: vec![AttachObjectId::scripted(9)],
            info_revoked: vec![EndpointId(202)],
        },
        fd_exhausted: true,
        info_return_deferred: 3,
        info_return_refused_hazard: 2,
        info_revoked: 5,
        info_revoke_failed: 1,
        info_lane_unavailable: 4,
        info_lane_reason: Some("second lane cause".into()),
        halt_closed_links: 7,
        refused: Some("second refusal".into()),
        custody: Some(ScopeCustody::System),
        attach_ns_total: 100,
        attach_ns_max: 40,
        groups: vec![crate::attach::capture::AttachGroup {
            serial: 6,
            object: AttachObjectId::scripted(0),
            program: "tick-group",
            members: vec![EndpointId(2)],
            links: 1,
        }],
    };
    let mut backlog = fabricated_delta(10);
    merge_tick_receipt(&mut buffer, tick, &mut backlog, 4);
    assert_eq!(
        buffer
            .attached
            .iter()
            .map(|attached| attached.id.0)
            .collect::<Vec<_>>(),
        vec![1, 2],
        "attached rows accumulate in tick order"
    );
    assert_eq!(buffer.failed.len(), 1);
    assert_eq!(buffer.failed[0].id, EndpointId(3));
    assert_eq!(buffer.known, vec![EndpointId(4)]);
    assert_eq!(buffer.info_return_deferred, 13);
    assert_eq!(buffer.info_return_refused_hazard, 2);
    assert_eq!(buffer.info_revoked, 5);
    assert_eq!(buffer.info_revoke_failed, 1);
    assert_eq!(buffer.info_lane_unavailable, 5);
    assert_eq!(buffer.info_lane_reason.as_deref(), Some("first lane cause"));
    assert_eq!(buffer.halt_closed_links, 7);
    assert_eq!(buffer.refused.as_deref(), Some("first refusal"));
    assert_eq!(buffer.custody, Some(ScopeCustody::System));
    assert_eq!(buffer.attach_ns_total, 150);
    assert_eq!(buffer.attach_ns_max, 100);
    assert!(buffer.fd_exhausted);
    assert!(buffer.activated_roots);
    assert_eq!(
        buffer.exec_coverage,
        Some(ExecCoverage::scripted(domain, 7)),
        "the first coverage wins"
    );
    assert_eq!(buffer.groups.len(), 1);
    assert_eq!(buffer.groups[0].serial, 6);
    assert!(
        buffer.deferred.endpoints.is_empty()
            && buffer.deferred.objects.is_empty()
            && buffer.deferred.info_revoked.is_empty(),
        "the buffer never holds deferred"
    );
    assert_eq!(
        backlog
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        vec![200, 201, 4, 5, 6, 7, 8, 9],
        "the tick's deferred re-queues ahead of the untouched suffix"
    );
    assert!(
        backlog.objects.is_empty(),
        "the objects keep their superset, never a per-tick rebuild"
    );
    assert_eq!(backlog.info_revoked, vec![EndpointId(202)]);
}

/// The forward predicate fires on endpoint progress, a refusal, coverage
/// or any INFO count — and on nothing else: custody, descriptor
/// exhaustion and attach-cost diagnostics alone forward no receipt.
#[test]
fn tick_receipt_forwards_only_on_forwardable_progress() {
    use crate::discovery::inventory_attach_set::EndpointId;
    let mut receipt = ExtendReceipt::default();
    assert!(!tick_receipt_forwards(&receipt));
    receipt.custody = Some(ScopeCustody::System);
    receipt.fd_exhausted = true;
    receipt.attach_ns_total = 100;
    receipt.attach_ns_max = 40;
    receipt.halt_closed_links = 7;
    receipt.groups = vec![crate::attach::capture::AttachGroup {
        serial: 1,
        object: crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
        program: "ignored-group",
        members: Vec::new(),
        links: 1,
    }];
    assert!(
        !tick_receipt_forwards(&receipt),
        "custody, exhaustion and diagnostics alone forward nothing"
    );
    for set in [
        ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: EndpointId(1),
                object: crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
                at_ns: 10,
            }],
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            failed: vec![crate::attach::capture::EndpointFailure {
                id: EndpointId(1),
                object: crate::discovery::inventory_attach_set::AttachObjectId::scripted(0),
                reason: "tick failure".into(),
                link_retained: false,
            }],
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            known: vec![EndpointId(1)],
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            refused: Some("tick refused".into()),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_return_deferred: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_return_refused_hazard: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_revoked: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_revoke_failed: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_unavailable: 1,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_reason: Some("lane cause".into()),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            activated_roots: true,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            exec_coverage: Some(ExecCoverage::scripted(NativeDomainId::mint(), 3)),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            deferred: fabricated_delta(1),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            deferred: TargetDelta {
                endpoints: Vec::new(),
                objects: vec![crate::discovery::inventory_attach_set::AttachObjectId::scripted(0)],
                info_revoked: Vec::new(),
            },
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            deferred: TargetDelta {
                endpoints: Vec::new(),
                objects: Vec::new(),
                info_revoked: vec![crate::discovery::inventory_attach_set::EndpointId(9)],
            },
            ..ExtendReceipt::default()
        },
    ] {
        assert!(tick_receipt_forwards(&set));
    }
}

/// The stop notes the lane backlog still deferred when it lands — and
/// nothing else: the host delta stays untouched (no target delta is
/// taken after the stop). The backlog forms through a real pass (512
/// attached, 88 deferred). The scripted host reports two resumed
/// credits before empty, and the blocking stop drains every credit —
/// note, drain, drain, drain, then the coverage end — instead of
/// stopping after one credit.
#[test]
fn stop_notes_the_lane_backlog_without_taking_the_host_delta() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    host.drain_true_remaining = 2;
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    host.delta = fabricated_delta(3);
    lane.stop(&mut host);
    assert_eq!(
        host.stop_backlogs.len(),
        1,
        "one terminal note per stop: {:?}",
        host.stop_backlogs
            .iter()
            .map(|backlog| backlog.endpoints.len())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        host.stop_backlogs[0]
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        (512..600).collect::<Vec<_>>(),
        "the pass-deferred lane backlog only"
    );
    assert_eq!(
        host.delta.endpoints.len(),
        3,
        "the host delta stays untouched: no take after the stop"
    );
    assert_eq!(
        host.drain_calls, 3,
        "two resumed credits plus the empty check"
    );
    assert_eq!(
        host.order,
        vec![
            "note_stop_backlog",
            "drain_stop_backlog",
            "drain_stop_backlog",
            "drain_stop_backlog",
            "end_capture_coverage",
        ],
        "the final false drain precedes the coverage end"
    );
}

/// The blocking stop folds tick-produced INFO counts and a multi-credit
/// backlog together: a real pass defers hundreds of endpoints, one tick
/// reports INFO counts, and the blocking stop forwards the receipt and
/// drains every credit before the coverage ends. The lane stops against
/// a coordinator that missed the pass receipts (host switch through
/// public methods only — no private lane state is mutated), the only
/// way to give a real coordinator an unfolded backlog: every same-host
/// backlog is receipt-covered by construction (see the receipt-covered
/// invariant note in the inventory schema).
#[test]
fn blocking_stop_folds_tick_info_and_multi_credit_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(1200));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 688));
    lane.capture.extend_info = ScriptedExtendInfo {
        deferred: 3,
        refused_hazard: 2,
        revoked: 5,
        revoke_failed: 1,
    };
    lane.tick(&mut host);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    // 688 deferred minus the 64 the tick drained: nine full credits
    // plus a remainder of 48.
    assert_eq!(lane.backlog.endpoints.len(), 624);
    let mut coordinator = info_coordinator();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    lane.stop(&mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 3,
        "the stop flush forwards the tick's deferred info returns"
    );
    assert_eq!(
        observations.gaps.return_refused_hazard, 2,
        "the stop flush forwards the tick's refused-hazard info returns"
    );
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info revocation failed for 1 endpoint(s)")),
        "the stop flush forwards the tick's revocation failure: {gaps:?}"
    );
    let summary = gaps.iter().find(|gap| {
        gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
            && gap
                .reason
                .contains("624 endpoint(s) with no recorded module")
    });
    assert!(
        summary.is_some(),
        "the blocking stop folds all ten credits: {gaps:?}"
    );
    assert_eq!(
        summary.unwrap().reason.as_str(),
        "attach unfinished at stop: 624 endpoint(s) with no recorded module deferred at stop \
         (624 still deferred at stop); counted uses are lower bounds",
        "every stashed id reaches the stop summary"
    );
}

/// A lane with a real pass-formed backlog plus one tick's attached
/// progress and INFO counts buffered since that pass: the stop about
/// to run must forward the tick receipt before anything else.
fn lane_with_buffered_tick_info(log: Log) -> (Log, ReceiptHost, NativeLane<ScriptedLane>) {
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    lane.capture.extend_info = ScriptedExtendInfo {
        deferred: 3,
        refused_hazard: 2,
        revoked: 5,
        revoke_failed: 1,
    };
    lane.tick(&mut host);
    lane.capture.extend_info = ScriptedExtendInfo::default();
    assert_eq!(lane.backlog.endpoints.len(), 24);
    (log, host, lane)
}

/// Drives a cooperative stop to completion with a generous slice.
fn drive_cooperative_stop_to_completion<H>(lane: NativeLane<ScriptedLane>, host: &mut H)
where
    H: LaneHost<Pin>,
{
    let stop = lane
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
}

/// The cooperative stop forwards the buffered tick receipt on its first
/// action: the real coordinator's join counts the tick's deferred and
/// refused-hazard info returns, and the revocation failure reaches the
/// registry gaps. Deleting the cooperative flush loses all of them.
#[test]
fn cooperative_stop_forwards_the_buffered_tick_receipt() {
    let log = Log::default();
    let (_log, _host, lane) = lane_with_buffered_tick_info(log);
    // The lane stops against a coordinator that missed the pass
    // receipts (host switch through public methods only — no private
    // lane state is mutated), the only way to give a real coordinator
    // an unfolded backlog: every same-host backlog is receipt-covered
    // by construction (see the inventory schema).
    let mut coordinator = info_coordinator();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    drive_cooperative_stop_to_completion(lane, &mut coordinator);
    let (_, observations) = coordinator.provider_info_snapshot();
    assert_eq!(
        observations.gaps.return_deferred, 3,
        "the cooperative flush forwards the tick's deferred info returns"
    );
    assert_eq!(
        observations.gaps.return_refused_hazard, 2,
        "the cooperative flush forwards the tick's refused-hazard info returns"
    );
    coordinator.commit_batch(false).unwrap();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info revocation failed for 1 endpoint(s)")),
        "the cooperative flush forwards the tick's revocation failure: {gaps:?}"
    );
}

/// The cooperative stop flush carries every attach-side INFO count the
/// tick produced, in one forwarded receipt: deferred, refused-hazard,
/// revoked and revoke-failed alike.
#[test]
fn cooperative_stop_flush_carries_every_tick_info_count() {
    let log = Log::default();
    let (_log, mut host, lane) = lane_with_buffered_tick_info(log);
    drive_cooperative_stop_to_completion(lane, &mut host);
    assert_eq!(
        host.receipts,
        vec![(0, 0), (512, 88), (64, 0)],
        "activation, pass, then the cooperative flush: {:?}",
        host.receipts
    );
    assert_eq!(
        host.receipt_info,
        vec![(0, 0, 0, 0), (0, 0, 0, 0), (3, 2, 5, 1)],
        "the cooperative flush forwards the tick's INFO counts: {:?}",
        host.receipt_info
    );
}

/// Healthy twin: a stop with an empty backlog notes nothing — the
/// terminal note fires only for endpoints still deferred when it lands.
#[test]
fn stop_without_backlog_notes_nothing() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(TargetDelta::default());
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert!(lane.backlog.endpoints.is_empty());
    lane.stop(&mut host);
    assert!(
        host.stop_backlogs.is_empty(),
        "no terminal note without deferred endpoints: {:?}",
        host.stop_backlogs
            .iter()
            .map(|backlog| backlog.endpoints.len())
            .collect::<Vec<_>>()
    );
}

/// The drain default reports nothing pending: hosts without a fold
/// must not hold the coverage end open (a lying default wedges every
/// stop driver — the blocking loop never exits and the cooperative
/// gate never advances).
#[test]
fn drain_default_reports_nothing_pending() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    assert!(
        !host.drain_stop_backlog(),
        "hosts without a fold report an empty drain"
    );
}

/// The cooperative stop notes the lane backlog too: its first action
/// stashes what is still deferred, before the coverage ends — the same
/// terminal accounting as the blocking stop. The backlog forms through
/// a real pass; the scripted host drains empty, so the coverage ends
/// on the first gated step.
#[test]
fn cooperative_stop_notes_the_lane_backlog() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    assert_eq!(host.receipts[1], (512, 88));
    let stop = lane
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert_eq!(
        host.stop_backlogs.len(),
        1,
        "one terminal note per cooperative stop"
    );
    assert_eq!(
        host.stop_backlogs[0]
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0)
            .collect::<Vec<_>>(),
        (512..600).collect::<Vec<_>>(),
        "the cooperative stop notes the pass-deferred backlog"
    );
}

/// The cooperative coverage end resumes the drain: while the host
/// reports more work the stop stays on its coverage step instead of
/// ending the coverage, so a multi-credit backlog folds completely
/// before the stop summary splits it.
#[test]
fn cooperative_coverage_end_resumes_until_the_drain_empties() {
    let log = Log::default();
    let mut host = ReceiptHost::with_delta(fabricated_delta(600));
    host.drain_true_remaining = 2;
    let mut lane = NativeLane::start(ScriptedLane::new(&log), &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    lane.after_pass(&mut host);
    let stop = lane
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert_eq!(
        host.drain_calls, 3,
        "two resumed credits plus the empty check: the coverage ends only \
         after the drain empties"
    );
}

/// The retiring line counts tick progress buffered since the last pass: one
/// pass defers an endpoint, an inter-pass tick drains it, and the stop lands
/// before any second pass — so only the pre-publish flush puts the tick
/// attach into `publish:retiring`. Without it the line undercounts `attached`
/// (1, not 2) against the links the stop then retires.
#[test]
fn retiring_line_counts_tick_attaches_buffered_since_the_last_pass() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.defer_next = 1;
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // The stop fires once the first pass published and an inter-pass tick
    // extended: three extends logged (startup, pass 1, the draining tick).
    // No wall clock: the stop cannot fire before the tick drains, however
    // slow or fast the host runs, and the loop breaks before a second pass
    // could flush the buffered attach first.
    let stop_log = Rc::clone(&log);
    let stop = move || {
        let entries = stop_log.borrow();
        entries.iter().any(|entry| entry == "publish:pass")
            && entries
                .iter()
                .filter(|entry| entry.starts_with("extend["))
                .count()
                >= 3
    };
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::from_secs(600),
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let stopped = run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => scene.note("publish:pass"),
                Publish::Retiring {
                    attached, budget, ..
                } => scene.note(format!(
                    "publish:retiring {attached} {}",
                    budget.as_millis()
                )),
                Publish::Stop { .. } => scene.note("publish:stop"),
            }
            Ok(())
        },
    )
    .unwrap()
    .expect("the owned stop still drains");
    assert_eq!(stopped.summary.passes, 1, "no second pass runs");
    assert_eq!(
        stopped.summary.attached,
        2,
        "the pass attach plus the tick attach: {:?}",
        entries(&log)
    );
    let captured = entries(&log);
    let published = captured
        .iter()
        .position(|entry| entry == "publish:pass")
        .expect("the pass publishes");
    assert!(
        captured[published + 1] == "service"
            && captured[published + 2] == "stage:lifecycle"
            && captured[published + 3].starts_with("extend["),
        "the inter-pass tick services the ring before it extends: {:?}",
        &captured[published + 1..published + 4]
    );
    let retiring = captured
        .iter()
        .find(|entry| entry.starts_with("publish:retiring "))
        .cloned()
        .expect("the run publishes its retiring line");
    assert_eq!(
        retiring.split_whitespace().nth(1),
        Some("2"),
        "the retiring line counts the buffered tick attach: {retiring}"
    );
}

/// first scan with its receipt forwarded at once, then per pass scan →
/// delta → extend → receipt → lifecycle → witness → commit → publish, then
/// the terminal read before the coverage ends, retirement under service, one
/// more read, Finish, commit.
#[test]
fn the_lane_follows_the_contract_order_from_startup_through_stop() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let (stopped, _) = run(&mut scene, lane, 2);
    let mut expected: Vec<String> = STARTUP.map(String::from).to_vec();
    expected.extend(pass("extend[0,1]"));
    expected.extend(pass("extend[]"));
    expected.extend(STOP.map(String::from));
    assert_eq!(entries(&log), expected);
    assert_eq!(stopped.summary.passes, 2);
    assert_eq!(stopped.summary.attached, 2);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    // Keymeta Task 7 (spec §17.4): per-pass INFO quanta stay
    // provisional; only the terminal cut marks its batch, reporting
    // the observed backlog.
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, true],
        "only the terminal INFO batch is marked"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): while the stop budget
/// allows, the terminal drain services bounded quanta until one
/// completes — each non-terminal until the last, which marks
/// terminal over settled retirement. Only that last batch carries
/// the cut outcome.
#[test]
fn terminal_info_cut_drains_bounded_quanta_until_complete() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Two passes drain incomplete mid-run quanta; the terminal loop
    // then drains one more incomplete quantum before completing.
    lane.info_incomplete_services = 3;
    let (stopped, _) = run(&mut scene, lane, 2);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, false, true],
        "only the last terminal-loop quantum is marked"
    );
    assert_eq!(
        scene.staged_info_retired,
        [false, false, false, true],
        "only the terminal cut carries settled retirement"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): the cooperative stop
/// drains INFO before the domain finishes, like the classic stop.
/// A record and a nonzero evidence cell arriving after the final
/// normal pass reach the host on the stop path, ahead of Finish.
#[test]
fn cooperative_stop_drains_pending_info_before_finish() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    let mut stop_quantum = InfoBatch::empty(lane.domain);
    stop_quantum.records = vec![[0xAB; 176]];
    stop_quantum.evidence_delta = [0, 0, 0, 1, 0];
    stop_quantum.complete = true;
    stop_quantum.produced_fresh = true;
    lane.staged_info.push_back(stop_quantum);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop = started
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    let _stopped = loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut scene, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(stopped) => break stopped,
        }
    };
    assert_eq!(
        scene.staged_info_records,
        [1],
        "the cooperative stop stages the pending INFO record: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_evidence.last(),
        Some(&[0, 0, 0, 1, 0]),
        "the stop-time evidence cell stages: {:?}",
        scene.staged_info_evidence
    );
    let log = entries(&log);
    let info_at = log.iter().position(|entry| entry == "stage:info");
    let finish_at = log.iter().position(|entry| entry == "stage:finish");
    assert!(
        info_at.is_some_and(|info| finish_at.is_some_and(|finish| info < finish)),
        "INFO stages before Finish: {log:?}"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): the classic stop
/// stages stop-time INFO content — a record and a nonzero evidence
/// cell arriving after the final normal pass land on the terminal
/// cut ahead of Finish.
#[test]
fn classic_stop_stages_late_info_content_on_the_terminal_cut() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    let domain = lane.domain;
    lane.staged_info.push_back(InfoBatch::empty(domain));
    let mut stop_quantum = InfoBatch::empty(domain);
    stop_quantum.records = vec![[0xAB; 176]];
    stop_quantum.evidence_delta = [1, 0, 0, 0, 0];
    stop_quantum.complete = true;
    stop_quantum.produced_fresh = true;
    lane.staged_info.push_back(stop_quantum);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    assert_eq!(
        scene.staged_info_records,
        [0, 1],
        "the terminal cut carries the late record: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_evidence.last(),
        Some(&[1, 0, 0, 0, 0]),
        "the terminal cut carries the late evidence: {:?}",
        scene.staged_info_evidence
    );
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&true),
        "settled retirement still marks terminal"
    );
    let log = entries(&log);
    let info_at = log.iter().rposition(|entry| entry == "stage:info");
    let finish_at = log.iter().position(|entry| entry == "stage:finish");
    assert!(
        info_at.is_some_and(|info| finish_at.is_some_and(|finish| info < finish)),
        "INFO stages before Finish: {log:?}"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): an unsettled
/// retirement never marks its INFO cut terminal — the last
/// quantum stays provisional and the retirement gap carries the
/// outcome, on timeout...
#[test]
fn unsettled_retirement_cuts_info_without_terminal_mark() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(
        stopped.summary.retirement,
        Retirement::Unsettled(_)
    ));
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&false),
        "a cut over unsettled retirement never marks terminal: {:?}",
        scene.staged_info_terminal
    );
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "an unsettled terminal cut never claims retirement"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): the classic stop's
/// INFO quanta run inside the retirement window — never a fresh
/// normal discovery window past it. With retirement unsettled past
/// its budget, every stop-time INFO window reads at or before the
/// retirement deadline the polls already passed.
#[test]
fn classic_stop_infos_run_inside_the_retirement_window() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let info_windows = Rc::clone(&lane.info_windows);
    let io_deadlines = Rc::clone(&lane.io_deadlines);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(
        stopped.summary.retirement,
        Retirement::Unsettled(_)
    ));
    let retirement_deadline = io_deadlines
        .borrow()
        .iter()
        .find_map(|(kind, deadline)| (*kind == "retirement").then_some(*deadline))
        .expect("the stop polled retirement");
    let windows = info_windows.borrow();
    // One mid-run quantum per pass runs on a fresh window; every
    // later quantum belongs to the stop's terminal cut.
    assert!(
        windows.len() >= 2,
        "the stop serviced INFO after the pass: {}",
        windows.len()
    );
    for (index, window) in windows.iter().enumerate().skip(1) {
        assert!(
            window <= &retirement_deadline,
            "stop-time INFO quantum {index} stays inside the retirement window: \
             {window:?} vs {retirement_deadline:?}"
        );
    }
}

/// ...on poll error...
#[test]
fn poll_error_cuts_info_without_terminal_mark() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retirement_error = true;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(
        stopped.summary.retirement,
        Retirement::Unsettled(_)
    ));
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&false),
        "a cut over a poll error never marks terminal: {:?}",
        scene.staged_info_terminal
    );
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "a poll-error cut never claims retirement"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): an unsettled
/// retirement names the live INFO scrub outcome beside the detach
/// outcome — a concrete scrub failure survives the timeout, and a
/// running scrub reports its progress instead of reading as a pure
/// detach stall.
#[test]
fn unsettled_retirement_names_the_live_scrub_outcome() {
    let failed = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        None,
        None,
        &failed,
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert!(
        reason.contains("did not detach within 300 ms"),
        "the detach outcome stays: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub error survives the timeout: {reason}"
    );
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        Some("controlled retirement poll failure".into()),
        None,
        &failed,
        Duration::from_millis(300),
    ) else {
        panic!("a poll error reads unsettled");
    };
    assert!(
        reason.contains("controlled retirement poll failure"),
        "the poll error stays: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the scrub failure rides the poll error too: {reason}"
    );
    let pending = InfoTeardown::Pending { cleared: 41 };
    let Retirement::Unsettled(reason) = classify_retirement(
        true,
        false,
        None,
        None,
        &pending,
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        None,
        None,
        &InfoTeardown::Proven,
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert_eq!(
        reason, "the probes did not detach within 300 ms",
        "a proven scrub leaves the detach message alone: {reason}"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): when cleanup
/// proves the probes detached and only INFO teardown blocks the
/// transfer, the unsettled report names the completed detach and
/// the live scrub outcome — never a detach timeout.
#[test]
fn detached_but_untransferred_retirement_names_completed_detach() {
    let failed = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let Retirement::Unsettled(reason) =
        classify_retirement(true, false, None, None, &failed, Duration::from_millis(300))
    else {
        panic!("an untransferred retirement reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        !reason.contains("did not detach"),
        "no detach timeout past completed detach: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub error survives: {reason}"
    );
    let pending = InfoTeardown::Pending { cleared: 41 };
    let Retirement::Unsettled(reason) = classify_retirement(
        true,
        false,
        None,
        None,
        &pending,
        Duration::from_millis(300),
    ) else {
        panic!("an untransferred retirement reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): a scrub still
/// waiting for detach leaves the detach timeout bare instead of
/// reporting progress it never made.
#[test]
fn waiting_scrub_leaves_the_detach_timeout_bare() {
    let Retirement::Unsettled(reason) = classify_retirement(
        false,
        false,
        None,
        None,
        &InfoTeardown::Pending { cleared: 0 },
        Duration::from_millis(300),
    ) else {
        panic!("a timed-out retirement reads unsettled");
    };
    assert_eq!(
        reason, "the probes did not detach within 300 ms",
        "a waiting scrub adds no progress clause: {reason}"
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// stop whose links detached but whose scrub fails reports the
/// completed detach with the concrete scrub cause.
#[test]
fn unsettled_stop_with_completed_detach_names_the_scrub_failure() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub cause survives the stop: {reason}"
    );
}

/// The committed operator gap reasons for unsettled native-capture
/// retirement, in stage order.
fn retirement_gap_reasons(scene: &Scene) -> Vec<String> {
    scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "native capture retirement unsettled")
        .map(|gap| gap.reason.clone())
        .collect()
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// classic stop whose links detached but whose scrub is still
/// pending reports the completed detach in the operator gap — never
/// the still-attached warning — beside the pending scrub.
#[test]
fn classic_stop_with_completed_detach_and_pending_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Pending { cleared: 41 };
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// classic stop whose links detached but whose scrub failed reports
/// the completed detach with the concrete scrub cause in the
/// operator gap — never the still-attached warning.
#[test]
fn classic_stop_with_completed_detach_and_failed_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub cause survives the stop: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        gaps[0].contains("cells broke"),
        "the gap carries the concrete scrub cause: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Drives one cooperative stop to its `Stopped`, then commits the
/// staged terminal disclosures like the classic stop does.
fn drive_cooperative_stop(scene: &mut Scene, lane: ScriptedLane) -> Stopped<ScriptedLane> {
    let started = NativeLane::start(lane, &mut *scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop = started
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    let stopped = loop {
        steps += 1;
        assert!(steps <= 100_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut *scene, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                std::thread::sleep(Duration::from_millis(1));
            }
            NativeStopProgress::Stopped(stopped) => break stopped,
        }
    };
    scene.commit(false).unwrap();
    stopped
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// cooperative stop whose links detached but whose scrub is still
/// pending reports the completed detach in the operator gap — never
/// the still-attached warning — beside the pending scrub.
#[test]
fn cooperative_stop_with_completed_detach_and_pending_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Pending { cleared: 41 };
    let stopped = drive_cooperative_stop(&mut scene, lane);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("41"),
        "the running scrub reports its progress: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4), end to end: a
/// cooperative stop whose links detached but whose scrub failed
/// reports the completed detach with the concrete scrub cause in
/// the operator gap — never the still-attached warning.
#[test]
fn cooperative_stop_with_completed_detach_and_failed_scrub_names_detach_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    lane.detach_done = true;
    lane.teardown = InfoTeardown::Failed {
        error: "cells broke".into(),
    };
    let stopped = drive_cooperative_stop(&mut scene, lane);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("probes detached"),
        "completed detach reads as completed: {reason}"
    );
    assert!(
        reason.contains("cells broke"),
        "the concrete scrub cause survives the stop: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("probes detached"),
        "the gap names the completed detach: {}",
        gaps[0]
    );
    assert!(
        gaps[0].contains("cells broke"),
        "the gap carries the concrete scrub cause: {}",
        gaps[0]
    );
    assert!(
        !gaps[0].contains("may still be attached"),
        "no still-attached warning past completed detach: {}",
        gaps[0]
    );
}

/// Keymeta Task 7 teardown reporting (spec §17.4): an unsettled
/// stop whose detach never completed keeps the existing
/// still-attached warning in the operator gap.
#[test]
fn unconfirmed_detach_keeps_the_still_attached_warning_in_the_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("an untransferred stop reads unsettled");
    };
    assert!(
        reason.contains("did not detach"),
        "unconfirmed detach reads as a detach timeout: {reason}"
    );
    let gaps = retirement_gap_reasons(&scene);
    assert_eq!(gaps.len(), 1, "one retirement gap stages: {gaps:?}");
    assert!(
        gaps[0].contains("may still be attached"),
        "the unconfirmed-detach warning stays: {}",
        gaps[0]
    );
}

/// ...and over a cleanup that retained links: the ownership
/// transfer alone does not make a terminal cut.
#[test]
fn retained_link_cleanup_cuts_info_without_terminal_mark() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.dirty_cleanup = true;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
    assert_eq!(
        scene.staged_info_terminal.last(),
        Some(&false),
        "a cut over retained links never marks terminal: {:?}",
        scene.staged_info_terminal
    );
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "a retained-link cut never claims retirement"
    );
}

/// F9 mid-apply cancellation: a stop landing during apply latches
/// before the pass's native half — no new target extension or
/// successor admission starts — while the applied pass still commits,
/// publishes, and owned-drains. The joiner would admit on a second
/// scan, proving no second pass runs.
#[test]
fn mid_apply_cancellation_skips_extension_and_successor_mint_but_preserves_applied_data() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.source.spawn(8, 800);
    scene.joiner = Some((8, 800, 2));
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // The stop fires as soon as the first apply logs "scan": during
    // the apply, before its native half.
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 1;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut pass_publications = 0;
    let stopped = run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => {
                    scene.note("publish:pass");
                    pass_publications += 1;
                }
                Publish::Retiring {
                    attached, budget, ..
                } => scene.note(format!(
                    "publish:retiring {attached} {}",
                    budget.as_millis()
                )),
                Publish::Stop { .. } => scene.note("publish:stop"),
            }
            Ok(())
        },
    )
    .unwrap()
    .expect("the owned stop still drains");
    assert_eq!(stopped.summary.passes, 1, "the in-flight pass still runs");
    assert_eq!(pass_publications, 1, "the applied pass is published");
    let captured = entries(&log);
    assert_eq!(
        captured.iter().filter(|entry| *entry == "scan").count(),
        1,
        "no second pass starts after the stop: {captured:?}"
    );
    assert_eq!(
        captured
            .iter()
            .filter(|entry| entry.starts_with("extend["))
            .count(),
        1,
        "only the startup extend runs: {captured:?}"
    );
    assert!(
        !captured.iter().any(|entry| entry == "take_target_delta"),
        "no target delta is taken after the stop: {captured:?}"
    );
    assert_eq!(
        captured.iter().filter(|entry| *entry == "commit").count(),
        2,
        "the applied pass commits, then the stop's terminal commit runs: {captured:?}"
    );
    assert!(
        captured.iter().any(|entry| entry == "publish:stop"),
        "the stop still publishes: {captured:?}"
    );
    assert!(
        captured.iter().any(|entry| entry == "begin_stop"),
        "retirement still begins: {captured:?}"
    );
    // The applied incarnation stands; the joiner never admits.
    let _ = scene.caller(PID);
    assert_eq!(
        scene.coordinator.adapter().len(),
        1,
        "no successor or joiner mints after the stop"
    );
    assert_eq!(
        scene.coordinator.adapter().live_id(8),
        None,
        "the second-scan joiner never admits"
    );
}

/// P1-2: a stop that lands after pass-0 collection completes keeps the
/// completed collection as scan-only data — modules and callers are
/// shown, counts read "not attached", and the gap names the stop —
/// instead of discarding into "0 callers" plus `no complete
/// collection pass`. Only attaching after the stop stays blocked: no
/// target extension, no successor collection.
#[test]
fn stop_latched_after_pass0_collection_keeps_scan_only_modules_and_callers() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // The stop fires once pass-0 collection has started ("collect" is
    // noted on the loop thread before the worker runs): after the
    // collection completes, before any apply — the busy-host shape.
    let seen_collect = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().any(|entry| entry == "collect")
    };
    let stop = move || seen_collect();
    let clock = LoopClock {
        deadline: None,
        stop: &stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut pass_publications = 0;
    let outcome = run_classic_finalizing(
        &mut scene,
        Some(started),
        &clock,
        None,
        &mut |scene: &mut Scene, point| {
            if matches!(point, Publish::Pass { .. }) {
                scene.note("publish:pass");
                pass_publications += 1;
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none(), "exit 0 is preserved");
    assert_eq!(
        pass_publications, 1,
        "the completed collection publishes once"
    );
    assert!(
        outcome.zero_pass.is_none(),
        "a kept pass is not a zero-pass run"
    );
    assert_eq!(
        scene.coordinator.adapter().len(),
        1,
        "the caller is shown, not 0"
    );
    assert!(
        scene.coordinator.registry().modules().count() >= 1,
        "modules are shown"
    );
    assert_eq!(
        scene.coverage(),
        UseCoverage::Unknown(UnknownReason::NotAttached),
        "counts read not attached"
    );
    assert!(
        scene
            .gap_subjects()
            .iter()
            .any(|subject| subject == "stopped before attach"),
        "the gap names the stop: {:?}",
        scene.gap_subjects()
    );
    // Only attaching after the stop stays blocked.
    let captured = entries(&log);
    assert!(
        !captured.iter().any(|entry| entry == "take_target_delta"),
        "no target delta is taken after the stop: {captured:?}"
    );
    assert_eq!(scene.scans, 1, "no successor collection starts");
}

#[test]
fn cgroup_lane_startup_and_terminal_reads_preserve_explicit_coverage() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.scope_coverage = CaptureScopeCoverage::Cgroup;
    let (stopped, _) = run(&mut scene, lane, 2);
    assert_eq!(
        scene.coverage(),
        UseCoverage::Unknown(UnknownReason::ScopeMembershipUnproven)
    );
    assert_eq!(
        stopped.capture.scope_coverage(),
        CaptureScopeCoverage::Cgroup
    );
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
}

/// The stop summary carries the run's drain high-water (the terminal
/// sweep folds in with every pass drain); a lane that sampled nothing
/// reports none.
#[test]
fn the_stop_summary_carries_the_drain_high_water() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // The largest fill comes first and a smaller one after it, so only a
    // maximum (not the last report) reads 777.
    lane.drain_high_water_bytes = vec![Some(777), None, Some(50)];
    let (stopped, _) = run(&mut scene, lane, 1);
    let services = log
        .borrow()
        .iter()
        .filter(|entry| *entry == "service")
        .count();
    assert!(services >= 3, "the script must be consumed: {services}");
    assert_eq!(stopped.summary.lifecycle_high_water_bytes, Some(777));

    let log = Log::default();
    let mut scene = Scene::new(&log);
    let (stopped, _) = run(&mut scene, ScriptedLane::new(&log), 1);
    assert_eq!(stopped.summary.lifecycle_high_water_bytes, None);
}

/// Invariant 1 end to end: the roots activate before the first scan and
/// the activating receipt is forwarded, so the caller the first pass admits
/// is inside exec coverage and its first-pass row binds at stop. Activating
/// after the scan, or dropping the activating receipt, leaves the row an
/// `exec_coverage_gap` instead.
#[test]
fn a_row_of_the_first_pass_binds_because_activation_precedes_the_scan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    let (_, _) = run(&mut scene, lane, 1);
    let census = scene.coordinator.registry().witness_census().clone();
    assert_eq!(
        (census.rows, census.bound, census.pending),
        (1, 1, 0),
        "{census:?}"
    );
    assert_eq!(census.unbound.get(&UnboundReason::ExecCoverageGap), None);
    // C7 C4: the scripted row carries a first-sight count, so the
    // bound edge reads `counted`.
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { .. }),
        "{:?}",
        scene.coverage()
    );
}

/// P1-2: live publication is stamped after refresh+commit: a count that
/// rose during the pass reads RecentlyObserved at its own pass's
/// publication, never Quiet from a presentation clock older than the
/// read. Driven through the actual loop with the production publish
/// timestamp (no artificial presentation time); the read delay separates
/// scan-start from rows-read by milliseconds, deterministically.
#[test]
fn a_rising_count_reads_recently_observed_at_its_own_pass_publication() {
    use crate::inventory_present::{Activity, Presentation};
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Pass 1 witnesses the row (first-sight count 1); pass 2's refresh
    // raises it to 6.
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.reads.push_back(Vec::new());
    lane.refreshes.push_back(Vec::new());
    lane.refreshes.push_back(vec![CountSpec {
        endpoint: 0,
        ticket: TICKET,
        exec: 1,
        count: 6,
    }]);
    lane.read_delay = Duration::from_millis(2);
    let started_ns = now_ns();
    let pass_log = Rc::clone(&scene.log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let scans = move || {
        pass_log
            .borrow()
            .iter()
            .filter(|entry| *entry == "scan")
            .count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut observed: Vec<(u64, Option<u64>, Activity)> = Vec::new();
    run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            if let Publish::Pass { now_ns, .. } = point {
                let presentation = Presentation::capture(
                    &scene.coordinator,
                    "s",
                    started_ns,
                    now_ns,
                    scene.coordinator.passes(),
                );
                let caller = scene.caller(PID);
                let edge = presentation
                    .edges
                    .iter()
                    .find(|edge| edge.caller == caller)
                    .expect("pid 7 has its edge");
                observed.push((now_ns, edge.entry_last_seen_ns, edge.activity));
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(observed.len(), 2, "{observed:?}");
    // Pass 1's row is still horizon-pending at its publication (both
    // horizons must strictly cover the read): no entry last-seen yet.
    assert_eq!(observed[0].1, None, "{:?}", observed[0]);
    // Pass 2 decides the row and stages the rise to 6: production
    // ordering (publication at or after the read) and a rise that reads
    // recently observed at its own publication.
    let (publish_ns, last_seen, activity) = &observed[1];
    let last_seen = last_seen.expect("the decided rise has an entry last-seen");
    assert!(
        *publish_ns >= last_seen,
        "publication {publish_ns} precedes its read {last_seen}"
    );
    assert_eq!(
        *activity,
        Activity::RecentlyObserved,
        "a rise during the pass reads recently observed at its publication"
    );
}

/// Invariant 4.2: the terminal read is staged before the coverage ends, so a
/// watch runs until that read's clean instant (capped at the terminal
/// drain's start), not the pass before.
#[test]
fn a_watch_ends_at_the_terminal_read_staged_before_coverage_ends() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let (stopped, _) = run(&mut scene, lane, 2);
    // Reads: pass 1, pass 2, terminal, last.
    let stamps = stopped.capture.read_stamps.clone();
    assert_eq!(stamps.len(), 4, "{stamps:?}");
    let UseCoverage::WatchedNoUse { since_ns, until_ns } = scene.coverage() else {
        panic!("{:?}", scene.coverage());
    };
    assert!(since_ns < stamps[1], "watched from the attaches on");
    // The terminal read's clean instant, capped at the start of the full
    // lifecycle drain right before it (`lifecycle_proven_ns`): past the
    // pass-2 read, never past the terminal read.
    let until = until_ns.expect("frozen");
    assert!(
        stamps[1] < until && until <= stamps[2],
        "{until} {stamps:?}"
    );
}

/// Invariant 4.6: Finish decides what the last read left waiting (no later
/// lifecycle drain covers it): nothing stays pending, and the row reads
/// `evidence_incomplete`, never bound.
#[test]
fn finish_decides_the_rows_the_last_read_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Pass 1 and the terminal read report nothing; the last read one row.
    lane.reads.extend([
        Vec::new(),
        Vec::new(),
        vec![RowSpec {
            endpoint: 1,
            tgid: PID,
            ticket: TICKET,
        }],
    ]);
    run(&mut scene, lane, 1);
    let census = scene.coordinator.registry().witness_census().clone();
    assert_eq!((census.rows, census.pending), (1, 0), "{census:?}");
    assert_eq!(
        census.unbound.get(&UnboundReason::EvidenceIncomplete),
        Some(&1),
        "{census:?}"
    );
}

/// Invariant 2.3: what an extend deferred is resubmitted ahead of the next
/// delta, so the module is attached on the next pass and then watched.
#[test]
fn deferred_endpoints_are_resubmitted_on_the_next_pass() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.defer_next = 1;
    let (stopped, _) = run(&mut scene, lane, 3);
    let extends: Vec<String> = entries(&log)
        .into_iter()
        .filter(|entry| entry.starts_with("extend["))
        .collect();
    assert_eq!(
        extends,
        ["extend[]", "extend[0,1]", "extend[1]", "extend[]"]
    );
    assert_eq!(stopped.summary.attached, 2);
    assert!(
        matches!(scene.coverage(), UseCoverage::WatchedNoUse { .. }),
        "{:?}",
        scene.coverage()
    );
}

/// Invariant 4.1 (F9): a stop requested before the first pass (a signal
/// during activation) runs zero passes: the host gate latches before any
/// scan, and the owned stop drain still runs.
#[test]
fn a_stop_requested_during_startup_runs_zero_passes() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &|| true,
        now: &Instant::now,
        interval: Duration::from_secs(600),
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let stopped = run_classic(&mut scene, Some(started), &clock, &mut |_, _| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(stopped.summary.passes, 0);
    let log = entries(&log);
    assert!(
        !log.iter()
            .any(|entry| entry == "scan" || entry == "collect"),
        "{log:?}"
    );
    assert!(
        log.iter().any(|entry| entry == "end_capture_coverage"),
        "{log:?}"
    );
    assert!(log.iter().any(|entry| entry == "begin_stop"), "{log:?}");
    assert_eq!(scene.coordinator.passes(), 0);
}

/// Invariant 5: retirement past its budget reads unsettled with a gap; the
/// read, Finish and commit still run, and the capture is handed back for a
/// drop after the output.
#[test]
fn a_missed_retirement_budget_reads_unsettled_with_a_gap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
        panic!("{:?}", stopped.summary.retirement);
    };
    // Two endpoints attached: the 200 ms base and 50 ms for each.
    assert_eq!(stopped.summary.attached, 2);
    assert!(reason.contains("did not detach within 300 ms"), "{reason}");
    assert_eq!(stopped.summary.retirement.label(), "unsettled");
    assert!(
        scene
            .gap_subjects()
            .contains(&"native capture retirement unsettled".to_string()),
        "{:?}",
        scene.gap_subjects()
    );
    let log = entries(&log);
    let tail: Vec<&str> = log.iter().rev().take(5).rev().map(String::as_str).collect();
    assert_eq!(
        tail,
        [
            // Keymeta Task 7 (spec §17.4): the terminal INFO drain
            // stages before the domain finishes.
            "stage:info",
            "stage:finish",
            "gap:native capture retirement unsettled",
            "commit",
            "publish:stop"
        ]
    );
    // The cut over unsettled retirement stays provisional (never
    // terminal) and carries retired=false; the retirement gap above
    // carries the outcome instead.
    assert_eq!(scene.staged_info_terminal.last(), Some(&false));
    assert_eq!(
        scene.staged_info_retired.last(),
        Some(&false),
        "an unsettled terminal cut never claims retirement"
    );
    assert!(!stopped.capture.retired);
}

/// The entries between the retiring notice and the end of coverage: the
/// terminal reads.
fn terminal_reads(log: &[String]) -> Vec<&str> {
    let from = log
        .iter()
        .position(|e| e.starts_with("publish:retiring"))
        .unwrap();
    let to = log
        .iter()
        .position(|e| e == "end_capture_coverage")
        .unwrap();
    log[from + 1..to]
        .iter()
        .map(String::as_str)
        .filter(|e| *e != "service" && *e != "stage:lifecycle")
        .collect()
}

/// C5.2 closure I-1: stop drains the lifecycle ring completely right
/// before the terminal read and forwards each quantum before the coverage
/// ends, so a loss still in the ring is seen before the watch freezes.
#[test]
fn a_stop_drains_the_lifecycle_ring_before_the_terminal_read() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // The pass reads once; then two quanta stop at their record bound.
    lane.undrained_after_reads = Some((1, 2));
    run(&mut scene, lane, 1);
    let log = entries(&log);
    let from = log
        .iter()
        .position(|e| e.starts_with("publish:retiring"))
        .unwrap();
    let to = log
        .iter()
        .position(|e| e == "end_capture_coverage")
        .unwrap();
    assert_eq!(
        log[from + 1..to]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "service",
            "stage:lifecycle",
            "service",
            "stage:lifecycle",
            "service",
            "stage:lifecycle",
            "read",
            "stage:witness"
        ]
    );
}

/// C5.1 carry (C5.2 review): a bounded terminal read that stops mid-sweep
/// proves no clean instant, so stop keeps reading (each read staged before
/// the coverage ends) until a CALLER_USE sweep completes.
#[test]
fn a_stop_keeps_reading_until_the_terminal_sweep_completes() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; reads 2 and 3 stop mid-sweep, read 4 completes.
    lane.partial_reads.extend([2, 3]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(
        terminal_reads(&entries(&log)),
        [
            "read",
            "stage:witness",
            "read",
            "stage:witness",
            "read",
            "stage:witness"
        ]
    );
    assert_eq!(stopped.capture.read_stamps.len(), 5);
}

/// 2-C3: the terminal count refresh happens after `begin_stop`: stop keeps
/// reading (each read staged) until a refresh sweep completes without gaps,
/// so every witnessed row's count gets its last word.
#[test]
fn a_stop_refreshes_counts_after_begin_stop_until_exact() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; read 2 is the pre-stop terminal sweep; reads 3
    // and 4 (after begin_stop) leave the refresh incomplete and gappy, and
    // read 5 exacts it.
    lane.partial_refresh_reads.extend([3]);
    lane.gappy_refresh_reads.extend([4]);
    let count = |count| CountSpec {
        endpoint: 0,
        ticket: TICKET,
        exec: 1,
        count,
    };
    lane.refreshes
        .extend([vec![], vec![], vec![count(9)], vec![count(12)], vec![]]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 5);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        [
            "read",
            "stage:witness",
            "read",
            "stage:witness",
            "read",
            "stage:witness"
        ]
    );
    assert_eq!(scene.staged_counts, [0, 0, 1, 1, 0]);
}

/// The terminal witness is exact only with its first-sight sweep: a
/// post-stop read whose refresh is exact but whose witness stops
/// mid-sweep reads on instead of finishing, so a key inserted behind
/// the pre-stop cursor is enrolled by the restarted traversal.
#[test]
fn a_stop_with_an_incomplete_witness_sweep_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; read 2 is the pre-stop terminal sweep; read 3
    // (after begin_stop) has an exact refresh but an incomplete witness,
    // and read 4 exacts both.
    lane.partial_reads.extend([3]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 4);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the witness-incomplete read stages and the next exact read finishes"
    );
}

/// A post-stop read whose witness completes with gaps reads on
/// like an incomplete one: only a gap-free first-sight sweep is exact.
#[test]
fn a_stop_with_a_gappy_witness_sweep_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 3 (after begin_stop) completes with witness gaps while its
    // refresh is exact; read 4 exacts both.
    lane.gappy_reads.extend([3]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 4);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the gappy read stages and the next exact read finishes"
    );
}

/// When the terminal witness budget expires without a gap-free
/// first-sight sweep, the stop reports the incomplete witness: callers
/// first used just before stop may be missing, never silently exact.
#[test]
fn a_terminal_witness_that_never_completes_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.partial_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    let losses: Vec<&str> = log
        .iter()
        .filter(|entry| entry.starts_with("refresh-loss:"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        losses,
        [
            "refresh-loss:terminal witness sweep incomplete: no gap-free first-sight sweep completed \
          within 500 ms after stop began; callers first used just before stop may be missing"
        ],
        "the stop reports its incomplete terminal witness exactly once: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the incomplete terminal witness demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// A witness sweep that completes with gaps is not exact either: the
/// stop reads on (bounded) and reports when no gap-free first-sight
/// sweep lands.
#[test]
fn a_terminal_witness_with_gaps_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.gappy_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    let losses: Vec<&str> = log
        .iter()
        .filter(|entry| entry.starts_with("refresh-loss:"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        losses,
        [
            "refresh-loss:terminal witness sweep incomplete: no gap-free first-sight sweep completed \
          within 500 ms after stop began; callers first used just before stop may be missing"
        ],
        "the stop reports its gappy terminal witness exactly once: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the gappy terminal witness demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// Both terminal sweeps inexact in the same read is a counted, named
/// gap, never exact: the loss names the refresh sweep and carries the
/// first-sight clause.
#[test]
fn a_terminal_sweep_with_both_traversals_inexact_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.partial_reads.extend(3..=300);
    lane.partial_refresh_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    let losses: Vec<&str> = log
        .iter()
        .filter(|entry| entry.starts_with("refresh-loss:"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        losses,
        [
            "refresh-loss:terminal count refresh incomplete: no gap-free count-refresh sweep completed \
          within 500 ms after stop began; witnessed counts keep their last read as a lower bound; \
          the first-sight sweep was also incomplete"
        ],
        "the stop reports its both-inexact terminal sweep exactly once: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the both-inexact terminal sweep demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// 2-C3: the terminal refresh is bounded: a refresh that never completes
/// stops reading at the budget and the stop goes on.
#[test]
fn a_terminal_refresh_that_never_completes_is_bounded() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // 10 ms reads, partial up to read 300: the 500 ms budget allows ~50.
    lane.partial_refresh_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let (stopped, _) = run(&mut scene, lane, 1);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert!((1..150).contains(&reads), "{reads}");
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
}

/// P1-4: when the terminal refresh budget expires without a gap-free
/// sweep, the stop reports the incomplete refresh: witnessed counts
/// keep their last read as a lower bound, never a fresh terminal word.
/// P1-5 terminal-first: the retained count demotes to lossy, so the
/// terminal observation withholds quiet (a scope gap alone would leave
/// the edge loss-free).
#[test]
fn a_terminal_refresh_that_never_completes_is_reported() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.partial_refresh_reads.extend(3..=300);
    lane.read_delay = Duration::from_millis(10);
    let _ = run(&mut scene, lane, 1);
    let log = entries(&log);
    assert!(
        log.iter()
            .any(|entry| entry.contains("terminal count refresh incomplete")),
        "the stop reports its incomplete terminal refresh: {log:?}"
    );
    assert!(
        matches!(scene.coverage(), UseCoverage::Counted { lossy: true, .. }),
        "the incomplete terminal refresh demotes the retained count: {:?}",
        scene.coverage()
    );
}

/// The terminal exact refresh waits for owed re-sight work: an exact
/// post-stop sweep that stages a row the scene never admitted leaves a
/// re-sight attempt owed, so the stop reads on within its budget
/// instead of finishing at once — the finish files only work the
/// continuations actually attempted.
#[test]
fn a_stop_with_owed_resight_work_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // Read 1 is the pass's; read 2 is the pre-stop terminal sweep;
    // read 3 (after begin_stop) is exact and stages a row for a tgid
    // the scene never admitted, so its re-sight attempt is still
    // owed when the exact sweep lands.
    lane.reads.extend([
        vec![],
        vec![],
        vec![RowSpec {
            endpoint: 0,
            tgid: 4242,
            ticket: TICKET,
        }],
    ]);
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.capture.read_stamps.len(), 4);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the exact read stages the row and the continuation attempts it"
    );
}

/// A host serving canned native receipts: post-stop witness receipts
/// report `decision_owed` from the scripted queue (exhausted, or
/// pre-stop: clear), so the stop-gate twins drive the continuation
/// without a hot scene. (The binder's genuine reporting is pinned at
/// the coordinator level; these twins pin that each driver honors the
/// receipt.)
struct ContinuationHost {
    log: Log,
    set: InventoryAttachSet,
    delta: TargetDelta,
    stopped: bool,
    owed: VecDeque<bool>,
    owed_always: bool,
    finishes: usize,
    refresh_losses: Vec<String>,
}

impl ContinuationHost {
    fn new(log: &Log, owed: Vec<bool>) -> Self {
        Self {
            log: Rc::clone(log),
            set: InventoryAttachSet::new(InventoryBudget::new(32768, 32768 * 8).unwrap()),
            delta: fabricated_delta(0),
            stopped: false,
            owed: owed.into(),
            owed_always: false,
            finishes: 0,
            refresh_losses: Vec::new(),
        }
    }

    fn note(&self, entry: impl Into<String>) {
        self.log.borrow_mut().push(entry.into());
    }
}

impl LaneHost<Pin> for ContinuationHost {
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_extend_receipt(&mut self, _receipt: &ExtendReceipt, _kind: ReceiptKind) {}
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn take_target_delta(&mut self) -> TargetDelta {
        std::mem::take(&mut self.delta)
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.set
    }
    fn stage_native(
        &mut self,
        batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<Pin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        self.note(match &batch {
            NativeBatch::Witness(_) => "stage:witness",
            NativeBatch::Lifecycle(_) => "stage:lifecycle",
            NativeBatch::Finish { .. } => "stage:finish",
            NativeBatch::Semantic(_) => "stage:semantic",
            NativeBatch::Info(_) => "stage:info",
        });
        if matches!(batch, NativeBatch::Finish { .. }) {
            self.finishes += 1;
        }
        let decision_owed = if matches!(batch, NativeBatch::Witness(_)) && self.stopped {
            self.owed_always || self.owed.pop_front().unwrap_or(false)
        } else {
            false
        };
        NativeReceipt {
            decision_owed,
            ..NativeReceipt::default()
        }
    }
    fn end_capture_coverage(&mut self, _at_ns: u64) {
        self.stopped = true;
    }
    fn note_native_lane(&mut self) {}
    fn note_scope_gap(&mut self, _subject: String, _reason: String) {}
    fn note_refresh_loss(&mut self, reason: String) {
        self.note("refresh-loss");
        self.refresh_losses.push(reason);
    }
}

/// The shared terminal-refresh decision: the full truth table over
/// exactness, owed continuation and deadline expiry.
#[test]
fn the_shared_terminal_refresh_step_finishes_only_past_continuation() {
    use TerminalRefreshStep::{FinishExact, ReadOn, RefreshLoss};
    for (exact, owed, expired, expected) in [
        (true, false, false, FinishExact),
        (true, false, true, FinishExact),
        (true, true, false, ReadOn),
        (true, true, true, FinishExact),
        (false, false, false, ReadOn),
        (false, false, true, RefreshLoss),
        (false, true, false, ReadOn),
        (false, true, true, RefreshLoss),
    ] {
        assert_eq!(
            terminal_refresh_step(exact, owed, expired),
            expected,
            "exact={exact} owed={owed} expired={expired}"
        );
    }
}

/// The blocking stop reads past an exact refresh while a covered exit
/// decision is owed: the first exact post-stop read reports its held
/// decision, so the stop reads on for the budgeted retry instead of
/// finishing at once.
#[test]
fn a_stop_with_an_owed_exit_decision_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, vec![true]);
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let _ = started.stop(&mut host);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the exact read reports the held decision and the retry runs: {after:?}"
    );
    assert_eq!(host.finishes, 1, "the retry finishes the domain");
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// The phased stop honors the same continuation: its terminal refresh
/// reads past the first exact sweep while a covered exit decision is
/// owed, through the shared step function.
#[test]
fn a_phased_stop_with_an_owed_exit_decision_reads_past_the_first_exact_refresh() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, vec![true]);
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    loop {
        let now = Instant::now();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(_) => break,
        }
    }
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let after: Vec<&str> = log[stopped_at..]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry == "read" || *entry == "stage:witness")
        .collect();
    assert_eq!(
        after,
        ["read", "stage:witness", "read", "stage:witness"],
        "the exact read reports the held decision and the retry runs: {after:?}"
    );
    assert_eq!(host.finishes, 1, "the retry finishes the domain");
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// An owed exit decision past its deadline finishes exact: the stop
/// reads on past the first exact refresh within its budget, then
/// finishes without a refresh-loss misreport.
#[test]
fn a_stop_with_an_owed_exit_decision_past_its_deadline_finishes_exact() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    host.owed_always = true;
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let _ = started.stop(&mut host);
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert!(
        reads >= 2,
        "the stop reads on past the first exact refresh: {reads}"
    );
    assert_eq!(host.finishes, 1, "the deadline finishes the domain");
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// A phased stop with an owed exit decision past its deadline
/// finishes exact: like the blocking driver, the deadline re-entry
/// consults the last staged sweep through the shared step instead of
/// misreporting a refresh loss after exact sweeps.
#[test]
fn a_phased_stop_with_an_owed_exit_decision_past_its_deadline_finishes_exact() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    host.owed_always = true;
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    // Scripted stop clock: every step decides under the fixture's
    // time, never the wall clock, so the run proves the expiry arm
    // ran however slow the host is.
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                // Advance past the deadline after the first
                // terminal-refresh staging (past begin_stop:
                // pass-time and terminal stages do not count): the
                // cooperative driver then observes the expired
                // deadline on its next step, like a real retained
                // run that yields between steps.
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            // The staging decided under a pre-deadline
                            // clock, so its Stage arm must have yielded
                            // ReadOn: the expiry arm below is the only
                            // decider this run can reach.
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal refresh");
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert_eq!(
        reads, 1,
        "one exact refresh stages, then the deadline re-entry decides: {reads}"
    );
    assert_eq!(host.finishes, 1, "the deadline finishes the domain");
    assert!(
        host.refresh_losses.is_empty(),
        "an exact refresh never reports a loss: {:?}",
        host.refresh_losses
    );
}

/// A phased stop past its deadline still reports the loss when no
/// refresh sweep completed gap-free: the deadline re-entry finishes
/// only on a genuinely exact last sweep.
#[test]
fn a_phased_stop_with_no_exact_refresh_past_its_deadline_reports_the_loss() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    host.owed_always = true;
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    lane.partial_refresh_reads.extend(1..=300);
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    // Scripted stop clock, like the exact twin: the loss below is
    // the deadline re-entry's, never a read-straddling race, however
    // slow the host is.
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                // Advance past the deadline after the first
                // terminal-refresh staging, like the exact twin.
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal refresh");
    let log = entries(&log);
    let stopped_at = log.iter().position(|entry| entry == "begin_stop").unwrap();
    let reads = log[stopped_at..]
        .iter()
        .filter(|entry| *entry == "read")
        .count();
    assert_eq!(
        reads, 1,
        "one inexact refresh stages, then the deadline re-entry decides: {reads}"
    );
    assert_eq!(host.finishes, 1, "the deadline finishes the domain");
    assert_eq!(
        host.refresh_losses.len(),
        1,
        "an inexact refresh reports its loss exactly once: {:?}",
        host.refresh_losses
    );
}

/// A phased stop with no exact witness past its deadline still reports
/// the loss: the deadline re-entry finishes only on a genuinely exact
/// last sweep, witness and refresh alike.
#[test]
fn a_phased_stop_with_no_exact_witness_past_its_deadline_reports_the_loss() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    // Pre-stop sweeps stay exact, so the stop reaches its terminal
    // phase; every post-stop read stays witness-inexact.
    lane.post_stop_partial_witness = true;
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal witness");
    assert_eq!(
        host.refresh_losses,
        [
            "terminal witness sweep incomplete: no gap-free first-sight sweep completed within 50 ms \
          after stop began; callers first used just before stop may be missing"
        ],
        "an inexact witness reports its loss exactly once: {:?}",
        host.refresh_losses
    );
}

/// A phased stop with no exact sweep of either traversal past its
/// deadline reports the both-inexact loss: the deadline re-entry names
/// the refresh sweep and carries the first-sight clause.
#[test]
fn a_phased_stop_with_both_traversals_inexact_reports_the_loss() {
    let log = Log::default();
    let mut host = ContinuationHost::new(&log, Vec::new());
    let mut lane = ScriptedLane::new(&log);
    lane.read_delay = Duration::from_millis(10);
    // Pre-stop sweeps stay exact; every post-stop read stays inexact in
    // both traversals (witness via the stopping flag, refresh from the
    // first post-stop read index on).
    lane.post_stop_partial_witness = true;
    lane.partial_refresh_reads.extend(2..=300);
    let bounded = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut host, bounded, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut host);
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let t0 = Instant::now();
    let scripted = std::cell::Cell::new(t0);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &|| scripted.get(),
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    let mut advanced = false;
    loop {
        let now = scripted.get();
        match stop.step(&mut host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                if !advanced {
                    let logged = entries(&log);
                    if let Some(stopped_at) = logged.iter().position(|entry| entry == "begin_stop")
                    {
                        let refresh_stages = logged[stopped_at..]
                            .iter()
                            .filter(|entry| *entry == "stage:witness")
                            .count();
                        if refresh_stages >= 1 {
                            assert!(
                                matches!(stop.phase, NativeStopPhase::PostWitness),
                                "the first staging reads on for the expiry arm"
                            );
                            scripted.set(t0 + Duration::from_millis(100));
                            advanced = true;
                        }
                    }
                }
            }
            NativeStopProgress::Stopped(_) => break,
        }
    }
    assert!(advanced, "the run staged its terminal sweep");
    assert_eq!(
        host.refresh_losses,
        [
            "terminal count refresh incomplete: no gap-free count-refresh sweep completed within 50 ms \
          after stop began; witnessed counts keep their last read as a lower bound; the \
          first-sight sweep was also incomplete"
        ],
        "a both-inexact sweep reports its loss exactly once: {:?}",
        host.refresh_losses
    );
}

/// The terminal sweep is bounded: a sweep that never completes stops
/// reading at the budget and the stop goes on (its reads are not clean).
#[test]
fn a_terminal_sweep_that_never_completes_is_bounded() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    // 10 ms reads, partial up to read 300: the 500 ms budget allows ~50.
    lane.partial_reads.extend(2..=300);
    lane.read_delay = Duration::from_millis(10);
    let (stopped, _) = run(&mut scene, lane, 1);
    let reads = terminal_reads(&entries(&log)).len() / 2;
    assert!((1..150).contains(&reads), "{reads}");
    assert!(matches!(stopped.summary.retirement, Retirement::Closed(_)));
}

/// Each Singles link pays its own kernel detach (about 73 ms on host 7.0,
/// 68 links in 4.9 s), so the budget grows with the attached endpoints —
/// but the report never waits more than `PRE_OUTPUT_RETIREMENT_WAIT`
/// (R-C51-4); the rest of the detach runs after the report.
#[test]
fn the_retirement_budget_grows_with_the_attached_endpoints_up_to_its_cap() {
    let windows = LaneWindows::PROVISIONAL;
    let singles = |links| RetirementLoad {
        backend: AttachBackend::Singles,
        links,
        endpoints: links,
    };
    assert_eq!(PRE_OUTPUT_RETIREMENT_WAIT, Duration::from_secs(10));
    assert_eq!(
        windows.retirement_budget(singles(0)),
        Duration::from_secs(5)
    );
    assert_eq!(
        windows.retirement_budget(singles(8)),
        Duration::from_millis(6_200)
    );
    assert_eq!(
        windows.retirement_budget(singles(68)),
        PRE_OUTPUT_RETIREMENT_WAIT
    );
    assert_eq!(
        windows.retirement_budget(singles(usize::MAX)),
        PRE_OUTPUT_RETIREMENT_WAIT
    );
}

/// C5.11: Multi's share is per group link plus each member's walk, so a
/// system scope of hundreds of endpoints in a few groups budgets seconds,
/// not the cap; the same endpoints as Singles links reach the cap.
#[test]
fn the_multi_retirement_budget_counts_group_links_and_member_walks() {
    let windows = LaneWindows::PROVISIONAL;
    let multi = RetirementLoad {
        backend: AttachBackend::Multi,
        links: 12,
        endpoints: 400,
    };
    // 5 s + 12 x 100 ms + 400 x 10 ms = 10.2 s, capped.
    assert_eq!(windows.retirement_budget(multi), PRE_OUTPUT_RETIREMENT_WAIT);
    let small = RetirementLoad {
        backend: AttachBackend::Multi,
        links: 3,
        endpoints: 68,
    };
    assert_eq!(
        windows.retirement_budget(small),
        Duration::from_millis(5_000 + 300 + 680)
    );
    let as_singles = RetirementLoad {
        backend: AttachBackend::Singles,
        links: 70,
        endpoints: 68,
    };
    assert_eq!(
        windows.retirement_budget(as_singles),
        PRE_OUTPUT_RETIREMENT_WAIT
    );
}

/// R-C51-4: the report is written first, the immediate exit on a second
/// signal is armed next, and only then does an unsettled retirement's
/// blocking detach run, between two progress lines.
#[test]
fn the_report_is_written_before_the_blocking_detach() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.summary.retirement.label(), "unsettled");
    log.borrow_mut().clear();
    let note = |entry: &str| log.borrow_mut().push(entry.to_string());
    let code = finish_native(
        Some(stopped),
        |summary| {
            assert_eq!(summary.unwrap().retirement.label(), "unsettled");
            note("report");
            7
        },
        &|| {
            note("armed");
            false
        },
        &mut |line| {
            note(if line.contains("detached") {
                "progress:done"
            } else {
                "progress:start"
            })
        },
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(code, 7);
    assert_eq!(
        entries(&log),
        ["report", "armed", "progress:start", "drop", "progress:done"]
    );
}

/// A pass callback failure still gets one bounded native stop and terminal
/// read. Later stop-publication failures cannot replace the first error or
/// drop the unsettled capture before the caller's final sinks.
#[test]
fn failed_pass_publication_retains_native_stop_for_final_sinks() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut publications = Vec::new();
    let outcome =
        run_classic_finalizing(&mut scene, Some(started), &clock, None, &mut |_, point| {
            let stage = match point {
                Publish::Pass { .. } => "pass",
                Publish::Retiring { .. } => "retiring",
                Publish::Stop { .. } => "stop",
            };
            publications.push(stage);
            Err(anyhow!("{stage} publication failed"))
        });
    assert_eq!(
        outcome.error.unwrap().to_string(),
        "pass publication failed"
    );
    assert_eq!(publications, ["pass", "retiring", "stop"]);
    let captured = entries(&log);
    assert_eq!(captured.iter().filter(|entry| *entry == "scan").count(), 1);
    assert_eq!(
        captured
            .iter()
            .filter(|entry| *entry == "begin_stop")
            .count(),
        1
    );
    assert!(captured.iter().any(|entry| entry == "stage:finish"));
    assert!(!captured.iter().any(|entry| entry == "drop"));
    let stopped = outcome
        .stopped
        .expect("native ownership survives the error");
    log.borrow_mut().clear();
    finish_native(
        Some(stopped),
        |_| {
            log.borrow_mut().push("report".into());
            log.borrow_mut().push("diagnostics".into());
        },
        &|| {
            log.borrow_mut().push("armed".into());
            false
        },
        &mut |_| {},
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(entries(&log), ["report", "diagnostics", "armed", "drop"]);
}

/// Live-lane twin of the pass-0 abandonment: the collection wedges on an
/// unserviced gate (the lane's `serviced` tap stays `None`, so no tick
/// releases it), Ctrl-C lands mid-collection, and the run abandons with
/// the exact gap while the lane still retires — retiring and stop
/// markers, one terminal commit, exactly one host stop. The gate's 5 s
/// timeout bounds even the regression path: a lost abandonment fails on
/// elapsed (the first gate timeout at 5 s) instead of hanging the suite.
#[test]
fn wedged_live_lane_collection_abandons_with_retirement_and_one_host_stop() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let (_never_serviced, gate) = mpsc::channel();
    scene.collect_gate = Some((gate, 1));
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Deterministic Ctrl-C: the run reaches its wedged pass-0 collection
    // in microseconds (no sleeps on that path), so a 100 ms delay always
    // lands mid-collection, far inside the 5 s gate.
    let stopper = std::thread::spawn({
        let stop_flag = std::sync::Arc::clone(&stop_flag);
        move || {
            std::thread::sleep(Duration::from_millis(100));
            stop_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let clock = LoopClock {
        deadline: None,
        stop: &|| stop_flag.load(std::sync::atomic::Ordering::SeqCst),
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::from_millis(1),
    };
    let mut publications = Vec::new();
    let start = Instant::now();
    let outcome =
        run_classic_finalizing(&mut scene, Some(started), &clock, None, &mut |_, point| {
            publications.push(match point {
                Publish::Pass { .. } => "pass",
                Publish::Retiring { .. } => "retiring",
                Publish::Stop { .. } => "stop",
            });
            Ok(())
        });
    let elapsed = start.elapsed();
    stopper.join().expect("the stopper joins");
    assert!(
        elapsed < Duration::from_secs(4),
        "the wedged live-lane run abandons before the 5 s gate ({elapsed:?})"
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(
        publications,
        ["retiring", "stop"],
        "the abandoned pass publishes no pass marker"
    );
    let gaps = scene.coordinator.registry().gaps();
    let abandoned: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "collection abandoned (wedged worker)")
        .collect();
    assert_eq!(abandoned.len(), 1, "exactly one abandonment gap: {gaps:?}");
    assert_eq!(
        abandoned[0].reason,
        "operator stop during pass 0 collection; the worker was still running \
         after the 1s abandon grace, so this pass was abandoned",
        "the exact abandonment reason"
    );
    let captured = entries(&log);
    assert_eq!(
        captured.iter().filter(|entry| *entry == "collect").count(),
        1,
        "pass 0 collected once: {captured:?}"
    );
    assert!(
        !captured.iter().any(|entry| *entry == "scan"),
        "the abandoned pass never applies: {captured:?}"
    );
    assert_eq!(
        captured.iter().filter(|entry| *entry == "commit").count(),
        1,
        "the terminal commit publishes the abandonment gap: {captured:?}"
    );
    assert_eq!(scene.stops, 1, "the host stops exactly once");
    assert!(
        captured.iter().any(|entry| entry == "begin_stop"),
        "the live lane stops: {captured:?}"
    );
    assert!(
        captured.iter().any(|entry| entry == "poll"),
        "the live lane retires: {captured:?}"
    );
}

#[test]
fn failed_pass_application_still_reads_terminal_state_and_keeps_first_error() {
    struct FailedDriver<'a>(&'a mut Scene);
    impl PassDriver<Pin> for FailedDriver<'_> {
        type Host = Scene;
        fn host(&mut self) -> &mut Scene {
            self.0
        }
        fn collector(&mut self) -> CollectJob {
            self.0.collector()
        }
        fn apply(
            &mut self,
            _: CollectedPass,
            _: &mut dyn NativeIdentity<Pin>,
            _: u64,
        ) -> Result<PassReport> {
            self.0.note("apply:failed");
            Err(anyhow!("first application error"))
        }
        fn commit(&mut self, _: bool) -> Result<()> {
            self.0.note("commit:failed");
            Err(anyhow!("later terminal commit error"))
        }
        fn on_tick(&mut self) {}
    }
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let outcome = run_classic_finalizing(
        &mut FailedDriver(&mut scene),
        Some(started),
        &clock,
        None,
        &mut |_, _| Ok(()),
    );
    assert_eq!(
        outcome.error.unwrap().to_string(),
        "first application error"
    );
    assert!(outcome.stopped.is_some());
    let captured = entries(&log);
    assert_eq!(
        captured
            .iter()
            .filter(|entry| *entry == "apply:failed")
            .count(),
        1
    );
    assert_eq!(
        captured
            .iter()
            .filter(|entry| *entry == "commit:failed")
            .count(),
        1
    );
    assert!(captured.iter().any(|entry| entry == "stage:finish"));
    assert!(!captured.iter().any(|entry| entry == "drop"));
}

#[test]
#[should_panic(expected = "stop before any pass after activation")]
fn zero_pass_successful_stop_keeps_the_full_pass_guard() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let started = NativeLane::start(ScriptedLane::new(&log), &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.stop(&mut scene);
}

#[test]
fn zero_pass_prologue_failure_still_finishes_terminal_reads() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let started = NativeLane::start(ScriptedLane::new(&log), &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut publications = Vec::new();
    let outcome = run_classic_finalizing(
        &mut scene,
        Some(started),
        &clock,
        Some(anyhow!("started append failure")),
        &mut |_, point| {
            publications.push(match point {
                Publish::Retiring { .. } => "retiring",
                Publish::Stop { .. } => "stop",
                Publish::Pass { .. } => "pass",
            });
            Ok(())
        },
    );
    assert_eq!(outcome.error.unwrap().to_string(), "started append failure");
    assert_eq!(publications, ["retiring", "stop"]);
    let stopped = outcome.stopped.unwrap();
    assert_eq!(stopped.summary.passes, 0);
    let captured = entries(&log);
    assert!(
        !captured
            .iter()
            .any(|entry| entry == "collect" || entry == "scan")
    );
    assert!(captured.iter().any(|entry| entry == "stage:finish"));
    assert!(!captured.iter().any(|entry| entry == "drop"));
    log.borrow_mut().clear();
    finish_native(
        Some(stopped),
        |_| log.borrow_mut().push("outputs".into()),
        &|| {
            log.borrow_mut().push("armed".into());
            false
        },
        &mut |_| {},
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(entries(&log), ["outputs", "armed", "drop"]);
}

#[test]
fn failed_output_attempt_arms_escape_before_detach() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    log.borrow_mut().clear();
    let result = finish_native(
        Some(stopped),
        |_| {
            log.borrow_mut().push("output:failed".into());
            Err::<(), _>("sink failed")
        },
        &|| {
            log.borrow_mut().push("armed".into());
            false
        },
        &mut |line| log.borrow_mut().push(line),
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(result, Err("sink failed"));
    let entries = entries(&log);
    assert_eq!(&entries[..2], ["output:failed", "armed"]);
    assert!(
        !entries
            .iter()
            .any(|line| line.contains("report written") || line.contains("report saved")),
        "{entries:?}"
    );
    assert!(entries[2].contains("detaching"));
    assert_eq!(entries[3], "drop");
    assert!(entries[4].contains("detached"));
}

/// Exercise the real native stop publication, then the shared output
/// finalizer: a final-pass append failure retires only its event writer.
#[test]
fn stop_event_failure_keeps_native_cleanup_report_and_stdout() {
    use crate::inventory::{EventLogState, StreamState, emit_stop_events, finish_output};
    use crate::inventory_events::{EventFault, EventWriter, started_payload};
    use crate::inventory_present::Presentation;
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
    let attempts = Rc::new(RefCell::new(Vec::new()));
    writer.fault = Some(EventFault {
        kind: "pass_committed",
        final_pass_only: true,
        after_ended: false,
        attempts: attempts.clone(),
    });
    let now = now_ns();
    let initial = Presentation::capture(&scene.coordinator, "system", now, now, 0);
    writer
        .append("started", started_payload("system", now, &initial), now)
        .unwrap();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let scans = log.clone();
    let stop = || scans.borrow().iter().any(|entry| entry == "scan");
    let clock = LoopClock {
        deadline: None,
        stop: &stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let stopped = run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            if let Publish::Stop { events, now_ns } = point {
                scene.note("publish:stop");
                let view = Presentation::capture(
                    &scene.coordinator,
                    "system",
                    now,
                    now_ns,
                    scene.coordinator.passes(),
                );
                let error = stream.attempt("stop publication", |writer| {
                    emit_stop_events(
                        writer,
                        &mut state,
                        events,
                        scene.coordinator.passes(),
                        &view,
                        now_ns,
                    )
                });
                assert!(error.unwrap().contains("event log stop publication"));
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(stream.first_error().is_some());
    assert!(
        stream
            .attempt("must stay retired", |_| panic!(
                "retired event writer reused"
            ))
            .is_none()
    );
    let view = Presentation::capture(
        &scene.coordinator,
        "system",
        now,
        now_ns(),
        scene.coordinator.passes(),
    );
    let mut stdout = Vec::new();
    let outcome = finish_native(
        stopped,
        |summary| {
            finish_output(
                Some(crate::output::AtomicFile::create(&report).unwrap()),
                &mut stream,
                &mut state,
                &view,
                true,
                false,
                &mut crate::inventory_output::WriterStdout(&mut stdout),
                summary,
                None,
            )
        },
        &|| {
            log.borrow_mut().push("armed".into());
            false
        },
        &mut |_| {},
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(outcome.exit_code(), 1);
    assert_eq!(std::fs::read(report).unwrap(), stdout);
    assert!(log.borrow().iter().any(|entry| entry == "publish:stop"));
    let entries = entries(&log);
    assert!(
        entries.iter().position(|entry| entry == "armed").unwrap()
            < entries.iter().position(|entry| entry == "drop").unwrap()
    );
    assert_eq!(
        attempts
            .borrow()
            .iter()
            .filter(|kind| *kind == "pass_committed")
            .count(),
        1
    );
    assert!(!attempts.borrow().iter().any(|kind| kind == "ended"));
}

/// A closed retirement has nothing left to detach: no progress lines.
#[test]
fn a_closed_retirement_reports_without_a_detach_phase() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let (stopped, _) = run(&mut scene, lane, 1);
    log.borrow_mut().clear();
    let note = |entry: &str| log.borrow_mut().push(entry.to_string());
    finish_native(
        Some(stopped),
        |_| note("report"),
        &|| {
            note("armed");
            false
        },
        &mut |_| note("progress"),
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(entries(&log), ["report", "armed", "drop"]);
}

/// The post-report progress lines for an unsettled retirement with
/// `attached` endpoints on `backend`.
fn detach_lines_for(backend: LaneBackend, attached: usize, stop_seen: bool) -> Vec<String> {
    let log = Log::default();
    let stopped = Stopped {
        events: Vec::new(),
        summary: LaneSummary {
            retirement: Retirement::Unsettled("the probes did not detach within 10000 ms".into()),
            backend,
            passes: 2,
            attached,
            failed: 0,
            lifecycle: LifecycleTally::default(),
            lifecycle_high_water_bytes: None,
        },
        capture: ScriptedLane::new(&log),
    };
    let mut lines = Vec::new();
    finish_native(
        Some(stopped),
        |_| {},
        &|| stop_seen,
        &mut |line| lines.push(line),
        |stopped| {
            drop(stopped);
            ExitRelease::Reclaimed
        },
    );
    lines
}

/// The unsettled Singles detach line states the remaining wait as an
/// upper bound in plain English and offers the stop-waiting exit: the
/// reference run's 4683 links read "up to about 6 minutes".
#[test]
fn unsettled_singles_detach_line_estimates_remaining_minutes() {
    assert_eq!(
        detach_lines_for(LaneBackend::singles(), 4683, true),
        [
            "p11scope: output attempts finished; detaching the remaining native probes of \
             4683 endpoints, up to about 6 minutes remaining (press Ctrl-C again to stop waiting; \
             the kernel may still take this long to release the probes)",
            "p11scope: native probes detached",
        ]
    );
}

/// The estimate renders seconds below a minute and a half, minutes
/// below an hour and a half, and hours past that, with a singular
/// for one second only: the round-half-up 90 thresholds leave
/// minutes == 1 and hours == 1 unreachable.
#[test]
fn unsettled_singles_detach_estimate_renders_plain_durations() {
    for (attached, duration) in [
        (0, "about 0 seconds"),
        (1, "about 1 second"),
        (1101, "about 89 seconds"),
        (1125, "about 2 minutes"),
        (4683, "about 6 minutes"),
        (67125, "about 2 hours"),
    ] {
        let lines = detach_lines_for(LaneBackend::singles(), attached, true);
        assert_eq!(lines.len(), 2, "attached={attached}: {lines:?}");
        assert!(
            lines[0].contains(&format!("{duration} remaining")),
            "attached={attached}: {lines:?}"
        );
    }
}

/// Multi carries no estimate for lack of a measured per-link rate
/// (its detach can still outlast the report under load): the unsettled
/// line keeps the endpoint count and the stop-waiting exit.
#[test]
fn unsettled_multi_detach_line_carries_no_estimate() {
    assert_eq!(
        detach_lines_for(
            LaneBackend {
                selection: BackendSelection::Multi,
                backend: AttachBackend::Multi,
                fallback: None,
                scope_filter: ScopeFilter::None,
            },
            20167,
            true,
        ),
        [
            "p11scope: output attempts finished; detaching the remaining native probes of \
             20167 endpoints (press Ctrl-C again to stop waiting; \
             the kernel releases the remaining probes on exit)",
            "p11scope: native probes detached",
        ]
    );
}

/// The detach hint matches the stop count: `again` after a counted
/// stop, `twice` after a `--duration` end whose first signal is only
/// counted. Both backends, exact lines.
#[test]
fn unsettled_detach_hint_names_again_or_twice() {
    assert_eq!(
        detach_lines_for(LaneBackend::singles(), 4683, false),
        [
            "p11scope: output attempts finished; detaching the remaining native probes of \
             4683 endpoints, up to about 6 minutes remaining (press Ctrl-C twice to stop waiting; \
             the kernel may still take this long to release the probes)",
            "p11scope: native probes detached",
        ]
    );
    assert_eq!(
        detach_lines_for(
            LaneBackend {
                selection: BackendSelection::Multi,
                backend: AttachBackend::Multi,
                fallback: None,
                scope_filter: ScopeFilter::None,
            },
            20167,
            false,
        ),
        [
            "p11scope: output attempts finished; detaching the remaining native probes of \
             20167 endpoints (press Ctrl-C twice to stop waiting; \
             the kernel releases the remaining probes on exit)",
            "p11scope: native probes detached",
        ]
    );
}

/// The child half of the second-signal test: inert unless its parent sets
/// the environment.
#[test]
fn stop_flag_child_exits_on_the_armed_signal() {
    if std::env::var_os("P11SCOPE_STOPFLAG_CHILD").is_none() {
        return;
    }
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGINT) };
    // Positive control: before arming, a signal only requests the stop.
    assert!(flag.stopped());
    println!("FIRST_SIGNAL_STOPPED");
    flag.note_outputs_attempted();
    // SAFETY: as above.
    unsafe { libc::raise(libc::SIGTERM) };
    println!("SURVIVED_SECOND_SIGNAL");
    std::process::exit(0);
}

/// R-C51-4: once the report is written, a second SIGINT/SIGTERM ends the
/// process at once (128 + signal), whatever the drop is still doing.
#[test]
fn after_the_report_a_second_signal_exits_at_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "inventory_capture::tests::stop_flag_child_exits_on_the_armed_signal",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("P11SCOPE_STOPFLAG_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FIRST_SIGNAL_STOPPED"), "{stdout}");
    assert!(!stdout.contains("SURVIVED_SECOND_SIGNAL"), "{stdout}");
    assert_eq!(
        output.status.code(),
        Some(128 + libc::SIGTERM),
        "{output:?}"
    );
}

/// The child half of the duration-end test: inert unless its parent
/// sets the environment. A run that ended on `--duration` (no stop
/// counted) arms the detach, takes one SIGTERM, and must survive to
/// exit with the report's own code.
#[test]
fn stop_flag_child_first_signal_after_duration_end_keeps_report_code() {
    if std::env::var_os("P11SCOPE_STOPFLAG_FIRST_SURVIVES").is_none() {
        return;
    }
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    flag.note_outputs_attempted();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGTERM) };
    assert!(flag.stopped());
    println!("FIRST_SIGNAL_SURVIVED");
    std::process::exit(7);
}

/// Audit test 5: after a `--duration` end, the first SIGTERM during
/// the detach is counted, not fatal — the exit code is the report's
/// own, never 128 + signal.
#[test]
fn first_signal_during_detach_keeps_the_report_code() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "inventory_capture::tests::stop_flag_child_first_signal_after_duration_end_keeps_report_code",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("P11SCOPE_STOPFLAG_FIRST_SURVIVES", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FIRST_SIGNAL_SURVIVED"), "{stdout}");
    assert_eq!(output.status.code(), Some(7), "{output:?}");
}

/// The child half of the two-during-detach test: inert unless its
/// parent sets the environment. A duration-ended run takes two
/// SIGTERMs during the detach; the second one stops the wait.
#[test]
fn stop_flag_child_second_signal_during_detach_exits() {
    if std::env::var_os("P11SCOPE_STOPFLAG_TWO_DURING_DETACH").is_none() {
        return;
    }
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    flag.note_outputs_attempted();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGTERM) };
    assert!(flag.stopped());
    println!("FIRST_SIGNAL_SURVIVED");
    // SAFETY: as above.
    unsafe { libc::raise(libc::SIGTERM) };
    println!("SURVIVED_SECOND_SIGNAL");
    std::process::exit(0);
}

/// The second stop during the detach still stops the userspace wait
/// at once (128 + signal), even when the run ended on `--duration`.
#[test]
fn second_signal_during_detach_exits_at_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "inventory_capture::tests::stop_flag_child_second_signal_during_detach_exits",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("P11SCOPE_STOPFLAG_TWO_DURING_DETACH", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FIRST_SIGNAL_SURVIVED"), "{stdout}");
    assert!(!stdout.contains("SURVIVED_SECOND_SIGNAL"), "{stdout}");
    assert_eq!(
        output.status.code(),
        Some(128 + libc::SIGTERM),
        "{output:?}"
    );
}

/// The actual generic loop and finalizer consume the same Retiring action as
/// the production classic/dashboard callbacks. A delivery inside that action
/// must not be absorbed by a boundary captured after native stop returns.
fn native_output_boundary_control(
    dashboard: bool,
    key_stop: bool,
    before: usize,
    during: bool,
    with_sinks: bool,
) {
    use crate::inventory::{
        EventLogState, StreamState, begin_scan_stdout, finish_output, retiring_stdout,
    };
    use crate::inventory_output::{FdStdout, FinalStdout, StdoutResult};
    use std::cell::Cell;
    use std::os::fd::AsRawFd;
    struct Recorded<'a> {
        inner: FdStdout<'a>,
        log: Log,
        sinks: Option<(std::path::PathBuf, std::path::PathBuf)>,
    }
    impl FinalStdout for Recorded<'_> {
        fn begin_finalization(&mut self) {
            self.log.borrow_mut().push("stdout:begin".into());
            self.inner.begin_finalization();
        }
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.log.borrow_mut().push("stdout:attempt".into());
            if let Some((report, events)) = &self.sinks {
                assert_eq!(
                    std::fs::read(report).unwrap(),
                    bytes,
                    "requested report was not committed before stdout cancellation/acquisition"
                );
                assert!(
                    std::fs::read_to_string(events)
                        .unwrap()
                        .lines()
                        .any(
                            |line| serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                                == "ended"
                        ),
                    "requested event completion was not attempted before stdout"
                );
            }
            self.inner.write_document(bytes)
        }
    }
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let lane = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let delivered = Cell::new(0);
    let key = Cell::new(false);
    let stop = || delivered.get() > 0 || key.get();
    let clock = LoopClock {
        deadline: (!key_stop && before == 0).then(Instant::now),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let file = tempfile::NamedTempFile::new().unwrap();
    let count = || delivered.get();
    let sinks = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        sinks.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let report = sinks.path().join("report.json");
    let events = sinks.path().join("events.jsonl");
    let mut stdout = Recorded {
        inner: FdStdout::new(file.as_raw_fd(), &count),
        log: log.clone(),
        sinks: with_sinks.then(|| (report.clone(), events.clone())),
    };
    let stopped = run_classic(
        &mut scene,
        Some(lane),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => {
                    delivered.set(before);
                    key.set(key_stop);
                    scene.note("publish:pass");
                }
                Publish::Retiring { .. } => {
                    scene.note("publish:retiring");
                    retiring_stdout(&mut stdout, || {
                        scene.note(if dashboard {
                            "restore"
                        } else {
                            "classic-notice"
                        });
                        if during {
                            delivered.set(1);
                            scene.note("delivery:acknowledged-1");
                        }
                    });
                }
                Publish::Stop { .. } => {
                    scene.note("publish:stop");
                    assert_eq!(delivered.get(), if during { 1 } else { before });
                }
            }
            Ok(())
        },
    )
    .unwrap();
    begin_scan_stdout(&mut stdout, stopped.is_some());
    let now = now_ns();
    let view =
        crate::inventory_present::Presentation::capture(&scene.coordinator, "system", now, now, 1);
    let sink = with_sinks.then(|| crate::output::AtomicFile::create(&report).unwrap());
    let writer = with_sinks
        .then(|| crate::inventory_events::EventWriter::create(&events, 1 << 20, 2).unwrap());
    let outcome = finish_native(
        stopped,
        |summary| {
            let outcome = finish_output(
                sink,
                &mut EventLogState::new(writer),
                &mut StreamState::new(),
                &view,
                true,
                false,
                &mut stdout,
                summary,
                None,
            );
            log.borrow_mut().push("output:result".into());
            outcome
        },
        &|| {
            log.borrow_mut().push("armed".into());
            false
        },
        &mut |_| {},
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    let cancelled = during || before == 2;
    assert_eq!(
        outcome.exit_code(),
        i32::from(cancelled),
        "{outcome:?}; {:?}",
        entries(&log)
    );
    assert_eq!(outcome.stdout_cancelled(), cancelled, "{outcome:?}");
    let bytes = std::fs::read(file.path()).unwrap();
    if cancelled {
        assert!(
            bytes.is_empty(),
            "cancelled output accepted a late document"
        );
    } else {
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(document["observation"]["lane"], "native");
    }
    let entries = entries(&log);
    let at = |name| entries.iter().position(|entry| entry == name).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.as_str() == "stdout:begin")
            .count(),
        1
    );
    assert!(
        at("stdout:begin")
            < at(if dashboard {
                "restore"
            } else {
                "classic-notice"
            })
    );
    assert!(at("stdout:begin") < at("begin_stop"));
    assert!(at("begin_stop") < at("publish:stop"));
    assert!(at("publish:stop") < at("stdout:attempt"));
    assert!(at("output:result") < at("armed") && at("armed") < at("drop"));
}

#[test]
fn native_signal_during_retiring_cancels_stdout() {
    for dashboard in [false, true] {
        for key in [false, true] {
            native_output_boundary_control(dashboard, key, 0, true, false);
        }
    }
}

#[test]
fn native_first_capture_stop_signal_preserves_stdout() {
    for dashboard in [false, true] {
        native_output_boundary_control(dashboard, false, 1, false, false);
    }
}

#[test]
fn native_second_delivery_before_retiring_cancels_stdout() {
    for dashboard in [false, true] {
        native_output_boundary_control(dashboard, false, 2, false, false);
    }
}

#[test]
fn native_retiring_signal_preserves_requested_event_and_report() {
    for dashboard in [false, true] {
        for key in [false, true] {
            native_output_boundary_control(dashboard, key, 0, true, true);
        }
        native_output_boundary_control(dashboard, false, 1, false, true);
    }
}

#[test]
fn stop_flag_counts_distinct_deliveries_child() {
    if std::env::var_os("P11SCOPE_COUNT_CHILD").is_none() {
        return;
    }
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    assert_eq!(flag.signal_count(), 0);
    for (signal, expected) in [(libc::SIGINT, 1), (libc::SIGTERM, 2), (libc::SIGHUP, 2)] {
        unsafe {
            libc::raise(signal);
        }
        assert_eq!(
            flag.signal_count(),
            expected,
            "delivered-handler count lost a distinct signal"
        );
        assert!(flag.stopped());
    }
}

#[test]
fn distinct_stop_deliveries_saturate_without_arming_force_exit() {
    struct Owned(std::process::Child);
    impl Drop for Owned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut child = Owned(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inventory_capture::tests::stop_flag_counts_distinct_deliveries_child",
                "--nocapture",
            ])
            .env("P11SCOPE_COUNT_CHILD", "1")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            panic!("owned signal-count child watchdog");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(status.success(), "delivered-count child failed: {status}");
}

/// The auto fallback seam: a refused activation hands the capture back and
/// the coordinator forgets the coverage, so the run is the scan lane again.
#[test]
fn a_refused_activation_hands_back_the_capture_and_forgets_coverage() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.refuse_activation = true;
    let Err((mut lane, reason)) = NativeLane::start(lane, &mut scene, windows(), None) else {
        panic!("a refused activation must not start the lane");
    };
    assert!(reason.contains("scripted activation refusal"), "{reason}");
    assert_eq!(
        entries(&log),
        [
            "begin_capture_coverage",
            "extend[]",
            "abandon_capture_coverage"
        ]
    );
    retire_refused(&mut lane, Duration::from_millis(50));
    assert!(lane.retired);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    run_classic(&mut scene, none, &clock, &mut |_, _| Ok(())).unwrap();
    assert_eq!(
        scene.coverage(),
        UseCoverage::Unknown(UnknownReason::ScanOnly)
    );
}

/// The scan lane runs the same loop with no native call at all.
#[test]
fn the_scan_lane_makes_no_native_call() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    let stopped = run_classic(&mut scene, none, &clock, &mut |scene: &mut Scene, _| {
        scene.note("publish");
        Ok(())
    })
    .unwrap();
    assert!(stopped.is_none());
    assert_eq!(entries(&log), ["collect", "scan", "commit", "publish"]);
}

/// Invariant 3: between passes each tick drains one discovery quantum and
/// stages it at once.
#[test]
fn ticks_between_passes_stage_each_discovery_quantum() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::from_millis(40),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, _| {
            scene.note("publish:pass");
            Ok(())
        },
    )
    .unwrap();
    let log = entries(&log);
    let first = log
        .iter()
        .position(|entry| entry == "publish:pass")
        .unwrap();
    let second = log.iter().rposition(|entry| entry == "collect").unwrap();
    let between = &log[first + 1..second];
    assert!(between.len() >= 4, "{between:?}");
    for pair in between.chunks(2) {
        assert_eq!(pair, ["service", "stage:lifecycle"], "{between:?}");
    }
}

/// C5.3: the dashboard draws on the loop's own service ticks, each after
/// the lane's quantum is staged, so the native lane runs under the
/// dashboard exactly as on the classic path: the passes and the stop keep
/// the contract order, and every tick still services the ring first.
#[test]
fn the_display_ticks_after_each_lane_service_without_reordering_it() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Completed passes stop after publication (F9): counting scans
    // would fire during the second apply and skip its extension.
    let publishes = {
        let log = Rc::clone(&log);
        move || {
            log.borrow()
                .iter()
                .filter(|entry| *entry == "publish:pass")
                .count()
        }
    };
    let stop = move || publishes() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::from_millis(40),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => scene.note("publish:pass"),
                Publish::Retiring {
                    attached, budget, ..
                } => scene.note(format!(
                    "publish:retiring {attached} {}",
                    budget.as_millis()
                )),
                Publish::Stop { .. } => scene.note("publish:stop"),
            }
            Ok(())
        },
    )
    .unwrap();
    let log = entries(&log);
    let first = log
        .iter()
        .position(|entry| entry == "publish:pass")
        .unwrap();
    let second = log.iter().rposition(|entry| entry == "scan").unwrap();
    // A pass's collection entry (C5.7) belongs to the pass, not the ticks.
    let between: Vec<&str> = log[first + 1..second]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry != "collect")
        .collect();
    assert!(between.len() >= 6, "{between:?}");
    for tick in between.chunks(3) {
        assert_eq!(
            tick,
            ["service", "stage:lifecycle", "display"],
            "{between:?}"
        );
    }
    // Without the display's entries the run is the classic contract order.
    let classic: Vec<String> = log
        .iter()
        .filter(|entry| !matches!(entry.as_str(), "display" | "service" | "stage:lifecycle"))
        .cloned()
        .collect();
    let mut expected: Vec<String> = STARTUP.map(String::from).to_vec();
    for extend in ["extend[0,1]", "extend[]"] {
        expected.extend(pass(extend));
    }
    expected.extend(STOP.map(String::from));
    expected.push("drop".into());
    expected.retain(|entry| !matches!(entry.as_str(), "service" | "stage:lifecycle"));
    assert_eq!(classic, expected);
    // The stop never draws: the display is given back before it.
    let retiring = log
        .iter()
        .position(|entry| entry.starts_with("publish:retiring"))
        .unwrap();
    assert!(!log[retiring..].iter().any(|entry| entry == "display"));
}

/// The scan lane's dashboard still draws on every tick.
#[test]
fn the_display_ticks_in_the_scan_lane_too() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::from_millis(30),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    run_classic(&mut scene, none, &clock, &mut |scene: &mut Scene, _| {
        scene.note("publish");
        Ok(())
    })
    .unwrap();
    let log = entries(&log);
    let first = log.iter().position(|entry| entry == "publish").unwrap();
    let second = log.iter().rposition(|entry| entry == "scan").unwrap();
    // A pass's collection entry (C5.7) belongs to the pass, not the ticks.
    let between: Vec<&str> = log[first + 1..second]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry != "collect")
        .collect();
    assert!(between.len() >= 2, "{log:?}");
    assert!(between.iter().all(|entry| *entry == "display"), "{log:?}");
}

/// C5.3 with C5.7: while a pass collects, each collection tick services the
/// lifecycle ring first and only then lets the dashboard draw.
#[test]
fn the_ring_is_serviced_before_the_display_while_a_pass_collects() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    let mut lane = ScriptedLane::new(&log);
    let (serviced, gate) = mpsc::channel();
    lane.serviced = Some(serviced);
    scene.collect_gate = Some((gate, 3));
    run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
    let log = entries(&log);
    let collect = log.iter().position(|entry| entry == "collect").unwrap();
    let scan = log.iter().position(|entry| entry == "scan").unwrap();
    let during = &log[collect + 1..scan];
    assert!(during.len() >= 6, "{log:?}");
    for tick in during.chunks(2) {
        assert_eq!(tick, ["service", "display"], "{log:?}");
    }
}

#[test]
fn active_lane_handle_reaches_every_poll_and_collection_tick() {
    // The pass loop threads the active lane's acquisition handle
    // into every commit poll and collection tick; an inactive lane
    // forwards no handle anywhere.
    for active in [true, false] {
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let mut lane = ScriptedLane::new(&log);
        let domain = lane.domain();
        lane.acquisition = Some(ScriptedAcquisition::new(domain));
        lane.acquisition_active = active;
        let (serviced, gate) = mpsc::channel();
        lane.serviced = Some(serviced);
        scene.collect_gate = Some((gate, 3));
        run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
        let expected = active.then_some(domain);
        assert!(
            !scene.poll_acquisitions.is_empty(),
            "the commit poll recorded its handle (active={active})"
        );
        assert!(
            scene.poll_acquisitions.iter().all(|seen| *seen == expected),
            "every poll forwards the lane state (active={active}): {:?}",
            scene.poll_acquisitions
        );
        assert!(
            scene.tick_acquisitions.len() >= 3,
            "the gated collection ticked (active={active}): {:?}",
            scene.tick_acquisitions
        );
        assert!(
            scene.tick_acquisitions.iter().all(|seen| *seen == expected),
            "every tick forwards the lane state (active={active}): {:?}",
            scene.tick_acquisitions
        );
    }
}

#[test]
fn scan_lane_polls_forward_no_acquisition() {
    // With no native lane at all, commit polls still run and carry
    // no handle: handle-less is an explicit `None`, never a stale
    // or invented acquisition.
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    let stopped = run_classic(&mut scene, none, &clock, &mut |_, _| Ok(())).unwrap();
    assert!(stopped.is_none());
    assert_eq!(scene.poll_acquisitions, [None]);
}

#[test]
fn native_jobs_share_the_retained_owner_between_ring_and_display() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    scene.native_service_ticks = true;
    let mut lane = ScriptedLane::new(&log);
    let (serviced, gate) = mpsc::channel();
    lane.serviced = Some(serviced);
    scene.collect_gate = Some((gate, 3));
    run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
    let log = entries(&log);
    let collect = log.iter().position(|entry| entry == "collect").unwrap();
    let scan = log.iter().position(|entry| entry == "scan").unwrap();
    let during = &log[collect + 1..scan];
    assert!(
        during.len() >= 9,
        "the gated real collection must service three times: {log:?}"
    );
    for tick in during.chunks(3) {
        assert_eq!(tick, ["service", "native-service", "display"], "{log:?}");
    }
    let retiring = log
        .iter()
        .position(|entry| entry.starts_with("publish:retiring"))
        .unwrap();
    assert!(
        !log[retiring..]
            .iter()
            .any(|entry| entry == "native-service")
    );
}

#[test]
fn native_jobs_receive_explicit_unavailability_in_scan_ticks() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    scene.native_service_ticks = true;
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::from_millis(30),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    run_classic(&mut scene, none, &clock, &mut |scene: &mut Scene, _| {
        scene.note("publish");
        Ok(())
    })
    .unwrap();
    let log = entries(&log);
    let first = log.iter().position(|entry| entry == "publish").unwrap();
    let second = log.iter().rposition(|entry| entry == "scan").unwrap();
    let between: Vec<&str> = log[first + 1..second]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry != "collect")
        .collect();
    assert!(between.len() >= 4, "{log:?}");
    for tick in between.chunks(2) {
        assert_eq!(tick, ["native-unavailable", "display"], "{log:?}");
    }
    assert!(!log.iter().any(|entry| entry == "native-service"));
}

/// C5.3: the tick schedule is fixed-rate: a tick's own work (the draw after
/// the ring's service) does not move the next tick later, and a tick that
/// overran a whole period makes the next one due at once.
#[test]
fn a_tick_schedule_keeps_its_rate_through_the_work_of_a_tick() {
    let start = Instant::now();
    let period = Duration::from_millis(10);
    let mut schedule = TickSchedule::starting(start, period);
    assert_eq!(schedule.wait(start), period);
    // The tick due at 10 ms ran until 13 ms: the next is due at 20 ms.
    schedule.advance(start + Duration::from_millis(13));
    assert_eq!(
        schedule.wait(start + Duration::from_millis(13)),
        Duration::from_millis(7)
    );
    // The tick due at 20 ms ran until 45 ms: the next is due at once.
    schedule.advance(start + Duration::from_millis(45));
    assert_eq!(
        schedule.wait(start + Duration::from_millis(45)),
        Duration::ZERO
    );
    // And the one after keeps the period from there.
    schedule.advance(start + Duration::from_millis(46));
    assert_eq!(
        schedule.wait(start + Duration::from_millis(46)),
        Duration::from_millis(9)
    );
}

/// C5.3: a slow draw inside each collection tick (15 ms of a 20 ms tick)
/// does not slow the ring's service cadence: over a 400 ms collection the
/// ring is serviced about every 20 ms (about 19 times), not every 35 ms
/// (about 11 times) as a schedule restarted after each tick's work would.
#[test]
fn a_slow_draw_never_delays_the_ring_service_while_a_pass_collects() {
    let mut starts = Vec::new();
    collect_off_thread(
        || std::thread::sleep(Duration::from_millis(400)),
        Duration::from_millis(20),
        &mut || {
            starts.push(Instant::now());
            // The draw that follows the ring's service.
            std::thread::sleep(Duration::from_millis(15));
        },
    );
    // Judge the typical spacing between services, not the count: a loaded
    // host can oversleep any single tick, but only a schedule restarted
    // after each tick's work spaces services by the period plus the draw
    // (about 35 ms) as a rule. The fixed-rate schedule keeps about 20 ms.
    assert!(
        starts.len() >= 5,
        "the ring was serviced {} times",
        starts.len()
    );
    let mut gaps: Vec<Duration> = starts.windows(2).map(|w| w[1] - w[0]).collect();
    gaps.sort();
    let median = gaps[gaps.len() / 2];
    assert!(
        median < Duration::from_millis(30),
        "median service spacing {median:?} over {} services",
        starts.len()
    );
}

/// Ruling D1: a run whose watches cannot be proven (a foreign PID
/// namespace) marks coverage unproven from activation on: witnesses still
/// bind, but no edge ever reads watched.
#[test]
fn a_lossy_start_never_claims_a_watch() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(
        lane,
        &mut scene,
        windows(),
        Some("scripted foreign pid namespace".into()),
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(&mut scene, Some(started), &clock, &mut |_, _| Ok(())).unwrap();
    assert!(
        matches!(
            scene.coverage(),
            UseCoverage::Unknown(UnknownReason::Loss(ref reason))
                if reason.contains("scripted foreign pid namespace")
        ),
        "{:?}",
        scene.coverage()
    );
    assert!(entries(&log).contains(&"note_capture_custody".to_string()));
}

/// The native lane's stop re-projection: an edge whose first projection fell
/// in a pass whose health was unproven (so no coverage note reached it then),
/// but whose endpoints attached with proven health by stop, reads watched —
/// never `scan_only`, and no longer `not_attached`. (Historical test name:
/// the `not_attached` pin predates the stop re-projection.)
#[test]
fn an_edge_no_coverage_note_reached_reads_not_attached_in_the_native_lane() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.source.spawn(8, 800);
    scene.joiner = Some((8, 800, 2));
    let mut lane = ScriptedLane::new(&log);
    lane.unproven_reads = 1;
    run(&mut scene, lane, 2);
    // Controller ruling (round 3): 4e38345da replays the withheld projection
    // with the final attach state at stop, so this fully attached edge reads
    // watched. The stamps ride the wall clock, so pin the state structurally.
    let UseCoverage::WatchedNoUse { since_ns, until_ns } = scene.coverage_of(8) else {
        panic!("{:?}", scene.coverage_of(8));
    };
    let until = until_ns.expect("the stop freezes the watch");
    assert!(since_ns <= until, "{since_ns} {until}");
}

/// C5.7 (ruling D8), the threading boundary: the pass's collection runs on
/// a worker while the loop services the lifecycle ring. The gated
/// collection cannot finish until the ring was serviced three times while
/// it ran (servicing only between passes fails it). Nothing is staged
/// while it runs; the held quanta stage after the scan applied and the
/// extend receipt, ahead of the pass's own quantum, and every quantum ever
/// drained stages exactly once, in drain order.
#[test]
fn the_ring_is_serviced_while_a_pass_collects_and_staged_after_its_scan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    let (serviced, gate) = mpsc::channel();
    lane.serviced = Some(serviced);
    scene.collect_gate = Some((gate, 3));
    let drained = Rc::clone(&lane.service_stamps);
    run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
    let log = entries(&log);
    let collect = log.iter().position(|entry| entry == "collect").unwrap();
    let scan = log.iter().position(|entry| entry == "scan").unwrap();
    let during = &log[collect + 1..scan];
    assert!(during.len() >= 3, "{log:?}");
    assert!(during.iter().all(|entry| entry == "service"), "{log:?}");
    let after_scan = &log[scan..];
    let mut expected: Vec<String> = [
        "scan",
        "take_target_delta",
        "extend[0,1]",
        "note_extend_receipt",
    ]
    .map(String::from)
    .to_vec();
    expected.extend(std::iter::repeat_n(
        "stage:lifecycle".to_string(),
        during.len(),
    ));
    expected.extend(["service", "stage:lifecycle", "read"].map(String::from));
    assert_eq!(
        &after_scan[..expected.len()],
        expected.as_slice(),
        "{log:?}"
    );
    assert_eq!(scene.staged_lifecycle, *drained.borrow());
}

/// C5.7: collection ticks hold at most `held_records` drained records, a
/// strict bound: each quantum is capped at the room left, and past the
/// bound they drain nothing (the ring keeps the rest, and the kernel counts
/// what it cannot hold). The held quanta stage with the pass, which frees
/// the bound.
#[test]
fn collection_ticks_hold_at_most_the_record_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.records_per_service = 2;
    let windows = LaneWindows {
        held_records: 3,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..5 {
        started.collecting_tick(true);
        assert!(started.held_records <= 3, "{}", started.held_records);
    }
    let services = |log: &Log| {
        log.borrow()
            .iter()
            .filter(|entry| *entry == "service")
            .count()
    };
    // Two records, then the one record of room left, then nothing.
    assert_eq!(services(&log), 2);
    assert_eq!(started.held_records, 3);
    assert!(!entries(&log).contains(&"stage:lifecycle".to_string()));
    started.after_pass(&mut scene);
    assert_eq!(scene.staged_lifecycle.len(), 3, "two held, one serviced");
    // Staging frees the bound.
    started.collecting_tick(true);
    assert_eq!(services(&log), 4);
}

/// C5.7 (Sol F4): a quiet capture's slow collection cannot grow the held
/// batches without bound. Empty quanta charge zero records but each batch
/// shell costs memory, so past the batch bound the ticks drain nothing
/// (the ring keeps the rest) — otherwise every 10 ms tick would add one
/// more batch shell for the whole collection.
#[test]
fn quiet_collection_holds_at_most_the_batch_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    // `records_per_service` stays 0: a quiet capture drains empty quanta.
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let bound = windows().held_batches;
    for _ in 0..20_000 {
        started.collecting_tick(true);
        assert!(
            started.held.len() <= bound,
            "quiet collection holds {} batches",
            started.held.len()
        );
    }
    assert_eq!(
        LaneWindows::PROVISIONAL.held_batches,
        65_536,
        "the shell budget pins the default"
    );
}

/// C5.7 (Sol F4): the batch bound engages like the record bound — past
/// it the ticks drain nothing (the ring keeps the rest, and the kernel
/// counts what it cannot hold) — and staging with the pass frees it.
#[test]
fn collection_ticks_hold_at_most_the_batch_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let windows = LaneWindows {
        held_batches: 3,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..5 {
        started.collecting_tick(true);
        assert!(started.held.len() <= 3, "{}", started.held.len());
    }
    let services = |log: &Log| {
        log.borrow()
            .iter()
            .filter(|entry| *entry == "service")
            .count()
    };
    // Three empty quanta, then nothing: the ring keeps the rest.
    assert_eq!(services(&log), 3);
    assert_eq!(started.held.len(), 3);
    assert_eq!(started.held_records, 0, "empty quanta charge zero records");
    assert!(!entries(&log).contains(&"stage:lifecycle".to_string()));
    started.after_pass(&mut scene);
    assert_eq!(scene.staged_lifecycle.len(), 4, "three held, one serviced");
    // Staging frees the bound.
    started.collecting_tick(true);
    assert_eq!(services(&log), 5);
}

/// C5.7: one collection tick drains quantum after quantum while each stops
/// at its record bound (the ring still holds more), until the held bound
/// stops it; the last quantum takes only the room left.
#[test]
fn a_collection_tick_drains_full_quanta_until_the_held_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.records_per_service = 1000;
    let windows = LaneWindows {
        held_records: 600,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.collecting_tick(true);
    // 256 + 256 + the 88 records of room left.
    let services = entries(&log)
        .iter()
        .filter(|entry| *entry == "service")
        .count();
    assert_eq!(services, 3);
    assert_eq!((started.held_records, started.tally.records), (600, 600));
}

/// D1: an INFO burst spread over a slow collection drains tick by
/// tick into held batches. Staged plus counted loss plus the ring
/// remainder equals produced, and loss is zero within the held cap.
/// The staged sequence pins the order: the ticks' held batches in
/// drain order, then the pass's fresh quantum.
#[test]
fn d1_collecting_ticks_drain_info_bursts_without_ring_loss() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..50 {
        started.capture.arrive_info(20);
        started.collecting_tick(true);
    }
    started.after_pass(&mut scene);
    let staged: usize = scene.staged_info_records.iter().sum();
    let capture = &started.capture;
    assert_eq!(capture.info_produced, 1000);
    assert_eq!(staged, 1000, "every arrival stages: {staged}");
    assert_eq!(
        capture.info_ring_loss, 0,
        "no ring loss within the held cap"
    );
    assert_eq!(
        staged as u64 + capture.info_ring_loss + capture.info_ring.len() as u64,
        capture.info_produced,
        "staged plus loss plus ring remainder equals produced"
    );
    let mut sequence = vec![20usize; 50];
    sequence.push(0);
    assert_eq!(
        scene.staged_info_records, sequence,
        "held batches in drain order, then the fresh quantum"
    );
}

/// D1 over-cap twin: a burst past the shared held-record cap stops
/// the tick drain at the cap; the ring keeps what it holds and the
/// overflow is counted exactly.
#[test]
fn d1_info_overflow_past_the_held_cap_is_counted_exactly() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let windows = LaneWindows {
        held_records: 100,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..50 {
        started.capture.arrive_info(20);
        started.collecting_tick(true);
    }
    started.after_pass(&mut scene);
    let staged: usize = scene.staged_info_records.iter().sum();
    let capture = &started.capture;
    // Five ticks hold 20 records each, then the shared record cap
    // stops the drain; the 400-record ring keeps 400 and drops 500;
    // the pass stages the 100 held plus a fresh 256-quantum.
    assert_eq!(capture.info_produced, 1000);
    assert_eq!(staged, 356, "held plus the fresh quantum: {staged}");
    assert_eq!(capture.info_ring_loss, 500, "the exact counted overflow");
    assert_eq!(
        staged as u64 + capture.info_ring_loss + capture.info_ring.len() as u64,
        capture.info_produced,
        "staged plus loss plus ring remainder equals produced"
    );
}

/// D1: INFO the ticks held stages after the terminal witnesses,
/// ahead of the terminal cut. One held row is witness-bound: its
/// caller settles only in the terminal witness, so it binds when
/// staged after it (NB1) and refuses with `info_caller_unavailable`
/// when staged before.
#[test]
fn d1_stop_stages_held_info_before_the_terminal_cut() {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_TOKEN;
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    // The first pass reads no rows; the stop's terminal witness
    // settles the caller's binding, and the held INFO row below
    // names it.
    lane.reads.push_back(Vec::new());
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Pass 1, manually: discover + admit + attach the fixture (like
    // run()'s first pass), without consuming the stop's witness row,
    // so the binding still settles only in the terminal witness.
    let job = scene.collector();
    let catalog = match job {
        CollectJob::Legacy { job: run, .. } => run().expect("fixture catalog collects"),
        _ => unreachable!("the scene collects legacy"),
    };
    let collected = CollectedPass::Legacy(Ok(Box::new(catalog)));
    scene
        .apply(collected, started.identity(), now_ns())
        .expect("pass applies");
    started.extend_targets(&mut scene);
    scene.commit(false).expect("pass commits");
    started.after_pass(&mut scene);
    let endpoint = started.capture.attached[0].id.0;
    let bound = info_record_bytes(
        INFO_KIND_TOKEN,
        &scripted_token_struct(),
        endpoint,
        TICKET,
        1,
        3,
        0,
    );
    let mut arrivals = vec![bound];
    arrivals.extend(std::iter::repeat_n([0xAB; 176], 29));
    started.capture.arrive_info_records(arrivals);
    started.collecting_tick(true);
    started.collecting_tick(true);
    let stop = started
        .into_finite_stop(NativeStopDisposition::Error, None)
        .ok()
        .expect("the error disposition is always admissible");
    let keep_running = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(60)),
        stop: &keep_running,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut stop = stop;
    let mut steps = 0u32;
    let _stopped = loop {
        steps += 1;
        assert!(steps <= 10_000, "the cooperative stop finishes its phases");
        let now = Instant::now();
        match stop.step(&mut scene, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => stop = next,
            NativeStopProgress::Stopped(stopped) => break stopped,
        }
    };
    assert_eq!(
        scene.staged_info_records,
        [0, 30, 0],
        "the pass quantum, the held batch, then the terminal cut: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, true],
        "only the terminal cut marks terminal: {:?}",
        scene.staged_info_terminal
    );
    let (_, observations) = scene.coordinator.provider_info_snapshot();
    assert_eq!(
        observations.tokens.len(),
        1,
        "the witness-bound row binds: {:?}",
        observations.tokens
    );
    assert_eq!(observations.tokens[0].slot, 3);
    assert_eq!(
        observations.gaps.caller_unavailable, 0,
        "no caller-unavailable refusal: {:?}",
        observations.gaps
    );
}

/// D1: the blocking stop stages tick-held INFO ahead of its
/// terminal cut, like the cooperative stop.
#[test]
fn d1_blocking_stop_stages_held_info_before_its_terminal_cut() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut scene);
    started.capture.arrive_info(30);
    started.collecting_tick(true);
    let _stopped = started.stop(&mut scene);
    assert_eq!(
        scene.staged_info_records,
        [0, 30, 0],
        "the pass quantum, the held batch, then the terminal cut: {:?}",
        scene.staged_info_records
    );
    assert_eq!(
        scene.staged_info_terminal,
        [false, false, true],
        "only the terminal cut marks terminal: {:?}",
        scene.staged_info_terminal
    );
}

/// D1: lifecycle and INFO shells share the held-batches cap in
/// both directions: either side stops once their combined shells
/// reach it.
#[test]
fn d1_lifecycle_and_info_share_the_batch_cap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.info_ring_cap = Some(400);
    let windows = LaneWindows {
        held_batches: 3,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Tick 1 holds a lifecycle shell and an INFO shell; tick 2 holds
    // one more lifecycle shell while INFO skips; tick 3 holds
    // nothing: three shells are held.
    for _ in 0..3 {
        started.capture.arrive_info(20);
        started.collecting_tick(true);
    }
    assert_eq!(started.held.len(), 2, "lifecycle stops at the shared cap");
    assert_eq!(started.held_info.len(), 1, "INFO stops at the shared cap");
    assert_eq!(started.held_info[0].records.len(), 20);
    started.after_pass(&mut scene);
    let staged: usize = scene.staged_info_records.iter().sum();
    assert_eq!(staged, 60, "20 held plus the fresh 40-quantum: {staged}");
    let capture = &started.capture;
    assert_eq!(capture.info_ring_loss, 0);
    assert_eq!(
        staged as u64 + capture.info_ring_loss + capture.info_ring.len() as u64,
        capture.info_produced,
    );
}

/// NB5: the retained-loop hold quantum respects the combined
/// lifecycle-plus-INFO shells: with the batch cap already held in
/// INFO, it drains nothing; with room, it drains one lifecycle
/// quantum.
#[test]
fn hold_native_quantum_skips_when_info_holds_the_batch_cap() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let windows = LaneWindows {
        held_batches: 1,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // One INFO shell held (as a collection tick would): a batch the
    // content rule actually retains, not an empty shell the tick
    // would have dropped.
    let mut held = InfoBatch::empty(started.capture.domain);
    held.malformed = 1;
    held.complete = false;
    assert!(
        super::NativeLane::<ScriptedLane>::info_quantum_holds(&held),
        "the test's held batch passes the content rule"
    );
    started.held_info.push(held);
    let rows = started.windows.discovery_records;
    let deadline = Instant::now() + Duration::from_secs(60);
    assert!(
        !hold_native_quantum(&mut started, rows, deadline),
        "the combined shells already reach the cap"
    );
    assert!(started.held.is_empty(), "nothing drains past the cap");
    // Healthy twin: with room, one lifecycle quantum drains.
    started.held_info.clear();
    started.held_records = 0;
    assert!(
        hold_native_quantum(&mut started, rows, deadline),
        "room drains one quantum"
    );
    assert_eq!(started.held.len(), 1);
}

/// D1: ticks on a quiet capture service the INFO ring but hold no
/// batches: empty complete quanta stay out of the held cap, so the
/// lifecycle bounds behave exactly as before.
#[test]
fn d1_quiet_ticks_hold_no_info_batches() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let serviced = started.capture.info_windows.borrow().len();
    for _ in 0..5 {
        started.collecting_tick(true);
    }
    assert_eq!(
        started.capture.info_windows.borrow().len(),
        serviced + 5,
        "every tick services the INFO ring"
    );
    assert!(
        started.held_info.is_empty(),
        "empty quanta hold no INFO shells"
    );
}

/// C5.7 (review M-1): collection-time drains are counted like any other:
/// their records, a failed quantum (which also grants a recovery rescan),
/// and they stage with the pass. `observation.lifecycle` is public, so
/// each field is pinned.
#[test]
fn collection_time_drains_are_counted_and_a_failed_one_grants_a_rescan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.records_per_service = 3;
    lane.failed_services = HashSet::from([2]);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Service 1 drains 3 records; service 2 fails (its 3 records still
    // count as dequeued) and ends the tick; service 3 drains 3 more.
    started.collecting_tick(true);
    started.collecting_tick(true);
    started.collecting_tick(true);
    assert_eq!(
        started.tally,
        LifecycleTally {
            records: 9,
            failed_quanta: 1,
            ..LifecycleTally::default()
        }
    );
    assert!(started.take_recovery_rescan(), "a failed quantum is a loss");
    started.after_pass(&mut scene);
    assert_eq!(scene.staged_lifecycle.len(), 4, "three held, one serviced");
}

/// FB-R5 (review M-1): a malformed-record rise is a loss: counted, and it
/// grants a recovery rescan; an unchanged count grants nothing.
#[test]
fn a_malformed_record_rise_is_counted_and_grants_a_rescan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.malformed = VecDeque::from([0, 2, 2]);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(&mut scene);
    assert!(!started.take_recovery_rescan());
    started.after_pass(&mut scene);
    assert_eq!(started.tally.malformed, 2);
    assert!(started.take_recovery_rescan());
    started.after_pass(&mut scene);
    assert!(
        !started.take_recovery_rescan(),
        "no rescan follows a rescan"
    );
    started.after_pass(&mut scene);
    assert!(!started.take_recovery_rescan(), "no new loss, no new grant");
    assert_eq!(started.tally.malformed, 2);
}

/// Runs the scripted lane under `clock`; the stop is `stop_after` scans.
fn run_clocked(
    scene: &mut Scene,
    lane: ScriptedLane,
    stop_after: usize,
    interval: Duration,
    deadline: Duration,
) -> Stopped<ScriptedLane> {
    let started = NativeLane::start(lane, scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let scans = {
        let log = Rc::clone(&scene.log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= stop_after;
    let clock = LoopClock {
        deadline: Some(Instant::now() + deadline),
        stop: &stop,
        now: &Instant::now,
        interval,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(scene, Some(started), &clock, &mut |_, _| Ok(()))
        .unwrap()
        .unwrap()
}

/// FB-R5: a lifecycle loss starts the next pass at once (a recovery
/// rescan) instead of waiting out the interval; the tally counts the loss
/// and the rescan. Without the rescan the hour-long interval holds the
/// second pass past the deadline.
#[test]
fn a_lifecycle_loss_starts_the_next_pass_at_once() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([4]);
    let stopped = run_clocked(
        &mut scene,
        lane,
        2,
        Duration::from_secs(3600),
        Duration::from_secs(3),
    );
    assert_eq!(stopped.summary.passes, 2);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (4, 1),
        "{tally:?}"
    );
    // Every quantum the lane drained is counted (none carried records).
    assert_eq!(tally.records, 0);
}

/// FB-R5 (review M-1 N1): one loss grants one rescan for the whole run; a
/// steady loss count never re-arms it, so later passes keep the interval.
#[test]
fn one_loss_grants_one_recovery_rescan_for_the_run() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([4]);
    let stopped = run_clocked(
        &mut scene,
        lane,
        5,
        Duration::ZERO,
        Duration::from_secs(600),
    );
    assert_eq!(stopped.summary.passes, 5);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (4, 1),
        "{tally:?}"
    );
}

/// Review L-2: `recovery_rescans` counts passes that started; a rescan
/// granted just before the stop never ran and is not counted.
#[test]
fn a_rescan_granted_before_the_stop_is_not_counted() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([4]);
    let stopped = run_clocked(
        &mut scene,
        lane,
        1,
        Duration::from_secs(3600),
        Duration::from_secs(600),
    );
    assert_eq!(stopped.summary.passes, 1);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (4, 0),
        "{tally:?}"
    );
}

/// FB-R5, the bound: a recovery rescan is never followed by another, so a
/// host that loses records on every pass rescans early at most every
/// second pass; a later loss after a normal pass is granted again.
#[test]
fn recovery_rescans_never_follow_each_other() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.ring_loss = VecDeque::from([1, 2, 3, 4, 5]);
    lane.records_per_service = 2;
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let mut granted = Vec::new();
    for _ in 0..5 {
        started.after_pass(&mut scene);
        let grant = started.take_recovery_rescan();
        if grant {
            started.begin_recovery_rescan();
        }
        granted.push(grant);
    }
    assert_eq!(granted, [true, false, true, false, true]);
    let stopped = started.stop(&mut scene);
    let tally = stopped.summary.lifecycle;
    assert_eq!(
        (tally.ring_loss, tally.recovery_rescans),
        (5, 3),
        "{tally:?}"
    );
    let services = entries(&log)
        .iter()
        .filter(|entry| *entry == "service")
        .count() as u64;
    assert_eq!(tally.records, 2 * services);
    assert_eq!((tally.malformed, tally.failed_quanta), (0, 0));
}

/// C5.7: a worker that panics resumes its panic on the loop's thread
/// (never a silent empty pass), and its value otherwise crosses back.
#[test]
fn the_collection_worker_hands_back_its_value_or_its_panic() {
    let mut ticks = 0;
    assert_eq!(
        collect_off_thread(|| 7, Duration::from_millis(1), &mut || ticks += 1),
        7
    );
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        collect_off_thread(
            || -> u32 { panic!("scripted collection panic") },
            Duration::from_millis(1),
            &mut || {},
        )
    }))
    .unwrap_err();
    assert_eq!(
        panic.downcast_ref::<&str>().copied(),
        Some("scripted collection panic")
    );
}

// ---- C5.11: backend selection and disclosure --------------------------------

mod cgroup_backend_selection {
    use super::*;
    use crate::inventory_capture::{MultiScopeProbe, prepare_scoped_on_backend};
    use std::sync::Arc;

    #[test]
    fn cgroup_multi_retry_uses_general_probe_and_the_same_retained_root() {
        let tree = tempfile::tempdir().unwrap();
        let selected = tree.path().join("selected");
        std::fs::create_dir(&selected).unwrap();
        let saved = crate::scope::cgroup(&selected).unwrap();
        let crate::attach::Scope::Cgroup { dir: original, .. } = &saved else {
            unreachable!()
        };
        let original = Arc::clone(original);
        let scope = CaptureScope::cgroup(saved).unwrap();
        let tried = RefCell::new(Vec::new());
        let probes = RefCell::new(Vec::new());
        let (prepared, chosen) = prepare_scoped_on_backend(
            Ok(crate::attach::MultiCapableHost::for_test()),
            BackendSelection::Auto,
            &scope,
            |probe| {
                probes.borrow_mut().push(probe);
                assert_eq!(probe, MultiScopeProbe::General);
                Ok(())
            },
            |attempt, backend| {
                let CaptureScope::Cgroup(cgroup) = attempt else {
                    panic!("scope changed")
                };
                assert!(Arc::ptr_eq(&original, cgroup.root()));
                tried.borrow_mut().push(backend);
                if backend == AttachBackend::Multi {
                    std::fs::rename(&selected, tree.path().join("held-original")).unwrap();
                    std::fs::create_dir(&selected).unwrap();
                    return Err(anyhow!("scripted Multi refusal"));
                }
                Ok(cgroup)
            },
        )
        .unwrap();
        assert_eq!(probes.into_inner(), [MultiScopeProbe::General]);
        assert_eq!(
            tried.into_inner(),
            [AttachBackend::Multi, AttachBackend::Singles]
        );
        assert!(Arc::ptr_eq(&original, prepared.root()));
        assert_eq!(chosen.scope_filter.label(), Some("bpf-cgroup"));
        assert_eq!(chosen.backend, AttachBackend::Singles);
    }

    #[test]
    fn cgroup_singles_does_not_probe_and_keeps_cgroup_filter() {
        let tree = tempfile::tempdir().unwrap();
        let scope = CaptureScope::cgroup(crate::scope::cgroup(tree.path()).unwrap()).unwrap();
        let (_, chosen) = prepare_scoped_on_backend(
            Ok(crate::attach::MultiCapableHost::for_test()),
            BackendSelection::Singles,
            &scope,
            |_| panic!("Singles must not probe"),
            |attempt, backend| {
                assert_eq!(backend, AttachBackend::Singles);
                assert_eq!(attempt.scope_coverage(), CaptureScopeCoverage::Cgroup);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(chosen.scope_filter, ScopeFilter::BpfCgroup);
    }

    #[test]
    fn cgroup_forced_multi_never_tries_singles_after_refusal() {
        let tree = tempfile::tempdir().unwrap();
        let scope = CaptureScope::cgroup(crate::scope::cgroup(tree.path()).unwrap()).unwrap();
        let tried = RefCell::new(Vec::new());
        let outcome = prepare_scoped_on_backend(
            Ok(crate::attach::MultiCapableHost::for_test()),
            BackendSelection::Multi,
            &scope,
            |probe| {
                assert_eq!(probe, MultiScopeProbe::General);
                Ok(())
            },
            |attempt, backend| {
                assert_eq!(attempt.scope_coverage(), CaptureScopeCoverage::Cgroup);
                tried.borrow_mut().push(backend);
                Err::<(), _>(anyhow!("scripted forced refusal"))
            },
        );
        assert!(outcome.is_err());
        assert_eq!(tried.into_inner(), [AttachBackend::Multi]);
    }
}

mod backend_selection {
    use crate::attach::{AttachBackend, BackendSelection};
    use crate::inventory_capture::{LaneBackend, prepare_on_backend};
    use anyhow::anyhow;
    use std::cell::RefCell;

    /// Runs the resolution with a scripted probe and preparation, and
    /// returns the outcome plus every backend a preparation was tried on.
    fn resolve(
        selection: BackendSelection,
        probe: Result<(), &str>,
        multi_prepares: bool,
    ) -> (anyhow::Result<LaneBackend>, Vec<AttachBackend>, bool) {
        let tried = RefCell::new(Vec::new());
        let probed = RefCell::new(false);
        let outcome = prepare_on_backend(
            selection,
            || {
                *probed.borrow_mut() = true;
                probe.map_err(String::from)
            },
            |backend| {
                tried.borrow_mut().push(backend);
                if backend == AttachBackend::Multi && !multi_prepares {
                    return Err(anyhow!("multi load refused"));
                }
                Ok(backend)
            },
        )
        .map(|(prepared, chosen)| {
            assert_eq!(
                prepared, chosen.backend,
                "the prepared backend is disclosed"
            );
            chosen
        });
        (outcome, tried.into_inner(), probed.into_inner())
    }

    #[test]
    fn auto_on_a_multi_kernel_attaches_multi_after_a_linking_probe() {
        let (chosen, tried, probed) = resolve(BackendSelection::Auto, Ok(()), true);
        let chosen = chosen.unwrap();
        assert_eq!(chosen.backend, AttachBackend::Multi);
        assert_eq!(chosen.mechanism(), "uprobe-multi");
        assert_eq!(chosen.selection_label(), "auto");
        assert_eq!(chosen.fallback, None);
        assert!(probed);
        assert_eq!(
            tried,
            [AttachBackend::Multi],
            "no Singles object was loaded"
        );
    }

    #[test]
    fn auto_falls_back_to_singles_for_the_whole_capture_when_the_probe_fails() {
        let (chosen, tried, _) = resolve(BackendSelection::Auto, Err("EOPNOTSUPP"), true);
        let chosen = chosen.unwrap();
        assert_eq!(chosen.backend, AttachBackend::Singles);
        assert_eq!(chosen.mechanism(), "per-offset");
        assert!(
            chosen
                .fallback
                .as_deref()
                .is_some_and(|reason| reason.contains("functional probe failed: EOPNOTSUPP")),
            "{chosen:?}"
        );
        assert_eq!(tried, [AttachBackend::Singles], "Multi was never loaded");
    }

    #[test]
    fn auto_retries_a_failed_multi_preparation_once_on_singles() {
        let (chosen, tried, _) = resolve(BackendSelection::Auto, Ok(()), false);
        let chosen = chosen.unwrap();
        assert_eq!(chosen.backend, AttachBackend::Singles);
        assert!(
            chosen
                .fallback
                .as_deref()
                .is_some_and(|reason| reason.contains("multi load refused"))
        );
        assert_eq!(tried, [AttachBackend::Multi, AttachBackend::Singles]);
    }

    /// The owner directive: a capability probe, never the kernel version,
    /// decides; `auto` always asks the probe.
    #[test]
    fn auto_always_asks_the_probe_whatever_the_kernel_version() {
        let (_, _, probed) = resolve(BackendSelection::Auto, Ok(()), true);
        assert!(probed);
        let (chosen, tried, probed) = resolve(BackendSelection::Auto, Err("EINVAL"), true);
        assert!(probed);
        assert_eq!(chosen.unwrap().backend, AttachBackend::Singles);
        assert_eq!(tried, [AttachBackend::Singles]);
    }

    #[test]
    fn forced_multi_surfaces_the_refusal_and_never_falls_back() {
        let (chosen, tried, _) = resolve(BackendSelection::Multi, Err("ENOSYS"), true);
        let error = chosen.unwrap_err();
        assert!(
            format!("{error:#}").contains("--attach-backend multi") && tried.is_empty(),
            "{error:#} {tried:?}"
        );
        let (chosen, tried, _) = resolve(BackendSelection::Multi, Ok(()), false);
        assert!(chosen.is_err());
        assert_eq!(
            tried,
            [AttachBackend::Multi],
            "forced Multi never tries Singles"
        );
        let (chosen, _, _) = resolve(BackendSelection::Multi, Ok(()), true);
        assert_eq!(chosen.unwrap().backend, AttachBackend::Multi);
    }

    #[test]
    fn forced_singles_never_probes() {
        let (chosen, tried, probed) = resolve(BackendSelection::Singles, Ok(()), true);
        assert_eq!(chosen.unwrap().backend, AttachBackend::Singles);
        assert!(!probed);
        assert_eq!(tried, [AttachBackend::Singles]);
    }

    /// The security review's rule at the facade: a PID-scoped Multi
    /// capture needs the proven kernel pid filter. Unprivileged, the probe
    /// cannot run, so the refusal names the filter before anything loads.
    #[test]
    fn a_pid_scoped_multi_capture_needs_the_proven_kernel_pid_filter() {
        use crate::attach::capture::{CaptureScope, InventoryCapture, caller_budget};
        if crate::attach::kernel_multi_pid_filter().is_ok() {
            return; // privileged on a fixed kernel: the privileged cells cover it
        }
        let budget = crate::capacity::InventoryBudget::new(4, 32).unwrap();
        let pin = crate::process::PidPin::open(std::process::id()).unwrap();
        let error = InventoryCapture::prepare_for_proof(
            CaptureScope::Pid(pin),
            budget,
            caller_budget(budget, 2).unwrap(),
            AttachBackend::Multi,
            false,
        )
        .err()
        .expect("a PID-scoped Multi capture was prepared without the pid filter");
        assert!(
            format!("{error:#}").contains("kernel pid filter"),
            "{error:#}"
        );
    }
}

/// Sol P2 residual: a scan-only zero-pass stop streams its diagnostic
/// gap under a terminal `final` marker, so the consumer's
/// AGREE-GAP-ACCOUNTING check (`sum(pass_committed.new_gaps)` equals the
/// streamed `gap_recorded` count) passes through the real finalizer: the
/// real loop, a real coordinator, the real per-commit emitters and the
/// real `finish_output` — not a unit seam.
mod scan_terminal_accounting_tests {
    use super::*;
    use crate::inventory::{
        EventLogState, StreamState, emit_pass_events, emit_stop_events, finish_output,
        start_event_log,
    };
    use crate::inventory_events::EventWriter;
    use crate::inventory_output::{FinalStdout, StdoutResult};
    use crate::inventory_present::Presentation;

    const SCOPE: &str = "s";

    struct DiscardStdout;
    impl FinalStdout for DiscardStdout {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            Ok(bytes.len())
        }
    }

    /// The production classic stream wiring (minus stderr progress
    /// lines): the real prologue, the real per-commit emitters on
    /// publication, the real `finish_output`.
    struct StreamRun {
        _dir: tempfile::TempDir,
        path: PathBuf,
        stream: EventLogState,
        state: StreamState,
        started_ns: u64,
    }

    impl StreamRun {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
            Self {
                _dir: dir,
                path,
                stream: EventLogState::new(Some(writer)),
                state: StreamState::new(),
                started_ns: now_ns(),
            }
        }

        fn publish(&mut self, scene: &mut Scene, point: Publish<'_>) {
            let started_ns = self.started_ns;
            let error = match point {
                Publish::Pass { report, now_ns } => {
                    self.stream.attempt("pass publication", |writer| {
                        let presentation = Presentation::capture(
                            &scene.coordinator,
                            SCOPE,
                            started_ns,
                            now_ns,
                            scene.coordinator.passes(),
                        );
                        emit_pass_events(writer, &mut self.state, report, &presentation, now_ns)
                    })
                }
                Publish::Retiring { .. } => None,
                Publish::Stop { events, now_ns } => {
                    self.stream.attempt("stop publication", |writer| {
                        let presentation = Presentation::capture(
                            &scene.coordinator,
                            SCOPE,
                            started_ns,
                            now_ns,
                            scene.coordinator.passes(),
                        );
                        emit_stop_events(
                            writer,
                            &mut self.state,
                            events,
                            scene.coordinator.passes(),
                            &presentation,
                            now_ns,
                        )
                    })
                }
            };
            assert!(error.is_none(), "publication streams: {error:?}");
        }

        fn finish(mut self, scene: &mut Scene) -> Vec<serde_json::Value> {
            let ended_ns = now_ns();
            let presentation = Presentation::capture(
                &scene.coordinator,
                SCOPE,
                self.started_ns,
                ended_ns,
                scene.coordinator.passes(),
            );
            let outcome = finish_output(
                None,
                &mut self.stream,
                &mut self.state,
                &presentation,
                false,
                true,
                &mut DiscardStdout,
                None,
                None,
            );
            assert!(
                outcome.failures().is_empty(),
                "final sinks confirm: {:?}",
                outcome.failures()
            );
            assert_eq!(outcome.event_log_confirmed(), Some(true));
            std::fs::read_to_string(&self.path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    fn kinds(lines: &[serde_json::Value]) -> Vec<&str> {
        lines
            .iter()
            .map(|line| line["kind"].as_str().unwrap())
            .collect()
    }

    /// The consumer's AGREE-GAP-ACCOUNTING check verbatim: the markers'
    /// `new_gaps` sums to the streamed `gap_recorded` count.
    fn assert_gap_accounting(lines: &[serde_json::Value]) {
        let streamed = lines
            .iter()
            .filter(|line| line["kind"] == "gap_recorded")
            .count() as u64;
        let accounted: u64 = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .map(|line| line["event"]["new_gaps"].as_u64().unwrap())
            .sum();
        assert_eq!(
            accounted, streamed,
            "new_gaps sums to the streamed gaps: {lines:?}"
        );
    }

    fn scan_clock(stop: &dyn Fn() -> bool) -> LoopClock<'_> {
        LoopClock {
            deadline: None,
            stop,
            now: &Instant::now,
            interval: Duration::ZERO,
            tick: Duration::from_millis(1),
            collection_tick: NO_COLLECTION_TICK,
        }
    }

    #[test]
    fn scan_only_zero_pass_stop_streams_its_gap_under_a_terminal_marker() {
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let mut run = StreamRun::new();
        let initial_error =
            start_event_log(&mut run.stream, &scene.coordinator, SCOPE, run.started_ns);
        assert!(initial_error.is_none());
        // A pre-requested stop: the zero-pass shape with no timing.
        let stop = || true;
        let clock = scan_clock(&stop);
        let outcome = run_classic_finalizing(
            &mut scene,
            None::<NativeLane<ScriptedLane>>,
            &clock,
            initial_error,
            &mut |scene, point| {
                run.publish(scene, point);
                Ok(())
            },
        );
        assert!(outcome.error.is_none(), "exit 0 is preserved");
        assert!(outcome.stopped.is_none());
        assert!(outcome.zero_pass.is_some(), "a zero-pass stop is reported");
        let lines = run.finish(&mut scene);
        let kinds = kinds(&lines);
        assert_eq!(kinds.first(), Some(&"started"));
        assert_eq!(kinds.last(), Some(&"ended"));
        let gaps: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "gap_recorded")
            .collect();
        assert_eq!(gaps.len(), 1, "{lines:?}");
        assert_eq!(gaps[0]["event"]["subject"], ZERO_PASS_GAP_SUBJECT);
        let markers: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .collect();
        assert_eq!(markers.len(), 1, "{lines:?}");
        let marker = &markers[0]["event"];
        assert_eq!(marker["final"], true, "terminal, not a scan pass");
        assert_eq!(marker["pass"], 0);
        assert_eq!(marker["scanned"], 0, "no completed pass is claimed");
        assert_eq!(marker["new_gaps"], 1);
        assert_eq!(
            marker["totals"],
            serde_json::json!({"callers": 0, "modules": 0, "edges": 0}),
            "nothing was admitted: {marker}"
        );
        assert_gap_accounting(&lines);
    }

    #[test]
    fn scan_snapshot_streams_its_pass_without_a_terminal_marker() {
        // The healthy twin: an in-budget scan pass streams under its own
        // pass marker, with no diagnostic gap and no terminal marker.
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let mut run = StreamRun::new();
        let initial_error =
            start_event_log(&mut run.stream, &scene.coordinator, SCOPE, run.started_ns);
        assert!(initial_error.is_none());
        let stop = || false;
        let clock = scan_clock(&stop);
        let outcome = run_classic_finalizing(
            &mut scene,
            None::<NativeLane<ScriptedLane>>,
            &clock,
            initial_error,
            &mut |scene, point| {
                run.publish(scene, point);
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.zero_pass.is_none(), "no zero-pass stop happened");
        let lines = run.finish(&mut scene);
        let markers: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .collect();
        assert_eq!(markers.len(), 1, "{lines:?}");
        assert!(
            markers[0]["event"].get("final").is_none(),
            "a scan pass carries no terminal flag: {}",
            markers[0]["event"]
        );
        assert!(
            !lines.iter().any(|line| line["kind"] == "gap_recorded"
                && line["event"]["subject"] == ZERO_PASS_GAP_SUBJECT),
            "no diagnostic gap fires in budget: {lines:?}"
        );
        assert_gap_accounting(&lines);
    }

    #[test]
    fn native_zero_pass_stop_streams_its_gap_under_a_terminal_marker() {
        // The native control: the pre-existing terminal path already
        // accounts the diagnostic gap; the same harness proves it.
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let lane = ScriptedLane::new(&log);
        let started = NativeLane::start(lane, &mut scene, windows(), None)
            .map_err(|(_, reason)| reason)
            .unwrap();
        let mut run = StreamRun::new();
        let initial_error =
            start_event_log(&mut run.stream, &scene.coordinator, SCOPE, run.started_ns);
        assert!(initial_error.is_none());
        let stop = || true;
        let clock = scan_clock(&stop);
        let outcome = run_classic_finalizing(
            &mut scene,
            Some(started),
            &clock,
            initial_error,
            &mut |scene, point| {
                run.publish(scene, point);
                Ok(())
            },
        );
        assert!(outcome.error.is_none(), "exit 0 is preserved");
        assert!(outcome.stopped.is_some(), "the owned stop still drains");
        assert!(outcome.zero_pass.is_some(), "a zero-pass stop is reported");
        let lines = run.finish(&mut scene);
        let gaps: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "gap_recorded")
            .collect();
        assert!(
            gaps.iter()
                .any(|gap| gap["event"]["subject"] == ZERO_PASS_GAP_SUBJECT),
            "the diagnostic gap streams: {lines:?}"
        );
        let markers: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .collect();
        assert_eq!(markers.len(), 1, "{lines:?}");
        assert_eq!(markers[0]["event"]["final"], true);
        assert_gap_accounting(&lines);
    }
}

mod promotion_baseline_lane_tests {
    //! DR37 baseline acquisition through the lane trait: lanes without
    //! the inventory baseline program refuse honestly through the
    //! default, and the facade refuses outside Active. Both through
    //! `&mut dyn`, exactly as the scheduler calls them.
    use super::*;

    fn presented_frame() -> std::sync::Arc<crate::inventory_present::Presentation> {
        let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
        harness.stage_scale(&ScaleSpec {
            name: "baseline-lane",
            callers: 1,
            modules: 1,
            edges_per_caller: 1,
            endpoints_per_module: 1,
            first_pid: 90_000,
        });
        harness.commit();
        std::sync::Arc::new(crate::inventory_present::Presentation::capture(
            harness.coordinator(),
            "pid",
            1,
            2,
            1,
        ))
    }

    fn window() -> ReadWindow {
        ReadWindow::new(1, Instant::now() + Duration::from_secs(1)).unwrap()
    }

    #[test]
    fn scripted_lane_refuses_promotion_baselines_through_dyn() {
        let (mut lane, _) = cgroup_runtime_lane();
        let lane: &mut dyn CaptureLane<crate::process::PidPin> = &mut lane;
        let error = lane
            .query_promotion_baselines(
                crate::inventory_promotion::CaptureId::new(7),
                presented_frame(),
                &[],
                window(),
                &mut |_| unreachable!("a refusing lane reserves nothing"),
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("unavailable"),
            "honest refusal: {error:#}"
        );
    }

    #[test]
    fn facade_lane_outside_active_refuses_promotion_baselines() {
        let mut facade = FacadeLane {
            domain: NativeDomainId::mint(),
            scope_coverage: CaptureScopeCoverage::System,
            backend: LaneBackend::singles(),
            state: FacadeState::Moving,
        };
        let lane: &mut dyn CaptureLane<crate::process::PidPin> = &mut facade;
        let error = lane
            .query_promotion_baselines(
                crate::inventory_promotion::CaptureId::new(7),
                presented_frame(),
                &[],
                window(),
                &mut |_| unreachable!("a refusing lane reserves nothing"),
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("unavailable"),
            "honest refusal: {error:#}"
        );
    }
}

/// Exercise the production loop, real native-lane staging and coordinator;
/// only publication readiness and the scoped completion callback are scripted.
/// These controls supply no actual Joint or installed cgroup qualification.
mod publication_progress_tests {
    use super::*;
    use std::cell::Cell;

    fn live_native(run: &RetainedClassicRun<ScriptedLane>) -> &NativeLane<ScriptedLane> {
        match run.native.as_ref().expect("the original native owner") {
            RetainedNative::Live(lane) => lane,
            RetainedNative::Stopping(_) | RetainedNative::Stopped(_) => {
                panic!("the running loop cannot start terminal I/O")
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Poll {
        Pending,
        Published,
        Fail,
    }

    /// One scripted driver step spent per `dispose_retained` call: a pending
    /// commit poll, a finish begin, or a finish poll. `Fail` makes disposal
    /// itself fail. The draining script models the owned publication's
    /// completion; the loop never replays the failed callback.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DisposeStep {
        CommitPoll,
        FinishBegin,
        FinishPoll,
        Fail,
    }

    struct Driver {
        scene: Scene,
        control: Option<CollectionControl>,
        pending: bool,
        pending_on_collect: bool,
        pending_on_tick: Option<usize>,
        polls: VecDeque<Poll>,
        changes: Vec<bool>,
        stop: Rc<Cell<bool>>,
        stop_after_poll: Option<usize>,
        stop_after_tick: Option<usize>,
        stop_in_apply: bool,
        fail_finish: bool,
        stop_on_emission: bool,
        interval: Duration,
        collected_ptr: usize,
        report_ptr: usize,
        report_changed: bool,
        applies: usize,
        finishes: usize,
        emissions: usize,
        ticks: usize,
        native_domains: Vec<NativeDomainId>,
        host_stops: usize,
        suspended: usize,
        legacy_commits: usize,
        legacy_stops: usize,
        lane_stops: usize,
        dispose_script: VecDeque<DisposeStep>,
        dispose_armed: bool,
        dispose_calls: usize,
        dispose_commit_polls: usize,
        dispose_finish_begins: usize,
        dispose_finish_polls: usize,
        commit_failures: VecDeque<&'static str>,
        stop_in_collector: bool,
        /// Latch the stop while this 1-based scan's collection runs (the
        /// trailing-discard fixture): earlier scans apply normally.
        stop_on_scan: Option<usize>,
        /// Pids live at the lane stop (the stop-diff fixture): the
        /// terminal disclosure diffs these against enumeration memory.
        stopped_pids: Vec<u32>,
        /// Stop-time enumeration members that could not be listed (the
        /// stop-diff loss fixture).
        stop_lost: usize,
    }

    impl Driver {
        fn new(log: &Log, scoped: bool, polls: &[Poll]) -> Self {
            Self {
                scene: Scene::new(log),
                control: scoped.then(|| CollectionControl::new(None)),
                pending: false,
                pending_on_collect: false,
                pending_on_tick: None,
                polls: polls.iter().copied().collect(),
                changes: Vec::new(),
                stop: Rc::default(),
                stop_after_poll: None,
                stop_after_tick: None,
                stop_in_apply: false,
                fail_finish: false,
                stop_on_emission: true,
                interval: Duration::ZERO,
                collected_ptr: 0,
                report_ptr: 0,
                report_changed: false,
                applies: 0,
                finishes: 0,
                emissions: 0,
                ticks: 0,
                native_domains: Vec::new(),
                host_stops: 0,
                suspended: 0,
                legacy_commits: 0,
                legacy_stops: 0,
                lane_stops: 0,
                dispose_script: VecDeque::new(),
                dispose_armed: false,
                dispose_calls: 0,
                dispose_commit_polls: 0,
                dispose_finish_begins: 0,
                dispose_finish_polls: 0,
                commit_failures: VecDeque::new(),
                stop_in_collector: false,
                stop_on_scan: None,
                stopped_pids: Vec::new(),
                stop_lost: 0,
            }
        }

        /// Arm retained-block disposal with one scripted driver step per
        /// call. Unarmed drivers hold every block pending, as before.
        fn arm_dispose(&mut self, steps: &[DisposeStep]) {
            self.dispose_armed = true;
            self.dispose_script.extend(steps.iter().copied());
        }

        fn assert_retained(&self, outcome: &ClassicOutcome<ScriptedLane>) {
            assert!(outcome.stopped.is_none());
            assert!(outcome.zero_pass.is_none());
            let retained = outcome.retained.as_ref().expect("the same run is retained");
            assert_eq!(retained.discarded_collections, 0);
            assert!(retained.host_stopped);
            assert_eq!(self.host_stops, 1, "the F9 gate remains once-only");
            assert_eq!(self.suspended, 1);
            assert_eq!(self.legacy_stops, 0, "no fresh semantic terminal sequence");
            assert_eq!(self.legacy_commits, 0, "no legacy terminal publication");
            let completed = retained.completed_passes as usize;
            assert_eq!(self.emissions, completed);
            let lane = live_native(retained);
            assert!(!lane.capture.stopping, "no new terminal drain");
            assert!(!entries(&self.scene.log).iter().any(|line| line == "drop"));
            match &retained.pass {
                RetainedPass::BeforeCollection => {
                    assert_eq!(self.scene.scans, completed, "no next collector launched");
                    assert_eq!(self.applies, completed, "no next report was created");
                }
                RetainedPass::Collected {
                    collected,
                    scan_now_ns,
                } => {
                    assert!(*scan_now_ns > 0);
                    let CollectedPass::Legacy(Ok(catalog)) = collected else {
                        panic!("the original catalog must remain owned");
                    };
                    assert_eq!(catalog.processes.as_ptr() as usize, self.collected_ptr);
                    assert_eq!(self.scene.scans, completed + 1);
                    assert_eq!(self.applies, completed);
                }
                RetainedPass::Applied { report, .. } => {
                    assert_eq!(report.pending_refresh.as_ptr() as usize, self.report_ptr);
                    assert_eq!(self.scene.scans, completed + 1);
                    assert_eq!(self.applies, completed + 1);
                }
                RetainedPass::Terminal { .. } => {
                    panic!("the running loop must retain the original pass")
                }
            }
        }
    }

    impl LaneHost<Pin> for Driver {
        fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
            self.scene.begin_capture_coverage(scope);
        }
        fn abandon_capture_coverage(&mut self) {
            self.scene.abandon_capture_coverage();
        }
        fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
            self.scene.note_extend_receipt(receipt, kind);
        }
        fn note_capture_custody(&mut self, custody: &ScopeCustody) {
            self.scene.note_capture_custody(custody);
        }
        fn take_target_delta(&mut self) -> TargetDelta {
            self.scene.take_target_delta()
        }
        fn capture_targets(&self) -> &dyn CaptureTargets {
            self.scene.capture_targets()
        }
        fn stage_native(
            &mut self,
            batch: NativeBatch,
            identity: &mut dyn NativeIdentity<Pin>,
            now_ns: u64,
        ) -> NativeReceipt {
            self.scene.stage_native(batch, identity, now_ns)
        }
        fn end_capture_coverage(&mut self, at_ns: u64) {
            self.scene.end_capture_coverage(at_ns);
        }
        fn note_native_lane(&mut self) {
            self.scene.note_native_lane();
        }
        fn note_scope_gap(&mut self, subject: String, reason: String) {
            self.scene.note_scope_gap(subject, reason);
        }
        fn note_refresh_loss(&mut self, reason: String) {
            self.scene.note_refresh_loss(reason);
        }
        fn stop_coordinator(&mut self) {
            self.host_stops += 1;
            self.scene.coordinator.stop();
        }
        fn note_discarded_collection(&mut self, collected: &CollectedPass) {
            self.scene.coordinator.note_discarded_collection(collected);
        }
    }

    impl PassDriver<Pin> for Driver {
        type Host = Self;
        fn host(&mut self) -> &mut Self {
            self
        }
        fn collector(&mut self) -> CollectJob {
            self.scene.scans += 1;
            self.scene.note("collect");
            if self.stop_in_collector {
                self.stop.set(true);
            }
            if self.stop_on_scan == Some(self.scene.scans) {
                self.stop.set(true);
            }
            if self.pending_on_collect {
                self.pending = true;
            }
            let catalog = self.scene.catalog();
            self.collected_ptr = catalog.processes.as_ptr() as usize;
            CollectJob::Legacy {
                job: Box::new(move || Ok(catalog)),
                progress: crate::scope::inventory_cgroup::CollectionProgress::new(),
            }
        }
        fn collection_control(&self) -> Option<CollectionControl> {
            self.control.clone()
        }
        fn apply(
            &mut self,
            collected: CollectedPass,
            identity: &mut dyn NativeIdentity<Pin>,
            now_ns: u64,
        ) -> Result<PassReport> {
            let CollectedPass::Legacy(Ok(catalog)) = &collected else {
                panic!("the loop must apply its original successful collection");
            };
            assert_eq!(catalog.processes.as_ptr() as usize, self.collected_ptr);
            self.applies += 1;
            let mut report = self.scene.apply(collected, identity, now_ns)?;
            report.pending_refresh = vec![self.scene.caller(PID)];
            self.report_ptr = report.pending_refresh.as_ptr() as usize;
            self.report_changed = report.engine_changed;
            if self.stop_in_apply {
                self.stop.set(true);
            }
            Ok(report)
        }
        fn commit(&mut self, changed: bool) -> Result<()> {
            if let Some(text) = self.commit_failures.pop_front() {
                self.legacy_commits += 1;
                anyhow::bail!("{text}");
            }
            self.legacy_commits += 1;
            self.scene.commit(changed)
        }
        fn poll_commit(&mut self, changed: bool) -> Result<PassCommitProgress> {
            self.changes.push(changed);
            if self.stop_after_poll == Some(self.changes.len()) {
                self.stop.set(true);
            }
            match self.polls.pop_front().unwrap_or(Poll::Published) {
                Poll::Pending => {
                    self.scene.note("poll:pending");
                    self.pending = true;
                    Ok(PassCommitProgress::Pending)
                }
                Poll::Published => {
                    self.scene.note("poll:published");
                    self.pending = false;
                    self.scene.commit(changed)?;
                    Ok(PassCommitProgress::Published)
                }
                Poll::Fail => {
                    // A failure flag is no ownership or completion oracle.
                    self.pending = false;
                    Err(anyhow!("original publication failure"))
                }
            }
        }
        fn publication_pending(&self) -> bool {
            self.pending
        }
        fn finish_pass(&mut self, report: &mut PassReport) -> Result<()> {
            self.scene.note("finish");
            self.finishes += 1;
            assert_eq!(report.pending_refresh.as_ptr() as usize, self.report_ptr);
            report.scan_callers = 73;
            report.events.push(CallerEvent::Exited {
                id: self.scene.caller(PID),
                reason: "controlled scoped completion".into(),
            });
            if self.fail_finish {
                anyhow::bail!("completion failed after mutating the original report");
            }
            Ok(())
        }
        fn on_native_service(&mut self, capture: Option<&mut dyn CaptureLane<Pin>>) {
            self.scene.note("native-service");
            if let Some(capture) = capture {
                self.native_domains.push(capture.domain());
            }
        }
        fn on_tick(&mut self) {
            self.scene.note("tick");
            self.ticks += 1;
            if self.pending_on_tick == Some(self.ticks) {
                self.pending = true;
            }
            if self.stop_after_tick == Some(self.ticks) {
                self.stop.set(true);
            }
        }
        fn on_publication_suspended(&mut self) {
            self.suspended += 1;
        }
        fn dispose_retained<L>(
            &mut self,
            block: RetainedBlock,
            run: &mut RetainedClassicRun<L>,
            _budget: &mut RetainedWorkBudget,
        ) -> Result<BlockDisposition> {
            self.dispose_calls += 1;
            if block == RetainedBlock::Native && run.stop_cause.is_none() {
                // N1 without a sampled stop waits for the in-loop sample;
                // no scripted driver step is spent on the wait.
                return Ok(BlockDisposition::Pending);
            }
            if !self.dispose_armed {
                return Ok(BlockDisposition::Pending);
            }
            match self.dispose_script.pop_front() {
                Some(DisposeStep::CommitPoll) => self.dispose_commit_polls += 1,
                Some(DisposeStep::FinishBegin) => self.dispose_finish_begins += 1,
                Some(DisposeStep::FinishPoll) => self.dispose_finish_polls += 1,
                Some(DisposeStep::Fail) => anyhow::bail!("scripted dispose failure"),
                None => {}
            }
            // The scripted publication stays pending while steps remain and
            // completes as the script drains: one driver step per call, and
            // resolved only once nothing is pending.
            self.pending = !self.dispose_script.is_empty();
            if self.publication_pending() {
                Ok(BlockDisposition::Pending)
            } else {
                Ok(BlockDisposition::Resolved)
            }
        }
        fn on_stop_requested(&mut self) {
            self.legacy_stops += 1;
        }
        fn on_lane_stopped(&mut self) {
            self.lane_stops += 1;
            self.scene
                .coordinator
                .note_post_pass_newcomers(&self.stopped_pids, self.stop_lost);
        }
    }

    fn drive(
        driver: &mut Driver,
        lane: ScriptedLane,
        windows: LaneWindows,
    ) -> ClassicOutcome<ScriptedLane> {
        drive_initial(driver, lane, windows, None)
    }

    fn drive_initial(
        driver: &mut Driver,
        lane: ScriptedLane,
        windows: LaneWindows,
        initial_error: Option<anyhow::Error>,
    ) -> ClassicOutcome<ScriptedLane> {
        let started = NativeLane::start(lane, driver, windows, None)
            .map_err(|(_, reason)| reason)
            .unwrap();
        let stop = Rc::clone(&driver.stop);
        let stop = || stop.get();
        let clock = LoopClock {
            deadline: Some(Instant::now() + GATE_TIMEOUT),
            stop: &stop,
            now: &Instant::now,
            interval: driver.interval,
            tick: Duration::from_millis(1),
            collection_tick: NO_COLLECTION_TICK,
        };
        run_classic_finalizing(
            driver,
            Some(started),
            &clock,
            initial_error,
            &mut |driver, point| {
                if let Publish::Pass { report, .. } = point {
                    assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
                    if driver.control.is_some() {
                        assert_eq!(
                            report.scan_callers, 73,
                            "emit the completed original report"
                        );
                        assert_eq!(
                        report.events.iter().filter(|event| matches!(event,
                            CallerEvent::Exited { reason, .. } if reason == "controlled scoped completion"
                        )).count(),
                        1,
                        "emit the scoped completion event once"
                    );
                    }
                    driver.scene.note("emit");
                    driver.emissions += 1;
                    if driver.stop_on_emission {
                        driver.stop.set(true);
                    }
                }
                Ok(())
            },
        )
    }

    #[test]
    fn pending_before_apply_preserves_the_original_collection() {
        let log = Log::default();
        let mut driver = Driver::new(
            &log,
            false,
            &[Poll::Pending, Poll::Published, Poll::Published],
        );
        driver.pending_on_collect = true;
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(outcome.retained.is_none());
        assert_eq!(
            (driver.scene.scans, driver.applies, driver.emissions),
            (1, 1, 1)
        );
        let ClassicCompletion::Finalized {
            stopped,
            error,
            zero_pass,
        } = outcome.into_completion().unwrap()
        else {
            panic!("the completed original run must finalize");
        };
        assert!(stopped.is_some() && error.is_none() && zero_pass.is_none());
        assert_eq!(driver.changes, [false, false, driver.report_changed]);
        assert_eq!(driver.ticks, 1);
        let log = entries(&log);
        assert!(
            log.iter()
                .position(|line| line == "poll:published")
                .unwrap()
                < log.iter().position(|line| line == "scan").unwrap()
        );
    }

    #[test]
    fn both_scoped_commit_polls_finish_and_emit_once() {
        let log = Log::default();
        let mut driver = Driver::new(
            &log,
            true,
            &[
                Poll::Pending,
                Poll::Published,
                Poll::Pending,
                Poll::Published,
            ],
        );
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(outcome.retained.is_none());
        assert_eq!(
            (
                driver.scene.scans,
                driver.applies,
                driver.finishes,
                driver.emissions
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(driver.changes, [driver.report_changed, false, false, false]);
        assert_eq!(outcome.stopped.unwrap().summary.passes, 1);
        let log = entries(&log);
        let published: Vec<usize> = log
            .iter()
            .enumerate()
            .filter_map(|(i, line)| (line == "poll:published").then_some(i))
            .collect();
        let finish = log.iter().position(|line| line == "finish").unwrap();
        let extend = log.iter().position(|line| line == "extend[0,1]").unwrap();
        let emit = log.iter().position(|line| line == "emit").unwrap();
        assert_eq!(
            log.iter()
                .filter(|line| line.starts_with("extend["))
                .count(),
            2
        );
        assert!(
            published[0] < finish
                && finish < extend
                && extend < published[1]
                && published[1] < emit,
            "{log:?}"
        );
    }

    #[test]
    fn pending_service_keeps_the_same_native_owner_and_hold_bounds() {
        let log = Log::default();
        let mut driver = Driver::new(&log, false, &[Poll::Pending; 4]);
        driver.stop_after_tick = Some(3);
        let mut lane = ScriptedLane::new(&log);
        let domain = lane.domain;
        lane.records_per_service = 1;
        let windows = LaneWindows {
            discovery_records: 1,
            pass_quanta: 1,
            held_records: 3,
            held_batches: 2,
            ..windows()
        };
        let outcome = drive(&mut driver, lane, windows);
        driver.assert_retained(&outcome);
        assert_eq!(driver.ticks, 3);
        assert_eq!(driver.native_domains, [domain; 3]);
        let held = live_native(outcome.retained.as_ref().unwrap());
        assert_eq!((held.held.len(), held.held_records), (2, 2));
        assert_eq!(
            held.capture.services, 3,
            "one pass quantum and two held quanta"
        );
        let log = entries(&log);
        assert_eq!(
            log.iter().filter(|line| *line == "stage:lifecycle").count(),
            1,
            "pending service holds new inputs: {log:?}"
        );
        for (i, line) in log
            .iter()
            .enumerate()
            .filter(|(_, line)| *line == "native-service")
        {
            assert_eq!(
                log[i + 1],
                "tick",
                "service precedes each display tick: {line}"
            );
        }
    }

    #[test]
    fn pending_cancellation_returns_original_collection_or_report() {
        for (before_apply, scoped, stop_in_apply, polls, phase) in [
            (true, true, false, vec![Poll::Pending], None),
            (
                false,
                false,
                false,
                vec![Poll::Pending],
                Some(AppliedPassPhase::FirstCommit),
            ),
            (
                false,
                false,
                true,
                vec![Poll::Pending],
                Some(AppliedPassPhase::FirstCommit),
            ),
            (
                false,
                true,
                false,
                vec![Poll::Published, Poll::Pending],
                Some(AppliedPassPhase::ScopedReceipts),
            ),
        ] {
            let log = Log::default();
            let mut driver = Driver::new(&log, scoped, &polls);
            driver.pending_on_collect = before_apply;
            driver.stop_in_apply = stop_in_apply;
            driver.stop_after_poll = Some(polls.len());
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert!(outcome.error.is_none(), "{outcome:?}");
            let retained = outcome.retained.as_ref().unwrap();
            assert_eq!(retained.stop_cause, Some(ZeroPassCause::OperatorStop));
            assert!(retained.elapsed < GATE_TIMEOUT);
            if scoped {
                assert!(retained.control.as_ref().unwrap().check().is_err());
            }
            match (&retained.pass, phase) {
                (RetainedPass::Collected { .. }, None) => {}
                (RetainedPass::Applied { phase: actual, .. }, Some(want)) => {
                    assert_eq!(*actual, want)
                }
                _ => panic!("cancellation changed the original owned phase"),
            }
        }
    }

    #[test]
    fn pending_poll_failure_returns_original_collection_or_report() {
        for (before_apply, scoped, polls, phase) in [
            (true, false, vec![Poll::Fail], None),
            (
                false,
                false,
                vec![Poll::Fail],
                Some(AppliedPassPhase::FirstCommitAttempted),
            ),
            (
                false,
                false,
                vec![Poll::Pending, Poll::Fail],
                Some(AppliedPassPhase::FirstCommitAttempted),
            ),
            (
                false,
                true,
                vec![Poll::Published, Poll::Pending, Poll::Fail],
                Some(AppliedPassPhase::ScopedReceiptsAttempted),
            ),
        ] {
            let log = Log::default();
            let mut driver = Driver::new(&log, scoped, &polls);
            driver.pending_on_collect = before_apply;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(
                outcome.error.as_ref().unwrap().to_string(),
                "original publication failure"
            );
            assert!(
                !driver.pending,
                "ownership does not depend on a cleared readiness flag"
            );
            match (&outcome.retained.as_ref().unwrap().pass, phase) {
                (RetainedPass::Collected { .. }, None) => {}
                (RetainedPass::Applied { phase: actual, .. }, Some(want)) => {
                    assert_eq!(*actual, want)
                }
                _ => panic!("publication failure changed the original owned phase"),
            }
        }
    }

    #[test]
    fn sync_defaults_preserve_commit_order() {
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let (stopped, _) = run(&mut scene, ScriptedLane::new(&log), 1);
        assert_eq!(stopped.summary.passes, 1);
        assert_eq!(scene.scans, 1);
        let mut expected: Vec<String> = STARTUP.map(String::from).to_vec();
        expected.extend(pass("extend[0,1]"));
        expected.extend(STOP.map(String::from));
        assert_eq!(entries(&log), expected);
    }

    #[test]
    fn compat_adapter_preserves_retained_failure_ownership() {
        let log = Log::default();
        let mut driver = Driver::new(&log, false, &[Poll::Pending, Poll::Fail]);
        let lane = NativeLane::start(ScriptedLane::new(&log), &mut driver, windows(), None)
            .map_err(|(_, reason)| reason)
            .unwrap();
        let stop = || false;
        let clock = LoopClock {
            deadline: Some(Instant::now() + GATE_TIMEOUT),
            stop: &stop,
            now: &Instant::now,
            interval: Duration::ZERO,
            tick: Duration::from_millis(1),
            collection_tick: NO_COLLECTION_TICK,
        };
        let mut outcome = match run_classic(&mut driver, Some(lane), &clock, &mut |_, _| Ok(())) {
            Err(outcome) => outcome,
            Ok(_) => panic!("compatibility adapter flattened the retained failure"),
        };
        driver.assert_retained(&outcome);
        // Even a malformed mixed outcome must return both owners intact.
        let other_log = Log::default();
        let mut other_scene = Scene::new(&other_log);
        let (stopped, _) = run(&mut other_scene, ScriptedLane::new(&other_log), 1);
        outcome.stopped = Some(stopped);
        let mut outcome = match outcome.into_completion() {
            Err(outcome) => outcome,
            Ok(_) => panic!("a stopped+retained outcome was accepted"),
        };
        assert!(outcome.stopped.is_some() && outcome.retained.is_some());
        assert!(!entries(&log).iter().any(|line| line == "drop"));
        assert!(!entries(&other_log).iter().any(|line| line == "drop"));
        let stopped = outcome.stopped.take().unwrap();
        let ClassicCompletion::Retained { run, error } = outcome.into_completion().unwrap() else {
            panic!("the complete original run must survive conversion");
        };
        assert!(run.native.is_some());
        assert_eq!(error.unwrap().to_string(), "original publication failure");
        drop(stopped);
    }

    #[test]
    fn failed_scoped_completion_preserves_the_mutated_report_and_lane() {
        let log = Log::default();
        let mut driver = Driver::new(&log, true, &[Poll::Published]);
        driver.fail_finish = true;
        let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
        driver.assert_retained(&outcome);
        assert!(
            !driver.publication_pending(),
            "first publication already completed"
        );
        assert_eq!(
            (driver.changes.len(), driver.finishes, driver.emissions),
            (1, 1, 0)
        );
        let RetainedPass::Applied { report, phase } = &outcome.retained.as_ref().unwrap().pass
        else {
            panic!("the mutated original report must remain owned");
        };
        assert_eq!(*phase, AppliedPassPhase::ScopedCompletionFailed);
        assert_eq!(report.scan_callers, 73);
        assert_eq!(
            report
                .events
                .iter()
                .filter(|event| matches!(event,
                    CallerEvent::Exited { reason, .. } if reason == "controlled scoped completion"
                ))
                .count(),
            1
        );
        assert_eq!(
            outcome.error.as_ref().unwrap().to_string(),
            "completion failed after mutating the original report"
        );
        assert_eq!(
            entries(&log)
                .iter()
                .filter(|line| line.starts_with("extend["))
                .count(),
            1,
            "only startup extends; no after-cgroup hook"
        );
    }

    #[test]
    fn before_collection_publication_resolves_before_any_new_work() {
        for (between_passes, scoped, polls) in [
            (
                false,
                false,
                vec![Poll::Pending, Poll::Published, Poll::Published],
            ),
            (
                false,
                true,
                vec![
                    Poll::Pending,
                    Poll::Published,
                    Poll::Published,
                    Poll::Published,
                ],
            ),
            (
                true,
                false,
                vec![Poll::Published, Poll::Pending, Poll::Published],
            ),
            (
                true,
                true,
                vec![
                    Poll::Published,
                    Poll::Published,
                    Poll::Pending,
                    Poll::Published,
                ],
            ),
        ] {
            let log = Log::default();
            let mut driver = Driver::new(&log, scoped, &polls);
            driver.pending = !between_passes;
            if between_passes {
                driver.pending_on_tick = Some(1);
                driver.stop_on_emission = false;
                driver.interval = Duration::from_secs(60);
                // Complete the original between-pass publication, then stop
                // before a second physical pass can start.
                driver.stop_after_poll = Some(polls.len());
            }
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(outcome.error.is_none(), "{outcome:?}");
            assert!(outcome.retained.is_none());
            assert_eq!(
                (driver.scene.scans, driver.applies, driver.emissions),
                (1, 1, 1)
            );
            assert_eq!(driver.changes.len(), polls.len());
            assert_eq!(driver.finishes, usize::from(scoped));
            assert_eq!(outcome.stopped.unwrap().summary.passes, 1);
            let log = entries(&log);
            let published: Vec<usize> = log
                .iter()
                .enumerate()
                .filter_map(|(i, line)| (line == "poll:published").then_some(i))
                .collect();
            if between_passes {
                let tick = log.iter().position(|line| line == "tick").unwrap();
                let last = *published.last().unwrap();
                assert!(tick < last);
                assert!(
                    !log[tick + 1..last]
                        .iter()
                        .any(|line| line.starts_with("stage:")),
                    "pending service must hold fresh native inputs: {log:?}"
                );
            } else {
                let collect = log.iter().position(|line| line == "collect").unwrap();
                assert!(
                    published[0] < collect,
                    "resolve the existing publication before collection: {log:?}"
                );
                assert_eq!(driver.changes[0..2], [false, false]);
            }
        }
    }

    #[test]
    fn before_collection_stop_preserves_original_owners_and_accounting() {
        for scoped in [false, true] {
            for stop_before_poll in [false, true] {
                let log = Log::default();
                let mut driver = Driver::new(&log, scoped, &[Poll::Pending]);
                driver.pending = true;
                driver.stop.set(stop_before_poll);
                driver.stop_after_poll = Some(1);
                let lane = ScriptedLane::new(&log);
                let domain = lane.domain;
                let control = driver.control.clone();
                let outcome = drive(&mut driver, lane, windows());
                driver.assert_retained(&outcome);
                let run = outcome.retained.as_ref().unwrap();
                assert!(matches!(run.pass, RetainedPass::BeforeCollection));
                assert_eq!(run.completed_passes, 0);
                assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
                assert!(run.elapsed < GATE_TIMEOUT);
                assert_eq!(live_native(run).capture.domain, domain);
                assert_eq!((driver.collected_ptr, driver.report_ptr), (0, 0));
                assert_eq!(driver.changes.len(), usize::from(!stop_before_poll));
                assert!(driver.scene.staged_lifecycle.is_empty());
                if let Some(control) = control {
                    assert!(control.check().is_err(), "same original cancellation latch");
                    assert!(run.control.as_ref().unwrap().check().is_err());
                }
            }

            let log = Log::default();
            let polls = if scoped {
                vec![Poll::Published, Poll::Published, Poll::Pending]
            } else {
                vec![Poll::Published, Poll::Pending]
            };
            let mut driver = Driver::new(&log, scoped, &polls);
            driver.pending_on_tick = Some(1);
            driver.stop_after_tick = Some(2);
            driver.stop_on_emission = false;
            driver.interval = Duration::from_secs(60);
            let lane = ScriptedLane::new(&log);
            let domain = lane.domain;
            let outcome = drive(&mut driver, lane, windows());
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));
            assert_eq!(
                run.completed_passes, 1,
                "the previous pass remains counted once"
            );
            assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
            assert_eq!(live_native(run).capture.domain, domain);
            assert_eq!(driver.ticks, 2);
            assert_eq!(driver.native_domains, [domain; 2]);
            assert_eq!(
                driver.scene.staged_lifecycle.len(),
                if scoped { 3 } else { 2 },
                "no new native staging after the first tick made publication pending"
            );
            assert_eq!(
                live_native(run).held.len(),
                1,
                "pending native service retains the next quantum instead"
            );
        }
    }

    #[test]
    fn before_collection_error_preserves_original_owners_and_first_error() {
        for scoped in [false, true] {
            let log = Log::default();
            let mut driver = Driver::new(&log, scoped, &[Poll::Fail]);
            driver.pending = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert!(matches!(
                outcome.retained.as_ref().unwrap().pass,
                RetainedPass::BeforeCollection
            ));
            assert_eq!(
                outcome.error.as_ref().unwrap().to_string(),
                "original publication failure"
            );
            assert_eq!(driver.changes, [false]);
            assert_eq!((driver.collected_ptr, driver.report_ptr), (0, 0));

            for stopped in [false, true] {
                let log = Log::default();
                let mut driver = Driver::new(&log, scoped, &[Poll::Fail]);
                driver.pending = true;
                driver.stop.set(stopped);
                let outcome = drive_initial(
                    &mut driver,
                    ScriptedLane::new(&log),
                    windows(),
                    Some(anyhow!("original prologue failure")),
                );
                driver.assert_retained(&outcome);
                let run = outcome.retained.as_ref().unwrap();
                assert!(matches!(run.pass, RetainedPass::BeforeCollection));
                assert_eq!(
                    outcome.error.as_ref().unwrap().to_string(),
                    "original prologue failure"
                );
                assert!(
                    driver.changes.is_empty(),
                    "an initial error cannot start another poll"
                );
                assert_eq!(
                    run.stop_cause,
                    stopped.then_some(ZeroPassCause::OperatorStop)
                );
                assert!(
                    !entries(&log)
                        .iter()
                        .any(|line| line == "gap:inventory capture failed"),
                    "do not mutate the unfinished publication with a fresh failure gap"
                );
            }

            let log = Log::default();
            let polls = if scoped {
                vec![Poll::Published, Poll::Published, Poll::Fail]
            } else {
                vec![Poll::Published, Poll::Fail]
            };
            let mut driver = Driver::new(&log, scoped, &polls);
            driver.pending_on_tick = Some(1);
            driver.stop_on_emission = false;
            driver.interval = Duration::from_secs(60);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));
            assert_eq!(run.completed_passes, 1);
            assert_eq!(
                outcome.error.as_ref().unwrap().to_string(),
                "original publication failure"
            );
            assert_eq!(driver.changes.len(), polls.len());
            assert_eq!(driver.ticks, 1);
        }
    }

    mod retained_completion_tests {
        use super::*;

        fn retained(
            outcome: ClassicOutcome<ScriptedLane>,
        ) -> (RetainedClassicRun<ScriptedLane>, Option<anyhow::Error>) {
            match outcome.into_completion().unwrap() {
                ClassicCompletion::Retained { run, error } => (run, error),
                ClassicCompletion::Finalized { .. } => panic!("expected the original retained run"),
            }
        }

        fn before_collection(
            driver: &mut Driver,
            lane: Option<ScriptedLane>,
            initial_error: Option<anyhow::Error>,
        ) -> ClassicOutcome<ScriptedLane> {
            driver.pending = true;
            driver.stop.set(true);
            let lane = lane.map(|lane| {
                NativeLane::start(lane, driver, windows(), None)
                    .map_err(|(_, reason)| reason)
                    .unwrap()
            });
            let stop = Rc::clone(&driver.stop);
            let clock = LoopClock {
                deadline: None,
                stop: &|| stop.get(),
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            run_classic_finalizing(driver, lane, &clock, initial_error, &mut |_, _| {
                panic!("pending startup cannot emit")
            })
        }

        fn publish(driver: &mut Driver, point: Publish<'_>) -> Result<()> {
            match point {
                Publish::Pass { report, .. } => {
                    assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
                    driver.emissions += 1;
                    driver.scene.note("complete:pass");
                }
                Publish::Retiring { .. } => driver.scene.note("complete:retiring"),
                Publish::Stop { .. } => driver.scene.note("complete:stop"),
            }
            Ok(())
        }

        fn slice_with(
            driver: &mut Driver,
            outcome: ClassicOutcome<ScriptedLane>,
            now: Instant,
            actions: usize,
            emit: &mut dyn FnMut(&mut Driver, Publish<'_>) -> Result<()>,
        ) -> ClassicOutcome<ScriptedLane> {
            let (run, error) = retained(outcome);
            let stop = Rc::clone(&driver.stop);
            let clock = LoopClock {
                deadline: None,
                stop: &|| stop.get(),
                now: &|| now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let mut budget = RetainedWorkBudget {
                remaining_actions: actions,
                deadline: now + Duration::from_millis(1),
            };
            poll_retained_classic(driver, run, error, &clock, &mut budget, emit)
        }

        fn slice(
            driver: &mut Driver,
            outcome: ClassicOutcome<ScriptedLane>,
            now: Instant,
            actions: usize,
        ) -> ClassicOutcome<ScriptedLane> {
            slice_with(driver, outcome, now, actions, &mut publish)
        }

        fn complete(
            driver: &mut Driver,
            mut outcome: ClassicOutcome<ScriptedLane>,
            now: Instant,
        ) -> ClassicOutcome<ScriptedLane> {
            for _ in 0..256 {
                if outcome.retained.is_none() {
                    return outcome;
                }
                assert!(
                    outcome.retained.as_ref().unwrap().block.is_none(),
                    "healthy owned work cannot require an invented disposition"
                );
                outcome = slice(driver, outcome, now, 1);
            }
            panic!("bounded scripted terminal work did not finish");
        }

        /// Slice until the run finalizes or a retained block is set. Blocked
        /// slices are disposal tests' own assertions, not a failure here.
        fn pump_until_block_or_final(
            driver: &mut Driver,
            mut outcome: ClassicOutcome<ScriptedLane>,
            now: Instant,
            emit: &mut dyn FnMut(&mut Driver, Publish<'_>) -> Result<()>,
        ) -> ClassicOutcome<ScriptedLane> {
            for _ in 0..512 {
                if outcome.retained.is_none() || outcome.retained.as_ref().unwrap().block.is_some()
                {
                    return outcome;
                }
                outcome = slice_with(driver, outcome, now, 1, emit);
            }
            panic!("bounded scripted work neither finalized nor blocked");
        }

        /// Slice until the run finalizes. Callers arm disposal first; a
        /// block that never resolves fails loudly instead of hanging.
        fn pump_to_final(
            driver: &mut Driver,
            mut outcome: ClassicOutcome<ScriptedLane>,
            now: Instant,
            emit: &mut dyn FnMut(&mut Driver, Publish<'_>) -> Result<()>,
        ) -> ClassicOutcome<ScriptedLane> {
            for _ in 0..512 {
                if outcome.retained.is_none() {
                    return outcome;
                }
                outcome = slice_with(driver, outcome, now, 1, emit);
            }
            panic!("bounded scripted terminal work did not finish");
        }

        /// The `gap:` log subjects in order (reasons stay in the coordinator;
        /// error texts are compared separately through the outcome).
        fn gap_subjects(log: &Log) -> Vec<String> {
            entries(log)
                .into_iter()
                .filter(|line| line.starts_with("gap:"))
                .collect()
        }

        fn error_text(outcome: &ClassicOutcome<ScriptedLane>) -> Option<String> {
            outcome.error.as_ref().map(|error| error.to_string())
        }

        /// A synchronous run whose pass emission fails once with `text`: the
        /// running-error analogue of a retained publication failure.
        fn sync_emit_fail(
            log: &Log,
            scoped: bool,
            polls: &[Poll],
            text: &'static str,
        ) -> (ClassicOutcome<ScriptedLane>, Driver) {
            let mut driver = Driver::new(log, scoped, polls);
            let lane = NativeLane::start(ScriptedLane::new(log), &mut driver, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
            let stop = || false;
            let clock = LoopClock {
                deadline: None,
                stop: &stop,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let outcome = run_classic_finalizing(
                &mut driver,
                Some(lane),
                &clock,
                None,
                &mut |driver: &mut Driver, point| {
                    if matches!(point, Publish::Pass { .. }) {
                        driver.emissions += 1;
                        anyhow::bail!("{text}");
                    }
                    Ok(())
                },
            );
            assert!(
                outcome.retained.is_none(),
                "a running emission error finalizes synchronously"
            );
            (outcome, driver)
        }

        /// A synchronous zero-pass unscoped stop: the analogue of a retained
        /// run that reaches its native stop without completing a pass.
        fn sync_unscoped_zero_pass_stop(log: &Log) -> (ClassicOutcome<ScriptedLane>, Driver) {
            let mut driver = Driver::new(log, false, &[]);
            driver.stop.set(true);
            let outcome = drive(&mut driver, ScriptedLane::new(log), windows());
            assert!(
                outcome.retained.is_none(),
                "a pre-requested unscoped stop finalizes synchronously"
            );
            (outcome, driver)
        }

        // A zero allowance must not even sample the injected controls. A slice
        // deadline must fence work, not become an operator/collection stop.
        #[test]
        fn zero_budget_and_expired_slice_run_no_work() {
            for allowance in [0, 1] {
                let log = Log::default();
                let mut driver = Driver::new(&log, false, &[Poll::Published]);
                let outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
                let (run, error) = retained(outcome);
                let before = entries(&log);
                let now = Instant::now();
                let calls = Cell::new(0);
                let clock = LoopClock {
                    deadline: None,
                    stop: &|| {
                        calls.set(calls.get() + 1);
                        false
                    },
                    now: &|| {
                        calls.set(calls.get() + 1);
                        now
                    },
                    interval: Duration::ZERO,
                    tick: Duration::from_millis(1),
                    collection_tick: NO_COLLECTION_TICK,
                };
                let mut budget = RetainedWorkBudget {
                    remaining_actions: allowance,
                    deadline: now,
                };
                let outcome = poll_retained_classic(
                    &mut driver,
                    run,
                    error,
                    &clock,
                    &mut budget,
                    &mut |_, _| panic!("no publication allowance"),
                );
                let (run, _) = retained(outcome);
                assert!(matches!(run.pass, RetainedPass::BeforeCollection));
                assert_eq!(entries(&log), before);
                assert!(driver.changes.is_empty());
                assert_eq!(driver.host_stops, 1);
                assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
                if allowance == 0 {
                    assert_eq!(calls.get(), 0);
                }
            }
        }

        // A budget of one must eventually reach native service and the tick;
        // repeatedly restarting at poll_commit would starve both forever.
        #[test]
        fn budget_one_services_the_same_pending_owner() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.stop_after_poll = Some(1);
            let mut lane = ScriptedLane::new(&log);
            let domain = lane.domain;
            lane.records_per_service = 1;
            let limits = LaneWindows {
                discovery_records: 1,
                pass_quanta: 1,
                held_records: 2,
                held_batches: 2,
                ..windows()
            };
            let mut outcome = drive(&mut driver, lane, limits);
            driver.stop_after_poll = None;
            driver.polls.extend([Poll::Pending; 4]);
            let now = Instant::now();
            for _ in 0..12 {
                outcome = slice(&mut driver, outcome, now, 1);
            }
            let (run, _) = retained(outcome);
            let Some(RetainedNative::Live(lane)) = run.native.as_ref() else {
                panic!("keep the original live lane");
            };
            assert_eq!(driver.native_domains, [domain; 3]);
            assert_eq!(driver.ticks, 3);
            assert_eq!((lane.held.len(), lane.held_records), (2, 2));
            assert_eq!(driver.changes.len(), 4);
            assert_eq!(
                (driver.scene.scans, driver.applies, driver.emissions),
                (1, 1, 0)
            );
            assert!(!entries(&log).iter().any(|line| line == "begin_stop"));
        }

        // Every one-action yield around first publication, finish, the
        // recorded extension skip and second publication keeps one report.
        #[test]
        fn pass_boundaries_finish_count_and_emit_once() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Pending]);
            driver.stop_after_poll = Some(1);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.stop_after_poll = None;
            driver
                .polls
                .extend([Poll::Published, Poll::Published, Poll::Published]);
            let outcome = complete(&mut driver, outcome, Instant::now());
            assert!(outcome.error.is_none(), "{outcome:?}");
            assert_eq!(
                (
                    driver.scene.scans,
                    driver.applies,
                    driver.finishes,
                    driver.emissions
                ),
                (1, 1, 1, 1)
            );
            assert_eq!(driver.changes, [driver.report_changed, false, false, false]);
            assert_eq!(driver.host_stops, 1);
            assert_eq!(driver.legacy_stops, 0);
            assert_eq!(driver.legacy_commits, 0);
            assert_eq!(driver.lane_stops, 1);
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 1);
            assert_eq!(
                entries(&log)
                    .iter()
                    .filter(|line| line.starts_with("extend["))
                    .count(),
                1,
                "a gated completion cannot start the after-cgroup extension"
            );
        }

        #[test]
        fn collected_and_failed_callbacks_require_owned_disposition() {
            for case in 0..3 {
                let log = Log::default();
                let mut driver = Driver::new(
                    &log,
                    case == 1,
                    &[if case == 2 { Poll::Fail } else { Poll::Pending }],
                );
                driver.pending_on_collect = case == 0;
                driver.stop_after_poll = Some(1);
                driver.fail_finish = case == 1;
                let mut outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
                if case == 1 {
                    driver.stop_after_poll = None;
                    driver.polls.push_back(Poll::Published);
                    for _ in 0..8 {
                        if outcome.retained.as_ref().unwrap().block.is_some() {
                            break;
                        }
                        outcome = slice(&mut driver, outcome, Instant::now(), 1);
                    }
                }
                let want = match case {
                    0 => RetainedBlock::Collected,
                    1 => RetainedBlock::ScopedCompletion,
                    _ => RetainedBlock::Publication,
                };
                assert_eq!(outcome.retained.as_ref().unwrap().block, Some(want));
                let run = outcome.retained.as_ref().unwrap();
                if case == 0 {
                    let RetainedPass::Collected {
                        collected: CollectedPass::Legacy(Ok(catalog)),
                        ..
                    } = &run.pass
                    else {
                        panic!("retain the exact unapplied collection");
                    };
                    assert_eq!(catalog.processes.as_ptr() as usize, driver.collected_ptr);
                    assert_eq!(driver.applies, 0);
                } else {
                    let RetainedPass::Applied { report, phase } = &run.pass else {
                        panic!("retain the exact applied report");
                    };
                    assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
                    if case == 1 {
                        assert_eq!(*phase, AppliedPassPhase::ScopedCompletionFailed);
                        assert_eq!(report.scan_callers, 73);
                        assert_eq!(report.events.iter().filter(|event| matches!(event,
                            CallerEvent::Exited { reason, .. } if reason == "controlled scoped completion"
                        )).count(), 1);
                        assert_eq!((driver.finishes, driver.changes.len()), (1, 2));
                        assert_eq!(
                            entries(&log)
                                .iter()
                                .filter(|line| line.starts_with("extend["))
                                .count(),
                            1
                        );
                    } else {
                        assert_eq!(*phase, AppliedPassPhase::FirstCommitAttempted);
                        assert_eq!(
                            outcome.error.as_ref().unwrap().to_string(),
                            "original publication failure"
                        );
                    }
                }
                let calls = driver.changes.len();
                let before = entries(&log);
                let outcome = slice(&mut driver, outcome, Instant::now(), 100);
                assert_eq!(outcome.retained.as_ref().unwrap().block, Some(want));
                assert_eq!(driver.changes.len(), calls);
                assert_eq!(entries(&log), before);
                assert_eq!(driver.emissions, 0);
            }
        }

        #[test]
        fn callback_failure_retains_the_advanced_attempt_and_original_report() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.stop_after_poll = Some(1);
            let mut outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.polls.push_back(Poll::Published);
            for _ in 0..8 {
                let ready = matches!(
                    outcome.retained.as_ref().unwrap().pass,
                    RetainedPass::Applied {
                        phase: AppliedPassPhase::ReadyToEmit,
                        ..
                    }
                );
                if ready {
                    break;
                }
                outcome = slice(&mut driver, outcome, Instant::now(), 1);
            }
            let outcome = slice_with(
                &mut driver,
                outcome,
                Instant::now(),
                1,
                &mut |driver, point| {
                    assert!(matches!(point, Publish::Pass { .. }));
                    driver.emissions += 1;
                    Err(anyhow!("partial pass output failed"))
                },
            );
            let run = outcome.retained.as_ref().unwrap();
            let RetainedPass::Applied { report, phase } = &run.pass else {
                panic!("retain the same report on output failure");
            };
            assert_eq!(*phase, AppliedPassPhase::EmissionAttempted);
            assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
            assert_eq!(run.completed_passes, 1);
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert_eq!(
                outcome.error.as_ref().unwrap().to_string(),
                "partial pass output failed"
            );
            let outcome = slice(&mut driver, outcome, Instant::now(), 20);
            assert_eq!(driver.emissions, 1);
            assert!(outcome.stopped.is_none());
        }

        #[test]
        fn native_stop_yields_in_order_with_one_original_capture() {
            for failed_retirement in [false, true] {
                let log = Log::default();
                let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Published]);
                let mut lane = ScriptedLane::new(&log);
                lane.retirement_error = failed_retirement;
                lane.partial_reads.insert(1);
                lane.partial_refresh_reads.insert(3);
                let domain = lane.domain;
                let deadlines = Rc::clone(&lane.io_deadlines);
                let outcome = before_collection(&mut driver, Some(lane), None);
                let now = Instant::now();
                let outcome = complete(&mut driver, outcome, now);
                assert!(outcome.error.is_none(), "{outcome:?}");
                let stopped = outcome.stopped.unwrap();
                assert_eq!(stopped.capture.domain, domain);
                assert_eq!(stopped.summary.passes, 0);
                assert_eq!(
                    matches!(stopped.summary.retirement, Retirement::Unsettled(_)),
                    failed_retirement
                );
                if failed_retirement {
                    let Retirement::Unsettled(reason) = &stopped.summary.retirement else {
                        unreachable!()
                    };
                    assert!(reason.contains("controlled retirement poll failure"));
                }
                assert!(
                    deadlines
                        .borrow()
                        .iter()
                        .all(|(_, end)| *end <= now + Duration::from_millis(1))
                );
                let events = entries(&log);
                let work: Vec<&str> = events
                    .iter()
                    .map(String::as_str)
                    .filter(|s| {
                        matches!(
                            *s,
                            "read"
                                | "stage:witness"
                                | "end_capture_coverage"
                                | "begin_stop"
                                | "poll"
                                | "stage:finish"
                                | "complete:stop"
                        )
                    })
                    .collect();
                assert_eq!(
                    work,
                    [
                        "read",
                        "stage:witness",
                        "read",
                        "stage:witness",
                        "end_capture_coverage",
                        "begin_stop",
                        "poll",
                        "read",
                        "stage:witness",
                        "read",
                        "stage:witness",
                        "stage:finish",
                        "complete:stop"
                    ]
                );
                assert!(!events.iter().any(|line| line == "drop"));
                drop(stopped);
                assert_eq!(
                    entries(&log).iter().filter(|line| *line == "drop").count(),
                    1
                );
            }
        }

        #[test]
        fn native_deadlines_do_not_restart_between_slices() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Published]);
            let mut lane = ScriptedLane::new(&log);
            lane.partial_refresh_reads.extend(1..=1000);
            let deadlines = Rc::clone(&lane.io_deadlines);
            let mut outcome = before_collection(&mut driver, Some(lane), None);
            let now = Instant::now();
            for _ in 0..100 {
                if deadlines
                    .borrow()
                    .iter()
                    .any(|(kind, _)| *kind == "post-read")
                {
                    break;
                }
                outcome = slice(&mut driver, outcome, now, 1);
            }
            let reads = deadlines
                .borrow()
                .iter()
                .filter(|(kind, _)| *kind == "post-read")
                .count();
            assert_eq!(reads, 1);
            let outcome = complete(&mut driver, outcome, now + Duration::from_secs(1));
            assert!(outcome.retained.is_none());
            assert_eq!(
                deadlines
                    .borrow()
                    .iter()
                    .filter(|(kind, _)| *kind == "post-read")
                    .count(),
                reads,
                "expiry cannot restart the native refresh window"
            );
            assert_eq!(
                entries(&log)
                    .iter()
                    .filter(|line| line.starts_with("refresh-loss:"))
                    .count(),
                1
            );
        }

        #[test]
        fn stopped_native_owner_survives_final_publication_pending_and_error() {
            for fail in [false, true] {
                let log = Log::default();
                let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Pending]);
                let mut outcome =
                    before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
                let now = Instant::now();
                for _ in 0..100 {
                    if driver.changes.len() == 2 {
                        break;
                    }
                    outcome = slice(&mut driver, outcome, now, 1);
                }
                assert_eq!(driver.changes, [false, false]);
                assert!(matches!(
                    outcome.retained.as_ref().unwrap().native,
                    Some(RetainedNative::Stopped(_))
                ));
                assert!(outcome.stopped.is_none());
                assert!(!entries(&log).iter().any(|line| line == "drop"));
                driver
                    .polls
                    .push_back(if fail { Poll::Fail } else { Poll::Published });
                if fail {
                    for _ in 0..8 {
                        if outcome.retained.as_ref().unwrap().block.is_some() {
                            break;
                        }
                        outcome = slice(&mut driver, outcome, now, 1);
                    }
                    let run = outcome.retained.as_ref().unwrap();
                    assert_eq!(run.block, Some(RetainedBlock::Publication));
                    assert!(matches!(run.native, Some(RetainedNative::Stopped(_))));
                    assert_eq!(
                        outcome.error.as_ref().unwrap().to_string(),
                        "original publication failure"
                    );
                    assert!(
                        !entries(&log)
                            .iter()
                            .any(|line| line == "complete:stop" || line == "drop")
                    );
                } else {
                    let mut outcome = complete(&mut driver, outcome, now);
                    finish_native(
                        outcome.stopped.take(),
                        |_| driver.scene.note("final-sink"),
                        &|| false,
                        &mut |_| {},
                        |s| {
                            drop(s);
                            ExitRelease::Reclaimed
                        },
                    );
                    let log = entries(&log);
                    assert!(
                        log.iter().position(|s| s == "final-sink").unwrap()
                            < log.iter().position(|s| s == "drop").unwrap()
                    );
                }
            }
        }

        #[test]
        fn zero_pass_completion_preserves_cause_accounting_and_first_error() {
            for (scoped, failed) in [(false, false), (true, false), (false, true), (true, true)] {
                let log = Log::default();
                let mut driver = Driver::new(&log, scoped, &[Poll::Published, Poll::Published]);
                let mut lane = ScriptedLane::new(&log);
                if scoped {
                    lane.scope_coverage = CaptureScopeCoverage::Cgroup;
                }
                let outcome = if failed {
                    driver.pending = true;
                    let outcome = drive_initial(
                        &mut driver,
                        lane,
                        windows(),
                        Some(anyhow!("first run failure")),
                    );
                    assert!(outcome.retained.as_ref().unwrap().stop_cause.is_none());
                    // This cancellation arrives during finite completion,
                    // after the original error/gate, through the same control.
                    driver.stop.set(true);
                    outcome
                } else {
                    before_collection(&mut driver, Some(lane), None)
                };
                let outcome = complete(&mut driver, outcome, Instant::now());
                assert_eq!(
                    (driver.scene.scans, driver.applies, driver.emissions),
                    (0, 0, 0)
                );
                assert_eq!(driver.host_stops, 1);
                assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 0);
                assert_eq!(
                    entries(&log)
                        .iter()
                        .filter(|line| *line == "gap:cgroup collection cancelled before launch")
                        .count(),
                    usize::from(scoped && !failed),
                    "preserve the actual scoped startup diagnostic before the generic zero-pass marker"
                );
                assert_eq!(driver.changes.len(), if scoped && !failed { 3 } else { 2 });
                if failed {
                    assert_eq!(
                        outcome.error.as_ref().unwrap().to_string(),
                        "first run failure"
                    );
                    assert!(outcome.zero_pass.is_none());
                    if let Some(control) = &driver.control {
                        assert!(
                            control.check().is_err(),
                            "finite cancellation latches the original shared control"
                        );
                    }
                } else {
                    let zero = outcome.zero_pass.unwrap();
                    assert_eq!(zero.cause, ZeroPassCause::OperatorStop);
                    assert_eq!(zero.discarded, 0);
                    assert!(zero.elapsed < GATE_TIMEOUT);
                    assert!(outcome.error.is_none());
                }
            }
        }

        #[test]
        fn scan_zero_pass_failure_retains_its_best_effort_status_channel() {
            for failure_at in 0..3 {
                let log = Log::default();
                let mut driver = Driver::new(
                    &log,
                    false,
                    &[
                        Poll::Published,
                        if failure_at == 1 {
                            Poll::Fail
                        } else {
                            Poll::Published
                        },
                    ],
                );
                let mut outcome = before_collection(&mut driver, None, None);
                let now = Instant::now();
                if failure_at != 0 {
                    for _ in 0..30 {
                        if outcome.retained.as_ref().unwrap().block.is_some() {
                            break;
                        }
                        outcome = slice_with(&mut driver, outcome, now, 1, &mut |driver, point| {
                            if failure_at == 2 && matches!(&point, Publish::Stop { .. }) {
                                driver.scene.note("diagnostic-output-attempt");
                                Err(anyhow!("partial diagnostic output failed"))
                            } else {
                                publish(driver, point)
                            }
                        });
                    }
                    let run = outcome.retained.as_ref().unwrap();
                    assert!(
                        outcome.error.is_none(),
                        "best-effort diagnostic failure cannot change F9 status"
                    );
                    assert_eq!(run.block, Some(RetainedBlock::Publication));
                    assert_eq!(
                        run.terminal_callback_error.as_ref().unwrap().to_string(),
                        if failure_at == 1 {
                            "original publication failure"
                        } else {
                            "partial diagnostic output failed"
                        }
                    );
                    assert!(run.native.is_none());
                    let phase = if failure_at == 1 {
                        RetainedTerminalPhase::FinalCommitAttempted
                    } else {
                        RetainedTerminalPhase::EmitStopAttempted
                    };
                    assert!(
                        matches!(run.pass, RetainedPass::Terminal { phase: actual } if actual == phase)
                    );
                    assert!(
                        outcome.zero_pass.is_none(),
                        "an unfinished diagnostic is not finalized"
                    );
                    let outcome = slice_with(&mut driver, outcome, now, 100, &mut |_, _| {
                        panic!("a failed diagnostic callback cannot replay")
                    });
                    assert!(outcome.retained.is_some() && outcome.error.is_none());
                } else {
                    let outcome = complete(&mut driver, outcome, now);
                    assert!(outcome.error.is_none());
                    assert!(outcome.zero_pass.is_some());
                    assert!(outcome.stopped.is_none());
                    assert_eq!(
                        entries(&log)
                            .iter()
                            .filter(|s| *s == "complete:stop")
                            .count(),
                        1
                    );
                }
            }
        }

        // P1: a failed publication before any collection resolves to the
        // terminal failure gap without replaying the failed poll.
        #[test]
        fn retained_block_p1_resolves_like_sync() {
            for between_passes in [false, true] {
                let log = Log::default();
                let mut driver = if between_passes {
                    let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
                    driver.pending_on_tick = Some(1);
                    driver.stop_on_emission = false;
                    driver.interval = Duration::from_secs(60);
                    driver
                } else {
                    let mut driver = Driver::new(&log, false, &[Poll::Fail]);
                    driver.pending = true;
                    driver
                };
                let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
                driver.assert_retained(&outcome);
                assert_eq!(
                    error_text(&outcome),
                    Some("original publication failure".into())
                );
                let run = outcome.retained.as_ref().unwrap();
                assert_eq!(run.block, Some(RetainedBlock::Publication));
                assert!(matches!(run.pass, RetainedPass::BeforeCollection));
                assert_eq!(run.completed_passes, u64::from(between_passes));
                assert_eq!(run.discarded_collections, 0);
                if between_passes {
                    assert_ne!((driver.collected_ptr, driver.report_ptr), (0, 0));
                    assert_eq!(
                        (driver.scene.scans, driver.applies, driver.emissions),
                        (1, 1, 1),
                        "the completed pass stays counted once"
                    );
                } else {
                    assert_eq!((driver.collected_ptr, driver.report_ptr), (0, 0));
                }
                let polls = driver.changes.len();
                assert_eq!(polls, if between_passes { 2 } else { 1 });

                driver.arm_dispose(&[
                    DisposeStep::CommitPoll,
                    DisposeStep::FinishBegin,
                    DisposeStep::FinishPoll,
                ]);
                assert!(driver.dispose_armed);
                let now = Instant::now();
                let mut outcome = slice(&mut driver, outcome, now, 1);
                assert_eq!(
                    outcome.retained.as_ref().unwrap().block,
                    Some(RetainedBlock::Publication)
                );
                assert_eq!((driver.dispose_calls, driver.dispose_commit_polls), (1, 1));
                assert!(driver.publication_pending());
                outcome = slice(&mut driver, outcome, now, 1);
                assert_eq!(
                    outcome.retained.as_ref().unwrap().block,
                    Some(RetainedBlock::Publication)
                );
                assert_eq!((driver.dispose_calls, driver.dispose_finish_begins), (2, 1));
                outcome = slice(&mut driver, outcome, now, 1);
                let run = outcome.retained.as_ref().unwrap();
                assert_eq!(run.block, None);
                assert!(matches!(
                    run.pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::FailureGap
                    }
                ));
                assert_eq!((driver.dispose_calls, driver.dispose_finish_polls), (3, 1));
                assert!(driver.dispose_script.is_empty());
                assert!(!driver.publication_pending());
                assert_eq!(driver.changes.len(), polls, "the failed poll never replays");
                assert_eq!(
                    error_text(&outcome),
                    Some("original publication failure".into())
                );
                assert_eq!(run.discarded_collections, 0);

                let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
                assert_eq!(
                    error_text(&outcome),
                    Some("original publication failure".into())
                );
                assert!(outcome.zero_pass.is_none());
                assert_eq!(
                    outcome.stopped.as_ref().unwrap().summary.passes,
                    u64::from(between_passes)
                );
                assert_eq!(
                    driver.changes.len(),
                    polls + 1,
                    "only the final commit polls again"
                );

                let twin_log = Log::default();
                let (twin, _) = if between_passes {
                    sync_emit_fail(
                        &twin_log,
                        false,
                        &[Poll::Published],
                        "original publication failure",
                    )
                } else {
                    let mut twin = Driver::new(&twin_log, false, &[]);
                    let outcome = drive_initial(
                        &mut twin,
                        ScriptedLane::new(&twin_log),
                        windows(),
                        Some(anyhow!("original publication failure")),
                    );
                    assert!(outcome.retained.is_none());
                    (outcome, twin)
                };
                assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
                assert_eq!(error_text(&outcome), error_text(&twin));
                assert_eq!(
                    outcome.stopped.as_ref().unwrap().events,
                    twin.stopped.as_ref().unwrap().events
                );
                assert_eq!(
                    outcome.stopped.as_ref().unwrap().summary.passes,
                    twin.stopped.as_ref().unwrap().summary.passes
                );
            }
        }

        // P2: a failed publication over an unapplied collection discards that
        // collection (the failure path still drops unapplied work), then
        // reports the failure gap.
        #[test]
        fn retained_block_p2_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.pending_on_collect = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(run.pass, RetainedPass::Collected { .. }));
            assert_eq!(driver.changes, [false]);
            assert_eq!((driver.scene.scans, driver.applies), (1, 0));

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            assert_eq!((driver.dispose_calls, driver.dispose_commit_polls), (1, 1));
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(run.discarded_collections, 1);
            assert_eq!(driver.changes, [false], "the failed poll never replays");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert!(outcome.zero_pass.is_none());
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 0);

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            let twin = drive_initial(
                &mut twin,
                ScriptedLane::new(&twin_log),
                windows(),
                Some(anyhow!("original publication failure")),
            );
            assert!(twin.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P3: a failed first commit resolves to the failure gap; the applied
        // report stays the same object and the commit never replays.
        #[test]
        fn retained_block_p3_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            let RetainedPass::Applied { report, phase } = &run.pass else {
                panic!("retain the exact applied report");
            };
            assert_eq!(*phase, AppliedPassPhase::FirstCommitAttempted);
            assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
            assert_eq!((driver.scene.scans, driver.applies), (1, 1));
            assert_eq!(driver.changes.len(), 1);

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.changes.len(), 1, "the failed commit never replays");
            assert_eq!(driver.applies, 1, "no report is applied twice");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(run.discarded_collections, 0);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 1);

            let twin_log = Log::default();
            let (twin, _) = sync_emit_fail(
                &twin_log,
                false,
                &[Poll::Published],
                "original publication failure",
            );
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
            assert_eq!(
                outcome.stopped.as_ref().unwrap().summary.passes,
                twin.stopped.as_ref().unwrap().summary.passes
            );
        }

        // P4: a failed scoped-receipts commit resolves to the failure gap;
        // scoped completion ran exactly once and never runs again.
        #[test]
        fn retained_block_p4_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published, Poll::Pending, Poll::Fail]);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            let RetainedPass::Applied { report, phase } = &run.pass else {
                panic!("retain the exact applied report");
            };
            assert_eq!(*phase, AppliedPassPhase::ScopedReceiptsAttempted);
            assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
            assert_eq!((driver.finishes, driver.changes.len()), (1, 3));

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.changes.len(), 3, "the failed commit never replays");
            assert_eq!(driver.finishes, 1, "scoped completion never reruns");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let twin_log = Log::default();
            let (twin, _) = sync_emit_fail(
                &twin_log,
                true,
                &[Poll::Published, Poll::Published],
                "original publication failure",
            );
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P5: a failed pass emission resolves to the failure gap; the pass
        // stays counted once and the emission never replays.
        #[test]
        fn retained_block_p5_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.stop_after_poll = Some(1);
            let mut outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.polls.push_back(Poll::Published);
            for _ in 0..8 {
                if matches!(
                    outcome.retained.as_ref().unwrap().pass,
                    RetainedPass::Applied {
                        phase: AppliedPassPhase::ReadyToEmit,
                        ..
                    }
                ) {
                    break;
                }
                outcome = slice(&mut driver, outcome, Instant::now(), 1);
            }
            let outcome = slice_with(
                &mut driver,
                outcome,
                Instant::now(),
                1,
                &mut |driver, point| {
                    assert!(matches!(point, Publish::Pass { .. }));
                    driver.emissions += 1;
                    Err(anyhow!("partial pass output failed"))
                },
            );
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            let RetainedPass::Applied { report, phase } = &run.pass else {
                panic!("retain the same report on output failure");
            };
            assert_eq!(*phase, AppliedPassPhase::EmissionAttempted);
            assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
            assert_eq!(run.completed_passes, 1);
            assert_eq!(driver.emissions, 1);
            assert_eq!(
                error_text(&outcome),
                Some("partial pass output failed".into())
            );

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(run.completed_passes, 1, "the pass stays counted once");
            assert_eq!(driver.emissions, 1, "the failed emission never replays");
            assert_eq!(
                error_text(&outcome),
                Some("partial pass output failed".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("partial pass output failed".into())
            );
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 1);

            let twin_log = Log::default();
            let (twin, _) = sync_emit_fail(
                &twin_log,
                false,
                &[Poll::Published],
                "partial pass output failed",
            );
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P6: a scoped-startup gap without a collection control records its
        // own first error, then reports the failure gap. The loop cannot
        // reach this state on its own (entering the phase needs a cancelled
        // control, blocking needs none, and cancellation is sticky), so the
        // test plants the blocked state the loop arm describes.
        #[test]
        fn retained_block_p6_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published]);
            let mut outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            for _ in 0..8 {
                if matches!(
                    outcome.retained.as_ref().unwrap().pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::ScopedStartupGap,
                    }
                ) {
                    break;
                }
                outcome = slice(&mut driver, outcome, now, 1);
            }
            let (mut run, error) = retained(outcome);
            assert!(error.is_none());
            assert!(run.control.as_ref().unwrap().check().is_err());
            run.control = None;
            run.block = Some(RetainedBlock::Publication);
            let mut outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };

            driver.arm_dispose(&[]);
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.dispose_calls, 1);
            assert_eq!(
                error_text(&outcome),
                Some("scoped startup gap without collection control".into())
            );
            assert_eq!(driver.changes.len(), 1, "no callback replays");
            assert_eq!(run.completed_passes, 0);
            assert_eq!(run.discarded_collections, 0);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("scoped startup gap without collection control".into())
            );
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);
            assert!(outcome.zero_pass.is_none());
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 0);
        }

        // P7: a failed scoped-startup commit resolves to the failure gap.
        #[test]
        fn retained_block_p7_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published, Poll::Fail]);
            let outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::ScopedStartupCommitAttempted,
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(driver.changes.len(), 2);
            assert_eq!(run.completed_passes, 0);

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(driver.changes.len(), 2, "the failed commit never replays");
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(
                gap_subjects(&log),
                [
                    "gap:cgroup collection cancelled before launch",
                    "gap:inventory capture failed",
                ]
            );
            assert!(outcome.zero_pass.is_none());
        }

        // P8: a failed retiring publication resolves back to the native stop,
        // where the set error makes the error disposition admissible.
        #[test]
        fn retained_block_p8_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.pending = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));

            driver.arm_dispose(&[]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            assert!(matches!(
                outcome.retained.as_ref().unwrap().pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            let outcome =
                pump_until_block_or_final(&mut driver, outcome, now, &mut |driver, point| {
                    if matches!(point, Publish::Retiring { .. }) {
                        Err(anyhow!("retiring publish failed"))
                    } else {
                        publish(driver, point)
                    }
                });
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::RetiringAttempted,
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into()),
                "the first error is kept"
            );

            driver.arm_dispose(&[DisposeStep::CommitPoll]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            let lane = NativeLane::start(ScriptedLane::new(&twin_log), &mut twin, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
            let stop = || false;
            let clock = LoopClock {
                deadline: None,
                stop: &stop,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let twin = run_classic_finalizing(
                &mut twin,
                Some(lane),
                &clock,
                Some(anyhow!("original publication failure")),
                &mut |_, point| {
                    if matches!(point, Publish::Retiring { .. }) {
                        Err(anyhow!("retiring publish failed"))
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(twin.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );
        }

        // P9: a failed final commit resolves to the stop emission when a
        // native owner or a zero-pass diagnostic remains, else completes.
        #[test]
        fn retained_block_p9_resolves_like_sync() {
            // Native owner: emit the stop after disposal.
            let log = Log::default();
            let mut driver =
                Driver::new(&log, false, &[Poll::Published, Poll::Pending, Poll::Fail]);
            let outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FinalCommitAttempted,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Stopped(_))));
            assert_eq!(driver.changes.len(), 3);
            driver.arm_dispose(&[DisposeStep::FinishPoll]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStop
                }
            ));
            assert_eq!(driver.changes.len(), 3, "the failed commit never replays");
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert!(outcome.zero_pass.is_some());

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            twin.commit_failures
                .push_back("original publication failure");
            twin.stop.set(true);
            let twin_outcome = drive(&mut twin, ScriptedLane::new(&twin_log), windows());
            assert!(twin_outcome.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin_outcome));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin_outcome.stopped.as_ref().unwrap().events
            );

            // Best effort: no native owner but a zero-pass diagnostic keeps
            // the terminal error on its own channel and still emits the stop.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
            let outcome = before_collection(&mut driver, None, None);
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FinalCommitAttempted,
                }
            ));
            assert!(run.native.is_none());
            assert!(error_text(&outcome).is_none());
            assert_eq!(
                run.terminal_callback_error.as_ref().unwrap().to_string(),
                "original publication failure"
            );
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStop
                }
            ));
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(outcome.retained.is_none());
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert!(outcome.zero_pass.is_some());
            assert!(outcome.stopped.is_none());

            // Neither owner nor diagnostic: complete at once.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
            let outcome = before_collection(&mut driver, None, Some(anyhow!("first run failure")));
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FinalCommitAttempted,
                }
            ));
            assert!(run.native.is_none());
            assert_eq!(error_text(&outcome), Some("first run failure".into()));
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::Complete
                }
            ));
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(error_text(&outcome), Some("first run failure".into()));
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);
            assert!(outcome.zero_pass.is_none());
            assert!(outcome.stopped.is_none());
        }

        // P10: a failed stop emission completes; the failed emission never
        // replays and a best-effort diagnostic keeps its own channel.
        #[test]
        fn retained_block_p10_resolves_like_sync() {
            // Native owner with a failed stop emission.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Published]);
            let outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            let outcome =
                pump_until_block_or_final(&mut driver, outcome, now, &mut |driver, point| {
                    if matches!(point, Publish::Stop { .. }) {
                        driver.scene.note("diagnostic-output-attempt");
                        Err(anyhow!("partial stop output failed"))
                    } else {
                        publish(driver, point)
                    }
                });
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStopAttempted,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Stopped(_))));
            assert_eq!(
                error_text(&outcome),
                Some("partial stop output failed".into())
            );
            let stops = entries(&log)
                .iter()
                .filter(|line| *line == "diagnostic-output-attempt")
                .count();
            assert_eq!(stops, 1);

            driver.arm_dispose(&[DisposeStep::CommitPoll]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::Complete
                }
            ));
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("partial stop output failed".into())
            );
            assert_eq!(
                entries(&log)
                    .iter()
                    .filter(|line| *line == "diagnostic-output-attempt")
                    .count(),
                1,
                "the failed stop emission never replays"
            );
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);

            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            twin.stop.set(true);
            let lane = NativeLane::start(ScriptedLane::new(&twin_log), &mut twin, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
            let stop = Rc::clone(&twin.stop);
            let clock = LoopClock {
                deadline: None,
                stop: &|| stop.get(),
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let twin =
                run_classic_finalizing(&mut twin, Some(lane), &clock, None, &mut |_, point| {
                    if matches!(point, Publish::Stop { .. }) {
                        Err(anyhow!("partial stop output failed"))
                    } else {
                        Ok(())
                    }
                });
            assert!(twin.retained.is_none());
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );

            // Best effort: no native owner, zero-pass diagnostic, the stop
            // emission failure stays on the terminal channel.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Published]);
            let outcome = before_collection(&mut driver, None, None);
            let outcome =
                pump_until_block_or_final(&mut driver, outcome, now, &mut |driver, point| {
                    if matches!(point, Publish::Stop { .. }) {
                        Err(anyhow!("partial diagnostic output failed"))
                    } else {
                        publish(driver, point)
                    }
                });
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::EmitStopAttempted,
                }
            ));
            assert!(run.native.is_none());
            assert!(error_text(&outcome).is_none());
            assert_eq!(
                run.terminal_callback_error.as_ref().unwrap().to_string(),
                "partial diagnostic output failed"
            );
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::Complete
                }
            ));
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(outcome.retained.is_none());
            assert!(error_text(&outcome).is_none());
            assert!(outcome.zero_pass.is_some());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
        }

        // C1: an unapplied collection on the retained path is still
        // discarded, then the zero-pass gap accounts it — while the
        // synchronous zero-pass stop keeps its collection scan-only
        // instead (P1-2). The twin below pins that divergence: the
        // retained path needs its own lifecycle design for a kept pass.
        #[test]
        fn retained_block_c1_discards_while_sync_keeps_scan_only() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.pending_on_collect = true;
            driver.stop_after_poll = Some(1);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert!(error_text(&outcome).is_none());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));
            let RetainedPass::Collected {
                collected,
                scan_now_ns,
            } = &run.pass
            else {
                panic!("retain the exact unapplied collection");
            };
            assert!(*scan_now_ns > 0);
            let CollectedPass::Legacy(Ok(catalog)) = collected else {
                panic!("the original catalog must remain owned");
            };
            assert_eq!(catalog.processes.as_ptr() as usize, driver.collected_ptr);
            assert_eq!((driver.scene.scans, driver.applies), (1, 0));
            assert_eq!(driver.changes.len(), 1);

            driver.arm_dispose(&[]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::ZeroPassGap,
                }
            ));
            assert_eq!(run.discarded_collections, 1);
            assert_eq!(driver.dispose_calls, 1);
            assert_eq!(driver.applies, 0, "the collection is never applied");
            assert_eq!(driver.changes.len(), 1, "no callback replays");

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            let zero = outcome.zero_pass.unwrap();
            assert_eq!(zero.cause, ZeroPassCause::OperatorStop);
            assert_eq!(zero.discarded, 1);
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);

            // The synchronous twin keeps its collection scan-only
            // instead of discarding: it publishes one pass and names
            // stopped-before-attach, never the zero-pass gap.
            let twin_log = Log::default();
            let mut twin = Driver::new(&twin_log, false, &[]);
            twin.stop_in_collector = true;
            let twin = drive(&mut twin, ScriptedLane::new(&twin_log), windows());
            assert!(
                twin.retained.is_none(),
                "the mid-pass stop still finalizes synchronously"
            );
            assert!(
                twin.zero_pass.is_none(),
                "the sync twin keeps its pass instead"
            );
            assert_eq!(
                twin.stopped.as_ref().unwrap().summary.passes,
                1,
                "the sync twin publishes its kept pass"
            );
            assert_eq!(
                gap_subjects(&twin_log),
                [format!("gap:{STOPPED_BEFORE_ATTACH_SUBJECT}")],
                "the sync twin names stopped-before-attach, not zero-pass"
            );
            assert_eq!(error_text(&outcome), error_text(&twin));
        }

        const STOP_DISCARD_GAP_SUBJECT: &str = "live inventory transaction";
        const STOP_DISCARD_GAP_REASON: &str = "a process mapping a provider was dropped before it was admitted, while the capture was stopping; its calls were not observed";

        fn has_stop_discard_gap(scene: &Scene) -> bool {
            scene.coordinator.registry().gaps().iter().any(|gap| {
                gap.subject == STOP_DISCARD_GAP_SUBJECT && gap.reason == STOP_DISCARD_GAP_REASON
            })
        }

        fn has_old_newcomer_wording(scene: &Scene) -> bool {
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.reason.contains("a new process"))
        }

        const POST_PASS_GAP_SUBJECT: &str = "discovery coverage ended before stop";

        const STOP_DIFF_GAP_SUBJECT: &str = "processes missed by the latest scan";

        const STOP_ENUMERATION_LOST_SUBJECT: &str = "stop-time enumeration incomplete";

        const DROPPED_COVERAGE_SUBJECT: &str = "dropped collection coverage";

        fn post_pass_gap_reason(pids: &[u32]) -> String {
            format!(
                "{} process(es) started after the last completed pass and were not scanned; their provider mappings are unknown (pids {})",
                pids.len(),
                pids.iter()
                    .map(|pid| pid.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }

        fn has_post_pass_gap(scene: &Scene, pids: &[u32]) -> bool {
            let reason = post_pass_gap_reason(pids);
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.subject == POST_PASS_GAP_SUBJECT && gap.reason == reason)
        }

        fn has_any_post_pass_gap(scene: &Scene) -> bool {
            scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.subject == POST_PASS_GAP_SUBJECT)
        }

        // A stop that lands between collection and apply drops a catalog
        // that already holds a provider newcomer (pid 8 joins scan 2 with
        // decoded provider tables, then scan 2 discards). The dropped
        // newcomer must leave a named gap: its calls were not observed.
        // The joiner never admits and the completed pass still publishes.
        #[test]
        fn stop_discard_with_provider_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.scene.joiner_tables = true;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                outcome.zero_pass.is_none(),
                "one pass completed before the stop"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!(driver.host_stops, 1, "the F9 gate remains once-only");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a provider newcomer dropped at stop must mark unobserved calls: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: the same discarded pass with a provider-free joiner (no
        // decoded tables) leaves no mark — nothing provider-related was
        // dropped.
        #[test]
        fn stop_discard_with_provider_free_newcomer_marks_no_gap() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                outcome.zero_pass.is_none(),
                "one pass completed before the stop"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                !has_stop_discard_gap(&driver.scene),
                "a checked-clean newcomer dropped at stop must not mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: a discarded pass with no newcomer at all leaves no mark.
        #[test]
        fn stop_discard_without_newcomer_marks_no_gap() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                outcome.zero_pass.is_none(),
                "one pass completed before the stop"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                !has_stop_discard_gap(&driver.scene),
                "a newcomer-free discard must not mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // The maps-match arm: a joiner attributed to the pinned provider
        // by exact maps identity (no decode of its own) is still a
        // provider newcomer when its pass discards.
        #[test]
        fn stop_discard_with_maps_matched_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.scene.joiner_maps_matched = true;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a maps-matched provider newcomer dropped at stop must mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Retained C1: a stop during a pending publication retains the
        // unapplied collection, and disposal drops it. A provider
        // newcomer in that dropped catalog marks like the sync seam.
        #[test]
        fn retained_c1_discard_with_provider_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.scene.joiner = Some((8, 800, 1));
            driver.scene.joiner_tables = true;
            driver.pending_on_collect = true;
            driver.stop_after_poll = Some(1);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));

            driver.arm_dispose(&[]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::ZeroPassGap,
                }
            ));
            assert_eq!(run.discarded_collections, 1);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(outcome.zero_pass.as_ref().unwrap().discarded, 1);
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a provider newcomer dropped at retained disposal must mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Retained P2: a failed publication with an unapplied collection
        // drops the collection at disposal. Same mark, same newcomer.
        #[test]
        fn retained_p2_discard_with_provider_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.scene.joiner = Some((8, 800, 1));
            driver.scene.joiner_tables = true;
            driver.pending_on_collect = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Publication));
            assert!(matches!(run.pass, RetainedPass::Collected { .. }));

            driver.arm_dispose(&[DisposeStep::CommitPoll, DisposeStep::FinishPoll]);
            let now = Instant::now();
            let mut outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap,
                }
            ));
            assert_eq!(run.discarded_collections, 1);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "a provider newcomer dropped at failed disposal must mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // The interfaces arm: a joiner decoded only through a provider
        // interface (no tables) is still a provider newcomer when its
        // pass discards, and the mark no longer claims it is new.
        #[test]
        fn stop_discard_with_interfaces_only_newcomer_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.scene.joiner_interfaces = true;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "an interfaces-only provider newcomer dropped at stop must mark: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                !has_old_newcomer_wording(&driver.scene),
                "the mark must not claim the process is new: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // An old process that an applied pass left unadmitted
        // (`NotSelected` past the cap) but a discarded pass scans with
        // provider tables: the drop still marks, without "new".
        #[test]
        fn stop_discard_with_unadmitted_old_member_marks_unobserved_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.source.spawn(9, 900);
            driver.scene.straggler = Some((9, 900));
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none(),
                "the applied pass never admitted the capped-out member"
            );
            assert!(
                has_stop_discard_gap(&driver.scene),
                "an old-but-unadmitted provider member dropped at stop must mark: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                !has_old_newcomer_wording(&driver.scene),
                "the mark must not claim the old member is new: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // An old process that every pass leaves unscanned (`NotSelected`
        // past the cap, never admitted) and that the discarded pass also
        // never scans: the drop names its pid, so an in-window process
        // enumerated only in a discarded collection is never silent.
        #[test]
        fn stop_discard_with_unscanned_old_member_names_its_pid() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.source.spawn(9, 900);
            driver.scene.straggler = Some((9, 900));
            driver.scene.straggler_status =
                Some(crate::inspect_system::MemberStatus::NotSelected { loss: None });
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none(),
                "no pass ever admitted the capped-out member"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == DROPPED_COVERAGE_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("an unscanned member dropped at stop must mark its pid");
            assert!(
                reason.contains("pids 9"),
                "the gap must name the unscanned pid, got: {reason}"
            );
        }

        // Twin: a selected-but-unreadable member in the discarded pass
        // is unscanned too — its member gaps drop with the catalog, so
        // the drop names its pid the same way.
        #[test]
        fn stop_discard_with_unreadable_old_member_names_its_pid() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.source.spawn(9, 900);
            driver.scene.straggler = Some((9, 900));
            driver.scene.straggler_status = Some(crate::inspect_system::MemberStatus::Unreadable {
                reason: "pin failed".into(),
            });
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none(),
                "no pass ever admitted the unreadable member"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == DROPPED_COVERAGE_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("an unreadable member dropped at stop must mark its pid");
            assert!(
                reason.contains("pids 9"),
                "the gap must name the unreadable pid, got: {reason}"
            );
        }

        // Twin: a discarded pass whose members all scanned or already
        // admitted leaves no dropped-coverage mark — the disclosure
        // fires only for unscanned never-admitted members.
        #[test]
        fn stop_discard_with_scanned_members_marks_no_dropped_coverage() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != DROPPED_COVERAGE_SUBJECT),
                "a clean discard must not mark dropped coverage: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: an applied pass records its scanned members' task
        // identities for next-pass freshness; a discarded scan records
        // nothing (its outcomes never applied).
        #[test]
        fn applied_pass_records_scanned_tasks_for_freshness() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            let freshness: Vec<(u32, Option<u64>)> = driver
                .scene
                .coordinator
                .scan_freshness_for_test()
                .iter()
                .copied()
                .collect();
            assert_eq!(
                freshness,
                vec![(PID, Some(START))],
                "the applied pass scanned pid 7; the discarded scan adds nothing"
            );
        }

        // EXEC hooks for never-admitted pids that drain after the last
        // completed pass: two newcomers (one hooks twice) leave one
        // coverage gap naming two unknown processes.
        #[test]
        fn post_pass_exec_newcomers_mark_unknown_coverage() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![9, 10, 9]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(9).is_none()
                    && driver.scene.coordinator.adapter().live_id(10).is_none(),
                "post-pass newcomers are never admitted"
            );
            assert!(
                has_post_pass_gap(&driver.scene, &[9, 10]),
                "two post-pass EXEC newcomers must mark unknown coverage: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // The post-pass coverage mark names the unscanned processes,
        // not just their count: two newcomers (one hooks twice) leave
        // one gap listing both pids.
        #[test]
        fn post_pass_exec_newcomers_name_their_pids() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![9, 10, 9]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == POST_PASS_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("two post-pass EXEC newcomers must mark unknown coverage");
            assert!(
                reason.contains("pids 9, 10"),
                "the gap must name the unscanned pids, got: {reason}"
            );
        }

        // The pid list is bounded: twelve newcomers name ten and count
        // the rest, so a fork storm cannot flood the report.
        #[test]
        fn post_pass_exec_newcomers_bound_a_long_pid_list() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back((20..32).collect::<Vec<u32>>());
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == POST_PASS_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("twelve post-pass EXEC newcomers must mark unknown coverage");
            assert!(
                reason.starts_with("12 process(es)"),
                "the count stays exact, got: {reason}"
            );
            assert!(
                reason.contains("pids 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, and 2 more"),
                "the list names ten and counts the rest, got: {reason}"
            );
        }

        // Twin: the same pid hooking as two tasks (pid reuse: the first
        // exits, the number is reused) counts twice — the producer task
        // ticket, not the pid number, is the counted identity.
        #[test]
        fn post_pass_exec_reused_pid_counts_each_task() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_ticketed_execs
                .push_back(vec![(9, 101), (9, 102)]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == POST_PASS_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("two post-pass tasks must mark unknown coverage");
            assert!(
                reason.starts_with("2 process(es)"),
                "each reused task counts, got: {reason}"
            );
            assert!(
                reason.contains("pids 9"),
                "the gap names the reused pid, got: {reason}"
            );
        }

        // A process live at stop that no completed pass ever enumerated
        // is a stop-diff newcomer: the terminal disclosure names it, so
        // a starter that never execs cannot stay invisible.
        #[test]
        fn stop_diff_names_a_never_enumerated_live_process() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![PID, 99];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("a never-enumerated live process must mark unknown coverage");
            assert!(
                reason.contains("(pids 99)"),
                "the gap names exactly the newcomer, got: {reason}"
            );
        }

        // A task the first pass enumerated but the latest missed still
        // reports: enumeration memory keeps the latest pass only, so
        // the gap names the latest completed pass, never every pass.
        #[test]
        fn stop_diff_names_a_task_only_the_latest_pass_missed() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(3);
            driver.scene.leaver = Some((99, START + 1, 2));
            driver.stopped_pids = vec![PID, 99];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert_eq!((driver.scene.scans, driver.applies), (3, 2));
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("a task the latest pass missed must mark unknown coverage");
            assert!(
                reason.contains("not enumerated by the latest completed pass"),
                "the gap names the latest pass, got: {reason}"
            );
            assert!(
                reason.contains("(pids 99)"),
                "the gap names exactly the leaver, got: {reason}"
            );
        }

        // A task the latest pass enumerated stays silent at stop: the
        // diff reports only what the latest completed pass missed.
        #[test]
        fn stop_diff_stays_silent_for_enumerated_tasks() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![PID];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != STOP_DIFF_GAP_SUBJECT),
                "an enumerated task live at stop stays silent: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // A post-pass exec newcomer is named once, by the exec gap: the
        // stop diff never double-reports a pid the exec set already holds.
        #[test]
        fn stop_diff_skips_exec_newcomers() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![9];
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![9]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(
                has_post_pass_gap(&driver.scene, &[9]),
                "the exec gap names the newcomer: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != STOP_DIFF_GAP_SUBJECT),
                "the stop diff never double-reports an exec newcomer: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // A stop-time enumeration that lost members says so: late
        // starters among the unlisted are invisible, never silently
        // covered.
        #[test]
        fn stop_diff_reports_lost_enumeration_members() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![PID];
            driver.stop_lost = 3;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == STOP_ENUMERATION_LOST_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("lost stop-time enumeration members must mark incomplete coverage");
            assert!(
                reason.starts_with("3 /proc member(s)"),
                "the gap counts the unlisted members, got: {reason}"
            );
        }

        // A repeated terminal disclosure stays silent: the stop diff
        // fires once.
        #[test]
        fn stop_diff_fires_once_across_repeated_terminal_calls() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            driver.stopped_pids = vec![99];
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let diff_gaps = || {
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .filter(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                    .count()
            };
            let fired = diff_gaps();
            assert_eq!(fired, 1, "the stop diff fires at the stop");
            let _ = diff_gaps;
            // A repeat restates newcomers and loss alike, yet stages
            // nothing: the latch covers the loss mark too.
            let restaged = driver.scene.coordinator.note_post_pass_newcomers(&[99], 7);
            assert!(!restaged, "a repeated terminal call stages nothing");
            let rerun = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == STOP_DIFF_GAP_SUBJECT)
                .count();
            assert_eq!(rerun, 1, "a repeated terminal call stays silent");
            assert!(
                driver
                    .scene
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .all(|gap| gap.subject != STOP_ENUMERATION_LOST_SUBJECT),
                "the latch covers the loss mark too: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // Twin: the same pid hooking twice as one task (a re-exec keeps
        // its task ticket) counts once — tickets dedupe re-execs while
        // separating reuse.
        #[test]
        fn post_pass_exec_same_ticket_reexec_counts_once() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_ticketed_execs
                .push_back(vec![(9, 101), (9, 101)]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            let reason = driver
                .scene
                .coordinator
                .registry()
                .gaps()
                .iter()
                .find(|gap| gap.subject == POST_PASS_GAP_SUBJECT)
                .map(|gap| gap.reason.clone())
                .expect("a re-execing newcomer must mark unknown coverage");
            assert!(
                reason.starts_with("1 process(es)"),
                "one task counts once, got: {reason}"
            );
            assert!(
                reason.contains("pids 9"),
                "the gap names the pid, got: {reason}"
            );
        }

        // Twin: a stop with no post-pass EXEC hooks leaves no coverage
        // mark — the disclosure fires only when newcomers exist.
        #[test]
        fn post_pass_exec_free_stop_marks_no_coverage_gap() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.stop_on_scan = Some(2);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                !has_any_post_pass_gap(&driver.scene),
                "a stop with no post-pass EXECs must not mark: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // A provider-free newcomer (checked clean in its discarded pass)
        // with a post-pass EXEC hook gets only the "unknown" coverage
        // mark, never the provider-loss mark.
        #[test]
        fn provider_free_post_pass_exec_gets_only_unknown_wording() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[]);
            driver.stop_on_emission = false;
            driver.scene.joiner = Some((8, 800, 2));
            driver.stop_on_scan = Some(2);
            let mut lane = ScriptedLane::new(&log);
            lane.staged_execs.push_back(vec![8]);
            let outcome = drive(&mut driver, lane, windows());
            assert!(
                outcome.retained.is_none(),
                "the mid-pass stop discards synchronously"
            );
            assert!(outcome.stopped.is_some(), "the terminal path completes");
            assert_eq!((driver.scene.scans, driver.applies), (2, 1));
            assert!(
                driver.scene.coordinator.adapter().live_id(8).is_none(),
                "the discarded pass never admits its joiner"
            );
            assert!(
                has_post_pass_gap(&driver.scene, &[8]),
                "a provider-free post-pass newcomer must mark unknown coverage: {:?}",
                driver.scene.gap_subjects(),
            );
            assert!(
                !has_stop_discard_gap(&driver.scene),
                "a provider-free newcomer must not mark provider loss: {:?}",
                driver.scene.gap_subjects(),
            );
        }

        // S1: a failed scoped completion keeps its mutated report without
        // retry, notes the scoped gap once, then reports the failure gap.
        #[test]
        fn retained_block_s1_resolves_like_sync() {
            for planted_attempted in [false, true] {
                let log = Log::default();
                let mut driver = Driver::new(&log, true, &[Poll::Published]);
                driver.fail_finish = true;
                let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
                driver.assert_retained(&outcome);
                assert_eq!(
                    error_text(&outcome),
                    Some("completion failed after mutating the original report".into())
                );
                let (mut run, error) = retained(outcome);
                let RetainedPass::Applied { report, phase } = &run.pass else {
                    panic!("retain the exact applied report");
                };
                assert_eq!(*phase, AppliedPassPhase::ScopedCompletionFailed);
                assert_eq!(report.pending_refresh.as_ptr() as usize, driver.report_ptr);
                assert_eq!(report.scan_callers, 73);
                assert_eq!((driver.finishes, driver.changes.len()), (1, 1));
                if planted_attempted {
                    // The same mutated report under the attempted phase: the
                    // loop arm describes both, the sync path retains Failed.
                    let RetainedPass::Applied { phase, .. } = &mut run.pass else {
                        unreachable!();
                    };
                    *phase = AppliedPassPhase::ScopedCompletionAttempted;
                }
                let (scans, applies, emissions) =
                    (driver.scene.scans, driver.applies, driver.emissions);
                let outcome = ClassicOutcome {
                    stopped: None,
                    error,
                    zero_pass: None,
                    retained: Some(run),
                };

                driver.arm_dispose(&[]);
                let now = Instant::now();
                let outcome = slice(&mut driver, outcome, now, 1);
                let run = outcome.retained.as_ref().unwrap();
                assert_eq!(run.block, None);
                assert!(matches!(
                    run.pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::FailureGap
                    }
                ));
                assert_eq!(driver.finishes, 1, "scoped completion never reruns");
                assert_eq!(
                    (driver.scene.scans, driver.applies, driver.emissions),
                    (scans, applies, emissions),
                    "no new pass work starts"
                );
                assert_eq!(
                    error_text(&outcome),
                    Some("completion failed after mutating the original report".into())
                );

                let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
                assert_eq!(
                    error_text(&outcome),
                    Some("completion failed after mutating the original report".into())
                );
                assert_eq!(
                    gap_subjects(&log),
                    [
                        "gap:scoped completion failed",
                        "gap:inventory capture failed"
                    ]
                );
            }
        }

        // N1: a native stop with no admissible disposition waits for the
        // sampled stop, gates the host once, then stops like the synchronous
        // cancelled unscoped startup. The selection-failed state cannot arise
        // from the loop on its own (an error-free retention always sampled a
        // stop), so the test plants the block the loop arm describes.
        #[test]
        fn retained_block_n1_resolves_like_sync() {
            fn drive_to_native_stop(log: &Log) -> (ClassicOutcome<ScriptedLane>, Driver, Instant) {
                let mut driver = Driver::new(log, false, &[Poll::Published]);
                let mut outcome =
                    before_collection(&mut driver, Some(ScriptedLane::new(log)), None);
                let now = Instant::now();
                for _ in 0..16 {
                    let run = outcome.retained.as_ref().unwrap();
                    if matches!(
                        run.pass,
                        RetainedPass::Terminal {
                            phase: RetainedTerminalPhase::NativeStop,
                        }
                    ) {
                        assert!(matches!(run.native, Some(RetainedNative::Live(_))));
                        return (outcome, driver, now);
                    }
                    outcome = slice(&mut driver, outcome, now, 1);
                }
                panic!("the retained run never reached its native stop");
            }

            // A stop requested while blocked resolves within one hook.
            let log = Log::default();
            let (outcome, mut driver, now) = drive_to_native_stop(&log);
            let (mut run, error) = retained(outcome);
            assert!(error.is_none());
            run.block = Some(RetainedBlock::Native);
            run.stop_cause = None;
            driver.stop.set(false);
            let mut outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };
            driver.arm_dispose(&[]);
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(
                run.block,
                Some(RetainedBlock::Native),
                "no sampled stop waits"
            );
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            assert_eq!(driver.dispose_calls, 1);
            assert_eq!(driver.host_stops, 1);
            driver.stop.set(true);
            outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None, "one hook resolves the sampled stop");
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
            assert_eq!(driver.host_stops, 1, "the gated host stops once");
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert_eq!(outcome.zero_pass.as_ref().unwrap().discarded, 0);

            let twin_log = Log::default();
            let (twin, _) = sync_unscoped_zero_pass_stop(&twin_log);
            assert_eq!(gap_subjects(&log), gap_subjects(&twin_log));
            assert_eq!(error_text(&outcome), error_text(&twin));
            assert_eq!(
                outcome.zero_pass.as_ref().unwrap().cause,
                twin.zero_pass.as_ref().unwrap().cause
            );
            assert_eq!(
                outcome.stopped.as_ref().unwrap().events,
                twin.stopped.as_ref().unwrap().events
            );

            // An already sampled stop with a planted block resolves at once.
            let log = Log::default();
            let (outcome, mut driver, now) = drive_to_native_stop(&log);
            let (mut run, error) = retained(outcome);
            run.block = Some(RetainedBlock::Native);
            let outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert_eq!(driver.host_stops, 1);
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);

            // An ungated host is gated exactly once on resolution.
            let log = Log::default();
            let (outcome, mut driver, now) = drive_to_native_stop(&log);
            let (mut run, error) = retained(outcome);
            run.block = Some(RetainedBlock::Native);
            run.host_stopped = false;
            let outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };
            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(run.host_stopped);
            assert_eq!(driver.host_stops, 2, "the host gate runs once here");
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
        }

        // N2: a refused native stop admission records its own first error,
        // then stops through the error disposition. A scoped clock deadline
        // retains the run without cancelling its collection control, so the
        // scoped disposition is selected but refused.
        #[test]
        fn retained_block_n2_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, true, &[Poll::Published]);
            driver.pending = true;
            let mut lane = ScriptedLane::new(&log);
            lane.scope_coverage = CaptureScopeCoverage::Cgroup;
            let started = NativeLane::start(lane, &mut driver, windows(), None)
                .map_err(|(_, reason)| reason)
                .unwrap();
            let stop = || false;
            let clock = LoopClock {
                deadline: Some(Instant::now() - Duration::from_secs(1)),
                stop: &stop,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: NO_COLLECTION_TICK,
            };
            let outcome =
                run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, _| {
                    panic!("a deadline retention cannot emit")
                });
            driver.assert_retained(&outcome);
            assert!(error_text(&outcome).is_none());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.stop_cause, Some(ZeroPassCause::Deadline));
            assert!(run.control.as_ref().unwrap().check().is_ok());
            assert!(matches!(run.pass, RetainedPass::BeforeCollection));

            let now = Instant::now();
            let outcome = pump_until_block_or_final(&mut driver, outcome, now, &mut publish);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Native));
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            assert!(run.control.as_ref().unwrap().check().is_ok());

            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert_eq!(
                error_text(&outcome),
                Some("native stop admission refused".into())
            );
            assert_eq!(driver.changes.len(), 1, "no callback replays");

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("native stop admission refused".into())
            );
            // The admission error lands after the failure-gap phase passed,
            // so only the earlier zero-pass diagnostic is streamed.
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert_eq!(
                outcome.zero_pass.as_ref().unwrap().cause,
                ZeroPassCause::Deadline
            );
            assert!(outcome.stopped.is_some());
        }

        // N3: a complete phase with a live native owner returns to the native
        // stop instead of dropping the capture. The loop cannot reach this
        // state on its own (completion only follows a stopped native owner),
        // so the test plants the blocked state the loop arm describes.
        #[test]
        fn retained_block_n3_resolves_like_sync() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published]);
            let mut outcome = before_collection(&mut driver, Some(ScriptedLane::new(&log)), None);
            let now = Instant::now();
            for _ in 0..16 {
                if matches!(
                    outcome.retained.as_ref().unwrap().pass,
                    RetainedPass::Terminal {
                        phase: RetainedTerminalPhase::NativeStop,
                    }
                ) {
                    break;
                }
                outcome = slice(&mut driver, outcome, now, 1);
            }
            let (mut run, error) = retained(outcome);
            assert!(error.is_none());
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            run.pass = RetainedPass::Terminal {
                phase: RetainedTerminalPhase::Complete,
            };
            run.block = Some(RetainedBlock::Native);
            let outcome = ClassicOutcome {
                stopped: None,
                error,
                zero_pass: None,
                retained: Some(run),
            };

            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::NativeStop,
                }
            ));
            assert!(matches!(run.native, Some(RetainedNative::Live(_))));
            assert_eq!(driver.dispose_calls, 1);

            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert!(error_text(&outcome).is_none());
            assert_eq!(gap_subjects(&log), [format!("gap:{ZERO_PASS_GAP_SUBJECT}")]);
            assert!(outcome.stopped.is_some());
            assert_eq!(outcome.stopped.as_ref().unwrap().summary.passes, 0);
        }

        // The suspension gate only latches: no commit, emission or poll runs
        // inside the hook. (The joint commit/finish/wound-down counters do
        // not exist on this driver's API yet; they arrive with the real
        // joint driver.)
        #[test]
        fn prompt_gate_latches_without_terminal_io() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Published, Poll::Fail]);
            driver.pending_on_tick = Some(1);
            driver.stop_on_emission = false;
            driver.interval = Duration::from_secs(60);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            driver.assert_retained(&outcome);
            assert_eq!(driver.suspended, 1, "retention latches the gate once");
            assert_eq!(driver.legacy_commits, 0);
            assert_eq!(driver.legacy_stops, 0);
            // Positive controls: the spies do observe ordinary loop I/O.
            assert_eq!(driver.changes.len(), 2);
            assert_eq!(driver.emissions, 1);

            let (commits, emissions, polls) = (
                driver.legacy_commits,
                driver.emissions,
                driver.changes.len(),
            );
            driver.on_publication_suspended();
            assert_eq!(driver.suspended, 2);
            assert_eq!(driver.legacy_commits, commits, "no commit inside the hook");
            assert_eq!(driver.emissions, emissions, "no emission inside the hook");
            assert_eq!(driver.changes.len(), polls, "no poll inside the hook");
        }

        // A failing disposal keeps the block and never overwrites the first
        // error; a later disposal still resolves the same owners.
        #[test]
        fn dispose_error_keeps_block_and_first_error() {
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Pending]);
            driver.pending_on_collect = true;
            driver.stop_after_poll = Some(1);
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));
            assert!(error_text(&outcome).is_none());

            driver.arm_dispose(&[DisposeStep::Fail]);
            let now = Instant::now();
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, Some(RetainedBlock::Collected));
            assert_eq!(
                error_text(&outcome),
                Some("scripted dispose failure".into())
            );
            assert_eq!(driver.dispose_calls, 1);

            driver.arm_dispose(&[]);
            let outcome = slice(&mut driver, outcome, now, 1);
            let run = outcome.retained.as_ref().unwrap();
            assert_eq!(run.block, None);
            assert!(matches!(
                run.pass,
                RetainedPass::Terminal {
                    phase: RetainedTerminalPhase::FailureGap
                }
            ));
            assert_eq!(run.discarded_collections, 1);
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("scripted dispose failure".into())
            );
            assert_eq!(gap_subjects(&log), ["gap:inventory capture failed"]);

            // A retained first error survives a later disposal failure.
            let log = Log::default();
            let mut driver = Driver::new(&log, false, &[Poll::Fail]);
            driver.pending = true;
            let outcome = drive(&mut driver, ScriptedLane::new(&log), windows());
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            driver.arm_dispose(&[DisposeStep::Fail]);
            let outcome = slice(&mut driver, outcome, now, 1);
            assert_eq!(
                outcome.retained.as_ref().unwrap().block,
                Some(RetainedBlock::Publication)
            );
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into()),
                "the first error is kept"
            );
            driver.arm_dispose(&[]);
            let outcome = pump_to_final(&mut driver, outcome, now, &mut publish);
            assert_eq!(
                error_text(&outcome),
                Some("original publication failure".into())
            );
            assert!(outcome.retained.is_none());
        }
    }
}

/// A `Send` scripted facade for the startup drainer, which services the
/// lane from its own thread: it activates on the first extend, returns
/// `records_per_service` non-exec records per discovery quantum and
/// records every quantum's start stamp in drain order.
struct DrainLane {
    domain: NativeDomainId,
    stamps: Stamps,
    activated: bool,
    records_per_service: usize,
    drained: std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
    drained_ns: u64,
    stopping: bool,
    /// Endpoints the next extend defers (from the end), once: the
    /// activation backlog for the stop-during-load twin.
    defer_next: usize,
    /// The run's stop counter, shared with the test: extends and
    /// services while set count separately, so the twin asserts zero
    /// extends after the stop precisely.
    stop: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    extends: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    extends_after_stop: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stopped_services: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl DrainLane {
    fn new(records_per_service: usize) -> Self {
        Self {
            domain: NativeDomainId::mint(),
            stamps: Stamps::default(),
            activated: false,
            records_per_service,
            drained: std::sync::Arc::default(),
            drained_ns: 0,
            stopping: false,
            defer_next: 0,
            stop: None,
            extends: std::sync::Arc::default(),
            extends_after_stop: std::sync::Arc::default(),
            stopped_services: std::sync::Arc::default(),
        }
    }
}

impl NativeIdentity<Pin> for DrainLane {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, _: NativeDomainId, _: &Pin) -> CookieQuery {
        CookieQuery::NoCookie
    }
}

impl CaptureLane<Pin> for DrainLane {
    fn domain(&self) -> NativeDomainId {
        self.domain
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        CaptureScopeCoverage::System
    }

    fn extend(
        &mut self,
        mut delta: TargetDelta,
        _: &dyn CaptureTargets,
        _: ExtendWindow,
    ) -> ExtendReceipt {
        use std::sync::atomic::Ordering;
        let mut receipt = ExtendReceipt {
            custody: Some(ScopeCustody::System),
            ..ExtendReceipt::default()
        };
        if !self.activated {
            self.activated = true;
            receipt.activated_roots = true;
            receipt.exec_coverage = Some(ExecCoverage::scripted(self.domain, self.stamps.next()));
        }
        self.extends.fetch_add(1, Ordering::SeqCst);
        if self
            .stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::SeqCst) > 0)
        {
            self.extends_after_stop.fetch_add(1, Ordering::SeqCst);
        }
        if self.defer_next > 0 && !delta.endpoints.is_empty() {
            let keep = delta.endpoints.len().saturating_sub(self.defer_next);
            receipt
                .deferred
                .endpoints
                .extend(delta.endpoints.split_off(keep));
            self.defer_next = 0;
            let deferred = receipt.deferred.endpoints.clone();
            for endpoint in deferred {
                if !receipt.deferred.objects.contains(&endpoint.object) {
                    receipt.deferred.objects.push(endpoint.object);
                }
            }
        }
        for endpoint in delta.endpoints {
            receipt.attached.push(AttachedEndpoint {
                id: endpoint.id,
                object: endpoint.object,
                at_ns: self.stamps.next(),
            });
        }
        receipt
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        use std::sync::atomic::Ordering;
        if self
            .stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::SeqCst) > 0)
        {
            self.stopped_services.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: `DiscoveryRecord` is a plain `repr(C)` integer record; all
        // zeroes is a valid value (kind 0: no exec, the binder ignores it).
        let records = (0..self.records_per_service.min(window.max_rows()))
            .map(|_| unsafe { std::mem::zeroed::<p11scope_ebpf_common::DiscoveryRecord>() })
            .collect();
        let batch = DiscoveryBatch::scripted(self.domain, records, self.stamps.next());
        self.drained.lock().unwrap().push(batch.started_ns);
        if batch.drained() {
            self.drained_ns = batch.started_ns;
        }
        batch
    }

    fn read_witnesses(&mut self, _: ReadWindow) -> WitnessBatch {
        let health_read_ns = self.stamps.next();
        let rows_read_ns = self.stamps.next();
        WitnessBatch {
            domain: self.domain,
            phase: if self.stopping {
                CapturePhase::Retiring
            } else {
                CapturePhase::Active
            },
            rows: Vec::new(),
            integrity: Vec::new(),
            integrity_total: 0,
            visited: 0,
            sweep_completed: true,
            sweeps_completed: 1,
            row_bound_reached: false,
            deadline_reached: false,
            read_failures: Vec::new(),
            unrecorded_rows: 0,
            sweep_gaps: false,
            counts: Vec::new(),
            refresh_sweep_completed: true,
            refresh_sweep_gaps: false,
            refresh_deadline_reached: false,
            refresh_sweeps_completed: 1,
            seen_rows: 0,
            pair_limit: 64,
            lifecycle_loss: None,
            lifecycle_proven_ns: self.drained_ns,
            health: CaptureHealth {
                discovery_counters: Some([0, 0, 0, 0, 0]),
                ..CaptureHealth::default()
            },
            health_regression: None,
            health_unproven: None,
            health_baseline_ns: 0,
            health_read_ns,
            rows_anchor_ns: rows_read_ns,
            rows_read_ns,
            counts_read_ns: rows_read_ns,
            changed_objects: Vec::new(),
            custody: ScopeCustody::System,
            custody_proven_ns: None,
            unsettled: self.stopping,
        }
    }

    fn begin_stop(&mut self) {
        self.stopping = true;
    }

    fn poll_retirement(&mut self, _: Instant) -> Result<bool> {
        Ok(true)
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        Some(CleanupSummary {
            attempted: 2,
            closed: 2,
            failures: Vec::new(),
            retained_links: 0,
            info_teardown_unproven: false,
            info_scrub_error: None,
        })
    }
}

/// The startup drain services the lifecycle ring while the semantic
/// lane loads: what it drains is only held (nothing reaches the host
/// during the load), and the first pass stages every held quantum in
/// drain order before its own fresh service quanta.
#[test]
fn startup_drain_holds_records_and_stages_them_first_in_drain_order() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = DrainLane::new(1);
    let drained = std::sync::Arc::clone(&lane.drained);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let loaded = crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        None,
        None,
        || {
            // Long enough for several drainer ticks (10 ms each).
            std::thread::sleep(Duration::from_millis(80));
            "loaded"
        },
    );
    assert_eq!(loaded, "loaded");
    let held: Vec<u64> = drained.lock().unwrap().clone();
    assert!(
        held.len() >= 2,
        "the drainer serviced the ring during the load: {held:?}"
    );
    assert_eq!(
        started.held.len(),
        held.len(),
        "every drained quantum is held"
    );
    assert_eq!(started.held_records, held.len());
    assert!(
        scene.staged_lifecycle.is_empty(),
        "nothing reaches the host during the load"
    );
    started.after_pass(&mut scene);
    let all = drained.lock().unwrap().clone();
    assert!(all.len() > held.len(), "the pass services fresh quanta");
    assert_eq!(
        scene.staged_lifecycle[..held.len()],
        held[..],
        "the held quanta stage first, in drain order"
    );
    assert_eq!(
        scene.staged_lifecycle, all,
        "each quantum stages exactly once"
    );
    assert!(started.held.is_empty());
    assert_eq!(started.held_records, 0);
}

/// A load that panics releases the drainer and re-raises: the startup
/// never waits on a drainer that would otherwise run forever.
#[test]
fn startup_drain_releases_its_drainer_when_the_load_panics() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = DrainLane::new(0);
    let drained = std::sync::Arc::clone(&lane.drained);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::inventory::draining_lifecycle::<Pin, _, (), _>(
            Some(&mut started),
            None,
            None,
            || {
                std::thread::sleep(Duration::from_millis(20));
                panic!("scripted load panic")
            },
        )
    }));
    let payload = outcome.expect_err("the load's panic is re-raised");
    assert_eq!(
        payload.downcast_ref::<&str>().copied(),
        Some("scripted load panic")
    );
    let after = drained.lock().unwrap().len();
    assert!(after >= 1, "the drainer ran its final quantum");
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(
        drained.lock().unwrap().len(),
        after,
        "the drainer stopped with the load"
    );
}

/// Without a native lane the load runs once, on the caller's thread.
#[test]
fn startup_drain_without_a_lane_runs_the_load_once() {
    let mut runs = 0;
    let caller = std::thread::current().id();
    let ran_on =
        crate::inventory::draining_lifecycle::<Pin, DrainLane, _, _>(None, None, None, || {
            runs += 1;
            std::thread::current().id()
        });
    assert_eq!(runs, 1);
    assert_eq!(ran_on, caller);
}

/// A stop during the semantic BPF load turns every later startup tick
/// drain-only: the 600-endpoint pre-arm backlog stays queued, the
/// stopped run ends before pass 0 (F9), and zero drain extends start
/// after the stop — while the ring drain continues. The lane
/// classifies each extend by the flag at extend time, like the
/// collection-tick twin; extends before the stop stay legal and
/// uncounted.
#[test]
fn startup_drain_extends_nothing_after_a_stop_during_the_load() {
    use std::sync::atomic::Ordering;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut lane = DrainLane::new(1);
    lane.defer_next = 600;
    lane.stop = Some(std::sync::Arc::clone(&stop));
    let extends_after_stop = std::sync::Arc::clone(&lane.extends_after_stop);
    let stopped_services = std::sync::Arc::clone(&lane.stopped_services);
    let mut host = ReverseOrderHost {
        set: InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap()),
        delta: fabricated_delta(600),
        start_pending: true,
    };
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the activation defers the whole pre-arm delta"
    );
    crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        Some(&*stop),
        None,
        || {
            // The operator stop lands as the semantic load starts, like a
            // Ctrl-C during the BPF load; the load then outlasts several
            // 10 ms drainer ticks plus the final quantum.
            stop.store(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(80));
        },
    );
    assert!(
        stopped_services.load(Ordering::SeqCst) >= 1,
        "the drainer ticked while the stop pended"
    );
    assert_eq!(
        extends_after_stop.load(Ordering::SeqCst),
        0,
        "zero drain extends start after the stop"
    );
}

/// Healthy twin: with no stop the startup ticks extend the backlog, so
/// the load window makes attach progress for the first pass to forward.
#[test]
fn startup_drain_extends_the_backlog_while_no_stop_pends() {
    use std::sync::atomic::Ordering;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut lane = DrainLane::new(1);
    lane.defer_next = 600;
    lane.stop = Some(std::sync::Arc::clone(&stop));
    let extends = std::sync::Arc::clone(&lane.extends);
    let mut host = ReverseOrderHost {
        set: InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap()),
        delta: fabricated_delta(600),
        start_pending: true,
    };
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the activation defers the whole pre-arm delta"
    );
    crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        Some(&*stop),
        None,
        || {
            std::thread::sleep(Duration::from_millis(80));
        },
    );
    assert!(
        extends.load(Ordering::SeqCst) >= 2,
        "the drainer extended during the load"
    );
    assert!(
        started.backlog.endpoints.len() < 600,
        "drain extends shrink the backlog before the first pass"
    );
}

/// A passed --duration deadline turns every startup tick drain-only:
/// the 600-endpoint pre-arm backlog stays queued and zero drain
/// extends start after the deadline — while the ring drain continues.
/// The stop stays clear, so only the deadline gate is under test;
/// the extend count is read before the load because the activation
/// itself extends once.
#[test]
fn startup_drain_extends_nothing_after_the_duration_deadline_passes() {
    use std::sync::atomic::Ordering;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut lane = DrainLane::new(1);
    lane.defer_next = 600;
    lane.stop = Some(std::sync::Arc::clone(&stop));
    let extends = std::sync::Arc::clone(&lane.extends);
    let drained = std::sync::Arc::clone(&lane.drained);
    let mut host = ReverseOrderHost {
        set: InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap()),
        delta: fabricated_delta(600),
        start_pending: true,
    };
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the activation defers the whole pre-arm delta"
    );
    let extends_before_load = extends.load(Ordering::SeqCst);
    // Already passed: any tick's `now` reads past it, so the gate is
    // established by the fixture, never raced on the wall clock.
    let passed = Instant::now()
        .checked_sub(Duration::from_secs(60))
        .unwrap_or_else(Instant::now);
    crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        Some(&*stop),
        Some(passed),
        || {
            std::thread::sleep(Duration::from_millis(80));
        },
    );
    assert!(
        !drained.lock().unwrap().is_empty(),
        "the drainer ticked while the deadline pended"
    );
    assert_eq!(
        extends.load(Ordering::SeqCst),
        extends_before_load,
        "zero drain extends start after the deadline"
    );
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the backlog stays queued past the deadline"
    );
}
