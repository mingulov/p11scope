//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owned, ignored live gates for the native inventory lane (Task 6 C5.1),
//! plus the D3d forced-kernel sweep cells (production identity proof over
//! owned btrfs fixtures through the production classic path).
//! Root BPF lane, run serially through `scripts/run-privileged-lib-tests.sh`.
//! Every caller is an owned `inventory-ledger` process (the C8 acceptance
//! workload) against SoftHSM2 or the ledger's held provider, with its own
//! independent stdout ledger; the observer is the production classic path.

use super::*;
use crate::attach::capture::{
    CaptureScopeCoverage, CaptureTargets, CleanupSummary, CookieQuery, DiscoveryBatch,
    ExtendReceipt, ExtendWindow, NativeDomainId, ReadWindow, WitnessBatch,
};
use crate::discovery::caller_registry::UseCoverage;
use crate::discovery::inventory_attach_set::TargetDelta;
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_capture::{
    CaptureLane, Retirement, RetirementLoad, Stopped, ZERO_PASS_GAP_SUBJECT,
};
use anyhow::{bail, ensure};
use std::cell::{Cell, RefCell};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;

/// SoftHSM2 provider layouts across hosts and guest images (Debian
/// multiarch, the /usr/lib layout of the vng guests, Fedora /usr/lib64).
/// The first present one wins; the Debian path is named when none is.
fn softhsm() -> &'static str {
    static FOUND: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    FOUND.get_or_init(|| {
        const CANDIDATES: &[&str] = &[
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib64/pkcs11/libsofthsm2.so",
        ];
        CANDIDATES
            .iter()
            .copied()
            .find(|path| Path::new(path).is_file())
            .unwrap_or(CANDIDATES[0])
    })
}

fn ledger_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/public-cli/inventory-ledger.c")
}

/// The ledger workload, its held provider, and one initialized SoftHSM2
/// token, in a private directory.
struct Workload {
    dir: tempfile::TempDir,
    ledger: PathBuf,
    held: PathBuf,
    conf: PathBuf,
}

impl Workload {
    fn build() -> Result<Self> {
        ensure!(
            Path::new(softhsm()).exists(),
            "SoftHSM2 provider {} is missing",
            softhsm()
        );
        let dir = tempfile::tempdir()?;
        let ledger = dir.path().join("ledger");
        let held = dir.path().join("held.so");
        let gcc = |args: &[&str], out: &Path| -> Result<()> {
            let status = Command::new("gcc")
                .args(args)
                .arg("-o")
                .arg(out)
                .arg(ledger_source())
                .args(["-ldl", "-lpthread"])
                .status()
                .context("running gcc")?;
            ensure!(status.success(), "gcc {args:?} failed");
            Ok(())
        };
        gcc(&["-O1", "-Wall", "-Wextra", "-Werror"], &ledger)?;
        gcc(
            &[
                "-O1",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DINVENTORY_LEDGER_HELD_PROVIDER",
            ],
            &held,
        )?;
        let tokens = dir.path().join("tokens");
        std::fs::create_dir(&tokens)?;
        let conf = dir.path().join("softhsm2.conf");
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            ),
        )?;
        let status = Command::new("softhsm2-util")
            .args(["--init-token", "--free", "--label", "c51"])
            .args(["--so-pin", "5678", "--pin", "1234"])
            .env("SOFTHSM2_CONF", &conf)
            .stdout(Stdio::null())
            .status()
            .context("running softhsm2-util")?;
        ensure!(status.success(), "softhsm2-util --init-token failed");
        Ok(Self {
            dir,
            ledger,
            held,
            conf,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// One ledger process; its stdout is the ledger file `<cell>.out`.
    fn spawn(&self, cell: &str, args: &[&str]) -> Result<LedgerProcess> {
        let out = self.path(&format!("{cell}.out"));
        let child = Command::new(&self.ledger)
            .args(args)
            .env("SOFTHSM2_CONF", &self.conf)
            .env("INVENTORY_LEDGER_RELEASE", self.path("release"))
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out)?)
            .stderr(std::fs::File::create(self.path(&format!("{cell}.err")))?)
            .die_with_parent()
            .spawn()
            .context("spawning the ledger")?;
        let process = LedgerProcess { child, out };
        process.wait_for("READY ", Duration::from_secs(30))?;
        Ok(process)
    }
}

struct LedgerProcess {
    child: Child,
    out: PathBuf,
}

impl LedgerProcess {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn has(&self, prefix: &str) -> bool {
        std::fs::read_to_string(&self.out)
            .is_ok_and(|text| text.lines().any(|line| line.starts_with(prefix)))
    }

    /// The ledger's output, for a failure message.
    fn lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.out)
            .map(|text| text.lines().take(24).map(String::from).collect())
            .unwrap_or_default()
    }

    fn wait_for(&self, prefix: &str, budget: Duration) -> Result<()> {
        let deadline = Instant::now() + budget;
        while !self.has(prefix) {
            ensure!(
                Instant::now() < deadline,
                "ledger {} never printed {prefix:?}",
                self.out.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}

impl Drop for LedgerProcess {
    fn drop(&mut self) {
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
        // SIGTERM lets a --hold ledger tear its session down; then reap.
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One witness read as the probe saw it.
#[derive(Debug, Clone)]
struct ReadStamp {
    before_ns: u64,
    after_ns: u64,
    health_read_ns: u64,
    rows_read_ns: u64,
    max_recorded_ns: Option<u64>,
}

/// The production capture behind a recording seam: the activation instant,
/// the exec-coverage stamp, every read's stamps and every row's tgid. It can
/// raise SIGINT inside the activating extend.
struct Probe<L> {
    inner: L,
    raise_sigint_on_activation: bool,
    activation_began_ns: Option<u64>,
    exec_coverage_ns: Option<u64>,
    reads: Vec<ReadStamp>,
    row_tgids: Vec<u32>,
    stop_began: Option<Instant>,
    /// Begin-stop to retired: the measured kernel detach time.
    retired_after: Option<Duration>,
    /// Endpoints attached so far, shared with the pass callback.
    attached: Rc<Cell<usize>>,
    /// Summed attach wall time over every extend.
    attach_ns: u64,
    /// The longest single attach (one link: an entry or a group).
    attach_ns_max: u64,
    /// The longest one extend spent attaching.
    extend_attach_ns_max: u64,
    /// The kernel links the capture held when the stop began.
    links_at_stop: Option<usize>,
}

impl<L> Probe<L> {
    fn new(inner: L) -> Self {
        Self {
            inner,
            raise_sigint_on_activation: false,
            activation_began_ns: None,
            exec_coverage_ns: None,
            reads: Vec::new(),
            row_tgids: Vec::new(),
            stop_began: None,
            retired_after: None,
            attached: Rc::default(),
            attach_ns: 0,
            attach_ns_max: 0,
            extend_attach_ns_max: 0,
            links_at_stop: None,
        }
    }
}

impl<L: CaptureLane<PidPin>> NativeIdentity<PidPin> for Probe<L> {
    fn owner_image(&mut self, pid: u32) -> Option<crate::discovery::native_binding::BoundImage> {
        self.inner.owner_image(pid)
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        self.inner.query_cookie(domain, pin)
    }
}

impl<L: CaptureLane<PidPin>> CaptureLane<PidPin> for Probe<L> {
    fn domain(&self) -> NativeDomainId {
        self.inner.domain()
    }

    fn backend(&self) -> crate::inventory_capture::LaneBackend {
        self.inner.backend()
    }

    fn live_links(&self) -> Option<usize> {
        self.inner.live_links()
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
        if self.activation_began_ns.is_none() {
            self.activation_began_ns = Some(now_ns());
            if self.raise_sigint_on_activation {
                // SAFETY: raising a signal whose handler is installed.
                unsafe {
                    libc::raise(libc::SIGINT);
                }
            }
        }
        let receipt = self.inner.extend(delta, targets, window);
        self.attached
            .set(self.attached.get() + receipt.attached.len());
        self.attach_ns += receipt.attach_ns_total;
        self.attach_ns_max = self.attach_ns_max.max(receipt.attach_ns_max);
        self.extend_attach_ns_max = self.extend_attach_ns_max.max(receipt.attach_ns_total);
        if let Some(coverage) = receipt.exec_coverage {
            self.exec_coverage_ns = Some(coverage.start_ns());
        }
        receipt
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        self.inner.service_discovery(window)
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        let before_ns = now_ns();
        let batch = self.inner.read_witnesses(window);
        let after_ns = now_ns();
        self.row_tgids
            .extend(batch.rows.iter().map(|row| row.host_tgid));
        self.reads.push(ReadStamp {
            before_ns,
            after_ns,
            health_read_ns: batch.health_read_ns,
            rows_read_ns: batch.rows_read_ns,
            max_recorded_ns: batch.rows.iter().map(|row| row.recorded_at_ns).max(),
        });
        batch
    }

    fn begin_stop(&mut self) {
        self.links_at_stop = self.inner.live_links();
        self.stop_began = Some(Instant::now());
        self.inner.begin_stop();
    }

    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
        let retired = self.inner.poll_retirement(deadline);
        if matches!(retired, Ok(true)) && self.retired_after.is_none() {
            self.retired_after = self.stop_began.map(|began| began.elapsed());
        }
        retired
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        self.inner.cleanup()
    }
}

fn pid_coordinator(pid: u32, module: &Path) -> Result<InventoryCoordinator<OsProcessSource>> {
    InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        vec![module.to_path_buf()],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
}

fn pid_probe(
    pid: u32,
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> Result<Probe<FacadeLane>> {
    let pin = PidPin::open(pid).map_err(anyhow::Error::msg)?;
    Ok(Probe::new(FacadeLane::prepare(
        crate::attach::capture::CaptureScope::Pid(pin),
        coordinator.attach_set().budget(),
        crate::attach::BackendSelection::Auto,
        coordinator.provider_info_requested(),
    )?))
}

/// The caller incarnation of `pid` and its edge coverage (one edge).
fn edge_coverage(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
) -> Result<Vec<UseCoverage>> {
    let callers: Vec<_> = coordinator
        .adapter()
        .records()
        .filter(|record| record.pid == pid)
        .map(|record| record.id)
        .collect();
    ensure!(!callers.is_empty(), "pid {pid} was never admitted");
    let registry = coordinator.registry();
    Ok(registry
        .edges()
        .filter(|edge| callers.contains(&edge.caller))
        .map(|edge| registry.coverage(edge))
        .collect())
}

/// Drives the production classic loop (`ClassicDriver` + `run_classic`) over
/// `lane`: `on_pass(pass)` runs after every committed pass and says whether
/// to stop.
fn drive<L: CaptureLane<PidPin>>(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: InspectScope,
    lane: NativeLane<L>,
    on_pass: &mut dyn FnMut(u64) -> Result<bool>,
) -> Result<Stopped<L>> {
    let inventory_scope = match scope {
        InspectScope::Pid(pid) => InventoryScope::Pid(pid),
        InspectScope::System => InventoryScope::System,
    };
    let deadline = Some(Instant::now() + Duration::from_secs(120));
    let mut driver = ClassicDriver {
        coordinator,
        inventory_scope: Some(inventory_scope),
        scope: scope.into(),
        seal_scope: Scope::from(scope),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: None,
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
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
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = LoopClock {
        deadline,
        stop: &stop_now,
        now: &Instant::now,
        interval: Duration::from_millis(300),
        tick: SERVICE_TICK,
        collection_tick: SERVICE_TICK,
    };
    let stopped = run_classic(
        &mut driver,
        Some(lane),
        &clock,
        &mut |driver: &mut ClassicDriver<'_>, point| {
            if let Publish::Pass { .. } = point {
                stop.set(on_pass(driver.coordinator.passes())?);
            }
            Ok(())
        },
    )
    .map_err(|outcome| {
        assert!(
            outcome.retained.is_none(),
            "this semantic:None test driver is synchronous: {outcome:?}"
        );
        outcome
            .error
            .expect("a synchronous loop failure has its error")
    })?;
    stopped.context("a native run stops its lane")
}

/// Pre-arm live cell (pid scope): the declared proved set attaches through
/// the activating extend and the watch reaches `armed` live (exact positive:
/// `since` set, `attached_at` set), then ends terminally with its arm instant
/// intact. Runs under the privileged lock with `sudo -n`.
#[test]
#[ignore = "privileged: live pre-arm reaches armed on pid scope"]
fn privileged_prearm_reaches_armed_pid() -> Result<()> {
    use crate::render::{PrearmWatchEnd, PrearmWatchState};
    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "T",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    // Pin the live provider as pre-arm before the lane starts: proved
    // offsets lower into the attach set and ride the activating extend.
    let pinning = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &[PathBuf::from(softhsm())],
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .map_err(|error| anyhow::anyhow!("--prearm-module: {}", error.problems().join("; ")))?;
    ensure!(
        !pinning.proved.is_empty() && !pinning.proved[0].input.proved.is_empty(),
        "SoftHSM pins with no proved offsets; the fixture or oracle is broken"
    );
    let declared = pinning.proved[0].input.proved.len();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(crate::attach::monotonic_ns().unwrap_or(1));
    let probe = pid_probe(target.pid(), &coordinator)?;
    let attached = Rc::clone(&probe.attached);
    let lane = NativeLane::start(probe, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    // The activating extend already attached the declared set (I3): the
    // watch is armed before pass 0, not after a later extend. Pre-I3 this
    // reads `pinned_unarmed` with nothing attached yet.
    ensure!(
        attached.get() >= declared,
        "activating extend attaches the declared set: {} < {declared}",
        attached.get()
    );
    {
        let rows = coordinator.prearm_rows();
        let watch = rows[0].watch.as_ref().context("pre-pass watch")?;
        ensure!(
            watch.state == PrearmWatchState::Armed,
            "armed before pass 0: {watch:?}"
        );
        ensure!(
            watch.since_ns.is_some(),
            "arm instant before pass 0: {watch:?}"
        );
    }
    // After three passes the terminal watch must carry the arm it reached
    // (exact positive: `since` set at arm, preserved through the end).
    let stopped = drive(
        &mut coordinator,
        InspectScope::Pid(target.pid()),
        lane,
        &mut |passes| {
            if passes >= 1 && !gate.exists() {
                std::fs::write(&gate, b"")?;
            }
            Ok(passes >= 3)
        },
    )?;
    let rows = coordinator.prearm_rows();
    ensure!(rows.len() == 1, "one pre-arm row: {rows:?}");
    let watch = rows[0].watch.as_ref().context("terminal watch")?;
    let since_ns = watch
        .since_ns
        .context("the watch never armed (no arm instant)")?;
    let attached_ns = rows[0]
        .attached_at_ns
        .context("armed without an attach instant")?;
    ensure!(since_ns > 0 && attached_ns > 0, "nonzero arm bounds");
    ensure!(
        watch.state == PrearmWatchState::Ended,
        "terminal state: {watch:?}"
    );
    ensure!(watch.until_ns.is_some(), "terminal bound: {watch:?}");
    let until_ns = watch.until_ns.context("terminal bound")?;
    ensure!(
        since_ns <= until_ns,
        "ordered interval: since {since_ns} <= until {until_ns}"
    );
    ensure!(
        watch.ended_by == Some(PrearmWatchEnd::ScopeEnd),
        "harness probe None ends ScopeEnd: {watch:?}"
    );
    ensure!(
        matches!(stopped.summary.retirement, Retirement::Closed(_)),
        "retirement: {:?}",
        stopped.summary.retirement
    );
    Ok(())
}

/// C5.1 cell 1: PID scope through the production loop. The two facade stamp
/// sites no unit test reaches hold (exec coverage stamped after activation
/// began; every read's `rows_read_ns` after its sweep), the ledgered caller's
/// edge is witnessed, and a foreign caller of the same provider never
/// appears.
#[test]
#[ignore = "root-owned live BPF lane; native lane --pid: stamps, witnessed edge, no foreign caller"]
fn privileged_native_lane_pid_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "T",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let foreign = workload.spawn(
        "foreign",
        &[
            "mech",
            "--cell",
            "F",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    let probe = pid_probe(target.pid(), &coordinator)?;
    let lane = NativeLane::start(probe, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    let done_at = Cell::new(None::<u64>);
    let stopped = drive(
        &mut coordinator,
        InspectScope::Pid(target.pid()),
        lane,
        &mut |passes| {
            // The first pass absorbs and attaches; open the gate after it.
            if passes >= 2 && !gate.exists() {
                std::fs::write(&gate, b"")?;
            }
            if done_at.get().is_none() && target.has("DONE ") && foreign.has("DONE ") {
                done_at.set(Some(passes));
            }
            Ok(done_at.get().is_some_and(|at| passes >= at + 2) || passes >= 60)
        },
    )?;
    ensure!(done_at.get().is_some(), "the ledgers never finished");
    let probe = &stopped.capture;
    let began = probe.activation_began_ns.context("no activation")?;
    let coverage_ns = probe.exec_coverage_ns.context("no exec coverage stamp")?;
    ensure!(
        coverage_ns > began,
        "exec coverage {coverage_ns} not after activation began {began}"
    );
    ensure!(probe.reads.len() >= 4, "{:?}", probe.reads);
    for read in &probe.reads {
        ensure!(
            read.before_ns < read.rows_read_ns
                && read.rows_read_ns <= read.after_ns
                && read.health_read_ns < read.rows_read_ns
                && read
                    .max_recorded_ns
                    .is_none_or(|recorded| recorded < read.rows_read_ns),
            "rows_read_ns is not stamped after the sweep: {read:?}"
        );
    }
    ensure!(!probe.row_tgids.is_empty(), "no witness row at all");
    ensure!(
        probe.row_tgids.iter().all(|tgid| *tgid == target.pid()),
        "a foreign tgid reached the PID-scoped lane: {:?} (target {})",
        probe.row_tgids,
        target.pid()
    );
    let coverage = edge_coverage(&coordinator, target.pid())?;
    ensure!(
        coverage.len() == 1 && matches!(coverage[0], UseCoverage::Counted { .. }),
        "{coverage:?}"
    );
    ensure!(
        coordinator
            .adapter()
            .records()
            .all(|record| record.pid != foreign.pid()),
        "the foreign caller was admitted"
    );
    let census = coordinator.registry().witness_census().clone();
    ensure!(
        census.bound >= 1 && census.pending == 0,
        "census: {census:?}"
    );
    ensure!(
        matches!(stopped.summary.retirement, Retirement::Closed(ref cleanup) if cleanup.failures.is_empty()),
        "{:?}",
        stopped.summary
    );
    // C5.11: `auto` takes uprobe-multi under PID scope exactly where the
    // pid-filter probe proves the kernel filter, and discloses the filter.
    let backend = &stopped.summary.backend;
    let expected = if crate::attach::kernel_multi_pid_filter().is_ok() {
        (
            crate::attach::AttachBackend::Multi,
            crate::inventory_capture::ScopeFilter::KernelPidAndBpf,
        )
    } else {
        (
            crate::attach::AttachBackend::Singles,
            crate::inventory_capture::ScopeFilter::PerfTaskAndBpf,
        )
    };
    ensure!(
        (backend.backend, backend.scope_filter) == expected,
        "{backend:?}"
    );
    eprintln!(
        "C51_PID mechanism={} scope_filter={:?} fallback={:?}",
        backend.mechanism(),
        backend.scope_filter.label(),
        backend.fallback
    );
    eprintln!(
        "C51_PID target={} foreign={} passes={} reads={} rows={} bound={} unbound={} \
         coverage_after_activation_ns={} attached={} retired_ms={:?}",
        target.pid(),
        foreign.pid(),
        stopped.summary.passes,
        probe.reads.len(),
        probe.row_tgids.len(),
        census.bound,
        census.unbound_total(),
        coverage_ns - began,
        stopped.summary.attached,
        probe.retired_after.map(|after| after.as_millis()),
    );
    Ok(())
}

/// A pty pair for the slow-terminal cell: the master is the terminal the
/// cell never reads during the stall.
fn open_pty(cols: u16, rows: u16) -> Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd as _;
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `openpty` writes two fresh fds; the other pointers may be null.
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &size,
        )
    };
    ensure!(opened == 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: fresh descriptors owned from here on.
    Ok(unsafe {
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    })
}

/// C5.3 cell: the native lane under the interactive dashboard on a
/// terminal that is never read for 20 s. The ledger calls the provider
/// during the stall. The capture must not notice the terminal: the longest
/// gap between service ticks stays under 100 ms, passes keep their 1 s
/// cadence, the calls are witnessed, no lifecycle record is lost (idle
/// host), and the frames the terminal did not take are shed and counted.
/// After the stop the terminal reads again: the screen is restored and the
/// report is written before any detach (R-C51-4).
#[test]
#[ignore = "root-owned live BPF lane; native lane under the dashboard on a stalled pty"]
fn privileged_native_lane_dashboard_slow_pty_lp64() -> Result<()> {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "D",
            "--module",
            softhsm(),
            "--iters",
            "4",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let (master, slave) = open_pty(200, 60)?;
    let stall = Duration::from_secs(20);
    let started = Instant::now();
    let stop_at = RefCell::new(None::<Instant>);
    let drainer = RefCell::new(None::<std::thread::JoinHandle<Vec<u8>>>);
    let master = RefCell::new(Some(master));
    let events = workload.path("dashboard.jsonl");
    // The window is anchored at the lane's first committed pass (review
    // point 6), not at the test start: scan, prepare and activation (about
    // 7.5 s in a vng guest) are not the lane's cadence. The terminal is
    // never read until the stop either way.
    let anchor = Cell::new(None::<Instant>);
    let stop = || {
        if anchor.get().is_none() {
            if std::fs::read_to_string(&events)
                .is_ok_and(|text| text.contains("\"kind\":\"pass_committed\""))
            {
                anchor.set(Some(Instant::now()));
            } else if started.elapsed() < Duration::from_secs(90) {
                return false;
            }
        }
        let active = anchor.get().map_or(stall, |at| at.elapsed());
        // The ledger calls in the middle of the stall.
        if active > Duration::from_secs(8) && !gate.exists() {
            let _ = std::fs::write(&gate, b"");
        }
        if active < stall {
            return false;
        }
        if stop_at.borrow().is_none() {
            *stop_at.borrow_mut() = Some(Instant::now());
            // The terminal reads again from the stop on.
            if let Some(mut master) = master.borrow_mut().take() {
                *drainer.borrow_mut() = Some(std::thread::spawn(move || {
                    let mut seen = Vec::new();
                    let mut chunk = [0u8; 65536];
                    while let Ok(read) = master.read(&mut chunk) {
                        if read == 0 {
                            break;
                        }
                        seen.extend_from_slice(&chunk[..read]);
                    }
                    seen
                }));
            }
        }
        true
    };
    let account = std::rc::Rc::new(Cell::new(None::<DisplayAccount>));
    let terminal = DashboardIo {
        output: slave.as_raw_fd(),
        input: None,
        account: Some(std::rc::Rc::clone(&account)),
        stderr_fd: 2,
        stderr: StderrRoute::Capture,
    };
    let reported = Cell::new(None::<Instant>);
    let mut stdout = Vec::new();
    let code = run_with_terminal(
        InspectScope::Pid(target.pid()),
        &[PathBuf::from(softhsm())],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        Some(Duration::from_secs(120)),
        None,
        true,
        Some(&events),
        Some(1 << 30),
        None,
        None,
        CaptureMode::Native,
        crate::attach::BackendSelection::Auto,
        &stop,
        &|| {
            reported.set(Some(Instant::now()));
            false
        },
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &terminal,
    )?;
    drop(slave);
    let seen = drainer
        .borrow_mut()
        .take()
        .context("the stop never started the drainer")?
        .join()
        .map_err(|_| anyhow::anyhow!("the drainer panicked"))?;
    ensure!(code == 0, "exit code {code}");
    let stop_at = stop_at.borrow().context("never stopped")?;
    let to_report = reported.get().context("no report")? - stop_at;
    let account = account.get().context("no display account")?;
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    let stream = std::fs::read_to_string(&events)?;
    ensure!(target.has("DONE "), "the ledger never finished");
    ensure!(
        account.terminal.frames_shed > 0,
        "the stall never bit: {account:?}"
    );
    // A loaded host declares its slowness through P11SCOPE_TEST_TIME_SCALE
    // (default 1: the literal bounds); it scales the tick-gap bound and
    // the pass floor below, nothing else.
    let scale = test_time_scale()?;
    let tick_bound = Duration::from_millis(100).mul_f64(scale);
    ensure!(
        account.longest_gap < tick_bound,
        "a service tick waited on the terminal (bound {tick_bound:?}, time scale {scale}): \
         {account:?}"
    );
    // Across a pass the gap also carries the pass's own work (the first
    // pass attaches every endpoint, within its 250 ms extend window).
    ensure!(
        account.longest_pass_gap < Duration::from_secs(1),
        "a pass lost its cadence: {account:?}"
    );
    ensure!(
        account.terminal.restored,
        "screen not restored: {account:?}"
    );
    let restore = b"\x1b[?25h\x1b[?1049l";
    ensure!(
        seen.windows(restore.len()).any(|window| window == restore),
        "the restore never reached the terminal"
    );
    // The cadence proper is the pass-gap (< 1 s) and tick-gap (< 100 ms)
    // checks above; the count only catches a stalled loop: three quarters
    // of the active seconds, at least 12 (15 for the nominal 20 s).
    let anchor = anchor.get().context("the lane never committed a pass")?;
    let active_secs = stop_at.saturating_duration_since(anchor).as_secs_f64();
    let required = ((12.0 / scale).floor() as u64).max((0.75 * active_secs / scale).floor() as u64);
    let passes = document["observation"]["passes"].as_u64().unwrap_or(0);
    ensure!(
        passes >= required,
        "passes kept no cadence: {passes} in {active_secs:.1} s active (need {required})"
    );
    ensure!(document["observation"]["lane"] == "native");
    ensure!(
        document["observation"]["retirement"] == "closed",
        "{}",
        document["observation"]
    );
    // R-C51-4: the report within the 10 s pre-output bound of the stop.
    ensure!(
        to_report < Duration::from_secs(12),
        "stop to report took {to_report:?}"
    );
    let edges = doc_edges(&document, target.pid());
    ensure!(
        edges.len() == 1
            && edges[0]["entries"]["coverage"]["state"] == "counted"
            && edges[0]["entries"]["count"]
                .as_u64()
                .is_some_and(|count| count >= 1),
        "the calls during the stall were not counted: {edges:?}"
    );
    let witnesses = &document["observation"]["native_witnesses"];
    ensure!(
        witnesses["unbound_reasons"].get("lifecycle_loss").is_none()
            && !document["gaps"].as_array().is_some_and(|gaps| {
                gaps.iter()
                    .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
            }),
        "lifecycle evidence lost on an idle host: {witnesses}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    eprintln!(
        "C53_SLOW_PTY pid={} passes={passes} required={required} active_s={active_secs:.1} \
         time_scale={scale} \
         startup_ms={} ticks={} longest_gap_ms={} written={} shed={} \
         cut={} shed_bytes={} stall_ms={} restored={} stop_to_report_ms={} \
         longest_pass_gap_ms={} witnesses={witnesses}",
        target.pid(),
        anchor.saturating_duration_since(started).as_millis(),
        account.ticks,
        account.longest_gap.as_millis(),
        account.terminal.frames_written,
        account.terminal.frames_shed,
        account.terminal.frames_cut,
        account.terminal.bytes_shed,
        account.terminal.stall_ms,
        account.terminal.restored,
        to_report.as_millis(),
        account.longest_pass_gap.as_millis(),
    );
    Ok(())
}

/// `P11SCOPE_TEST_TIME_SCALE` (default 1, from 1 to 4 here): how much
/// slower than nominal a loaded host declares itself, the same variable
/// the Python harnesses and `tests/artifact_contracts.rs` read. Cells that
/// scale a bound by it say which; with the default every bound is literal.
fn test_time_scale() -> Result<f64> {
    parse_time_scale(std::env::var("P11SCOPE_TEST_TIME_SCALE").ok().as_deref())
}

fn parse_time_scale(raw: Option<&str>) -> Result<f64> {
    let scale = match raw.map(str::trim) {
        Some(raw) if !raw.is_empty() => raw.parse::<f64>().unwrap_or(f64::NAN),
        _ => 1.0,
    };
    // A cap keeps the knob a load allowance, never a way to pass a
    // regressed dashboard (4 x 100 ms ticks, a quarter of the passes).
    ensure!(
        scale.is_finite() && (1.0..=4.0).contains(&scale),
        "P11SCOPE_TEST_TIME_SCALE must be a number from 1 to 4"
    );
    Ok(scale)
}

/// Review (runner opt-ins): the time scale defaults to 1 and is refused
/// outside 1..=4 rather than clamped.
#[test]
fn the_test_time_scale_is_refused_outside_one_to_four() {
    assert_eq!(parse_time_scale(None).unwrap(), 1.0);
    assert_eq!(parse_time_scale(Some(" ")).unwrap(), 1.0);
    assert_eq!(parse_time_scale(Some("2.5")).unwrap(), 2.5);
    assert_eq!(parse_time_scale(Some("4")).unwrap(), 4.0);
    for refused in ["4.01", "0.5", "abc", "inf", "NaN"] {
        assert!(parse_time_scale(Some(refused)).is_err(), "{refused}");
    }
}

/// One production run through `run_with_writer` with `--json` and an event
/// log; `stop` is polled every service tick.
fn run_product(
    scope: InspectScope,
    module: &Path,
    events: &Path,
    stop: &dyn Fn() -> bool,
) -> Result<(serde_json::Value, String)> {
    run_product_modules(scope, &[module.to_path_buf()], events, stop)
}

/// `run_product` over several provider hints (the A-then-B cell attaches
/// two provider instances).
fn run_product_modules(
    scope: InspectScope,
    modules: &[PathBuf],
    events: &Path,
    stop: &dyn Fn() -> bool,
) -> Result<(serde_json::Value, String)> {
    let mut stdout = Vec::new();
    let reported = std::cell::Cell::new(None::<Instant>);
    let code = run_with_writer(
        scope,
        modules,
        &HookRegistry::builtin(),
        true,
        None,
        None,
        Some(Duration::from_secs(120)),
        None,
        false,
        Some(events),
        Some(1 << 30),
        None,
        None,
        CaptureMode::Native,
        crate::attach::BackendSelection::Auto,
        stop,
        &|| {
            reported.set(Some(Instant::now()));
            false
        },
        false,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
    )?;
    // Evidence for DR-C51-DETACH: the blocking detach after the report.
    if let Some(at) = reported.get() {
        eprintln!(
            "p11scope-cell: blocking detach after the report took {} ms",
            at.elapsed().as_millis()
        );
    }
    ensure!(code == 0, "exit code {code}");
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    Ok((document, std::fs::read_to_string(events)?))
}

/// The edges of every caller of `pid`, with their coverage objects.
fn doc_edges(document: &serde_json::Value, pid: u32) -> Vec<&serde_json::Value> {
    let ids: Vec<&str> = document["callers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|caller| caller["pid"] == pid)
        .filter_map(|caller| caller["id"].as_str())
        .collect();
    document["edges"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|edge| edge["caller"].as_str().is_some_and(|id| ids.contains(&id)))
        .collect()
}

fn stream_ended(stream: &str) -> bool {
    stream
        .lines()
        .last()
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .is_some_and(|line| line["kind"] == "ended")
}

/// Builds the existing owned retirement fixture: two distinct provider tables
/// point at one physical Initialize body. Its ledger counts actual calls only.
struct DemotionWorkload {
    process: LedgerProcess,
    control: std::fs::File,
    dir: tempfile::TempDir,
}

#[cfg(test)]
#[path = "privileged_tests/operator_diagnostics_wrap.rs"]
mod operator_diagnostics_wrap;

const DEMOTION_PREBUILT_FILES: [&str; 4] = [
    "libdemotion-common.so",
    "provider-A.so",
    "provider-B.so",
    "workload",
];

/// Explicit test-only opt-in. A bad payload refuses; it never falls back to a
/// local build on a host whose selected test route requires prebuilt inputs.
fn copy_demotion_prebuilt(source: &Path, destination: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        source.is_absolute(),
        "prebuilt demotion directory must be absolute"
    );
    let mut inputs = Vec::new();
    for name in DEMOTION_PREBUILT_FILES {
        let path = source.join(name);
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading prebuilt demotion input {}", path.display()))?;
        ensure!(
            metadata.file_type().is_file(),
            "prebuilt demotion input must be a regular nonsymlink file: {}",
            path.display()
        );
        ensure!(
            name != "workload" || metadata.permissions().mode() & 0o111 != 0,
            "prebuilt demotion workload must be executable"
        );
        inputs.push((path, name, metadata.permissions()));
    }
    // Validate all four before making the test's private execution copies.
    for (path, name, permissions) in inputs {
        let target = destination.join(name);
        std::fs::copy(&path, &target)
            .with_context(|| format!("copying prebuilt demotion input {}", path.display()))?;
        std::fs::set_permissions(target, permissions)?;
    }
    Ok(())
}

#[test]
fn demotion_prebuilt_copies_exact_inputs_and_executable_permissions() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    for name in DEMOTION_PREBUILT_FILES {
        let path = source.path().join(name);
        std::fs::write(&path, name.as_bytes())?;
        let mode = if name == "workload" { 0o750 } else { 0o640 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    copy_demotion_prebuilt(source.path(), destination.path())?;
    for name in DEMOTION_PREBUILT_FILES {
        let path = destination.path().join(name);
        ensure!(std::fs::read(&path)? == name.as_bytes());
        let mode = if name == "workload" { 0o750 } else { 0o640 };
        ensure!(std::fs::metadata(path)?.permissions().mode() & 0o777 == mode);
    }
    Ok(())
}

#[test]
fn demotion_prebuilt_refuses_relative_missing_symlink_and_nonregular_inputs() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    ensure!(copy_demotion_prebuilt(Path::new("relative"), destination.path()).is_err());
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    for name in DEMOTION_PREBUILT_FILES {
        std::fs::write(source.path().join(name), name)?;
    }
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    let workload = source.path().join("workload");
    std::fs::set_permissions(&workload, std::fs::Permissions::from_mode(0o750))?;
    let provider = source.path().join("provider-A.so");
    std::fs::remove_file(&provider)?;
    symlink(source.path().join("provider-B.so"), &provider)?;
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    std::fs::remove_file(&provider)?;
    std::fs::create_dir(&provider)?;
    ensure!(copy_demotion_prebuilt(source.path(), destination.path()).is_err());
    ensure!(std::fs::read_dir(destination.path())?.next().is_none());
    Ok(())
}

impl DemotionWorkload {
    fn spawn() -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = tempfile::tempdir()?;
        if let Some(prebuilt) = std::env::var_os("P11SCOPE_DEMOTION_PREBUILT_DIR") {
            copy_demotion_prebuilt(Path::new(&prebuilt), dir.path())?;
        } else {
            let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/public-cli/demotion-ledger.c");
            for (name, mode) in [
                ("libdemotion-common.so", Some("DEMOTION_COMMON")),
                ("provider-A.so", Some("DEMOTION_PROVIDER_A")),
                ("provider-B.so", Some("DEMOTION_PROVIDER_B")),
                ("workload", None),
            ] {
                let mut command = Command::new("cc");
                command.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]);
                if let Some(mode) = mode {
                    command.args(["-shared", "-fPIC"]).arg(format!("-D{mode}"));
                } else {
                    command.arg("-DDEMOTION_PHASED_LEDGER");
                }
                command.arg(&source).arg("-o").arg(dir.path().join(name));
                if mode.is_some_and(|mode| mode != "DEMOTION_COMMON") {
                    command.arg("-L").arg(dir.path()).args([
                        "-ldemotion-common",
                        "-Wl,-rpath,$ORIGIN",
                        "-Wl,-z,defs",
                    ]);
                } else if mode.is_none() {
                    command.arg("-ldl");
                }
                ensure!(command.status()?.success(), "building {name} failed");
            }
        }
        let fifo = dir.path().join("control");
        ensure!(
            Command::new("mkfifo")
                .arg("-m")
                .arg("600")
                .arg(&fifo)
                .status()?
                .success(),
            "creating the owned control FIFO failed"
        );
        let out = dir.path().join("workload.out");
        let child = Command::new(dir.path().join("workload"))
            .args([
                dir.path().join("provider-A.so"),
                dir.path().join("provider-B.so"),
                dir.path().join("libdemotion-common.so"),
                fifo.clone(),
                dir.path().join("calls.jsonl"),
            ])
            .args(["0123456789abcdef0123456789abcdef", "110000"])
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out)?)
            .stderr(std::fs::File::create(dir.path().join("workload.err"))?)
            .die_with_parent()
            .spawn()?;
        let process = LedgerProcess { child, out };
        process.wait_for("{\"event\":\"prepared\"", Duration::from_secs(5))?;
        let control = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(fifo)?;
        Ok(Self {
            dir,
            process,
            control,
        })
    }

    fn command(&self, command: &str, acknowledgement: &str) -> Result<()> {
        writeln!(&self.control, "{command}")?;
        self.process.wait_for(
            &format!("{{\"event\":\"{acknowledgement}\""),
            Duration::from_secs(5),
        )
    }

    fn calls(&self) -> Result<Vec<serde_json::Value>> {
        jsonl_records(&self.dir.path().join("calls.jsonl"))
    }

    /// Compare held and loaded files through their vm_file identities, never
    /// through fstat's device versus the device printed by /proc/maps.
    fn check_mapping(&self, name: &str) -> Result<()> {
        use crate::discovery::identity::{map_files_identity, self_mapped_identity};
        use std::os::unix::ffi::OsStrExt;
        let path = self.dir.path().join(name);
        let file = std::fs::File::open(&path)?;
        let held = self_mapped_identity(&file).map_err(anyhow::Error::msg)?;
        let maps = p11scope_manifest::maps::parse_maps(&std::fs::read(format!(
            "/proc/{}/maps",
            self.process.pid()
        ))?)
        .map_err(anyhow::Error::msg)?;
        let loaded = maps
            .iter()
            .find(|entry| {
                entry.permissions[2] == b'x'
                    && entry.raw_path.as_deref() == Some(path.as_os_str().as_bytes())
            })
            .context(format!("{name} has no owned executable mapping"))?;
        let target = map_files_identity(self.process.pid(), loaded.start, loaded.end)?;
        ensure!(
            held == target,
            "held and loaded fixture file differ: {name}"
        );
        Ok(())
    }
}

fn jsonl_records(path: &Path) -> Result<Vec<serde_json::Value>> {
    std::fs::read_to_string(path)?
        .lines()
        .map(|line| serde_json::from_str(line).map_err(anyhow::Error::from))
        .collect()
}

fn phase_calls(ledger: &[serde_json::Value], phase: &str) -> u64 {
    ledger
        .iter()
        .filter(|row| row["kind"] == "call" && row["phase"] == phase)
        .count() as u64
}

fn check_demotion_ledger(ledger: &[serde_json::Value]) -> Result<()> {
    let calls: Vec<_> = ledger.iter().filter(|row| row["kind"] == "call").collect();
    for (index, call) in calls.iter().enumerate() {
        ensure!(
            call["sequence"] == index as u64 + 1,
            "call sequence: {call}"
        );
        ensure!(
            call["entered"] == true
                && call["completed"] == true
                && matches!((call["before_call_ns"].as_u64(), call["after_return_ns"].as_u64()),
                    (Some(before), Some(after)) if after > before),
            "incomplete call: {call}"
        );
        ensure!(
            matches!(call["return_status"].as_u64(), Some(0 | 7)),
            "return: {call}"
        );
    }
    for (phase, expected) in [("a", 5), ("shared", 2), ("fence", 1), ("proof", 2)] {
        ensure!(
            phase_calls(ledger, phase) == expected,
            "workload phase {phase} missing"
        );
    }
    ensure!(calls.len() == 10, "workload call total: {}", calls.len());
    let terminal = ledger.last().context("empty workload ledger")?;
    ensure!(
        terminal["kind"] == "complete"
            && terminal["complete"] == true
            && terminal["calls"] == calls.len() as u64,
        "workload terminal: {terminal}"
    );
    Ok(())
}

#[test]
fn demotion_fixture_records_phased_calls() -> Result<()> {
    let mut workload = DemotionWorkload::spawn()?;
    for (command, ack) in [
        ("ready", "a-done"),
        ("load-b", "b-ready"),
        ("shared", "shared-done"),
        ("unload-a", "a-unmapped"),
        ("fence", "fence-done"),
        ("proof", "final-calls"),
        ("stop", "done"),
    ] {
        workload.command(command, ack)?;
    }
    ensure!(
        workload.process.child.wait()?.success(),
        "workload exit failed"
    );
    let ledger = workload.calls()?;
    check_demotion_ledger(&ledger)?;
    let mut incomplete = ledger.clone();
    incomplete.last_mut().context("terminal row")?["complete"] = false.into();
    ensure!(
        check_demotion_ledger(&incomplete).is_err(),
        "accepted an incomplete workload"
    );
    let mut missing_phase = ledger;
    let call = missing_phase
        .iter_mut()
        .find(|row| row["phase"] == "shared")
        .context("shared call")?;
    call["phase"] = serde_json::Value::Null;
    ensure!(
        check_demotion_ledger(&missing_phase).is_err(),
        "accepted a missing shared call phase"
    );
    Ok(())
}

fn demotion_edge<'a>(
    stream: &'a [serde_json::Value],
    pid: u32,
    suffix: &str,
) -> Option<&'a serde_json::Value> {
    stream.iter().rev().find_map(|row| {
        let event = &row["event"];
        (row["kind"] == "edge_observed"
            && event["identity_context"]["caller"]["pid"] == pid
            && event["identity_context"]["module"]["path"]
                .as_str()
                .is_some_and(|path| path.ends_with(suffix)))
        .then_some(event)
    })
}

/// The real PID capture must preserve A's published history, withhold shared
/// calls and the first post-retirement read, then allocate only later B calls.
/// FIFO milestones use public capture state; the C call ledger is the oracle.
#[test]
#[ignore = "root-owned live BPF lane; real provider retirement recovers B and exports diagnostics"]
fn privileged_native_lane_pid_provider_retirement_diagnostics_lp64() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut workload = DemotionWorkload::spawn()?;
    let pid = workload.process.pid();
    workload.check_mapping("provider-A.so")?;
    workload.check_mapping("libdemotion-common.so")?;
    let root = workload.dir.path();
    let events = root.join("events.jsonl");
    let diagnostics = root.join("diagnostics.jsonl");
    let started = Instant::now();
    let stage = Cell::new(0u8);
    let failure = RefCell::new(None::<anyhow::Error>);
    let stop = || {
        let advance = || -> Result<bool> {
            ensure!(
                started.elapsed() < Duration::from_secs(95),
                "retirement workload did not reach capture milestone {}",
                stage.get()
            );
            if stage.get() == 7 {
                return Ok(true);
            }
            let stream = if events.exists() {
                jsonl_records(&events)?
            } else {
                Vec::new()
            };
            // A partial event publication is not a committed observer milestone.
            if !stream
                .last()
                .is_some_and(|row| row["kind"] == "pass_committed")
            {
                return Ok(false);
            }
            let a = demotion_edge(&stream, pid, "provider-A.so");
            let b = demotion_edge(&stream, pid, "provider-B.so");
            let ledger = workload.calls()?;
            let a_calls = phase_calls(&ledger, "a");
            let shared = phase_calls(&ledger, "shared");
            let has_gap = |text: &str| {
                stream.iter().any(|row| {
                    row["kind"] == "gap_recorded"
                        && row["event"]["subject"] == "rejected demoted count"
                        && row["event"]["reason"]
                            .as_str()
                            .is_some_and(|reason| reason.contains(text))
                })
            };
            match stage.get() {
                0 if a.is_some_and(|edge| {
                    edge["presence"] == "mapped" && edge["capture"] == "armed"
                }) =>
                {
                    workload.command("ready", "a-done")?;
                    stage.set(1);
                }
                1 if a_calls > 0 && a.is_some_and(|edge| edge["entries"]["count"] == a_calls) => {
                    // This stop callback quiesces the observer between passes;
                    // B's unselected acquisition call precedes its attachment.
                    workload.command("load-b", "b-ready")?;
                    workload.check_mapping("provider-B.so")?;
                    stage.set(2);
                }
                2 if b.is_some_and(|edge| {
                    edge["presence"] == "mapped" && edge["capture"] == "armed"
                }) =>
                {
                    workload.command("shared", "shared-done")?;
                    stage.set(3);
                }
                3 if shared > 0
                    && (has_gap(&format!(
                        "{shared} unattributed calls after sharing appeared"
                    )) || has_gap(&format!(
                        "absolute count range ({a_calls}, {}]",
                        a_calls + shared
                    ))) =>
                {
                    ensure!(
                        a.is_some_and(|edge| edge["entries"]["count"] == a_calls)
                            && b.is_some_and(|edge| edge["entries"]["count"] == 0),
                        "shared calls escaped withholding: A={a:?}, B={b:?}"
                    );
                    workload.command("unload-a", "a-unmapped")?;
                    stage.set(4);
                }
                4 if a.is_some_and(|edge| edge["presence"] == "unloaded") => {
                    workload.command("fence", "fence-done")?;
                    stage.set(5);
                }
                5 if has_gap(&format!(
                    "absolute count range ({}, {}]",
                    a_calls + shared,
                    a_calls + shared + phase_calls(&ledger, "fence")
                )) =>
                {
                    ensure!(
                        b.is_some_and(|edge| edge["entries"]["count"] == 0),
                        "the fence was attributed: B={b:?}"
                    );
                    workload.command("proof", "final-calls")?;
                    stage.set(6);
                }
                6 if phase_calls(&ledger, "proof") > 0
                    && b.is_some_and(|edge| {
                        edge["entries"]["count"] == phase_calls(&ledger, "proof")
                    }) =>
                {
                    stage.set(7);
                    return Ok(true);
                }
                _ => {}
            }
            Ok(false)
        };
        match advance() {
            Ok(done) => done,
            Err(error) => {
                *failure.borrow_mut() = Some(error);
                true
            }
        }
    };
    let mut stdout = Vec::new();
    let code = run_with_terminal_diagnostics(
        InspectScope::Pid(pid),
        // Ownership retirement needs a complete inventory of this owned
        // caller. Explicit module hints deliberately cannot prove absence.
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        Some(Duration::from_secs(100)),
        None,
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Native,
        crate::attach::BackendSelection::Auto,
        None,
        &stop,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        DiagnosticRequest {
            path: Some(&diagnostics),
            pid_filter: Some(pid),
            second_signal: &|| false,
        },
        None,
    )?;
    if let Some(error) = failure.into_inner() {
        eprintln!("RETIREMENT_FAILURE workload={:?}", workload.process.lines());
        let records = jsonl_records(&diagnostics).unwrap_or_default();
        for row in records.iter().rev().take(32).rev() {
            eprintln!("RETIREMENT_DIAGNOSTIC {row}");
        }
        return Err(error);
    }
    ensure!(
        code == 0 && stage.get() == 7,
        "exit={code}, capture milestone={}",
        stage.get()
    );
    workload.command("stop", "done")?;
    ensure!(
        workload.process.child.wait()?.success(),
        "workload exit failed"
    );
    let ledger = workload.calls()?;
    check_demotion_ledger(&ledger)?;
    let document: serde_json::Value = serde_json::from_slice(&stdout)?;
    let stream = std::fs::read_to_string(&events)?;
    ensure!(stream_ended(&stream), "event stream did not end");
    ensure!(
        document["observation"]["lane"] == "native"
            && document["observation"]["settlement"] == "unsettled",
        "{}",
        document["observation"]
    );
    ensure!(
        !ab_lifecycle_loss_detected(&document),
        "lifecycle loss invalidated retirement recovery"
    );
    let edges = doc_edges(&document, pid);
    ensure!(edges.len() == 2, "owned caller edges: {edges:?}");
    let doc_modules = document["modules"].as_array().context("modules")?;
    let edge_for = |suffix: &str| -> Result<&serde_json::Value> {
        edges
            .iter()
            .copied()
            .find(|edge| {
                doc_modules.iter().any(|module| {
                    module["id"] == edge["module"]
                        && module["paths"].as_array().is_some_and(|paths| {
                            paths.iter().any(|path| {
                                path.as_str().is_some_and(|path| path.ends_with(suffix))
                            })
                        })
                })
            })
            .context(format!("missing owned edge {suffix}"))
    };
    let a = edge_for("provider-A.so")?;
    let b = edge_for("provider-B.so")?;
    let a_calls = phase_calls(&ledger, "a");
    let shared = phase_calls(&ledger, "shared");
    let fence = phase_calls(&ledger, "fence");
    let proof = phase_calls(&ledger, "proof");
    ensure!(a["entries"]["count"] == a_calls, "A history changed: {a}");
    ensure!(
        b["entries"]["count"] == proof && b["entries"]["coverage"]["state"] == "counted",
        "B did not recover the independent proof calls: {b}"
    );
    let records = jsonl_records(&diagnostics)?;
    ensure!(
        std::fs::metadata(&diagnostics)?.permissions().mode() & 0o777 == 0o600,
        "diagnostic destination is not private"
    );
    ensure!(
        records.first().is_some_and(|row| row["kind"] == "header")
            && records.last().is_some_and(|row| row["kind"] == "footer"
                && row["capture_settlement"] == "unsettled"
                && row["diagnostics_complete"] == true),
        "diagnostic envelope incomplete"
    );
    let header = &records[0];
    let footer = records.last().expect("checked diagnostic footer");
    ensure!(
        header["pid_filter"] == pid && header["scope"] == "pid" && header["mode"] == "native",
        "focused diagnostic request changed: {header}"
    );
    ensure!(
        footer["records_written"] == records.len() as u64 - 2
            && footer["bytes_written"] == std::fs::metadata(&diagnostics)?.len()
            && footer["kinds"].as_array().is_some_and(|kinds| kinds
                .iter()
                .all(|kind| kind["evicted"] == 0 && kind["omitted"] == 0)),
        "diagnostic records missing: {footer}"
    );
    let recovered = records
        .iter()
        .find(|row| {
            row["decision"] == "placed"
                && row["module_id"] == b["module"]
                && row["edge_total"] == proof
                && row["staged"] == proof
        })
        .context("actual recovered-B placement missing")?;
    let pair = &recovered["pair"];
    ensure!(!pair.is_null(), "recovered placement has no pair");
    ensure!(
        records
            .iter()
            .any(|row| row["pair"] == *pair && row["new_eligibility"] == "shared_owner")
            && records.iter().any(|row| row["pair"] == *pair
                && row["new_eligibility"] == "sole_owner"
                && row["module_id"] == b["module"]),
        "actual shared-to-B ownership transition missing"
    );
    let fence_decision = records
        .iter()
        .find(|row| {
            row["pair"] == *pair
                && row["decision"] == "withheld"
                && row["reason"] == "awaiting_fence"
                && row["after"] == a_calls + shared
                && row["through"] == a_calls + shared + fence
        })
        .context("the fence prefix was not withheld")?;
    ensure!(
        fence_decision["observation_ref"]["status"] == "retained",
        "the selected fence read is not retained: {fence_decision}"
    );
    let observation_seq = fence_decision["observation_ref"]["seq"]
        .as_u64()
        .context("selected fence observation reference missing")?;
    let fence_read = records
        .iter()
        .find(|row| {
            row["seq"] == observation_seq
                && row["kind"] == "count_observation"
                && row["pair"] == *pair
                && row["absolute"] == a_calls + shared + fence
        })
        .context("actual selected fence observation missing")?;
    ensure!(
        (fence_read["origin"] == "initial" || fence_read["origin"] == "refresh")
            && fence_read["pre"]
                .as_u64()
                .is_some_and(|pre| fence_read["post"]
                    .as_u64()
                    .is_some_and(|post| pre > 0 && post > pre)),
        "the selected fence read lacks its actual origin/bracket: {fence_read}"
    );
    ensure!(
        recovered["base"] == a_calls + shared + fence
            && recovered["absolute"] == a_calls + shared + fence + proof
            && recovered["baseline_pre"] == fence_read["pre"]
            && recovered["baseline_post"] == fence_read["post"],
        "recovery lost actual fence context: {recovered}"
    );
    eprintln!(
        "RETIREMENT_LIVE pid={pid} passes={} a={a_calls} shared_withheld={shared} fence_withheld={fence} b={proof} diagnostics={} elapsed_ms={}",
        document["observation"]["passes"],
        records.len(),
        started.elapsed().as_millis()
    );
    Ok(())
}

/// C5.1 cell 2: `--system`, production path. A process that dlopens the
/// provider only after the capture started (late, past several passes) is
/// admitted, its provider absorbed and attached by a later extend, and its
/// calls witnessed against its own incarnation.
#[test]
#[ignore = "root-owned live BPF lane; native lane --system witnesses a late dlopen"]
fn privileged_native_lane_system_late_dlopen_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let late = workload.spawn(
        "late",
        &[
            "mech",
            "--late",
            "--cell",
            "P7",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--delay-ms",
            "2500",
            "--hold",
        ],
    )?;
    ensure!(!late.has("MAPPED "), "the late cell mapped before its gate");
    let started = Instant::now();
    let done_at = RefCell::new(None::<Instant>);
    let stop = || {
        if started.elapsed() > Duration::from_secs(3) && !gate.exists() {
            let _ = std::fs::write(&gate, b"");
        }
        if done_at.borrow().is_none() && late.has("DONE ") {
            *done_at.borrow_mut() = Some(Instant::now());
        }
        done_at
            .borrow()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(3))
            || started.elapsed() > Duration::from_secs(90)
    };
    let events = workload.path("system.jsonl");
    let (document, stream) =
        run_product(InspectScope::System, Path::new(softhsm()), &events, &stop)?;
    ensure!(done_at.borrow().is_some(), "the late ledger never finished");
    ensure!(
        document["observation"]["lane"] == "native",
        "{}",
        document["observation"]
    );
    ensure!(document["observation"]["settlement"] == "unsettled");
    // R-C51-4 bounds the pre-report detach wait to 10 s; a system scope's
    // detach (136 endpoints here) can outlast it on a loaded host. Then
    // the report must say so: retirement unsettled with its gap.
    let retirement = &document["observation"]["retirement"];
    ensure!(
        retirement == "closed"
            || (retirement == "unsettled"
                && document["gaps"].as_array().is_some_and(|gaps| {
                    gaps.iter()
                        .any(|gap| gap["subject"] == "native capture retirement unsettled")
                })),
        "{}",
        document["observation"]
    );
    let edges = doc_edges(&document, late.pid());
    let witnesses = &document["observation"]["native_witnesses"];
    ensure!(edges.len() == 1, "late dlopen edges: {edges:?}");
    let state = &edges[0]["entries"]["coverage"]["state"];
    // Host exec churn can still overflow the DISCOVERY ring in a window the
    // lane does not service (C5.7 services it while a pass collects, not
    // while the scan applies or the extend attaches): the late caller's row
    // is then honestly
    // `lifecycle_loss`, and its watch must not claim absence (the C5.2
    // demotion, gap `native capture lifecycle evidence lost`).
    let lifecycle_lost = witnesses["unbound_reasons"].get("lifecycle_loss").is_some()
        || document["gaps"].as_array().is_some_and(|gaps| {
            gaps.iter()
                .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
        });
    if lifecycle_lost {
        // R-C51-3: counted, or unknown with reason `loss` — never a
        // watch, never another unknown reason (review F6).
        let reason = &edges[0]["entries"]["coverage"]["reason"];
        ensure!(
            *state == "counted" || (*state == "unknown" && *reason == "loss"),
            "under lost lifecycle evidence the edge must read counted or unknown/loss: \
             {edges:?}; witnesses {witnesses}"
        );
        eprintln!("C51_LATE_LIFECYCLE_LOSS state={state} witnesses={witnesses}");
    } else {
        ensure!(
            *state == "counted",
            "late dlopen edge: {edges:?}; witnesses {witnesses}; ledger {:?}",
            late.lines()
        );
    }
    ensure!(
        witnesses["unbound_reasons"]
            .get("exec_coverage_gap")
            .is_none(),
        "{witnesses}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    eprintln!(
        "C51_LATE pid={} passes={} witnesses={witnesses}",
        late.pid(),
        document["observation"]["passes"]
    );
    Ok(())
}

/// CLOCK_MONOTONIC in nanoseconds: the capture clock basis the stream's
/// `at_ns` stamps use (same host, same time namespace).
fn monotonic_ns() -> u64 {
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) },
        0
    );
    stamp.tv_sec as u64 * 1_000_000_000 + stamp.tv_nsec as u64
}

/// One parsed `LEDGER` line: module path, function, phase, and counts.
struct LedgerEntry {
    module: String,
    func: String,
    phase: String,
    n: u64,
    bad: u64,
}

fn parse_ledger(text: &str) -> Vec<LedgerEntry> {
    text.lines()
        .filter(|line| line.starts_with("LEDGER "))
        .filter_map(|line| {
            let (mut module, mut func, mut phase) = (None, None, None);
            let (mut n, mut bad) = (None, None);
            for token in line.split_whitespace() {
                let Some((key, value)) = token.split_once('=') else {
                    continue;
                };
                match key {
                    "module" => module = Some(value.to_string()),
                    "fn" => func = Some(value.to_string()),
                    "phase" => phase = Some(value.to_string()),
                    "n" => n = value.parse().ok(),
                    "bad" => bad = value.parse().ok(),
                    _ => {}
                }
            }
            Some(LedgerEntry {
                module: module?,
                func: func?,
                phase: phase?,
                n: n?,
                bad: bad?,
            })
        })
        .collect()
}

/// One `edge_observed` record for a single edge, in stream order.
/// `seq` is the stream order (observations order by `seq`, never by a
/// bare stamp comparison across a commit boundary).
struct EdgeRecord {
    seq: u64,
    at_ns: u64,
    count: u64,
    state: String,
}

fn edge_series(
    lines: &[serde_json::Value],
    caller_id: &str,
    module_id: &str,
) -> (Vec<EdgeRecord>, usize) {
    let mut series = Vec::new();
    let mut malformed = 0;
    for line in lines.iter().filter(|line| {
        line["kind"] == "edge_observed"
            && line["event"]["caller"] == caller_id
            && line["event"]["module"] == module_id
    }) {
        match (
            line["seq"].as_u64(),
            line["at_ns"].as_u64(),
            line["event"]["entries"]
                .get("count")
                .and_then(serde_json::Value::as_u64),
            line["event"]["entries"]["coverage"]["state"].as_str(),
        ) {
            (Some(seq), Some(at_ns), Some(count), Some(state)) => series.push(EdgeRecord {
                seq,
                at_ns,
                count,
                state: state.to_string(),
            }),
            _ => malformed += 1,
        }
    }
    (series, malformed)
}

/// The A-then-B parsers over canned lines (no lane needed).
#[test]
fn ab_helpers_parse_a_canned_ledger_and_stream() {
    let ledger = parse_ledger(
        "IDENT cell=AB pid=7 start=1 gen=0 exe=/bin/ledger\n\
         MAPPED cell=AB pid=7 start=1 gen=0 exe=/bin/ledger module=/p/a.so ino=1\n\
         LEDGER cell=AB pid=7 start=1 gen=0 exe=/bin/ledger module=/p/a.so fn=C_Init mech=- n=2 bad=0 phase=setup t0=1 t1=2\n\
         LEDGER cell=AB pid=7 start=1 gen=0 exe=/bin/ledger module=/p/b.so fn=C_Init mech=- n=1 bad=0 phase=setup t0=3 t1=3\n",
    );
    assert_eq!(ledger.len(), 2);
    assert_eq!(ledger[0].module, "/p/a.so");
    assert_eq!(ledger[0].n, 2);
    assert_eq!(ledger[1].func, "C_Init");
    assert!(ledger.iter().all(|entry| entry.bad == 0));
    let lines: Vec<serde_json::Value> = [
        serde_json::json!({"kind": "edge_observed", "seq": 1, "at_ns": 10, "event": {
            "caller": "c0", "module": "m1",
            "entries": {"count": 0, "coverage": {"state": "quiet"}}}}),
        serde_json::json!({"kind": "edge_observed", "seq": 2, "at_ns": 20, "event": {
            "caller": "c0", "module": "m1",
            "entries": {"count": 1, "coverage": {"state": "counted"}}}}),
        serde_json::json!({"kind": "edge_observed", "seq": 3, "at_ns": 30, "event": {
            "caller": "c0", "module": "m1", "entries": {"coverage": {}}}}),
    ]
    .into_iter()
    .collect();
    let (series, malformed) = edge_series(&lines, "c0", "m1");
    assert_eq!(malformed, 1);
    assert_eq!(series.len(), 2);
    assert_eq!(series[0].seq, 1);
    assert_eq!(series[0].count, 0);
    assert_eq!(series[0].state, "quiet");
    assert_eq!(series[1].seq, 2);
    assert_eq!(series[1].count, 1);
}

/// Whether the edge's final state survives lifecycle loss honestly
/// (round 2, F6): counted, or unknown with reason `loss` — never a
/// watch, never another unknown reason.
fn ab_edge_survives_lifecycle_loss(edge: &serde_json::Value) -> bool {
    let state = edge["entries"]["coverage"]["state"].as_str();
    let reason = edge["entries"]["coverage"]["reason"].as_str();
    state == Some("counted") || (state == Some("unknown") && reason == Some("loss"))
}

/// Whether the AB run lost lifecycle evidence (round 3, F3-05): the
/// unbound `lifecycle_loss` reason, the `native capture lifecycle
/// evidence lost` gap, or a nonzero `observation.lifecycle.ring_loss`
/// (a DISCOVERY-ring window the lane never serviced overflows exactly
/// the lifecycle records the other two signals name).
fn ab_lifecycle_loss_detected(document: &serde_json::Value) -> bool {
    let witnesses = &document["observation"]["native_witnesses"];
    witnesses["unbound_reasons"].get("lifecycle_loss").is_some()
        || document["gaps"].as_array().is_some_and(|gaps| {
            gaps.iter()
                .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
        })
        || document["observation"]["lifecycle"]["ring_loss"]
            .as_u64()
            .is_some_and(|loss| loss > 0)
}

/// The AB cell's lifecycle-loss verdict (round 3, F3-05): `Ok` when no
/// loss was detected and the cell may proceed; `Err` (the cell FAILS,
/// never passes-or-skips) when loss voids the qualification — after
/// proving the honest-loss shape on both edges first.
fn ab_lifecycle_loss_verdict(
    detected: bool,
    edge_a: &serde_json::Value,
    edge_b: &serde_json::Value,
    witnesses: &serde_json::Value,
) -> Result<()> {
    if !detected {
        return Ok(());
    }
    // R-C51-3: counted, or unknown with reason `loss` — never a
    // watch, never another unknown reason (review F6).
    for edge in [edge_a, edge_b] {
        ensure!(
            ab_edge_survives_lifecycle_loss(edge),
            "under lost lifecycle evidence the edge must read counted or unknown/loss: \
             {edge}; witnesses {witnesses}"
        );
    }
    // Round 2 (F6/S6): honest loss is checked above, but it voids
    // this qualification cell — returning success here would record
    // PASS without checking first-count, growth, finals, or stream
    // end. Pinned by `ab_lifecycle_loss_branch_fails_the_cell`.
    bail!("lifecycle loss voids the AB first-count qualification: {witnesses}");
}

/// Whether B's first count demonstrably held still across the idle
/// window (round 2, F5/S7): the first counted record published
/// strictly before gate2, plus a later counted record with the same
/// unchanged count — also before gate2 — with a pass commit between
/// the two in stream order (so a distinct idle pass carried the
/// unchanged count). A lone pre-gate2 record, or two records from the
/// same commit, proves no idle hold.
fn ab_idle_hold_across_commits(
    lines: &[serde_json::Value],
    caller_id: &str,
    module_id: &str,
    first: &EdgeRecord,
    gate2_ns: u64,
) -> bool {
    if first.at_ns >= gate2_ns {
        return false;
    }
    let mut hits = Vec::new();
    let mut commits = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        match line["kind"].as_str() {
            Some("pass_committed") => commits.push(index),
            Some("edge_observed") => {
                if line["event"]["caller"] != caller_id || line["event"]["module"] != module_id {
                    continue;
                }
                let at = line["at_ns"].as_u64();
                let count = line["event"]["entries"]
                    .get("count")
                    .and_then(|count| count.as_u64());
                let state = line["event"]["entries"]["coverage"]["state"].as_str();
                if let (Some(at), Some(count), Some(state)) = (at, count, state)
                    && at < gate2_ns
                    && state == "counted"
                    && count == first.count
                {
                    hits.push(index);
                }
            }
            _ => {}
        }
    }
    if hits.len() < 2 {
        return false;
    }
    let (lo, hi) = (hits[0], hits[hits.len() - 1]);
    commits.iter().any(|commit| *commit > lo && *commit < hi)
}

/// The observer's event log as the in-run gate witnesses read it: only
/// its `edge_observed` and `pass_committed` records, in stream order.
/// A line still being written does not parse and is skipped until the
/// next poll.
fn ab_gate_lines(events: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(events)
        .map(|text| {
            text.lines()
                .filter(|line| {
                    line.contains("\"edge_observed\"") || line.contains("\"pass_committed\"")
                })
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether an `edge_observed` record is `pid`'s edge to the module with
/// `inode`, by the record's own identity context (the run's final
/// document, which maps pids to stream ids, does not exist yet).
fn ab_is_edge_of(line: &serde_json::Value, pid: u32, inode: u64) -> bool {
    let context = &line["event"]["identity_context"];
    line["kind"] == "edge_observed"
        && context["caller"]["pid"] == pid
        && context["module"]["inode"] == inode
}

/// Gate1's readiness witness: the observer published `pid`'s edge to
/// the module as attached — `watched_no_use` (watched since its attach,
/// no use yet) or `counted`. The native lane counts only calls entered
/// after the attach; the attach lands in the pass's native half, after
/// its scan, so a fixed delay could open the gate while pass 0 was still
/// scanning and the eager call then ran before the attach, uncounted.
/// `unknown` (e.g. `not_attached`) never opens the gate.
fn ab_edge_armed(lines: &[serde_json::Value], pid: u32, inode: u64) -> bool {
    ab_edge_published_in(lines, pid, inode, &["watched_no_use", "counted"])
}

/// Whether the stream carries a record of `pid`'s edge to the module
/// with `inode` in one of `states`.
fn ab_edge_published_in(
    lines: &[serde_json::Value],
    pid: u32,
    inode: u64,
    states: &[&str],
) -> bool {
    lines.iter().any(|line| {
        ab_is_edge_of(line, pid, inode)
            && line["event"]["entries"]["coverage"]["state"]
                .as_str()
                .is_some_and(|state| states.contains(&state))
    })
}

/// B's pre-init readiness witness (the end of its quarantine): B's edge
/// is published watched but unused — attached, so its `C_Initialize`
/// will be counted — and A's first count is already published, so A
/// counts strictly before B by construction, not by a timing margin.
fn ab_pre_init_ready(lines: &[serde_json::Value], pid: u32, a_inode: u64, b_inode: u64) -> bool {
    ab_edge_published_in(lines, pid, b_inode, &["watched_no_use"])
        && ab_edge_published_in(lines, pid, a_inode, &["counted"])
}

/// Gate2's readiness witness: the stream already shows B's first count
/// held unchanged across a distinct idle commit — the same verdict the
/// cell asserts afterwards ([`ab_idle_hold_across_commits`]), here
/// without a gate bound because B cannot call again before gate2.
fn ab_first_count_held_idle(lines: &[serde_json::Value], pid: u32, inode: u64) -> bool {
    let Some((caller, module)) = lines
        .iter()
        .find(|line| ab_is_edge_of(line, pid, inode))
        .and_then(|line| {
            Some((
                line["event"]["caller"].as_str()?,
                line["event"]["module"].as_str()?,
            ))
        })
    else {
        return false;
    };
    let (series, _) = edge_series(lines, caller, module);
    series
        .iter()
        .find(|record| record.state == "counted")
        .is_some_and(|first| ab_idle_hold_across_commits(lines, caller, module, first, u64::MAX))
}

/// Canned stream lines for the gate-witness twins.
fn ab_witness_edge(seq: u64, pid: u32, inode: u64, state: &str, count: u64) -> serde_json::Value {
    serde_json::json!({
        "kind": "edge_observed",
        "seq": seq,
        "at_ns": seq * 10,
        "event": {
            "caller": format!("c{pid}"),
            "module": format!("m{inode}"),
            "entries": {"count": count, "coverage": {"state": state}},
            "identity_context": {
                "caller": {"pid": pid},
                "module": {"inode": inode},
            },
        },
    })
}

fn ab_witness_commit(seq: u64) -> serde_json::Value {
    serde_json::json!({"kind": "pass_committed", "seq": seq, "at_ns": seq * 10, "event": {}})
}

/// The gate1 twin: only an attached state of OUR caller's edge to OUR
/// module opens it. `not_attached`, another pid's watch, or our pid's
/// watch of another module hold the gate; dropping the state, pid or
/// inode match turns this red.
#[test]
fn ab_gate1_opens_only_on_our_attached_edge() {
    let (pid, a, b) = (41, 7, 8);
    assert!(!ab_edge_armed(&[], pid, a));
    let held = [
        ab_witness_edge(1, pid, a, "unknown", 0),
        ab_witness_commit(2),
        ab_witness_edge(3, pid + 1, a, "watched_no_use", 0),
        ab_witness_edge(4, pid, b, "watched_no_use", 0),
        ab_witness_commit(5),
    ];
    assert!(!ab_edge_armed(&held, pid, a));
    for state in ["watched_no_use", "counted"] {
        let mut lines = held.to_vec();
        lines.push(ab_witness_edge(6, pid, a, state, 0));
        assert!(ab_edge_armed(&lines, pid, a), "{state}");
    }
}

/// The pre-init twin: B watched but unused AND A counted, both for OUR
/// pid. Either half alone, B merely `not_attached`, B already counted,
/// or A counted under another pid holds the gate.
#[test]
fn ab_pre_init_opens_only_when_b_is_watched_and_a_counted() {
    let (pid, a, b) = (41, 7, 8);
    let b_watched = ab_witness_edge(1, pid, b, "watched_no_use", 0);
    let a_counted = ab_witness_edge(2, pid, a, "counted", 10);
    assert!(!ab_pre_init_ready(&[], pid, a, b));
    assert!(!ab_pre_init_ready(
        std::slice::from_ref(&b_watched),
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        std::slice::from_ref(&a_counted),
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[ab_witness_edge(1, pid, b, "unknown", 0), a_counted.clone()],
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[ab_witness_edge(1, pid, b, "counted", 1), a_counted.clone()],
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[
            b_watched.clone(),
            ab_witness_edge(2, pid + 1, a, "counted", 10)
        ],
        pid,
        a,
        b
    ));
    assert!(!ab_pre_init_ready(
        &[
            b_watched.clone(),
            ab_witness_edge(2, pid, a, "watched_no_use", 0)
        ],
        pid,
        a,
        b
    ));
    assert!(ab_pre_init_ready(&[b_watched, a_counted], pid, a, b));
}

/// The file-level twin of [`ab_gate_lines`]: only `edge_observed` and
/// `pass_committed` records come back, in order; an unrelated record and
/// a torn last line (still being written) are skipped, and a missing
/// log reads empty.
#[test]
fn ab_gate_lines_keeps_only_complete_edge_and_commit_records() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let events = dir.path().join("system.jsonl");
    assert!(ab_gate_lines(&events).is_empty());
    let edge = ab_witness_edge(2, 41, 7, "watched_no_use", 0);
    let commit = ab_witness_commit(3);
    std::fs::write(
        &events,
        format!(
            "{{\"kind\": \"started\", \"seq\": 1, \"event\": {{}}}}\n{edge}\n{commit}\n\
             {{\"kind\": \"edge_observed\", \"seq\": 4, \"event\": {{\"caller\": \"c41\""
        ),
    )?;
    assert_eq!(ab_gate_lines(&events), vec![edge, commit]);
    Ok(())
}

/// The gate2 twin: B's first count must reappear unchanged after a
/// distinct commit. A lone counted record, an unchanged pair within one
/// commit, another edge's pair, or a grown count hold the gate.
#[test]
fn ab_gate2_opens_only_after_an_idle_commit_holds_the_first_count() {
    let (pid, a, b) = (41, 7, 8);
    let first = [
        ab_witness_edge(1, pid, b, "watched_no_use", 0),
        ab_witness_commit(2),
        ab_witness_edge(3, pid, b, "counted", 1),
        ab_witness_commit(4),
    ];
    assert!(!ab_first_count_held_idle(&first, pid, b));
    let mut same_commit = first[..3].to_vec();
    same_commit.push(ab_witness_edge(4, pid, b, "counted", 1));
    assert!(!ab_first_count_held_idle(&same_commit, pid, b));
    let mut other_edge = first.to_vec();
    other_edge.push(ab_witness_edge(5, pid, a, "counted", 1));
    other_edge.push(ab_witness_edge(6, pid, a, "counted", 1));
    assert!(!ab_first_count_held_idle(&other_edge, pid, b));
    let mut grown = first.to_vec();
    grown.push(ab_witness_edge(5, pid, b, "counted", 2));
    assert!(!ab_first_count_held_idle(&grown, pid, b));
    let mut held = first.to_vec();
    held.push(ab_witness_edge(5, pid, b, "counted", 1));
    assert!(ab_first_count_held_idle(&held, pid, b));
}

/// One stream position for P3's sequence check: the line's `seq`, its
/// write stamp, and its commit index (how many `pass_committed` lines
/// precede it in stream order).
struct AbOrderPoint {
    seq: u64,
    at_ns: u64,
    commit: usize,
}

/// Commit index of the line at `index`: the count of `pass_committed`
/// lines before it. Lines of one commit share the commit's stamp.
fn ab_commit_index(lines: &[serde_json::Value], index: usize) -> usize {
    lines[..index]
        .iter()
        .filter(|line| line["kind"] == "pass_committed")
        .count()
}

/// P3's sequence verdict: the caller was admitted before B was ever
/// observed. Order is judged by `seq`
/// (`docs/schema/inventory-events-v1.md`: `at_ns` is write time, one
/// `published_ns` stamps a whole commit, observations order by `seq`).
/// Equal stamps within one commit are legitimate; across commits the
/// stamps stay strict — a later commit never carries an earlier stamp.
fn ab_admission_precedes_b(admitted: &AbOrderPoint, first_b: &AbOrderPoint) -> Result<()> {
    ensure!(
        admitted.seq < first_b.seq,
        "caller admitted at seq {}, B first observed at seq {}",
        admitted.seq,
        first_b.seq
    );
    if admitted.commit == first_b.commit {
        ensure!(
            admitted.at_ns == first_b.at_ns,
            "one commit carries one stamp: admitted at {}, B first observed at {}",
            admitted.at_ns,
            first_b.at_ns
        );
    } else {
        ensure!(
            admitted.at_ns < first_b.at_ns,
            "caller admitted at {}, B first observed at {}",
            admitted.at_ns,
            first_b.at_ns
        );
    }
    Ok(())
}

/// The stream-wide commit-stamp check: commit stamps never run
/// backwards — a later commit must not carry an earlier `at_ns`.
fn ab_commit_stamps_nondecreasing(lines: &[serde_json::Value]) -> Result<()> {
    let mut previous: Option<u64> = None;
    for line in lines.iter().filter(|line| line["kind"] == "pass_committed") {
        let at_ns = line["at_ns"]
            .as_u64()
            .context("a pass_committed line without at_ns")?;
        if let Some(before) = previous {
            ensure!(
                before <= at_ns,
                "a later commit carries an earlier stamp: {before} then {at_ns}"
            );
        }
        previous = Some(at_ns);
    }
    Ok(())
}

/// The P3 sequence twin: the verdict judges order by `seq`, allows the
/// legitimate same-commit equal stamp, and keeps the stamps strict
/// across commits. Inverting the `seq` comparison (or dropping it for a
/// bare stamp check) turns the twin red.
#[test]
fn ab_admission_order_judges_by_seq_with_same_commit_equality() {
    let point = |seq: u64, at_ns: u64, commit: usize| AbOrderPoint { seq, at_ns, commit };
    // The legitimate same-commit stamp: equality allowed, seq decides.
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(2, 110, 0)).is_ok());
    // Twin: the same stamps with broken seq order fail.
    assert!(ab_admission_precedes_b(&point(2, 110, 0), &point(1, 110, 0)).is_err());
    // One commit carries one stamp: same-commit skew fails.
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(2, 120, 0)).is_err());
    // Across commits the stamps stay strict.
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(9, 120, 1)).is_ok());
    assert!(ab_admission_precedes_b(&point(1, 110, 0), &point(9, 110, 1)).is_err());
    assert!(ab_admission_precedes_b(&point(1, 120, 0), &point(9, 110, 1)).is_err());
    // Seq order breaks across commits too.
    assert!(ab_admission_precedes_b(&point(9, 110, 1), &point(2, 120, 0)).is_err());
    // The stream-wide check: flat or rising commits pass, a backwards
    // commit fails.
    let commit = |at_ns: u64| serde_json::json!({"kind": "pass_committed", "at_ns": at_ns});
    assert!(ab_commit_stamps_nondecreasing(&[commit(10), commit(10), commit(20)]).is_ok());
    assert!(ab_commit_stamps_nondecreasing(&[commit(10), commit(9)]).is_err());
}

#[test]
fn ab_lifecycle_loss_predicate_accepts_only_honest_states() {
    let edge = |state: &str, reason: Option<&str>| serde_json::json!({"entries": {"coverage": {"state": state, "reason": reason}}});
    assert!(ab_edge_survives_lifecycle_loss(&edge("counted", None)));
    assert!(ab_edge_survives_lifecycle_loss(&edge(
        "unknown",
        Some("loss")
    )));
    assert!(!ab_edge_survives_lifecycle_loss(&edge(
        "watched_no_use",
        None
    )));
    assert!(!ab_edge_survives_lifecycle_loss(&edge(
        "unknown",
        Some("scan_only")
    )));
    assert!(!ab_edge_survives_lifecycle_loss(&edge("unknown", None)));
}

// F3-05 branch-forcing pin: detected loss voids the AB cell — the
// verdict is Err (the runner records FAIL: rc != 0, no
// `test result: ok. 1 passed` line), never Ok (PASS-or-skip) — even
// when both edges degrade honestly. Reverting the tail to `Ok(())`
// turns this pin red.
#[test]
fn ab_lifecycle_loss_branch_fails_the_cell() {
    let edge = |state: &str, reason: Option<&str>| serde_json::json!({"entries": {"coverage": {"state": state, "reason": reason}}});
    let honest = edge("counted", None);
    let witnesses = serde_json::json!({"unbound_reasons": {"lifecycle_loss": 1}});
    assert!(
        ab_lifecycle_loss_verdict(true, &honest, &honest, &witnesses).is_err(),
        "honest loss still voids the qualification"
    );
    assert!(
        ab_lifecycle_loss_verdict(false, &honest, &honest, &witnesses).is_ok(),
        "a clean run proceeds past the loss branch"
    );
    let watched = edge("watched_no_use", None);
    assert!(
        ab_lifecycle_loss_verdict(true, &honest, &watched, &witnesses).is_err(),
        "dishonest degradation under loss fails the shape check"
    );
}

// F3-05 (astra S4): detection covers the unbound reason, the gap, and
// a nonzero `observation.lifecycle.ring_loss` — each alone detects,
// and a clean document (or one with no lifecycle block) does not.
#[test]
fn ab_lifecycle_loss_detection_covers_ring_loss() {
    let doc = |witnesses: serde_json::Value,
               gaps: serde_json::Value,
               lifecycle: serde_json::Value| {
        serde_json::json!({"observation": {"native_witnesses": witnesses, "lifecycle": lifecycle}, "gaps": gaps})
    };
    let clean_witnesses = serde_json::json!({"unbound_reasons": {}});
    let no_gaps = serde_json::json!([]);
    let no_loss = serde_json::json!({"ring_loss": 0});
    assert!(!ab_lifecycle_loss_detected(&doc(
        clean_witnesses.clone(),
        no_gaps.clone(),
        no_loss.clone()
    )));
    assert!(ab_lifecycle_loss_detected(&doc(
        serde_json::json!({"unbound_reasons": {"lifecycle_loss": 1}}),
        no_gaps.clone(),
        no_loss.clone()
    )));
    assert!(ab_lifecycle_loss_detected(&doc(
        clean_witnesses.clone(),
        serde_json::json!([{"subject": "native capture lifecycle evidence lost"}]),
        no_loss.clone()
    )));
    assert!(ab_lifecycle_loss_detected(&doc(
        clean_witnesses.clone(),
        no_gaps.clone(),
        serde_json::json!({"ring_loss": 1})
    )));
    assert!(!ab_lifecycle_loss_detected(&serde_json::json!(
        {"observation": {"native_witnesses": clean_witnesses}, "gaps": []}
    )));
}

#[test]
fn ab_idle_hold_requires_two_unchanged_records_across_a_commit() {
    let record = |at_ns: u64, count: u64, state: &str| {
        serde_json::json!({"kind": "edge_observed", "at_ns": at_ns, "event": {
            "caller": "c0", "module": "m1",
            "entries": {"count": count, "coverage": {"state": state}}}})
    };
    let commit = serde_json::json!({"kind": "pass_committed", "event": {}});
    let first = EdgeRecord {
        seq: 1,
        at_ns: 10,
        count: 1,
        state: "counted".to_string(),
    };
    // Vacuous: a lone pre-gate2 record proves no hold.
    assert!(!ab_idle_hold_across_commits(
        &[record(10, 1, "counted")],
        "c0",
        "m1",
        &first,
        100
    ));
    // Same-commit pair: no idle pass between them.
    assert!(!ab_idle_hold_across_commits(
        &[record(10, 1, "counted"), record(20, 1, "counted")],
        "c0",
        "m1",
        &first,
        100
    ));
    // Cross-commit pair: a distinct idle pass carried the count.
    assert!(ab_idle_hold_across_commits(
        &[
            record(10, 1, "counted"),
            commit.clone(),
            record(20, 1, "counted")
        ],
        "c0",
        "m1",
        &first,
        100
    ));
    // First counted at/after gate2: not an idle hold.
    let late = EdgeRecord {
        seq: 1,
        at_ns: 100,
        count: 1,
        state: "counted".to_string(),
    };
    assert!(!ab_idle_hold_across_commits(
        &[
            record(10, 1, "counted"),
            commit.clone(),
            record(20, 1, "counted")
        ],
        "c0",
        "m1",
        &late,
        100
    ));
    // Changed count: not unchanged.
    assert!(!ab_idle_hold_across_commits(
        &[record(10, 1, "counted"), commit, record(20, 2, "counted")],
        "c0",
        "m1",
        &first,
        100
    ));
}

/// C5.1 cell 4: `--system`, production path. A-then-B: the caller maps and
/// uses provider A from the start (admitted), performs one A call after
/// the observer published A as attached for it (the post-gate1 eager
/// call, caching the caller), then maps provider B — a second provider
/// instance — strictly after capture starts. B sits mapped-but-idle
/// through a quarantine that ends once the stream shows B watched but
/// unused and A's first count published, publishes exactly one counted
/// call (`C_Initialize`), stays idle until the stream shows that count
/// held across an idle commit, then runs the rest. All three gates open
/// on these published readiness witnesses, never on a fixed delay. The
/// stream
/// must show B discovered after its gate with A
/// already counted (P3's cached-caller sequence), B's first counted record
/// (published before gate2) at exactly that one call, an unchanged counted
/// observation across a distinct idle commit, growth after release, and
/// ledger-exact final counts for both edges. Lifecycle loss voids the
/// cell (it fails) instead of passing vacuously.
#[test]
#[ignore = "root-owned live BPF lane; native lane --system counts a late second module's first call exactly"]
fn privileged_native_lane_system_ab_first_count_lp64() -> Result<()> {
    let workload = Workload::build()?;
    // B is a second copy of the provider: a distinct (path, ino) module.
    let b_path = workload.path("b-provider.so");
    std::fs::copy(softhsm(), &b_path)?;
    let gate = workload.path("gate");
    let gate2 = workload.path("gate2");
    let pre_init = workload.path("pre-init");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let gate2_arg = gate2.to_str().context("gate2 path")?.to_string();
    let pre_init_arg = pre_init.to_str().context("pre-init gate path")?.to_string();
    let b_arg = b_path.to_str().context("B path")?.to_string();
    let ab = workload.spawn(
        "AB",
        &[
            "mech",
            "--cell",
            "AB",
            "--module",
            softhsm(),
            "--module",
            &b_arg,
            "--iters",
            "2",
            "--late-from",
            "1",
            "--gate",
            &gate_arg,
            "--single-call",
            "1",
            "--pre-init-gate",
            &pre_init_arg,
            "--gate2",
            &gate2_arg,
            "--hold",
        ],
    )?;
    let ab_out = workload.path("AB.out");
    let ab_text = || std::fs::read_to_string(&ab_out).unwrap_or_default();
    ensure!(
        !ab_text()
            .lines()
            .any(|line| line.starts_with("MAPPED ") && line.contains("b-provider.so")),
        "B mapped before its gate"
    );
    use std::os::unix::fs::MetadataExt;
    let a_inode = std::fs::metadata(softhsm())?.ino();
    let b_inode = std::fs::metadata(&b_path)?.ino();
    let ab_pid = ab.pid();
    let started = Instant::now();
    let started_ns = monotonic_ns();
    let gate1_ns = Cell::new(0u64);
    let pre_init_ns = Cell::new(0u64);
    let gate2_ns = Cell::new(0u64);
    let done_at = RefCell::new(None::<Instant>);
    let events = workload.path("system.jsonl");
    let stop = || {
        // Readiness witnesses instead of fixed delays (polled every
        // service tick: no sleep). Gate1 opens only once the observer
        // published this caller's A edge as attached: the eager call
        // then runs after A's attach, so it is counted. B's quarantine
        // ends only once the stream shows B watched but unused and A's
        // first count published: B's `C_Initialize` is then counted, and
        // A-before-B is structural. Gate2 opens only once the stream
        // shows B's first count held unchanged across a distinct idle
        // commit.
        if gate1_ns.get() == 0 || gate2_ns.get() == 0 {
            let lines = ab_gate_lines(&events);
            if gate1_ns.get() == 0 && ab_edge_armed(&lines, ab_pid, a_inode) {
                let _ = std::fs::write(&gate, b"");
                gate1_ns.set(monotonic_ns());
            }
            if gate1_ns.get() != 0
                && pre_init_ns.get() == 0
                && ab_pre_init_ready(&lines, ab_pid, a_inode, b_inode)
            {
                let _ = std::fs::write(&pre_init, b"");
                pre_init_ns.set(monotonic_ns());
            }
            if pre_init_ns.get() != 0
                && gate2_ns.get() == 0
                && ab_first_count_held_idle(&lines, ab_pid, b_inode)
            {
                let _ = std::fs::write(&gate2, b"");
                gate2_ns.set(monotonic_ns());
            }
        }
        if done_at.borrow().is_none() && ab.has("DONE ") {
            *done_at.borrow_mut() = Some(Instant::now());
        }
        done_at
            .borrow()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(3))
            || started.elapsed() > Duration::from_secs(120)
    };
    let modules = vec![PathBuf::from(softhsm()), b_path.clone()];
    let (document, stream) = run_product_modules(InspectScope::System, &modules, &events, &stop)?;
    ensure!(gate1_ns.get() != 0, "gate1 never opened");
    ensure!(pre_init_ns.get() != 0, "B's pre-init gate never opened");
    ensure!(gate2_ns.get() != 0, "gate2 never opened");
    ensure!(done_at.borrow().is_some(), "the AB ledger never finished");
    ensure!(
        document["observation"]["lane"] == "native",
        "{}",
        document["observation"]
    );
    ensure!(document["observation"]["settlement"] == "unsettled");
    // R-C51-4 bounds the pre-report detach wait to 10 s; a system scope's
    // detach (136 endpoints here) can outlast it on a loaded host. Then
    // the report must say so: retirement unsettled with its gap.
    let retirement = &document["observation"]["retirement"];
    ensure!(
        retirement == "closed"
            || (retirement == "unsettled"
                && document["gaps"].as_array().is_some_and(|gaps| {
                    gaps.iter()
                        .any(|gap| gap["subject"] == "native capture retirement unsettled")
                })),
        "{}",
        document["observation"]
    );

    // The workload's ground truth: every call rv==0, B's Initialize alone.
    let ledger = parse_ledger(&ab_text());
    ensure!(
        ledger.iter().all(|entry| entry.bad == 0),
        "workload calls failed"
    );
    let sum = |module: &str, want: &dyn Fn(&LedgerEntry) -> bool| -> u64 {
        ledger
            .iter()
            .filter(|entry| entry.module.ends_with(module) && want(entry))
            .map(|entry| entry.n)
            .sum()
    };
    let always = |_: &LedgerEntry| true;
    let a_total = sum("libsofthsm2.so", &always);
    let a_setup = sum("libsofthsm2.so", &|entry| entry.phase == "setup");
    let b_total = sum("b-provider.so", &always);
    let b_gfl = sum("b-provider.so", &|entry| entry.func == "C_GetFunctionList");
    let b_init = sum("b-provider.so", &|entry| {
        entry.func == "C_Initialize" && entry.phase == "setup"
    });
    ensure!(a_total > a_setup, "A ledger has no main-phase calls");
    ensure!(b_init == 1, "B ledger Initialize count: {b_init}");
    ensure!(b_total > b_gfl + b_init, "B ledger has no post-gate2 calls");
    ensure!(
        ab_text()
            .lines()
            .filter(|line| line.starts_with("MAPPED "))
            .count()
            == 2,
        "expected A and B mappings"
    );

    // Two distinct module instances, one caller, two edges. Same-file
    // instances are distinct (another host process may map the provider
    // too), so our modules resolve through our caller's edges — never by
    // a bare path match — with the instance inode cross-checked.
    let callers = document["callers"].as_array().context("callers")?;
    let caller_id = callers
        .iter()
        .find(|caller| caller["pid"] == ab.pid())
        .and_then(|caller| caller["id"].as_str())
        .context("AB caller missing")?;
    let doc_modules = document["modules"].as_array().context("modules")?;
    let edges = doc_edges(&document, ab.pid());
    ensure!(edges.len() == 2, "AB edges: {edges:?}");
    let (mut edge_a, mut edge_b) = (None, None);
    for edge in &edges {
        let module = doc_modules
            .iter()
            .find(|module| module["id"] == edge["module"])
            .context(format!("edge module missing: {edge}"))?;
        let paths = module["paths"].as_array().context("module paths")?;
        let is = |suffix: &str| {
            paths
                .iter()
                .any(|path| path.as_str().is_some_and(|p| p.ends_with(suffix)))
        };
        if is("b-provider.so") {
            edge_b = Some((*edge, module));
        } else if is("libsofthsm2.so") {
            edge_a = Some((*edge, module));
        }
    }
    let (edge_a, module_a) = edge_a.context(format!("A edge missing in {edges:?}"))?;
    let (edge_b, module_b) = edge_b.context(format!("B edge missing in {edges:?}"))?;
    ensure!(module_a["id"] != module_b["id"], "A and B share one module");
    ensure!(
        module_a["identity"]["inode"] == a_inode,
        "A module inode: {}",
        module_a["identity"]
    );
    ensure!(
        module_b["identity"]["inode"] == b_inode,
        "B module inode: {}",
        module_b["identity"]
    );
    let mod_a = edge_a["module"].as_str().context("A edge module id")?;
    let mod_b = edge_b["module"].as_str().context("B edge module id")?;

    let lines: Vec<serde_json::Value> = stream
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let admitted_index = lines
        .iter()
        .position(|line| {
            line["kind"] == "caller_event"
                && line["event"]["event"] == "admitted"
                && line["event"]["caller"] == caller_id
        })
        .context("AB caller never admitted")?;
    let admitted = AbOrderPoint {
        seq: lines[admitted_index]["seq"]
            .as_u64()
            .context("the admission line carries no seq")?,
        at_ns: lines[admitted_index]["at_ns"]
            .as_u64()
            .context("the admission line carries no stamp")?,
        commit: ab_commit_index(&lines, admitted_index),
    };
    let (series_a, malformed_a) = edge_series(&lines, caller_id, mod_a);
    let (series_b, malformed_b) = edge_series(&lines, caller_id, mod_b);
    ensure!(
        malformed_a == 0 && malformed_b == 0,
        "malformed edge records"
    );
    ensure!(!series_b.is_empty(), "B never observed");

    // Host exec churn can still overflow the DISCOVERY ring in a window
    // the lane does not service: then the edge is honestly counted, or
    // unknown with reason `loss` — never a watch (the C5.2 demotion).
    let witnesses = &document["observation"]["native_witnesses"];
    ab_lifecycle_loss_verdict(
        ab_lifecycle_loss_detected(&document),
        edge_a,
        edge_b,
        witnesses,
    )?;

    // P3's sequence: the caller was admitted before B was ever observed,
    // judged by `seq` (one commit's lines share the commit's stamp), and
    // B was observed strictly after its gate opened. Commit stamps never
    // run backwards across the stream.
    let b_first_index = lines
        .iter()
        .position(|line| line["seq"].as_u64() == Some(series_b[0].seq))
        .context("B's first observation is not in the stream")?;
    ab_admission_precedes_b(
        &admitted,
        &AbOrderPoint {
            seq: series_b[0].seq,
            at_ns: series_b[0].at_ns,
            commit: ab_commit_index(&lines, b_first_index),
        },
    )?;
    ab_commit_stamps_nondecreasing(&lines)?;
    ensure!(
        series_b[0].at_ns > gate1_ns.get(),
        "B first observed at {}, gate1 opened at {}",
        series_b[0].at_ns,
        gate1_ns.get()
    );
    // B mapped-but-idle through the quarantine, then exactly one call:
    // every record before the first counted one carries no calls (the
    // lane's idle vocabulary — unknown, watched_no_use, quiet — is its
    // own business), and nothing is ever dropped in this run.
    let render = |series: &[EdgeRecord]| {
        series
            .iter()
            .map(|record| {
                format!(
                    "+{}ms:{}:{}",
                    record.at_ns.saturating_sub(gate1_ns.get()) / 1_000_000,
                    record.state,
                    record.count
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let first_counted = series_b
        .iter()
        .find(|record| record.state == "counted")
        .context(format!("B never counted in {}", render(&series_b)))?;
    // Round 2 (F5/S7): the first count must publish before the idle
    // window ends — otherwise the idle hold below is vacuous.
    ensure!(
        first_counted.at_ns < gate2_ns.get(),
        "B first counted at {}, gate2 opened at {}: the first count must publish before the idle window ends",
        first_counted.at_ns,
        gate2_ns.get()
    );
    ensure!(
        series_b
            .iter()
            .take_while(|record| record.state != "counted")
            .all(|record| record.count == 0 && record.state != "dropped"),
        "B claimed calls before its first use in {}",
        render(&series_b)
    );
    ensure!(
        series_a
            .iter()
            .chain(series_b.iter())
            .all(|record| record.state != "dropped"),
        "a count was dropped"
    );
    ensure!(
        first_counted.count == b_init,
        "B first count {} != ledger Initialize {b_init}",
        first_counted.count
    );
    // No increment across the idle passes: nothing above the first count
    // before gate2 opened — plus a nonvacuous hold (round 2, F5/S7):
    // an unchanged counted observation across a distinct idle commit
    // before the release — then growth after the release.
    ensure!(
        series_b
            .iter()
            .filter(|record| record.at_ns < gate2_ns.get())
            .all(|record| record.count <= first_counted.count),
        "B incremented before gate2"
    );
    ensure!(
        ab_idle_hold_across_commits(&lines, caller_id, mod_b, first_counted, gate2_ns.get()),
        "B's first count never held still across an idle commit before gate2 in {}",
        render(&series_b)
    );
    ensure!(
        series_b
            .iter()
            .any(|record| record.at_ns > gate2_ns.get() && record.count > first_counted.count),
        "B never grew after gate2"
    );
    ensure!(
        series_b
            .windows(2)
            .all(|pair| pair[0].count <= pair[1].count),
        "B counts went backwards"
    );
    // P3's cached-caller premise (round 2, F5): the workload performs
    // an A call after A's attach (the post-gate1 eager call: gate1
    // waits for the observer to publish this caller's A edge as
    // attached, before B maps), so A counts strictly before B's first
    // counted record — the caller is cached before B is ever observed.
    // (A's main phase runs after the release too.)
    let a_first_counted = series_a
        .iter()
        .find(|record| record.state == "counted")
        .context(format!("A never counted in {}", render(&series_a)))?;
    ensure!(
        a_first_counted.at_ns > gate1_ns.get(),
        "A first counted at {}, gate1 opened at {}: the premise call must run after capture starts",
        a_first_counted.at_ns,
        gate1_ns.get()
    );
    // The quarantine's own premise, re-checked from the stream: A's
    // first count was published before B's pre-init gate opened, and B
    // first counted only after it.
    ensure!(
        a_first_counted.at_ns < pre_init_ns.get() && pre_init_ns.get() < first_counted.at_ns,
        "A first counted at {}, B's pre-init gate opened at {}, B first counted at {}",
        a_first_counted.at_ns,
        pre_init_ns.get(),
        first_counted.at_ns
    );
    ensure!(
        a_first_counted.at_ns < first_counted.at_ns,
        "A first counted at {}, B first counted at {}: the cached-caller premise needs A first \
         (A {}; B {})",
        a_first_counted.at_ns,
        first_counted.at_ns,
        render(&series_a),
        render(&series_b)
    );
    // Ledger-exact finals: B missed nothing (its only pre-attach call is
    // the uncounted dlsym acquisition); A missed exactly its pre-capture
    // setup.
    ensure!(
        edge_b["entries"]["coverage"]["state"] == "counted",
        "B final edge: {edge_b}"
    );
    ensure!(
        edge_b["entries"]["count"] == b_total - b_gfl,
        "B final count {} != ledger {}",
        edge_b["entries"]["count"],
        b_total - b_gfl
    );
    ensure!(
        edge_a["entries"]["coverage"]["state"] == "counted",
        "A final edge: {edge_a}"
    );
    ensure!(
        edge_a["entries"]["count"] == a_total - a_setup,
        "A final count {} != ledger {}",
        edge_a["entries"]["count"],
        a_total - a_setup
    );
    ensure!(
        witnesses["unbound_reasons"]
            .get("exec_coverage_gap")
            .is_none(),
        "{witnesses}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    eprintln!(
        "C51_AB pid={} passes={} gate1_after_start_ms={} pre_init_after_gate1_ms={} \
         gate2_after_pre_init_ms={} a_final={} b_first={} b_final={} witnesses={witnesses}",
        ab.pid(),
        document["observation"]["passes"],
        gate1_ns.get().saturating_sub(started_ns) / 1_000_000,
        pre_init_ns.get().saturating_sub(gate1_ns.get()) / 1_000_000,
        gate2_ns.get().saturating_sub(pre_init_ns.get()) / 1_000_000,
        edge_a["entries"]["count"],
        first_counted.count,
        edge_b["entries"]["count"],
    );
    Ok(())
}

/// Readiness witness for the held-call gate: the observer's event log
/// holds a published pass (`pass_committed`), so the activating extend —
/// the provider endpoints' attach — completed before the gate opens. A
/// polled file read (the run loop polls `stop` every service tick): no
/// sleep, no timeout change.
fn observer_published_a_pass(events: &Path) -> bool {
    std::fs::read_to_string(events).is_ok_and(|text| {
        text.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .is_ok_and(|record| record["kind"] == "pass_committed")
        })
    })
}

/// The witness twin: a missing log, an empty log and a log with only
/// `started` and `caller_event` records hold the gate; a `pass_committed`
/// record opens it. Dropping the `kind` match turns this red. A bare
/// substring check for `pass_committed` would still pass these inputs.
#[test]
fn held_gate_witness_opens_only_on_a_published_pass() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let events = dir.path().join("stop.jsonl");
    assert!(!observer_published_a_pass(&events));
    std::fs::write(&events, "")?;
    assert!(!observer_published_a_pass(&events));
    std::fs::write(
        &events,
        "{\"kind\": \"started\", \"event\": {}}\n{\"kind\": \"caller_event\", \"event\": {}}\n",
    )?;
    assert!(!observer_published_a_pass(&events));
    std::fs::write(
        &events,
        "{\"kind\": \"started\", \"event\": {}}\n{\"kind\": \"pass_committed\", \"event\": {}}\n",
    )?;
    assert!(observer_published_a_pass(&events));
    Ok(())
}

/// C5.1 cell 3: a call held in the provider across the stop. Retirement still
/// closes within its budget (detach does not wait for the call), the run
/// reads `settlement: unsettled`, the held call's entry is witnessed, and
/// the call returns only after the harness releases it.
#[test]
#[ignore = "root-owned live BPF lane; native lane stop with a held call reads unsettled"]
fn privileged_native_lane_stop_held_call_unsettled_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let release = workload.path("release");
    let fifo = std::ffi::CString::new(release.to_str().context("release path")?)?;
    // SAFETY: a valid NUL-terminated path.
    ensure!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } == 0, "mkfifo");
    let gate = workload.path("gate6");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let held_arg = workload.held.to_str().context("held path")?.to_string();
    let held = workload.spawn(
        "held",
        &[
            "held", "--cell", "P6", "--module", &held_arg, "--gate", &gate_arg,
        ],
    )?;
    let started = Instant::now();
    let held_at = RefCell::new(None::<Instant>);
    let events = workload.path("stop.jsonl");
    let gate_opened_at = Cell::new(None::<Duration>);
    let stop = || {
        // Readiness witness instead of a fixed delay: the gate opens only
        // after the observer publishes a pass, which proves the activating
        // extend — the provider endpoints' attach — completed. Until then
        // the held call waits; the 60 s bound below still ends a run whose
        // observer never publishes. Polled every service tick: no sleep.
        if !gate.exists() && observer_published_a_pass(&events) {
            let _ = std::fs::write(&gate, b"");
            gate_opened_at.set(Some(started.elapsed()));
        }
        if held_at.borrow().is_none() && held.has("HELD ") {
            *held_at.borrow_mut() = Some(Instant::now());
        }
        held_at
            .borrow()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(3))
            || started.elapsed() > Duration::from_secs(60)
    };
    let stop_began = Cell::new(None::<Instant>);
    let observed = || {
        let stopping = stop();
        if stopping && stop_began.get().is_none() {
            stop_began.set(Some(Instant::now()));
        }
        stopping
    };
    let (document, stream) = run_product(
        InspectScope::Pid(held.pid()),
        &workload.held,
        &events,
        &observed,
    )?;
    let stop_latency = stop_began.get().map(|at| at.elapsed());
    ensure!(held_at.borrow().is_some(), "the call was never held");
    ensure!(
        !held.has("RETURNED "),
        "the held call returned before release"
    );
    ensure!(document["observation"]["settlement"] == "unsettled");
    ensure!(
        document["observation"]["retirement"] == "closed",
        "{}",
        document["observation"]
    );
    let edges = doc_edges(&document, held.pid());
    ensure!(
        edges.len() == 1
            && edges[0]["entries"]["coverage"]["state"] == "counted"
            && edges[0]["entries"]["count"]
                .as_u64()
                .is_some_and(|count| count >= 1),
        "held-call edge: {edges:?}"
    );
    ensure!(stream_ended(&stream), "the stream did not end");
    // Only now may the held call return.
    let file = std::fs::OpenOptions::new().write(true).open(&release)?;
    drop(file);
    held.wait_for("RETURNED ", Duration::from_secs(10))?;
    eprintln!(
        "C51_HELD pid={} gate_opened_at={:?} stop_to_exit={stop_latency:?} witnesses={}",
        held.pid(),
        gate_opened_at.get(),
        document["observation"]["native_witnesses"]
    );
    Ok(())
}

/// C5.1 cell 4: SIGINT arrives during the activating extend (the real signal
/// through the production stop flag). The F9 latch runs zero passes, stages
/// the zero-pass gap, publishes the stop report, and retires cleanly.
#[test]
#[ignore = "root-owned live BPF lane; SIGINT during activation runs zero passes and reports the F9 stop"]
fn privileged_native_lane_sigint_during_extend_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "S",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--hold",
        ],
    )?;
    target.wait_for("DONE ", Duration::from_secs(30))?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    let mut probe = pid_probe(target.pid(), &coordinator)?;
    probe.raise_sigint_on_activation = true;
    let flag = StopFlag::install()?;
    let lane = NativeLane::start(probe, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    ensure!(
        flag.stopped(),
        "SIGINT during activation did not reach the stop flag"
    );
    let inventory_scope = InventoryScope::Pid(target.pid());
    let deadline = Some(Instant::now() + Duration::from_secs(120));
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope: Some(inventory_scope),
        scope: InspectScope::Pid(target.pid()).into(),
        seal_scope: Scope::Pid(target.pid()),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: None,
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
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
    let stop = || flag.stopped();
    let clock = LoopClock {
        deadline,
        stop: &stop,
        now: &Instant::now,
        interval: POLL_INTERVAL,
        tick: SERVICE_TICK,
        collection_tick: SERVICE_TICK,
    };
    let began = Instant::now();
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let mut retiring_publications = 0;
    let stopped = run_classic(&mut driver, Some(lane), &clock, &mut |_, point| {
        match point {
            Publish::Pass { .. } => pass_publications += 1,
            Publish::Stop { .. } => stop_publications += 1,
            Publish::Retiring { .. } => retiring_publications += 1,
        }
        Ok(())
    })
    .map_err(|outcome| {
        assert!(
            outcome.retained.is_none(),
            "this semantic:None test driver is synchronous: {outcome:?}"
        );
        outcome
            .error
            .expect("a synchronous loop failure has its error")
    })?
    .context("a native run stops its lane")?;
    // The run is over: end the driver's coordinator borrow before the
    // direct coordinator reads below (its Drop would extend it).
    drop(driver);
    let elapsed = began.elapsed();
    // F9: the stop landed in the activating extend, so the loop gates the
    // host and runs zero passes — no collection, no apply, no pass commit.
    ensure!(stopped.summary.passes == 0, "{:?}", stopped.summary);
    ensure!(coordinator.passes() == 0);
    // The F9 outcome is reported: the named zero-pass gap reached the
    // published gaps (so the stop's terminal commit ran), and the stop
    // report published with no pass publication.
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    ensure!(
        gaps.iter()
            .any(|(subject, reason)| subject == ZERO_PASS_GAP_SUBJECT
                && reason == "operator stop requested before pass 0 started; no collection ran"),
        "the F9 zero-pass gap is missing: {gaps:?}"
    );
    ensure!(
        pass_publications == 0,
        "no pass was published: {pass_publications}"
    );
    ensure!(
        stop_publications == 1,
        "the stop still publishes: {stop_publications}"
    );
    ensure!(
        retiring_publications == 1,
        "retirement is announced once: {retiring_publications}"
    );
    // Cleanup completed: every attached link closed within the budget, and
    // the owned stop drain ran (begin-stop through a retired poll).
    let Retirement::Closed(cleanup) = &stopped.summary.retirement else {
        bail!("{:?}", stopped.summary);
    };
    ensure!(
        cleanup.closed > 0 && cleanup.attempted == cleanup.closed,
        "every attached link closed: {cleanup:?}"
    );
    ensure!(
        cleanup.failures.is_empty() && cleanup.retained_links == 0,
        "clean close: {cleanup:?}"
    );
    let probe = &stopped.capture;
    ensure!(
        probe.stop_began.is_some() && probe.retired_after.is_some(),
        "the owned stop drain ran: began={:?} retired_after={:?}",
        probe.stop_began,
        probe.retired_after
    );
    // Terminal read, last read — and no pass read, since no pass ran.
    ensure!(probe.reads.len() == 2, "{:?}", probe.reads);
    // F9: no pass ran, so no pass admitted the caller or mapped an edge
    // (admission happens in pass apply; the terminal sweep stages rows
    // but admits nothing).
    let admitted: Vec<_> = coordinator
        .adapter()
        .records()
        .filter(|record| record.pid == target.pid())
        .map(|record| record.id)
        .collect();
    ensure!(
        admitted.is_empty(),
        "no pass admits the caller: {admitted:?}"
    );
    let edges: Vec<_> = coordinator.registry().edges().collect();
    ensure!(edges.is_empty(), "no pass maps an edge: {edges:?}");
    eprintln!(
        "C51_SIGINT pid={} loop_ms={} gaps={gaps:?} reads={} passes={} pass_pubs={pass_publications} stop_pubs={stop_publications}",
        target.pid(),
        elapsed.as_millis(),
        probe.reads.len(),
        stopped.summary.passes,
    );
    Ok(())
}

/// One `exec_churn` run's SUMMARY fields.
fn churn_summary(ledger: &Path) -> Result<BTreeMap<String, f64>> {
    let text = std::fs::read_to_string(ledger)?;
    let line = text
        .lines()
        .find(|line| line.starts_with("SUMMARY "))
        .context("exec_churn wrote no SUMMARY")?;
    Ok(line
        .split_whitespace()
        .skip(1)
        .filter_map(|field| field.split_once('='))
        .filter_map(|(key, value)| Some((key.to_string(), value.parse().ok()?)))
        .collect())
}

/// One churn phase: a production `--system` native run while `exec_churn`
/// forks `rate` /bin/true execs per second (unrelated to any provider) for
/// `seconds`, beside an idle process that maps SoftHSM2 and never calls it
/// (a watch to demote). Returns the document and the churn's SUMMARY.
fn churn_phase(
    workload: &Workload,
    churn: &Path,
    rate: u32,
    seconds: u32,
) -> Result<(serde_json::Value, BTreeMap<String, f64>, u32)> {
    let mut mapper = Command::new("sleep")
        .arg("600")
        .env("LD_PRELOAD", softhsm())
        .env("SOFTHSM2_CONF", &workload.conf)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .die_with_parent()
        .spawn()
        .context("spawning the idle mapper")?;
    let mapper_pid = mapper.id();
    let ledger = workload.path(&format!("churn-{rate}.ledger"));
    let child = RefCell::new(None::<Child>);
    let ended = Cell::new(None::<Instant>);
    let started = Instant::now();
    let stop = || {
        // Churn from the first service tick on (the capture is active).
        if child.borrow().is_none() && ended.get().is_none() {
            match Command::new(churn)
                .args([rate.to_string(), seconds.to_string(), "0".into()])
                .arg(&ledger)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .die_with_parent()
                .spawn()
            {
                Ok(spawned) => *child.borrow_mut() = Some(spawned),
                Err(_) => ended.set(Some(Instant::now())),
            }
        }
        if ended.get().is_none()
            && let Some(running) = child.borrow_mut().as_mut()
            && !matches!(running.try_wait(), Ok(None))
        {
            ended.set(Some(Instant::now()));
        }
        // Two more seconds of passes after the churn, then stop.
        ended
            .get()
            .is_some_and(|at| at.elapsed() > Duration::from_secs(2))
            || started.elapsed() > Duration::from_secs(u64::from(seconds) + 60)
    };
    let events = workload.path(&format!("churn-{rate}.jsonl"));
    let result = run_product(InspectScope::System, Path::new(softhsm()), &events, &stop);
    if let Some(mut running) = child.borrow_mut().take() {
        let _ = running.kill();
        let _ = running.wait();
    }
    let _ = mapper.kill();
    let _ = mapper.wait();
    let (document, stream) = result?;
    ensure!(stream_ended(&stream), "the stream did not end");
    Ok((document, churn_summary(&ledger)?, mapper_pid))
}

/// The host's 1-minute load average.
fn load1() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| text.split_whitespace().next()?.parse().ok())
        .unwrap_or(f64::INFINITY)
}

/// What one churn phase showed: its loss (ring loss, malformed records and
/// failed quanta together), whether the loss gap was recorded, and the
/// idle mapper's edges as `state/reason`.
struct ChurnOutcome {
    achieved: f64,
    loss: u64,
    records: u64,
    lost_gap: bool,
    mapper: Vec<(String, String)>,
    load1: f64,
    line: String,
}

fn churn_outcome(
    workload: &Workload,
    churn: &Path,
    rate: u32,
    seconds: u32,
) -> Result<ChurnOutcome> {
    let load1 = load1();
    let began = Instant::now();
    let (document, summary, mapper_pid) = churn_phase(workload, churn, rate, seconds)?;
    let minutes = began.elapsed().as_secs_f64() / 60.0;
    let observation = &document["observation"];
    ensure!(observation["lane"] == "native", "{observation}");
    let lifecycle = &observation["lifecycle"];
    let count = |key: &str| lifecycle[key].as_u64().context(format!("lifecycle {key}"));
    let ring_loss = count("ring_loss")?;
    let loss = ring_loss + count("malformed")? + count("failed_quanta")?;
    let records = count("records")?;
    let execs = summary.get("execs").copied().unwrap_or(0.0);
    let achieved = summary.get("achieved_rate").copied().unwrap_or(0.0);
    // Every churn exec is an exec record plus a leader-exit record.
    ensure!(
        loss > 0 || records as f64 >= 2.0 * execs * 0.95,
        "{records} lifecycle records for {execs} execs and no loss: {lifecycle}"
    );
    let lost_gap = document["gaps"].as_array().is_some_and(|gaps| {
        gaps.iter()
            .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
    });
    let mapper: Vec<(String, String)> = doc_edges(&document, mapper_pid)
        .iter()
        .map(|edge| {
            let coverage = &edge["entries"]["coverage"];
            (
                coverage["state"].as_str().unwrap_or("?").to_string(),
                coverage["reason"].as_str().unwrap_or("-").to_string(),
            )
        })
        .collect();
    // The positive control: the idle mapper was admitted and its provider
    // edge exists in every phase, or nothing below proves anything.
    ensure!(
        !mapper.is_empty(),
        "the idle mapper (pid {mapper_pid}) has no edge: the cell would pass vacuously"
    );
    let line = format!(
        "rate={rate} achieved={achieved} execs={execs} load1={load1:.2} passes={} \
         records={records} ring_loss={ring_loss} loss={loss} loss_per_min={:.0} \
         recovery_rescans={} lost_gap={lost_gap} mapper_edges={mapper:?}",
        observation["passes"],
        loss as f64 / minutes,
        lifecycle["recovery_rescans"],
    );
    Ok(ChurnOutcome {
        achieved,
        loss,
        records,
        lost_gap,
        mapper,
        load1,
        line,
    })
}

/// No loss: no loss gap, and the idle mapper's every edge is a real watch.
fn ensure_lossless(outcome: &ChurnOutcome) -> Result<()> {
    ensure!(
        !outcome.lost_gap,
        "a lifecycle-loss gap without a counted loss: {}",
        outcome.line
    );
    ensure!(
        outcome
            .mapper
            .iter()
            .all(|(state, _)| state == "watched_no_use"),
        "with no loss the idle mapper must read watched_no_use: {}",
        outcome.line
    );
    Ok(())
}

/// A loss: its gap is recorded and the idle mapper's every edge is demoted
/// to unknown/loss, never a watch over the loss.
fn ensure_honest_loss(outcome: &ChurnOutcome) -> Result<()> {
    ensure!(outcome.lost_gap, "a loss without its gap: {}", outcome.line);
    ensure!(
        outcome
            .mapper
            .iter()
            .all(|(state, reason)| state == "unknown" && reason == "loss"),
        "under a lifecycle loss the idle mapper must read unknown/loss: {}",
        outcome.line
    );
    Ok(())
}

/// C5.7 (DR-C3-1, M4): exec-only host churn against the native `--system`
/// lane, beside an idle SoftHSM2 mapper whose edge must exist in every
/// phase (review L-3).
///
/// - 100 execs/s: no loss, no loss gap, and the mapper reads
///   `watched_no_use`. Servicing the ring only between passes loses about
///   half the records here. An attempt whose churn reached under 90
///   execs/s proves nothing and counts as a failed attempt (re-check R-1).
///   Unrelated host churn can still overflow the ring in the windows the
///   lane does not service, so a lossy or starved attempt is retried once
///   (review L-4); if both lose, each started at load1 above 4 and the
///   loss stays within 1% of the records, the zero-loss check is skipped
///   with its reason (the honesty checks still apply). Anything else
///   fails, a starved attempt included.
/// - 1,000 execs/s: either a loss with its gap and the mapper demoted to
///   unknown/loss, or no loss with the 100/s checks. The branch taken is
///   printed (`C57_CHURN_BRANCH`).
#[test]
#[ignore = "root-owned live BPF lane; native --system under 100 and 1,000 execs/s exec churn"]
fn privileged_native_lane_system_exec_churn_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let churn = workload.path("exec_churn");
    let status = Command::new("gcc")
        .args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&churn)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/fixtures/exec_churn.c"))
        .status()
        .context("running gcc")?;
    ensure!(status.success(), "gcc exec_churn failed");
    let seconds = 20;
    let mut lossy = Vec::new();
    let mut starved = Vec::new();
    let mut passed = false;
    for attempt in 1..=2 {
        let outcome = churn_outcome(&workload, &churn, 100, seconds)?;
        eprintln!("C57_CHURN attempt={attempt} {}", outcome.line);
        if outcome.loss > 0 {
            ensure_honest_loss(&outcome)?;
        }
        if outcome.achieved < 90.0 {
            // The churn never reached the rate: nothing is proven.
            eprintln!(
                "C57_CHURN_BRANCH rate=100 branch=starved attempt={attempt} achieved={}",
                outcome.achieved
            );
            starved.push(outcome.line);
            continue;
        }
        if outcome.loss == 0 {
            ensure_lossless(&outcome)?;
            eprintln!("C57_CHURN_BRANCH rate=100 branch=lossless attempt={attempt}");
            passed = true;
            break;
        }
        lossy.push(outcome);
    }
    if !passed {
        ensure!(
            starved.is_empty(),
            "the 100 execs/s churn was starved (under 90 execs/s) and no attempt passed: {}",
            starved.join(" | ")
        );
        let loaded = lossy.iter().all(|outcome| outcome.load1 > 4.0);
        let small = lossy
            .iter()
            .all(|outcome| outcome.loss * 100 <= outcome.records + outcome.loss);
        ensure!(
            loaded && small,
            "100 execs/s lost lifecycle records twice: {}",
            lossy
                .iter()
                .map(|outcome| outcome.line.as_str())
                .collect::<Vec<_>>()
                .join(" | ")
        );
        eprintln!(
            "C57_CHURN_BRANCH rate=100 branch=skipped reason=\"both attempts lost at most 1% \
             at load1 above 4; zero-loss not judged (indicative)\""
        );
    }
    let outcome = churn_outcome(&workload, &churn, 1000, seconds)?;
    eprintln!("C57_CHURN {}", outcome.line);
    if outcome.loss > 0 {
        ensure_honest_loss(&outcome)?;
        eprintln!("C57_CHURN_BRANCH rate=1000 branch=loss");
    } else {
        ensure_lossless(&outcome)?;
        eprintln!("C57_CHURN_BRANCH rate=1000 branch=lossless");
    }
    Ok(())
}

/// C5.11: a `--system` run over at least 400 endpoints retires inside its
/// budget and reads `retirement: closed` under uprobe-multi (per-offset
/// links may read unsettled: one close per endpoint). Copies of SoftHSM2 (each its own
/// inode, so its own object of 68 endpoints) are mapped by `map` ledgers;
/// the lane absorbs them over several passes.
/// Under `auto` on a kernel whose functional probe links uprobe-multi the
/// run must take it. Prints `C511_SCALE` with begin-stop to retired, for
/// the retirement-time-against-endpoints measurement.
///
/// Knobs (measurement only): `P11SCOPE_CELL_COPIES` (default 8 copies,
/// 544 endpoints), `P11SCOPE_CELL_BACKEND` (auto|multi|singles, default
/// auto) and `P11SCOPE_CELL_MAPPERS` (mapper processes per copy, default 1:
/// the registration walk grows with them, review M1).
#[test]
#[ignore = "root-owned live BPF lane; native --system over 400+ endpoints retires closed"]
fn privileged_native_lane_system_many_endpoints_lp64() -> Result<()> {
    let copies: usize = std::env::var("P11SCOPE_CELL_COPIES")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(8);
    let selection = crate::attach::BackendSelection::from_cli(
        &std::env::var("P11SCOPE_CELL_BACKEND").unwrap_or_else(|_| "auto".into()),
    )?;
    let rounds: usize = std::env::var("P11SCOPE_CELL_MAPPERS")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(1);
    let workload = Workload::build()?;
    let mut providers = Vec::with_capacity(copies);
    for copy in 0..copies {
        let out = workload.path(&format!("softhsm-{copy}.so"));
        std::fs::copy(softhsm(), &out)?;
        providers.push(out);
    }
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let mut mappers = Vec::new();
    for round in 0..rounds {
        for (index, chunk) in providers.chunks(4).enumerate() {
            let mut args = vec!["map".to_string(), "--cell".into(), format!("S{index}")];
            for provider in chunk {
                args.push("--module".into());
                args.push(provider.to_str().context("provider path")?.into());
            }
            args.extend(["--gate".into(), gate_arg.clone(), "--hold".into()]);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            mappers.push(workload.spawn(&format!("map{index}-{round}"), &args)?);
        }
    }
    // Review R4: `P11SCOPE_CELL_SCOPE=pid` captures the first mapper only
    // (its providers, each still mapped by every round), as `--pid` would.
    let pid_scope = match std::env::var("P11SCOPE_CELL_SCOPE").as_deref() {
        Ok("pid") => Some(mappers[0].pid()),
        Ok("system") | Err(_) => None,
        Ok(other) => bail!("P11SCOPE_CELL_SCOPE={other}: expected system or pid"),
    };
    let (engine_scope, capture_scope, inspect_scope, expected) = match pid_scope {
        Some(pid) => (
            Scope::Pid(pid),
            crate::attach::capture::CaptureScope::Pid(
                PidPin::open(pid).map_err(anyhow::Error::msg)?,
            ),
            InspectScope::Pid(pid),
            copies.min(4) * 68,
        ),
        None => (
            Scope::System,
            crate::attach::capture::CaptureScope::System,
            InspectScope::System,
            copies * 68,
        ),
    };
    let mut coordinator = InventoryCoordinator::new(
        engine_scope,
        HookRegistry::builtin(),
        providers.clone(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )?;
    let probe = Probe::new(FacadeLane::prepare(
        capture_scope,
        coordinator.attach_set().budget(),
        selection,
        coordinator.provider_info_requested(),
    )?);
    let attached = Rc::clone(&probe.attached);
    let lane = NativeLane::start(probe, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    let attached_at = Cell::new(None::<u64>);
    let stopped = drive(&mut coordinator, inspect_scope, lane, &mut |passes| {
        if attached_at.get().is_none() && attached.get() >= expected {
            attached_at.set(Some(passes));
        }
        Ok(attached_at.get().is_some_and(|at| passes >= at + 2) || passes >= 40)
    })?;
    let _ = std::fs::write(&gate, b"");
    let summary = &stopped.summary;
    let backend = &summary.backend;
    let load = RetirementLoad {
        backend: backend.backend,
        links: stopped.capture.links_at_stop.unwrap_or(summary.attached),
        endpoints: summary.attached,
    };
    let budget = LaneWindows::PROVISIONAL.retirement_budget(load);
    let cleanup = stopped.capture.cleanup();
    eprintln!(
        "C511_SCALE scope={} selection={} mechanism={} fallback={:?} copies={copies} expected={expected} \
         mappers={} attached={} failed={} passes={} links={} attach_ms={} \
         attach_link_max_ms={:.1} extend_attach_max_ms={:.1} budget_ms={} retired_ms={:?} \
         retirement={} cleanup={cleanup:?}",
        if pid_scope.is_some() { "pid" } else { "system" },
        backend.selection_label(),
        backend.mechanism(),
        backend.fallback,
        mappers.len(),
        summary.attached,
        summary.failed,
        summary.passes,
        load.links,
        stopped.capture.attach_ns / 1_000_000,
        stopped.capture.attach_ns_max as f64 / 1e6,
        stopped.capture.extend_attach_ns_max as f64 / 1e6,
        budget.as_millis(),
        stopped.capture.retired_after.map(|after| after.as_millis()),
        summary.retirement.label(),
    );
    let summary = summary.clone();
    let backend = summary.backend.clone();
    // An unsettled retirement finishes in the drop (after the report in
    // production): its time completes the measurement.
    let dropping = Instant::now();
    drop(stopped);
    eprintln!(
        "C511_SCALE_DROP retirement={} drop_ms={}",
        summary.retirement.label(),
        dropping.elapsed().as_millis()
    );
    ensure!(
        (pid_scope.is_some() || summary.attached >= 400)
            && summary.attached >= expected
            && summary.failed == 0,
        "{summary:?}"
    );
    // uprobe-multi closes hundreds of endpoints in a few links well inside
    // the budget: it must read closed. Per-offset links on a kernel without
    // it (5.15) close one link per endpoint and may honestly outlast the
    // 10 s pre-report wait (R-C51-4): closed or unsettled, never a failure.
    let closed = matches!(summary.retirement, Retirement::Closed(ref cleanup) if cleanup.failures.is_empty());
    ensure!(
        closed
            || (backend.backend == crate::attach::AttachBackend::Singles
                && matches!(summary.retirement, Retirement::Unsettled(_))),
        "{summary:?}"
    );
    if selection == crate::attach::BackendSelection::Auto
        && crate::inventory_capture::multi_functional_probe().is_ok()
        && (pid_scope.is_none() || crate::attach::kernel_multi_pid_filter().is_ok())
    {
        ensure!(
            backend.mechanism() == "uprobe-multi" && backend.fallback.is_none(),
            "auto did not take uprobe-multi on a capable kernel: {backend:?}"
        );
    }
    drop(mappers);
    Ok(())
}

// ---------------------------------------------------------------------------
// D3d privileged gates: forced-kernel production proof cells.
// ---------------------------------------------------------------------------

use std::collections::BTreeSet;

/// D3d forced-kernel sweep fixtures: three holders dlopen the complete
/// provider ELF through the normal loader, a fourth maps a byte-identical
/// different file, a fifth maps the provider data-only. All are direct
/// children of the test process (the observer), on a proof-requiring
/// btrfs fixture root, with independent /proc ground truth. Killed and
/// reaped on drop.
struct IdentitySweep {
    provider: PathBuf,
    holders: Vec<u32>,
    holder_ranges: Vec<Vec<(u64, u64)>>,
    copy_pid: u32,
    dataonly_pid: u32,
    children: Vec<Child>,
    _dir: tempfile::TempDir,
}

impl Drop for IdentitySweep {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
        }
        for child in &mut self.children {
            let _ = child.wait();
        }
    }
}

impl IdentitySweep {
    fn manifest(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
    }

    fn gcc(dir: &Path, out: &str, source: &Path, args: &[&str], libs: &[&str]) -> Result<PathBuf> {
        let bin = dir.join(out);
        let status = Command::new("gcc")
            .args(args)
            .arg("-o")
            .arg(&bin)
            .arg(source)
            .args(libs)
            .status()
            .context("running gcc")?;
        ensure!(status.success(), "gcc failed for {out}");
        Ok(bin)
    }

    /// Whether `dir` lives on btrfs (statfs magic): the proof-requiring
    /// filesystem these cells demand for their fixtures.
    fn dir_is_btrfs(dir: &Path) -> Result<bool> {
        use std::os::unix::ffi::OsStrExt as _;
        const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: statfs writes the whole struct on success.
        let rc = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
        ensure!(
            rc == 0,
            "statfs {}: {}",
            dir.display(),
            std::io::Error::last_os_error()
        );
        // SAFETY: success above initialized it.
        let stat = unsafe { stat.assume_init() };
        // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
        #[allow(clippy::unnecessary_cast)]
        Ok(stat.f_type as u64 == BTRFS_SUPER_MAGIC)
    }

    /// Independent ground truth: executable mappings of `provider` in `pid`
    /// from /proc, read without the observer.
    fn exec_ranges_for(pid: u32, provider: &Path) -> Result<Vec<(u64, u64)>> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let target = provider.to_str().context("provider path")?.to_string();
        let mut ranges = Vec::new();
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let range = parts.next().unwrap_or("");
            let perms = parts.next().unwrap_or("");
            for _ in 0..3 {
                parts.next();
            }
            let path = parts.next().unwrap_or("");
            if perms.starts_with("r-x")
                && path == target
                && let Some((low, high)) = range.split_once('-')
                && let (Ok(low), Ok(high)) =
                    (u64::from_str_radix(low, 16), u64::from_str_radix(high, 16))
            {
                ranges.push((low, high));
            }
        }
        Ok(ranges)
    }

    fn sha256_file(path: &Path) -> Result<String> {
        use sha2::Digest as _;
        let mut digest = sha2::Sha256::new();
        digest.update(std::fs::read(path)?);
        Ok(digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    fn build(so_name: &str, minor: u32) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        ensure!(
            Self::dir_is_btrfs(dir.path())?,
            "D3d kernel cell needs TMPDIR on btrfs (proof-requiring fixtures); run by hand \
             as root: TMPDIR=<btrfs dir> <libtest> --exact <path> --ignored --test-threads=1 \
             --nocapture"
        );
        let driver = Self::gcc(
            dir.path(),
            "driver",
            &Self::manifest("tests/fixtures/catalog-driver.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror"],
            &["-ldl"],
        )?;
        let dataonly = Self::gcc(
            dir.path(),
            "dataonly",
            &Self::manifest("tests/fixtures/identity-dataonly.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror"],
            &[],
        )?;
        let minor_flag = format!("-DLEGACY_MINOR={minor}");
        let provider = Self::gcc(
            dir.path(),
            so_name,
            &Self::manifest("crates/discover/tests/fixture/version_matrix.c"),
            &["-shared", "-fPIC", &minor_flag],
            &[],
        )?;
        let copy = dir.path().join("gate-copy.so");
        std::fs::copy(&provider, &copy)?;
        ensure!(
            std::fs::read(&provider)? == std::fs::read(&copy)?,
            "byte-identical copy"
        );
        let mut children = Vec::new();
        let mut spawn = |name: &str, binary: &Path, lib: &Path| -> Result<u32> {
            let ready = dir.path().join(format!("{name}.ready"));
            let log = std::fs::File::create(dir.path().join(format!("{name}.log")))?;
            children.push(
                Command::new(binary)
                    .arg("--ready")
                    .arg(&ready)
                    .arg("--sleep")
                    .arg("300")
                    .arg(lib)
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(log.try_clone()?))
                    .stderr(Stdio::from(log))
                    .die_with_parent()
                    .spawn()?,
            );
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Ok(text) = std::fs::read_to_string(&ready)
                    && let Some(pid) = text.split_whitespace().nth(1)
                {
                    return pid.parse().context("ready pid");
                }
                ensure!(Instant::now() < deadline, "{name} never became ready");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        let mut holders = Vec::new();
        for name in ["H1", "H2", "H3"] {
            holders.push(spawn(name, &driver, &provider)?);
        }
        let copy_pid = spawn("C", &driver, &copy)?;
        let dataonly_pid = spawn("D", &dataonly, &provider)?;
        // Ground truth while holders live (mappings are static sleeps).
        let mut holder_ranges = Vec::new();
        for pid in &holders {
            let ranges = Self::exec_ranges_for(*pid, &provider)?;
            ensure!(!ranges.is_empty(), "holder {pid} maps the provider exec");
            holder_ranges.push(ranges);
        }
        Ok(Self {
            provider,
            holders,
            holder_ranges,
            copy_pid,
            dataonly_pid,
            children,
            _dir: dir,
        })
    }

    /// One production run with forced kernel over this sweep.
    fn run_forced_kernel(
        &self,
        cap: usize,
        duration: Option<Duration>,
        stop: &dyn Fn() -> bool,
    ) -> Result<serde_json::Value> {
        let mut stdout = Vec::new();
        let code = run_with_terminal_diagnostics(
            InspectScope::System,
            std::slice::from_ref(&self.provider),
            &HookRegistry::builtin(),
            true,
            Some(cap),
            None,
            duration,
            None,
            false,
            None,
            None,
            None,
            None,
            CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            Some(crate::cli::IdentityBackendSelection::Kernel),
            stop,
            &|| false,
            false,
            &mut crate::inventory_output::WriterStdout(&mut stdout),
            &DashboardIo::stdio(),
            DiagnosticRequest::disabled(),
            None,
        )?;
        ensure!(code == 0, "exit code {code}");
        Ok(serde_json::from_slice(&stdout)?)
    }

    fn callers_for(doc: &serde_json::Value, pid: u64) -> Vec<&serde_json::Value> {
        doc["callers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|caller| caller["pid"] == pid)
            .collect()
    }

    /// The full positive gate: kernel backend with no fallback, the exact
    /// three holder/provider edges, zero false edges over all enumerated
    /// module edges, both negatives un-edged, and per-range coverage of
    /// every owned requested exec range.
    fn assert_kernel_positive(&self, doc: &serde_json::Value, so_name: &str) -> Result<()> {
        ensure!(
            doc["observation"]["identity"]["backend"] == "kernel",
            "identity: {}",
            doc["observation"]["identity"]
        );
        ensure!(
            doc["observation"]["identity"]["fallback"].is_null(),
            "identity: {}",
            doc["observation"]["identity"]
        );
        let modules: Vec<&serde_json::Value> = doc["modules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|module| {
                module["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|path| path.as_str().unwrap().rsplit('/').next().unwrap() == so_name)
            })
            .collect();
        ensure!(modules.len() == 1, "exactly one module for {so_name}");
        let module_id = modules[0]["id"].as_str().unwrap();
        let mut edge_callers = BTreeSet::new();
        for edge in doc["edges"].as_array().unwrap() {
            if edge["module"] == module_id {
                edge_callers.insert(edge["caller"].as_str().unwrap().to_string());
            }
        }
        ensure!(edge_callers.len() == 3, "complete expected edge set");
        for pid in &self.holders {
            let callers = Self::callers_for(doc, u64::from(*pid));
            ensure!(callers.len() == 1, "holder {pid} is one caller");
            ensure!(
                edge_callers.contains(callers[0]["id"].as_str().unwrap()),
                "holder {pid} keeps its kernel edge"
            );
        }
        for caller_id in &edge_callers {
            let pid = doc["callers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|caller| caller["id"] == *caller_id)
                .unwrap()["pid"]
                .as_u64()
                .unwrap() as u32;
            ensure!(
                self.holders.contains(&pid),
                "edge caller {caller_id} (pid {pid}) is a ledgered holder"
            );
        }
        ensure!(
            !Self::callers_for(doc, u64::from(self.copy_pid)).is_empty(),
            "copy holder is an inventoried caller"
        );
        for (pid, why) in [
            (self.copy_pid, "byte-identical different file"),
            (self.dataonly_pid, "data-only mapping"),
        ] {
            for caller in Self::callers_for(doc, u64::from(pid)) {
                ensure!(
                    !edge_callers.contains(caller["id"].as_str().unwrap()),
                    "{why} (pid {pid}) must not edge to the original provider"
                );
            }
        }
        // Per-range coverage: every ground-truth set is nonempty and the
        // same provider maps uniformly, and all three holders edge — an
        // edge is all caller ranges or nothing.
        let counts: Vec<usize> = self.holder_ranges.iter().map(Vec::len).collect();
        ensure!(counts.iter().all(|count| *count >= 1), "{counts:?}");
        ensure!(
            counts.iter().all(|count| *count == counts[0]),
            "uniform provider layout: {counts:?}"
        );
        Ok(())
    }
}

/// Live processes on this host (numeric /proc entries): a sweep cap is
/// only attempted past it, so every attempt forces sweep proof.
fn live_process_count() -> u64 {
    std::fs::read_dir("/proc")
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.bytes().all(|b| b.is_ascii_digit()))
                })
                .count() as u64
        })
        .unwrap_or(0)
}

/// D3d privileged gate: forced kernel proves the full ledgered sweep set
/// through the production classic path on a proof-requiring btrfs
/// fixture — exact three holder/provider edges, zero false edges, both
/// negatives, per-range coverage, `backend == kernel`, `fallback ==
/// null`. A refused host fails here (no environment skip): the gate
/// names a kernel-identity-capable host.
#[test]
#[ignore = "root-owned live BPF lane; D3d forced-kernel sweep cell over a btrfs fixture"]
fn privileged_identity_kernel_sweep_cell_lp64() -> Result<()> {
    let sweep = IdentitySweep::build("gate-k1.so", 242)?;
    let procs = live_process_count();
    let mut last = String::new();
    for cap in [8usize, 32, 128] {
        if procs <= cap as u64 {
            last = format!("cap {cap}: skipped (only {procs} live processes)");
            continue;
        }
        let doc = sweep.run_forced_kernel(cap, None, &|| false)?;
        let identity = &doc["observation"]["identity"];
        if identity["backend"] == "kernel" && identity["fallback"].is_null() {
            sweep.assert_kernel_positive(&doc, "gate-k1.so")?;
            eprintln!(
                "D3D_KERNEL_CELL mode=single cap={cap} edges=3/3 ranges={:?} \
                 provider_sha256={} backend=kernel fallback=null",
                sweep.holder_ranges.iter().map(Vec::len).collect::<Vec<_>>(),
                IdentitySweep::sha256_file(&sweep.provider)?,
            );
            return Ok(());
        }
        last = format!(
            "cap {cap}: backend={} fallback={}",
            identity["backend"], identity["fallback"]
        );
    }
    bail!("no cap proved the forced-kernel cell (live procs {procs}): {last}");
}

/// D3d privileged gate: forced kernel sustains the full positive cell
/// across repeated passes on its one capture-owned session (per-pass
/// fresh installs under fresh generations, sticky status and counters
/// shared): at least two passes, then the exact edges, zero false
/// edges, both negatives, per-range coverage, `backend == kernel`,
/// `fallback == null` in the final document.
#[test]
#[ignore = "root-owned live BPF lane; D3d forced-kernel multi-pass session reuse over a btrfs fixture"]
fn privileged_identity_kernel_multipass_reuse_lp64() -> Result<()> {
    let sweep = IdentitySweep::build("gate-k2.so", 243)?;
    let procs = live_process_count();
    // Find a cap with a selected supplier first (single snapshots, as in
    // the single-pass gate); the multipass run then reuses that cap.
    let mut cap = None;
    for candidate in [8usize, 32, 128] {
        if procs <= candidate as u64 {
            continue;
        }
        let doc = sweep.run_forced_kernel(candidate, None, &|| false)?;
        if doc["observation"]["identity"]["backend"] == "kernel"
            && doc["observation"]["identity"]["fallback"].is_null()
        {
            sweep.assert_kernel_positive(&doc, "gate-k2.so")?;
            cap = Some(candidate);
            break;
        }
    }
    let cap = cap.context("no cap proved the forced-kernel cell")?;
    let started = Instant::now();
    let doc = sweep.run_forced_kernel(cap, Some(Duration::from_secs(30)), &|| {
        started.elapsed() > Duration::from_secs(12)
    })?;
    let passes = doc["observation"]["passes"].as_u64().unwrap_or(0);
    ensure!(
        passes >= 2,
        "expected repeated installs, got {passes} pass(es)"
    );
    sweep.assert_kernel_positive(&doc, "gate-k2.so")?;
    eprintln!(
        "D3D_KERNEL_CELL mode=multi cap={cap} passes={passes} edges=3/3 ranges={:?} \
         provider_sha256={} backend=kernel fallback=null",
        sweep.holder_ranges.iter().map(Vec::len).collect::<Vec<_>>(),
        IdentitySweep::sha256_file(&sweep.provider)?,
    );
    Ok(())
}

/// A SoftHSM2 manifest for the live joint-finish cell: the recipe is
/// the fixture manifest's (attach privileged tests), with the entry
/// offsets discovered from the installed provider's ELF.
fn softhsm_joint_manifest(workload: &Workload) -> Result<std::path::PathBuf> {
    use anyhow::Context as _;
    use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
    use p11scope_manifest::manifest::*;
    let path = std::path::Path::new(softhsm());
    ensure!(path.exists(), "SoftHSM2 provider {} is missing", softhsm());
    let file = open_object(path).map_err(anyhow::Error::msg)?;
    let inspected = inspect_file(&file).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    let elf = std::fs::File::open(path)?;
    let snapshot = p11scope_manifest::elf::ElfSnapshot::read(&elf).map_err(anyhow::Error::msg)?;
    let mut offsets = Vec::new();
    for name in ["C_SignInit", "C_Sign"] {
        let fact = snapshot
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .with_context(|| format!("SoftHSM2 exports no {name}"))?;
        offsets.push(fact.file_offset);
    }
    let functions = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) {
        pkcs11_module::TableSet::Walk(spans) => spans
            .iter()
            .flat_map(|span| span.fields())
            .map(|field| {
                let resolution = match field.name {
                    "C_SignInit" => Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[0],
                    },
                    "C_Sign" => Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[1],
                    },
                    _ => Resolution::NullPointer,
                };
                FunctionRecord {
                    name: field.name.into(),
                    resolution,
                }
            })
            .collect(),
        _ => anyhow::bail!("2.40 is a full standard table"),
    };
    let path = path.to_str().context("SoftHSM2 path")?.to_string();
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
    ensure!(
        crate::manifest_input::validate_structure(&manifest).is_empty(),
        "the SoftHSM2 manifest is well-formed"
    );
    let manifest_path = workload.path("joint-live.dr37.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    Ok(manifest_path)
}

/// R1.4 live-machine joint-finish cell: a real semantic lane over a
/// SoftHSM2 ledger target drives the T14 finish driver from begin
/// to Published to WoundDown. The begin returning Ok (M1) and the
/// poll reaching Published (M3) are the only arms unit tests cannot
/// build a live machine for; both are asserted here, then the lane
/// finishes H0, winds down and hands its session over. Prints
/// JOINT_LIVE lines. Root BPF lane, serial.
#[test]
#[ignore = "privileged: live joint machine begin to Published to WoundDown through the T14 driver"]
fn privileged_joint_driver_live_finish_begin_poll_wound_down_lp64() -> Result<()> {
    use anyhow::Context as _;
    use std::time::{Duration, Instant};

    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "T",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let manifest = softhsm_joint_manifest(&workload)?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    coordinator.set_semantic_manifests(vec![manifest]);
    let scope = Scope::Pid(target.pid());
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the SoftHSM2 subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        None,
    )
    .map_err(|refusal| anyhow::anyhow!("live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    ensure!(
        !lane.has_joint_machine(),
        "no machine before initialization"
    );
    lane.initialize_joint(&mut coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    eprintln!("JOINT_LIVE attach=ok machine=ok");

    // Let the ledgered calls flow, then drive the T14 finish driver.
    if !gate.exists() {
        std::fs::write(&gate, b"")?;
    }
    let started = Instant::now();
    while !target.has("DONE ") {
        ensure!(
            started.elapsed() < Duration::from_secs(120),
            "the ledger never finished: {:?}",
            target.lines()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope: Some(InventoryScope::Pid(target.pid())),
        scope: InventoryRunScope::Pid(target.pid()),
        seal_scope: Scope::Pid(target.pid()),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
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
    driver.begin_final_joint_finish();
    ensure!(
        driver.joint_finish == JointFinishDriver::Polling,
        "M1: the live begin returns Ok and polls, got {:?}",
        driver.joint_finish
    );
    ensure!(
        !driver
            .semantic
            .as_ref()
            .expect("lane")
            .joint_finish_disposition_required(),
        "M1: the Ok begin latches nothing"
    );
    eprintln!("JOINT_LIVE begin=ok polling");

    let mut polls = 0;
    loop {
        let outcome = {
            let (coordinator, semantic, finish, first_error) = (
                &mut *driver.coordinator,
                &mut driver.semantic,
                &mut driver.joint_finish,
                &mut driver.joint_first_error,
            );
            ClassicDriver::step_begun_joint_finish(semantic, finish, coordinator, first_error)
        };
        polls += 1;
        // The publish lands in the driver state; the step outcome
        // only reports staying, wound-down or abandoned.
        if driver.joint_finish == JointFinishDriver::Published {
            break;
        }
        ensure!(
            !matches!(outcome, JointStepOutcome::Abandoned),
            "M3: the live poll never abandons"
        );
        ensure!(
            polls < 200,
            "M3: the live poll reaches Published within 200 polls"
        );
    }
    ensure!(
        driver.joint_finish == JointFinishDriver::Published,
        "M3: the live poll publishes, got {:?} after {polls} polls",
        driver.joint_finish
    );
    eprintln!("JOINT_LIVE published_after={polls}");

    // H0 stops through the production finish path, then the detach
    // joins and the session hands over.
    {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        if let Some(finish) = lane.finish_semantic_stop() {
            coordinator.stage_semantic_batch(finish);
            lane.note_semantic_staged();
            commit_semantic_finish(coordinator, lane)?;
            lane.note_semantic_published();
        }
        ensure!(lane.is_finished(), "H0 stops");
    }
    let mut wound_polls = 0;
    loop {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        match lane.poll_wound_down(coordinator, &mut std::io::sink()) {
            Ok(true) => break,
            Ok(false) => {}
            Err(refusal) => anyhow::bail!("the live wound-down never refuses: {refusal}"),
        }
        wound_polls += 1;
        ensure!(wound_polls < 600, "the live detach joins within 600 polls");
        std::thread::sleep(Duration::from_millis(10));
    }
    let lane = driver.semantic.as_mut().expect("lane");
    let session = lane
        .take_joined_session()
        .map_err(|refusal| anyhow::anyhow!("the wound-down lane hands its session: {refusal}"))?;
    ensure!(session.is_some(), "the live take hands the session");
    eprintln!("JOINT_LIVE wound_down_after={wound_polls} take=some");
    Ok(())
}

/// Live lane-wrapper cell: the running re-arm wrapper takes the live
/// machine out of its lane, calls the re-arm, and re-seats it. Unit
/// tests cannot build a live lane (no Session without attach), so this
/// cell executes the production take/reinsert path on a real attached
/// lane: a fresh (Runnable, unlatched) machine round-trips with `None`,
/// stays seated, and stages no re-arm gap. The latched interior is
/// pinned by the unprivileged machine twins; seated-ness cannot change
/// it (the abandon's only lane touches are the shed counter and a
/// read). Prints JOINT_LIVE lines. Root BPF lane, serial.
#[test]
#[ignore = "privileged: live re-arm wrapper round-trips its machine"]
fn privileged_joint_rearm_wrapper_roundtrips_live_machine() -> Result<()> {
    use anyhow::Context as _;

    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "T",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let manifest = softhsm_joint_manifest(&workload)?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    coordinator.set_semantic_manifests(vec![manifest]);
    let scope = Scope::Pid(target.pid());
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the SoftHSM2 subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        None,
    )
    .map_err(|refusal| anyhow::anyhow!("live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    lane.initialize_joint(&mut coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    let (live, _gated, _finished, _ticks, phase, demand, _work, _base, _staging) =
        lane.joint_drive_state_for_test();
    ensure!(live, "the drive state sees the live lane");
    ensure!(
        phase == "Idle" && demand == "None",
        "the fresh machine is Idle with no demand, got {phase}/{demand}"
    );
    // The wrapper's live take/reinsert path executes here: a fresh
    // machine admits no re-arm and comes back seated.
    let rearmed = lane.rearm_joint_after_running_refusal(&mut coordinator, "semantic_unavailable");
    ensure!(
        rearmed.is_none(),
        "a fresh machine admits no re-arm, got {rearmed:?}"
    );
    ensure!(
        lane.has_joint_machine(),
        "the wrapper re-seated its machine"
    );
    let (_live, _gated, _finished, _ticks, phase, demand, _work, _base, _staging) =
        lane.joint_drive_state_for_test();
    ensure!(
        phase == "Idle" && demand == "None",
        "the round-trip changes no machine state, got {phase}/{demand}"
    );
    ensure!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .all(|(subject, _)| subject != "semantic quantum abandoned; lane continues"),
        "the round-trip stages no re-arm gap"
    );
    eprintln!("JOINT_LIVE wrapper=roundtrip machine=seated");
    Ok(())
}

// ---------------------------------------------------------------------------
// R1.6 live Joint root cells: the production classic Session with Joint on,
// over the owned live-joint provider workload. System scope with private
// provider copies (a SoftHSM copy plus the fixture's held provider), so
// exactly the owned processes are observed and every population is exact.
// Each cell drives native discovery passes first (adapter records and
// mapped edges, the machine's binding input), then starts the semantic
// lane, initializes the Joint machine, and drives service/commit/finish
// through the real lane APIs directly; the production on-tick wiring that
// will call the same APIs is a separate pending task. Diagnostics print
// as JOINT_R16 lines.
// ---------------------------------------------------------------------------

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

fn live_joint_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/object-journal/live-joint.c")
}

/// The R1.6 workload: the standard token setup plus the live-joint fixture
/// workload, its held provider and a private SoftHSM copy. Nothing else on
/// the host maps the copies, so System scope observes exactly these owners.
struct JointWorkload {
    workload: Workload,
    joint: PathBuf,
    held: PathBuf,
    soft_copy: PathBuf,
}

impl JointWorkload {
    fn build() -> Result<Self> {
        let workload = Workload::build()?;
        let joint = workload.path("live-joint");
        let held = workload.path("live-joint-held.so");
        let gcc = |args: &[&str], out: &Path| -> Result<()> {
            let status = Command::new("gcc")
                .args(args)
                .arg("-o")
                .arg(out)
                .arg(live_joint_source())
                .arg("-ldl")
                .status()
                .context("running gcc")?;
            ensure!(status.success(), "gcc {args:?} failed");
            Ok(())
        };
        gcc(&["-O1", "-Wall", "-Wextra", "-Werror"], &joint)?;
        gcc(
            &[
                "-O1",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DLIVE_JOINT_HELD_PROVIDER",
            ],
            &held,
        )?;
        let soft_copy = workload.path("soft-copy.so");
        std::fs::copy(softhsm(), &soft_copy).context("copying SoftHSM2")?;
        Ok(Self {
            workload,
            joint,
            held,
            soft_copy,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.workload.path(name)
    }

    /// One live-joint process; its stdout is the ledger file `<cell>.out`.
    /// Reuses the owned-child/deadline helper shape (`LedgerProcess`).
    fn spawn(
        &self,
        cell: &str,
        args: &[&str],
        extra_env: &[(&str, &Path)],
    ) -> Result<LedgerProcess> {
        let out = self.path(&format!("{cell}.out"));
        let mut command = Command::new(&self.joint);
        command
            .args(args)
            .env("SOFTHSM2_CONF", &self.workload.conf)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out)?)
            .stderr(std::fs::File::create(self.path(&format!("{cell}.err")))?);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command.die_with_parent();
        let child = command.spawn().context("spawning live-joint")?;
        let process = LedgerProcess { child, out };
        process.wait_for("READY ", Duration::from_secs(30))?;
        Ok(process)
    }
}

/// The fixed SoftHSM call script's functions (every call the b/exec
/// modes make is observed; the CALLS ledger carries the adaptive counts).
const JOINT_SOFT_FUNCTIONS: &[&str] = &[
    "C_Initialize",
    "C_Finalize",
    "C_GetSlotList",
    "C_GetTokenInfo",
    "C_OpenSession",
    "C_CloseSession",
    "C_Login",
    "C_Logout",
    "C_DigestInit",
    "C_Digest",
    "C_SignInit",
    "C_Sign",
    "C_GenerateKey",
];

/// A Joint manifest for any owned provider: the live joint-finish cell's
/// recipe (file identity + mapping key + ELF offsets for the named
/// functions), parameterized by provider. That cell's helper is untouched.
fn provider_joint_manifest(
    dir: &Path,
    provider: &Path,
    functions: &[&str],
    file_name: &str,
) -> Result<PathBuf> {
    use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
    use p11scope_manifest::manifest::*;
    ensure!(
        provider.exists(),
        "provider {} is missing",
        provider.display()
    );
    let file = open_object(provider).map_err(anyhow::Error::msg)?;
    let inspected = inspect_file(&file).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    let elf = std::fs::File::open(provider)?;
    let snapshot = p11scope_manifest::elf::ElfSnapshot::read(&elf).map_err(anyhow::Error::msg)?;
    let mut offsets = Vec::new();
    for name in functions {
        let fact = snapshot
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .with_context(|| format!("{} exports no {name}", provider.display()))?;
        offsets.push(fact.file_offset);
    }
    let functions = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) {
        pkcs11_module::TableSet::Walk(spans) => spans
            .iter()
            .flat_map(|span| span.fields())
            .map(|field| {
                let resolution = functions
                    .iter()
                    .position(|name| *name == field.name)
                    .map_or(Resolution::NullPointer, |at| Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[at],
                    });
                FunctionRecord {
                    name: field.name.into(),
                    resolution,
                }
            })
            .collect(),
        _ => anyhow::bail!("2.40 is a full standard table"),
    };
    let path = provider.to_str().context("provider path")?.to_string();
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
    ensure!(
        crate::manifest_input::validate_structure(&manifest).is_empty(),
        "the {} manifest is well-formed",
        provider.display()
    );
    let manifest_path = dir.join(file_name);
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    Ok(manifest_path)
}

fn system_joint_coordinator(modules: &[PathBuf]) -> Result<InventoryCoordinator<OsProcessSource>> {
    InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        modules.to_vec(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
}

/// Native discovery passes until `done` says stop (adapter records and
/// mapped edges for the owned processes, the Joint machine's binding
/// input). The native lane stops afterwards; its records persist in the
/// coordinator.
fn drive_native_passes_until(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    done: &mut dyn FnMut(u64) -> Result<bool>,
) -> Result<()> {
    let probe = Probe::new(FacadeLane::prepare(
        crate::attach::capture::CaptureScope::System,
        coordinator.attach_set().budget(),
        crate::attach::BackendSelection::Auto,
        coordinator.provider_info_requested(),
    )?);
    let lane = NativeLane::start(probe, coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    drive(coordinator, InspectScope::System, lane, done)?;
    Ok(())
}

/// Native discovery until every listed pid has a mapped edge (bounded:
/// at most ten short drives; each drive stops its own lane while the
/// coordinator's records accumulate).
fn drive_until_mapped(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    pids: &[u32],
) -> Result<()> {
    for round in 0..10 {
        if pids.iter().all(|pid| has_mapped_edge(coordinator, *pid)) {
            return Ok(());
        }
        drive_native_passes_until(coordinator, &mut |passes| Ok(passes >= 4))?;
        let mapped = pids
            .iter()
            .filter(|pid| has_mapped_edge(coordinator, **pid))
            .count();
        eprintln!(
            "JOINT_R16 r16-map round={round} mapped={}/{}",
            mapped,
            pids.len()
        );
    }
    ensure!(
        pids.iter().all(|pid| has_mapped_edge(coordinator, *pid)),
        "every owner maps before attach"
    );
    Ok(())
}

fn caller_of(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
) -> Result<crate::discovery::caller_registry::CallerId> {
    coordinator
        .adapter()
        .live_id(pid)
        .with_context(|| format!("pid {pid} was never admitted"))
}

fn module_of(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    substr: &str,
) -> Result<crate::discovery::caller_registry::ModuleId> {
    coordinator
        .registry()
        .modules()
        .find(|module| module.paths.iter().any(|path| path.contains(substr)))
        .map(|module| module.id)
        .with_context(|| format!("no module matching {substr:?}"))
}

fn has_mapped_edge(coordinator: &InventoryCoordinator<OsProcessSource>, pid: u32) -> bool {
    let Some(id) = coordinator.adapter().live_id(pid) else {
        return false;
    };
    coordinator
        .registry()
        .edges_of(id)
        .any(|edge| edge.mapping == crate::discovery::caller_registry::MappingState::Mapped)
}

/// Start the production semantic lane over the manifests and initialize
/// its Joint machine, before any lane tick (initialization refuses once
/// ticks or stashed refresh exist).
fn start_joint_lane(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
) -> Result<crate::inventory_semantics::AttestedSemanticLane> {
    coordinator.set_semantic_manifests(manifests);
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the attach subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let scope = Scope::System;
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        None,
    )
    .map_err(|refusal| anyhow::anyhow!("live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    lane.initialize_joint(coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    joint_drive_line(&lane, coordinator, "r16-lane", "started");
    Ok(lane)
}

/// Flag-on variant of [`start_joint_lane`]: the lane starts with a
/// journal request, so on a journal build the session seals linked.
/// Requires `P11SCOPE_JOURNAL=1`; the twins ensure it loudly.
fn start_joint_lane_with_journal(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
) -> Result<crate::inventory_semantics::AttestedSemanticLane> {
    start_joint_lane_with_journal_sizes(coordinator, manifests, false)
}

/// Sizes-parameterized journal lane start: `key_sizes` rides the
/// journal request, so on a FULL build the length pair loads and the
/// lane seals with sizes; on a P0 build the sizes request refuses
/// loudly at load.
fn start_joint_lane_with_journal_sizes(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
    key_sizes: bool,
) -> Result<crate::inventory_semantics::AttestedSemanticLane> {
    use anyhow::Context as _;
    ensure!(
        env!("P11SCOPE_JOURNAL_ENABLED") == "1",
        "a linked lane requires P11SCOPE_JOURNAL=1"
    );
    coordinator.set_semantic_manifests(manifests);
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the attach subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let scope = Scope::System;
    let spec = crate::attach::journal::JournalSpec { key_sizes };
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        Some(&spec),
    )
    .map_err(|refusal| anyhow::anyhow!("linked live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    lane.initialize_joint(coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    Ok(lane)
}

/// Default-build arm of the linked twins: without the journal pair a
/// build cannot seal linked, so the twin asserts the two refusals it
/// owns (journal preparation names the omitted build; a linked start
/// refuses attachment) and reports the cell inapplicable — the same
/// shape as the seal twin's flag-off arm.
fn refuse_linked_without_journal(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
    report: &str,
) -> Result<()> {
    use anyhow::Context as _;
    let spec = crate::attach::journal::JournalSpec { key_sizes: false };
    let error = spec
        .prepare()
        .err()
        .context("the omitted build refuses journal preparation")?;
    ensure!(
        format!("{error:#}").contains("journal-pair-unavailable-in-build"),
        "the omitted build refuses with its finite reason: {error:#}"
    );
    coordinator.set_semantic_manifests(manifests);
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the attach subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let scope = Scope::System;
    let refused = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        Some(&spec),
    );
    ensure!(
        matches!(
            refused,
            Err(crate::inventory_semantics::SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionJournalPrepare
            ))
        ),
        "a linked start refuses at journal preparation without the journal pair: {refused:?}"
    );
    eprintln!("{report} journal=inapplicable");
    Ok(())
}

/// Linked live-discovery positive: a real linked lane pumps discovery
/// through the live arm. Post-attach spawns guarantee traffic; the
/// pump must observe records (an unlinked lane skips with Ok(0), and
/// the neutered-live mutant returns Ok(0) forever — both fail the
/// poll loop). Root BPF lane, serial.
#[test]
#[ignore = "privileged: live linked lane pumps discovery through the live arm"]
fn privileged_key_operations_linked_lane_pumps_live_discovery() -> Result<()> {
    use anyhow::Context as _;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-pump-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-pump-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_PUMP",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // Post-attach spawns are genuine discovery traffic (fork, exec,
    // exit) the pump must observe; fresh traffic per iteration keeps
    // the poll self-healing under ring pressure from parallel tests.
    let started = Instant::now();
    let pumped = loop {
        let mut child = std::process::Command::new("/bin/true")
            .spawn()
            .context("spawn discovery traffic")?;
        child.wait().context("reap discovery traffic")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let pumped = lane
            .service_linked_live_discovery(64, deadline)
            .map_err(|refusal| anyhow::anyhow!("the live pump serves: {refusal}"))?;
        if pumped > 0 {
            break pumped;
        }
        ensure!(
            started.elapsed() < Duration::from_secs(60),
            "the live pump never observed post-attach spawns"
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    ensure!(lane.has_joint_machine(), "the machine stays installed");
    eprintln!("KEY_OPS_PUMP pumped={pumped}");
    Ok(())
}

/// Live discovery fault: a malformed staged record faults the live
/// arm on a running capture; the pump refuses with Unavailable, and
/// nothing latches — the machine stays installed and unlatched, the
/// lane stays live, and a second pump refuses the same way. Root
/// BPF lane, serial.
#[test]
#[ignore = "privileged: live discovery transport fault refuses without latching"]
fn privileged_key_operations_live_discovery_fault_refuses_without_latching() -> Result<()> {
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-fault-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-fault-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_FAULT",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    lane.stage_malformed_discovery_for_test();
    for attempt in 0..2 {
        let deadline = Instant::now() + Duration::from_secs(5);
        let refused = lane.service_linked_live_discovery(64, deadline);
        ensure!(
            matches!(
                &refused,
                Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
            ),
            "attempt {attempt}: a faulted live pump refuses: {refused:?}"
        );
        ensure!(lane.has_joint_machine(), "attempt {attempt}: no latch");
        ensure!(
            lane.joint_disposition_reason().is_none(),
            "attempt {attempt}: no disposition latched: {:?}",
            lane.joint_disposition_reason()
        );
        ensure!(lane.is_live(), "attempt {attempt}: the lane stays live");
    }
    eprintln!("KEY_OPS_FAULT refused=Unavailable latched=false");
    Ok(())
}

/// Live discovery fault with coverage consequence: a malformed staged
/// record faults the live pump with `Unavailable` on a running
/// capture, without latching the machine; the next audited batch
/// carries the coverage failure and routes post-fault provider calls
/// to the coverage fault, the driver's fallback stop reason names
/// `Unavailable`, and Finish still publishes. Root BPF lane, serial.
#[test]
#[ignore = "privileged: live linked fault fails coverage without latching, finish publishes"]
fn privileged_key_operations_linked_fault_fails_coverage_without_latching() -> Result<()> {
    use crate::discovery::instances::{Route, UnknownReason};
    use crate::semantic_capture::{InvalidationScope, TickOutcome};
    use anyhow::Context as _;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-cov-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-cov-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_COVFAULT",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // Fault the pump on the running capture.
    lane.stage_malformed_discovery_for_test();
    let deadline = Instant::now() + Duration::from_secs(5);
    let refused = lane.service_linked_live_discovery(64, deadline);
    ensure!(
        matches!(
            &refused,
            Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
        ),
        "a faulted live pump refuses: {refused:?}"
    );
    ensure!(lane.has_joint_machine(), "no latch: machine installed");
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "not DispositionRequired after a pump fault: {:?}",
        lane.joint_disposition_reason()
    );
    ensure!(lane.is_live(), "the lane stays live");
    // Post-fault provider calls: a gated script process maps first,
    // then runs its calls right before the audit drive, so the next
    // audited batch carries them.
    let go = workload.path("keyops-cov-go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    let process = workload.spawn(
        "cov",
        &[
            "b", "--cell", "C", "--module", &soft_arg, "--go", &go_arg, "--iters", "2", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process.pid()])?;
    std::fs::write(&go, b"")?;
    process.wait_for("DONE ", Duration::from_secs(60))?;
    let (_by_fn, total, bad) = ledger_calls(&process.out)?;
    ensure!(
        bad == 0,
        "the post-fault script never fails: {:?}",
        process.lines()
    );
    ensure!(total > 0, "the script made post-fault provider calls");
    // Drive the begun transaction one machine step at a time until
    // the audited batch stages, then assert the coverage failure on
    // it directly.
    lane.begin_joint_commit(true).map_err(|refusal| {
        let reason = match refusal {
            crate::inventory_semantics::JointCommitRefusal::NotInitialized => "not initialized",
            crate::inventory_semantics::JointCommitRefusal::OutstandingRequest => {
                "outstanding request"
            }
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired => {
                "disposition required"
            }
        };
        anyhow::anyhow!("keyops-cov: begin refused: {reason}")
    })?;
    let revision_before = coordinator.registry().published_revision();
    let audit_started = Instant::now();
    let (outcome_count, covfault_calls) = loop {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        lane.service_joint(
            &mut coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            &mut budget,
        )
        .map_err(|reason| {
            anyhow::anyhow!(
                "keyops-cov: audit service refused: {reason} disposition={:?} waiters={:?}",
                lane.joint_disposition_reason(),
                lane.joint_stuck_diagnostic_for_test(),
            )
        })?;
        if let Some(batch) = coordinator.pending_semantic_batch_for_test() {
            let outcomes = batch.outcomes();
            ensure!(
                outcomes.iter().any(|outcome| matches!(
                    outcome,
                    TickOutcome::Invalidation(loss)
                        if matches!(loss.scope(), InvalidationScope::CoverageFailed)
                )),
                "the audited batch carries CoverageFailed ({} outcomes)",
                outcomes.len()
            );
            let covfault = outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        TickOutcome::Call(call)
                            if matches!(call.route(), Route::Unknown(UnknownReason::CoverageFault))
                    )
                })
                .count();
            ensure!(
                covfault > 0,
                "the audited batch routes post-fault calls to CoverageFault ({} outcomes)",
                outcomes.len()
            );
            break (outcomes.len(), covfault);
        }
        ensure!(
            audit_started.elapsed() < Duration::from_secs(120),
            "keyops-cov: no audited batch after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    };
    eprintln!(
        "KEY_OPS_COVFAULT_COVERAGE total={total} covfault={covfault_calls} outcomes={outcome_count}"
    );
    ensure!(
        u64::try_from(covfault_calls).unwrap_or(u64::MAX) >= total,
        "every post-fault script call routes to CoverageFault: covfault {covfault_calls} >= total {total}"
    );
    // One driver hook on the faulted lane: the pump refuses again
    // on the sticky fault, the hook still services the machine, and
    // the fallback stop reason names Unavailable.
    let service_calls_before = lane.joint_service_calls_for_test();
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope: None,
        scope: InventoryRunScope::System,
        seal_scope: Scope::System,
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        identity: None,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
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
    let lane = driver.semantic.as_ref().expect("lane stays seated");
    ensure!(
        lane.joint_service_calls_for_test() == service_calls_before + 1,
        "the hook services the machine despite the pump fault"
    );
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "the serviced machine latches nothing: {:?}",
        lane.joint_disposition_reason()
    );
    ensure!(
        driver.joint_tick_refusal == Some(crate::inventory_semantics::SemanticRefusal::Unavailable),
        "the fallback stop reason names Unavailable: {:?}",
        driver.joint_tick_refusal
    );
    let hook_order = driver
        .semantic
        .as_ref()
        .expect("lane stays seated")
        .hook_order_for_test();
    eprintln!("KEY_OPS_COVFAULT_HOOK order={hook_order:?}");
    ensure!(
        hook_order.ends_with(&["pump", "machine"]),
        "the hook pumped before servicing the machine, so Unavailable names the pump: {hook_order:?}"
    );
    let mut lane = driver.semantic.take().expect("lane stays seated");
    let coordinator = &mut *driver.coordinator;
    // The faulted transaction still publishes with coverage failed.
    // Poll first: the demand may already have published in the hook
    // above, and a service before its take would collect an unbound
    // drain original and re-sample the prepared base the pin reads.
    let publish_started = Instant::now();
    loop {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let commit = lane
            .poll_joint_commit(&mut *coordinator, &mut budget)
            .map_err(|reason| {
                anyhow::anyhow!(
                    "keyops-cov: commit poll refused: {reason} disposition={:?} waiters={:?}",
                    lane.joint_disposition_reason(),
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        if let crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(
            receipt,
        ) = commit
        {
            // Per-transaction pin (see service_to_published): the
            // demand bound at `base` and published exactly once. The
            // poll-first order keeps the base stable: no service runs
            // between this demand's publish and its take.
            let base = lane.joint_drive_state_for_test().7;
            let revision_after = coordinator.registry().published_revision();
            eprintln!(
                "KEY_OPS_COVFAULT_PUBLISH base={base} receipt={} window={revision_before}->{revision_after}",
                receipt.registry_published,
            );
            ensure!(
                receipt.registry_published == base + 1,
                "keyops-cov: this transaction published exactly once: base {base} -> \
                 receipt {} (window {revision_before}->{revision_after})",
                receipt.registry_published,
            );
            break;
        }
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        lane.service_joint(
            &mut *coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            &mut budget,
        )
        .map_err(|reason| {
            anyhow::anyhow!(
                "keyops-cov: publish service refused: {reason} disposition={:?} waiters={:?}",
                lane.joint_disposition_reason(),
                lane.joint_stuck_diagnostic_for_test(),
            )
        })?;
        ensure!(
            publish_started.elapsed() < Duration::from_secs(120),
            "keyops-cov: unpublished after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    }
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "the published machine latches nothing: {:?}",
        lane.joint_disposition_reason()
    );
    // Finish still publishes on the faulted lane.
    lane.begin_joint_finish(coordinator)
        .map_err(|reason| anyhow::anyhow!("finish begins on the faulted lane: {reason}"))?;
    let mut published = false;
    for _ in 0..512 {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        match lane.poll_joint_finish(coordinator, &mut budget) {
            Ok(
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_),
            ) => {
                published = true;
                break;
            }
            Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending) => {}
            Err(reason) => anyhow::bail!("finish polls on the faulted lane: {reason}"),
        }
    }
    ensure!(published, "Finish publishes with coverage failed");
    drop(driver);
    eprintln!(
        "KEY_OPS_COVFAULT refused=Unavailable latched=false outcomes={outcome_count} \
         covfault={covfault_calls} finish=published"
    );
    Ok(())
}

/// Gated guard expiry: a Finish gates the lane, then a stalled waiter
/// set still expires through guard expiry and the finish publishes,
/// with the expired waiter staged as a typed unobserved outcome and
/// counted in the unrouted gap. Old code refused the expiry at the
/// wrapper gate and latched the finish. Root BPF lane, serial.
#[test]
#[ignore = "privileged: gated guard expiry expires waiters and publishes"]
fn privileged_joint_gated_guard_expiry_expires_and_publishes() -> Result<()> {
    use crate::discovery::instances::{Route, UnknownReason};
    use crate::semantic_capture::TickOutcome;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-gatedexp-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-gatedexp-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_GATEDEXP",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // One stalled waiter: no job, no hold, no scan, so its floor
    // holds merges incomplete and quiet until the guard trips.
    let mut base: p11scope_ebpf_common::EventRecord = unsafe { std::mem::zeroed() };
    base.event.image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    base.event.event_type = p11scope_ebpf_common::event_type::CALL;
    let token = lane
        .pose_live_h0_guard_stall_for_test(crate::events::DecodedEventRecord {
            base,
            object: None,
            joint_resource: None,
        })
        .expect("the live lane poses its stall");
    lane.begin_joint_finish(&mut coordinator)
        .map_err(|reason| anyhow::anyhow!("finish begins on the stalled lane: {reason}"))?;
    let mut published = false;
    let mut saw_outcome = false;
    let started = Instant::now();
    // Single-action polls: the staged batch and gap stay observable
    // across polls instead of flashing past inside one quantum.
    for _ in 0..512 {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        match lane.poll_joint_finish(&mut coordinator, &mut budget) {
            Ok(
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_),
            ) => {
                published = true;
            }
            Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending) => {}
            Err(reason) => anyhow::bail!("finish polls on the stalled lane: {reason}"),
        }
        if !saw_outcome && let Some(batch) = coordinator.pending_semantic_batch_for_test() {
            saw_outcome = batch.outcomes().iter().any(|outcome| {
                matches!(
                    outcome,
                    TickOutcome::Call(call)
                        if call.token() == Some(token)
                            && matches!(call.route(), Route::Unknown(UnknownReason::Unobserved))
                            && call.image().task_cookie == 71
                )
            });
        }
        if published {
            break;
        }
        ensure!(
            started.elapsed() < Duration::from_secs(120),
            "gated-exp: unpublished after 120 s; stuck audit={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    }
    ensure!(published, "the gated finish publishes after expiry");
    ensure!(
        saw_outcome,
        "the expired waiter stages as a typed unobserved outcome"
    );
    // The aggregated unrouted row materializes at settle: the
    // expired waiter counts there under its reason label.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    let unrouted: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject.starts_with("semantic calls unrouted"))
        .collect();
    ensure!(
        unrouted.len() == 1,
        "one aggregated unrouted row names the loss: {gaps:?}"
    );
    ensure!(
        unrouted[0].reason.contains("unobserved=1"),
        "the row counts the expired waiter: {}",
        unrouted[0].reason
    );
    eprintln!(
        "KEY_OPS_GATEDEXP token={token} outcome={saw_outcome} gap={}",
        unrouted[0].reason
    );
    Ok(())
}

/// Healthy linked control: the same linked flow as the fault twin
/// without the staged fault, through the audited batch. The pump serves
/// instead of refusing, the audited batch carries no CoverageFailed, and
/// the script's calls route normally (none to CoverageFault). That is
/// the negative control that makes the fault twin's CoverageFailed
/// interpretable. Root BPF lane, serial.
///
/// The control ends at the batch: past the audit, any further machine
/// advance on the clean lane deterministically latches `Unavailable`
/// (4/4: three driver-hook services plus one commit poll), while the
/// faulted lane advances, publishes and finishes unlatched. That
/// divergence is a product-behavior question for the linked-lane owners
/// (H0 guard semantics on clean linked lanes), not part of this control.
#[test]
#[ignore = "privileged: healthy linked control routes normally without CoverageFailed"]
fn privileged_key_operations_linked_healthy_routes_without_coverage_failed() -> Result<()> {
    use crate::discovery::instances::{Route, UnknownReason};
    use crate::semantic_capture::{InvalidationScope, TickOutcome};
    use anyhow::Context as _;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-healthy-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-healthy-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_HEALTHY",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // No staged fault: the pump serves on the running capture.
    let deadline = Instant::now() + Duration::from_secs(5);
    let pumped = lane.service_linked_live_discovery(64, deadline);
    ensure!(pumped.is_ok(), "a healthy live pump serves: {pumped:?}");
    ensure!(lane.has_joint_machine(), "no latch: machine installed");
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "no disposition on the healthy lane: {:?}",
        lane.joint_disposition_reason()
    );
    ensure!(lane.is_live(), "the lane stays live");
    // The same post-seal provider calls as the fault twin: a gated
    // script process maps first, then runs its calls right before the
    // audit drive, so the next audited batch carries them.
    let go = workload.path("keyops-healthy-go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    let process = workload.spawn(
        "healthy",
        &[
            "b", "--cell", "C", "--module", &soft_arg, "--go", &go_arg, "--iters", "2", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process.pid()])?;
    std::fs::write(&go, b"")?;
    process.wait_for("DONE ", Duration::from_secs(60))?;
    let (_by_fn, total, bad) = ledger_calls(&process.out)?;
    ensure!(
        bad == 0,
        "the healthy script never fails: {:?}",
        process.lines()
    );
    ensure!(total > 0, "the script made healthy provider calls");
    // Drive the begun transaction one machine step at a time until
    // the audited batch stages, then assert the healthy shape on it
    // directly: no CoverageFailed, nothing to CoverageFault, and the
    // script's calls joined normally.
    lane.begin_joint_commit(true).map_err(|refusal| {
        let reason = match refusal {
            crate::inventory_semantics::JointCommitRefusal::NotInitialized => "not initialized",
            crate::inventory_semantics::JointCommitRefusal::OutstandingRequest => {
                "outstanding request"
            }
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired => {
                "disposition required"
            }
        };
        anyhow::anyhow!("keyops-healthy: begin refused: {reason}")
    })?;
    let audit_started = Instant::now();
    let (outcome_count, covfault_calls, joined_calls) = loop {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        lane.service_joint(
            &mut coordinator,
            crate::inventory_semantics::JointServiceMode::Running,
            &mut budget,
        )
        .map_err(|reason| {
            anyhow::anyhow!(
                "keyops-healthy: audit service refused: {reason} disposition={:?} waiters={:?}",
                lane.joint_disposition_reason(),
                lane.joint_stuck_diagnostic_for_test(),
            )
        })?;
        if let Some(batch) = coordinator.pending_semantic_batch_for_test() {
            let outcomes = batch.outcomes();
            ensure!(
                !outcomes.iter().any(|outcome| matches!(
                    outcome,
                    TickOutcome::Invalidation(loss)
                        if matches!(loss.scope(), InvalidationScope::CoverageFailed)
                )),
                "the healthy audited batch carries no CoverageFailed ({} outcomes)",
                outcomes.len()
            );
            let covfault = outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        TickOutcome::Call(call)
                            if matches!(call.route(), Route::Unknown(UnknownReason::CoverageFault))
                    )
                })
                .count();
            let joined = outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        TickOutcome::Call(call) if matches!(call.route(), Route::Joined(_))
                    )
                })
                .count();
            eprintln!(
                "KEY_OPS_HEALTHY_COVERAGE total={total} covfault={covfault} joined={joined} outcomes={}",
                outcomes.len()
            );
            ensure!(
                covfault == 0,
                "no healthy call routes to CoverageFault ({} outcomes)",
                outcomes.len()
            );
            ensure!(
                u64::try_from(joined).unwrap_or(u64::MAX) >= total,
                "the script's calls route normally: joined {joined} >= total {total}"
            );
            break (outcomes.len(), covfault, joined);
        }
        ensure!(
            audit_started.elapsed() < Duration::from_secs(120),
            "keyops-healthy: no audited batch after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    };
    ensure!(
        lane.joint_disposition_reason().is_none(),
        "the audited machine latches nothing: {:?}",
        lane.joint_disposition_reason()
    );
    eprintln!(
        "KEY_OPS_HEALTHY served=true latched=false outcomes={outcome_count} \
         covfault={covfault_calls} joined={joined_calls}"
    );
    Ok(())
}

/// Marker gate: an ordinary live seal publishes no attach
/// generation (0, cell untouched), while a journal live seal mints
/// one (>= 1). Root BPF lane, serial.
#[test]
#[ignore = "privileged: live seal generation publishes only with the journal pair"]
fn privileged_key_operations_seal_generation_gated_by_flag() -> Result<()> {
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-gen-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-gen-held.dr37.json",
    )?;
    // Flag off: the ordinary seal keeps generation 0 in every build.
    let lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    assert_eq!(
        lane.live_seal_generation_for_test(),
        Some(0),
        "an ordinary live seal publishes nothing"
    );
    drop(lane);
    drop(coordinator);
    // Flag on: only a journal build can seal linked and publish.
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        eprintln!("KEY_OPS_GENERATION ordinary=0 journal=inapplicable");
        return Ok(());
    }
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-gen-soft2.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-gen-held2.dr37.json",
    )?;
    let lane = start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let generation = lane.live_seal_generation_for_test();
    assert!(
        generation.is_some_and(|generation| generation >= 1),
        "a journal live seal publishes its generation: {generation:?}"
    );
    eprintln!(
        "KEY_OPS_GENERATION ordinary=0 journal={}",
        generation.unwrap_or(0)
    );
    Ok(())
}

/// Sizes lane under privilege: on a FULL journal build the lane
/// seals with `key_sizes: true` (the length pair loads on this
/// kernel and the seal publishes); on a build without the length
/// programs the sizes request refuses loudly, explained by the
/// embedded object. On a build without the journal pair the twin
/// asserts the sizes-request refusal plus the two linked refusals it
/// owns (journal preparation names the omitted build; a linked start
/// refuses attachment) and reports the cell inapplicable. Every arm
/// pins its shape live —
/// the one privileged cell that loads the length pair.
#[test]
#[ignore = "privileged: live journal lane seals with key sizes on FULL, refuses without the length pair"]
fn privileged_key_sizes_journal_seals_with_length_pair() -> Result<()> {
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-sizes-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-sizes-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        // The cell's subject is the sizes request: it refuses on an
        // omitted build too, with the same finite reason.
        use anyhow::Context as _;
        let sizes_spec = crate::attach::journal::JournalSpec { key_sizes: true };
        let error = sizes_spec
            .prepare()
            .err()
            .context("the omitted build refuses the sizes request")?;
        ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses sizes with its finite reason: {error:#}"
        );
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_SIZES_JOURNAL",
        );
    }
    match start_joint_lane_with_journal_sizes(
        &mut coordinator,
        vec![manifest_soft, manifest_held],
        true,
    ) {
        Ok(lane) => {
            let generation = lane.live_seal_generation_for_test();
            assert!(
                generation.is_some_and(|generation| generation >= 1),
                "a sizes live seal publishes its generation: {generation:?}"
            );
            eprintln!(
                "KEY_SIZES_JOURNAL sealed generation={}",
                generation.unwrap_or(0)
            );
            Ok(())
        }
        Err(error) => {
            // A sizes refusal is finite only when the embedded
            // object omits the length pair (P0); on FULL a refusal
            // is a broken load and fails the cell.
            let parsed = aya_obj::Object::parse(crate::EBPF_JOURNAL_OBJECT)
                .map_err(|parse| anyhow::anyhow!("the journal object parses: {parse}"))?;
            let missing: Vec<&str> = crate::attach::journal::LENGTH_PROGRAMS
                .iter()
                .copied()
                .filter(|name| !parsed.programs.contains_key(*name))
                .collect();
            ensure!(
                !missing.is_empty(),
                "FULL carries the length pair, so a sizes refusal is a broken load: {error:#}"
            );
            eprintln!(
                "KEY_SIZES_JOURNAL refused, length pair omitted: {}",
                missing.join(",")
            );
            Ok(())
        }
    }
}

/// One JOINT_R16 drive-state line: the lane gates plus the machine's
/// retained phase/demand, before every driven step (and after a
/// refusal, where the retained phase names the exact failing step).
fn joint_drive_line(
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    step: &str,
) {
    let (live, gated, finished, ticks, phase, demand, work, base, staging) =
        lane.joint_drive_state_for_test();
    let work = work.map_or_else(
        || "-".to_string(),
        |(attempted, pending)| format!("{attempted}/{pending}"),
    );
    let staging = staging.map_or_else(|| "-".to_string(), |detail| detail.to_string());
    let stuck = lane.joint_stuck_diagnostic_for_test();
    let stuck = stuck.as_deref().unwrap_or("-");
    let trip = lane.joint_guard_trip_for_test().unwrap_or("-");
    eprintln!(
        "JOINT_R16 {tag} step={step} live={} gated={} finished={} ticks={ticks} \
         phase={phase} demand={demand} work={work} base={base} staging={staging} \
         revision={} feeds={} stuck={stuck} trip={trip}",
        u8::from(live),
        u8::from(gated),
        u8::from(finished),
        coordinator.registry().published_revision(),
        coordinator.registry().joint_feeds(),
    );
}

/// Drive one Running transaction to publication through the real lane
/// APIs (the future on-tick path, called directly): one begin, bounded
/// service/poll slices, exactly one published revision.
fn service_to_published(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    engine_changed: bool,
    tag: &str,
) -> Result<u64> {
    use crate::inventory_semantics::{JointServiceMode, JointWorkBudget};
    joint_drive_line(lane, coordinator, tag, "begin");
    lane.begin_joint_commit(engine_changed).map_err(|refusal| {
        let reason = match refusal {
            crate::inventory_semantics::JointCommitRefusal::NotInitialized => "not initialized",
            crate::inventory_semantics::JointCommitRefusal::OutstandingRequest => {
                "outstanding request"
            }
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired => {
                "disposition required"
            }
        };
        anyhow::anyhow!("{tag}: begin refused: {reason}")
    })?;
    let revision_before = coordinator.registry().published_revision();
    let facts_before = coordinator.registry().facts_revision();
    let started = Instant::now();
    let mut polls = 0u64;
    loop {
        // The drive line prints before the budget starts: the 10 ms
        // service slice covers the service work, never the logging
        // latency (a slow log, e.g. 9p in a guest, would otherwise
        // exhaust the slice and every service would no-op).
        joint_drive_line(lane, coordinator, tag, &format!("service{polls}"));
        let mut budget = JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        lane.service_joint(&mut *coordinator, JointServiceMode::Running, &mut budget)
            .map_err(|reason| {
                joint_drive_line(lane, coordinator, tag, "service-FAILED");
                anyhow::anyhow!(
                    "{tag}: service refused: {reason} waiters={:?}",
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        joint_drive_line(lane, coordinator, tag, &format!("poll{polls}"));
        let mut budget = JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let commit = lane
            .poll_joint_commit(&mut *coordinator, &mut budget)
            .map_err(|reason| {
                joint_drive_line(lane, coordinator, tag, "poll-FAILED");
                anyhow::anyhow!(
                    "{tag}: commit poll refused: {reason} waiters={:?}",
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        polls += 1;
        if let crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(
            receipt,
        ) = commit
        {
            // Per-transaction pin: the demand bound at `base` (sampled
            // when this original prepared, after any earlier demandless
            // publication landed) and published exactly once, at
            // base + 1. The global window count stays out: in System
            // scope an unbound demandless-drain original can publish
            // inside this window without ever binding the demand, and
            // that is not this transaction publishing twice. Services
            // and take-polls strictly alternate here, so no service
            // re-samples the base between this demand's publish and
            // its take. A first-ever publish on a fresh registry is
            // the one exception to the +1 shape: facts start at 1
            // with published at 0, so the single completion lands at
            // 2 (window 0->2). That birth jump is entrenched product
            // behavior (published sequences depend on it), not a
            // double publish: exactly one completion runs.
            let base = lane.joint_drive_state_for_test().7;
            let revision_after = coordinator.registry().published_revision();
            eprintln!(
                "JOINT_R16 {tag} published base={base} receipt={} window={revision_before}->{revision_after}",
                receipt.registry_published,
            );
            ensure!(
                receipt.registry_published == base + 1
                    || (revision_before == 0
                        && facts_before == 1
                        && receipt.registry_published == 2),
                "{tag}: this transaction published exactly once: base {base} -> \
                 receipt {} (window {revision_before}->{revision_after})",
                receipt.registry_published,
            );
            return Ok(polls);
        }
        let scan_bound =
            crate::semantic_capture::TickLimits::default().pending_for + Duration::from_secs(3);
        ensure!(
            started.elapsed() < scan_bound,
            "{tag}: unpublished after {} polls ({} ms, bound {} ms); \
             stuck audit={:?} h3={:?} waiters={:?}",
            polls,
            started.elapsed().as_millis(),
            scan_bound.as_millis(),
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
        ensure!(
            started.elapsed() < Duration::from_secs(120),
            "{tag}: unpublished after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    }
}

/// The fixture's CALLS ledger: per-function entered counts, total entered,
/// total failed. The observer's exact populations are checked against
/// these, never against hardcoded counts.
fn ledger_calls(out: &Path) -> Result<(BTreeMap<String, u64>, u64, u64)> {
    let text = std::fs::read_to_string(out)?;
    let mut per_function = BTreeMap::new();
    let mut total = 0u64;
    let mut bad = 0u64;
    for line in text.lines().filter(|line| line.starts_with("CALLS ")) {
        let mut function = None;
        let mut entered = None;
        let mut failed = None;
        for token in line.split_whitespace() {
            if let Some(name) = token.strip_prefix("fn=") {
                function = Some(name.to_string());
            } else if let Some(count) = token.strip_prefix("n=") {
                entered = Some(count.parse::<u64>()?);
            } else if let Some(count) = token.strip_prefix("bad=") {
                failed = Some(count.parse::<u64>()?);
            }
        }
        let (Some(function), Some(entered), Some(failed)) = (function, entered, failed) else {
            anyhow::bail!("unparsable CALLS line: {line:?}")
        };
        *per_function.entry(function).or_insert(0) += entered;
        total += entered;
        bad += failed;
    }
    Ok((per_function, total, bad))
}

/// The first `t=` stamp on a ledger line with the given prefix.
fn ledger_stamp(out: &Path, prefix: &str) -> Result<u64> {
    let text = std::fs::read_to_string(out)?;
    for line in text.lines().filter(|line| line.starts_with(prefix)) {
        for token in line.split_whitespace() {
            if let Some(stamp) = token.strip_prefix("t=") {
                return Ok(stamp.parse::<u64>()?);
            }
        }
    }
    anyhow::bail!("no {prefix:?} stamp in {}", out.display())
}

/// One semantic edge's observable populations.
struct JointEdgeSnapshot {
    api_returns: Option<u64>,
    reduced: u64,
    joint: bool,
    /// Lossiness at this checkpoint: q3 excuses a shed edge only when it
    /// was already lossy at the q2 checkpoint that proved the equation.
    lossy: bool,
    started: Option<u64>,
    completed: Option<u64>,
    /// S1 mechanism rows as (mechanism, attributed calls, errors), by id.
    mechanisms: Vec<(u64, u64, u64)>,
}

fn joint_edge_snapshot(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
    module_substr: &str,
) -> Result<JointEdgeSnapshot> {
    let caller = caller_of(coordinator, pid)?;
    let module = module_of(coordinator, module_substr)?;
    let record = coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.caller == caller && record.module == module)
        .with_context(|| format!("no semantic edge for pid {pid} on {module_substr:?}"))?;
    let mut mechanisms: Vec<(u64, u64, u64)> = record
        .semantics
        .as_ref()
        .map(|edge| {
            edge.mechanisms()
                .iter()
                .map(|(id, row)| (*id, row.calls, row.errors))
                .collect()
        })
        .unwrap_or_default();
    mechanisms.sort();
    Ok(JointEdgeSnapshot {
        api_returns: record.api_returns,
        reduced: record.feed.reduced(),
        joint: record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
        lossy: record.lossy,
        started: record.semantics.as_ref().map(|edge| edge.started()),
        completed: record.semantics.as_ref().map(|edge| edge.completed()),
        mechanisms,
    })
}

/// Split a CALLS ledger's entered calls into the semantically admitted
/// population (`api_returns`/`reduced`) and the count-only population.
/// Conversion refuses COUNT_ONLY slots, so the observer's exact semantic
/// populations are the semantic side, never the raw ledger total. Unknown
/// names count as count-only: without a descriptor they have no slot and
/// are never observed.
fn ledger_semantic_split(per_function: &BTreeMap<String, u64>) -> (u64, u64) {
    let mut semantic = 0u64;
    let mut count_only = 0u64;
    for (function, entered) in per_function {
        let admitted = crate::kinds::descriptor(function).is_some_and(|descriptor| {
            descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        });
        if admitted {
            semantic = semantic.saturating_add(*entered);
        } else {
            count_only = count_only.saturating_add(*entered);
        }
    }
    (semantic, count_only)
}

/// Count registry gaps with an exact subject/reason/caller triple,
/// summing repeat counts: the registry publishes one gap row per run
/// and bumps repeats, so identical refusals share a row. This is the
/// disclosed side of an expected refusal (count-only slot, no-receipt
/// admission).
fn count_disclosed_gaps(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
    reason: &str,
    caller: Option<crate::discovery::caller_registry::CallerId>,
) -> u64 {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == subject && gap.reason == reason && gap.caller == caller)
        .map(|(_, repeats)| *repeats)
        .fold(0u64, |total, repeats| total.saturating_add(repeats))
}

/// Entries (not repeats) of caller-less gaps with one subject: the
/// unrouted-shed disclosure beside the lane shed counter, and the
/// capacity shed that has no counter.
fn count_callerless_gap_entries(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> usize {
    let gaps = if subject.starts_with("semantic calls unrouted") {
        coordinator.registry().settled_gaps_for_test()
    } else {
        coordinator.registry().gaps()
    };
    gaps.iter()
        .filter(|gap| gap.caller.is_none() && gap.subject == subject)
        .count()
}

/// Trusted Joint-branch selector. `journal_linked` latches from the
/// drain producers on the birth path, so it still reads the test
/// default (true) when zero births flowed (total shed). Joint
/// installs prove a real linked world; a latched false proves the
/// latch ran (births flowed, producers unlinked); linked-true with
/// zero installs is the unattributed default.
enum JointBranch {
    Linked,
    S1,
    Unattributed,
}

fn joint_branch(coordinator: &InventoryCoordinator<OsProcessSource>) -> JointBranch {
    if coordinator.registry().joint_feeds() > 0 {
        JointBranch::Linked
    } else if !coordinator.registry().journal_linked() {
        JointBranch::S1
    } else {
        JointBranch::Unattributed
    }
}

/// Uniform semantic reconciliation (release-path §4.3): every entered
/// fixture call is attributed on its edge (`api`), refused at input
/// as count-only (`slot`), refused before application for an unproven
/// or unbound instance (`inst`, counted per call), or shed in the
/// named caller-less route-loss gap whose total the lane counts
/// (`shed`). Only fixtures call into the providers, so the lane shed
/// total is all fixture calls. Per-owner api/slot never exceed their
/// ledger splits (no over-attribution, no over-refusal); the global
/// entered equation then subsumes strict per-owner exactness when
/// nothing sheds, and accepts exactly the disclosed outcome
/// otherwise. A silent drop breaks the equation. Capacity shed has
/// no counter, so any capacity gap fails; shed without a printed
/// named gap or a pending settle disclosure (or with suppressed
/// disclosure) fails too.
///
/// Owners are (name, sem, count_only, entered, api, slot, inst).
fn assert_semantic_reconciled(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane_shed: u64,
    tag: &str,
    owners: &[(&str, u64, u64, u64, u64, u64, u64)],
) -> Result<()> {
    let mut parts = Vec::new();
    let (mut entered_sum, mut api_sum, mut slot_sum, mut inst_sum) = (0u64, 0u64, 0u64, 0u64);
    for (name, sem, count_only, entered, api, slot, inst) in owners {
        ensure!(
            api <= sem,
            "{tag}: {name} never over-attributes: api {api} <= sem {sem}"
        );
        ensure!(
            slot <= count_only,
            "{tag}: {name} never over-refuses: slot {slot} <= count-only {count_only}"
        );
        parts.push(format!(
            "{name}(entered={entered} sem={sem} api={api} co={count_only} slot={slot} inst={inst})"
        ));
        entered_sum += entered;
        api_sum += api;
        slot_sum += slot;
        inst_sum += inst;
    }
    // Aggregates disclose at settle: mid-run sheds prove
    // disclosed-or-pending (retained rows plus accumulator keys
    // awaiting disclosure), never silent. Pending is read first:
    // when accumulators hold sheds, retained rows are counted raw
    // (the guarded counter would fail closed here by design, since
    // this mid-run helper must not settle).
    let pending = coordinator.registry().unrouted_pending_entries_for_test();
    let retained = if pending == 0 {
        count_callerless_gap_entries(coordinator, "semantic calls unrouted")
    } else {
        coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| gap.caller.is_none() && gap.subject == "semantic calls unrouted")
            .count()
    };
    let unrouted_entries = retained + pending;
    let capacity_entries =
        count_callerless_gap_entries(coordinator, "semantic call outcome capacity");
    let suppressed = coordinator.registry().gaps_suppressed();
    eprintln!(
        "JOINT_R16 {tag}-reconcile {} shed={lane_shed} \
         unrouted_entries={unrouted_entries} capacity_entries={capacity_entries} \
         suppressed={suppressed}",
        parts.join(" ")
    );
    ensure!(
        capacity_entries == 0,
        "{tag}: no capacity shed without a counter: {capacity_entries} entries"
    );
    ensure!(
        lane_shed == 0 || (unrouted_entries > 0 && suppressed == 0),
        "{tag}: shed calls are disclosed in a printed named gap: shed {lane_shed}, \
         entries {unrouted_entries}, suppressed {suppressed}"
    );
    ensure!(
        entered_sum == api_sum + lane_shed + slot_sum + inst_sum,
        "{tag}: every entered call is attributed, slot-refused, instance-refused or disclosed-shed: \
         entered {entered_sum} vs api {api_sum} + shed {lane_shed} + slot {slot_sum} + inst {inst_sum}"
    );
    Ok(())
}

/// Caller-less gap subjects ambient system churn may file under load:
/// the closed-world quiet gates excuse exactly the observed rows (each
/// exemption demands its gap), so member-pinned feed checks, reconcile
/// equations and edge asserts stay strict while a busy host degrades
/// honestly. The join-refused row is scope-aggregated with per-kind
/// counts in its reason, so no fixed reason can name it.
/// The caller-less join-refused aggregate subject: the quiet gates
/// excuse it only through the fused `joint_quiet_gate::assert`,
/// which fails when a controlled member contributed.
const JOIN_REFUSED_SUBJECT: &str = "caller generation join refused";

const CALLERLESS_AMBIENT_GAP_SUBJECTS: &[&str] = &[
    "semantic calls unrouted",
    "semantic scan refused",
    JOIN_REFUSED_SUBJECT,
];

/// A controlled member keyed by process generation (I10): the pid
/// plus the start time read from the live caller record at bind time.
/// A per-incarnation `CallerId` would miss refusals filed against a
/// retired incarnation of the same process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ControlledMember {
    pid: u32,
    start_time: Option<u64>,
}

/// Binds a member from the live caller record for `pid` (I10): the
/// start time must be known or the cell fails its setup. No new
/// /proc reader: the record already carries the admission read.
fn controlled_member(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
) -> Result<ControlledMember> {
    let caller = caller_of(coordinator, pid)?;
    let record = coordinator
        .adapter()
        .record(caller)
        .with_context(|| format!("member pid {pid} has no caller record"))?;
    let start_time = record
        .start_time
        .with_context(|| format!("member pid {pid} start time unknown at bind"))?;
    Ok(ControlledMember {
        pid,
        start_time: Some(start_time),
    })
}

/// A declared member loss (I12): the member, the expected loss kind,
/// and the incarnation set: every `CallerId` whose refusal counts as
/// this member's (one live id, or pre- plus post-exec across a
/// declared exec, since a stale scan can refuse against either).
struct DeclaredLoss {
    member: ControlledMember,
    loss: crate::discovery::sweep_attribution::AttributionLoss,
    incarnations: Vec<crate::discovery::caller_registry::CallerId>,
}

/// I11: a refusal touches member m unless it is proven ambient: a
/// different pid, or both start times known and both different from
/// the member's. Unknown is never ambient.
fn join_refusal_touches_member(
    pose: &crate::discovery::engine::inventory_coordinator::JoinRefusalPose,
    member: &ControlledMember,
) -> bool {
    if pose.pid != member.pid {
        return false;
    }
    !matches!(
        (
            pose.admitted_start_time,
            pose.collected_start_time,
            member.start_time,
        ),
        (Some(admitted), Some(collected), Some(expected))
            if admitted != expected && collected != expected
    )
}

/// Typed member-check failure (I12/I13): read by downcast, never by
/// message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuietGateRefusal {
    MemberJoinRefusal {
        pid: u32,
        loss: crate::discovery::sweep_attribution::AttributionLoss,
    },
    UntypedJoinRefusal,
}

impl std::fmt::Display for QuietGateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuietGateRefusal::MemberJoinRefusal { pid, loss } => write!(
                f,
                "controlled member pid {pid} refused to join ({}): \
                 the aggregate excuses ambient churn only",
                loss.label(),
            ),
            QuietGateRefusal::UntypedJoinRefusal => write!(
                f,
                "join-refused aggregate observed with no typed per-caller evidence"
            ),
        }
    }
}

impl std::error::Error for QuietGateRefusal {}

/// I11-I12 over recorded poses: every pose that touches a member must
/// match a declared loss exactly (same member, same kind, caller in
/// the incarnation set), else `MemberJoinRefusal`. Poses that touch no
/// member are ambient churn and pass.
fn check_join_refusals_against_members(
    poses: &[crate::discovery::engine::inventory_coordinator::JoinRefusalPose],
    members: &[ControlledMember],
    declared: &[DeclaredLoss],
) -> Result<(), QuietGateRefusal> {
    for pose in poses {
        let touched = members
            .iter()
            .find(|member| join_refusal_touches_member(pose, member));
        let Some(member) = touched else {
            continue;
        };
        let excused = declared.iter().any(|entry| {
            entry.member == *member
                && entry.loss == pose.loss
                && entry.incarnations.contains(&pose.caller)
        });
        if !excused {
            return Err(QuietGateRefusal::MemberJoinRefusal {
                pid: pose.pid,
                loss: pose.loss,
            });
        }
    }
    Ok(())
}

/// The fused joint quiet gate (I14): the member check (I11-I13),
/// the caller-less exemption build, and the quiet-twins assert run as
/// one function from one spec value, so the normal gate and its
/// adverse tail cannot rot apart. The join-refused exemption can be
/// built only in `assert`; the tail takes the token the normal gate
/// returned. Member failures are the typed `QuietGateRefusal`, read
/// by downcast, never by message text.
mod joint_quiet_gate {
    use super::{
        CALLERLESS_AMBIENT_GAP_SUBJECTS, ControlledMember, DeclaredLoss, JOIN_REFUSED_SUBJECT,
        QuietExemption, QuietGateRefusal, ShedEdge, StoppedEdge, assert_quiet_twins_except_stopped,
        check_join_refusals_against_members,
    };
    use crate::discovery::caller_registry::{CallerId, OsProcessSource, RegistryGap};
    use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
    use crate::discovery::sweep_attribution::AttributionLoss;
    use anyhow::{Result, bail, ensure};

    /// One gate invocation: the cell tag, the cell's pre-built base
    /// exemptions, the controlled members, the declared losses, and
    /// the stopped/shed edge verdicts. The normal gate and its tails
    /// share one spec value.
    pub(super) struct QuietGateSpec<'a> {
        pub(super) tag: &'static str,
        pub(super) base: Vec<QuietExemption<'a>>,
        pub(super) members: Vec<ControlledMember>,
        pub(super) declared: Vec<DeclaredLoss>,
        pub(super) stopped: Vec<StoppedEdge>,
        pub(super) shed: Vec<ShedEdge>,
    }

    /// Proof the gate passed, handed to the tail so the tail cannot
    /// run before (or without) the normal gate. Carries the
    /// caller-less rows the gate excused, so unit twins keep their
    /// exact row assertions.
    #[derive(Debug)]
    pub(super) struct QuietGatePassed {
        pub(super) exemptions: Vec<(String, String)>,
    }

    /// Runs the member check (I11-I13), builds the caller-less
    /// exemptions onto the spec's base, then runs the quiet twins.
    /// The member failure surfaces as the typed `QuietGateRefusal`
    /// inside the error (read it by downcast); quiet-twins failures
    /// are plain assertion errors.
    pub(super) fn assert(
        coordinator: &InventoryCoordinator<OsProcessSource>,
        spec: &QuietGateSpec<'_>,
    ) -> Result<QuietGatePassed> {
        let observed = checked_callerless_gap_exemptions(
            coordinator,
            CALLERLESS_AMBIENT_GAP_SUBJECTS,
            &spec.members,
            &spec.declared,
        )?;
        let mut exempt: Vec<QuietExemption<'_>> = spec
            .base
            .iter()
            .map(|base| QuietExemption {
                subject: base.subject,
                reason: base.reason,
                caller: base.caller,
                min: base.min,
                max: base.max,
            })
            .collect();
        for (subject, reason) in &observed {
            exempt.push(QuietExemption {
                subject: subject.as_str(),
                reason: reason.as_str(),
                caller: None,
                min: 1,
                max: None,
            });
        }
        assert_quiet_twins_except_stopped(
            coordinator,
            spec.tag,
            &exempt,
            &spec.stopped,
            &spec.shed,
        )?;
        Ok(QuietGatePassed {
            exemptions: observed,
        })
    }

    /// The adverse tail (J8): plants the aggregate row plus one typed
    /// refusal, then runs the SAME spec through `assert` and requires
    /// `MemberJoinRefusal` for the planted pid. A pass, an untyped
    /// refusal, or a quiet-twins error all fail: the tail proves the
    /// live wiring fails on member input, not just the helper in
    /// isolation.
    pub(super) fn adverse_tail(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        spec: &QuietGateSpec<'_>,
        _passed: QuietGatePassed,
        plant: CallerId,
        loss: AttributionLoss,
    ) -> Result<()> {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "adverse tail plant: a member contribution must fail the gate".into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(plant, loss);
        coordinator.registry_mut().publish();
        let planted_pid = coordinator
            .join_refusals_for_test()
            .last()
            .expect("the tail plant recorded its pose")
            .pid;
        let error = match assert(coordinator, spec) {
            Ok(_) => bail!("the gate passed a planted member refusal"),
            Err(error) => error,
        };
        let expected = QuietGateRefusal::MemberJoinRefusal {
            pid: planted_pid,
            loss,
        };
        ensure!(
            error.downcast_ref::<QuietGateRefusal>() == Some(&expected),
            "the gate must fail with {expected:?}, got {error:#}"
        );
        Ok(())
    }

    /// The declared tail (J8, q3): plants the scenario's declared
    /// loss on every declared incarnation and requires the member
    /// check to pass. Member check only (not the quiet twins): the
    /// tail proves the declared set excuses, under stop disclosures
    /// the spec's pre-stop base no longer covers.
    pub(super) fn declared_tail(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        spec: &QuietGateSpec<'_>,
        _passed: &QuietGatePassed,
    ) -> Result<()> {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "declared tail plant: the declared losses pass the gate".into(),
            budget: None,
            units: None,
        });
        for entry in &spec.declared {
            for incarnation in &entry.incarnations {
                coordinator.record_join_refusal_for_test(*incarnation, entry.loss);
            }
        }
        coordinator.registry_mut().publish();
        checked_callerless_gap_exemptions(
            coordinator,
            CALLERLESS_AMBIENT_GAP_SUBJECTS,
            &spec.members,
            &spec.declared,
        )
        .map_err(|refusal| anyhow::anyhow!("the declared losses must pass: {refusal}"))?;
        Ok(())
    }

    /// Observed caller-less gaps with varying reasons (the unrouted shed
    /// embeds per-event counts and scan refusals embed refusal kinds, so
    /// no fixed reason can name them): each observed (subject, reason)
    /// triple for the quiet check to excuse. The reconciliation equation
    /// (not the quiet check) validates the shed counts.
    ///
    /// F1: the join-refused aggregate is excused only when its typed
    /// per-caller refusals touch no controlled member generation. A
    /// member refusal hiding in the aggregate fails the gate, as does a
    /// join-refused row with no typed evidence at all (fail-closed).
    /// Declared member losses (the cell's expected-loss list) are excused
    /// by exact match (same member, same kind, caller in the incarnation
    /// set); any other member refusal fails.
    fn checked_callerless_gap_exemptions(
        coordinator: &InventoryCoordinator<OsProcessSource>,
        subjects: &[&str],
        members: &[ControlledMember],
        declared: &[DeclaredLoss],
    ) -> Result<Vec<(String, String)>, QuietGateRefusal> {
        let mut out = Vec::new();
        let mut join_refused_observed = false;
        for gap in coordinator.registry().settled_gaps_for_test() {
            if gap.caller.is_some() || !subjects.contains(&gap.subject.as_str()) {
                continue;
            }
            if gap.subject == JOIN_REFUSED_SUBJECT {
                join_refused_observed = true;
            }
            let key = (gap.subject.clone(), gap.reason.clone());
            if !out.contains(&key) {
                out.push(key);
            }
        }
        if join_refused_observed {
            let refusals = coordinator.join_refusals_for_test();
            if refusals.is_empty() {
                return Err(QuietGateRefusal::UntypedJoinRefusal);
            }
            check_join_refusals_against_members(refusals, members, declared)?;
        }
        Ok(out)
    }
}

/// Sorted fingerprint of every semantic edge's observable populations.
/// The idle loop proves ambient lifecycle publishes move none of them.
fn joint_edges_fingerprint(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    let mut rows: Vec<String> = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| {
            format!(
                "{:?}/{:?} api={:?} red={} joint={} st={:?} co={:?} lossy={} reasons={:?}",
                record.caller,
                record.module,
                record.api_returns,
                record.feed.reduced(),
                record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
                record.semantics.as_ref().map(|edge| edge.started()),
                record.semantics.as_ref().map(|edge| edge.completed()),
                record.lossy,
                record.reasons,
            )
        })
        .collect();
    rows.sort();
    rows
}

/// Sorted fingerprint of every published gap row with its repeat count.
fn joint_gaps_fingerprint(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    let registry = coordinator.registry();
    let mut rows: Vec<String> = registry
        .settled_gaps_for_test()
        .iter()
        .zip(registry.gap_repeats().iter())
        .map(|(gap, repeats)| format!("{gap:?} x{repeats}"))
        .collect();
    rows.sort();
    rows.push(format!("suppressed={}", registry.gaps_suppressed()));
    rows
}

/// The single disclosed reason for a caller-less scope-gap subject:
/// exactly one published row must carry the subject, else the
/// disclosure is missing or ambiguous and no exemption can pin it.
fn disclosed_scope_reason(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> Result<String> {
    let mut reasons = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == subject)
        .map(|gap| gap.reason.clone())
        .collect::<Vec<_>>();
    reasons.sort();
    reasons.dedup();
    ensure!(
        reasons.len() == 1,
        "{subject}: expected one disclosed reason, found {reasons:?}"
    );
    Ok(reasons.pop().expect("one reason checked"))
}

/// One disclosed gap population exempted from the quiet check: an exact
/// subject/reason/caller triple with a minimum and an optional maximum.
/// The exemption asserts the population first (never vacuous), then the
/// quiet check skips exactly those gaps.
struct QuietExemption<'a> {
    subject: &'a str,
    reason: &'a str,
    caller: Option<crate::discovery::caller_registry::CallerId>,
    min: u64,
    max: Option<u64>,
}

/// One edge whose semantic lane the cell stopped on purpose before the
/// quiet check (promotion: A's lane winds down and retires before qb).
/// The lane's terminal `Stopped` invalidation marks the edge lossy with
/// exactly the stop's boundary and cause, `{SemanticLoss, CaptureStopped}`
/// (the product contract pinned by
/// `native_semantic_finalize_invalidation_covers_domain_reasons`): the
/// caller lives on unobserved, so its count is a lower bound from the stop
/// on. That is a disclosure, not a lost call. The edge is excused from the
/// loss twins only while it carries exactly that disclosure (plus
/// `NoCalls` when no call was attributed before the stop) and the
/// attributed count the cell proved before the stop, with nothing
/// historical-only and no saturation; any other reason, a changed count, a
/// missing stop disclosure or a missing edge still fails.
struct StoppedEdge {
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    /// The edge's attributed returns read before the stop.
    api_returns: Option<u64>,
}

/// The stopped-edge verdict over one edge's published state (pure, so the
/// unprivileged twins pin it).
fn check_stopped_edge(
    stopped: &StoppedEdge,
    lossy: bool,
    reasons: &BTreeSet<crate::discovery::caller_registry::instance_input::InstanceReason>,
    api_returns: Option<u64>,
    historical_only: u64,
    saturated: bool,
) -> Result<()> {
    use crate::discovery::caller_registry::instance_input::InstanceReason;
    let mut stop = BTreeSet::from([InstanceReason::SemanticLoss, InstanceReason::CaptureStopped]);
    if stopped.api_returns.is_none() {
        stop.insert(InstanceReason::NoCalls);
    }
    ensure!(
        lossy && *reasons == stop,
        "stopped edge {:?}/{:?} must carry exactly the stop disclosure {stop:?}: \
         lossy={lossy} reasons={reasons:?}",
        stopped.caller,
        stopped.module
    );
    ensure!(
        api_returns == stopped.api_returns && historical_only == 0 && !saturated,
        "stopped edge {:?}/{:?} keeps its pre-stop count {:?}: api={api_returns:?} \
         historical_only={historical_only} saturated={saturated}",
        stopped.caller,
        stopped.module,
        stopped.api_returns
    );
    Ok(())
}

/// One edge whose calls shed through a disclosed fault-era shed the cell
/// already proved exact (the q2 equation balanced over counted shed): the
/// edge is lossy with exactly the shed disclosure, `{SemanticLoss}` (plus
/// `NoCalls` when no call attributed). That is a disclosure, not a lost
/// call: every entered call sits in a counter. The edge is excused from
/// the loss twins only while it carries exactly that disclosure and the
/// attributed count the cell proved at the checkpoint; any other reason,
/// a changed count, or a missing edge still fails.
struct ShedEdge {
    caller: crate::discovery::caller_registry::CallerId,
    module: crate::discovery::caller_registry::ModuleId,
    /// The edge's attributed returns read at the checkpoint that proved
    /// the equation. Shed never attributes, so the count is pinned.
    api_returns: Option<u64>,
}

/// The shed-edge verdict over one edge's published state (pure, so the
/// unprivileged twins pin it).
fn check_shed_edge(
    shed: &ShedEdge,
    lossy: bool,
    reasons: &BTreeSet<crate::discovery::caller_registry::instance_input::InstanceReason>,
    api_returns: Option<u64>,
    historical_only: u64,
    saturated: bool,
) -> Result<()> {
    use crate::discovery::caller_registry::instance_input::InstanceReason;
    let mut disclosed = BTreeSet::from([InstanceReason::SemanticLoss]);
    if shed.api_returns.is_none() {
        disclosed.insert(InstanceReason::NoCalls);
    }
    ensure!(
        lossy && *reasons == disclosed,
        "shed edge {:?}/{:?} must carry exactly the shed disclosure {disclosed:?}: \
         lossy={lossy} reasons={reasons:?}",
        shed.caller,
        shed.module
    );
    ensure!(
        api_returns == shed.api_returns && historical_only == 0 && !saturated,
        "shed edge {:?}/{:?} keeps its checkpoint count {:?}: api={api_returns:?} \
         historical_only={historical_only} saturated={saturated}",
        shed.caller,
        shed.module,
        shed.api_returns
    );
    Ok(())
}

/// The quiet-path loss twins with disclosed exemptions. Anything else
/// loss-ish still fails.
fn assert_quiet_twins_except(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    exempt: &[QuietExemption<'_>],
) -> Result<()> {
    assert_quiet_twins_except_stopped(coordinator, tag, exempt, &[], &[])
}

/// [`assert_quiet_twins_except`] plus edges whose lane the cell stopped on
/// purpose ([`StoppedEdge`]) and edges whose calls shed through a
/// disclosed fault-era shed the cell proved exact ([`ShedEdge`]): each
/// must exist and pass its strict verdict instead of the loss twins;
/// every other edge keeps the loss twins unchanged.
fn assert_quiet_twins_except_stopped(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    exempt: &[QuietExemption<'_>],
    stopped: &[StoppedEdge],
    shed: &[ShedEdge],
) -> Result<()> {
    for exemption in exempt {
        let count = count_disclosed_gaps(
            coordinator,
            exemption.subject,
            exemption.reason,
            exemption.caller,
        );
        let within_max = exemption.max.is_none_or(|max| count <= max);
        ensure!(
            count >= exemption.min && within_max,
            "{tag}: disclosed {:?}/{:?} gaps for {:?}: {count} (expected >={} {})",
            exemption.subject,
            exemption.reason,
            exemption.caller,
            exemption.min,
            exemption
                .max
                .map_or("".to_string(), |max| format!("and <={max}")),
        );
    }
    for (index, gap) in coordinator.registry().gaps().iter().enumerate() {
        let excused = exempt.iter().any(|exemption| {
            gap.subject == exemption.subject
                && gap.reason == exemption.reason
                && gap.caller == exemption.caller
        });
        if excused {
            continue;
        }
        let subject = gap.subject.to_lowercase();
        let reason = gap.reason.to_lowercase();
        // Gap labels judge loss; a bare file-path subject (an absolute
        // path, such as a hint gap's `.so` under TMPDIR) is not a
        // label, so a temp dir containing "loss" must not fail a
        // quiet cell. Labels with an embedded path still count, and
        // the reason check applies to every gap.
        let subject_is_path = gap.subject.starts_with('/');
        let subject_quiet = subject_is_path
            || (!subject.contains("loss")
                && !subject.contains("lost")
                && !subject.contains("refused")
                && !subject.contains("shed")
                && !subject.contains("unsettled"));
        ensure!(
            subject_quiet && !reason.contains("loss"),
            "{tag}: unexpected gap {}: {} (caller={:?} pid={:?} module={:?} repeats={:?})",
            gap.subject,
            gap.reason,
            gap.caller,
            gap.pid,
            gap.module,
            coordinator.registry().gap_repeats().get(index),
        );
    }
    for edge in stopped {
        ensure!(
            coordinator
                .registry()
                .instance_semantic_edges()
                .any(|record| record.caller == edge.caller && record.module == edge.module),
            "{tag}: the stopped edge {:?}/{:?} is missing",
            edge.caller,
            edge.module
        );
    }
    for edge in shed {
        ensure!(
            coordinator
                .registry()
                .instance_semantic_edges()
                .any(|record| record.caller == edge.caller && record.module == edge.module),
            "{tag}: the shed edge {:?}/{:?} is missing",
            edge.caller,
            edge.module
        );
    }
    for record in coordinator.registry().instance_semantic_edges() {
        if let Some(edge) = stopped
            .iter()
            .find(|edge| edge.caller == record.caller && edge.module == record.module)
        {
            check_stopped_edge(
                edge,
                record.lossy,
                &record.reasons,
                record.api_returns,
                record.historical_only_returns,
                record.saturated,
            )
            .with_context(|| format!("{tag}: stopped edge"))?;
            continue;
        }
        if let Some(edge) = shed
            .iter()
            .find(|edge| edge.caller == record.caller && edge.module == record.module)
        {
            check_shed_edge(
                edge,
                record.lossy,
                &record.reasons,
                record.api_returns,
                record.historical_only_returns,
                record.saturated,
            )
            .with_context(|| format!("{tag}: shed edge"))?;
            continue;
        }
        ensure!(
            !record.lossy,
            "{tag}: edge {:?}/{:?} is lossy: reasons={:?} api={:?} historical_only={} saturated={}",
            record.caller,
            record.module,
            record.reasons,
            record.api_returns,
            record.historical_only_returns,
            record.saturated
        );
        for reason in &record.reasons {
            let text = format!("{reason:?}");
            ensure!(
                ![
                    "SemanticLoss",
                    "OutOfOrderReturn",
                    "AuthorityExhausted",
                    "InstanceCapacity",
                    "SemanticStateCapacity",
                    "NegativeStateCapacity",
                    "SemanticResourceCapacity",
                    "BeforeSemanticBoundary",
                    "CountOnly",
                    "Unauthorized",
                    "AmbiguousDescriptor",
                    "CallerUnbound",
                    "InstanceUnproven",
                    "ProviderInstanceUnproven",
                ]
                .contains(&text.as_str()),
                "{tag}: edge {:?}/{:?} carries {text}",
                record.caller,
                record.module
            );
        }
    }
    let (takes, pending) = coordinator.reference_h3_audit_state();
    ensure!(!pending, "{tag}: H3 pending after publication");
    eprintln!("JOINT_R16 {tag} h3_takes={takes}");
    Ok(())
}

/// Failure-path diagnosis for an exactness mismatch: the caller's full
/// edge record (or its absence), the binding/mapping state, every
/// registry gap, the per-function ledger with each function's
/// semantic/count-only verdict, and the lane counters. The cell prints
/// these lines before bailing so the root log shows where missing
/// calls went.
fn exactness_diagnosis(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
    module_substr: &str,
    per_function: &BTreeMap<String, u64>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let caller = coordinator.adapter().live_id(pid);
    lines.push(format!(
        "pid={pid} caller={caller:?} module~{module_substr:?}"
    ));
    match caller {
        Some(id) => {
            lines.push(format!(
                "bound={} mapped={}",
                coordinator.semantic_bindings().get(id).is_some(),
                u8::from(has_mapped_edge(coordinator, pid)),
            ));
            let mut found = false;
            for record in coordinator.registry().instance_semantic_edges() {
                if record.caller != id {
                    continue;
                }
                let path = coordinator
                    .registry()
                    .module(record.module)
                    .map(|module| module.paths.iter().next().cloned().unwrap_or_default())
                    .unwrap_or_default();
                if !path.contains(module_substr) {
                    continue;
                }
                found = true;
                let reasons: Vec<&str> =
                    record.reasons.iter().map(|reason| reason.label()).collect();
                lines.push(format!(
                    "edge api_returns={:?} historical_only={} saturated={} lossy={} \
                     reasons={reasons:?} started={:?} completed={:?} orphans={:?} \
                     joint={} reduced={}",
                    record.api_returns,
                    record.historical_only_returns,
                    record.saturated,
                    record.lossy,
                    record.semantics.as_ref().map(|edge| edge.started()),
                    record.semantics.as_ref().map(|edge| edge.completed()),
                    record.semantics.as_ref().map(|edge| edge.orphans()),
                    record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
                    record.feed.reduced(),
                ));
            }
            if !found {
                lines.push("no semantic edge for this caller/module".to_string());
            }
        }
        None => lines.push("caller never admitted".to_string()),
    }
    let registry = coordinator.registry();
    for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats().iter()) {
        lines.push(format!(
            "gap subject={:?} reason={:?} caller={:?} module={:?} repeats={repeats}",
            gap.subject, gap.reason, gap.caller, gap.module
        ));
    }
    let mut ledger: Vec<(&String, &u64)> = per_function.iter().collect();
    ledger.sort();
    for (function, entered) in ledger {
        let verdict = match crate::kinds::descriptor(function) {
            Some(descriptor) if descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY => {
                "semantic"
            }
            Some(_) => "count-only",
            None => "unknown",
        };
        lines.push(format!("ledger fn={function} entered={entered} {verdict}"));
    }
    let (takes, pending) = coordinator.reference_h3_audit_state();
    lines.push(format!(
        "h3 takes={takes} pending={pending} feeds={} receipts={}",
        coordinator.registry().joint_feeds(),
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .len(),
    ));
    lines
}

/// A ClassicDriver seating the Joint lane, for the production finish
/// path (mirrors the live joint-finish cell's driver over System scope).
fn joint_finish_driver<'a>(
    coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
) -> ClassicDriver<'a> {
    ClassicDriver {
        coordinator,
        inventory_scope: Some(InventoryScope::System),
        scope: InspectScope::System.into(),
        seal_scope: Scope::System,
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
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

/// Stop the seated Joint lane through the production finish driver and
/// hand its session over with joined same-owner cleanup: begin to
/// Published, H0 stop, wound-down, take, and a genuine mint from the
/// production completion minter. Every loop is bounded (finite stop).
fn finish_stop_take_mint(
    driver: &mut ClassicDriver<'_>,
    tag: &str,
) -> Result<crate::inventory_promotion::lifecycle::SessionNativeCompletion> {
    use crate::inventory_promotion::lifecycle::NativeCompletionSource as _;
    joint_drive_line(
        driver.semantic.as_ref().expect("lane"),
        &*driver.coordinator,
        tag,
        "finish-begin",
    );
    driver.begin_final_joint_finish();
    ensure!(
        driver.joint_finish == JointFinishDriver::Polling,
        "{tag}: the live begin returns Ok and polls, got {:?}",
        driver.joint_finish
    );
    ensure!(
        !driver
            .semantic
            .as_ref()
            .expect("lane")
            .joint_finish_disposition_required(),
        "{tag}: the Ok begin latches nothing"
    );
    let mut polls = 0u64;
    loop {
        let outcome = {
            let (coordinator, semantic, finish, first_error) = (
                &mut *driver.coordinator,
                &mut driver.semantic,
                &mut driver.joint_finish,
                &mut driver.joint_first_error,
            );
            ClassicDriver::step_begun_joint_finish(semantic, finish, coordinator, first_error)
        };
        polls += 1;
        if driver.joint_finish == JointFinishDriver::Published {
            break;
        }
        ensure!(
            !matches!(outcome, JointStepOutcome::Abandoned),
            "{tag}: the live poll never abandons"
        );
        ensure!(
            polls < 200,
            "{tag}: the live poll reaches Published within 200 polls"
        );
    }
    eprintln!("JOINT_R16 {tag} published_after={polls}");
    let domain = driver.semantic.as_ref().expect("lane").domain();
    {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        if let Some(finish) = lane.finish_semantic_stop() {
            coordinator.stage_semantic_batch(finish);
            lane.note_semantic_staged();
            commit_semantic_finish(coordinator, lane)?;
            lane.note_semantic_published();
        }
        ensure!(lane.is_finished(), "{tag}: H0 stops");
    }
    let mut wound_polls = 0u64;
    loop {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        match lane.poll_wound_down(coordinator, &mut std::io::sink()) {
            Ok(true) => break,
            Ok(false) => {}
            Err(refusal) => anyhow::bail!("{tag}: the live wound-down never refuses: {refusal}"),
        }
        wound_polls += 1;
        ensure!(
            wound_polls < 600,
            "{tag}: the live detach joins within 600 polls"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let session = driver
        .semantic
        .as_mut()
        .expect("lane")
        .take_joined_session()
        .map_err(|refusal| {
            anyhow::anyhow!("{tag}: the wound-down lane hands its session: {refusal}")
        })?
        .with_context(|| format!("{tag}: the live take hands the session"))?;
    eprintln!("JOINT_R16 {tag} wound_down_after={wound_polls} take=some");
    let mut minter = crate::attach::NativeCompletionMinter::new();
    minter.note_wound_down(domain, session);
    let started = Instant::now();
    loop {
        if let Some(completion) = minter.poll_completion(domain) {
            ensure!(
                completion.domain() == domain,
                "{tag}: the genuine mint names the wound-down domain"
            );
            ensure!(
                minter.take_first_failure().is_none(),
                "{tag}: the genuine mint never fails"
            );
            eprintln!(
                "JOINT_R16 {tag} minted after {} ms",
                started.elapsed().as_millis()
            );
            return Ok(completion);
        }
        ensure!(
            started.elapsed() < Duration::from_secs(30),
            "{tag}: the genuine mint completes within 30 s"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The fixture's held-sign mechanism: mode `a` (A/H/S) signs with
/// CKM_SHA256_HMAC (tests/fixtures/object-journal/live-joint.c defines
/// `CKM_SHA256_HMAC` and mode `a` sets it on its sign mechanism).
const A_SIGN_MECHANISM: u64 = 0x251;

/// The od33-1 lane disclosure, counted by its frozen reason code: the
/// subject text may evolve, the reason is the contract. Caller-less by
/// construction (once per lane).
fn count_joint_journal_unavailable(coordinator: &InventoryCoordinator<OsProcessSource>) -> u64 {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.caller.is_none() && gap.reason == "joint_journal_unavailable")
        .map(|(_, repeats)| *repeats)
        .fold(0u64, |total, repeats| total.saturating_add(repeats))
}

/// Named route-loss gaps covering `caller`: its non-conversion gaps
/// plus every caller-less semantic/Joint/instance gap. Conversion
/// refusals ("semantic input refused") cover count-only calls only and
/// never explain a missing semantic edge, so they do not count; the
/// `joint_journal_unavailable` lane disclosure is caller-less but
/// carries a `key operations ...` subject outside this set, so it never
/// masks a silent drop either. Aggregates disclose at settle, so
/// unrouted accumulator keys awaiting disclosure count beside
/// retained rows: either proves the loss is named, never silent.
fn count_named_route_gaps(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    caller: crate::discovery::caller_registry::CallerId,
) -> u64 {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| {
            (gap.caller == Some(caller) && gap.subject != "semantic input refused")
                || (gap.caller.is_none()
                    && (gap.subject.starts_with("semantic")
                        || gap.subject.starts_with("Joint")
                        || gap.subject.starts_with("instance")))
        })
        .map(|(_, repeats)| *repeats)
        .fold(
            registry.unrouted_pending_entries_for_test() as u64,
            |total, repeats| total.saturating_add(repeats),
        )
}

/// The v0.5.0 S1 pins shared by the three converted cells (R-51): no
/// Joint feed anywhere, exactly one `joint_journal_unavailable` lane
/// disclosure, and `object_observations` unavailable with the frozen
/// `journal_unavailable` reason.
fn assert_s1_joint_absence(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Result<()> {
    ensure!(
        coordinator.registry().joint_feeds() == 0,
        "{tag}: no Joint feed without a journal producer: {}",
        coordinator.registry().joint_feeds()
    );
    ensure!(
        count_joint_journal_unavailable(coordinator) == 1,
        "{tag}: exactly one joint_journal_unavailable disclosure: {}",
        count_joint_journal_unavailable(coordinator)
    );
    ensure!(
        observations.status == crate::key_operation_projection::ObsStatus::Unavailable
            && observations.reason == "journal_unavailable",
        "{tag}: object observations are unavailable without a journal producer: {:?} ({})",
        observations.status,
        observations.reason
    );
    eprintln!(
        "JOINT_R16 {tag}-s1 feeds=0 disclosure=1 status={:?} reason={}",
        observations.status, observations.reason
    );
    Ok(())
}

/// Per-owner S1 feed state after a publish, plus the silent-drop rule.
/// For each owner: its caller id and binding; each of its semantic
/// edges (module, API returns, feed mode, receipt selection, staged and
/// reduced counts); its non-path gaps; then the caller-less semantic,
/// Joint and instance gaps. Ids, counts and reason codes only, no paths.
///
/// `completed` marks owners whose ledger is DONE: a completed owner that
/// is bound but shows no semantic edge and no named route-loss gap fails
/// loudly (silent drop = release blocker). A named route-loss gap passes
/// and is printed above. Held owners (`completed == false`) print only:
/// their returns may legitimately route in a later quantum.
fn s1_feed_check(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    owners: &[(&str, u32, bool)],
) -> Result<()> {
    let registry = coordinator.registry();
    for (name, pid, _) in owners {
        let caller = coordinator.adapter().live_id(*pid);
        let bound = caller.is_some_and(|id| coordinator.semantic_bindings().get(id).is_some());
        eprintln!("JOINT_R16 {tag}-feed {name} pid={pid} caller={caller:?} bound={bound}");
        let Some(id) = caller else {
            continue;
        };
        for record in registry
            .instance_semantic_edges()
            .filter(|record| record.caller == id)
        {
            eprintln!(
                "JOINT_R16 {tag}-feed {name} edge module={:?} api={:?} mode={:?} selected={} staged={} reduced={}",
                record.module,
                record.api_returns,
                record.feed.mode(),
                record.feed.selected_receipt().is_some(),
                record.feed.staged_len(),
                record.feed.reduced(),
            );
        }
        for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats().iter()) {
            if gap.caller == Some(id) && !gap.subject.contains('/') {
                eprintln!(
                    "JOINT_R16 {tag}-feed {name} gap subject={:?} reason={:?} repeats={repeats}",
                    gap.subject, gap.reason
                );
            }
        }
    }
    for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats().iter()) {
        if gap.caller.is_none()
            && (gap.subject.starts_with("semantic")
                || gap.subject.starts_with("Joint")
                || gap.subject.starts_with("instance"))
        {
            eprintln!(
                "JOINT_R16 {tag}-feed gap subject={:?} reason={:?} repeats={repeats}",
                gap.subject, gap.reason
            );
        }
    }
    eprintln!(
        "JOINT_R16 {tag}-feed suppressed={}",
        registry.gaps_suppressed()
    );
    for (name, pid, completed) in owners {
        if !completed {
            continue;
        }
        let caller = coordinator.adapter().live_id(*pid);
        let bound = caller.is_some_and(|id| coordinator.semantic_bindings().get(id).is_some());
        let Some(id) = caller else {
            continue;
        };
        if !bound {
            continue;
        }
        let edges = registry
            .instance_semantic_edges()
            .filter(|record| record.caller == id)
            .count();
        if edges == 0 && count_named_route_gaps(coordinator, id) == 0 {
            anyhow::bail!(
                "{tag}: SILENT ROUTE LOSS for {name} (pid {pid} caller {id:?}): bound with \
                 completed calls but no semantic edge and no named gap (release blocker)"
            );
        }
    }
    Ok(())
}

/// Per-owner mapping state after a native drive: process liveness, the
/// live caller id, every adapter record for the pid (id, incarnation,
/// lifecycle, retired), and every registry edge of those callers
/// (module, mapping state). Ids, counts and states only, no paths.
fn mapping_diagnosis(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    owners: &[(&str, u32)],
) {
    for (name, pid) in owners {
        let alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
        let live = coordinator.adapter().live_id(*pid);
        eprintln!(
            "JOINT_R16 {tag}-map {name} pid={pid} alive={} live={live:?}",
            u8::from(alive)
        );
        for record in coordinator
            .adapter()
            .records()
            .filter(|record| record.pid == *pid)
        {
            eprintln!(
                "JOINT_R16 {tag}-map {name} record id={:?} incarnation={} lifecycle={:?} retired={}",
                record.id, record.incarnation, record.lifecycle, record.retired,
            );
            for edge in coordinator.registry().edges_of(record.id) {
                eprintln!(
                    "JOINT_R16 {tag}-map {name} edge module={:?} mapping={:?}",
                    edge.module, edge.mapping,
                );
            }
        }
    }
}

/// Read-only checkpoints locate the first observed phase of a retained
/// leader-link gap. The current caller for its numeric PID may differ
/// from the gap's historical caller; neither is inferred from A/B.
fn first_birth_leader_gap_diagnosis(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
) {
    let registry = coordinator.registry();
    let mut count = 0;
    for (index, gap) in registry.gaps().iter().enumerate() {
        if gap.subject != "leader task link loss" {
            continue;
        }
        count += 1;
        let current = gap.pid.and_then(|pid| coordinator.adapter().live_id(pid));
        eprintln!(
            "JOINT_R16 {tag}-leader-gap caller={:?} pid={:?} module={:?} repeats={:?} current={current:?} reason={:?}",
            gap.caller,
            gap.pid,
            gap.module,
            registry.gap_repeats().get(index),
            gap.reason,
        );
    }
    eprintln!(
        "JOINT_R16 {tag}-leader-gaps revision={} rows={count}",
        registry.published_revision(),
    );
}

/// One JOINT_R16 coverage-state line: capture/router image_failed
/// flags, discovery completeness, faulted keys, the faulted-overflow
/// latch and router counters. The stuck dump and the healthy q1
/// baseline share it, so a refusal names the mechanism it proved.
fn joint_coverage_line(lane: &crate::inventory_semantics::AttestedSemanticLane, tag: &str) {
    let Some((capture_failed, discovery_complete, (router_failed, faulted, overflowed), counters)) =
        lane.router_coverage_for_test()
    else {
        eprintln!("JOINT_R16 {tag}-cover none");
        return;
    };
    eprintln!(
        "JOINT_R16 {tag}-cover capture_failed={capture_failed} \
         discovery_complete={discovery_complete} router_failed={router_failed} \
         faulted={faulted} overflowed={overflowed} joined={} observations={} \
         coverage_faults={} eras={} miss_eras={} observed_evict={} faulted_evict={} \
         retired_evict={} absence_overflows={}",
        counters.joined,
        counters.observations,
        counters.coverage_faults,
        counters.eras,
        counters.miss_eras,
        counters.observed_evictions,
        counters.faulted_evictions,
        counters.retired_evictions,
        counters.absence_overflows,
    );
    match lane.instance_fault_cells_for_test() {
        Some((fault, sticky)) => {
            eprintln!("JOINT_R16 {tag}-cover fault_cell={fault} sticky_cell={sticky}");
        }
        None => eprintln!("JOINT_R16 {tag}-cover cells=unreadable"),
    }
    match lane.instance_hook_misses_for_test() {
        Some(misses) => {
            let total: u64 = misses.iter().map(|(_, misses)| misses).sum();
            let detail = misses
                .iter()
                .map(|(name, misses)| format!("{name}={misses}"))
                .collect::<Vec<_>>()
                .join(" ");
            eprintln!("JOINT_R16 {tag}-cover hook_misses={total} [{detail}]");
        }
        None => eprintln!("JOINT_R16 {tag}-cover hook_misses=unreadable"),
    }
}

/// The q1 shed verdict: a host cross-talk coverage failure shed the
/// pre-release calls and no edge can ever mint, so the cell FAILS
/// with a named environmental refusal (the runner records FAIL),
/// never passes or skips. Every input must hold: the calls account
/// (balanced, with visible shed), an edge is still missing, the
/// lane latched image_failed (no future observation, receipt,
/// binding or edge is possible), and the shed discloses its
/// coverage-fault reason. Anything weaker waits for the drain (or
/// the backstop deadline), so a late bind or an unproven stuck
/// shape never mislabels. Pinned below.
fn r16_q1_shed_verdict(
    balanced: bool,
    edges_missing: bool,
    shed: u64,
    capture_failed: bool,
    coverage_fault_disclosed: bool,
    detail: &str,
) -> Result<()> {
    if balanced && edges_missing && shed > 0 && capture_failed && coverage_fault_disclosed {
        bail!(
            "r16-q1: environmental refusal (host cross-talk coverage failure voids the \
             first-birth q1 baseline): {detail}"
        );
    }
    Ok(())
}

// Branch-forcing pins: the full stuck shape refuses (Err carries the
// named refusal and the evidence detail), while each single missing
// input proceeds (Ok). Reverting the verdict tail to `Ok(())` turns
// the refusal pin red; dropping any input check turns its pin red.
#[test]
fn r16_q1_shed_verdict_refuses_the_proven_stuck_shape() {
    let err = r16_q1_shed_verdict(true, true, 17, true, true, "entered 17 vs api 0 + shed 17")
        .expect_err("the proven stuck shape must refuse, never pass-or-skip");
    let message = format!("{err:#}");
    assert!(
        message.contains("environmental refusal"),
        "the refusal names itself: {message}"
    );
    assert!(
        message.contains("entered 17 vs api 0 + shed 17"),
        "the refusal carries the evidence detail: {message}"
    );
}

#[test]
fn r16_q1_shed_verdict_waits_unless_every_input_holds() {
    // Each single missing input proceeds: unbalanced spillover,
    // satisfied edges, no visible shed, a healthy lane (late bind),
    // and an undisclosed shed (unproven shape) all wait.
    assert!(r16_q1_shed_verdict(false, true, 17, true, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, false, 17, true, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, true, 0, true, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, true, 17, false, true, "d").is_ok());
    assert!(r16_q1_shed_verdict(true, true, 17, true, false, "d").is_ok());
}

/// The stuck-q1 dump shared by the early refusal and the backstop
/// deadline: bound/feed/gap state, the full gap fingerprint, lane
/// loss counters, the first failed quantum's audit (if any tick
/// delivered one), and the coverage state. Green runs never call it.
fn r16_q1_dump_stuck(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    pid_a: u32,
    pid_b: u32,
) -> Result<()> {
    s1_feed_check(
        coordinator,
        "r16-q1-stuck",
        &[("A", pid_a, false), ("B", pid_b, false)],
    )?;
    first_birth_leader_gap_diagnosis(coordinator, "r16-q1-stuck");
    for row in joint_gaps_fingerprint(coordinator) {
        eprintln!("JOINT_R16 r16-q1-stuck-gap {row}");
    }
    let (stop_collected, stop_joined, stop_shed, stop_refused) = lane.semantic_stop_call_counts();
    eprintln!(
        "JOINT_R16 r16-q1-stuck-stop collected={stop_collected} joined={stop_joined} \
         shed={stop_shed} refused={stop_refused} \
         events_lost={} bindings={} scan_refusals={:?}",
        lane.events_ring_loss_disclosed(),
        coordinator.semantic_bindings().len(),
        lane.scan_refusal_counts(),
    );
    match lane.first_failed_quantum_audit_for_test() {
        Some(audit) => eprintln!(
            "JOINT_R16 r16-q1-stuck-audit ingested={} ordinary={} malformed={} \
             discarded={} counter_error={} resource_refused={} \
             fault={}->{} fault_error={:?} drain_domain={}",
            audit.ingested,
            audit.ordinary,
            audit.malformed_delta,
            audit.discarded_delta,
            audit.counter_error,
            audit.resource_refused,
            audit.fault_before,
            audit.fault_after,
            audit.fault_error,
            audit.drain_domain,
        ),
        None => eprintln!("JOINT_R16 r16-q1-stuck-audit none"),
    }
    joint_coverage_line(lane, "r16-q1-stuck");
    Ok(())
}

/// Scan published gaps for the disclosed q1 coverage-fault
/// shape: the `semantic calls unrouted` subject whose reason names
/// `coverage_fault` (the `record_gap` call in
/// `inventory_coordinator/semantics.rs` with the
/// `UnknownReason::CoverageFault` label). Returns the last matching
/// reason for the refusal's evidence detail, or `None` when the shed
/// is undisclosed. Pinned below: a producer rename turns the pin red
/// instead of silently losing the named refusal.
fn r16_q1_coverage_fault_gap(
    gaps: &[crate::discovery::caller_registry::RegistryGap],
) -> Option<String> {
    let mut disclosed = None;
    for gap in gaps {
        if gap.subject == "semantic calls unrouted" && gap.reason.contains("coverage_fault") {
            disclosed = Some(gap.reason.clone());
        }
    }
    disclosed
}

// Pin: the q1 refusal fires only on the producer-shaped
// coverage-fault gap (the `semantic calls unrouted` subject plus
// `coverage_fault` in the reason); anything else waits. A renamed
// subject or a shed without the fault disclosure returns None, so
// the wiring cannot silently stop matching the producer.
#[test]
fn r16_q1_coverage_fault_gap_matches_only_the_disclosed_shape() {
    use crate::discovery::caller_registry::RegistryGap;
    fn gap(subject: &str, reason: &str) -> RegistryGap {
        RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: subject.into(),
            reason: reason.into(),
            budget: None,
            units: None,
        }
    }
    // Exact producer shape (the `record_gap` call in
    // `inventory_coordinator/semantics.rs` with the
    // `UnknownReason::CoverageFault` label).
    let disclosed = "17 calls shed without a route (coverage_fault=17) with 0 bindings";
    let gaps = [gap("semantic calls unrouted", disclosed)];
    assert_eq!(
        r16_q1_coverage_fault_gap(&gaps),
        Some(disclosed.to_string())
    );
    // Wrong subject: the fault label alone never matches.
    let gaps = [gap("semantic call outcome capacity", disclosed)];
    assert_eq!(r16_q1_coverage_fault_gap(&gaps), None);
    // An unrouted shed without the fault disclosure never matches.
    let gaps = [gap(
        "semantic calls unrouted",
        "17 calls shed without a route (sticky=17) with 0 bindings",
    )];
    assert_eq!(r16_q1_coverage_fault_gap(&gaps), None);
    // No gaps: nothing disclosed.
    assert_eq!(r16_q1_coverage_fault_gap(&[]), None);
    // A later plain unrouted row never clears an earlier disclosure.
    let gaps = [
        gap("semantic calls unrouted", disclosed),
        gap(
            "semantic calls unrouted",
            "1 calls shed without a route (sticky=1) with 1 bindings",
        ),
    ];
    assert_eq!(
        r16_q1_coverage_fault_gap(&gaps),
        Some(disclosed.to_string())
    );
    // Two disclosures: the last one wins (the refusal's evidence detail).
    let later = "5 calls shed without a route (coverage_fault=5) with 2 bindings";
    let gaps = [
        gap("semantic calls unrouted", disclosed),
        gap("semantic calls unrouted", later),
    ];
    assert_eq!(r16_q1_coverage_fault_gap(&gaps), Some(later.to_string()));
}

/// Dump-and-refuse for a stuck q1 drain. When the proven cross-talk
/// shape holds (balanced with visible shed, an edge missing, the
/// lane's coverage latched failed, and the shed disclosing its
/// coverage-fault reason), dumps the stuck state and FAILS with the
/// named environmental refusal; otherwise Ok (the caller waits or,
/// at the deadline, fails unaccounted). The per-drive call fails a
/// doomed drain in milliseconds instead of the 60 s backstop; the
/// latch is monotonic and blocks every future observation, receipt,
/// binding and edge, so the early refusal cannot misfire on a run
/// that could still mint.
#[allow(clippy::too_many_arguments)]
fn r16_q1_refuse_if_proven_stuck(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    pid_a: u32,
    pid_b: u32,
    q1_drives: u64,
    entered: u64,
    api: u64,
    shed: u64,
    slot: u64,
    inst: u64,
    edge_a: bool,
    edge_b: bool,
) -> Result<()> {
    let balanced = entered == api + shed + slot + inst;
    let edges_missing = !edge_a || !edge_b;
    let capture_failed = lane
        .router_coverage_for_test()
        .is_some_and(|(failed, _, _, _)| failed);
    if !(balanced && edges_missing && shed > 0 && capture_failed) {
        return Ok(());
    }
    let Some(unrouted) = r16_q1_coverage_fault_gap(coordinator.registry().gaps()) else {
        return Ok(());
    };
    r16_q1_dump_stuck(coordinator, lane, pid_a, pid_b)?;
    let cells = match lane.instance_fault_cells_for_test() {
        Some((fault, sticky)) => format!("fault_cell={fault} sticky_cell={sticky}"),
        None => String::from("cells=unreadable"),
    };
    let misses = match lane.instance_hook_misses_for_test() {
        Some(misses) => format!(
            "hook_misses={}",
            misses.iter().map(|(_, misses)| misses).sum::<u64>()
        ),
        None => String::from("hook_misses=unreadable"),
    };
    let detail = format!(
        "after {q1_drives} pre-release publishes: entered {entered} vs api {api} + shed {shed} \
         + slot {slot} + inst {inst}, edges a={} b={}, bindings={}, {cells} {misses}, \
         unrouted: \"{unrouted}\"",
        u8::from(edge_a),
        u8::from(edge_b),
        coordinator.semantic_bindings().len(),
    );
    r16_q1_shed_verdict(true, true, shed, true, true, &detail)
}

/// R1.6 cell 1: the first birth through a held q1 to q2 and stop. Process
/// A runs C_SignInit (returns at once) and enters a held C_Sign (its
/// return is genuinely absent until the harness releases the FIFO); the
/// held call is semantic on purpose, since a COUNT_ONLY slot can never
/// birth Joint. Process B completes its whole SoftHSM script meanwhile.
/// q1 publishes with A retained (no replay through the missing END, no
/// fabricated return); the release lands A's return in q2; q2 publishes
/// everything semantic exactly once (B's two count-only calls are
/// counted but refused from conversion by design, each refusal
/// disclosed); the lane stops finite with joined same-owner cleanup.
/// v0.5.0 runs the S1 branch below (`journal_linked() == false`, pinned
/// by `production_seal_is_not_journal_linked`); the Joint asserts stay
/// behind the flag for 0.6.0.
#[test]
#[ignore = "privileged: live Joint first birth through a held q1 to q2 and stop"]
fn privileged_joint_first_birth_q2_and_stop_lp64() -> Result<()> {
    let cell_started = Instant::now();
    let workload = JointWorkload::build()?;
    let release = workload.path("release");
    let fifo = std::ffi::CString::new(release.to_str().context("release path")?)?;
    // SAFETY: a valid NUL-terminated path.
    ensure!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } == 0, "mkfifo");
    let go = workload.path("go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let held_arg = workload.held.to_str().context("held path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    // The lane attaches before A/B spawn: a Joint birth needs a
    // post-attach watched-mapping change, and pre-attach processes can
    // only ever be S1-only.
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "joint-r16-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "joint-r16-held.dr37.json",
    )?;
    let mut lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let process_a = workload.spawn(
        "a",
        &[
            "a",
            "--cell",
            "A",
            "--module",
            &held_arg,
            "--go",
            &go_arg,
            "--release",
            release.to_str().context("release path")?,
            "--hold",
        ],
        &[],
    )?;
    let process_b = workload.spawn(
        "b",
        &[
            "b", "--cell", "B", "--module", &soft_arg, "--go", &go_arg, "--iters", "2", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process_a.pid(), process_b.pid()])?;
    mapping_diagnosis(
        &coordinator,
        "r16-mapped",
        &[("A", process_a.pid()), ("B", process_b.pid())],
    );
    first_birth_leader_gap_diagnosis(&coordinator, "r16-mapped");
    let revision_before = coordinator.registry().published_revision();
    std::fs::write(&go, b"")?;
    process_a.wait_for("HELD ", Duration::from_secs(30))?;
    process_b.wait_for("DONE ", Duration::from_secs(60))?;
    ensure!(
        !process_a.has("RETURNED "),
        "A's held call returned before release"
    );
    let (b_by_fn, b_total, b_bad) = ledger_calls(&process_b.out)?;
    ensure!(
        b_bad == 0,
        "B's script never fails: {:?}",
        process_b.lines()
    );
    ensure!(b_total > 0, "B completed its script");

    // q1: B completed, A's return genuinely absent. The publication keeps
    // A retained without replaying anything through the missing END.
    //
    // The ring is system-wide: under ambient load one requested publish
    // can saturate on pre-fixture backlog (pending >= MAX_PENDING) and
    // publish ambient-only, leaving B's and A's SignInit calls for a
    // later window. A one-shot q1 would then baseline the idle window
    // before the fixture calls land, and the idle no-movement proof
    // would fail on correct spillover. Keep driving publishes until
    // every pre-release entered call is accounted (attributed, refused
    // or disclosed-shed) and both edges are minted, so the asserts
    // below read the drained publication. Pre-release entered is B's
    // whole ledger plus A's SignInit (the held Sign has no END until
    // the release; both A calls are semantic, pinned by the q2 split).
    // Bounded: a product that never accounts them fails here with its
    // name on it.
    let caller_a = caller_of(&coordinator, process_a.pid())?;
    let caller_b = caller_of(&coordinator, process_b.pid())?;
    let q1_accounted_by = Instant::now() + Duration::from_secs(60);
    let mut q1_polls = 0u64;
    let mut q1_drives = 0u64;
    loop {
        let engine_changed = q1_drives == 0;
        q1_polls += service_to_published(&mut lane, &mut coordinator, engine_changed, "r16-q1")?;
        q1_drives += 1;
        let edge_a_probe =
            joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so").ok();
        let edge_b_probe = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so").ok();
        let api_a_probe = edge_a_probe
            .as_ref()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let api_b_probe = edge_b_probe
            .as_ref()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let slot_probe = count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_a),
        ) + count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_b),
        );
        let inst_probe = coordinator.registry().instance_calls_refused(caller_a)
            + coordinator.registry().instance_calls_refused(caller_b);
        let shed_probe = lane.shed_calls_disclosed();
        let api_probe = api_a_probe + api_b_probe;
        eprintln!(
            "JOINT_R16 r16-q1-drive n={q1_drives} revision={} entered={} api={api_probe} \
             shed={shed_probe} slot={slot_probe} inst={inst_probe} \
             a_edge={} b_edge={}",
            coordinator.registry().published_revision(),
            b_total + 1,
            u8::from(edge_a_probe.is_some()),
            u8::from(edge_b_probe.is_some()),
        );
        // A shed call is accounted but mints no edge: the idle
        // fingerprint compares edge presence too, so the baseline needs
        // both edges minted (a late bind mints in the next publish,
        // requested or idle — waiting here keeps it out of the idle
        // window). A coverage-latched drain refuses named below (it
        // can never mint); anything else waits for the deadline.
        if b_total + 1 == api_probe + shed_probe + slot_probe + inst_probe
            && edge_a_probe.is_some()
            && edge_b_probe.is_some()
        {
            break;
        }
        // Early environmental refusal: a coverage-latched drain whose
        // calls shed edgeless can never mint (see the helper), so
        // refuse in milliseconds instead of the 60 s backstop.
        r16_q1_refuse_if_proven_stuck(
            &coordinator,
            &lane,
            process_a.pid(),
            process_b.pid(),
            q1_drives,
            b_total + 1,
            api_probe,
            shed_probe,
            slot_probe,
            inst_probe,
            edge_a_probe.is_some(),
            edge_b_probe.is_some(),
        )?;
        if Instant::now() >= q1_accounted_by {
            // Backstop: re-evaluate the refusal at the deadline (a
            // drain that latched on its last drive still refuses
            // named), else fail unaccounted with the stuck dump.
            r16_q1_refuse_if_proven_stuck(
                &coordinator,
                &lane,
                process_a.pid(),
                process_b.pid(),
                q1_drives,
                b_total + 1,
                api_probe,
                shed_probe,
                slot_probe,
                inst_probe,
                edge_a_probe.is_some(),
                edge_b_probe.is_some(),
            )?;
            r16_q1_dump_stuck(&coordinator, &lane, process_a.pid(), process_b.pid())?;
            bail!(
                "r16-q1: calls still unaccounted after {q1_drives} pre-release publishes: entered {} \
                 vs api {api_probe} + shed {shed_probe} + slot {slot_probe} + inst {inst_probe} \
                 a_edge={} b_edge={}",
                b_total + 1,
                u8::from(edge_a_probe.is_some()),
                u8::from(edge_b_probe.is_some()),
            );
        }
    }
    // Healthy-baseline coverage state: one line per run, shared with
    // the stuck dump so a refusal names the mechanism it proved.
    joint_coverage_line(&lane, "r16-q1");
    s1_feed_check(
        &coordinator,
        "r16-q1",
        &[("A", process_a.pid(), false), ("B", process_b.pid(), true)],
    )?;
    first_birth_leader_gap_diagnosis(&coordinator, "r16-q1");
    let q1_end_ns = monotonic_ns();
    let edge_a_q1 = joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so");
    let edge_b_q1 = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so");
    let reduced_q1: u64 = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| record.feed.reduced())
        .sum();
    ensure!(
        reduced_q1 == 0,
        "r16-q1: no replay through the missing END(A): reduced {reduced_q1}"
    );
    if let Ok(edge) = &edge_a_q1 {
        // A's SignInit return may route at q1, but the held Sign return
        // is genuinely absent: anything below 2 proves no fabrication.
        ensure!(
            edge.api_returns.is_none_or(|count| count <= 1),
            "r16-q1: A's held return is genuinely absent while held: {:?}",
            edge.api_returns
        );
    }
    // Without A's END, further service adds no CALL facts: no replay, no
    // edge movement, no new gaps, no H3 pending. The ring is system-wide,
    // so ambient non-call (FORK/task-newtask) lifecycle records may land
    // mid-window; a demandless service legally collects and publishes
    // them, one H3 take per publish. The revision may advance on ambient
    // lifecycle only; call content must not move.
    let revision_q1 = coordinator.registry().published_revision();
    let h3_q1 = coordinator.reference_h3_audit_state();
    let edges_q1 = joint_edges_fingerprint(&coordinator);
    let gaps_q1 = joint_gaps_fingerprint(&coordinator);
    let feeds_q1 = coordinator.registry().joint_feeds();
    let receipts_q1 = coordinator
        .registry()
        .pending_joint_receipts_for_test()
        .len();
    let mut idle_publishes = 0u64;
    for idle in 0..3 {
        // Drive line before the budget starts (see service_to_published):
        // logging latency must not consume the service slice.
        joint_drive_line(&lane, &coordinator, "r16-q1", &format!("idle{idle}"));
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let progress = lane
            .service_joint(
                &mut coordinator,
                crate::inventory_semantics::JointServiceMode::Running,
                &mut budget,
            )
            .map_err(|reason| {
                joint_drive_line(&lane, &coordinator, "r16-q1", "idle-FAILED");
                anyhow::anyhow!("r16-q1: idle service refused: {reason}")
            })?;
        if progress == crate::inventory_semantics::JointServiceProgress::Published {
            idle_publishes += 1;
        }
    }
    first_birth_leader_gap_diagnosis(&coordinator, "r16-idle");
    let revision_idle = coordinator.registry().published_revision();
    let h3_idle = coordinator.reference_h3_audit_state();
    let rev_advance = revision_idle.saturating_sub(revision_q1);
    ensure!(
        rev_advance == idle_publishes,
        "r16-q1: each idle revision comes from exactly one idle publish: \
         {revision_q1}->{revision_idle} with {idle_publishes} publishes"
    );
    ensure!(
        h3_idle.0.saturating_sub(h3_q1.0) == idle_publishes as usize,
        "r16-q1: one H3 take per idle publish: takes {}->{} with {idle_publishes} publishes",
        h3_q1.0,
        h3_idle.0,
    );
    ensure!(
        h3_idle.1 == h3_q1.1,
        "r16-q1: idle service opens no H3 pending"
    );
    ensure!(
        joint_edges_fingerprint(&coordinator) == edges_q1,
        "r16-q1: idle service moves no edge call facts: {:?} vs {:?}",
        joint_edges_fingerprint(&coordinator),
        edges_q1,
    );
    ensure!(
        joint_gaps_fingerprint(&coordinator) == gaps_q1,
        "r16-q1: idle service records no gaps: {:?} vs {:?}",
        joint_gaps_fingerprint(&coordinator),
        gaps_q1,
    );
    ensure!(
        coordinator.registry().joint_feeds() == feeds_q1
            && coordinator
                .registry()
                .pending_joint_receipts_for_test()
                .len()
                == receipts_q1,
        "r16-q1: idle service mints no feeds or receipts"
    );
    let reduced_idle: u64 = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| record.feed.reduced())
        .sum();
    ensure!(reduced_idle == 0, "r16-q1: idle service replays nothing");
    eprintln!(
        "JOINT_R16 r16-q1-idle revisions={revision_q1}->{revision_idle} \
         takes={}->{} publishes={idle_publishes} edges={} gaps={}",
        h3_q1.0,
        h3_idle.0,
        edges_q1.len(),
        gaps_q1.len(),
    );
    eprintln!(
        "JOINT_R16 r16-q1 polls={q1_polls} drives={q1_drives} \
         revision={revision_before}->{revision_q1} reduced={reduced_q1} b_edge={} a_edge={}",
        edge_b_q1.is_ok(),
        edge_a_q1.is_ok(),
    );
    eprintln!(
        "JOINT_R16 r16-q1-bcount b_api={:?} slot_refusals={}",
        edge_b_q1.as_ref().ok().and_then(|edge| edge.api_returns),
        caller_of(&coordinator, process_b.pid())
            .ok()
            .map_or(0, |caller| count_disclosed_gaps(
                &coordinator,
                "semantic input refused",
                "slot",
                Some(caller),
            )),
    );
    ensure_joint_birth_marker_wired(&coordinator, "r16-q1")?;

    // Release A's return into q2.
    std::fs::OpenOptions::new().write(true).open(&release)?;
    process_a.wait_for("RETURNED ", Duration::from_secs(30))?;
    let t_enter = ledger_stamp(&process_a.out, "HELD ")?;
    let t_exit = ledger_stamp(&process_a.out, "RETURNED ")?;
    ensure!(
        t_enter < q1_end_ns && q1_end_ns < t_exit,
        "the hold genuinely spans q1: enter {t_enter} q1-end {q1_end_ns} exit {t_exit}"
    );
    let (a_by_fn, a_total, a_bad) = ledger_calls(&process_a.out)?;
    ensure!(
        a_bad == 0 && a_total == 2,
        "A made exactly SignInit plus its held Sign"
    );

    // q2: A's genuine END lands; everything semantic completes exactly
    // once. The ledgers' count-only calls (C_Initialize, C_GetSlotList)
    // are counted but refused from semantic conversion by design, each
    // refusal disclosed; `api_returns`/`reduced` cover the semantic
    // side only, never the raw entered total.
    //
    // A demandless idle collection still in flight at the release binds
    // q2's demand and publishes first, without A's END: its collection
    // began pre-release, and service_to_published returns at that first
    // publish. Keep driving publishes until every entered call is
    // accounted (attributed, refused or disclosed-shed), so the asserts
    // below read the post-release publication. Bounded: a product that
    // never accounts the END fails here with its name on it.
    // (caller_a/b hoisted above the q1 loop; joint publishes do not move
    // adapter ids.)
    let q2_accounted_by = Instant::now() + Duration::from_secs(60);
    let mut q2_polls = 0u64;
    let mut q2_drives = 0u64;
    loop {
        q2_polls += service_to_published(&mut lane, &mut coordinator, false, "r16-q2")?;
        q2_drives += 1;
        let api_a_probe = joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so")
            .ok()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let api_b_probe = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so")
            .ok()
            .and_then(|edge| edge.api_returns)
            .unwrap_or(0);
        let slot_probe = count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_a),
        ) + count_disclosed_gaps(
            &coordinator,
            "semantic input refused",
            "slot",
            Some(caller_b),
        );
        let inst_probe = coordinator.registry().instance_calls_refused(caller_a)
            + coordinator.registry().instance_calls_refused(caller_b);
        let shed_probe = lane.shed_calls_disclosed();
        let api_probe = api_a_probe + api_b_probe;
        eprintln!(
            "JOINT_R16 r16-q2-drive n={q2_drives} revision={} entered={} api={api_probe} \
             shed={shed_probe} slot={slot_probe} inst={inst_probe}",
            coordinator.registry().published_revision(),
            a_total + b_total,
        );
        if a_total + b_total == api_probe + shed_probe + slot_probe + inst_probe {
            break;
        }
        ensure!(
            Instant::now() < q2_accounted_by,
            "r16-q2: calls still unaccounted after {q2_drives} post-release publishes: entered {} \
             vs api {api_probe} + shed {shed_probe} + slot {slot_probe} + inst {inst_probe}",
            a_total + b_total,
        );
    }
    s1_feed_check(
        &coordinator,
        "r16-q2",
        &[("A", process_a.pid(), true), ("B", process_b.pid(), true)],
    )?;
    first_birth_leader_gap_diagnosis(&coordinator, "r16-q2");
    let (a_semantic, a_count_only) = ledger_semantic_split(&a_by_fn);
    let (b_semantic, b_count_only) = ledger_semantic_split(&b_by_fn);
    let edge_a = joint_edge_snapshot(&coordinator, process_a.pid(), "live-joint-held.so")?;
    let edge_b = joint_edge_snapshot(&coordinator, process_b.pid(), "soft-copy.so")?;
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(&coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16-q2-diag {line}");
            }
        }
    };
    diagnose(
        edge_a.api_returns == Some(a_semantic),
        process_a.pid(),
        "live-joint-held.so",
        &a_by_fn,
    );
    diagnose(
        edge_b.api_returns == Some(b_semantic),
        process_b.pid(),
        "soft-copy.so",
        &b_by_fn,
    );
    let api_a = edge_a.api_returns.unwrap_or(0);
    let api_b = edge_b.api_returns.unwrap_or(0);
    let slot_a = count_disclosed_gaps(
        &coordinator,
        "semantic input refused",
        "slot",
        Some(caller_a),
    );
    let slot_b = count_disclosed_gaps(
        &coordinator,
        "semantic input refused",
        "slot",
        Some(caller_b),
    );
    let inst_a = coordinator.registry().instance_calls_refused(caller_a);
    let inst_b = coordinator.registry().instance_calls_refused(caller_b);
    assert_semantic_reconciled(
        &coordinator,
        lane.shed_calls_disclosed(),
        "r16-q2",
        &[
            (
                "A",
                a_semantic,
                a_count_only,
                a_total,
                api_a,
                slot_a,
                inst_a,
            ),
            (
                "B",
                b_semantic,
                b_count_only,
                b_total,
                api_b,
                slot_b,
                inst_b,
            ),
        ],
    )?;
    // Op-level asserts hold per fully attributed owner; a shed owner
    // skips them loudly (the equation above already proved its calls
    // disclosed — op granularity cannot verify against call shed).
    if api_a == a_semantic {
        ensure!(
            edge_a.started == Some(1) && edge_a.completed == Some(1),
            "A's sign operation completes exactly: {:?}/{:?}",
            edge_a.started,
            edge_a.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16-q2 A ops skipped: api {api_a} < sem {a_semantic} (shed, disclosed)"
        );
    }
    // B's script starts 2 digests + 1 sign + 1 direct keygen (unit-pinned
    // 1/1 each); session/query calls start nothing.
    if api_b == b_semantic {
        ensure!(
            edge_b.started == Some(4) && edge_b.completed == Some(4),
            "B's completions are exact: {:?}/{:?}",
            edge_b.started,
            edge_b.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16-q2 B ops skipped: api {api_b} < sem {b_semantic} (shed, disclosed)"
        );
    }
    let receipts = coordinator.registry().pending_joint_receipts_for_test();
    let aggregates = coordinator.registry().keyuse_for_test().aggregates();
    let revision = coordinator.registry().published_revision();
    let observations = coordinator.registry().joint_observations(revision);
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branch below runs, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    match joint_branch(&coordinator) {
        JointBranch::Linked => {
            diagnose(
                edge_a.reduced == a_semantic,
                process_a.pid(),
                "live-joint-held.so",
                &a_by_fn,
            );
            ensure!(
                edge_a.reduced == a_semantic,
                "A reduces exactly once: {} vs {a_semantic}",
                edge_a.reduced
            );
            diagnose(
                edge_b.reduced == b_semantic,
                process_b.pid(),
                "soft-copy.so",
                &b_by_fn,
            );
            ensure!(
                edge_b.reduced == b_semantic,
                "B reduces exactly once: {} vs {b_semantic}",
                edge_b.reduced
            );
            ensure!(edge_a.joint && edge_b.joint, "both feeds are Joint");
            ensure!(
                receipts.len() >= 2,
                "nonzero observed Joint receipts: {}",
                receipts.len()
            );
            ensure!(
                coordinator.registry().joint_feeds() >= 2,
                "both owners hold Joint feeds"
            );
            ensure!(!aggregates.is_empty(), "nonzero observed key receipts");
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Populated,
                "the guarded H9 section populates: {:?} ({})",
                observations.status,
                observations.reason
            );
            ensure!(
                !observations.key_operations.is_empty(),
                "the populated section carries key-operation rows"
            );
            ensure!(
                observations.revision == revision,
                "the section tags the published revision"
            );
        }
        JointBranch::S1 => {
            ensure!(
                !edge_a.joint && !edge_b.joint,
                "both feeds stay S1-only without a journal producer"
            );
            if api_a == a_semantic {
                ensure!(
                    edge_a.mechanisms == vec![(A_SIGN_MECHANISM, a_semantic, 0)],
                    "A's S1 edge carries its mechanism: {:?} vs [(0x251, {a_semantic}, 0)]",
                    edge_a.mechanisms
                );
            } else {
                eprintln!(
                    "JOINT_R16 r16-q2 A mechanisms skipped: api {api_a} < sem {a_semantic} (shed, disclosed)"
                );
            }
            assert_s1_joint_absence(&coordinator, "r16-q2", &observations)?;
        }
        JointBranch::Unattributed => {
            // Total shed: no installs, no receipts, nothing populated.
            // The latch never ran, so the linked read is the test
            // default, not a world to assert Joint content in.
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16-q2: unattributed installs no Joint feed"
            );
            ensure!(
                receipts.is_empty(),
                "r16-q2: unattributed receipts are empty"
            );
            eprintln!(
                "JOINT_R16 r16-q2-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16-q2: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    // The quiet twins excuse exactly the disclosed populations: slot
    // floors drop to zero (count-only calls shed unrouted when their
    // owner binds late; the equation above pins the totals), timing
    // admission/receipt refusals are tolerated, and the observed
    // unrouted triples are excused (their counts live in the
    // equation, not here).
    let base = vec![
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_a),
            min: 0,
            max: Some(a_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_b),
            min: 0,
            max: Some(b_count_only),
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: None,
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
    ];
    // The fused gate (I14): one spec for the normal gate and the
    // adverse tail below, so the member list and the base have one
    // source, not literals that can rot apart.
    use crate::discovery::sweep_attribution::AttributionLoss;
    let member_a = controlled_member(&coordinator, process_a.pid())?;
    let member_b = controlled_member(&coordinator, process_b.pid())?;
    let spec = joint_quiet_gate::QuietGateSpec {
        tag: "r16-q2",
        base,
        members: vec![member_a, member_b],
        declared: Vec::new(),
        stopped: Vec::new(),
        shed: Vec::new(),
    };
    let passed = joint_quiet_gate::assert(&coordinator, &spec)?;
    eprintln!(
        "JOINT_R16 r16-q2 polls={q2_polls} drives={q2_drives} revision={revision} feeds={} receipts={} key_aggs={} \
         key_rows={} a_api={:?} b_api={:?}",
        coordinator.registry().joint_feeds(),
        receipts.len(),
        aggregates.len(),
        observations.key_operations.len(),
        edge_a.api_returns,
        edge_b.api_returns,
    );

    // Finite stop with joined same-owner cleanup (the stop helper
    // checks the genuine mint names the wound-down domain).
    let mut driver = joint_finish_driver(&mut coordinator, lane);
    let _completion = finish_stop_take_mint(&mut driver, "r16-stop")?;
    drop(driver);
    // J8 adverse tail: the same spec, a planted member refusal,
    // and the token the gate returned. Runs after the stop checks,
    // so only this site's wiring can fail it.
    joint_quiet_gate::adverse_tail(
        &mut coordinator,
        &spec,
        passed,
        caller_a,
        AttributionLoss::ExecChanged,
    )?;
    eprintln!("adverse tail r16-q2 ok");
    drop(process_a);
    drop(process_b);
    eprintln!(
        "JOINT_R16 r16-stop elapsed_s={} q1_polls={q1_polls} q2_polls={q2_polls}",
        cell_started.elapsed().as_secs(),
    );
    ensure!(
        cell_started.elapsed() < Duration::from_secs(300),
        "the cell stops finite"
    );
    Ok(())
}

/// Tests-only viewed frame for a live promotion request: the scripted
/// frame's presentation with the viewed capture and pair replaced by the
/// live ones. `Promoter::request` verifies the viewed capture and the
/// exact pair against the immutable frame, so a request about a live
/// caller needs a frame that names it; queueing the raw scripted frame
/// (capture 11, pair c3/m5) refuses `ForeignCapture`/`PairNotInView`.
/// The row layout is unchanged (one edge); the render cache resets to
/// the scripted default.
fn promotion_view_for_live_pair_for_test(
    capture: crate::inventory_promotion::CaptureId,
    caller: crate::discovery::caller_registry::CallerId,
    provider: crate::discovery::caller_registry::ModuleId,
) -> std::sync::Arc<crate::inventory_promotion::PromotionView> {
    let scripted = crate::inventory_promotion::lifecycle::scripted_promotion_view_for_test();
    let mut presentation = (**scripted.presentation()).clone();
    let edge = presentation
        .edges
        .first_mut()
        .expect("the scripted frame carries one edge");
    edge.caller = caller;
    edge.module = provider;
    presentation.render_index = Default::default();
    std::sync::Arc::new(crate::inventory_promotion::PromotionView::new(
        capture,
        crate::inventory_promotion::ViewRevision::new(3),
        std::sync::Arc::new(presentation),
    ))
}

/// The rebound live-pair frame queues through the promoter's
/// exact-pair verification, while the raw scripted frame still refuses
/// outside its own capture and pair (the defense the privileged cell
/// used to trip with `ForeignCapture`).
#[test]
fn live_pair_promotion_view_queues_through_verification() -> Result<()> {
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_promotion::{
        CaptureId, Promoter, PromotionRequestError, lifecycle::scripted_promotion_view_for_test,
    };

    let mut promoter = Promoter::new();
    assert!(promoter.enable(CaptureId::new(41)));
    let view =
        promotion_view_for_live_pair_for_test(CaptureId::new(41), CallerId(254), ModuleId(1));
    promoter
        .request(std::sync::Arc::clone(&view), CallerId(254), ModuleId(1))
        .expect("the rebound frame queues");
    assert!(promoter.take_request().is_some());

    let mut foreign = Promoter::new();
    assert!(foreign.enable(CaptureId::new(41)));
    assert_eq!(
        foreign.request(
            scripted_promotion_view_for_test(),
            CallerId(254),
            ModuleId(1)
        ),
        Err(PromotionRequestError::ForeignCapture)
    );
    let mut unpaired = Promoter::new();
    assert!(unpaired.enable(CaptureId::new(11)));
    assert_eq!(
        unpaired.request(
            scripted_promotion_view_for_test(),
            CallerId(254),
            ModuleId(1)
        ),
        Err(PromotionRequestError::PairNotInView)
    );
    Ok(())
}

/// R1.6 cell 3: Joint promotion from A to B. A publishes its useful
/// calls, then winds down through the production §8.6 driver: while A
/// winds, B's queued promotion request is held (no preparation, no
/// admission); A's finish publishes, its detach joins, the genuine
/// minter mints, and the seal-drained gate retires A's namespace; only
/// then is B's request taken, B seated on the same coordinator, and B's
/// useful calls published. A retires before B is admitted.
/// v0.5.0 runs the S1 branches below (`journal_linked() == false`,
/// pinned by `production_seal_is_not_journal_linked`); the Joint asserts
/// stay behind the flag for 0.6.0.
#[test]
#[ignore = "privileged: live Joint promotion retires A before B is admitted"]
fn privileged_joint_promotion_a_to_b_lp64() -> Result<()> {
    let cell_started = Instant::now();
    let workload = JointWorkload::build()?;
    let go_a = workload.path("go-a");
    let go_a_arg = go_a.to_str().context("go-a path")?.to_string();
    let go_b = workload.path("go-b");
    let go_b_arg = go_b.to_str().context("go-b path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    // The lane attaches before PA/PB spawn: a Joint birth needs a
    // post-attach watched-mapping change, and pre-attach processes can
    // only ever be S1-only.
    let mut coordinator = system_joint_coordinator(std::slice::from_ref(&workload.soft_copy))?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "joint-r16-soft.dr37.json",
    )?;
    let mut lane_a = start_joint_lane(&mut coordinator, vec![manifest_soft.clone()])?;
    let process_a = workload.spawn(
        "pa",
        &[
            "b", "--cell", "PA", "--module", &soft_arg, "--go", &go_a_arg, "--iters", "1", "--hold",
        ],
        &[],
    )?;
    let process_b = workload.spawn(
        "pb",
        &[
            "b", "--cell", "PB", "--module", &soft_arg, "--go", &go_b_arg, "--iters", "1", "--hold",
        ],
        &[],
    )?;
    drive_until_mapped(&mut coordinator, &[process_a.pid(), process_b.pid()])?;
    let domain_a = lane_a.domain();
    std::fs::write(&go_a, b"")?;
    process_a.wait_for("DONE ", Duration::from_secs(60))?;
    let (a_by_fn, a_total, a_bad) = ledger_calls(&process_a.out)?;
    ensure!(a_bad == 0 && a_total > 0, "A ran its script");
    // qa: A publishes its useful calls. The ledger's count-only calls
    // (C_Initialize, C_GetSlotList) are counted but refused from
    // semantic conversion by design, each refusal disclosed;
    // `api_returns`/`reduced` cover the semantic side only, never the
    // raw entered total.
    let qa_polls = service_to_published(&mut lane_a, &mut coordinator, true, "r16c-qa")?;
    s1_feed_check(
        &coordinator,
        "r16c-qa",
        &[("A", process_a.pid(), true), ("B", process_b.pid(), false)],
    )?;
    ensure_joint_birth_marker_wired(&coordinator, "r16c-qa")?;
    let (a_semantic, a_count_only) = ledger_semantic_split(&a_by_fn);
    // Tolerant snapshot: an unbound A owns no row yet; a missing row
    // attributes nothing and the equation below decides.
    let edge_a_row = joint_edge_snapshot(&coordinator, process_a.pid(), "soft-copy.so").ok();
    let api_a = edge_a_row
        .as_ref()
        .and_then(|edge| edge.api_returns)
        .unwrap_or(0);
    let a_complete = edge_a_row.is_some() && api_a == a_semantic;
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(&coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16c-qa-diag {line}");
            }
        }
    };
    diagnose(
        api_a == a_semantic,
        process_a.pid(),
        "soft-copy.so",
        &a_by_fn,
    );
    let caller_a = caller_of(&coordinator, process_a.pid())?;
    let slot_a = count_disclosed_gaps(
        &coordinator,
        "semantic input refused",
        "slot",
        Some(caller_a),
    );
    let inst_a = coordinator.registry().instance_calls_refused(caller_a);
    assert_semantic_reconciled(
        &coordinator,
        lane_a.shed_calls_disclosed(),
        "r16c-qa",
        &[(
            "A",
            a_semantic,
            a_count_only,
            a_total,
            api_a,
            slot_a,
            inst_a,
        )],
    )?;
    if a_complete {
        let edge = edge_a_row.as_ref().expect("complete implies a row");
        ensure!(
            edge.started == Some(3) && edge.completed == Some(3),
            "A completions are exact: {:?}/{:?}",
            edge.started,
            edge.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16c-qa A ops skipped: row={} api {api_a} < sem {a_semantic} (shed, disclosed)",
            u8::from(edge_a_row.is_some())
        );
    }
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branch below runs, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    match joint_branch(&coordinator) {
        JointBranch::Linked => {
            let edge_a = edge_a_row
                .as_ref()
                .context("A's edge exists in a linked world")?;
            diagnose(
                edge_a.reduced == a_semantic,
                process_a.pid(),
                "soft-copy.so",
                &a_by_fn,
            );
            ensure!(
                edge_a.reduced == a_semantic,
                "A reduces exactly: {} vs {a_semantic}",
                edge_a.reduced
            );
            ensure!(edge_a.joint, "A is Joint");
        }
        JointBranch::S1 => {
            ensure!(
                edge_a_row.as_ref().is_none_or(|edge| !edge.joint),
                "A stays S1-only without a journal producer"
            );
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16c-qa: no Joint feed without a journal producer: {}",
                coordinator.registry().joint_feeds()
            );
            ensure!(
                count_joint_journal_unavailable(&coordinator) == 1,
                "r16c-qa: exactly one joint_journal_unavailable disclosure: {}",
                count_joint_journal_unavailable(&coordinator)
            );
        }
        JointBranch::Unattributed => {
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16c-qa: unattributed installs no Joint feed"
            );
            ensure!(
                coordinator
                    .registry()
                    .pending_joint_receipts_for_test()
                    .is_empty(),
                "r16c-qa: unattributed receipts are empty"
            );
            let observations = coordinator
                .registry()
                .joint_observations(coordinator.registry().published_revision());
            eprintln!(
                "JOINT_R16 r16c-qa-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16c-qa: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    eprintln!("JOINT_R16 r16c-qa polls={qa_polls} a_api={api_a}");

    // Seat A's lane in the production promotion driver with a posed
    // install record (A's real caller/module ids): the selected-install
    // chain that would have produced it is interactive-only and covered
    // by unit scenes; everything from the wind-down entry on is live.
    // B's promotion request queues with B's real ids; its viewed frame
    // is the scripted presentation rebound to the live capture and pair
    // (the promoter verifies the exact pair against the immutable frame,
    // so the raw scripted frame would refuse). The assertions never read
    // the frame: the §8.6 hold fires before any view read, and the
    // post-retire take is proven by queue consumption plus the refusal
    // record, never by preparation.
    let held_display = super::promotion_driver_tests::headless_display();
    let mut driver =
        super::promotion_driver_tests::driver_with_display(&mut coordinator, held_display.display);
    driver.semantic = Some(lane_a);
    driver.completion_source = Some(Box::new(crate::attach::NativeCompletionMinter::new()));
    let module_a = module_of(driver.coordinator, "soft-copy.so")?;
    driver.installed_promotion = Some(InstalledPromotion {
        capture: CaptureId::new(41),
        request: RequestId::new(7),
        pair: PromotionPair::new(caller_a.0, module_a.0),
    });
    let display = driver.display.as_mut().expect("headless display");
    ensure!(
        display.promotion_enable(CaptureId::new(41)),
        "the promotion control enables"
    );
    let caller_b = caller_of(driver.coordinator, process_b.pid())?;
    let module_b = module_of(driver.coordinator, "soft-copy.so")?;
    display
        .queue_promotion_request_for_test(
            promotion_view_for_live_pair_for_test(CaptureId::new(41), caller_b, module_b),
            caller_b,
            module_b,
        )
        .map_err(|reason| anyhow::anyhow!("B's promotion request queues: {reason:?}"))?;
    eprintln!("JOINT_R16 r16c-queued b_request=ok");

    // The wind-down entry retires nothing yet: A's whole lane winds in
    // its domain with the promotion flag armed.
    driver.wind_down_installed_promotion(PromotionEnd::LaneClosed);
    ensure!(
        driver.installed_promotion.is_none(),
        "the wind-down consumes the install"
    );
    ensure!(
        driver
            .retiring
            .as_ref()
            .is_some_and(|retiring| retiring.winding.is_some()),
        "A's whole lane winds in its retiring domain"
    );
    ensure!(
        driver.coordinator.promotion_finish(),
        "A's promotion finish arms"
    );
    ensure!(
        has_gap_staged_or_committed(driver.coordinator, "selected promotion ended"),
        "the wind-down discloses its end"
    );
    ensure!(
        driver
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| winding.finish == JointFinishDriver::Polling),
        "A's promotion finish begins polling"
    );

    // While A winds, B is held: the take runs (its call counts) but
    // takes nothing — no worker, no install, no refusal record.
    driver.take_promotion_work();
    ensure!(
        driver.take_promotion_work_calls == 1,
        "the held take runs once"
    );
    ensure!(driver.lifecycle.is_idle(), "no preparation starts for B");
    ensure!(driver.pending_install.is_none(), "no install pends for B");
    ensure!(
        driver
            .retiring
            .as_ref()
            .is_some_and(|retiring| retiring.winding.is_some()),
        "A still winds"
    );
    ensure!(
        !has_gap_staged_or_committed(driver.coordinator, "selected promotion refused"),
        "a held B is not refused either"
    );
    ensure!(
        driver
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_b),
        "B is admitted nowhere while A winds"
    );
    eprintln!("JOINT_R16 r16c-hold b_held=ok");

    // Retire A through the production winding poll: finish, joined
    // detach, genuine mint, seal-drained retire.
    let retire_started = Instant::now();
    let mut retire_polls = 0u64;
    while !driver.poll_joint_winding() {
        retire_polls += 1;
        ensure!(retire_polls < 1200, "A retires within 1200 winding polls");
        ensure!(
            retire_started.elapsed() < Duration::from_secs(120),
            "A retires within 120 s"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    ensure!(driver.retiring.is_none(), "A's domain retires");
    ensure!(
        !driver.coordinator.promotion_finish(),
        "the promotion flag clears on retire"
    );
    eprintln!("JOINT_R16 r16c-retire polls={retire_polls}");
    // Twin: A's namespace is gone — the same domain retires no more.
    let twin = driver.coordinator.retire_joint_domain(
        crate::inventory_promotion::lifecycle::SessionNativeCompletion::scripted(domain_a),
    );
    let Err((_, refusal)) = twin else {
        anyhow::bail!("A's retired namespace refuses a second retire as foreign")
    };
    ensure!(
        matches!(
            refusal,
            crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal::NotLiveDomain
        ),
        "the second retire refuses as foreign"
    );

    // The hold releases: B's request is taken (the queue drains and the
    // rebound live-pair view refuses through the bounded refusal path — the §8.6
    // content is take-vs-hold, not preparation, which unit scenes own).
    // A worker starting from a rebound live-pair view would be a finding, not a
    // pass: fail loudly so it is investigated, never silently absorbed.
    driver.take_promotion_work();
    ensure!(
        driver.take_promotion_work_calls == 2,
        "the released take runs"
    );
    ensure!(
        driver
            .display
            .as_mut()
            .expect("headless display")
            .take_promotion_request()
            .is_none(),
        "the released take consumes B's request"
    );
    ensure!(
        has_gap_staged_or_committed(driver.coordinator, "selected promotion refused"),
        "the rebound live-pair view refuses through the bounded path"
    );
    ensure!(
        driver.lifecycle.is_idle(),
        "no worker starts from a rebound live-pair view"
    );
    eprintln!("JOINT_R16 r16c-take b_taken=ok");

    // B seats on the same coordinator that outlived A, and B's useful
    // calls publish exactly. B had no edge before this seat: A retired
    // before B was admitted.
    ensure!(
        driver
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_b),
        "B still has no edge before its seat"
    );
    let manifest_soft_b = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "joint-r16-soft-b.dr37.json",
    )?;
    // The promotion driver drops here; the coordinator outlives it for B.
    let coordinator = &mut *driver.coordinator;
    let mut lane_b = start_joint_lane(&mut *coordinator, vec![manifest_soft_b])?;
    std::fs::write(&go_b, b"")?;
    process_b.wait_for("DONE ", Duration::from_secs(60))?;
    let (b_by_fn, b_total, b_bad) = ledger_calls(&process_b.out)?;
    ensure!(b_bad == 0 && b_total > 0, "B ran its script");
    let qb_polls = service_to_published(&mut lane_b, &mut *coordinator, false, "r16c-qb")?;
    s1_feed_check(
        coordinator,
        "r16c-qb",
        &[("A", process_a.pid(), false), ("B", process_b.pid(), true)],
    )?;
    let (b_semantic, b_count_only) = ledger_semantic_split(&b_by_fn);
    // Tolerant snapshot: an unbound B owns no row yet; a missing row
    // attributes nothing and the equation below decides.
    let edge_b_row = joint_edge_snapshot(coordinator, process_b.pid(), "soft-copy.so").ok();
    let api_b = edge_b_row
        .as_ref()
        .and_then(|edge| edge.api_returns)
        .unwrap_or(0);
    let b_complete = edge_b_row.is_some() && api_b == b_semantic;
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16c-qb-diag {line}");
            }
        }
    };
    diagnose(
        api_b == b_semantic,
        process_b.pid(),
        "soft-copy.so",
        &b_by_fn,
    );
    let slot_b = count_disclosed_gaps(
        coordinator,
        "semantic input refused",
        "slot",
        Some(caller_b),
    );
    let inst_b = coordinator.registry().instance_calls_refused(caller_b);
    assert_semantic_reconciled(
        coordinator,
        lane_b.shed_calls_disclosed(),
        "r16c-qb",
        &[(
            "B",
            b_semantic,
            b_count_only,
            b_total,
            api_b,
            slot_b,
            inst_b,
        )],
    )?;
    if b_complete {
        let edge = edge_b_row.as_ref().expect("complete implies a row");
        ensure!(
            edge.started == Some(3) && edge.completed == Some(3),
            "B completions are exact: {:?}/{:?}",
            edge.started,
            edge.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16c-qb B ops skipped: row={} api {api_b} < sem {b_semantic} (shed, disclosed)",
            u8::from(edge_b_row.is_some())
        );
    }
    let revision = coordinator.registry().published_revision();
    let observations = coordinator.registry().joint_observations(revision);
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branch below runs, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    match joint_branch(coordinator) {
        JointBranch::Linked => {
            let edge_b = edge_b_row
                .as_ref()
                .context("B's edge exists in a linked world")?;
            diagnose(
                edge_b.reduced == b_semantic,
                process_b.pid(),
                "soft-copy.so",
                &b_by_fn,
            );
            ensure!(
                edge_b.reduced == b_semantic,
                "B reduces exactly: {} vs {b_semantic}",
                edge_b.reduced
            );
            ensure!(edge_b.joint, "B is Joint");
            ensure!(
                !coordinator
                    .registry()
                    .pending_joint_receipts_for_test()
                    .is_empty(),
                "nonzero observed Joint receipts"
            );
            ensure!(
                !coordinator
                    .registry()
                    .keyuse_for_test()
                    .aggregates()
                    .is_empty(),
                "nonzero observed key receipts"
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Populated,
                "the guarded H9 section populates after promotion: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
        JointBranch::S1 => {
            ensure!(
                edge_b_row.as_ref().is_none_or(|edge| !edge.joint),
                "B stays S1-only without a journal producer"
            );
            assert_s1_joint_absence(coordinator, "r16c-qb", &observations)?;
        }
        JointBranch::Unattributed => {
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16c-qb: unattributed installs no Joint feed"
            );
            ensure!(
                coordinator
                    .registry()
                    .pending_joint_receipts_for_test()
                    .is_empty(),
                "r16c-qb: unattributed receipts are empty"
            );
            eprintln!(
                "JOINT_R16 r16c-qb-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16c-qb: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    // The quiet twins excuse exactly the disclosed populations: both
    // callers' count-only slot refusals (A's rows survive its retire;
    // gaps are audit rows, not domain state) and the single expected
    // rebound live-pair view promotion refusal.
    let promotion_reason = disclosed_scope_reason(coordinator, "selected promotion refused")?;
    let expected_reasons = [
        crate::inventory_promotion::PromotionRefusal::StaleView.label(),
        crate::inventory_promotion::PromotionRefusal::ManifestUnavailable.label(),
    ];
    ensure!(
        expected_reasons.contains(&promotion_reason.as_str()),
        "r16c-qb: unexpected promotion refusal reason {promotion_reason:?}, expected one of {expected_reasons:?}"
    );
    // The wind-down end was accepted staged; it must be committed by
    // now (exactly one reason: the wind-down discloses once).
    let ended_reason = disclosed_scope_reason(coordinator, "selected promotion ended")?;
    // Slot floors drop to zero (the equation pins the totals);
    // timing admission/receipt refusals are tolerated; the promotion
    // refusal pin stays exact (the mechanism, not attribution).
    let base = vec![
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_a),
            min: 0,
            max: Some(a_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_b),
            min: 0,
            max: Some(b_count_only),
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: None,
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_a),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_b),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "selected promotion refused",
            reason: &promotion_reason,
            caller: None,
            min: 1,
            max: Some(1),
        },
        QuietExemption {
            subject: "selected promotion ended",
            reason: &ended_reason,
            caller: None,
            min: 1,
            max: Some(1),
        },
    ];
    // The fused gate (I14): one spec for the normal gate and the
    // adverse tail below, so the member list and the base have one
    // source, not literals that can rot apart.
    use crate::discovery::sweep_attribution::AttributionLoss;
    let member_a = controlled_member(coordinator, process_a.pid())?;
    let member_b = controlled_member(coordinator, process_b.pid())?;
    // A's lane was stopped on purpose above (wind-down, joined detach,
    // retire), so its stop disclosure is expected on A's edge if qa saw
    // one; the strict stopped-edge verdict replaces the loss twins for
    // that edge only, pinned to A's qa count. B's edge keeps the twins.
    let stopped_a: Vec<StoppedEdge> = edge_a_row
        .as_ref()
        .map(|edge| StoppedEdge {
            caller: caller_a,
            module: module_a,
            api_returns: edge.api_returns,
        })
        .into_iter()
        .collect();
    let spec = joint_quiet_gate::QuietGateSpec {
        tag: "r16c-qb",
        base,
        members: vec![member_a, member_b],
        declared: Vec::new(),
        stopped: stopped_a,
        shed: Vec::new(),
    };
    let passed = joint_quiet_gate::assert(coordinator, &spec)?;
    eprintln!(
        "JOINT_R16 r16c-qb polls={qb_polls} revision={revision} b_api={api_b} \
         promotion_refusal={promotion_reason:?}"
    );

    // Finite stop with joined same-owner cleanup for B's lane.
    let mut stop_driver = joint_finish_driver(&mut *coordinator, lane_b);
    let _completion = finish_stop_take_mint(&mut stop_driver, "r16c-stop")?;
    drop(stop_driver);
    // J8 adverse tail: the same spec, a planted member refusal,
    // and the token the gate returned. Runs after the stop checks,
    // so only this site's wiring can fail it.
    joint_quiet_gate::adverse_tail(
        coordinator,
        &spec,
        passed,
        caller_a,
        AttributionLoss::ExecChanged,
    )?;
    eprintln!("adverse tail r16c-qb ok");
    drop(driver);
    drop(process_a);
    drop(process_b);
    eprintln!(
        "JOINT_R16 r16c-stop elapsed_s={}",
        cell_started.elapsed().as_secs()
    );
    ensure!(
        cell_started.elapsed() < Duration::from_secs(300),
        "the cell stops finite"
    );
    Ok(())
}

#[cfg(test)]
mod joint_ledger_parse_tests {
    //! Unit tests for the R1.6 ledger parsers (pure, no root): the exact
    //! population assertions rest on these, so their parsing is pinned
    //! here rather than trusted implicitly.
    use super::{
        CALLERLESS_AMBIENT_GAP_SUBJECTS, ControlledMember, DeclaredLoss, JOINT_SOFT_FUNCTIONS,
        QuietExemption, QuietGateRefusal, ShedEdge, StoppedEdge, assert_quiet_twins_except,
        assert_quiet_twins_except_stopped, check_join_refusals_against_members, check_shed_edge,
        check_stopped_edge, controlled_member, count_disclosed_gaps, disclosed_scope_reason,
        exactness_diagnosis, joint_edges_fingerprint, joint_gaps_fingerprint,
        joint_quiet_gate::{self, QuietGateSpec},
        ledger_calls, ledger_semantic_split, ledger_stamp, system_joint_coordinator,
    };
    use std::collections::BTreeMap;

    #[test]
    fn calls_ledger_sums_per_function_and_totals() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("b.out");
        std::fs::write(
            &out,
            "MAPPED cell=B pid=11 module=/tmp/soft-copy.so ino=7\n\
             READY cell=B pid=11 exe=/tmp/live-joint\n\
             CALLS cell=B pid=11 fn=C_Initialize n=1 bad=0\n\
             CALLS cell=B pid=11 fn=C_GetTokenInfo n=2 bad=0\n\
             CALLS cell=B pid=11 fn=C_Digest n=2 bad=1\n\
             DONE cell=B pid=11 gen=0 exe=/tmp/live-joint status=fail\n",
        )?;
        let (per_function, total, bad) = ledger_calls(&out)?;
        assert_eq!(per_function.get("C_Initialize"), Some(&1));
        assert_eq!(per_function.get("C_GetTokenInfo"), Some(&2));
        assert_eq!(per_function.get("C_Digest"), Some(&2));
        assert_eq!(total, 5);
        assert_eq!(bad, 1);
        Ok(())
    }

    #[test]
    fn calls_ledger_rejects_garbled_lines() {
        let dir = tempfile::tempdir().expect("scratch");
        let out = dir.path().join("g.out");
        std::fs::write(&out, "CALLS cell=B pid=11 fn=C_Digest n=many bad=0\n").expect("write");
        assert!(ledger_calls(&out).is_err());
    }

    #[test]
    fn stamps_read_the_first_prefix_match() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("a.out");
        std::fs::write(
            &out,
            "READY cell=A pid=12 exe=/tmp/live-joint\n\
             HELD cell=A pid=12 fn=C_WaitForSlotEvent t=100\n\
             RETURNED cell=A pid=12 fn=C_WaitForSlotEvent t=200 rv=0\n",
        )?;
        assert_eq!(ledger_stamp(&out, "HELD ")?, 100);
        assert_eq!(ledger_stamp(&out, "RETURNED ")?, 200);
        assert!(ledger_stamp(&out, "MISSING ").is_err());
        Ok(())
    }

    /// Exactly the script's probed SoftHSM functions stay semantic except
    /// C_GetSlotList, which the capture catalog pins count-only (P4,
    /// owner 2026-10-29, moved C_Initialize to semantic as
    /// lifecycle::CRYPTOKI_INITIALIZE). If this catalog moves, every
    /// semantic-only population below (and the cells' exactness
    /// asserts) must be revisited.
    #[test]
    fn joint_soft_functions_pin_one_count_only() {
        let mut count_only = Vec::new();
        for name in JOINT_SOFT_FUNCTIONS {
            let descriptor = crate::kinds::descriptor(name)
                .unwrap_or_else(|| panic!("{name} leaves the capture catalog"));
            if descriptor == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY {
                count_only.push(*name);
            }
        }
        assert_eq!(count_only, ["C_GetSlotList"]);
    }

    fn script_ledger(entries: &[(&str, u64)]) -> BTreeMap<String, u64> {
        entries
            .iter()
            .map(|(function, entered)| ((*function).to_string(), *entered))
            .collect()
    }

    /// The cells' exact semantic populations per script shape: the raw
    /// ledger total minus the count-only entered calls. Unknown names
    /// count as count-only (no descriptor, no slot, never observed).
    #[test]
    fn script_ledgers_split_semantic_from_count_only() {
        // Cell 1 B: the fixed script at --iters 2 over two token slots.
        let digest2 = script_ledger(&[
            ("C_Initialize", 1),
            ("C_GetSlotList", 1),
            ("C_GetTokenInfo", 2),
            ("C_OpenSession", 1),
            ("C_Login", 1),
            ("C_GenerateKey", 1),
            ("C_SignInit", 1),
            ("C_Sign", 1),
            ("C_DigestInit", 2),
            ("C_Digest", 2),
            ("C_Logout", 1),
            ("C_CloseSession", 1),
            ("C_Finalize", 1),
        ]);
        assert_eq!(digest2.values().sum::<u64>(), 16);
        assert_eq!(ledger_semantic_split(&digest2), (15, 1));
        // Cell 3 A / cell 2 E script: --iters 1 over two token slots.
        let digest1 = script_ledger(&[
            ("C_Initialize", 1),
            ("C_GetSlotList", 1),
            ("C_GetTokenInfo", 2),
            ("C_OpenSession", 1),
            ("C_Login", 1),
            ("C_GenerateKey", 1),
            ("C_SignInit", 1),
            ("C_Sign", 1),
            ("C_DigestInit", 1),
            ("C_Digest", 1),
            ("C_Logout", 1),
            ("C_CloseSession", 1),
            ("C_Finalize", 1),
        ]);
        assert_eq!(digest1.values().sum::<u64>(), 14);
        assert_eq!(ledger_semantic_split(&digest1), (13, 1));
        // Cell 2 E: the tallied gen-1 probe plus the --iters 1 script.
        let mut probe = digest1.clone();
        for function in ["C_Initialize", "C_GetSlotList", "C_Finalize"] {
            *probe.get_mut(function).expect("scripted call") += 1;
        }
        assert_eq!(probe.values().sum::<u64>(), 17);
        assert_eq!(ledger_semantic_split(&probe), (15, 2));
        // Cell 2 C: the absence subject's three calls.
        let absent = script_ledger(&[("C_Initialize", 1), ("C_GetSlotList", 1), ("C_Finalize", 1)]);
        assert_eq!(ledger_semantic_split(&absent), (2, 1));
        // The held pair (cells 1 A, 2 H/S): fully semantic.
        let held = script_ledger(&[("C_SignInit", 1), ("C_Sign", 1)]);
        assert_eq!(ledger_semantic_split(&held), (2, 0));
        // Unknown names are never observed.
        let strange = script_ledger(&[("C_Initialize", 1), ("C_Bogus", 3)]);
        assert_eq!(ledger_semantic_split(&strange), (1, 3));
    }

    /// The disclosed-gap counter matches the exact subject/reason/caller
    /// triple and nothing else.
    #[test]
    fn disclosed_gap_counter_matches_exact_triples() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        let caller = CallerId(7);
        for _ in 0..2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic input refused".into(),
                reason: "slot".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(9)),
            module: None,
            pid: None,
            subject: "semantic input refused".into(),
            reason: "slot".into(),
            budget: None,
            units: None,
        });
        // Gaps stage until publication; the two identical rows share
        // one published row with two repeats.
        coordinator.registry_mut().publish();
        assert_eq!(coordinator.registry().gaps().len(), 2);
        assert_eq!(
            count_disclosed_gaps(&coordinator, "semantic input refused", "slot", Some(caller)),
            2
        );
        assert_eq!(
            count_disclosed_gaps(
                &coordinator,
                "semantic input refused",
                "slot",
                Some(CallerId(9))
            ),
            1
        );
        assert_eq!(
            count_disclosed_gaps(&coordinator, "semantic input refused", "slot", None),
            0
        );
        assert_eq!(
            count_disclosed_gaps(
                &coordinator,
                "semantic input refused",
                "custody",
                Some(caller)
            ),
            0
        );
        Ok(())
    }

    /// The idle fingerprints distinguish gap content and repeats, and
    /// cover edges: identical states fingerprint identically, any new
    /// gap row changes the fingerprint, and an edge-less coordinator
    /// fingerprints empty.
    #[test]
    fn idle_fingerprints_distinguish_gaps_and_cover_edges() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        assert!(joint_edges_fingerprint(&coordinator).is_empty());
        let bare = joint_gaps_fingerprint(&coordinator);
        assert_eq!(bare, vec!["suppressed=0".to_string()]);
        let caller = CallerId(7);
        for _ in 0..2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic input refused".into(),
                reason: "slot".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.registry_mut().publish();
        let gapped = joint_gaps_fingerprint(&coordinator);
        assert_ne!(gapped, bare);
        // One published row with two repeats, plus the suppressed line.
        assert_eq!(gapped.len(), 2);
        assert!(gapped.iter().any(|row| row.contains("x2")));
        // An unchanged state fingerprints identically.
        assert_eq!(joint_gaps_fingerprint(&coordinator), gapped);
        assert!(joint_edges_fingerprint(&coordinator).is_empty());
        Ok(())
    }

    /// The exemption asserts its population first: a missing disclosed
    /// population fails, and a present one is skipped by the quiet check
    /// while anything else loss-ish still fails.
    #[test]
    fn quiet_exemption_demands_its_gaps() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        let caller = CallerId(7);
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        for _ in 0..2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic input refused".into(),
                reason: "slot".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_ok());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "semantic calls unrouted".into(),
            reason: "1 calls shed without a route (pending=1)".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_ok());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "semantic calls lost".into(),
            reason: "loss".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        Ok(())
    }

    /// The ambient subject list is exactly the three caller-less gap
    /// subjects the joint quiet gates may excuse: widening it excuses
    /// more (fail-open), narrowing it breaks the ambient cells. Both
    /// directions fail here, not in a live gate.
    #[test]
    fn callerless_ambient_gap_subjects_are_exactly_the_three_listed() {
        assert_eq!(
            CALLERLESS_AMBIENT_GAP_SUBJECTS,
            &[
                "semantic calls unrouted",
                "semantic scan refused",
                "caller generation join refused",
            ],
        );
    }

    /// A caller-less join-refused gap (ambient churn on a busy host) is
    /// excused by the fused gate: the token carries exactly the
    /// observed triple, and the quiet stage passes with the min:1
    /// exemption the cells push. The typed refusal behind the row
    /// names a non-member, so the member check passes.
    #[test]
    fn callerless_join_refused_gap_is_excused_when_observed() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        assert!(
            CALLERLESS_AMBIENT_GAP_SUBJECTS.contains(&"caller generation join refused"),
            "the ambient list owns the join-refused subject"
        );
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 1 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0, every side
        // unknown), ambient against any real member.
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![
                ControlledMember {
                    pid: 1001,
                    start_time: Some(7001),
                },
                ControlledMember {
                    pid: 1002,
                    start_time: Some(7002),
                },
            ],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let passed = joint_quiet_gate::assert(&coordinator, &spec)?;
        assert_eq!(
            passed.exemptions,
            [(
                "caller generation join refused".to_string(),
                reason.to_string()
            )],
            "the gate reports exactly the observed triple"
        );
        Ok(())
    }

    /// The join-refused exemption demands its gap: without an observed
    /// row the quiet gate still fails, so quiet hosts keep the exact
    /// closed-world check.
    #[test]
    fn callerless_join_refused_exemption_demands_its_gap() -> anyhow::Result<()> {
        let coordinator = system_joint_coordinator(&[])?;
        let exemption = QuietExemption {
            subject: "caller generation join refused",
            reason: "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 1 exec_changed",
            caller: None,
            min: 1,
            max: None,
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        Ok(())
    }

    /// A member-pinned refusal still fails beside an excused
    /// caller-less join-refused gap: the ambient exemption excuses
    /// only caller-less rows, never a member regression.
    #[test]
    fn member_pinned_refusal_still_fails_beside_excused_join_refused_gap() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 1 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        let caller = CallerId(7);
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: "semantic input refused".into(),
            reason: "slot".into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0), ambient against
        // the hand-held members; the pinned row still fails below.
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![
                ControlledMember {
                    pid: 1001,
                    start_time: Some(7001),
                },
                ControlledMember {
                    pid: 1002,
                    start_time: Some(7002),
                },
            ],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&coordinator, &spec)
            .expect_err("the pinned row fails the gate");
        assert!(
            error.downcast_ref::<QuietGateRefusal>().is_none(),
            "the member check passes; the quiet stage fails the pinned row"
        );
        Ok(())
    }

    /// A caller-pinned row never enters the observed exemption set,
    /// even when its subject is ambient-listed: production files
    /// these aggregates caller-less, so a pinned one is not the
    /// ambient shape. The twin excuses the pinned row through the
    /// spec base instead, so the gate passes and the token's empty
    /// exemption list proves the observed path skipped it.
    #[test]
    fn caller_pinned_ambient_subject_row_skipped_from_observed() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \\
             were not projected (their edges read uncertain): 1 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(7)),
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0), ambient against
        // the hand-held members; the pinned row is excused through
        // the base, so the token proves the observed path skipped it.
        let spec = QuietGateSpec {
            tag: "t",
            base: vec![QuietExemption {
                subject: "caller generation join refused",
                reason,
                caller: Some(CallerId(7)),
                min: 1,
                max: None,
            }],
            members: vec![
                ControlledMember {
                    pid: 1001,
                    start_time: Some(7001),
                },
                ControlledMember {
                    pid: 1002,
                    start_time: Some(7002),
                },
            ],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let passed = joint_quiet_gate::assert(&coordinator, &spec)?;
        assert_eq!(
            passed.exemptions,
            Vec::<(String, String)>::new(),
            "the observed path excuses no caller-pinned row"
        );
        Ok(())
    }

    /// F1 adverse twin (r16-q2 shape): a controlled member contributing
    /// to the join-refused aggregate fails the exemption check, even
    /// though the aggregate row itself is ambient-listed. This is the
    /// hole the quiet-gate exemption used to hide: the row carries no
    /// caller, so only the typed per-caller refusals can fail it.
    #[test]
    fn join_refused_aggregate_with_member_refusal_fails_q2() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 generation_changed"
                .into(),
            budget: None,
            units: None,
        });
        // The member is a live admission (the test's own pid); the
        // plant against its caller touches its generation.
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::GenerationChanged);
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&coordinator, &spec)
            .expect_err("a member refusal in the aggregate fails the q2 check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::GenerationChanged,
            }),
            "the q2 check fails with the typed member refusal"
        );
        Ok(())
    }

    /// F1 adverse twin (r16c-qb shape): a member refusal hiding among
    /// ambient refusals still fails. The aggregate reason folds every
    /// kind together, so the check reads the typed refusals, not the
    /// row text.
    #[test]
    fn join_refused_aggregate_with_member_refusal_fails_qb() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 confirm_unreadable, 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        // The member is a live admission (the test's own pid); its
        // plant touches while the unknown-caller plant stays ambient.
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::ConfirmUnreadable);
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&coordinator, &spec)
            .expect_err("a member refusal among ambient refusals fails the qb check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::ConfirmUnreadable,
            }),
            "the qb check fails with the typed member refusal"
        );
        Ok(())
    }

    /// F1 declared-loss twin (r16b-q3 shape): the scenario's declared
    /// member loss (E execs, so its ExecChanged refusal is expected)
    /// is excused by exact (caller, loss) match beside ambient churn.
    #[test]
    fn join_refused_aggregate_with_declared_loss_passes_q3() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 2 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        // The member is a live admission (the test's own pid) with
        // its caller declared; the unknown-caller plant stays ambient.
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: vec![DeclaredLoss {
                member,
                loss: AttributionLoss::ExecChanged,
                incarnations: vec![caller],
            }],
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        let passed = joint_quiet_gate::assert(&coordinator, &spec)?;
        assert_eq!(
            passed.exemptions,
            [(
                "caller generation join refused".to_string(),
                reason.to_string()
            )],
            "the declared member loss is excused with the ambient row"
        );
        Ok(())
    }

    /// F1 adverse twin (r16b-q3 shape): an undeclared member refusal
    /// fails even when a declared loss is present, and a member
    /// refusing with a different loss than declared fails too: the
    /// declaration excuses exactly its pair.
    #[test]
    fn join_refused_aggregate_with_undeclared_member_fails_q3() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed, 1 generation_changed"
                .into(),
            budget: None,
            units: None,
        });
        // One member (the test's own pid) across two incarnations: the
        // declared first is excused, the undeclared second fails.
        let pid = std::process::id();
        let first = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let (_, _) = coordinator
            .adapter_mut()
            .retire_for_exec_handoff(first, 200)
            .expect("the live caller retires with its pin");
        let second = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 300)?;
        let member = controlled_member(&coordinator, pid)?;
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: vec![DeclaredLoss {
                member,
                loss: AttributionLoss::ExecChanged,
                incarnations: vec![first],
            }],
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        coordinator.record_join_refusal_for_test(first, AttributionLoss::ExecChanged);
        coordinator.record_join_refusal_for_test(second, AttributionLoss::GenerationChanged);
        coordinator.registry_mut().publish();
        let error = joint_quiet_gate::assert(&coordinator, &spec)
            .expect_err("an undeclared member refusal fails the q3 check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::GenerationChanged,
            }),
            "the q3 check fails with the typed member refusal"
        );
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 generation_changed"
                .into(),
            budget: None,
            units: None,
        });
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: vec![DeclaredLoss {
                member,
                loss: AttributionLoss::ExecChanged,
                incarnations: vec![caller],
            }],
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::GenerationChanged);
        coordinator.registry_mut().publish();
        let error = joint_quiet_gate::assert(&coordinator, &spec)
            .expect_err("a member refusing with an undeclared loss fails the q3 check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::GenerationChanged,
            }),
            "the q3 check fails with the typed member refusal"
        );
        Ok(())
    }

    /// J1 (Devin dv2 F2 port): a refusal filed against a retired
    /// incarnation of a controlled member still fails the gate. The
    /// old per-incarnation `CallerId` match read it as ambient churn;
    /// the generation key (I10-I11) touches the member's live
    /// successor instead. Setup mirrors the review repro: admit,
    /// `retire_for_exec_handoff`, admit the retained successor, then
    /// plant against the retired first incarnation.
    #[test]
    fn join_gate_fails_for_retired_member_incarnation() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        let pid = std::process::id();
        let first = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let (_, pin) = coordinator
            .adapter_mut()
            .retire_for_exec_handoff(first, 200)
            .expect("the live caller retires with its pin");
        let mut detected = || Some(300u64);
        let second = coordinator
            .adapter_mut()
            .admit_retained_successor(pid, pin, ImageAuthority::ScanPinned, 250, &mut detected)
            .map_err(|failure| anyhow::anyhow!("{}", failure.reason))?;
        assert_eq!(
            coordinator.adapter().live_id(pid),
            Some(second),
            "the member binds the live successor, not the retired first incarnation"
        );
        let member = controlled_member(&coordinator, pid)?;
        coordinator.record_join_refusal_for_test(first, AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&coordinator, &spec)
            .expect_err("a refusal against the retired incarnation fails the gate");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::ExecChanged,
            }),
            "the gate fails with the typed member refusal"
        );
        Ok(())
    }

    /// J2 (I11 ambient by pid): a refusal for another pid passes, even
    /// when both its start times equal the member's: the pid alone
    /// proves ambient.
    #[test]
    fn join_check_passes_for_another_pid() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1002,
            admitted_start_time: Some(7001),
            collected_start_time: Some(7001),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Ok(()),
            "a refusal for another pid is ambient churn"
        );
    }

    /// J3 (I11 ambient by generation): same pid, both start times
    /// known and both different from the member's: passes (pid reuse
    /// with a new generation is not the member).
    #[test]
    fn join_check_passes_when_both_start_times_differ() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: Some(7002),
            collected_start_time: Some(7003),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Ok(()),
            "both sides known-different proves ambient"
        );
    }

    /// N3 twin (J3 variant): same pid with one side equal to the
    /// member's start time and the other known-different fails: one
    /// known-different side is not enough, both must differ.
    #[test]
    fn join_check_fails_when_one_start_time_matches() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: Some(7001),
            collected_start_time: Some(7002),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 1001,
                loss: AttributionLoss::ExecChanged,
            }),
            "one equal side is never ambient"
        );
    }

    /// J4a (I11 unknown is not ambient): same pid with an unknown
    /// admitted start time fails, even though the collected side is
    /// known-different.
    #[test]
    fn join_check_fails_when_admitted_start_time_is_unknown() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: None,
            collected_start_time: Some(7002),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 1001,
                loss: AttributionLoss::ExecChanged,
            }),
            "an unknown admitted side is never ambient"
        );
    }

    /// J4b (I11 unknown is not ambient): same pid with an unknown
    /// collected start time fails, even though the admitted side is
    /// known-different.
    #[test]
    fn join_check_fails_when_collected_start_time_is_unknown() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: Some(7002),
            collected_start_time: None,
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 1001,
                loss: AttributionLoss::ExecChanged,
            }),
            "an unknown collected side is never ambient"
        );
    }

    /// J5 (I12 declared exact): the declared `(member, loss,
    /// incarnations)` excuses exactly its triple. E + `ExecChanged` on
    /// `e_pre` passes and on `e_post` passes; on a third incarnation
    /// fails; E + `GenerationChanged` fails; another member +
    /// `ExecChanged` fails.
    #[test]
    fn join_check_declared_loss_matches_exactly() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let e = ControlledMember {
            pid: 500,
            start_time: Some(5000),
        };
        let d = ControlledMember {
            pid: 501,
            start_time: Some(5001),
        };
        let members = [e, d];
        let (e_pre, e_post, e_third) = (CallerId(21), CallerId(22), CallerId(23));
        let declared = [DeclaredLoss {
            member: e,
            loss: AttributionLoss::ExecChanged,
            incarnations: vec![e_pre, e_post],
        }];
        let pose = |caller: CallerId,
                    pid: u32,
                    start: u64,
                    incarnation: Option<u32>,
                    loss: AttributionLoss| {
            JoinRefusalPose {
                caller,
                pid,
                admitted_start_time: Some(start),
                collected_start_time: Some(start),
                incarnation,
                loss,
            }
        };
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_pre,
                    500,
                    5000,
                    Some(0),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Ok(()),
            "the declared pre-exec incarnation is excused"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_post,
                    500,
                    5000,
                    Some(1),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Ok(()),
            "the declared post-exec incarnation is excused"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_third,
                    500,
                    5000,
                    Some(2),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 500,
                loss: AttributionLoss::ExecChanged,
            }),
            "a third incarnation is not declared"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_pre,
                    500,
                    5000,
                    Some(0),
                    AttributionLoss::GenerationChanged
                )],
                &members,
                &declared,
            ),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 500,
                loss: AttributionLoss::GenerationChanged,
            }),
            "an undeclared loss kind is not excused"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_pre,
                    501,
                    5001,
                    Some(0),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 501,
                loss: AttributionLoss::ExecChanged,
            }),
            "another member is not the declared one"
        );
    }

    /// J6 (I13 fail-closed; the old untyped twin, strengthened): a
    /// join-refused row with no typed per-caller evidence fails with
    /// `UntypedJoinRefusal` instead of excusing blindly. Live rows
    /// always carry recordings (same loop files both); a bare row
    /// means the evidence is missing, never ambient churn.
    #[test]
    fn join_refused_aggregate_without_typed_evidence_fails() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::RegistryGap;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![ControlledMember {
                pid: 1001,
                start_time: Some(7001),
            }],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&coordinator, &spec)
            .expect_err("a row without typed evidence fails fail-closed");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::UntypedJoinRefusal),
            "the gate fails with the typed untyped refusal"
        );
        Ok(())
    }

    /// N9: the adverse tail accepts only its planted member refusal.
    /// The gate passes on a join row with ambient churn; then an
    /// unexempted loss gap lands, so the tail's gate run fails at the
    /// quiet stage for another reason while the tail's own plant is
    /// ambient too. The tail must fail (not mistake any error for its
    /// plant): a tail that accepts any `Err` returns `Ok` here.
    #[test]
    fn adverse_tail_rejects_non_member_gate_failure() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0), ambient against
        // the hand-held member, so the normal gate passes.
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![ControlledMember {
                pid: 1001,
                start_time: Some(7001),
            }],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let passed = joint_quiet_gate::assert(&coordinator, &spec)?;
        // An unexempted loss gap lands after the pass: the tail's
        // gate run fails at the quiet stage, and the tail's own
        // plant (unknown caller) is ambient too.
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "n9 unexempted loss".into(),
            reason: "probe".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let tail = joint_quiet_gate::adverse_tail(
            &mut coordinator,
            &spec,
            passed,
            CallerId(99),
            AttributionLoss::ExecChanged,
        );
        assert!(
            tail.is_err(),
            "the tail rejects a gate failure that is not its planted member refusal"
        );
        Ok(())
    }

    /// The stopped-edge verdict accepts exactly the lane stop's disclosure
    /// over the pre-stop count, and nothing else: every failure twin
    /// (not lossy, a non-stop loss, an extra reason, a changed count,
    /// historical-only returns, saturation, a stray `NoCalls`) fails.
    #[test]
    fn stopped_edge_accepts_only_the_stop_disclosure() {
        use crate::discovery::caller_registry::instance_input::InstanceReason::{
            CaptureStopped, NoCalls, OutOfOrderReturn, SemanticLoss,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        use std::collections::BTreeSet;
        let edge = StoppedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        let stop = BTreeSet::from([SemanticLoss, CaptureStopped]);
        assert!(check_stopped_edge(&edge, true, &stop, Some(12), 0, false).is_ok());
        assert!(check_stopped_edge(&edge, false, &stop, Some(12), 0, false).is_err());
        let loss_only = BTreeSet::from([SemanticLoss]);
        assert!(check_stopped_edge(&edge, true, &loss_only, Some(12), 0, false).is_err());
        let cause_only = BTreeSet::from([CaptureStopped]);
        assert!(check_stopped_edge(&edge, true, &cause_only, Some(12), 0, false).is_err());
        let extra = BTreeSet::from([SemanticLoss, CaptureStopped, OutOfOrderReturn]);
        assert!(check_stopped_edge(&edge, true, &extra, Some(12), 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(11), 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(13), 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, None, 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(12), 1, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(12), 0, true).is_err());
        let stray = BTreeSet::from([NoCalls, SemanticLoss, CaptureStopped]);
        assert!(check_stopped_edge(&edge, true, &stray, Some(12), 0, false).is_err());
        // An edge that attributed nothing before the stop keeps NoCalls.
        let silent = StoppedEdge {
            api_returns: None,
            ..edge
        };
        assert!(check_stopped_edge(&silent, true, &stray, None, 0, false).is_ok());
        assert!(check_stopped_edge(&silent, true, &stop, None, 0, false).is_err());
        assert!(check_stopped_edge(&silent, true, &stray, Some(1), 0, false).is_err());
    }

    /// A named stopped edge must exist: the stopped variant fails on a
    /// coordinator without it, while the plain check (no stopped edges)
    /// passes on the same coordinator.
    #[test]
    fn stopped_edge_must_exist() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        let coordinator = system_joint_coordinator(&[])?;
        assert!(assert_quiet_twins_except(&coordinator, "t", &[]).is_ok());
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[]).is_ok());
        let edge = StoppedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[edge], &[]).is_err());
        Ok(())
    }

    /// The shed-edge verdict accepts exactly the fault-era shed disclosure
    /// over the checkpoint count, and nothing else: every failure twin
    /// (not lossy, a non-shed loss, an extra reason, a changed count,
    /// historical-only returns, saturation, a stray `NoCalls`) fails.
    #[test]
    fn shed_edge_accepts_only_the_shed_disclosure() {
        use crate::discovery::caller_registry::instance_input::InstanceReason::{
            CaptureStopped, NoCalls, OutOfOrderReturn, SemanticLoss,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        use std::collections::BTreeSet;
        let edge = ShedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        let shed = BTreeSet::from([SemanticLoss]);
        assert!(check_shed_edge(&edge, true, &shed, Some(12), 0, false).is_ok());
        assert!(check_shed_edge(&edge, false, &shed, Some(12), 0, false).is_err());
        let stop = BTreeSet::from([SemanticLoss, CaptureStopped]);
        assert!(check_shed_edge(&edge, true, &stop, Some(12), 0, false).is_err());
        let extra = BTreeSet::from([SemanticLoss, OutOfOrderReturn]);
        assert!(check_shed_edge(&edge, true, &extra, Some(12), 0, false).is_err());
        let empty: BTreeSet<crate::discovery::caller_registry::instance_input::InstanceReason> =
            BTreeSet::new();
        assert!(check_shed_edge(&edge, true, &empty, Some(12), 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(11), 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(13), 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, None, 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(12), 1, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(12), 0, true).is_err());
        let stray = BTreeSet::from([NoCalls, SemanticLoss]);
        assert!(check_shed_edge(&edge, true, &stray, Some(12), 0, false).is_err());
        // An edge that attributed nothing keeps NoCalls.
        let silent = ShedEdge {
            api_returns: None,
            ..edge
        };
        assert!(check_shed_edge(&silent, true, &stray, None, 0, false).is_ok());
        assert!(check_shed_edge(&silent, true, &shed, None, 0, false).is_err());
        assert!(check_shed_edge(&silent, true, &stray, Some(1), 0, false).is_err());
    }

    /// A named shed edge must exist: the shed variant fails on a
    /// coordinator without it, while the plain check (no shed edges)
    /// passes on the same coordinator.
    #[test]
    fn shed_edge_must_exist() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        let coordinator = system_joint_coordinator(&[])?;
        assert!(assert_quiet_twins_except(&coordinator, "t", &[]).is_ok());
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[]).is_ok());
        let edge = ShedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[edge]).is_err());
        Ok(())
    }

    /// The quiet loss twins judge gap labels, never bare file paths: a
    /// hint gap whose subject is a `.so` under a temp dir containing
    /// "loss" passes, while a real loss label still fails — a loss
    /// subject, a label with an embedded path, and a loss reason on a
    /// path subject alike.
    #[test]
    fn quiet_twins_ignore_file_path_subjects_but_keep_loss_labels() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let check = |subject: &str, reason: &str| -> anyhow::Result<()> {
            let mut coordinator = system_joint_coordinator(&[])?;
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: Some(CallerId(0)),
                module: None,
                pid: Some(1),
                subject: subject.into(),
                reason: reason.into(),
                budget: None,
                units: None,
            });
            coordinator.registry_mut().publish();
            assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[])
        };
        assert!(
            check(
                "/var/tmp/p11scope-ws-tmp/h3loss/live-joint-held.so",
                "not mapped in the target",
            )
            .is_ok(),
            "a bare path subject is not a label"
        );
        assert!(
            check("semantic capture loss", "test probe").is_err(),
            "a loss label still fails"
        );
        assert!(
            check(
                "semantic provider file /var/tmp/p11scope-ws-tmp/x.so admission refused",
                "mapping_incomplete",
            )
            .is_err(),
            "a label with an embedded path still fails"
        );
        assert!(
            check(
                "/var/tmp/p11scope-ws-tmp/h3loss/live-joint-held.so",
                "native capture lifecycle evidence loss",
            )
            .is_err(),
            "a loss reason still fails on a path subject"
        );
        Ok(())
    }

    /// The failure diagnosis names the missing edge, every gap, and each
    /// ledger function's verdict without root or a live lane.
    #[test]
    fn exactness_diagnosis_names_edge_gaps_and_verdicts() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(7)),
            module: None,
            pid: None,
            subject: "semantic input refused".into(),
            reason: "slot".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let ledger = script_ledger(&[("C_Initialize", 1), ("C_Sign", 2)]);
        let lines = exactness_diagnosis(&coordinator, 999, "soft-copy.so", &ledger).join("\n");
        assert!(lines.contains("caller never admitted"), "{lines}");
        assert!(lines.contains("semantic input refused"), "{lines}");
        assert!(
            lines.contains("fn=C_Initialize entered=1 semantic"),
            "{lines}"
        );
        assert!(lines.contains("fn=C_Sign entered=2 semantic"), "{lines}");
        assert!(lines.contains("h3 takes="), "{lines}");
        Ok(())
    }

    /// The scope-reason reader demands exactly one published row for
    /// the subject: a missing or ambiguous disclosure fails instead
    /// of silently picking a reason.
    #[test]
    fn scope_reason_demands_one_disclosed_row() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        assert!(disclosed_scope_reason(&coordinator, "selected promotion refused").is_err());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "selected promotion refused".into(),
            reason: "view expired".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        assert_eq!(
            disclosed_scope_reason(&coordinator, "selected promotion refused")?,
            "view expired"
        );
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(3)),
            module: None,
            pid: None,
            subject: "selected promotion refused".into(),
            reason: "manifest unavailable".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        assert!(disclosed_scope_reason(&coordinator, "selected promotion refused").is_err());
        Ok(())
    }

    /// A caller-less scope gap (the promotion refusal) is exempted by
    /// its exact triple like any disclosed population: missing fails,
    /// present skips.
    #[test]
    fn quiet_exemption_excuses_callerless_scope_gap() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::RegistryGap;
        let mut coordinator = system_joint_coordinator(&[])?;
        let exemption = QuietExemption {
            subject: "selected promotion refused",
            reason: "view expired",
            caller: None,
            min: 1,
            max: Some(1),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "selected promotion refused".into(),
            reason: "view expired".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "selected promotion refused",
            reason: "view expired",
            caller: None,
            min: 1,
            max: Some(1),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_ok());
        Ok(())
    }
}

use crate::inventory_promotion::{CaptureId, PromotionEnd, PromotionPair, RequestId};

fn has_gap(coordinator: &InventoryCoordinator<OsProcessSource>, subject: &str) -> bool {
    coordinator
        .registry()
        .gaps()
        .iter()
        .any(|gap| gap.subject == subject)
}

/// Committed gaps plus staged ones: the wind-down records its
/// disclosures staged, visible in `gaps()` only after the next
/// registry publish. Accepting staged here is sound because the
/// qb quiet pins prove the same gaps committed later.
fn has_gap_staged_or_committed(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> bool {
    has_gap(coordinator, subject)
        || coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(staged, _)| staged == subject)
}

/// Reasons of the retained-S1 birth disclosures. With the object-journal
/// marker wired, an observed-call birth installs a Joint feed instead of
/// disclosing its native refusal here.
fn joint_birth_gap_reasons(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
        .map(|gap| gap.reason.clone())
        .collect()
}

/// Pin the wired marker after a publish: no observed-call birth may
/// disclose RowUnreadable (the unwired-marker refusal), so the cells'
/// Joint assertions below run against installed feeds.
fn ensure_joint_birth_marker_wired(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
) -> Result<()> {
    let gaps = joint_birth_gap_reasons(coordinator);
    eprintln!("JOINT_R16 {tag}-births gaps={gaps:?}");
    ensure!(
        !gaps
            .iter()
            .any(|reason| reason == "joint_birth_native_RowUnreadable"),
        "{tag}: an observed-call birth disclosed the unwired marker: {gaps:?}"
    );
    Ok(())
}

/// The semantic-edge census: (pid, module path) pairs. Owner pids resolve
/// through the adapter records (live and retired); unknown callers print
/// numerically.
fn joint_edge_census(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<(u32, String)> {
    let mut census = Vec::new();
    for record in coordinator.registry().instance_semantic_edges() {
        let pid = coordinator
            .adapter()
            .records()
            .find(|caller| caller.id == record.caller)
            .map(|caller| caller.pid)
            .unwrap_or(u32::MAX);
        let path = coordinator
            .registry()
            .module(record.module)
            .map(|module| module.paths.iter().next().cloned().unwrap_or_default())
            .unwrap_or_default();
        census.push((pid, path));
    }
    census.sort();
    census
}

/// R1.6 cell 2: absence and S1Only siblings beside an exec. E execs
/// under native coverage and its successor incarnation is admitted (with
/// its mapped edge) before the semantic lane attaches; then E-post births
/// Joint; C maps only the SoftHSM copy (its unmapped held provider is
/// absence-proven, never a false positive); H holds a semantic call on
/// the held provider so that module genuinely exists in the run; S enters
/// its held call before attach (entries genuinely shed) and returns it
/// late, but the entry-less return is dropped in-kernel before any event,
/// so S stays mapped-but-silent with its admission refusal disclosed:
/// never bound, never an edge, never Joint. Three transactions, one
/// revision each, then a finite stop with joined same-owner cleanup.
/// v0.5.0 runs the S1 branches below (`journal_linked() == false`,
/// pinned by `production_seal_is_not_journal_linked`); the Joint asserts
/// stay behind the flag for 0.6.0.
#[test]
#[ignore = "privileged: live Joint absence and S1Only siblings beside an exec"]
fn privileged_joint_absence_and_s1only_siblings_lp64() -> Result<()> {
    let cell_started = Instant::now();
    let workload = JointWorkload::build()?;
    let release_h = workload.path("release-h");
    let release_s = workload.path("release-s");
    for release in [&release_h, &release_s] {
        let fifo = std::ffi::CString::new(release.to_str().context("release path")?)?;
        // SAFETY: a valid NUL-terminated path.
        ensure!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) } == 0, "mkfifo");
    }
    // S spawns before attach (its entries are genuinely pre-attach)
    // and stays S1-only. E's gen 0 spawns before attach too, but E-post
    // is born after attach by the covered exec, and C/H spawn after the
    // lane attaches, so all three are Joint-birth eligible. E's own
    // go/trig gates open under the native exec drive; C's, H's and
    // E-post's gates open after.
    let go = workload.path("go");
    let go_arg = go.to_str().context("go path")?.to_string();
    let go_e = workload.path("go-e");
    let go_e_arg = go_e.to_str().context("go-e path")?.to_string();
    let trig_e = workload.path("trig-e");
    let trig_e_arg = trig_e.to_str().context("trig-e path")?.to_string();
    let exec_e = workload.path("exec-e");
    let exec_e_arg = exec_e.to_str().context("exec-e path")?.to_string();
    let go_s = workload.path("go-s");
    let go_s_arg = go_s.to_str().context("go-s path")?.to_string();
    let late_e = workload.path("late-e");
    let late_e_arg = late_e.to_str().context("late-e path")?.to_string();
    let held_arg = workload.held.to_str().context("held path")?.to_string();
    let soft_arg = workload
        .soft_copy
        .to_str()
        .context("soft-copy path")?
        .to_string();
    let process_e = workload.spawn(
        "e",
        &[
            "exec",
            "--cell",
            "E",
            "--module",
            &soft_arg,
            "--go",
            &go_e_arg,
            "--trig",
            &trig_e_arg,
            "--execgate",
            &exec_e_arg,
            "--late",
            &late_e_arg,
            "--iters",
            "1",
            "--hold",
        ],
        &[],
    )?;
    let process_s = workload.spawn(
        "s",
        &[
            "a",
            "--cell",
            "S",
            "--module",
            &held_arg,
            "--go",
            &go_s_arg,
            "--release",
            release_s.to_str().context("release-s path")?,
            "--hold",
        ],
        &[],
    )?;
    // S enters its held call before attach; the HELD line plus the
    // post-hoc stamp check prove both entries predate the lane.
    std::fs::write(&go_s, b"")?;
    process_s.wait_for("HELD ", Duration::from_secs(30))?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "joint-r16-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "joint-r16-held.dr37.json",
    )?;
    let mut lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let attach_ns = monotonic_ns();
    // C and H spawn after the lane attaches, so their mappings and
    // calls are Joint-birth eligible. E-post is born after attach by
    // the covered exec below.
    let process_c = workload.spawn(
        "c",
        &[
            "absent", "--cell", "C", "--module", &soft_arg, "--go", &go_arg, "--hold",
        ],
        &[],
    )?;
    let process_h = workload.spawn(
        "h",
        &[
            "a",
            "--cell",
            "H",
            "--module",
            &held_arg,
            "--go",
            &go_arg,
            "--release",
            release_h.to_str().context("release-h path")?,
            "--hold",
        ],
        &[],
    )?;
    // Release C/H (`go`) and E-post's late gate (`late_e`) before the
    // spanning drive: the fixture's gate wait times out after 30 s
    // (live-joint.c `wait_for_file`: 3000 x 10 ms, then it exits), and
    // the 16-pass drive runs past that on a loaded host (47 s with 459
    // processes on the dev host, where C/H died waiting and C was
    // unmapped at the check). Neither gate depends on the drive's
    // phase: the lane is already attached, so C/H/E-post still run
    // under it, and q1 is the first semantic service either way. E's
    // exec gates (go_e/exec/trig) stay pass-gated: the mint needs gen
    // 0's bound image, the EXEC record and gen 1's row in that order.
    std::fs::write(&go, b"")?;
    std::fs::write(&late_e, b"")?;
    // One native drive spans mapping and the exec: run_classic gates the
    // coordinator when the drive ends, so a second drive's passes would
    // refuse while its counter never advances. The binder mints the
    // successor only when a single domain sees gen 0's bound image, the
    // EXEC record and gen 1's later-image row, in that order: rows first
    // read after the EXEC record drains refuse against the pre-exec
    // incarnation, so gen 0's probe must be read and settled before the
    // exec. go_e opens once pass 1 has admitted E; the exec gate opens
    // at pass 8, several passes after gen 0's rows bind; trig_e opens
    // once gen 1 readies (its probe proves the later image). Passes take
    // seconds next to the fixture's milliseconds, so the schedule has
    // wide margins; the post-drive ensures check the mapping, the mint
    // and the successor's mapped edge.
    let e_out = process_e.out.clone();
    let mut go_written = false;
    let mut exec_written = false;
    let mut trig_written = false;
    drive_native_passes_until(&mut coordinator, &mut |passes| {
        if !go_written && passes >= 2 {
            std::fs::write(&go_e, b"")?;
            go_written = true;
        }
        if !exec_written && passes >= 8 {
            std::fs::write(&exec_e, b"")?;
            exec_written = true;
        }
        let text = std::fs::read_to_string(&e_out).unwrap_or_default();
        let readys = text
            .lines()
            .filter(|line| line.starts_with("READY "))
            .count();
        if !trig_written && readys >= 2 {
            std::fs::write(&trig_e, b"")?;
            trig_written = true;
        }
        let exec = text.lines().any(|line| line.starts_with("EXEC "));
        let gen0 = text.lines().any(|line| line.starts_with("GEN0DONE "));
        let trig_done = text.lines().any(|line| line.starts_with("TRIGDONE "));
        eprintln!(
            "JOINT_R16 r16b-exec pass={passes} readys={readys} exec={} gen0={} trig={} trigdone={} xgate={}",
            u8::from(exec),
            u8::from(gen0),
            u8::from(trig_written),
            u8::from(trig_done),
            u8::from(exec_written),
        );
        Ok(passes >= 16)
    })?;
    mapping_diagnosis(
        &coordinator,
        "r16b-drive",
        &[
            ("E", process_e.pid()),
            ("C", process_c.pid()),
            ("S", process_s.pid()),
            ("H", process_h.pid()),
        ],
    );
    for (name, pid) in [
        ("E", process_e.pid()),
        ("C", process_c.pid()),
        ("S", process_s.pid()),
        ("H", process_h.pid()),
    ] {
        ensure!(
            has_mapped_edge(&coordinator, pid),
            "the {name} sibling maps in the spanning drive"
        );
    }
    let caller_s = caller_of(&coordinator, process_s.pid())?;
    let exec_records: Vec<_> = coordinator
        .adapter()
        .records()
        .filter(|record| record.pid == process_e.pid())
        .collect();
    eprintln!(
        "JOINT_R16 r16b-exec admitted records={} live={:?} mapped={}",
        exec_records.len(),
        coordinator
            .adapter()
            .live_id(process_e.pid())
            .map(|id| id.0),
        u8::from(has_mapped_edge(&coordinator, process_e.pid())),
    );
    for record in &exec_records {
        eprintln!(
            "JOINT_R16 r16b-exec record id={:?} incarnation={} lifecycle={:?} retired={}",
            record.id, record.incarnation, record.lifecycle, record.retired
        );
    }
    ensure!(
        exec_records.len() >= 2,
        "the exec minted a new incarnation: {} records",
        exec_records.len()
    );
    ensure!(
        has_mapped_edge(&coordinator, process_e.pid()),
        "the exec successor maps in the spanning drive"
    );

    // E-post, C and H run under the attached lane (`go` and `late_e`
    // opened before the drive, so the fixture's 30 s gate wait cannot
    // expire mid-drive). Both probes ran after attach too: gen 0's
    // sheds (its image is retired at conversion) while gen 1's stages,
    // so the ledger counts the b script plus the gen 1 probe.
    process_e.wait_for("DONE ", Duration::from_secs(60))?;
    process_c.wait_for("DONE ", Duration::from_secs(60))?;
    process_h.wait_for("HELD ", Duration::from_secs(30))?;
    ensure!(
        !process_h.has("RETURNED "),
        "H's held call returned before release"
    );
    let (e_by_fn, e_total, e_bad) = ledger_calls(&process_e.out)?;
    let (c_by_fn, c_total, c_bad) = ledger_calls(&process_c.out)?;
    ensure!(e_bad == 0 && c_bad == 0, "E and C never fail");
    ensure!(e_total > 0 && c_total == 3, "E and C ran their scripts");

    // q1: E-post and C completed, H held, S held pre-attach (its
    // entries shed, contributing nothing). Nothing replays through the
    // missing END(H), not even H's own completed SignInit: the frame
    // gates replay as a whole. S is neither bound nor registered: its
    // entries predate attach and it fired no post-attach probe event,
    // so the kernel minted no task cookie for it; the H0 scan refuses
    // and the refresh mints no receipt. Fail-closed absence, disclosed
    // below — not an upgrade to come.
    let q1_polls = service_to_published(&mut lane, &mut coordinator, true, "r16b-q1")?;
    // Print-only at q1: the frame gates replay as a whole while H is
    // held, so edge presence for E/C at q1 is unpinned.
    s1_feed_check(
        &coordinator,
        "r16b-q1",
        &[
            ("E", process_e.pid(), false),
            ("C", process_c.pid(), false),
            ("H", process_h.pid(), false),
            ("S", process_s.pid(), false),
        ],
    )?;
    let q1_end_ns = monotonic_ns();
    let reduced_q1: u64 = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|record| record.feed.reduced())
        .sum();
    ensure!(reduced_q1 == 0, "r16b-q1: nothing replays while H is held");
    ensure!(
        coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_s),
        "r16b-q1: the pre-attach sibling registers nothing without observed calls"
    );
    ensure!(
        coordinator.semantic_bindings().get(caller_s).is_none(),
        "r16b-q1: the pre-attach sibling stays unbound without a kernel cookie"
    );
    ensure!(
        count_disclosed_gaps(
            &coordinator,
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
            Some(caller_s),
        ) >= 1,
        "r16b-q1: the pre-attach sibling's admission refusal is disclosed"
    );
    let feeds_q1 = coordinator.registry().joint_feeds();
    let receipts_q1 = coordinator
        .registry()
        .pending_joint_receipts_for_test()
        .len();
    eprintln!(
        "JOINT_R16 r16b-q1 polls={q1_polls} feeds={feeds_q1} receipts={receipts_q1} \
         s_bound={} s_refusals={} census={:?}",
        u8::from(coordinator.semantic_bindings().get(caller_s).is_some()),
        count_disclosed_gaps(
            &coordinator,
            "semantic admission deferred",
            "semantic_unavailable:no_receipt",
            Some(caller_s),
        ),
        joint_edge_census(&coordinator),
    );
    ensure_joint_birth_marker_wired(&coordinator, "r16b-q1")?;

    // Release H into q2; S stays held on its own FIFO.
    std::fs::OpenOptions::new().write(true).open(&release_h)?;
    process_h.wait_for("RETURNED ", Duration::from_secs(30))?;
    // DONE lands after the CALLS flush, so the ledger read below sees
    // H's whole pair.
    process_h.wait_for("DONE ", Duration::from_secs(30))?;
    // Capture the EVENTS producer once right after DONE: no fixture CALL
    // can enter the system-wide ring after this watermark, so a consumer
    // that reaches it has consumed every pre-DONE record, all fixture
    // calls included. Ambient FORKs keep arriving, which is exactly why
    // the drain below anchors on this fixed watermark instead of
    // `producer == consumer` read after publication (that never settles
    // under steady churn).
    let target_producer = lane
        .events_drain_producer_for_test()
        .context("r16b-q2: the live EVENTS drain exposes no producer watermark")?;
    let h_enter = ledger_stamp(&process_h.out, "HELD ")?;
    let h_exit = ledger_stamp(&process_h.out, "RETURNED ")?;
    ensure!(
        h_enter < q1_end_ns && q1_end_ns < h_exit,
        "H's hold genuinely spans q1"
    );
    let (h_by_fn, h_total, h_bad) = ledger_calls(&process_h.out)?;
    ensure!(
        h_bad == 0 && h_total == 2,
        "H made exactly SignInit plus its held Sign"
    );
    // Drain to the post-DONE producer watermark before reading the
    // checkpoint: each transaction delivers at most one H0 quantum, so
    // under a fork flood fixture calls buried behind ambient records
    // surface only after several transactions. Every record below the
    // watermark was committed before DONE (so every fixture call is
    // among them), and a logical consumer at or past the watermark has
    // consumed them into the same transaction's finalize. Records that
    // arrive after DONE are deliberately not chased: the system-wide
    // ring has no quiet point under steady ambient churn, and demanding
    // `producer == consumer` here failed every transaction even with an
    // empty fixture backlog. The bound (15 transactions cover a
    // ~15k-record backlog; the heaviest observed flood needed 8) fails
    // loudly, never passes partial. Quiet runs pay nothing: the first
    // transaction already reaches the watermark.
    let q2_polls = {
        let polls = std::cell::Cell::new(0u64);
        let txns = crate::events::drive_until_idle(15, || {
            let tag = if polls.get() == 0 {
                "r16b-q2"
            } else {
                "r16b-q2drain"
            };
            let taken = service_to_published(&mut lane, &mut coordinator, false, tag)?;
            polls.set(polls.get() + taken);
            Ok::<bool, anyhow::Error>(
                lane.events_drain_reached_for_test(target_producer)
                    .is_some_and(|reached| reached),
            )
        })?;
        let Some(txns) = txns else {
            bail!(
                "r16b-q2: EVENTS backlog never reached the post-DONE watermark \
                 {target_producer} within 15 transactions (collected {:?})",
                lane.semantic_stop_call_counts()
            );
        };
        eprintln!(
            "JOINT_R16 r16b-q2 drained txns={txns} polls={} watermark={target_producer}",
            polls.get()
        );
        polls.get()
    };
    s1_feed_check(
        &coordinator,
        "r16b-q2",
        &[
            ("E", process_e.pid(), true),
            ("C", process_c.pid(), true),
            ("H", process_h.pid(), true),
            ("S", process_s.pid(), false),
        ],
    )?;
    let (e_semantic, e_count_only) = ledger_semantic_split(&e_by_fn);
    let (c_semantic, c_count_only) = ledger_semantic_split(&c_by_fn);
    let (h_semantic, h_count_only) = ledger_semantic_split(&h_by_fn);
    let edge_e = joint_edge_snapshot(&coordinator, process_e.pid(), "soft-copy.so")?;
    let edge_c = joint_edge_snapshot(&coordinator, process_c.pid(), "soft-copy.so")?;
    let edge_h = joint_edge_snapshot(&coordinator, process_h.pid(), "live-joint-held.so")?;
    let caller_e = caller_of(&coordinator, process_e.pid())?;
    let caller_c = caller_of(&coordinator, process_c.pid())?;
    let caller_h = caller_of(&coordinator, process_h.pid())?;
    // v0.5.0 seals every production attachment without a journal
    // producer (OD33/R-50): the S1 branches below run, and the Joint
    // asserts stay for the 0.6.0 linked world. The branch selector is
    // trusted: a linked latch with zero installs is the unattributed
    // test default (total shed), not a linked world.
    let joint_world = matches!(joint_branch(&coordinator), JointBranch::Linked);
    eprintln!(
        "JOINT_R16 r16b-q2-linkage latch={} feeds={} joint_world={joint_world}",
        coordinator.registry().journal_linked(),
        coordinator.registry().joint_feeds(),
    );
    if joint_world {
        ensure!(
            edge_e.joint && edge_c.joint && edge_h.joint,
            "E, C and H are Joint"
        );
    } else {
        ensure!(
            !edge_e.joint && !edge_c.joint && !edge_h.joint,
            "E, C and H stay S1-only (unlinked, or unattributed with no installs)"
        );
    }
    let diagnose = |ok: bool, pid: u32, module: &str, by_fn: &BTreeMap<String, u64>| {
        if !ok {
            for line in exactness_diagnosis(&coordinator, pid, module, by_fn) {
                eprintln!("JOINT_R16 r16b-q2-diag {line}");
            }
        }
    };
    diagnose(
        edge_e.api_returns == Some(e_semantic),
        process_e.pid(),
        "soft-copy.so",
        &e_by_fn,
    );
    // E-post (exec-ordering race): attributed, or its miss is disclosed
    // as a named gap — never dropped silently. The strict Joint shape
    // stays for the 0.6.0 linked world.
    let e_attributed = edge_e.api_returns == Some(e_semantic);
    if joint_world {
        diagnose(
            edge_e.reduced == e_semantic,
            process_e.pid(),
            "soft-copy.so",
            &e_by_fn,
        );
        ensure!(
            e_attributed && edge_e.reduced == e_semantic,
            "E-post is exact: {:?}/{} vs semantic {e_semantic} \
             (entered {e_total}, count-only {e_count_only})",
            edge_e.api_returns,
            edge_e.reduced
        );
    } else if !e_attributed {
        let named = count_named_route_gaps(&coordinator, caller_e);
        eprintln!(
            "JOINT_R16 r16b-q2 e_miss api={:?} expected={e_semantic} named_gaps={named}",
            edge_e.api_returns
        );
        ensure!(
            named > 0,
            "E-post calls missed with no named gap (silent drop): {:?} vs semantic {e_semantic}",
            edge_e.api_returns
        );
    }
    diagnose(
        edge_c.api_returns == Some(c_semantic),
        process_c.pid(),
        "soft-copy.so",
        &c_by_fn,
    );
    diagnose(
        edge_h.api_returns == Some(h_semantic),
        process_h.pid(),
        "live-joint-held.so",
        &h_by_fn,
    );
    // Gen 0's mini probe (Initialize, GetSlotList, Finalize) never
    // emits CALLS, but its 3 entered calls shed at conversion (its
    // image is retired) and the lane counts them: they join E's
    // entered side. The probe runs exactly once per schedule.
    let gen0_probes = std::fs::read_to_string(&process_e.out)?
        .lines()
        .filter(|line| line.starts_with("GEN0DONE "))
        .count() as u64;
    ensure!(
        gen0_probes == 1,
        "gen 0 runs its mini probe exactly once: {gen0_probes}"
    );
    eprintln!(
        "JOINT_R16 r16b-q2-gen0 probes={gen0_probes} unledgered_shed={}",
        3 * gen0_probes
    );
    // Uniform reconciliation (release-path §4.3): every entered call
    // of E-post, C and H is attributed, slot-refused or
    // disclosed-shed (S contributes nothing: its entries predate
    // attach and it fired no post-attach event). Subsumes strict
    // per-owner exactness when nothing sheds.
    let api_e = edge_e.api_returns.unwrap_or(0);
    let api_c = edge_c.api_returns.unwrap_or(0);
    let api_h = edge_h.api_returns.unwrap_or(0);
    let slot_by_caller =
        |caller| count_disclosed_gaps(&coordinator, "semantic input refused", "slot", Some(caller));
    let slot_e = slot_by_caller(caller_e);
    let slot_c = slot_by_caller(caller_c);
    let slot_h = slot_by_caller(caller_h);
    let inst_by_caller = |caller| coordinator.registry().instance_calls_refused(caller);
    let inst_e = inst_by_caller(caller_e);
    let inst_c = inst_by_caller(caller_c);
    let inst_h = inst_by_caller(caller_h);
    assert_semantic_reconciled(
        &coordinator,
        lane.shed_calls_disclosed(),
        "r16b-q2",
        &[
            (
                "E",
                e_semantic,
                e_count_only,
                e_total + 3 * gen0_probes,
                api_e,
                slot_e,
                inst_e,
            ),
            (
                "C",
                c_semantic,
                c_count_only,
                c_total,
                api_c,
                slot_c,
                inst_c,
            ),
            (
                "H",
                h_semantic,
                h_count_only,
                h_total,
                api_h,
                slot_h,
                inst_h,
            ),
        ],
    )?;
    if joint_world {
        diagnose(
            edge_c.reduced == c_semantic,
            process_c.pid(),
            "soft-copy.so",
            &c_by_fn,
        );
        ensure!(
            edge_c.reduced == c_semantic,
            "C reduces exactly: {} vs {c_semantic}",
            edge_c.reduced
        );
        diagnose(
            edge_h.reduced == h_semantic,
            process_h.pid(),
            "live-joint-held.so",
            &h_by_fn,
        );
        ensure!(
            edge_h.reduced == h_semantic,
            "H reduces exactly: {} vs {h_semantic}",
            edge_h.reduced
        );
    }
    // E-post completions are exact when its calls attributed (or on the
    // strict linked branch); a disclosed S1 miss skips them.
    if joint_world || e_attributed {
        ensure!(
            edge_e.started == Some(3) && edge_e.completed == Some(3),
            "E-post completions are exact: {:?}/{:?}",
            edge_e.started,
            edge_e.completed
        );
    }
    // Op-level asserts hold per fully attributed owner; a shed owner
    // skips them loudly (the equation above already proved its calls
    // disclosed).
    if api_c == c_semantic {
        ensure!(
            edge_c.started == Some(0) && edge_c.completed == Some(0),
            "C starts no operation: {:?}/{:?}",
            edge_c.started,
            edge_c.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16b-q2 C ops skipped: api {api_c} < sem {c_semantic} (shed, disclosed)"
        );
    }
    if api_h == h_semantic {
        ensure!(
            edge_h.started == Some(1) && edge_h.completed == Some(1),
            "H's sign operation completes exactly: {:?}/{:?}",
            edge_h.started,
            edge_h.completed
        );
    } else {
        eprintln!(
            "JOINT_R16 r16b-q2 H ops skipped: api {api_h} < sem {h_semantic} (shed, disclosed)"
        );
    }
    ensure!(
        coordinator
            .registry()
            .instance_semantic_edges()
            .all(|record| record.caller != caller_s),
        "r16b-q2: the still-held sibling registers nothing"
    );
    // No unmapped object ever gains a positive: every edge pairs its
    // owner with a provider it genuinely mapped.
    let census = joint_edge_census(&coordinator);
    for (pid, path) in &census {
        let held = path.contains("live-joint-held.so");
        let soft = path.contains("soft-copy.so");
        ensure!(
            (*pid == process_h.pid() && held)
                || (*pid != process_h.pid() && *pid != u32::MAX && soft),
            "r16b-q2: no false unmapped positive: {census:?}"
        );
    }
    for (pid, want) in [
        (process_e.pid(), "soft-copy.so"),
        (process_c.pid(), "soft-copy.so"),
        (process_h.pid(), "live-joint-held.so"),
    ] {
        ensure!(
            census
                .iter()
                .any(|(edge_pid, path)| *edge_pid == pid && path.contains(want)),
            "r16b-q2: owner {pid} pairs with {want}: {census:?}"
        );
    }
    eprintln!("JOINT_R16 r16b-q2 polls={q2_polls} census={census:?}");
    let feeds_q2 = coordinator.registry().joint_feeds();
    let receipts_q2 = coordinator
        .registry()
        .pending_joint_receipts_for_test()
        .len();

    // q3: S's late return is kernel-silent. Its entries predate
    // attach, so no START row exists for the held call and the return
    // probe drops it before emitting any event: no kernel record, no
    // task cookie, still no binding, still no edge. S stays
    // mapped-but-silent with its admission refusal disclosed per
    // transaction; it never holds a feed, Joint or otherwise.
    let unknown_before = coordinator
        .registry()
        .keyuse_for_test()
        .evidence()
        .unknown_key_rows;
    std::fs::OpenOptions::new().write(true).open(&release_s)?;
    process_s.wait_for("RETURNED ", Duration::from_secs(30))?;
    // DONE lands after the CALLS flush, so the ledger read below sees
    // S's whole pair.
    process_s.wait_for("DONE ", Duration::from_secs(30))?;
    let s_enter = ledger_stamp(&process_s.out, "HELD ")?;
    let s_exit = ledger_stamp(&process_s.out, "RETURNED ")?;
    ensure!(
        s_enter < attach_ns && attach_ns < s_exit,
        "S's entries predate attach and its return postdates it: {s_enter} {attach_ns} {s_exit}"
    );
    let (_, s_total, s_bad) = ledger_calls(&process_s.out)?;
    ensure!(
        s_bad == 0 && s_total == 2,
        "S entered exactly its held pair"
    );
    let q3_polls = service_to_published(&mut lane, &mut coordinator, false, "r16b-q3")?;
    ensure!(
        coordinator.semantic_bindings().get(caller_s).is_none(),
        "r16b-q3: the pre-attach sibling stays unbound after its silent return"
    );
    ensure!(
        joint_edge_snapshot(&coordinator, process_s.pid(), "live-joint-held.so").is_err(),
        "r16b-q3: the pre-attach sibling registers nothing without observed calls"
    );
    ensure!(
        has_mapped_edge(&coordinator, process_s.pid()),
        "r16b-q3: the pre-attach sibling stays mapped"
    );
    ensure!(
        coordinator.semantic_bindings().get(caller_s).is_none()
            && coordinator
                .registry()
                .instance_semantic_edges()
                .all(|record| record.caller != caller_s),
        "S never holds a feed, Joint or otherwise: no binding, no edge"
    );
    // Each transaction Binding sweeps at most 4 consecutive (caller,
    // object) pairs past the persistent refresh cursor
    // (src/discovery/inventory_coordinator/semantics.rs:1301 `for _ in 0..4`),
    // and q1, the q2 drain transactions and q3 sweep at least once each,
    // so S's refusal floor follows from this cell's actual pair count:
    // full coverage while the universe fits the limit, rotation coverage
    // beyond it. Extra drain transactions only add refusals, so the floor
    // below holds a fortiori. The probe below runs the real
    // sweep (same function, same always-true charge as the Binding path) to
    // measure the universe instead of assuming it; a new fixture pair then
    // lowers the floor instead of failing opaquely. Probing advances the
    // persistent cursor, which is nil while the universe fits the limit
    // (every sweep covers all pairs) and harmless beyond it (no later
    // assert depends on sweep order). The universe is stable across q1-q3:
    // no process exits or spawns between them.
    let mut pairs = BTreeSet::new();
    for probe in 0..8usize {
        let attempts = coordinator.semantic_refresh_attempts(&lane, None, |_| true);
        let mut fresh = false;
        for attempt in &attempts {
            let objects: Vec<_> = lane
                .subset()
                .required()
                .iter()
                .filter(|(object, slots)| {
                    slots.first().copied() == Some(attempt.slot)
                        && attempt.module.as_ref().is_none_or(|module| {
                            lane.subset().proves_provider_module(**object, module)
                        })
                })
                .map(|(object, _)| *object)
                .collect();
            ensure!(
                objects.len() == 1,
                "r16b-q3: the swept refresh pair inverts to one object: {:?}",
                attempt.caller
            );
            fresh |= pairs.insert((attempt.caller, objects[0]));
        }
        if !fresh {
            break;
        }
        ensure!(
            probe + 1 < 8,
            "r16b-q3: the refresh pair universe keeps growing past the probe cap: {pairs:?}"
        );
    }
    let pair_count = pairs.len();
    ensure!(
        pairs.iter().any(|(caller, _)| *caller == caller_s),
        "r16b-q3: S's own pair is swept: {pairs:?}"
    );
    let bindings = 3u64;
    let s_floor: u64 = if pair_count <= 4 {
        bindings
    } else {
        (4 * bindings) / pair_count as u64
    };
    let s_refusals = count_disclosed_gaps(
        &coordinator,
        "semantic admission deferred",
        "semantic_unavailable:no_receipt",
        Some(caller_s),
    );
    ensure!(
        s_refusals >= s_floor,
        "r16b-q3: the pre-attach sibling's admission refusals stay disclosed: \
         {s_refusals} over {pair_count} pairs (floor {s_floor}): {pairs:?}"
    );
    ensure!(
        coordinator.registry().joint_feeds() == feeds_q2,
        "S adds no Joint feed: {} vs {feeds_q2}",
        coordinator.registry().joint_feeds()
    );
    ensure!(
        coordinator
            .registry()
            .pending_joint_receipts_for_test()
            .len()
            == receipts_q2,
        "S installs no Joint receipt"
    );
    let census_q3 = joint_edge_census(&coordinator);
    ensure!(
        census_q3
            .iter()
            .all(|(edge_pid, _)| *edge_pid != process_s.pid()),
        "r16b-q3: S pairs with nothing while kernel-silent: {census_q3:?}"
    );
    let unknown_after = coordinator
        .registry()
        .keyuse_for_test()
        .evidence()
        .unknown_key_rows;
    ensure!(
        unknown_after == unknown_before,
        "S contributes no key facts while kernel-silent: {unknown_before} -> {unknown_after}"
    );
    let receipts = coordinator.registry().pending_joint_receipts_for_test();
    let revision = coordinator.registry().published_revision();
    let observations = coordinator.registry().joint_observations(revision);
    // Trusted branch: a linked latch with zero installs is the
    // unattributed test default (total shed), not a linked world.
    match joint_branch(&coordinator) {
        JointBranch::Linked => {
            ensure!(!receipts.is_empty(), "nonzero observed Joint receipts");
            let aggregates = coordinator.registry().keyuse_for_test().aggregates();
            ensure!(!aggregates.is_empty(), "nonzero observed key receipts");
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Populated,
                "the guarded H9 section populates: {:?} ({})",
                observations.status,
                observations.reason
            );
            ensure!(
                !observations.key_operations.is_empty(),
                "the populated section carries key-operation rows"
            );
        }
        JointBranch::S1 => {
            assert_s1_joint_absence(&coordinator, "r16b-q3", &observations)?;
        }
        JointBranch::Unattributed => {
            ensure!(
                coordinator.registry().joint_feeds() == 0,
                "r16b-q3: unattributed installs no Joint feed"
            );
            ensure!(
                receipts.is_empty(),
                "r16b-q3: unattributed receipts are empty"
            );
            eprintln!(
                "JOINT_R16 r16b-q3-unattributed status={:?} reason={} key_rows={}",
                observations.status,
                observations.reason,
                observations.key_operations.len()
            );
            ensure!(
                observations.status == crate::key_operation_projection::ObsStatus::Unavailable
                    && observations.reason == "bootstrap_unavailable",
                "r16b-q3: unattributed is exactly bootstrap-unavailable: {:?} ({})",
                observations.status,
                observations.reason
            );
        }
    }
    // Slot floors drop to zero: count-only calls shed unrouted when
    // their owner binds late (unobserved calls convert nothing) while
    // the ledger max still pins no-over-refusal; the q2 equation pins
    // the totals. Timing admission/receipt refusals are tolerated;
    // E-post's named miss gaps, printed at q2, stay exempt so the miss
    // path passes disclosed.
    let mut base = vec![
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_e),
            min: 0,
            max: Some(e_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_c),
            min: 0,
            max: Some(c_count_only),
        },
        QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller_h),
            min: 0,
            max: Some(h_count_only),
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_e),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_c),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_h),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic admission deferred",
            reason: "semantic_unavailable:no_receipt",
            caller: Some(caller_s),
            min: s_floor,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: None,
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_e),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_c),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_h),
            min: 0,
            max: None,
        },
        QuietExemption {
            subject: "semantic receipt refused",
            reason: "deadline",
            caller: Some(caller_s),
            min: 0,
            max: None,
        },
    ];
    let mut e_miss_gaps: Vec<(String, String)> = Vec::new();
    if !e_attributed {
        for gap in coordinator.registry().gaps() {
            if gap.caller != Some(caller_e) || gap.subject == "semantic input refused" {
                continue;
            }
            let key = (gap.subject.clone(), gap.reason.clone());
            if !e_miss_gaps.contains(&key) {
                e_miss_gaps.push(key);
            }
        }
    }
    for (subject, reason) in &e_miss_gaps {
        base.push(QuietExemption {
            subject: subject.as_str(),
            reason: reason.as_str(),
            caller: Some(caller_e),
            min: 1,
            max: None,
        });
    }
    // The q3 reads scan retained rows for shed disclosures, so
    // pending aggregates settle first: pending sheds would otherwise
    // hide from the exemption scan and the fault-era gate below
    // (pending carries no reason to check). Later sheds disclose
    // again at the terminal finish; the gate is existence-only and
    // later checks excuse by edge list, never by exact row count.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    // E spawns mode "exec": its ExecChanged join refusal is the
    // scenario's declared loss, excused by exact (member, loss,
    // incarnations) match. Any other member refusal fails: the
    // aggregate excuses ambient churn only. The fused gate (I14)
    // below shares one spec with the declared/adverse tails, so the
    // member list has one source, not three literals that can rot
    // apart.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::sweep_attribution::AttributionLoss;
    let member_s = controlled_member(&coordinator, process_s.pid())?;
    let member_e = controlled_member(&coordinator, process_e.pid())?;
    let member_c = controlled_member(&coordinator, process_c.pid())?;
    let member_h = controlled_member(&coordinator, process_h.pid())?;
    // E execs exactly once: pre- and post-exec incarnations are both
    // legitimate refusal sides, since a stale scan can refuse against
    // either. A third incarnation, or any other loss kind, fails.
    let e_incarnations: Vec<CallerId> = coordinator
        .adapter()
        .records()
        .filter(|record| record.pid == process_e.pid())
        .map(|record| record.id)
        .collect();
    ensure!(
        e_incarnations.len() == 2,
        "E has exactly pre- and post-exec incarnations"
    );
    let declared = vec![DeclaredLoss {
        member: member_e,
        loss: AttributionLoss::ExecChanged,
        incarnations: e_incarnations,
    }];
    // Fault-world shed edges: when a fault era moved and the q2 equation
    // balanced over disclosed fault-era shed, a lossy owner edge carries
    // exactly the shed disclosure (not a stop): excuse it under the
    // strict shed verdict pinned to its q2 count. Only an edge already
    // lossy at the q2 checkpoint may be excused: an edge that became
    // lossy between q2 and q3 is a new loss, not the shed the equation
    // proved. Non-lossy owners and every other edge keep the twins;
    // without a moved era and a fault-era shed row the list stays empty
    // and the check is exactly the quiet one.
    let fault_shed = lane.semantic_era_counts().1 > 0
        && coordinator
            .registry()
            .settled_gaps_for_test()
            .iter()
            .any(|gap| {
                (gap.subject == "semantic calls unrouted"
                    || gap.subject == "semantic calls unrouted from other callers")
                    && gap.reason.contains("fault_era")
            });
    let shed_edges: Vec<ShedEdge> = if fault_shed {
        let module_soft = module_of(&coordinator, "soft-copy.so")?;
        let module_held = module_of(&coordinator, "live-joint-held.so")?;
        [
            (caller_e, module_soft, edge_e.api_returns, edge_e.lossy),
            (caller_c, module_soft, edge_c.api_returns, edge_c.lossy),
            (caller_h, module_held, edge_h.api_returns, edge_h.lossy),
        ]
        .into_iter()
        .filter(|(_caller, _module, _api_returns, lossy)| *lossy)
        .map(|(caller, module, api_returns, _lossy)| ShedEdge {
            caller,
            module,
            api_returns,
        })
        .collect()
    } else {
        Vec::new()
    };
    eprintln!(
        "JOINT_R16 r16b-q3 fault_shed={fault_shed} shed_edges={}",
        shed_edges.len()
    );
    let spec = joint_quiet_gate::QuietGateSpec {
        tag: "r16b-q3",
        base,
        members: vec![member_s, member_e, member_c, member_h],
        declared,
        stopped: Vec::new(),
        shed: shed_edges,
    };
    let passed = joint_quiet_gate::assert(&coordinator, &spec)?;
    eprintln!(
        "JOINT_R16 r16b-q3 polls={q3_polls} revision={revision} feeds={} receipts={} \
         unknown_key={unknown_before}->{unknown_after} s_refusals={s_refusals} \
         pairs={pair_count} floor={s_floor}",
        coordinator.registry().joint_feeds(),
        receipts.len(),
    );

    // Finite stop with joined same-owner cleanup.
    let mut driver = joint_finish_driver(&mut coordinator, lane);
    let _completion = finish_stop_take_mint(&mut driver, "r16b-stop")?;
    drop(driver);
    // J8 declared tail: the scenario's declared losses pass the
    // member check on every declared incarnation. Runs before the
    // adverse plant below (that refusal would fail this check too)
    // and borrows the token the adverse tail then consumes.
    joint_quiet_gate::declared_tail(&mut coordinator, &spec, &passed)?;
    eprintln!("declared tail r16b-q3 ok");
    // J8 adverse tail: the same spec, a planted undeclared member
    // refusal, and the token the gate returned. Runs after the stop
    // checks, so only this site's wiring can fail it.
    joint_quiet_gate::adverse_tail(
        &mut coordinator,
        &spec,
        passed,
        caller_s,
        AttributionLoss::GenerationChanged,
    )?;
    eprintln!("adverse tail r16b-q3 ok");
    drop(process_e);
    drop(process_c);
    drop(process_s);
    drop(process_h);
    eprintln!(
        "JOINT_R16 r16b-stop elapsed_s={}",
        cell_started.elapsed().as_secs()
    );
    ensure!(
        cell_started.elapsed() < Duration::from_secs(300),
        "the cell stops finite"
    );
    Ok(())
}

/// Exit-churn ledger: a live System-scope joint capture over a
/// short-lived-process loop records at least 4,096 leader exits with
/// no ledger overflow, retiring behind ring-drain proofs. Each round
/// spawns 384 exits before servicing (1.5x the retire floor, so a
/// healthy frame proves), and the loop ends once 4,096 exits are
/// recorded. Typed asserts from equality: zero overflow skips,
/// `Proven >= 4`, `OverDelivered == 0`, final proof not
/// `Undelivered`. Root BPF lane, serial.
#[test]
#[ignore = "privileged: exit-order ledger survives exit churn"]
fn privileged_exit_order_ledger_survives_exit_churn() -> Result<()> {
    use crate::discovery::engine::{EXIT_ORDER_LEDGER_OVERFLOW_REASON, ExitOrderRingProof};
    use anyhow::Context as _;
    use std::time::{Duration, Instant};
    let cell_started = Instant::now();
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "exit-churn-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "exit-churn-held.dr37.json",
    )?;
    let mut lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let mut spawned = 0u64;
    let mut rounds = 0u64;
    let recorded = loop {
        for _ in 0..384 {
            let mut child = std::process::Command::new("/bin/true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("spawn churn")?;
            child.wait().context("reap churn")?;
            spawned += 1;
        }
        service_to_published(&mut lane, &mut coordinator, false, "exit-churn")?;
        rounds += 1;
        let recorded = coordinator.exit_order_recorded_total_for_test();
        if recorded >= 4_096 {
            break recorded;
        }
        ensure!(
            cell_started.elapsed() < Duration::from_secs(300),
            "only {recorded} exits recorded after {spawned} spawns"
        );
    };
    let tally = coordinator.exit_order_ring_proof_tally_for_test();
    let last = coordinator.exit_order_ring_proof_last_for_test();
    let overflows = coordinator
        .object_skips_for_test()
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery refresh"
                && skip.reason == EXIT_ORDER_LEDGER_OVERFLOW_REASON
        })
        .count();
    eprintln!(
        "EXIT_CHURN recorded={recorded} spawned={spawned} rounds={rounds} proven={} \
         over_delivered={} undelivered={} last={last:?} overflows={overflows} elapsed_s={}",
        tally.proven,
        tally.over_delivered,
        tally.undelivered,
        cell_started.elapsed().as_secs(),
    );
    ensure!(overflows == 0, "the ledger overflowed under churn");
    ensure!(tally.proven >= 4, "too few proven drains: {}", tally.proven);
    ensure!(
        tally.over_delivered == 0,
        "accounting fault under churn: {}",
        tally.over_delivered
    );
    ensure!(
        !matches!(last, ExitOrderRingProof::Undelivered { .. }),
        "final proof undelivered: {last:?}"
    );
    ensure!(
        cell_started.elapsed() < Duration::from_secs(300),
        "the cell stops finite"
    );
    Ok(())
}

/// Joint init latches the lane's journal linkage from its drain
/// producers before any traffic or birth: a linked lane reads
/// `bootstrap_unavailable` at first publication and stages no gap;
/// an unlinked lane reads `journal_unavailable` plus the one O0
/// `joint_journal_unavailable` lane disclosure (O6-2 §6). Root BPF
/// lane, serial.
#[test]
#[ignore = "privileged: joint init latches producer linkage before traffic"]
fn privileged_joint_init_latches_producer_linkage() -> Result<()> {
    use anyhow::Context as _;
    let workload = JointWorkload::build()?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-latch-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-latch-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        let mut coordinator =
            system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
        refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft.clone(), manifest_held.clone()],
            "KEY_OPS_LATCH",
        )?;
    } else {
        let mut coordinator =
            system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
        // Linked attach without init (mirrors
        // `start_joint_lane_with_journal` up to the init call), so the
        // twin can model the production unlatched default first: test
        // registries default latched, which would prove nothing.
        coordinator.set_semantic_manifests(vec![manifest_soft.clone(), manifest_held.clone()]);
        let attach_subset = coordinator
            .prepare_semantic_subset()
            .subset
            .context("the attach subset prepares")?;
        let convert_subset = coordinator
            .prepare_semantic_subset()
            .subset
            .context("the conversion subset prepares")?;
        let scope = Scope::System;
        let spec = crate::attach::journal::JournalSpec { key_sizes: false };
        let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
            attach_subset,
            convert_subset,
            &scope,
            crate::attach::BackendSelection::Auto,
            Some(&spec),
        )
        .map_err(|refusal| anyhow::anyhow!("linked live lane attaches: {refusal}"))?;
        ensure!(lane.is_live(), "the lane owns its live session");
        coordinator.registry_mut().note_journal_linked(false);
        lane.initialize_joint(&mut coordinator)
            .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
        ensure!(lane.has_joint_machine(), "the machine initializes live");
        let registry = coordinator.registry();
        ensure!(
            registry.journal_linked(),
            "init latches the linked lane before any traffic"
        );
        let observations = registry.joint_observations(registry.published_revision());
        ensure!(
            observations.reason == "bootstrap_unavailable",
            "a linked lane reads bootstrap at first publication: {}",
            observations.reason
        );
        assert_init_stages_no_birth_gap(registry, "linked");
        eprintln!("KEY_OPS_LATCH linked latch=true reason=bootstrap_unavailable");
        drop(lane);
    }
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let lane = start_joint_lane(&mut coordinator, vec![manifest_soft, manifest_held])?;
    let registry = coordinator.registry();
    ensure!(
        !registry.journal_linked(),
        "init leaves the unlinked lane unlatched"
    );
    let observations = registry.joint_observations(registry.published_revision());
    ensure!(
        observations.reason == "journal_unavailable",
        "an unlinked lane reads journal_unavailable: {}",
        observations.reason
    );
    assert_init_stages_unlinked_disclosure(registry);
    eprintln!("KEY_OPS_LATCH unlinked latch=false reason=journal_unavailable");
    drop(lane);
    Ok(())
}

/// The unlinked init stages exactly the one lane disclosure: the
/// O0 `joint_journal_unavailable` row, and no per-birth gap.
fn assert_init_stages_unlinked_disclosure(
    registry: &crate::discovery::caller_registry::CallerRegistry,
) {
    let staged = registry.staged_scope_gaps_for_test();
    assert!(
        !staged
            .iter()
            .any(|(subject, _)| subject == "Joint birth unavailable; retained S1"),
        "unlinked: init stages no retained-S1 gap"
    );
    assert_eq!(
        staged
            .iter()
            .filter(|(_, reason)| reason == "joint_journal_unavailable")
            .count(),
        1,
        "unlinked: init stages exactly one lane disclosure: {staged:?}"
    );
}

/// The linked init latch stages no gap: it only arms the label the
/// first birth disclosure will carry.
fn assert_init_stages_no_birth_gap(
    registry: &crate::discovery::caller_registry::CallerRegistry,
    which: &str,
) {
    let staged = registry.staged_scope_gaps_for_test();
    assert!(
        !staged
            .iter()
            .any(|(subject, _)| subject == "Joint birth unavailable; retained S1"),
        "{which}: init stages no retained-S1 gap"
    );
    assert!(
        !staged
            .iter()
            .any(|(_, reason)| reason == "joint_journal_unavailable"),
        "{which}: init stages no unlinked gap"
    );
}

/// The run's `--provider-info` flag threads through the real open
/// path into program loads: with the flag off the opened lane
/// verified exactly the 12 usage programs; with it on, all 15.
/// Any hardcoding or dropped forwarding between the coordinator
/// read and the verifier fails one arm. (P0 carries no INFO
/// programs, so both arms pin 12 there.)
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
#[ignore = "root-owned live BPF lane; provider-info flag threads through the real open path"]
fn privileged_open_native_lane_threads_provider_info_to_program_loads() -> Result<()> {
    for (requested, expected) in [(false, 12), (true, 15)] {
        let mut coordinator = InventoryCoordinator::new(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )?;
        coordinator.set_provider_info_requested(requested);
        let lane = open_native_lane(
            CaptureMode::Native,
            crate::attach::BackendSelection::Auto,
            Scope::System,
            &mut coordinator,
        )?
        .context("the native lane opens")?;
        let count = lane
            .capture_for_test()
            .loaded_program_count_for_test()
            .context("the lane holds a prepared capture")?;
        ensure!(
            count == expected,
            "requested={requested}: verified {count} programs, want {expected}"
        );
        drop(lane);
    }
    Ok(())
}
