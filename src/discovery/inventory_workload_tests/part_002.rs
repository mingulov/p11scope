
fn harness() -> Harness {
    Harness::new(RegistryLimits::default_limits()).unwrap()
}

struct WorkloadWorker {
    child: std::process::Child,
    reaped: bool,
}

impl Drop for WorkloadWorker {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: Command::process_group(0) created this worker's own
            // group. Its unreaped leader reserves the identity until wait.
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
            let _ = self.child.wait();
        }
    }
}

struct WorkloadWorkerResult {
    pid: u32,
    result: Result<String, String>,
}

fn run_workload_worker(mode: &str, timeout: std::time::Duration) -> WorkloadWorkerResult {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().unwrap();
    let stdout_path = dir.path().join("stdout");
    let stderr_path = dir.path().join("stderr");
    let nonce = dir.path().file_name().unwrap().to_str().unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "discovery::inventory_workload::tests::workload_fd_worker",
            "--exact",
            "--nocapture",
        ])
        .env("P11SCOPE_WORKLOAD_FD_WORKER", mode)
        .env("P11SCOPE_WORKLOAD_FD_NONCE", nonce)
        .env("P11SCOPE_WORKLOAD_RSS_WORKER", "1")
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&stdout_path).unwrap())
        .stderr(std::fs::File::create(&stderr_path).unwrap())
        .process_group(0)
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut owned = WorkloadWorker {
        child,
        reaped: false,
    };
    let result = (|| {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
            // SAFETY: valid output for the retained child; do not reap before
            // checking completion, so failed workers retain group custody.
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid,
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(format!("worker wait failed: {error}"));
                }
            } else {
                // SAFETY: zero-initialized output, filled by successful waitid.
                let info = unsafe { info.assume_init() };
                if unsafe { info.si_pid() } == pid as i32 {
                    let stdout = std::fs::read_to_string(&stdout_path).unwrap();
                    let stderr = std::fs::read_to_string(&stderr_path).unwrap();
                    if info.si_code != libc::CLD_EXITED || unsafe { info.si_status() } != 0 {
                        return Err(format!("worker failed:\n{stdout}\n{stderr}"));
                    }
                    let marker = format!("WORKLOAD_FD_DONE {mode} {nonce} {pid}");
                    if stdout.lines().filter(|line| *line == marker).count() != 1 {
                        return Err(format!(
                            "worker completion marker missing:\n{stdout}\n{stderr}"
                        ));
                    }
                    let status = owned.child.wait().map_err(|error| error.to_string())?;
                    owned.reaped = true;
                    assert!(status.success());
                    return Ok(stdout);
                }
            }
            if std::time::Instant::now() >= deadline {
                let stdout = std::fs::read_to_string(&stdout_path).unwrap();
                return Err(format!("worker deadline expired:\n{stdout}"));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    })();
    drop(owned);
    WorkloadWorkerResult { pid, result }
}

fn assert_workload_worker_reaped(pid: u32) {
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: non-consuming, non-signaling check after our child guard settled.
    assert_eq!(
        unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

fn isolated_workload(mode: &str) {
    let outcome = run_workload_worker(mode, std::time::Duration::from_secs(60));
    assert_workload_worker_reaped(outcome.pid);
    assert!(outcome.result.is_ok(), "{}", outcome.result.unwrap_err());
}

#[test]
fn workload_fd_worker() {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;

    let Ok(mode) = std::env::var("P11SCOPE_WORKLOAD_FD_WORKER") else {
        return;
    };
    let nonce = std::env::var("P11SCOPE_WORKLOAD_FD_NONCE").unwrap();
    println!("WORKLOAD_FD_START {mode} {nonce} {}", std::process::id());
    std::io::stdout().flush().unwrap();
    match mode.as_str() {
        "admission" => inject_admission_failures(),
        "mutation" => inject_provider_mutation(),
        "mutation-uninitialized" => inject_provider_mutation_case(false, false),
        "mutation-hinted" => inject_provider_mutation_case(true, true),
        "discovery-loss" => inject_discovery_loss(),
        "churn" => run_churn_storm(),
        "shutdown" => interrupt_shutdown(),
        "rss" => workload_rss_worker(),
        "h3-combined" => h3_combined_workload(),
        // Owned-pidfd accounting runs here, in a private process: the
        // census observes /proc/self/fd, which a concurrent lib test
        // can pollute with its own pidfds for our sleepers (a census
        // read 2 with zero held here; a unit read 36 after one owner).
        // A pidfd for one of our pids in this worker is ours by
        // construction, so the exact counts keep their meaning.
        "owner-growth-257" => grow_native_owners_to_257(),
        "owner-growth-failure" => inject_native_owner_growth_failure(),
        "pidfd-census" => owned_pidfd_census_classifier(),
        "system-sweep-release" => system_sweep_releases_its_pins(),
        "oracle-clean" => {
            let owned_directory = std::fs::File::open("/proc/self/fd").unwrap();
            let scope = FdScope::open("isolated clean baseline");
            assert!(scope.before.contains_key(&owned_directory.as_raw_fd()));
            for fd in scope.before.keys() {
                // SAFETY: query a borrowed descriptor without changing ownership.
                assert!(unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0);
            }
            scope.assert_delta(0);
            let accounted = std::fs::File::open("/dev/zero").unwrap();
            scope.assert_delta(1);
            drop(accounted);
            scope.assert_delta(0);
        }
        "oracle-owned-replacement" => {
            use std::os::unix::fs::FileExt as _;

            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("provider");
            let staging = dir.path().join("staging");
            std::fs::write(&path, b"old").unwrap();
            std::fs::write(&staging, b"new").unwrap();
            let original = std::fs::File::open(&path).unwrap();
            let fd = original.as_raw_fd();
            let before = FdScope::open("before owned replacement");
            std::fs::rename(&staging, &path).unwrap();
            let scope = FdScope::open("after owned replacement");
            let old = &before.before[&fd];
            let retained = &scope.before[&fd];
            assert_eq!(
                (old.dev, old.ino, old.mode, old.rdev, old.pidfd_target),
                (
                    retained.dev,
                    retained.ino,
                    retained.mode,
                    retained.rdev,
                    retained.pidfd_target,
                )
            );
            assert_eq!(old.link, path);
            assert_eq!(
                retained.link,
                PathBuf::from(format!("{} (deleted)", path.display()))
            );
            assert_ne!(old, retained, "the oracle still checks the link annotation");
            let mut bytes = [0; 3];
            assert_eq!(original.read_at(&mut bytes, 0).unwrap(), bytes.len());
            assert_eq!(&bytes, b"old");
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            scope.assert_delta(0);
        }
        "oracle-retained" => {
            let scope = FdScope::open("isolated retained File");
            let retained = std::fs::File::open("/dev/zero").unwrap();
            scope.assert_delta(0);
            std::hint::black_box(&retained);
        }
        "oracle-duplicate" => {
            let baseline = std::fs::File::open("/dev/null").unwrap();
            let scope = FdScope::open("isolated retained duplicate");
            let retained = baseline.try_clone().unwrap();
            scope.assert_delta(0);
            std::hint::black_box(&retained);
        }
        "oracle-compensated" => {
            let foreign = std::fs::File::open("/dev/null").unwrap();
            let scope = FdScope::open("isolated compensated retention");
            let retained = std::fs::File::open("/dev/zero").unwrap();
            drop(foreign);
            scope.assert_delta(0);
            std::hint::black_box(&retained);
        }
        "oracle-replaced" => {
            let original = std::fs::File::open("/dev/null").unwrap();
            let original_fd = original.as_raw_fd();
            let scope = FdScope::open("isolated distinct resource replacement");
            drop(original);
            let replacement = std::fs::File::open("/dev/zero").unwrap();
            assert_eq!(replacement.as_raw_fd(), original_fd);
            scope.assert_delta(0);
            std::hint::black_box(&replacement);
        }
        "missing-marker" => return,
        "deadline" => std::thread::sleep(std::time::Duration::from_secs(60)),
        _ => panic!("unknown workload worker mode: {mode}"),
    }
    println!("WORKLOAD_FD_DONE {mode} {nonce} {}", std::process::id());
}

#[test]
fn workload_fd_oracle_detects_retention_and_distinct_resource_replacement() {
    isolated_workload("oracle-clean");
    for (mode, reason) in [
        ("oracle-retained", "FD delta"),
        ("oracle-duplicate", "FD delta"),
        ("oracle-replaced", "baseline FD"),
    ] {
        let outcome = run_workload_worker(mode, std::time::Duration::from_secs(10));
        assert_workload_worker_reaped(outcome.pid);
        let error = outcome
            .result
            .expect_err("unaccounted resource must refuse");
        assert!(error.contains(reason), "{mode}: {error}");
    }
}

#[test]
fn workload_fd_oracle_measures_after_owned_atomic_replacement() {
    isolated_workload("oracle-owned-replacement");
}

#[test]
fn workload_fd_worker_requires_execution_and_reaps_failures() {
    for (mode, reason) in [
        ("unknown", "unknown workload worker mode"),
        ("missing-marker", "worker completion marker missing"),
        ("deadline", "worker deadline expired"),
    ] {
        let outcome = run_workload_worker(mode, std::time::Duration::from_secs(2));
        assert_workload_worker_reaped(outcome.pid);
        let error = outcome.result.expect_err("invalid execution must refuse");
        assert!(error.contains(reason), "{mode}: {error}");
        assert!(
            error.contains("WORKLOAD_FD_START"),
            "worker must execute: {error}"
        );
    }
}

#[test]
fn workload_fd_deadline_guard_terminates_an_acknowledged_descendant() {
    use crate::process::PidPin;
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    use std::time::{Duration, Instant};

    struct Descendant(PidPin);
    impl Drop for Descendant {
        fn drop(&mut self) {
            // The retained original pidfd provides independent cleanup even
            // when a negative control breaks the worker's group termination.
            let _ = self.0.send_signal(libc::SIGKILL);
            let exited = self.0.wait_ready(Some(Duration::from_secs(5)));
            eprintln!(
                "WORKLOAD_DESCENDANT_CLEANUP pid={} exited={exited:?}",
                self.0.pid()
            );
        }
    }
    let child = std::process::Command::new("sh")
        .args([
            "-c",
            "sleep 60 & descendant=$!; printf '%s\\n' \"$descendant\"; wait \"$descendant\"",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .process_group(0)
        .die_with_parent()
        .spawn()
        .unwrap();
    let mut worker = WorkloadWorker {
        child,
        reaped: false,
    };
    let worker_pid = worker.child.id();
    let acquired = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut output = worker.child.stdout.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut acknowledgement = Vec::new();
        while !acknowledgement.ends_with(b"\n") {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero() && acknowledgement.len() < 32);
            assert!(
                crate::discovery::test_subject::poll_fd(output.as_raw_fd(), remaining).unwrap()
            );
            let mut byte = [0];
            output.read_exact(&mut byte).unwrap();
            acknowledgement.push(byte[0]);
        }
        let pid: u32 = std::str::from_utf8(&acknowledgement)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let pin = PidPin::open(pid).unwrap();
        pin.pidfd().expect("the control retains an original pidfd");
        pin.probe_signal_authority().unwrap();
        // SAFETY: observe the acknowledged child while its owning worker and
        // group leader are still retained, without sending any numeric signal.
        assert_eq!(unsafe { libc::getpgid(pid as i32) }, worker_pid as i32);
        eprintln!("WORKLOAD_DESCENDANT_READY leader={worker_pid} descendant={pid}");
        Descendant(pin)
    }));
    let descendant = match acquired {
        Ok(descendant) => descendant,
        Err(panic) => {
            // SAFETY: setup failed before independent pin custody; the exact
            // newly created group leader is still owned and unreaped here.
            unsafe { libc::kill(-(worker_pid as i32), libc::SIGKILL) };
            std::panic::resume_unwind(panic);
        }
    };
    assert!(
        !descendant
            .0
            .wait_ready(Some(Duration::from_millis(20)))
            .unwrap(),
        "a live descendant must survive to the bounded deadline"
    );
    // Exercise the same guard used when run_workload_worker reaches its
    // deadline; its separate launcher control covers that error branch.
    drop(worker);
    assert_workload_worker_reaped(worker_pid);
    assert!(
        descendant
            .0
            .wait_ready(Some(Duration::from_secs(2)))
            .unwrap(),
        "worker cleanup left its acknowledged descendant alive"
    );
}

#[test]
fn workload_fd_workers_preserve_mutation_under_parent_churn_and_concurrent_rss() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct Churn {
        stop: std::sync::Arc<AtomicBool>,
        worker: Option<std::thread::JoinHandle<std::io::Result<()>>>,
    }
    impl Drop for Churn {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let cycles = std::sync::Arc::new(AtomicU64::new(0));
    let worker_stop = stop.clone();
    let worker_cycles = cycles.clone();
    let mut churn = Churn {
        stop,
        worker: Some(std::thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                let file = std::fs::File::open("/dev/null")?;
                let sockets = std::os::unix::net::UnixStream::pair()?;
                std::hint::black_box((&file, &sockets));
                worker_cycles.fetch_add(1, Ordering::AcqRel);
                std::thread::yield_now();
            }
            Ok(())
        })),
    };
    let before = cycles.load(Ordering::Acquire);
    let (mutation, rss) = std::thread::scope(|scope| {
        let mutation =
            scope.spawn(|| run_workload_worker("mutation", std::time::Duration::from_secs(60)));
        let rss = scope.spawn(|| run_workload_worker("rss", std::time::Duration::from_secs(60)));
        (mutation.join().unwrap(), rss.join().unwrap())
    });
    churn.stop.store(true, Ordering::Release);
    churn.worker.take().unwrap().join().unwrap().unwrap();
    let after = cycles.load(Ordering::Acquire);
    assert!(
        after > before,
        "parent FD churn must execute during worker lifetime"
    );
    assert_workload_worker_reaped(mutation.pid);
    assert_workload_worker_reaped(rss.pid);
    let mutation = mutation.result.unwrap();
    let rss = rss.result.unwrap();
    let directory = |output: &str| {
        output
            .lines()
            .find_map(|line| line.strip_prefix("WORKLOAD_MUTATION_DIR "))
            .unwrap()
            .to_string()
    };
    let mutation_dir = directory(&mutation);
    let rss_dir = directory(&rss);
    assert_ne!(
        mutation_dir, rss_dir,
        "concurrent invocations own distinct fixtures"
    );
    assert!(!Path::new(&mutation_dir).exists());
    assert!(!Path::new(&rss_dir).exists());
    assert!(rss.contains("WORKLOAD_RSS_HWM_BYTES "));
    eprintln!(
        "WORKLOAD_FD_CONTROL parent_churn_cycles={} mutation_dir={} rss_dir={}",
        after - before,
        mutation_dir,
        rss_dir
    );
}

fn limited(
    callers: usize,
    modules: usize,
    edges: usize,
    gaps: usize,
    endpoints: usize,
    semantic: usize,
) -> Harness {
    Harness::new(RegistryLimits::new(callers, modules, edges, gaps, endpoints, semantic).unwrap())
        .unwrap()
}

/// E-test-style fixture build: compile one C source with gcc into the
/// test tmp dir.
fn gcc(dir: &Path, out: &str, source: &Path, args: &[&str], libs: &[&str]) -> PathBuf {
    let bin = dir.join(out);
    let mut cmd = std::process::Command::new("gcc");
    cmd.args(args).arg("-o").arg(&bin).arg(source).args(libs);
    assert!(
        cmd.status().unwrap().success(),
        "gcc failed for {out}: {cmd:?}"
    );
    bin
}

fn wait_for(path: &Path, what: &str) {
    for _ in 0..300 {
        if std::fs::metadata(path).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("fixture {what} never arrived: {}", path.display());
}

/// Kills the owned fixture child on drop, so a failed assert cannot
/// leak a sleeper.
struct ChildReaper(std::process::Child);

impl Drop for ChildReaper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Scripted guard over owned fixtures: every presented identity checks
/// exact (the pids are owned sleepers, never the host's tasks).
struct AcceptAllImages;

impl ImageGuard for AcceptAllImages {
    fn check(&mut self, _: &crate::process::ProcessView, _: BoundImage) -> ImageCheck {
        ImageCheck::Exact
    }
}

/// One stable scripted domain for this module's owner images; a fresh
/// domain per call would break equality for the wrong reason.
fn owner_domain() -> NativeDomainId {
    static DOMAIN: std::sync::OnceLock<NativeDomainId> = std::sync::OnceLock::new();
    *DOMAIN.get_or_init(NativeDomainId::mint)
}

fn owner_image(pid: u32) -> BoundImage {
    BoundImage::scripted(owner_domain(), u64::from(pid) + 1, 7).unwrap()
}

// ---------------------------------------------------------------------------
// A1: fill to capacity per resource, plus one combined workload.
// ---------------------------------------------------------------------------

#[test]
fn scale_fill_callers_to_capacity_with_exact_ledger() {
    let spec = ScaleSpec {
        name: "fill-callers",
        callers: DEFAULT_MAX_CALLERS,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 1000,
    };
    let mut harness = harness();
    let events = harness.stage_scale(&spec);
    assert_eq!(events.len(), DEFAULT_MAX_CALLERS);
    assert!(
        events
            .iter()
            .all(|event| matches!(event, CallerEvent::Admitted { .. })),
        "every scripted pid admits below the cap"
    );
    let receipt = harness.commit();
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    // One past the cap: the adapter refuses with a named gap while the
    // 4096 retained incarnations stay intact.
    let now = harness.now_ns();
    harness
        .source()
        .spawn(1000 + DEFAULT_MAX_CALLERS as u32, 9999);
    let observed: BTreeSet<u32> = (0..=DEFAULT_MAX_CALLERS)
        .map(|index| 1000 + index as u32)
        .collect();
    let overflow = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(overflow.len(), 1);
    match &overflow[0] {
        CallerEvent::AdmitFailed { pid, budget, .. } => {
            assert_eq!(*pid, 1000 + DEFAULT_MAX_CALLERS as u32);
            let refusal = budget.expect("caller overflow names its budget");
            assert_eq!(
                (refusal.resource, refusal.limit, refusal.requested),
                ("callers", DEFAULT_MAX_CALLERS, DEFAULT_MAX_CALLERS + 1)
            );
        }
        other => panic!("expected a budget refusal, got {other:?}"),
    }
    harness
        .coordinator_mut()
        .apply_reconcile_events(&overflow, now);
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: DEFAULT_MAX_CALLERS as u64,
            modules: 1,
            edges: DEFAULT_MAX_CALLERS as u64,
            endpoints: 4,
            callers_refused: 1,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    // Adapter and registry agree on the caller census.
    assert_eq!(
        harness.coordinator().registry().caller_count(),
        DEFAULT_MAX_CALLERS
    );
    // The refusal gap names resource, limit, and requested.
    let gap = &document["gaps"][0];
    assert_eq!(gap["subject"], "caller admission failed");
    assert_eq!(gap["budget"]["resource"], "callers");
    assert_eq!(gap["budget"]["limit"], DEFAULT_MAX_CALLERS);
    assert_eq!(gap["budget"]["requested"], DEFAULT_MAX_CALLERS + 1);
    // Old evidence intact: the first incarnation still maps its module.
    assert_eq!(document["callers"][0]["id"], "c0");
    assert_eq!(document["callers"][0]["lifecycle"], "mapped");
    assert_eq!(document["edges"][0]["mapping"]["state"], "mapped");
}

#[test]
fn scale_fill_modules_to_capacity_with_exact_ledger() {
    let spec = ScaleSpec {
        name: "fill-modules",
        callers: 1,
        modules: DEFAULT_MAX_MODULES,
        edges_per_caller: DEFAULT_MAX_MODULES,
        endpoints_per_module: 4,
        first_pid: 2000,
    };
    let mut harness = harness();
    harness.stage_scale(&spec);
    harness.commit();
    // One module past the cap: the mapping drops with a named gap while
    // the retained catalog stays intact.
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(2000).unwrap();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        2000,
        scale_module_info(DEFAULT_MAX_MODULES, 4),
        now,
    );
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: DEFAULT_MAX_MODULES as u64,
            edges: DEFAULT_MAX_MODULES as u64,
            endpoints: (DEFAULT_MAX_MODULES * 4) as u64,
            callers_refused: 0,
            modules_refused: 1,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    let gap = &document["gaps"][0];
    assert_eq!(gap["subject"], "module capacity exhausted");
    assert_eq!(gap["budget"]["resource"], "modules");
    assert_eq!(gap["budget"]["limit"], DEFAULT_MAX_MODULES);
    assert_eq!(gap["budget"]["requested"], DEFAULT_MAX_MODULES + 1);
    assert_eq!(document["modules"].as_array().unwrap().len(), 4096);
    assert_eq!(document["modules"][0]["id"], "m0");
}

#[test]
fn scale_fill_edges_to_capacity_with_exact_ledger() {
    let spec = ScaleSpec {
        name: "fill-edges",
        callers: 128,
        modules: 256,
        edges_per_caller: 256,
        endpoints_per_module: 4,
        first_pid: 3000,
    };
    assert_eq!(spec.layout().len(), DEFAULT_MAX_EDGES);
    let mut harness = harness();
    harness.stage_scale(&spec);
    let receipt = harness.commit();
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    // One edge past the cap: a new caller mapping a new module is
    // refused on edges (both other budgets have headroom) with the old
    // 32768 intact.
    let now = harness.now_ns();
    harness.source().spawn(4000, 4242);
    let observed: BTreeSet<u32> = [4000].into_iter().collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 1);
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    let caller = harness.coordinator().adapter().live_id(4000).unwrap();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        4000,
        scale_module_info(256, 4),
        now,
    );
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 129,
            modules: 257,
            edges: DEFAULT_MAX_EDGES as u64,
            endpoints: (257 * 4) as u64,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 1,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    let gap = &document["gaps"][0];
    assert_eq!(gap["subject"], "edge capacity exhausted");
    assert_eq!(gap["budget"]["resource"], "edges");
    assert_eq!(gap["budget"]["limit"], DEFAULT_MAX_EDGES);
    assert_eq!(gap["budget"]["requested"], DEFAULT_MAX_EDGES + 1);
}

#[test]
fn scale_combined_caps_all_resources_with_exact_ledger() {
    // 4096 callers × 8 striped modules: every resource at its cap in one
    // workload (32768 edges, 4096 distinct modules, 16384 endpoints).
    let spec = ScaleSpec {
        name: "combined-caps",
        callers: DEFAULT_MAX_CALLERS,
        modules: DEFAULT_MAX_MODULES,
        edges_per_caller: 8,
        endpoints_per_module: 4,
        first_pid: 5000,
    };
    let layout = spec.layout();
    assert_eq!(layout.len(), DEFAULT_MAX_EDGES);
    let touched: BTreeSet<usize> = layout.iter().map(|(_, module)| *module).collect();
    assert_eq!(touched.len(), DEFAULT_MAX_MODULES);
    let mut harness = harness();
    harness.stage_scale(&spec);
    harness.commit();
    // One past every cap: caller, module, and edge refusals each name
    // their resource while the retained snapshot stays whole.
    let now = harness.now_ns();
    harness
        .source()
        .spawn(5000 + DEFAULT_MAX_CALLERS as u32, 7777);
    let observed: BTreeSet<u32> = [5000 + DEFAULT_MAX_CALLERS as u32].into_iter().collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 1);
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    let caller = harness.coordinator().adapter().live_id(5000).unwrap();
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        5000,
        scale_module_info(DEFAULT_MAX_MODULES, 4),
        now,
    );
    // Caller c0 maps modules m0..m7; m8 is retained but unmapped by c0,
    // so this mapping refuses on edges, not modules.
    harness.coordinator_mut().registry_mut().note_mapping(
        caller,
        5000,
        scale_module_info(8, 4),
        now,
    );
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: DEFAULT_MAX_CALLERS as u64,
            modules: DEFAULT_MAX_MODULES as u64,
            edges: DEFAULT_MAX_EDGES as u64,
            endpoints: (DEFAULT_MAX_MODULES * 4) as u64,
            callers_refused: 1,
            modules_refused: 1,
            edges_refused: 1,
            endpoints_refused: 0,
            gaps: Some(3),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    let subjects: Vec<&str> = document["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["subject"].as_str().unwrap())
        .collect();
    assert_eq!(
        subjects,
        [
            "caller admission failed",
            "module capacity exhausted",
            "edge capacity exhausted"
        ]
    );
}

// ---------------------------------------------------------------------------
// A2: the t7 cardinalities as inventory projections, plus 257 native owners.
// ---------------------------------------------------------------------------

/// One t7-cardinality projection: the attach-level family covers these
/// endpoint counts; the inventory side renders the exact caller, module,
/// and edge counts from scripted staging at the same cardinalities.
fn t7_projection(name: &'static str, callers: usize, modules: usize, first_pid: u32) {
    let spec = ScaleSpec {
        name,
        callers,
        modules,
        edges_per_caller: modules,
        endpoints_per_module: 4,
        first_pid,
    };
    let mut harness = harness();
    harness.stage_scale(&spec);
    let receipt = harness.commit();
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    let document = harness.render();
    let ledger = spec.expected_ledger();
    assert!(
        ledger.endpoints > 512,
        "the projection carries >512 endpoints"
    );
    assert_ledger(&document, &ledger);
    assert_settled(&document, 0);
}

#[test]
fn inventory_projection_at_t7_cardinality_4097() {
    // 17 × 241: the attach-level n4097 as 4097 inventory edges.
    t7_projection("t7-4097", 17, 241, 20_000);
}

#[test]
fn inventory_projection_at_t7_cardinality_6530() {
    // 10 × 653: the attach-level 6530 union as 6530 inventory edges.
    t7_projection("t7-6530", 10, 653, 21_000);
}

#[test]
fn inventory_projection_at_t7_cardinality_8192() {
    // 32 × 256: the attach-level n8192 as 8192 inventory edges.
    t7_projection("t7-8192", 32, 256, 22_000);
}

#[test]
fn native_owner_growth_to_257_over_owned_sleepers() {
    // The owned-pidfd census observes /proc/self/fd: it runs in a
    // private worker, never beside concurrent lib tests.
    isolated_workload("owner-growth-257");
}
