//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Phase 4 breadth tests: scale, budgets, failure injection, churn,
//! shutdown, and honest history — every workload through the ONE harness
//! (`super`), every expectation an exact ledger over the real JSON path.

use super::*;
use crate::attach::Scope;
use crate::attach::capture::NativeDomainId;
use crate::capacity::{AttachCost, InventoryBudget};
use crate::discovery::caller_registry::{
    AdmissionState, CallerEvent, CallerId, DEFAULT_MAX_CALLERS, DEFAULT_MAX_EDGES,
    DEFAULT_MAX_MODULES, ImageAuthority, ModuleInfo, ModuleKey, OsProcessSource, RegistryLimits,
};
use crate::discovery::engine::inventory::{ImageCheck, ImageGuard, UnavailableImageGuard};
use crate::discovery::engine::inventory_coordinator::{
    InventoryCoordinator, InventoryScope, JoinRefusalPose,
};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::native_binding::BoundImage;
use crate::discovery::sweep_attribution::AttributionLoss;
use crate::fixture_guard::DieWithParent as _;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
#[path = "inventory_workload_tests_oracle.rs"]
mod oracle;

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

/// 257 native owners through the real growth path, run in the
/// `owner-growth-257` worker with its owned-pidfd accounting.
fn grow_native_owners_to_257() {
    // 257 owned sleepers: the pids behind 257 native owners through the
    // real `open_inventory_owner` growth path.
    let mut children = Vec::new();
    for _ in 0..257 {
        children.push(
            std::process::Command::new("sleep")
                .arg("120")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
    }
    struct Reaper(Vec<std::process::Child>);
    impl Drop for Reaper {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let _reaper = Reaper(children);
    let pids: Vec<u32> = _reaper.0.iter().map(|child| child.id()).collect();
    let owned: BTreeSet<u32> = pids.iter().copied().collect();
    let mut harness = harness();
    let mut guard = AcceptAllImages;
    // Owned-FD accounting, measured never assumed: this private
    // worker owns its fd table, and the census counts only pidfds for
    // these 257 sleepers, so foreign pipes/sockets/eventfds — and
    // pidfds for other pids — cannot move the needle. The first owner
    // establishes the unit cost (one pin fd where the kernel offers
    // pidfds, zero where it falls back), and the remaining 256 must
    // cost exactly 256× that unit — retained by design, never leaked
    // beyond it.
    let now = harness.now_ns();
    let before = count_owned_pidfds_floor(&owned);
    harness.source().spawn(pids[0], 5000);
    let first = harness
        .coordinator_mut()
        .test_open_native_owner(pids[0], owner_image(pids[0]), &mut guard, now)
        .unwrap();
    let unit = count_owned_pidfds_floor(&owned).saturating_sub(before);
    assert!(unit <= 1, "one owner retains at most one fd, got {unit}");
    for (index, pid) in pids.iter().enumerate().skip(1) {
        harness.source().spawn(*pid, 5000 + index as u64);
        harness
            .coordinator_mut()
            .test_open_native_owner(*pid, owner_image(*pid), &mut guard, now)
            .unwrap();
    }
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        before + 257 * unit,
        "257 owners retain exactly the accounted pins"
    );
    assert!(harness.coordinator().owner_of(first).is_some());
    harness.advance(10);
    // One shared module for all 257 callers: 257 native edges.
    let now = harness.now_ns();
    for pid in &pids {
        let caller = harness.coordinator().adapter().live_id(*pid).unwrap();
        harness.coordinator_mut().registry_mut().note_mapping(
            caller,
            *pid,
            scale_module_info(0, 4),
            now,
        );
    }
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 257,
            modules: 1,
            edges: 257,
            endpoints: 4,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(0),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    for caller in document["callers"].as_array().unwrap() {
        assert_eq!(
            caller["image"]["authority"], "native_exact",
            "every grown caller carries native authority",
        );
    }
}

/// Direct pidfd_open for the census classifier below, mirroring
/// `crate::process`'s private opener. `None` where the kernel lacks
/// pidfds (the fallback shape).
fn pidfd_open_test(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: Linux pidfd_open takes scalar pid/flags, returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if fd < 0 {
        return None;
    }
    // SAFETY: the syscall returned a live fd this test owns.
    Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[test]
fn system_sweep_releases_its_pidfd_pins_on_drop() {
    // The owned-pidfd census runs in private workers because concurrent
    // system sweeps transiently pin every live process, ours included.
    // This is the release side of that premise: a real system-scope
    // discovery pins the fresh sleepers while its engine lives, and
    // dropping the engine returns the census to zero. Private worker: no
    // other sweep can pin these sleepers here.
    isolated_workload("system-sweep-release");
}

/// The system-sweep release workload, run in the `system-sweep-release`
/// worker.
fn system_sweep_releases_its_pins() {
    let mut reapers = Vec::new();
    for _ in 0..2 {
        reapers.push(ChildReaper(
            std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .unwrap(),
        ));
    }
    let owned: BTreeSet<u32> = reapers.iter().map(|reaper| reaper.0.id()).collect();
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        0,
        "nothing pins the fresh sleepers yet"
    );
    let live = std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
        })
        .count();
    let args = crate::cli::CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::System,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        // Under-cap: the sweep admits every live process, both sleepers
        // included, with headroom for processes born meanwhile.
        max_scan_pids: Some(live + 256),
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: crate::attach::BackendSelection::default(),
        count_internal_calls: false,
    };
    let engine =
        crate::discovery::engine::Engine::discover(&args, &crate::attach::Scope::System, None)
            .expect("system-scope discovery");
    let held = count_owned_pidfds_floor(&owned);
    assert!(
        held >= owned.len(),
        "the live system engine pins every fresh sleeper (non-vacuous premise), held {held}"
    );
    drop(engine);
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        0,
        "a dropped system engine releases every pin it took"
    );
}

#[test]
fn owned_pidfd_census_counts_only_owned_pidfds() {
    // The owned-pidfd census observes /proc/self/fd: it runs in a
    // private worker, never beside concurrent lib tests.
    isolated_workload("pidfd-census");
}

/// The owned-pidfd classifier, run in the `pidfd-census` worker.
/// Two owned sleepers behind the census; nothing else in this private
/// process pins them, so the owned count is exactly what this workload
/// opens itself.
fn owned_pidfd_census_classifier() {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    let mut reapers = Vec::new();
    for _ in 0..2 {
        reapers.push(ChildReaper(
            std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .unwrap(),
        ));
    }
    let owned: BTreeSet<u32> = reapers.iter().map(|reaper| reaper.0.id()).collect();
    assert_eq!(owned.len(), 2);
    assert_eq!(
        count_owned_pidfds(&owned),
        0,
        "nothing pins the fresh sleepers yet"
    );
    // Foreign FD shapes never move the owned needle: a pipe, a
    // socketpair, and an eventfd stay open for the rest of the test.
    let mut pipe_fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe(pipe_fds.as_mut_ptr()) },
        0,
        "pipe opens"
    );
    // SAFETY: `pipe` returned two live fds this test owns.
    let (_pipe_read, _pipe_write) = unsafe {
        (
            OwnedFd::from_raw_fd(pipe_fds[0]),
            OwnedFd::from_raw_fd(pipe_fds[1]),
        )
    };
    let mut sock_fds = [0; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sock_fds.as_mut_ptr()) },
        0,
        "socketpair opens"
    );
    // SAFETY: `socketpair` returned two live fds this test owns.
    let (_sock_a, _sock_b) = unsafe {
        (
            OwnedFd::from_raw_fd(sock_fds[0]),
            OwnedFd::from_raw_fd(sock_fds[1]),
        )
    };
    let eventfd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    assert!(eventfd >= 0, "eventfd opens");
    // SAFETY: `eventfd` returned a live fd this test owns.
    let _event = unsafe { OwnedFd::from_raw_fd(eventfd) };
    assert_eq!(
        count_owned_pidfds(&owned),
        0,
        "foreign pipes/sockets/eventfds are not owned pidfds"
    );
    match pidfd_open_test(std::process::id()) {
        None => {
            // No pidfd_open on this kernel: the fallback shape pins the
            // census at zero — nothing can count as an owned pidfd.
            assert_eq!(count_owned_pidfds(&owned), 0);
        }
        Some(foreign) => {
            assert_eq!(
                count_owned_pidfds(&owned),
                0,
                "a pidfd for a foreign pid is not owned"
            );
            let first = pidfd_open_test(*owned.iter().next().unwrap())
                .expect("an owned pid opens where self did");
            assert_eq!(
                count_owned_pidfds(&owned),
                1,
                "a pidfd for an owned pid counts exactly once"
            );
            drop(first);
            assert_eq!(
                count_owned_pidfds(&owned),
                0,
                "closing the pin releases the count"
            );
            drop(foreign);
        }
    }
    assert_eq!(count_owned_pidfds(&owned), 0);
}

/// The attach path at t7 scale is privileged-only: these cells run the
/// real attach preparation at N endpoints (the BPF load fails loudly
/// with EPERM outside the privileged lane) and then prove the inventory
/// projection renders the exact caller/module/edge counts at the same
/// cardinality. Controller lanes run them; implementer lanes record
/// them unrun.
fn attach_projection(n: u64, callers: usize, modules: usize, first_pid: u32) {
    let cost = AttachCost::for_endpoints(n);
    assert_eq!(cost.links, n);
    assert_eq!(cost.program_loads, 2);
    let budget = InventoryBudget::new(n, 8 * n).expect("8N inventory payload");
    assert_eq!(budget.payload_bytes(), 8 * n);
    let prepared = crate::attach::PreparedInventory::prepare(
        Scope::System,
        budget,
        crate::attach::AttachBackend::Multi,
        false,
    )
    .expect("the privileged lane prepares inventory attach at scale");
    assert_eq!(
        prepared.endpoint_capacity().get(),
        n as u32,
        "attach prepared exactly N endpoints"
    );
    drop(prepared);
    let spec = ScaleSpec {
        name: "attach-projection",
        callers,
        modules,
        edges_per_caller: modules,
        endpoints_per_module: 4,
        first_pid,
    };
    assert_eq!(spec.layout().len() as u64, n);
    let mut harness = harness();
    harness.stage_scale(&spec);
    harness.commit();
    let document = harness.render();
    assert_ledger(&document, &spec.expected_ledger());
    assert_settled(&document, 0);
}

#[test]
#[ignore = "controller lane: privileged BPF load plus attach-scale projection at 4097 endpoints"]
fn privileged_inventory_attach_projection_n4097() {
    attach_projection(4097, 17, 241, 30_000);
}

#[test]
#[ignore = "controller lane: privileged BPF load plus attach-scale projection at 6530 endpoints"]
fn privileged_inventory_attach_projection_n6530() {
    attach_projection(6530, 10, 653, 31_000);
}

#[test]
#[ignore = "controller lane: privileged BPF load plus attach-scale projection at 8192 endpoints"]
fn privileged_inventory_attach_projection_n8192() {
    attach_projection(8192, 32, 256, 32_000);
}

// ---------------------------------------------------------------------------
// A3: one combined workload beyond 6530 edges.
// ---------------------------------------------------------------------------

#[test]
fn combined_workload_beyond_6530_edges_with_exact_ledger() {
    // 200 × 40 = 8000 (caller, module) edges: the inventory-level
    // counterpart of the attach-level 6530 union — same number family,
    // both sides proven, no unit conflation.
    let spec = ScaleSpec {
        name: "beyond-6530",
        callers: 200,
        modules: 40,
        edges_per_caller: 40,
        endpoints_per_module: 16,
        first_pid: 40_000,
    };
    assert_eq!(spec.layout().len(), 8000);
    let mut harness = harness();
    harness.stage_scale(&spec);
    harness.commit();
    let document = harness.render();
    let ledger = spec.expected_ledger();
    assert_eq!(
        (
            ledger.callers,
            ledger.modules,
            ledger.edges,
            ledger.endpoints
        ),
        (200, 40, 8000, 640)
    );
    assert_ledger(&document, &ledger);
    assert_settled(&document, 0);
}

// ---------------------------------------------------------------------------
// B: separate budgets, named refusal, evidence intact.
// ---------------------------------------------------------------------------

/// One scripted module with full admission control, for budget tests.
fn module_info(index: usize, admission: AdmissionState, endpoints: Option<usize>) -> ModuleInfo {
    let path = format!("/budget/b{index}.so");
    ModuleInfo {
        path: path.clone(),
        key: ModuleKey::physical(
            8,
            2,
            200_000 + index as u64,
            Some(format!("bsha{index:06}")),
            &path,
        ),
        double_loaded: false,
        build_id: None,
        identity_source: Some("workload".into()),
        admission,
        admission_class: Some("exact".into()),
        admission_endpoints: endpoints,
        admission_reasons: Vec::new(),
    }
}

#[test]
fn separate_budgets_refuse_by_name_without_erasing_evidence() {
    // Caller budget: 4 retained, the 5th refused at admission.
    let mut callers = limited(4, 64, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "budget-callers",
        callers: 4,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 60_000,
    };
    callers.stage_scale(&spec);
    callers.commit();
    let now = callers.now_ns();
    callers.source().spawn(60_004, 1111);
    let observed: BTreeSet<u32> = [60_004].into_iter().collect();
    let events = callers.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    callers
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    callers.commit();
    let document = callers.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 4,
            modules: 1,
            edges: 4,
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
    assert_eq!(document["budgets"]["callers"]["limit"], 4);
    let gap = &document["gaps"][0];
    assert_eq!(gap["budget"]["resource"], "callers");
    assert_eq!(gap["budget"]["limit"], 4);
    assert_eq!(gap["budget"]["requested"], 5);
    // The text summary carries the refusal too.
    let text = crate::inventory::render_text_with_verbosity(
        callers.coordinator(),
        "workload",
        0,
        now,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains("(budget callers: limit 4, requested 5)"),
        "text refusal names resource, limit, requested:\n{text}"
    );

    // Module budget: 2 retained, the 3rd refused.
    let mut modules = limited(64, 2, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "budget-modules",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 61_000,
    };
    modules.stage_scale(&spec);
    modules.commit();
    let now = modules.now_ns();
    let caller = modules.coordinator().adapter().live_id(61_000).unwrap();
    modules.coordinator_mut().registry_mut().note_mapping(
        caller,
        61_000,
        module_info(2, AdmissionState::Admitted, Some(4)),
        now,
    );
    modules.commit();
    let document = modules.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 2,
            edges: 2,
            endpoints: 8,
            callers_refused: 0,
            modules_refused: 1,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    assert_eq!(document["gaps"][0]["budget"]["resource"], "modules");

    // Edge budget: 2 retained, the 3rd refused (module budget has room).
    let mut edges = limited(64, 64, 2, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "budget-edges",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 62_000,
    };
    edges.stage_scale(&spec);
    edges.commit();
    let now = edges.now_ns();
    let caller = edges.coordinator().adapter().live_id(62_000).unwrap();
    edges.coordinator_mut().registry_mut().note_mapping(
        caller,
        62_000,
        module_info(7, AdmissionState::Admitted, Some(4)),
        now,
    );
    edges.commit();
    let document = edges.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 3,
            edges: 2,
            endpoints: 12,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 1,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    assert_eq!(document["gaps"][0]["budget"]["resource"], "edges");
    assert_eq!(document["gaps"][0]["budget"]["requested"], 3);

    // Endpoint budget: 10 retained, a module costing past it refused
    // while the retained catalog and its edges stay.
    let mut endpoints = limited(64, 64, 64, 64, 10, 64);
    let spec = ScaleSpec {
        name: "budget-endpoints",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 63_000,
    };
    endpoints.stage_scale(&spec);
    endpoints.commit();
    let now = endpoints.now_ns();
    let caller = endpoints.coordinator().adapter().live_id(63_000).unwrap();
    endpoints.coordinator_mut().registry_mut().note_mapping(
        caller,
        63_000,
        module_info(9, AdmissionState::Admitted, Some(4)),
        now,
    );
    endpoints.commit();
    let document = endpoints.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 2,
            edges: 2,
            endpoints: 8,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 1,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    let gap = &document["gaps"][0];
    assert_eq!(gap["subject"], "endpoint budget exhausted");
    assert_eq!(gap["budget"]["resource"], "endpoints");
    assert_eq!(gap["budget"]["limit"], 10);
    assert_eq!(gap["budget"]["requested"], 12);
    assert_eq!(document["budgets"]["endpoints"]["occupied"], 8);

    // Every budget row carries its own limit, occupancy, and loss
    // counter — including the withheld semantic budget and the
    // retained-history row.
    assert_eq!(document["budgets"]["semantic_state"]["limit"], 64);
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 0);
    assert_eq!(document["budgets"]["semantic_state"]["status"], "withheld");
    assert_eq!(document["budgets"]["semantic_state"]["unknown_edges"], 2);
    assert_eq!(
        document["budgets"]["counters"]["cap"],
        18446744073709551615u64
    );
    assert_eq!(document["budgets"]["counters"]["observed_edges"], 0);
    assert_eq!(document["budgets"]["counters"]["saturated_edges"], 0);
    assert_eq!(document["budgets"]["retained_history"]["limit"], 64);
    assert_eq!(document["budgets"]["retained_history"]["retained"], 1);
    assert_eq!(document["budgets"]["retained_history"]["suppressed"], 0);
}

#[test]
fn endpoint_census_charges_only_admitted_modules() {
    let mut harness = limited(64, 64, 64, 64, 100, 64);
    let now = harness.now_ns();
    let registry = harness.coordinator_mut().registry_mut();
    // Refused, unresolved, and count-less admitted modules cost nothing.
    registry.note_mapping(
        CallerId(0),
        50,
        module_info(0, AdmissionState::Refused, Some(50)),
        now,
    );
    registry.note_mapping(
        CallerId(1),
        51,
        module_info(1, AdmissionState::Unresolved, Some(60)),
        now,
    );
    registry.note_mapping(
        CallerId(2),
        52,
        module_info(2, AdmissionState::Admitted, None),
        now,
    );
    registry.note_mapping(
        CallerId(3),
        53,
        module_info(3, AdmissionState::Admitted, Some(30)),
        now,
    );
    registry.note_mapping(
        CallerId(4),
        54,
        module_info(4, AdmissionState::Admitted, Some(40)),
        now,
    );
    harness.commit();
    assert_eq!(harness.coordinator().registry().endpoints_total(), 70);
    // 70 + 40 exceeds the 100 census: the new module refuses with a
    // named gap and the retained five stay.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        CallerId(5),
        55,
        module_info(5, AdmissionState::Admitted, Some(40)),
        now,
    );
    harness.commit();
    let registry = harness.coordinator().registry();
    assert_eq!(registry.endpoints_total(), 70);
    assert_eq!(registry.module_count(), 5);
    assert_eq!(registry.endpoints_refused(), 1);
    // No render here: these CallerIds were never adapter-admitted (the
    // census rule is registry-level), and the renderer asserts every
    // edge endpoint resolves. The budgets row itself renders in the
    // budget test above.
    assert_eq!(registry.gaps().len(), 1);
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "endpoint budget exhausted");
    let refusal = gap.budget.expect("the refusal names its budget");
    assert_eq!(
        (refusal.resource, refusal.limit, refusal.requested),
        ("endpoints", 100, 110)
    );
}

#[test]
fn counter_saturation_renders_nonzero_in_budgets_census() {
    let mut harness = limited(64, 64, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "counter-saturation",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 63_500,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // One observed batch at the cap: the counter saturates through the
    // normal budgets path, and the census renders it nonzero.
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(63_500).unwrap();
    let key = harness
        .coordinator()
        .registry()
        .modules()
        .next()
        .unwrap()
        .key
        .clone();
    harness
        .coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &key, u64::MAX, now);
    harness.commit();
    let document = harness.render();
    assert_ledger(&document, &spec.expected_ledger());
    assert_settled(&document, 0);
    assert_eq!(document["budgets"]["counters"]["observed_edges"], 1);
    assert_eq!(document["budgets"]["counters"]["saturated_edges"], 1);
    assert_eq!(document["edges"][0]["entries"]["count"], u64::MAX);
    assert_eq!(document["edges"][0]["entries"]["saturated"], true);
}

#[test]
fn refusal_preserves_previously_observed_entry_counts() {
    // One caller, one module, one edge with observed use — then a
    // second caller overflows the caller budget. The refusal names its
    // budget while the frozen entry count stays intact.
    let mut harness = limited(1, 64, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "use-preservation",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 63_600,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(63_600).unwrap();
    let key = harness
        .coordinator()
        .registry()
        .modules()
        .next()
        .unwrap()
        .key
        .clone();
    harness
        .coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &key, 5, now);
    harness.commit();
    // Overflow the caller budget: the second pid refuses at admission
    // while the first stays live (both observed, so no exit).
    let now = harness.now_ns();
    harness.source().spawn(63_601, 2222);
    let observed: BTreeSet<u32> = [63_600, 63_601].into_iter().collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 1);
    match &events[0] {
        CallerEvent::AdmitFailed { pid, budget, .. } => {
            assert_eq!(*pid, 63_601);
            let refusal = budget.expect("caller overflow names its budget");
            assert_eq!(
                (refusal.resource, refusal.limit, refusal.requested),
                ("callers", 1, 2)
            );
        }
        other => panic!("expected a budget refusal, got {other:?}"),
    }
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 1,
            edges: 1,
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
    // Use-preservation: the staged entry count survived the refusal.
    assert_eq!(document["edges"][0]["entries"]["count"], 5);
    assert_eq!(document["gaps"][0]["budget"]["resource"], "callers");
}

// ---------------------------------------------------------------------------
// C: failure injection with exact loss accounting and terminal settlement.
// ---------------------------------------------------------------------------

#[test]
fn admission_failures_gap_exactly_with_zero_fd_delta() {
    isolated_workload("admission");
}

/// Admission/growth failure injection, callable from the test above
/// and from the RSS worker.
fn inject_admission_failures() {
    let scope = FdScope::open("admission failure injection");
    let mut harness = harness();
    let now = harness.now_ns();
    for pid in 7000..7008 {
        harness.source().spawn(pid, 1000 + pid as u64);
    }
    for pid in [7001, 7003, 7005] {
        harness.source().set_fail_open(pid, true);
    }
    let observed: BTreeSet<u32> = (7000..7008).collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 8);
    let failed: Vec<&CallerEvent> = events
        .iter()
        .filter(|event| matches!(event, CallerEvent::AdmitFailed { .. }))
        .collect();
    assert_eq!(failed.len(), 3);
    for event in &failed {
        match event {
            CallerEvent::AdmitFailed { reason, budget, .. } => {
                assert!(reason.contains("injected admission failure"), "{reason}");
                assert_eq!(*budget, None, "pin failures carry no budget");
            }
            other => panic!("expected AdmitFailed, got {other:?}"),
        }
    }
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    // The injection clears: the failed three admit on the next pass.
    for pid in [7001, 7003, 7005] {
        harness.source().set_fail_open(pid, false);
    }
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 3);
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    scope.assert_delta(0);
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 8,
            modules: 0,
            edges: 0,
            endpoints: 0,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            // The three failures of one pass aggregate into one counted
            // gap (C1b ruling 4), naming the first.
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    let gap = &document["gaps"][0];
    assert_eq!(gap["subject"], "caller admission failed");
    assert_eq!(gap["pid"], serde_json::Value::Null);
    assert!(
        gap["reason"]
            .as_str()
            .unwrap()
            .starts_with("3 pids could not be admitted this pass; first: pid 7001: "),
        "{gap}"
    );
    assert_eq!(gap["budget"], serde_json::Value::Null);
}

#[test]
fn native_owner_growth_failure_accounts_loss_exactly() {
    // The owned-pidfd census observes /proc/self/fd: it runs in a
    // private worker, never beside concurrent lib tests.
    isolated_workload("owner-growth-failure");
}

/// Native-owner growth-path failure injection, run in the
/// `owner-growth-failure` worker with its owned-pidfd accounting.
fn inject_native_owner_growth_failure() {
    fn some_image(pid: u32) -> Option<BoundImage> {
        Some(owner_image(pid))
    }
    // One owned sleeper behind a real scan pass: BPF-style image
    // identity exists for it, but the guard refuses exact authority,
    // so `open_inventory_owner` fails through the production path.
    let _reaper = ChildReaper(
        std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pid = _reaper.0.id();
    let owned: BTreeSet<u32> = [pid].into_iter().collect();
    // Pin shape, measured never assumed: on pidfd kernels the admitted
    // caller retains one pidfd; on fallback kernels it retains none.
    // The failed growth must retain nothing either way, so the owned
    // census after the scan is exactly the caller's pin.
    let probe = crate::process::PidPin::open(pid).expect("the owned sleeper pins");
    let pin_holds_fd = probe.pidfd().is_ok();
    drop(probe);
    let before = count_owned_pidfds_floor(&owned);
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let t0 = crate::discovery::caller_registry::now_ns();
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::OwnerImages(some_image),
            u64::MAX,
            t0,
        )
        .unwrap();
    assert_eq!(report.scanned, 1);
    assert_eq!(report.native_callers, 0, "growth failed: no native caller");
    assert_eq!(report.scan_callers, 1, "the scan lane still admits the pid");
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        before + usize::from(pin_holds_fd),
        "the scan retains exactly the admitted caller's pin; the failed growth retains nothing"
    );
    let document = crate::inventory::render_json(&coordinator, "workload", t0, t0, 1);
    // Exact loss accounting: one gap names the failed growth with the
    // pid and the open error; the scan-lane incarnation carries on
    // with scan-pinned authority and no retained owner.
    let growth_gaps: Vec<&serde_json::Value> = document["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|gap| gap["subject"] == "native inventory owner unavailable")
        .collect();
    assert_eq!(
        growth_gaps.len(),
        1,
        "one growth-failure gap: {}",
        document["gaps"]
    );
    assert_eq!(growth_gaps[0]["pid"], pid);
    assert!(
        growth_gaps[0]["reason"]
            .as_str()
            .unwrap()
            .contains("inventory exact-image authority unavailable or changed"),
        "the gap carries the open error: {}",
        growth_gaps[0]["reason"]
    );
    assert!(growth_gaps[0]["budget"].is_null());
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert_eq!(document["callers"][0]["lifecycle"], "mapped");
    assert_eq!(
        document["callers"][0]["image"]["authority"], "scan_pinned",
        "growth failure falls back to scan-lane authority"
    );
    let caller = coordinator.adapter().live_id(pid).unwrap();
    assert!(
        coordinator.owner_of(caller).is_none(),
        "the failed growth retains no owner"
    );
    assert_eq!(document["gaps_suppressed"], 0);
    assert_settled(&document, 0);
    // The bad-image shape, direct: a zero task cookie cannot construct an
    // expected image, so the growth path never sees it.
    assert!(BoundImage::scripted(owner_domain(), 0, 7).is_none());
}

#[test]
fn provider_mutation_mid_run_splits_module_instances() {
    isolated_workload("mutation");
}

#[test]
fn provider_mutation_without_getter_retains_no_uninitialized_table_pins() {
    isolated_workload("mutation-uninitialized");
}

/// The same mutation under `--module`: the hinted rescan examines only
/// mappings that match the hint, so it mints no complete-scan receipt
/// and the gone v1 instance reads uncertain with the reason named,
/// never ended and "unloaded" (docs/known-limitations.md).
#[test]
fn provider_mutation_under_a_module_hint_reads_the_gone_instance_uncertain() {
    isolated_workload("mutation-hinted");
}

/// Provider-mutation injection (dlclose/dlopen of a changed `.so`),
/// callable from the test above and from the RSS worker. Unhinted, as
/// a default `inventory` run: the complete rescan mints the
/// complete-scan receipt that makes the gone instance's absence final.
fn inject_provider_mutation() {
    inject_provider_mutation_case(true, false);
}

fn inject_provider_mutation_case(invoke_getter: bool, hinted: bool) {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let owned_dir = tempfile::Builder::new()
        .prefix("workload-mutate-")
        .tempdir_in(base)
        .unwrap();
    let dir = owned_dir.path();
    println!("WORKLOAD_MUTATION_DIR {}", dir.display());
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let v1 = gcc(
        dir,
        "mut-v1.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let v2 = gcc(
        dir,
        "mut-v2.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=41"],
        &[],
    );
    let driver = gcc(
        dir,
        "mutate-driver",
        &manifest.join("tests/fixtures/inventory-mutate-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    // The provider path the driver maps; v1 bytes first.
    let prov = dir.join("mut-prov.so");
    std::fs::copy(&v1, &prov).unwrap();
    let ready = dir.join("mut.ready");
    let go = dir.join("mut.go");
    let done = dir.join("mut.done");
    let mut command = std::process::Command::new(&driver);
    if !invoke_getter {
        command.arg("--map-only");
    }
    let child = command
        .arg("--ready")
        .arg(&ready)
        .arg("--go")
        .arg(&go)
        .arg("--done")
        .arg(&done)
        .arg(&prov)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let driver_pid = child.id();
    let reaper = ChildReaper(child);
    wait_for(&ready, "mutate ready");
    assert!(
        std::fs::read_to_string(&ready)
            .unwrap()
            .contains(if invoke_getter {
                "getter_calls=1"
            } else {
                "getter_calls=0"
            })
    );
    let coordinator_scope = FdScope::open("provider mutation coordinator lifetime");
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(driver_pid),
        HookRegistry::builtin(),
        if hinted {
            vec![prov.clone()]
        } else {
            Vec::new()
        },
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let t0 = crate::discovery::caller_registry::now_ns();
    coordinator
        .scan_pass(
            &InventoryScope::Pid(driver_pid),
            None,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            u64::MAX,
            t0,
        )
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    // The reclaim worker drops pass transients asynchronously; the FD
    // census below races it without this quiescence.
    assert!(
        coordinator.wait_reclaim_idle(std::time::Duration::from_secs(10)),
        "the reclaim worker drains its handoffs"
    );
    // Atomic replace plus the driver's dlclose/dlopen: the same path
    // resolves to a new physical instance. The retained old pin acquires
    // a deleted-path annotation; settle that intentional change before
    // measuring the scan. The outer scope still checks its full lifetime.
    std::fs::copy(&v2, dir.join("mut-prov.staging")).unwrap();
    std::fs::rename(dir.join("mut-prov.staging"), &prov).unwrap();
    std::fs::write(&go, "go\n").unwrap();
    wait_for(&done, "mutate done");
    assert!(
        std::fs::read_to_string(&done)
            .unwrap()
            .contains(if invoke_getter {
                "getter_calls=2"
            } else {
                "getter_calls=0"
            })
    );
    let scope = FdScope::open("provider mutation second pass");
    let t1 = crate::discovery::caller_registry::now_ns();
    coordinator
        .scan_pass(
            &InventoryScope::Pid(driver_pid),
            None,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            u64::MAX,
            t1,
        )
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    // The reclaim worker drops pass transients asynchronously; the FD
    // census below races it without this quiescence.
    assert!(
        coordinator.wait_reclaim_idle(std::time::Duration::from_secs(10)),
        "the reclaim worker drains its handoffs"
    );
    // A second provider generation adds one coordinator-owned pin. Account
    // for its exact new inode rather than allowing arbitrary FD growth;
    // assert_delta also preserves every baseline pin, including the old one.
    let after = FdScope::open("provider mutation retained pins");
    let added: Vec<_> = after
        .before
        .iter()
        .filter(|(fd, _)| !scope.before.contains_key(fd))
        .collect();
    if !invoke_getter {
        assert!(
            added.is_empty(),
            "uninitialized tables add no retained pins"
        );
        scope.assert_delta(0);
        assert_eq!(coordinator.attach_set().len(), 0);
        drop(coordinator);
        coordinator_scope.assert_delta(0);
        drop(reaper);
        assert_workload_worker_reaped(driver_pid);
        return;
    }
    assert_eq!(added.len(), 1, "only the new provider pin is retained");
    let new_pin = added[0].1;
    use std::os::unix::fs::MetadataExt as _;
    let expected = std::fs::metadata(&prov).unwrap();
    let old_link = PathBuf::from(format!("{} (deleted)", prov.display()));
    assert!(scope.before.values().any(|old| {
        old.link == old_link && (old.dev, old.ino) != (expected.dev(), expected.ino())
    }));
    assert_eq!(new_pin.link, prov);
    assert_eq!(
        (
            new_pin.dev,
            new_pin.ino,
            new_pin.mode,
            new_pin.rdev,
            new_pin.pidfd_target,
        ),
        (
            expected.dev(),
            expected.ino(),
            expected.mode(),
            expected.rdev(),
            None,
        ),
        "the added FD pins the replacement provider inode"
    );
    scope.assert_delta(1);
    let document = crate::inventory::render_json(&coordinator, "workload", t0, t1, 2);
    assert_settled(&document, 0);
    // One pid, one incarnation, still mapped: dlclose/dlopen is not exec.
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert_eq!(
        document["callers"][0]["pid"].as_u64().unwrap(),
        u64::from(driver_pid)
    );
    assert_eq!(document["callers"][0]["lifecycle"], "mapped");
    let caller_id = document["callers"][0]["id"].as_str().unwrap().to_string();
    // Two physical instances under one path: the mutation split them.
    let prov_str = prov.to_string_lossy().into_owned();
    let ours: Vec<&serde_json::Value> = document["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|module| {
            module["paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path.as_str().unwrap() == prov_str)
        })
        .collect();
    assert_eq!(ours.len(), 2, "one path, two instances");
    assert_ne!(ours[0]["id"], ours[1]["id"]);
    assert_ne!(
        ours[0]["identity"]["sha256"], ours[1]["identity"]["sha256"],
        "v1 and v2 bytes differ"
    );
    let edge_for = |module: &str| {
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|edge| edge["caller"] == caller_id && edge["module"] == module)
            .unwrap()
            .clone()
    };
    // v2 is the instance the rescan re-observed; v1 is the gone one.
    let (old, new) = if edge_for(ours[1]["id"].as_str().unwrap())["mapping"]["state"] == "mapped" {
        (ours[0], ours[1])
    } else {
        (ours[1], ours[0])
    };
    assert_eq!(new["lifecycle"], "mapped");
    let old_edge = edge_for(old["id"].as_str().unwrap());
    let new_edge = edge_for(new["id"].as_str().unwrap());
    assert_eq!(new_edge["mapping"]["state"], "mapped");
    assert_eq!(new_edge["entries"]["count"], 0);
    if hinted {
        // The hinted rescan did not examine every mapping: no receipt,
        // so v1's absence stays uncertain with its reason named.
        assert_ne!(old["lifecycle"], "unloaded", "{old}");
        assert_ne!(old["unloaded_observed"], true, "{old}");
        assert_eq!(old_edge["mapping"]["state"], "uncertain", "{old_edge}");
        assert!(
            old_edge["mapping"]["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("incomplete scan")),
            "{old_edge}"
        );
    } else {
        // The complete rescan proved v1 gone (sticky unload) while v2 maps.
        assert_eq!(old["lifecycle"], "unloaded");
        assert_eq!(old["unloaded_observed"], true);
        assert_eq!(old_edge["mapping"]["state"], "ended");
        assert_eq!(old_edge["mapping"]["interruptions"], 1);
        assert!(old_edge["mapping"]["reason"].is_string());
    }
    drop(coordinator);
    coordinator_scope.assert_delta(0);
    drop(reaper);
    assert_workload_worker_reaped(driver_pid);
}

#[test]
fn discovery_loss_marks_uncertain_with_exact_gaps() {
    isolated_workload("discovery-loss");
}

/// Event/discovery-loss injection, callable from the test above and
/// from the RSS worker.
fn inject_discovery_loss() {
    let scope = FdScope::open("discovery loss injection");
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "loss",
        callers: 4,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 70_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // Event loss before the discovery loss: a usage batch for an edge
    // that was never mapped drops with its own gap.
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(70_000).unwrap();
    let ghost = ModuleKey::physical(8, 9, 999, Some("ghost".into()), "/loss/ghost.so");
    harness
        .coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &ghost, 5, now);
    harness.commit();
    // Discovery loss: a pass with no observation behind it. Live
    // callers stay live; their edges turn uncertain — neither
    // confirmed nor refuted.
    let report = harness.observe_loss("injected discovery loss");
    assert_eq!(report.scanned, 0);
    scope.assert_delta(0);
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 4,
            modules: 2,
            edges: 8,
            endpoints: 8,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(2),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    assert_eq!(document["observation"]["passes"], 3);
    for edge in document["edges"].as_array().unwrap() {
        assert_eq!(edge["mapping"]["state"], "uncertain");
    }
    let subjects: Vec<&str> = document["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["subject"].as_str().unwrap())
        .collect();
    assert_eq!(
        subjects,
        [
            "entry without mapping evidence",
            "scan pass produced no observation"
        ]
    );
}

#[test]
fn caller_churn_storm_settles_with_exact_ledger() {
    isolated_workload("churn");
}

/// Caller churn (spawn/exit storm), callable from the test above and
/// from the RSS worker. RSS itself is bounded by the worker's isolated
/// peak, never by an in-process delta (RSS is process-global and the
/// suite runs parallel).
fn run_churn_storm() {
    let scope = FdScope::open("caller churn storm");
    let mut harness = harness();
    // 128 pids × 8 generations: a spawn/exit storm with PID reuse.
    let spec = ChurnSpec {
        pids: 128,
        generations: 8,
        modules: 16,
        first_pid: 80_000,
    };
    let (admitted, events) = harness.run_churn(&spec);
    assert_eq!(admitted, 1024, "every generation admits every pid");
    let exits = events
        .iter()
        .filter(|event| matches!(event, CallerEvent::Exited { .. }))
        .count();
    assert_eq!(exits, 1024, "every incarnation retires exactly once");
    scope.assert_delta(0);
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1024,
            modules: 16,
            edges: 1024,
            endpoints: 64,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(0),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    // Terminal settlement, every record: all 1024 retired with reasons,
    // all 1024 edges ended with reasons, modules unknown (a dead
    // caller's absence proves no unload).
    for caller in document["callers"].as_array().unwrap() {
        assert_eq!(caller["lifecycle"], "exited");
        assert_eq!(caller["retired"], true);
    }
    for edge in document["edges"].as_array().unwrap() {
        assert_eq!(edge["mapping"]["state"], "ended");
    }
    for module in document["modules"].as_array().unwrap() {
        assert_eq!(module["lifecycle"], "unknown");
    }
}

#[test]
fn interrupted_shutdown_drops_the_batch_whole_never_partial() {
    isolated_workload("shutdown");
}

/// Interrupted-shutdown injection (coordinator dropped mid-batch),
/// callable from the test above and from the RSS worker.
fn interrupt_shutdown() {
    let scope = FdScope::open("interrupted shutdown");
    // Stage a batch and render before the commit: adapter admissions are
    // live, but every staged registry fact is invisible.
    let spec = ScaleSpec {
        name: "interrupted",
        callers: 8,
        modules: 4,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 90_000,
    };
    let mut doomed = harness();
    doomed.stage_scale(&spec);
    let pre = doomed.render();
    assert_eq!(pre["callers"].as_array().unwrap().len(), 8);
    assert_eq!(pre["modules"].as_array().unwrap().len(), 0);
    assert_eq!(pre["edges"].as_array().unwrap().len(), 0);
    // The coordinator drops mid-batch: 16 staged mappings, zero
    // published. Recovery is a deterministic re-run, and the replay's
    // applied count is the exact loss accounting of the dropped batch.
    drop(doomed);
    let mut replay = harness();
    replay.stage_scale(&spec);
    let receipt = replay.commit();
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    assert_eq!(receipt.registry_applied, 16, "the dropped batch staged 16");
    scope.assert_delta(0);
    let document = replay.render();
    assert_ledger(&document, &spec.expected_ledger());
    assert_settled(&document, 0);
}

// ---------------------------------------------------------------------------
// D: honest history — retention caps, eviction markers, never silent.
// ---------------------------------------------------------------------------

#[test]
fn retention_overflow_marks_eviction_never_silent_completeness() {
    use crate::discovery::caller_registry::RegistryGap;
    let mut harness = limited(64, 64, 64, 1024, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "retention",
        callers: 3,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 95_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // Three edges, three mapping truths: ended (complete evidence),
    // uncertain (truncated observation), mapped (live evidence).
    let now = harness.now_ns();
    harness.source().kill(95_000);
    let observed: BTreeSet<u32> = [95_001, 95_002].into_iter().collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    let middle = harness.coordinator().adapter().live_id(95_001).unwrap();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_member_unscanned(middle);
    // Overflow gap retention: 1500 staged into a 1024 bound.
    for index in 0..1500 {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("retention probe {index}"),
                reason: "the retention test overflows the gap bound on purpose".into(),
                budget: None,
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1024, "retention caps at the bound");
    assert_eq!(document["gaps_suppressed"], 476, "476 evicted, exactly");
    assert_eq!(document["budgets"]["retained_history"]["retained"], 1024,);
    assert_eq!(document["budgets"]["retained_history"]["suppressed"], 476,);
    assert_settled(&document, 476);
    let text = crate::inventory::render_text_with_verbosity(
        harness.coordinator(),
        "workload",
        0,
        now,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains("more gaps not shown: 476"),
        "the text summary marks the eviction:\n{text}"
    );
    // No silent completeness claim: no key anywhere names completeness.
    fn assert_no_completeness(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    assert!(
                        key != "complete" && key != "completeness",
                        "no completeness claim key"
                    );
                    assert_no_completeness(child);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    assert_no_completeness(item);
                }
            }
            _ => {}
        }
    }
    assert_no_completeness(&document);
    // Observed-complete vs truncated vs unknown, in one document.
    let states: BTreeSet<&str> = document["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["mapping"]["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        ["ended", "mapped", "uncertain"].into_iter().collect()
    );
    for edge in document["edges"].as_array().unwrap() {
        assert_eq!(
            edge["entries"]["observation"],
            "unknown (usage observation unavailable)"
        );
        assert_eq!(edge["semantics"], "unknown (semantic capture withheld)");
    }
}

// ---------------------------------------------------------------------------
// C: one isolated RSS bound for every in-crate injection.
// ---------------------------------------------------------------------------

/// Stated peak-RSS bound for the whole injection battery (admission
/// failures, discovery loss, interrupted shutdown, provider mutation,
/// and the 1024-incarnation churn storm) in one isolated process.
/// Measured at ~38 MiB (test binary baseline plus the battery); the
/// 256 MiB bound leaves headroom for allocator and platform variance
/// while still catching runaway growth.
const INJECTION_RSS_BOUND_BYTES: u64 = 256 << 20;

/// RSS worker: re-runs every in-crate injection body in one isolated
/// process and prints its peak RSS. A no-op in normal suite runs (the
/// env gate is set only by the parent test's re-exec); the bodies'
/// own assertions re-verify the ledgers in isolation as a bonus.
#[test]
fn workload_rss_worker() {
    if std::env::var_os("P11SCOPE_WORKLOAD_RSS_WORKER").is_none() {
        return;
    }
    inject_admission_failures();
    inject_discovery_loss();
    interrupt_shutdown();
    inject_provider_mutation();
    run_churn_storm();
    println!("WORKLOAD_RSS_HWM_BYTES {}", peak_rss_bytes());
}

#[test]
fn injected_workloads_stay_within_rss_bound() {
    let output = run_workload_worker("rss", std::time::Duration::from_secs(60));
    assert_workload_worker_reaped(output.pid);
    let stdout = output
        .result
        .expect("the RSS worker runs every injection green");
    let hwm: u64 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("WORKLOAD_RSS_HWM_BYTES ")?.parse().ok())
        .expect("the worker prints its peak RSS");
    assert!(
        hwm < INJECTION_RSS_BOUND_BYTES,
        "injection battery peak RSS {hwm} bytes stays within {INJECTION_RSS_BOUND_BYTES}"
    );
}

// ---------------------------------------------------------------------------
// C-H3: one isolated RSS cell for the H3 combined workload.
// ---------------------------------------------------------------------------

/// Stated peak-RSS bound for the H3 combined workload cell
/// (sparse-4096 instances plus churned mechanisms/presentations,
/// pending/replay, and H7–H9 output) in one isolated process. Same
/// empirical 256 MiB gate as the injection battery, as its own const
/// so the two gates evolve independently. Never a production cap.
const H3_COMBINED_RSS_BOUND_BYTES: u64 = 256 << 20;

/// H3 combined workload: the representative retained population in one
/// isolated worker — sparse 4096 instances with completed reducers,
/// two churn passes with fresh mechanisms and fresh presentations,
/// pending calls held then joined, and the H7–H9 output path (emitter
/// pass, JSON value, serialized buffer, joint observations). Prints
/// its peak RSS; the parent asserts the bound.
fn h3_combined_workload() {
    use crate::discovery::caller_registry::instance_input as instance;
    use crate::semantics_edge::SemanticCall;

    const RSA_PSS: u64 = 0x000d;
    const AES_GCM: u64 = 0x1087;

    fn init(function: &str, session: u64, mechanism: u64, ts_ns: u64) -> SemanticCall {
        use p11scope_ebpf_common::capture;
        SemanticCall {
            function: function.into(),
            session,
            mechanism,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    fn op(function: &str, session: u64, ts_ns: u64) -> SemanticCall {
        use p11scope_ebpf_common::capture;
        SemanticCall {
            function: function.into(),
            session,
            capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    // Phase A: sparse 4096 — one caller, one module, N registered
    // instances each with a sparse completed reducer (Init + Op).
    let mut h = harness();
    h.stage_scale(&ScaleSpec {
        name: "h3-combined",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9200,
    });
    h.commit();
    let caller = h
        .coordinator()
        .adapter()
        .live_id(9200)
        .expect("live caller");
    let module = ModuleKey::physical(8, 1, 100_000, Some("sha000000".into()), "/scale/m0.so");
    let domain = crate::attach::capture::NativeDomainId::mint();
    let keys: Vec<_> = (0..4096)
        .map(|index| {
            instance::key(
                domain,
                ImageIdentity {
                    task_cookie: 1000 + index as u64,
                    exec_id: 0,
                },
                crate::discovery::instances::InstanceId::from_raw(index as u64 + 1),
                module.clone(),
            )
        })
        .collect();
    for key in &keys {
        h.coordinator_mut()
            .registry_mut()
            .note_instance(instance::registration(key.clone(), caller, 100, None));
    }
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 4096);
    for quantum in keys.chunks(512) {
        for key in quantum {
            h.coordinator_mut()
                .registry_mut()
                .observe_instance_semantic(instance::call(
                    key.clone(),
                    caller,
                    instance::position(domain, 1),
                    init("C_SignInit", 1, RSA_PSS, 101),
                    None,
                ));
            h.coordinator_mut()
                .registry_mut()
                .observe_instance_semantic(instance::call(
                    key.clone(),
                    caller,
                    instance::position(domain, 2),
                    op("C_Sign", 1, 102),
                    None,
                ));
        }
        h.commit();
    }
    assert_eq!(
        h.coordinator().registry().instance_semantic_occupied(),
        4096
    );
    // Phase B: churn — two passes with fresh mechanisms, each with a
    // fresh retained presentation (old+new generations stay live).
    let mut presentations = vec![crate::inventory_present::Presentation::capture(
        h.coordinator(),
        "h3-combined",
        0,
        105,
        1,
    )];
    for round in 0..2 {
        for quantum in keys.chunks(512) {
            for key in quantum {
                h.coordinator_mut()
                    .registry_mut()
                    .observe_instance_semantic(instance::call(
                        key.clone(),
                        caller,
                        instance::position(domain, 3 + round * 2),
                        init("C_EncryptInit", 2, AES_GCM, 110 + round * 10),
                        None,
                    ));
                h.coordinator_mut()
                    .registry_mut()
                    .observe_instance_semantic(instance::call(
                        key.clone(),
                        caller,
                        instance::position(domain, 4 + round * 2),
                        op("C_Encrypt", 2, 111 + round * 10),
                        None,
                    ));
            }
            h.commit();
        }
        presentations.push(crate::inventory_present::Presentation::capture(
            h.coordinator(),
            "h3-combined",
            0,
            120 + round * 10,
            2 + round,
        ));
    }
    for presentation in &presentations {
        assert_eq!(presentation.instances.len(), 4096);
        assert_eq!(presentation.semantic_edges.len(), 4096);
    }
    // Phase C: pending/replay — PENDING multi-part calls held across
    // a commit (live pending occupancy proves the hold is real), then
    // joined; completions move only after the join. The pending count
    // sizes to measured pool headroom (a quarter of it at a generous
    // 8 KiB per async fact, floored at 32): the combined load must
    // leave room for pending traffic, and the floor fails loudly if
    // charge drift ever eats that headroom.
    let pool_after_churn = h.coordinator().registry().semantic_resource_snapshot();
    let headroom = pool_after_churn
        .limit_bytes
        .saturating_sub(pool_after_churn.charged_bytes);
    // A quarter of headroom at 16 KiB per key for the full
    // open/hold/detach/complete cycle, floored at 32 meaningful
    // keys; the asserts below fail loudly if charge drift ever
    // eats that headroom.
    //
    // Owner capacity note (2026-10-19, both advisors agree): the ~365 KiB
    // margin under this synthetic ceiling load is thin but held, and the
    // floor below is the tripwire — no capacity decision now, 64 MiB stays.
    // Flip to a capacity decision if: (1) the floor trips with refused>0 or
    // lossy>0 on the pinned load; (2) any production-shaped (non-synthetic)
    // load refuses S1; (3) margin drops below the pending-32 cost (~512 KiB).
    // On flip: per-charge diet/admission tightening first, envelope raise
    // second. Never assert retained_sum against the S1 pool (it mixes
    // unapproved H9-side heaps).
    let pending_n = (headroom / 4 / 16384).clamp(32, 512);
    println!(
        "H3_C_HEADROOM {{\"charged\": {}, \"limit\": {}, \"pending_n\": {pending_n}}}",
        pool_after_churn.charged_bytes, pool_after_churn.limit_bytes
    );
    let completed_before: u64 = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| row.semantics.as_ref().map(|s| s.completed()))
        .sum();
    // Proven async shape (d1_async_pending_flow_completes): an init
    // starts the operation, the PENDING op queues against that live
    // machine, and AsyncComplete replays it to completion. (GetID
    // detach needs an explicitly opened session and its own pool
    // headroom; the probe's occupancy asserts already pin detached
    // accounting, so the cell keeps the completion cycle.)
    for key in keys.iter().take(pending_n) {
        h.coordinator_mut()
            .registry_mut()
            .observe_instance_semantic(instance::call(
                key.clone(),
                caller,
                instance::position(domain, 7),
                init("C_SignInit", 7, RSA_PSS, 129),
                None,
            ));
        h.coordinator_mut()
            .registry_mut()
            .observe_instance_semantic(instance::call(
                key.clone(),
                caller,
                instance::position(domain, 8),
                SemanticCall {
                    rv: pkcs11_types::CkRv::PENDING.0,
                    ..op("C_Sign", 7, 130)
                },
                None,
            ));
    }
    h.commit();
    let completed_held: u64 = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| row.semantics.as_ref().map(|s| s.completed()))
        .sum();
    assert_eq!(
        completed_held, completed_before,
        "pending calls hold without completing"
    );
    let (pending_held, pending_edges, detached_held, dropped_sum, orphans_sum): (
        u64,
        u64,
        u64,
        u64,
        u64,
    ) = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| row.semantics.as_ref())
        .map(|s| {
            let usage = s.resource_usage();
            (
                usage.pending_calls as u64,
                u64::from(usage.pending_calls > 0),
                usage.detached_calls as u64,
                s.dropped(),
                s.orphans(),
            )
        })
        .fold((0, 0, 0, 0, 0), |acc, x| {
            (
                acc.0 + x.0,
                acc.1 + x.1,
                acc.2 + x.2,
                acc.3 + x.3,
                acc.4 + x.4,
            )
        });
    println!(
        "H3_C_DIAG pending={pending_held} pending_edges={pending_edges} \
         detached={detached_held} dropped={dropped_sum} orphans={orphans_sum}"
    );
    let lossy_edges = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .filter(|row| row.lossy)
        .count();
    let historical_sum: u64 = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .map(|row| row.historical_only_returns)
        .sum();
    let gaps: std::collections::BTreeMap<String, usize> =
        h.coordinator().registry().gaps().iter().fold(
            std::collections::BTreeMap::new(),
            |mut acc, gap| {
                *acc.entry(format!("{}:{}", gap.subject, gap.reason))
                    .or_insert(0) += 1;
                acc
            },
        );
    println!(
        "H3_C_DIAG2 lossy_edges={lossy_edges} historical_only={historical_sum} \
         semantic_refused={} gaps={gaps:?}",
        h.coordinator().registry().instance_semantic_refused(),
    );
    assert_eq!(
        pending_held, pending_n as u64,
        "every sized pending call holds live"
    );
    assert_eq!(lossy_edges, 0, "no refusal invalidates the cell");
    assert_eq!(
        h.coordinator().registry().instance_semantic_refused(),
        0,
        "the sized cell refuses nothing"
    );
    for key in keys.iter().take(pending_n) {
        h.coordinator_mut()
            .registry_mut()
            .observe_instance_semantic(instance::call(
                key.clone(),
                caller,
                instance::position(domain, 9),
                SemanticCall {
                    target_function: crate::kinds::function_id("C_Sign").unwrap(),
                    async_value: 91,
                    ..op("C_AsyncComplete", 7, 131)
                },
                None,
            ));
    }
    h.commit();
    let pending_left: u64 = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| {
            row.semantics
                .as_ref()
                .map(|s| s.resource_usage().pending_calls as u64)
        })
        .sum();
    assert_eq!(pending_left, 0, "every hold replays to completion");
    let (detached_left, orphans_after, failed_after): (u64, u64, u64) = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| row.semantics.as_ref())
        .map(|s| {
            (
                s.resource_usage().detached_calls as u64,
                s.orphans(),
                s.failed(),
            )
        })
        .fold((0, 0, 0), |acc, x| (acc.0 + x.0, acc.1 + x.1, acc.2 + x.2));
    println!(
        "H3_C_DIAG3 detached_left={detached_left} orphans={orphans_after} \
         failed={failed_after} refused={} lossy={}",
        h.coordinator().registry().instance_semantic_refused(),
        h.coordinator()
            .registry()
            .instance_semantic_edges()
            .filter(|row| row.lossy)
            .count(),
    );
    let completed_joined: u64 = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .filter_map(|row| row.semantics.as_ref().map(|s| s.completed()))
        .sum();
    assert_eq!(
        completed_joined,
        completed_held + pending_n as u64,
        "every detached async completes exactly once"
    );
    // Phase D: H7–H9 output — emitter pass, JSON value, serialized
    // buffer, and joint observations over the saturated population.
    let presentation = presentations.last().unwrap();
    let limit = presentation.budgets.instances_limit;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("h3-combined.jsonl");
    let mut writer = crate::inventory_events::EventWriter::create(&path, 1 << 30, 5).unwrap();
    let mut emitter = crate::inventory_events::InstanceEmitter::new();
    let emission = emitter
        .emit(
            &mut writer,
            &presentation.instances,
            &presentation.semantic_edges,
            limit,
            140,
        )
        .unwrap();
    assert_eq!(
        emission.instance_emitted + emission.edge_emitted,
        crate::inventory_events::INSTANCE_EVENTS_PER_PASS,
        "the saturated pass fills the quota"
    );
    let document = crate::inventory::render_json_from_presentation(presentation);
    assert_eq!(document["instances"].as_array().unwrap().len(), 4096);
    let serialized = serde_json::to_vec(&document).unwrap();
    assert!(!serialized.is_empty());
    let observations = h.coordinator().registry().joint_observations(1);
    std::hint::black_box((observations, serialized, presentations, keys));
    println!("WORKLOAD_RSS_HWM_BYTES {}", peak_rss_bytes());
}

#[test]
fn h3_combined_workload_stays_within_rss_bound() {
    let output = run_workload_worker("h3-combined", std::time::Duration::from_secs(120));
    assert_workload_worker_reaped(output.pid);
    let stdout = output.result.expect("the H3 combined worker runs green");
    let hwm: u64 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("WORKLOAD_RSS_HWM_BYTES ")?.parse().ok())
        .expect("the worker prints its peak RSS");
    println!("H3_COMBINED_RSS_HWM_BYTES {hwm}");
    assert!(
        hwm < H3_COMBINED_RSS_BOUND_BYTES,
        "H3 combined peak RSS {hwm} bytes stays within {H3_COMBINED_RSS_BOUND_BYTES}"
    );
}

// ---------------------------------------------------------------------------
// C1b: callers past the deep-scan cap, through the coordinator.
// ---------------------------------------------------------------------------

mod c1b {
    use super::*;
    use crate::inspect_system::{
        AdmissionRecord, AdmissionSummary, Catalog, CatalogObject, MemberGeneration, MemberStatus,
        Observation, ObservationEvidence, PidGap, ProcessRecord,
    };
    use crate::process::ProcessViewId;
    use p11scope_manifest::maps::{Device, ObjectKey};
    use std::collections::BTreeMap;

    const REP: u32 = 10_000;
    const CALLERS: u32 = 300;
    const IDLE: u32 = 148;

    fn start(pid: u32) -> u64 {
        1_000 + u64::from(pid)
    }

    fn driver() -> ExeIdentity {
        ExeIdentity {
            dev: 1,
            ino: 100,
            mtime_secs: 10,
            mtime_nanos: 0,
            path: Some("/bin/driver".into()),
        }
    }

    fn generation(pid: u32) -> Option<MemberGeneration> {
        Some(MemberGeneration {
            start_time: Some(start(pid)),
            exe: Some(driver()),
        })
    }

    fn observation(pid: u32, evidence: ObservationEvidence) -> Observation {
        Observation {
            pid,
            path: "/usr/lib/softhsm/libsofthsm2.so".into(),
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
            double_loaded: false,
            evidence,
        }
    }

    /// The catalog `inspect_system::collect` assembles for 448 processes
    /// over a 256 cap: one deep-scanned SoftHSM2 caller, 299 identical
    /// callers attributed by maps identity, 148 idle processes. `drop`
    /// lists callers whose catalog no longer shows the provider.
    fn catalog(drop: &[u32], generations: &[(u32, Option<MemberGeneration>)]) -> Catalog {
        let callers: Vec<u32> = (REP..REP + CALLERS)
            .filter(|pid| !drop.contains(pid))
            .collect();
        let object = CatalogObject {
            path: "/usr/lib/softhsm/libsofthsm2.so".into(),
            key: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 4_242,
            },
            sha256: Some("sha-softhsm2".into()),
            build_id: None,
            identity_source: Some("mountinfo"),
            note: None,
            pre_copy_up: false,
            mappings: callers
                .iter()
                .map(|pid| (*pid, (*pid == REP).then_some(ProcessViewId(0))))
                .collect(),
            observations: callers
                .iter()
                .map(|pid| {
                    observation(
                        *pid,
                        if *pid == REP {
                            ObservationEvidence::DeepScan
                        } else {
                            ObservationEvidence::MapsMatch
                        },
                    )
                })
                .collect(),
            admission: AdmissionRecord::Admitted {
                class: "heuristic",
                endpoints: 68,
            },
        };
        let mut processes: Vec<ProcessRecord> = (REP..REP + CALLERS)
            .map(|pid| ProcessRecord {
                application: crate::inspect_identity::InspectApplicationResult::Unknown(
                    crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                ),
                complete_scan: None,
                hints_examined: pid == REP,
                pid,
                status: if pid == REP {
                    MemberStatus::Scanned
                } else {
                    MemberStatus::MapsMatched
                },
                work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                own_work: 0,
                objects: if drop.contains(&pid) {
                    Vec::new()
                } else {
                    vec![0]
                },
                generation: generations
                    .iter()
                    .find(|(known, _)| *known == pid)
                    .map_or_else(|| generation(pid), |(_, scripted)| scripted.clone()),
            })
            .collect();
        processes.extend((20_000..20_000 + IDLE).map(|pid| ProcessRecord {
            application: crate::inspect_identity::InspectApplicationResult::Unknown(
                crate::inspect_identity::InspectIdentityUnknown::NotExamined,
            ),
            complete_scan: None,
            hints_examined: false,
            pid,
            status: MemberStatus::NotSelected { loss: None },
            work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            objects: Vec::new(),
            generation: None,
        }));
        Catalog {
            scan_status: "complete",
            lowering: None,
            enumerated: (CALLERS + IDLE) as usize,
            selected: 2,
            scanned: 2,
            maps_matched: (CALLERS - 1) as usize,
            unexamined: 0,
            unexamined_objects: 0,
            snapshots_unavailable: 0,
            attribution_losses: BTreeMap::new(),
            cap: 256,
            scan_ms: 0,
            wall_ms: None,
            processes,
            objects: vec![object],
            relationships: Vec::new(),
            admission: AdmissionSummary {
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

    fn spawned() -> Harness {
        let mut harness = harness();
        for pid in (REP..REP + CALLERS).chain(20_000..20_000 + IDLE) {
            harness.source().spawn(pid, start(pid));
        }
        harness.advance(1);
        harness
    }

    fn edge_of(document: &serde_json::Value, pid: u32) -> Option<serde_json::Value> {
        let caller = document["callers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|caller| caller["pid"] == pid && caller["retired"] == false)?["id"]
            .clone();
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|edge| edge["caller"] == caller)
            .cloned()
    }

    #[test]
    fn every_identical_caller_past_the_cap_registers_with_an_edge() {
        let mut harness = spawned();
        let report = harness.apply_catalog(catalog(&[], &[]));
        assert_eq!(report.scanned, CALLERS as usize);
        assert_eq!(report.maps_matched, (CALLERS - 1) as usize);
        let document = harness.render();
        assert_eq!(
            document["callers"].as_array().unwrap().len(),
            CALLERS as usize
        );
        assert_eq!(document["modules"].as_array().unwrap().len(), 1);
        let edges = document["edges"].as_array().unwrap();
        assert_eq!(edges.len(), CALLERS as usize);
        assert!(
            edges
                .iter()
                .all(|edge| edge["mapping"]["state"] == "mapped")
        );
        let evidence = |label: &str| {
            edges
                .iter()
                .filter(|edge| edge["mapping"]["evidence"] == label)
                .count()
        };
        assert_eq!(evidence("deep_scan"), 1);
        assert_eq!(evidence("maps_match"), (CALLERS - 1) as usize);
        // The usage coverage shape stays the seven keys.
        let coverage = edges[0]["entries"]["coverage"].as_object().unwrap();
        assert_eq!(coverage.len(), 7);
    }

    /// The rescan where REP and REP + 5 no longer show the provider. An
    /// unhinted producer whose deep scan of REP ran to completion mints
    /// REP's complete-scan receipt (`inspect_system`); `receipt: false`
    /// models a receipt-less scan (a `--module` hint, or a gap).
    fn absence_rescan(harness: &Harness, receipt: bool) -> Catalog {
        let mut rescan = catalog(&[REP, REP + 5], &[]);
        if receipt {
            let started = harness.now_ns();
            let rep = rescan
                .processes
                .iter_mut()
                .find(|process| process.pid == REP)
                .unwrap();
            rep.complete_scan = Some(crate::inspect_system::CompleteMemberScan::scripted(
                generation(REP).unwrap(),
                started,
                started + 1,
            ));
        }
        rescan
    }

    #[test]
    fn a_receipt_less_deep_scan_absence_stays_uncertain() {
        let mut harness = spawned();
        harness.apply_catalog(catalog(&[], &[]));
        harness.advance(1);
        let rescan = absence_rescan(&harness, false);
        harness.apply_catalog(rescan);
        let document = harness.render();
        let edge = edge_of(&document, REP).unwrap();
        assert_eq!(edge["mapping"]["state"], "uncertain", "{edge}");
        assert!(
            edge["mapping"]["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("incomplete scan")),
            "{edge}"
        );
    }

    #[test]
    fn a_maps_match_absence_is_uncertain_while_a_deep_scan_absence_ends() {
        let mut harness = spawned();
        harness.apply_catalog(catalog(&[], &[]));
        harness.advance(1);
        let rescan = absence_rescan(&harness, true);
        harness.apply_catalog(rescan);
        let document = harness.render();
        assert_eq!(
            edge_of(&document, REP).unwrap()["mapping"]["state"],
            "ended",
            "a complete deep scan proves the absence"
        );
        assert_eq!(
            edge_of(&document, REP + 5).unwrap()["mapping"]["state"],
            "uncertain",
            "a maps match decoded nothing: its absence is never authoritative"
        );
        assert_eq!(
            edge_of(&document, REP + 6).unwrap()["mapping"]["state"],
            "mapped"
        );
    }

    /// Sweep digests for every process row: the scripted stand-in for
    /// the per-pid digests a collection pairs with each swept pid.
    fn with_digests(mut catalog: Catalog) -> Catalog {
        catalog.sweep_digests = catalog
            .processes
            .iter()
            .map(|process| {
                (
                    process.pid,
                    (
                        Some(start(process.pid)),
                        0x9E37_79B9_7F4A_7C15u64.wrapping_add(u64::from(process.pid)),
                    ),
                )
            })
            .collect();
        catalog
    }

    /// The transient empty pass: the provider representative's rescan
    /// failed, so the pass bound no provider key — no objects, every
    /// caller unselected — while no member's maps changed (the first
    /// pass's digests carried over). Carries the production capped-loss
    /// and per-pid maps gaps for that shape.
    fn transient_pass(digests: &BTreeMap<u32, (Option<u64>, u64)>) -> Catalog {
        let mut pass = catalog(&[], &[]);
        pass.objects.clear();
        pass.admission.admitted = 0;
        pass.maps_matched = 0;
        pass.unexamined = CALLERS as usize;
        pass.unexamined_objects = 6;
        for process in &mut pass.processes {
            if process.pid < 20_000 {
                process.status = MemberStatus::NotSelected { loss: None };
                process.objects.clear();
                process.generation = None;
                process.hints_examined = false;
            }
        }
        pass.sweep_digests = digests.clone();
        pass.skipped = vec![PidGap {
            pid: None,
            subject: "discovery capped".into(),
            reason: "448 processes in scope; 2 deep-scanned by provider rarity (limit 64); 0 \
                 attributed to pinned provider objects by exact maps identity; 300 processes map 6 \
                 shared objects no deep scan examined and may use undiscovered providers"
                .into(),
            generic: false,
        }];
        for pid in REP..REP + CALLERS {
            pass.skipped.push(PidGap {
                pid: Some(pid),
                subject: "maps attribution".into(),
                reason: "maps 1 shared object no deep scan examined this pass; it may be an \
                     undiscovered provider"
                    .into(),
                generic: false,
            });
        }
        pass
    }

    fn edge_states(document: &serde_json::Value, state: &str) -> usize {
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|edge| edge["mapping"]["state"] == state)
            .count()
    }

    /// One transient pass that binds no provider key must not discard
    /// established edges: members whose maps are byte-identical to the
    /// prior applied pass keep their mappings.
    #[test]
    fn a_transient_pass_binding_no_provider_key_keeps_established_edges() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        let report = harness.apply_catalog(transient_pass(&digests));
        assert_eq!(report.maps_matched, 0);
        let document = harness.render();
        assert_eq!(
            document["edges"].as_array().unwrap().len(),
            CALLERS as usize
        );
        assert_eq!(
            edge_states(&document, "mapped"),
            CALLERS as usize,
            "established edges survive a transient no-bind pass"
        );
        let edges = document["edges"].as_array().unwrap();
        let evidence = |label: &str| {
            edges
                .iter()
                .filter(|edge| edge["mapping"]["evidence"] == label)
                .count()
        };
        assert_eq!(evidence("deep_scan"), 1);
        assert_eq!(evidence("maps_match"), (CALLERS - 1) as usize);
    }

    /// The transient pass is one named gap: its vacuous capped loss and
    /// per-pid unexamined gaps (every member was examined last pass and
    /// has not changed) are not forwarded as new unknowns.
    #[test]
    fn a_transient_pass_binding_no_provider_key_is_one_named_gap() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        harness.apply_catalog(transient_pass(&digests));
        let document = harness.render();
        let gaps = document["gaps"].as_array().unwrap();
        let kept = gaps
            .iter()
            .find(|gap| gap["subject"] == "transient pass retained established edges")
            .expect("one named gap for the transient pass");
        let reason = kept["reason"].as_str().unwrap();
        assert!(
            reason.contains("300"),
            "the gap counts the retained callers: {reason}"
        );
        assert!(
            gaps.iter().all(|gap| gap["subject"] != "discovery capped"
                || gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("attribution complete")),
            "the vacuous capped loss is not forwarded: {gaps:?}"
        );
        assert!(
            gaps.iter().all(|gap| !(gap["subject"] == "maps attribution"
                && gap["pid"].as_u64().is_some_and(|pid| {
                    pid >= u64::from(REP) && pid < u64::from(REP + CALLERS)
                }))),
            "vacuous per-pid unexamined gaps are not forwarded: {gaps:?}"
        );
    }

    /// The retention is keyed on unchanged identity: a no-bind pass with
    /// remapped members still marks their edges uncertain and still
    /// forwards its capped loss.
    #[test]
    fn a_no_bind_pass_with_changed_maps_still_marks_edges_uncertain() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        let mut second = transient_pass(&digests);
        for prior in second.sweep_digests.values_mut() {
            prior.1 ^= 0xFFFF_FFFF_FFFF_FFFF;
        }
        harness.apply_catalog(second);
        let document = harness.render();
        assert_eq!(
            edge_states(&document, "uncertain"),
            CALLERS as usize,
            "remapped members are not retained"
        );
        let gaps = document["gaps"].as_array().unwrap();
        assert!(
            gaps.iter().any(|gap| gap["subject"] == "discovery capped"
                && !gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("attribution complete")),
            "a real loss still forwards its capped gap: {gaps:?}"
        );
        assert!(
            gaps.iter()
                .all(|gap| gap["subject"] != "transient pass retained established edges"),
            "nothing was retained, so no retention gap: {gaps:?}"
        );
    }

    /// An exited member is not retained: a no-bind pass whose members
    /// exited after the sweep still marks their edges uncertain and still
    /// forwards its capped loss. A `Mapped` edge claims neither endpoint
    /// has ended, so it would be live-looking for a dead caller; exits
    /// retire through the adapter's reconcile, not the scan status.
    #[test]
    fn a_no_bind_pass_with_exited_members_still_marks_edges_uncertain() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        let digests = first.sweep_digests.clone();
        harness.apply_catalog(first);
        harness.advance(1);
        let mut second = transient_pass(&digests);
        for process in &mut second.processes {
            if process.pid < 20_000 {
                process.status = MemberStatus::Exited;
            }
        }
        harness.apply_catalog(second);
        let document = harness.render();
        assert_eq!(
            edge_states(&document, "uncertain"),
            CALLERS as usize,
            "exited members are not retained"
        );
        let gaps = document["gaps"].as_array().unwrap();
        assert!(
            gaps.iter().any(|gap| gap["subject"] == "discovery capped"
                && !gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("attribution complete")),
            "a real loss still forwards its capped gap: {gaps:?}"
        );
        assert!(
            gaps.iter()
                .all(|gap| gap["subject"] != "transient pass retained established edges"),
            "nothing was retained, so no retention gap: {gaps:?}"
        );
    }

    /// A real provider change still updates: a pass binding a new
    /// provider key moves established edges onto the new module.
    #[test]
    fn a_new_provider_key_still_moves_established_edges() {
        let mut harness = spawned();
        let first = with_digests(catalog(&[], &[]));
        harness.apply_catalog(first);
        harness.advance(1);
        let mut second = with_digests(catalog(&[], &[]));
        second.objects[0].key.inode = 9_090;
        second.objects[0].sha256 = Some("sha-softhsm2-new".into());
        for prior in second.sweep_digests.values_mut() {
            prior.1 ^= 0xFFFF_FFFF_FFFF_FFFF;
        }
        harness.apply_catalog(second);
        let document = harness.render();
        let modules = document["modules"].as_array().unwrap();
        assert_eq!(modules.len(), 2);
        let edges = document["edges"].as_array().unwrap();
        let mapped: Vec<&serde_json::Value> = edges
            .iter()
            .filter(|edge| edge["mapping"]["state"] == "mapped")
            .collect();
        assert_eq!(mapped.len(), CALLERS as usize);
        let targets: std::collections::BTreeSet<&str> = mapped
            .iter()
            .map(|edge| edge["module"].as_str().unwrap())
            .collect();
        let module_id = |sha256: &str| {
            modules
                .iter()
                .find(|module| module["identity"]["sha256"] == sha256)
                .unwrap_or_else(|| panic!("the {sha256} key renders its own module"))["id"]
                .as_str()
                .unwrap()
        };
        let old_id = module_id("sha-softhsm2");
        let new_id = module_id("sha-softhsm2-new");
        assert_ne!(old_id, new_id, "the new key is a distinct module");
        assert_eq!(
            targets,
            std::collections::BTreeSet::from([new_id]),
            "every mapped edge moved to the NEW module"
        );
    }

    #[test]
    fn a_generation_or_image_the_caller_is_not_never_projects() {
        let mut harness = spawned();
        let mut exec = driver();
        exec.ino = 101;
        let reused = Some(MemberGeneration {
            start_time: Some(start(REP + 1) + 1),
            exe: Some(driver()),
        });
        let execed = Some(MemberGeneration {
            start_time: Some(start(REP + 2)),
            exe: Some(exec),
        });
        let blind = Some(MemberGeneration {
            start_time: Some(start(REP + 3)),
            exe: None,
        });
        let deep_reused = Some(MemberGeneration {
            start_time: Some(start(REP) + 7),
            exe: None,
        });
        harness.apply_catalog(catalog(
            &[],
            &[
                (REP + 1, reused),
                (REP + 2, execed),
                (REP + 3, blind),
                (REP, deep_reused),
            ],
        ));
        let document = harness.render();
        for pid in [REP, REP + 1, REP + 2, REP + 3] {
            assert!(
                edge_of(&document, pid).is_none(),
                "pid {pid} must not project"
            );
        }
        assert_eq!(
            document["edges"].as_array().unwrap().len(),
            (CALLERS - 4) as usize
        );
        let gap = document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|gap| gap["subject"] == "caller generation join refused")
            .expect("the refused joins are one counted gap");
        let reason = gap["reason"].as_str().unwrap();
        assert!(reason.contains("2 generation_changed"), "{reason}");
        assert!(reason.contains("1 exec_changed"), "{reason}");
        assert!(reason.contains("1 confirm_unreadable"), "{reason}");
        // F1: the same pass records every refusal per caller (the
        // producer pose the aggregate folds away): four refusals, four
        // distinct callers, same kinds as the row.
        let refusals = harness.coordinator().join_refusals_for_test();
        assert_eq!(refusals.len(), 4, "every refusal is recorded: {refusals:?}");
        let mut kinds: Vec<AttributionLoss> = refusals.iter().map(|pose| pose.loss).collect();
        kinds.sort();
        assert_eq!(
            kinds,
            [
                AttributionLoss::GenerationChanged,
                AttributionLoss::GenerationChanged,
                AttributionLoss::ExecChanged,
                AttributionLoss::ConfirmUnreadable,
            ],
            "recorded kinds match the aggregate row"
        );
        let callers: BTreeSet<_> = refusals.iter().map(|pose| pose.caller).collect();
        assert_eq!(callers.len(), 4, "refusals are per-caller: {refusals:?}");
        // J7: each recorded pose carries the full observed generation:
        // pid, admitted and collected start times, incarnation, loss.
        // Every caller admitted once (incarnation 0) at start(pid); the
        // collected side is the catalog above.
        for (pid, collected_start_time, loss) in [
            (
                REP + 1,
                Some(start(REP + 1) + 1),
                AttributionLoss::GenerationChanged,
            ),
            (REP + 2, Some(start(REP + 2)), AttributionLoss::ExecChanged),
            (
                REP + 3,
                Some(start(REP + 3)),
                AttributionLoss::ConfirmUnreadable,
            ),
            (
                REP,
                Some(start(REP) + 7),
                AttributionLoss::GenerationChanged,
            ),
        ] {
            let caller = harness
                .coordinator()
                .adapter()
                .live_id(pid)
                .expect("the refused pid stays live-admitted");
            let pose = refusals
                .iter()
                .find(|pose| pose.caller == caller)
                .expect("one pose per refused caller");
            assert_eq!(
                *pose,
                JoinRefusalPose {
                    caller,
                    pid,
                    admitted_start_time: Some(start(pid)),
                    collected_start_time,
                    incarnation: Some(0),
                    loss,
                },
                "the producer pose carries the full generation"
            );
        }
    }

    fn join_refusal_reason(document: &serde_json::Value) -> String {
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|gap| gap["subject"] == "caller generation join refused")
            .expect("the refused join is one counted gap")["reason"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The deep-scan lane refuses an image other than the admitted one
    /// when both were read, exactly as the maps lane does.
    #[test]
    fn the_deep_scan_lane_refuses_an_exec_both_sides_read() {
        let mut harness = spawned();
        let mut exec = driver();
        exec.ino = 101;
        harness.apply_catalog(catalog(
            &[],
            &[(
                REP,
                Some(MemberGeneration {
                    start_time: Some(start(REP)),
                    exe: Some(exec),
                }),
            )],
        ));
        let document = harness.render();
        assert!(
            edge_of(&document, REP).is_none(),
            "the deep scan must not project"
        );
        assert!(edge_of(&document, REP + 1).is_some());
        let reason = join_refusal_reason(&document);
        assert!(reason.contains("1 exec_changed"), "{reason}");
    }

    /// A start time neither the collection nor the admission could read
    /// joins nothing, in the deep-scan lane too: `None == None` is no
    /// proof of one generation.
    #[test]
    fn the_deep_scan_lane_refuses_a_start_time_neither_side_read() {
        let mut harness = spawned();
        harness.source().blind(REP);
        harness.apply_catalog(catalog(
            &[],
            &[(
                REP,
                Some(MemberGeneration {
                    start_time: None,
                    exe: None,
                }),
            )],
        ));
        let document = harness.render();
        assert!(
            edge_of(&document, REP).is_none(),
            "the deep scan must not project"
        );
        assert!(edge_of(&document, REP + 1).is_some());
        let reason = join_refusal_reason(&document);
        assert!(reason.contains("1 generation_changed"), "{reason}");
    }

    #[test]
    fn identical_budget_refusal_aggregates_across_passes_into_one_repeated_gap() {
        let limits = RegistryLimits::new(100, 4096, 32768, 1024, 1_048_576, 32768).unwrap();
        let mut harness = Harness::new(limits).unwrap();
        for pid in (REP..REP + CALLERS).chain(20_000..20_000 + IDLE) {
            harness.source().spawn(pid, start(pid));
        }
        harness.apply_catalog(catalog(&[], &[]));
        harness.advance(1);
        harness.apply_catalog(catalog(&[], &[]));
        let document = harness.render();
        assert_eq!(document["callers"].as_array().unwrap().len(), 100);
        let refusals: Vec<&serde_json::Value> = document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|gap| gap["subject"] == "caller admission failed")
            .collect();
        // Two passes publish the identical aggregate: one gap, repeated.
        assert_eq!(
            refusals.len(),
            1,
            "one per distinct aggregate, not per pid or pass: {refusals:?}"
        );
        assert_eq!(refusals[0]["repeats"], 2, "{refusals:?}");
        for gap in refusals {
            assert!(
                gap["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("200 admissions refused this pass"),
                "{gap}"
            );
            assert_eq!(gap["budget"]["resource"], "callers");
            assert_eq!(gap["budget"]["limit"], 100);
        }
    }

    /// An unadmitted loss-carrier gets a named per-pid gap: a pass-0
    /// `NotSelected` member with a maps-attribution loss was never
    /// admitted (no caller row), so the projection must still file its
    /// pid-keyed gap instead of skipping it silently (the v7.3.1-n34
    /// silence: pid 264 had no caller row, no edge and no gap). The
    /// projection files the caller-None pid gap and this test finds it.
    #[test]
    fn an_unadmitted_loss_carrier_gets_a_named_per_pid_gap() {
        const REFUSED: u32 = REP + 1;
        let mut harness = spawned();
        let mut pass = catalog(&[], &[]);
        for process in &mut pass.processes {
            if process.pid == REFUSED {
                process.status = MemberStatus::NotSelected {
                    loss: Some("overlay_kernel_unavailable: test refusal".into()),
                };
                process.objects.clear();
                process.generation = None;
                process.hints_examined = false;
            }
        }
        for object in &mut pass.objects {
            object.mappings.retain(|(pid, _)| *pid != REFUSED);
            object
                .observations
                .retain(|observation| observation.pid != REFUSED);
        }
        harness.apply_catalog(pass);
        let document = harness.render();
        let gaps = document["gaps"].as_array().unwrap();
        let named = gaps.iter().find(|gap| {
            gap["pid"].as_u64() == Some(u64::from(REFUSED)) && gap["subject"] == "maps attribution"
        });
        assert!(
            named.is_some(),
            "a refused never-admitted pid must keep its named gap: {gaps:?}"
        );
        let named = named.unwrap();
        assert!(
            named["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("overlay_kernel_unavailable")),
            "the gap names the loss: {named}"
        );
        assert!(
            named["caller"].is_null(),
            "an unadmitted member has no caller endpoint: {named}"
        );
    }

    /// A loss-carrier the sweep already gapped keeps exactly its sweep
    /// gap: the unadmitted arm must not file a second per-pid row for
    /// the same member (twin of the filing test above).
    #[test]
    fn an_already_gapped_carrier_keeps_exactly_its_sweep_gap() {
        const REFUSED: u32 = REP + 1;
        let mut harness = spawned();
        let mut pass = catalog(&[], &[]);
        for process in &mut pass.processes {
            if process.pid == REFUSED {
                process.status = MemberStatus::NotSelected {
                    loss: Some("overlay_kernel_unavailable: test refusal".into()),
                };
                process.objects.clear();
                process.generation = None;
                process.hints_examined = false;
            }
        }
        for object in &mut pass.objects {
            object.mappings.retain(|(pid, _)| *pid != REFUSED);
            object
                .observations
                .retain(|observation| observation.pid != REFUSED);
        }
        pass.skipped.push(PidGap {
            pid: Some(REFUSED),
            subject: "maps attribution".into(),
            reason: "maps 1 shared object no deep scan examined this pass".into(),
            generic: false,
        });
        harness.apply_catalog(pass);
        let document = harness.render();
        let gaps = document["gaps"].as_array().unwrap();
        let named: Vec<_> = gaps
            .iter()
            .filter(|gap| {
                gap["pid"].as_u64() == Some(u64::from(REFUSED))
                    && gap["subject"] == "maps attribution"
            })
            .collect();
        assert_eq!(
            named.len(),
            1,
            "one gap per refused pid, never a duplicate: {gaps:?}"
        );
    }
}

#[test]
fn fd_census_quiescence_retries_until_two_attempts_agree() {
    fn resource(tag: u64) -> FdResource {
        FdResource {
            link: std::path::PathBuf::from(format!("/dev/null#{tag}")),
            dev: 1,
            ino: tag,
            mode: 0o20000,
            rdev: 0,
            pidfd_target: None,
        }
    }
    fn census(entries: &[(i32, u64)]) -> std::collections::BTreeMap<i32, FdResource> {
        entries
            .iter()
            .map(|(fd, tag)| (*fd, resource(*tag)))
            .collect()
    }
    // Churn then settle: disagreeing attempts retry, agreement returns.
    let mut calls = 0;
    let map = quiesce_census(|| -> std::io::Result<_> {
        calls += 1;
        Ok(match calls {
            1 => census(&[(3, 1), (4, 1)]),
            _ => census(&[(3, 1)]),
        })
    })
    .expect("agreeing attempts return");
    assert_eq!(calls, 3, "one churned attempt plus the agreeing pair");
    assert_eq!(map, census(&[(3, 1)]));
    // A hard error resets the streak instead of poisoning it.
    let mut calls = 0;
    let map = quiesce_census(|| -> std::io::Result<_> {
        calls += 1;
        if calls == 1 {
            return Err(std::io::Error::other("boom"));
        }
        Ok(census(&[(3, 1)]))
    })
    .expect("error then agreement returns");
    assert_eq!(calls, 3, "error plus the agreeing pair");
    assert_eq!(map.len(), 1);
    // Sustained disagreement exhausts the bound and reports honestly.
    let mut calls = 0;
    let error = quiesce_census(|| -> std::io::Result<_> {
        calls += 1;
        Ok(census(&[(3, calls as u64)]))
    })
    .expect_err("eternal churn must not return a torn census");
    assert_eq!(calls, FD_CENSUS_QUIESCE_ATTEMPTS as usize);
    assert_eq!(error.to_string(), "FD census never quiesced");
}
