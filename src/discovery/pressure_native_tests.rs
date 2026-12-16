//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! T8/G18 live256 native pressure suite (cgroup-scoped episodes;
//! ticket-spend and quota controls stay System scope).
//!
//! This module drives the genuine live256 construction: 255 retained
//! provider-bearing children plus the eligible late owner plus one genuine
//! fresh EXEC head, all real native processes built from
//! `tests/fixtures/pressure-live/` (compiled on demand by path, the same
//! way `tests/pressure_late_provider.rs` compiles its driver). No
//! fabricated PIDs, no direct request insertion and no scripted native
//! records on the live path: queued keys must trace to actual kernel
//! DISCOVERY records collected from a real attach session.
//!
//! Layering (what each test pins):
//! - `test_live256_requires_every_owned_participant` (G18, unprivileged):
//!   the population accounts every owned participant exactly once, and
//!   removing owned participants removes exactly their contribution.
//! - `test_late_provider_cannot_be_replaced_by_ambient_counts` (G18,
//!   unprivileged): late admission follows the late owner's real mapping
//!   (physical identity), never ambient counts or digest equality.
//! - `pressure_ticket_spend_fits_256_without_ambient` (unprivileged):
//!   ticket mechanics: the real ownership-gated path arms each owned
//!   provider view exactly once, the head arms nothing, the envelope
//!   fills to exactly 256, and the 257th prepare refuses. (Per-view
//!   arming at 255 needs live EXEC upgrades: static discovery attributes
//!   one module per unique file. The privileged control proves the full
//!   255 live.)
//! - `pressure_live_ticket_spend_control_refuses_ambient` (privileged):
//!   the FIRST live control. A quiet window plus an owned probe prove
//!   ticket spend fits and refuse the cell on any ambient arming. This
//!   is the ticket-257 NO-NEED boundary condition: G16 does not gate T8
//!   only while no uncontrolled arming spends tickets in the episode.
//! - `pressure_live256_genuine_episode_admits_late_then_head` (privileged):
//!   the full positive episode (Tasks 1+2): 256 genuine queued keys, a
//!   nonempty late-provider rescan with physical publication and loader
//!   rearm (ticket 256), original-head admission, zero unexplained loss.
//! - `pressure_live256_all_blocked_twin_refuses_once` (privileged): the
//!   separately declared all-blocked/N+1 twin: exactly one head deferral
//!   (no truncation, no dropped age, one unfinished row), FIFO progress,
//!   and eventual head-service admission (first request), latching
//!   wherever it appears: pre-kill below map capacity (Shape C
//!   ruling) pins post-admission service, otherwise a kill-one leg
//!   frees a map slot.
//!   No capacity reset. (Keeps its historical name; the refusal body was
//!   re-cut to defer-not-drop per the r5 controller ruling on r3 PARTIAL
//!   62dd42525, which accepts approved design section 5.2 over the
//!   superseded refuse-on-full pins.)
//! - `pressure_live256_unparked_head_control_admits` (privileged): the
//!   twin's fullness control. The identical arming with an empty request
//!   map admits the same head with zero loss, proving the deferral pins
//!   the full blocked map rather than the head.
//! - `pressure_all_blocked_fail_control_selects_eligible` (unprivileged,
//!   deterministic): the twin's blockedness fail-control. The twin's exact
//!   map shape minus the live contexts selects an eligible entry instead
//!   of deferring, proving the deferral pins per-entry blockedness: break
//!   the all-blocked precondition and the verdict flips.
//!
//! FIFO/ages/serials preservation *across service opportunities* stays
//! pinned by the deterministic unit mechanism tests in `engine_tests.rs`
//! (`pressure_services_unprotected_request_before_original_head`,
//! `pressure_all_blocked_fifo_refuses_once_then_advances`,
//! `pressure_attempt_rotation_is_finite_and_keeps_serials`); the live
//! episode pins that genuine live inputs drive that mechanism to the
//! correct outcome. The equal-content/different-file control stays pinned
//! by `pressure_late_provider_admission_with_physical_joins` (C7 phase 2),
//! which already admits a byte-identical distinct-inode copy with its own
//! slots; it is not duplicated here.
//!
//! Privileged tests assert root first, run one at a time under the
//! exclusive privileged lane (`/var/tmp/p11scope-ws-tmp/privileged.lock`,
//! held by the runner), never fork during the capture window (log files
//! are polled with plain reads), and reap every owned child. Temporary
//! I/O goes to `TMPDIR` (disk-backed on the dev host, never tmpfs).

use super::ArmOutcomeKind;
use super::session_fixture::ScriptedSession;
use super::*;
use crate::attach::{BackendSelection, BatchStatus, CapturePolicy, SINGLE_LINK_CLOSE_MS, Scope};
use crate::cli::{CaptureArgs, Kind, ScopeArg};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::loader::{
    LoaderAttemptKind, LoaderAttemptOwner, LoaderContextSpec, LoaderPrepareReason,
    MAX_LOADER_CONTEXTS,
};
use crate::discovery::refresh_queue::{RefreshEventKind, RefreshLedgerEntry, RefreshRemovalCause};
use crate::discovery::scheduler::MAX_PENDING_REFRESH;
use crate::fixture_guard::DieWithParent as _;
use crate::process::{ProcessView, ProcessViewId};
use p11scope_ebpf_common::DISCOVERY_POINTERS;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Retained provider-bearing children in the live256 population.
const RETAINED_CHILDREN: usize = 255;
/// Burst size per publication surface in unprivileged cells: small for
/// speed, still a nonempty honest ledger per child.
const UNPRIVILEGED_REPEAT: usize = 5;
/// Burst size in privileged cells: enough independent calls to prove
/// useful service without stretching the privileged lane.
const LIVE_REPEAT: usize = 25;
/// Post-admission burst size in privileged cells (old/new calls).
const LIVE_REPEAT2: usize = 5;
/// Hang guard for a full 257-child spawn wave plus gate protocol.
const POPULATION_DEADLINE: Duration = Duration::from_secs(180);
/// Hang guard for the live drain/service settle loop.
const SETTLE_DEADLINE: Duration = Duration::from_secs(120);

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn gcc_available() -> bool {
    Command::new("gcc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Compiled pressure-live fixtures plus their work directory. The
/// providers mirror `check.sh`: the same version-matrix source with all
/// three publication surfaces, as two distinct files.
struct FixtureBuild {
    dir: tempfile::TempDir,
    early: PathBuf,
    late: PathBuf,
    driver: PathBuf,
    head: PathBuf,
}

fn compile(output: &Path, args: &[&str], source: &Path) {
    let status = Command::new("gcc")
        .args(args)
        .arg("-o")
        .arg(output)
        .arg(source)
        .status()
        .unwrap_or_else(|error| panic!("gcc {} failed to spawn: {error}", output.display()));
    assert!(status.success(), "gcc {} exited {status}", output.display());
}

impl FixtureBuild {
    fn compile_all(tag: &str) -> Self {
        assert!(gcc_available(), "gcc must be installed for {tag}");
        let dir = tempfile::Builder::new()
            .prefix(&format!("t8-live256-{tag}-"))
            .tempdir()
            .expect("disk-backed TMPDIR must accept the fixture dir");
        let matrix = manifest_dir().join("crates/discover/tests/fixture/version_matrix.c");
        let early = dir.path().join("early.so");
        compile(
            &early,
            &["-shared", "-fPIC", "-DMATRIX_INTERFACES=1"],
            &matrix,
        );
        let late = dir.path().join("late.so");
        std::fs::copy(&early, &late).expect("late provider is a byte copy, never a hardlink");
        assert_ne!(
            std::fs::metadata(&early).unwrap().ino(),
            std::fs::metadata(&late).unwrap().ino(),
            "early and late providers must be distinct physical files"
        );
        assert_eq!(
            sha256_file(&early),
            sha256_file(&late),
            "early and late providers share bytes so identity must carry the distinction"
        );
        let live = manifest_dir().join("tests/fixtures/pressure-live");
        let driver = dir.path().join("driver");
        // The driver links libdl, so it needs trailing -ldl past the source.
        let status = Command::new("gcc")
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&driver)
            .arg(live.join("driver.c"))
            .arg("-ldl")
            .status()
            .expect("gcc driver link must spawn");
        assert!(status.success(), "gcc driver link exited {status}");
        let head = dir.path().join("head");
        let head_static = Command::new("gcc")
            .args([
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-o",
            ])
            .arg(&head)
            .arg(live.join("static-head.c"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !head_static {
            compile(
                &head,
                &["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"],
                &live.join("static-head.c"),
            );
        }
        println!(
            "t8: fixtures built (head linkage: {})",
            if head_static { "static" } else { "dynamic" }
        );
        Self {
            dir,
            early,
            late,
            driver,
            head,
        }
    }
}

fn sha256_file(path: &Path) -> String {
    Sha256::digest(std::fs::read(path).unwrap())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One owned native child. Stdout and stderr go to a per-child log file
/// (never a pipe: 257 pipes would risk a blocked writer, and polling
/// files forks nothing during a live capture).
struct LiveChild {
    role: &'static str,
    child: Child,
    log: PathBuf,
}

impl LiveChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn has_prefix(&self, prefix: &str) -> bool {
        self.log_text().lines().any(|line| line.starts_with(prefix))
    }

    /// SIGTERM, then a bounded wait; SIGKILL only as a last resort, and a
    /// kill -9 exit is always a failure (the fixtures owe a clean SIGTERM
    /// shutdown). Returns the exit code.
    fn terminate(&mut self, what: &str) -> i32 {
        let pid = self.pid() as libc::pid_t;
        // SAFETY: kill only signals the owned child pid.
        assert_eq!(
            unsafe { libc::kill(pid, libc::SIGTERM) },
            0,
            "{what}: SIGTERM to owned pid {} failed: {}",
            self.pid(),
            std::io::Error::last_os_error()
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait().expect("try_wait on owned child") {
                Some(status) => {
                    return status.code().unwrap_or_else(|| {
                        panic!(
                            "{what}: owned pid {} died by signal, want a clean exit",
                            self.pid()
                        )
                    });
                }
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "{what}: owned pid {} ignored SIGTERM for 30s",
                        self.pid()
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

fn proc_reaped(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/cmdline")).is_err()
}

/// The live256 population: retained provider children, the eligible late
/// owner and the provider-free head, all behind one gate file.
struct Population {
    fixtures: FixtureBuild,
    gate: PathBuf,
    gate2: Option<PathBuf>,
    children: Vec<LiveChild>,
    late_pid: u32,
    head_pid: u32,
    repeat: usize,
    repeat2: Option<usize>,
}

impl Population {
    /// Spawn `retained` provider children on `early`, one late owner on
    /// `late`, and the static head, all behind the gate; wait for every
    /// READY. Spawning is the only forking phase; everything after this
    /// point polls log files without forking.
    fn spawn(tag: &str, retained: usize, repeat: usize, with_late: bool) -> Self {
        Self::spawn_on(
            FixtureBuild::compile_all(tag),
            retained,
            repeat,
            with_late,
            true,
            None,
        )
    }

    /// Spawn onto prebuilt fixtures (live cells compile before capture so
    /// no fork lands inside the window). When `with_head` is false the
    /// head joins later via `spawn_head` (hook-clock separation). When
    /// `second_burst` is `Some`, provider children arm a second gate for
    /// the post-admission burst (old/new independent calls).
    fn spawn_on(
        fixtures: FixtureBuild,
        retained: usize,
        repeat: usize,
        with_late: bool,
        with_head: bool,
        second_burst: Option<usize>,
    ) -> Self {
        let gate = fixtures.dir.path().join("gate");
        assert!(
            !gate.exists(),
            "the gate must start absent so no child bursts early"
        );
        let gate2 = second_burst.map(|_| fixtures.dir.path().join("gate2"));
        if let Some(gate2) = &gate2 {
            assert!(!gate2.exists(), "the second gate must start absent too");
        }
        let mut children = Vec::with_capacity(retained + 2);
        let spawn_one =
            |role: &'static str, name: &str, args: &[&str], fixtures: &FixtureBuild| -> LiveChild {
                let log = fixtures.dir.path().join(format!("{name}.log"));
                let out = std::fs::File::create(&log).expect("per-child log must create");
                let err = out.try_clone().expect("stderr shares the child log");
                let child = Command::new(&fixtures.driver)
                    .args(args)
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(out)
                    .stderr(err)
                    .die_with_parent()
                    .spawn()
                    .unwrap_or_else(|error| panic!("spawn {role} {name}: {error}"));
                LiveChild { role, child, log }
            };
        let repeat_arg = repeat.to_string();
        let gate_arg = gate.to_str().unwrap().to_string();
        let gate2_arg = gate2
            .as_ref()
            .map(|path| path.to_str().unwrap().to_string());
        let repeat2_arg = second_burst.map(|repeat| repeat.to_string());
        for index in 0..retained {
            let provider = fixtures.early.to_str().unwrap().to_string();
            let mut args: Vec<&str> = vec![&provider, "retain", &repeat_arg, &gate_arg];
            if let (Some(gate), Some(rep)) = (gate2_arg.as_deref(), repeat2_arg.as_deref()) {
                args.push(gate);
                args.push(rep);
            }
            children.push(spawn_one(
                "retain",
                &format!("retain{index:03}"),
                &args,
                &fixtures,
            ));
        }
        let mut late_pid = 0;
        if with_late {
            let provider = fixtures.late.to_str().unwrap().to_string();
            let mut args: Vec<&str> = vec![&provider, "late", &repeat_arg, &gate_arg];
            if let (Some(gate), Some(rep)) = (gate2_arg.as_deref(), repeat2_arg.as_deref()) {
                args.push(gate);
                args.push(rep);
            }
            let late = spawn_one("late", "late", &args, &fixtures);
            late_pid = late.pid();
            children.push(late);
        }
        // The head spawns last so its genuine EXEC is the fresh head after
        // the retained prefix; tests verify the order from hook clocks,
        // never from spawn order alone.
        let mut head_pid = 0;
        if with_head {
            let head_log = fixtures.dir.path().join("head.log");
            let head_out = std::fs::File::create(&head_log).expect("head log must create");
            let head_err = head_out.try_clone().expect("head stderr shares the log");
            let head = Command::new(&fixtures.head)
                .arg(&gate_arg)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(head_out)
                .stderr(head_err)
                .die_with_parent()
                .spawn()
                .expect("spawn static head");
            head_pid = head.id();
            children.push(LiveChild {
                role: "head",
                child: head,
                log: head_log,
            });
        }
        let mut population = Self {
            fixtures,
            gate,
            gate2,
            children,
            late_pid,
            head_pid,
            repeat,
            repeat2: second_burst,
        };
        population.wait_for_ready();
        population
    }

    fn wait_for_ready(&mut self) {
        let deadline = Instant::now() + POPULATION_DEADLINE;
        let mut pending: BTreeSet<u32> = self.children.iter().map(LiveChild::pid).collect();
        assert_eq!(
            pending.len(),
            self.children.len(),
            "every owned child must have a distinct pid"
        );
        while !pending.is_empty() {
            assert!(
                Instant::now() < deadline,
                "READY wave timed out with {} of {} children silent",
                pending.len(),
                self.children.len()
            );
            let mut done = Vec::new();
            for child in &mut self.children {
                if !pending.contains(&child.pid()) {
                    continue;
                }
                if child.has_prefix("READY pid=") {
                    let want = format!("READY pid={}", child.pid());
                    assert!(
                        child.log_text().lines().any(|line| line == want),
                        "{} child at {} reported {}, want exactly {want}",
                        child.role,
                        child.log.display(),
                        child
                            .log_text()
                            .lines()
                            .find(|line| line.starts_with("READY"))
                            .unwrap_or("<no READY>")
                    );
                    done.push(child.pid());
                    continue;
                }
                assert!(
                    child.child.try_wait().expect("try_wait").is_none(),
                    "{} child {} exited before READY: {}",
                    child.role,
                    child.pid(),
                    child.log_text()
                );
            }
            for pid in done {
                pending.remove(&pid);
            }
            if !pending.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        println!(
            "t8: READY wave complete: {} children ({} retain, late={}, head={})",
            self.children.len(),
            self.children
                .iter()
                .filter(|child| child.role == "retain")
                .count(),
            self.late_pid,
            self.head_pid
        );
    }

    /// Release the gate (plain file creation: no fork), then wait for
    /// every LEDGER line while the children hold their mappings.
    fn release_and_wait_ledgers(&mut self) {
        std::fs::write(&self.gate, b"release\n").expect("gate release must write");
        let deadline = Instant::now() + POPULATION_DEADLINE;
        let mut pending: BTreeSet<u32> = self.children.iter().map(LiveChild::pid).collect();
        while !pending.is_empty() {
            assert!(
                Instant::now() < deadline,
                "LEDGER wave timed out with {} of {} children silent",
                pending.len(),
                self.children.len()
            );
            let mut done = Vec::new();
            for child in &mut self.children {
                if !pending.contains(&child.pid()) {
                    continue;
                }
                if child.has_prefix("LEDGER ") {
                    done.push(child.pid());
                    continue;
                }
                assert!(
                    child.child.try_wait().expect("try_wait").is_none(),
                    "{} child {} exited before LEDGER: {}",
                    child.role,
                    child.pid(),
                    child.log_text()
                );
            }
            for pid in done {
                pending.remove(&pid);
            }
            if !pending.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        println!("t8: LEDGER wave complete: {} children", self.children.len());
    }

    /// Release the second gate, then wait for every provider child's
    /// second LEDGER (the head holds on its single ledger).
    fn release2_and_wait_ledgers(&mut self, what: &str) {
        let gate2 = self
            .gate2
            .as_ref()
            .unwrap_or_else(|| panic!("{what}: no second gate armed"))
            .clone();
        std::fs::write(&gate2, b"release\n").expect("second gate release must write");
        let deadline = Instant::now() + POPULATION_DEADLINE;
        let mut pending: BTreeSet<u32> = self.provider_pids();
        while !pending.is_empty() {
            assert!(
                Instant::now() < deadline,
                "{what}: LEDGER-2 wave timed out with {} providers silent",
                pending.len()
            );
            let mut done = Vec::new();
            for child in &mut self.children {
                if !pending.contains(&child.pid()) {
                    continue;
                }
                if child
                    .log_text()
                    .lines()
                    .filter(|line| line.starts_with("LEDGER "))
                    .count()
                    >= 2
                {
                    done.push(child.pid());
                    continue;
                }
                assert!(
                    child.child.try_wait().expect("try_wait").is_none(),
                    "{what}: {} child {} exited before LEDGER 2: {}",
                    child.role,
                    child.pid(),
                    child.log_text()
                );
            }
            for pid in done {
                pending.remove(&pid);
            }
            if !pending.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        println!(
            "t8: LEDGER-2 wave complete: {} providers",
            self.provider_pids().len()
        );
    }

    fn pids(&self) -> BTreeSet<u32> {
        self.children.iter().map(LiveChild::pid).collect()
    }

    fn provider_pids(&self) -> BTreeSet<u32> {
        self.children
            .iter()
            .filter(|child| child.role != "head")
            .map(LiveChild::pid)
            .collect()
    }

    /// SIGTERM every owned child, verify each exit code, verify each PID
    /// is reaped, and remove the work directory. `expect_code` maps a
    /// child role to its required exit code.
    fn terminate_all(&mut self, what: &str, expect_code: &dyn Fn(&str) -> i32) {
        for child in &mut self.children {
            let code = child.terminate(what);
            assert_eq!(
                code,
                expect_code(child.role),
                "{what}: {} child {} exited {code}",
                child.role,
                child.pid()
            );
        }
        for pid in self.pids() {
            assert!(proc_reaped(pid), "{what}: owned child {pid} must reap");
        }
        let dir = self.fixtures.dir.path().to_path_buf();
        self.children.clear();
        std::fs::remove_dir_all(&dir).expect("the cell removes its fixtures");
        assert!(!dir.exists(), "{what}: the cell removes its fixtures");
    }
}

/// Backstop: a failed assertion must not strand 257 live children. Best
/// effort only (no asserts, no exit-code checks); the explicit
/// `terminate_all` in each test is the real cleanup proof.
impl Drop for Population {
    fn drop(&mut self) {
        for child in &mut self.children {
            // SAFETY: best-effort SIGTERM to the owned child pid.
            unsafe {
                libc::kill(child.pid() as libc::pid_t, libc::SIGTERM);
            }
        }
        for child in &mut self.children {
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.child.try_wait().unwrap_or(None).is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = child.child.kill();
            let _ = child.child.wait();
        }
        // TempDir removes the work directory itself.
    }
}

struct ParsedLedger {
    pid: u32,
    mode: String,
    burst: u64,
    complete: bool,
    functions: Vec<(String, u64, u64)>,
}

fn parse_provider_ledger(text: &str, what: &str) -> ParsedLedger {
    parse_provider_ledgers(text, what)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("{what}: no LEDGER line"))
}

fn parse_provider_ledgers(text: &str, what: &str) -> Vec<ParsedLedger> {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("LEDGER "))
        .collect();
    assert!(!lines.is_empty(), "{what}: no LEDGER line");
    lines
        .iter()
        .map(|line| parse_one_ledger(line, what))
        .collect()
}

fn parse_one_ledger(line: &str, what: &str) -> ParsedLedger {
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("LEDGER ").unwrap()).expect("LEDGER must be JSON");
    assert_eq!(
        value.get("schema").and_then(serde_json::Value::as_str),
        Some("p11scope/pressure-live-ledger/v1"),
        "{what}: ledger schema"
    );
    let functions = value
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|function| {
            (
                function
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?")
                    .to_string(),
                function
                    .get("attempts")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(u64::MAX),
                function
                    .get("successful")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(u64::MAX),
            )
        })
        .collect();
    ParsedLedger {
        pid: value
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32,
        mode: value
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?")
            .to_string(),
        burst: value
            .get("burst")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        complete: value
            .get("complete")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        functions,
    }
}

struct TargetLine {
    name: String,
    major: u32,
    minor: u32,
    ino: u64,
}

fn parse_targets(text: &str) -> Vec<TargetLine> {
    text.lines()
        .filter(|line| line.starts_with("TARGET "))
        .map(|line| {
            let value: serde_json::Value =
                serde_json::from_str(line.strip_prefix("TARGET ").unwrap())
                    .expect("TARGET must be JSON");
            let dev = value
                .get("dev")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            TargetLine {
                name: value
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?")
                    .to_string(),
                major: dev.first().and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
                minor: dev.get(1).and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
                ino: value
                    .get("ino")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            }
        })
        .collect()
}

/// The kernel's `(major, minor, ino)` rendering of `pid`'s live mapping
/// of the file named `name`: the independent side of every TARGET join.
/// Maps-vs-maps, never stat: on btrfs stat() and maps report different
/// device numbers for the same file.
fn maps_triple(pid: u32, name: &str, what: &str) -> (u32, u32, u64) {
    let maps = maps_text(pid);
    assert!(!maps.is_empty(), "{what}: owned pid {pid} maps must read");
    for line in maps.lines() {
        let fields: Vec<&str> = line.splitn(6, ' ').collect();
        if fields.len() == 6 && fields[5].ends_with(name) {
            let (major, minor) = fields[3].split_once(':').unwrap();
            return (
                u32::from_str_radix(major, 16).unwrap(),
                u32::from_str_radix(minor, 16).unwrap(),
                fields[4].parse::<u64>().unwrap(),
            );
        }
    }
    panic!("{what}: owned pid {pid} maps no object ending with {name}");
}

fn maps_text(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default()
}

fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count())
        .unwrap_or(0)
}

/// Targets of this process's open descriptors rooted under `root` (the
/// calling test's own fixture directory). A process-wide `/proc/self/fd`
/// count is shared with parallel lib tests and cannot carry an absolute
/// leak assert; sibling tests use their own tempdirs, so scoping to the
/// owned dir excludes them by construction.
fn owned_open_fds(root: &Path) -> Vec<String> {
    let mut leaked = Vec::new();
    let entries = match std::fs::read_dir("/proc/self/fd") {
        Ok(entries) => entries,
        Err(_) => return leaked,
    };
    for entry in entries.flatten() {
        let target = std::fs::read_link(entry.path()).unwrap_or_default();
        if target.starts_with(root) {
            leaked.push(target.display().to_string());
        }
    }
    leaked.sort();
    leaked
}

fn vm_hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")
                .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

fn self_cpu_jiffies() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = stat.rsplit_once(") ").map(|(_, rest)| rest).unwrap_or("");
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields
        .get(11)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let stime: u64 = fields
        .get(12)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    utime + stime
}

fn system_args(hints: Vec<PathBuf>) -> CaptureArgs {
    CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: hints,
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::System,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
    }
}

/// The ambient-refusal oracle: every attached loader context must belong
/// to an owned pid. Any other arming is uncontrolled ambient spend and
/// refuses the cell (loud failure, never a quiet pass).
fn assert_no_ambient_arms(engine: &Engine, owned: &BTreeSet<u32>, what: &str) {
    for (id, context) in engine.loader_registry.attached_contexts() {
        let view = engine
            .views
            .iter()
            .find(|view| view.id() == context.spec.view)
            .unwrap_or_else(|| panic!("{what}: context {} names a missing view", id.get()));
        assert!(
            owned.contains(&view.pid()),
            "{what}: REFUSED: ambient arming: context {} attached to foreign pid {} (owned set has {} pids)",
            id.get(),
            view.pid(),
            owned.len()
        );
    }
}

/// G18 oracle: the live256 construction requires every owned
/// participant. The full native population accounts each owned pid
/// exactly once (READY/LEDGER/TARGET all name the true child pid and
/// join the owned provider files), and removing owned participants
/// before release removes exactly their contribution: no phantom keys,
/// no substitution, nothing lingers.
#[test]
fn test_live256_requires_every_owned_participant() {
    const WHAT: &str = "g18-requires-every-participant";
    let wall_start = Instant::now();
    let fds_start = fd_count();
    let mut population =
        Population::spawn("g18-every", RETAINED_CHILDREN, UNPRIVILEGED_REPEAT, true);
    assert_eq!(population.children.len(), RETAINED_CHILDREN + 2);

    // Mutation: one retained child and the late owner leave before
    // release. Both owe exit 1 (SIGTERM before the gate means the burst
    // never completed) and no LEDGER line.
    let removed_retain = population
        .children
        .iter()
        .find(|child| child.role == "retain")
        .map(LiveChild::pid)
        .unwrap();
    let removed_late = population.late_pid;
    for pid in [removed_retain, removed_late] {
        let index = population
            .children
            .iter()
            .position(|child| child.pid() == pid)
            .unwrap();
        let mut child = population.children.swap_remove(index);
        let code = child.terminate(WHAT);
        assert_eq!(
            code, 1,
            "{WHAT}: pre-release SIGTERM must exit 1, got {code}"
        );
        assert!(proc_reaped(pid), "{WHAT}: removed child {pid} must reap");
        assert!(
            !child.has_prefix("LEDGER "),
            "{WHAT}: removed child {pid} must leave no phantom LEDGER"
        );
    }
    assert_eq!(population.children.len(), RETAINED_CHILDREN);

    population.release_and_wait_ledgers();
    let mut ledger_pids = BTreeSet::new();
    for child in &population.children {
        let text = child.log_text();
        if child.role == "head" {
            assert_eq!(
                parse_targets(&text).len(),
                0,
                "{WHAT}: the head emits no TARGET"
            );
            assert!(
                text.lines().any(|line| line
                    .starts_with("LEDGER {\"schema\":\"p11scope/pressure-live-head/v1\"")),
                "{WHAT}: head LEDGER schema"
            );
            ledger_pids.insert(child.pid());
            continue;
        }
        let ledgers = parse_provider_ledgers(&text, WHAT);
        assert_eq!(
            ledgers.len(),
            1,
            "{WHAT}: single-burst children emit one LEDGER"
        );
        let ledger = &ledgers[0];
        assert_eq!(
            ledger.pid,
            child.pid(),
            "{WHAT}: LEDGER names the true child pid"
        );
        assert_eq!(
            ledger.mode, child.role,
            "{WHAT}: LEDGER mode matches the population role"
        );
        assert_eq!(ledger.burst, 1, "{WHAT}: the single burst numbers 1");
        assert!(
            ledger.complete,
            "{WHAT}: {} ledger must be complete",
            child.pid()
        );
        assert_eq!(
            ledger.functions.len(),
            3,
            "{WHAT}: three publication surfaces"
        );
        for (name, attempts, successful) in &ledger.functions {
            assert_eq!(
                (*attempts, *successful),
                (UNPRIVILEGED_REPEAT as u64, UNPRIVILEGED_REPEAT as u64),
                "{WHAT}: {name} attempts/successful are honest and nonempty"
            );
        }
        let targets = parse_targets(&text);
        assert_eq!(targets.len(), 3, "{WHAT}: one TARGET per surface");
        let want = maps_triple(child.pid(), "early.so", WHAT);
        for target in &targets {
            assert_eq!(
                (target.major, target.minor, target.ino),
                want,
                "{WHAT}: {} TARGET joins the owned early provider",
                target.name
            );
        }
        ledger_pids.insert(child.pid());
    }
    assert_eq!(
        ledger_pids,
        population.pids(),
        "{WHAT}: every surviving owned pid accounts exactly once"
    );
    assert!(
        !ledger_pids.contains(&removed_retain) && !ledger_pids.contains(&removed_late),
        "{WHAT}: removed participants leave no contribution behind"
    );

    // The head maps no provider: provider-freedom from /proc, never from
    // the LEDGER self-report alone.
    let head_maps = maps_text(population.head_pid);
    assert!(
        !head_maps.contains("early.so") && !head_maps.contains("late.so"),
        "{WHAT}: the head must map no provider"
    );
    let head_cmdline =
        std::fs::read(format!("/proc/{}/cmdline", population.head_pid)).unwrap_or_default();
    let head_cmdline = String::from_utf8_lossy(&head_cmdline);
    assert!(
        !head_cmdline.contains("early.so") && !head_cmdline.contains("late.so"),
        "{WHAT}: the head argv names no provider"
    );

    // Canonicalize before terminate_all removes the dir: fd targets show
    // resolved paths, and a still-open owned file would read back with a
    // " (deleted)" suffix under this same root.
    let fixture_root = std::fs::canonicalize(population.fixtures.dir.path())
        .unwrap_or_else(|_| population.fixtures.dir.path().to_path_buf());
    population.terminate_all(WHAT, &|_| 0);
    let fds_end = fd_count();
    let owned_leaked = owned_open_fds(&fixture_root);
    assert!(
        owned_leaked.is_empty(),
        "{WHAT}: no owned descriptor leak: still open: {owned_leaked:?} (process fds {fds_start}->{fds_end} are shared with parallel tests)"
    );
    println!(
        "g18: every-participant: 255 ledgers exact, 2 removed cleanly, wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end}",
        wall_start.elapsed(),
        vm_hwm_kb()
    );
}

impl Population {
    /// Add the eligible late owner to a running population (the
    /// late-provider arrival), then wait for its READY.
    fn spawn_late(&mut self, what: &str) -> u32 {
        assert_eq!(
            self.late_pid, 0,
            "{what}: the late owner joins exactly once"
        );
        let log = self.fixtures.dir.path().join("late.log");
        let out = std::fs::File::create(&log).expect("late log must create");
        let err = out.try_clone().expect("late stderr shares the log");
        let mut command = Command::new(&self.fixtures.driver);
        command
            .arg(self.fixtures.late.to_str().unwrap())
            .arg("late")
            .arg(self.repeat.to_string())
            .arg(self.gate.to_str().unwrap());
        if let (Some(gate2), Some(repeat2)) = (self.gate2.as_ref(), self.repeat2) {
            command
                .arg(gate2.to_str().unwrap())
                .arg(repeat2.to_string());
        }
        let mut late = LiveChild {
            role: "late",
            child: command
                .env_clear()
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .die_with_parent()
                .spawn()
                .expect("spawn late owner"),
            log,
        };
        let pid = late.pid();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if late.has_prefix(&format!("READY pid={pid}")) {
                break;
            }
            assert!(
                late.child.try_wait().expect("try_wait").is_none(),
                "{what}: late child exited before READY: {}",
                late.log_text()
            );
            assert!(
                Instant::now() < deadline,
                "{what}: late child never became READY"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        self.late_pid = pid;
        self.children.push(late);
        pid
    }

    /// Add the provider-free head to a running population after a
    /// hook-clock separation, then wait for its READY.
    fn spawn_head(&mut self, what: &str) -> u32 {
        assert_eq!(self.head_pid, 0, "{what}: the head joins exactly once");
        let log = self.fixtures.dir.path().join("head.log");
        let out = std::fs::File::create(&log).expect("head log must create");
        let err = out.try_clone().expect("head stderr shares the log");
        let mut head = LiveChild {
            role: "head",
            child: Command::new(&self.fixtures.head)
                .arg(self.gate.to_str().unwrap())
                .env_clear()
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .die_with_parent()
                .spawn()
                .expect("spawn static head"),
            log,
        };
        let pid = head.pid();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if head.has_prefix(&format!("READY pid={pid}")) {
                break;
            }
            assert!(
                head.child.try_wait().expect("try_wait").is_none(),
                "{what}: head exited before READY: {}",
                head.log_text()
            );
            assert!(Instant::now() < deadline, "{what}: head never became READY");
            std::thread::sleep(Duration::from_millis(10));
        }
        self.head_pid = pid;
        self.children.push(head);
        pid
    }
}

/// G18 oracle: the late provider cannot be replaced by ambient counts.
/// A 255-strong provider background plus the head creates zero late
/// presence (no owned mapping, no discovery, no slot); the late owner
/// alone admits it, joined by physical identity even though its bytes
/// are identical to the early provider's.
#[test]
fn test_late_provider_cannot_be_replaced_by_ambient_counts() {
    const WHAT: &str = "g18-late-not-ambient";
    let wall_start = Instant::now();
    let mut population =
        Population::spawn("g18-late", RETAINED_CHILDREN, UNPRIVILEGED_REPEAT, false);
    assert_eq!(population.children.len(), RETAINED_CHILDREN + 1);
    assert_eq!(
        sha256_file(&population.fixtures.early),
        sha256_file(&population.fixtures.late),
        "{WHAT}: the trap is set: identical bytes, distinct files"
    );
    // Inode numbers are stable across stat and maps (only the btrfs
    // device rendering differs); digests prove same-bytes.
    assert_ne!(
        std::fs::metadata(&population.fixtures.early).unwrap().ino(),
        std::fs::metadata(&population.fixtures.late).unwrap().ino(),
        "{WHAT}: distinct physical files"
    );

    // No owned process maps late.so: the background cannot conjure it.
    for child in &population.children {
        assert!(
            !maps_text(child.pid()).contains("late.so"),
            "{WHAT}: {} child {} must not map late.so before the late owner arrives",
            child.role,
            child.pid()
        );
    }

    // Discovery over the 255-strong background, before any call: early
    // identifies physically (cold tables admit no slots yet), late stays
    // absent, and every admitted slot targets owned files only.
    let hints = vec![
        population.fixtures.early.clone(),
        population.fixtures.late.clone(),
    ];
    let engine1 = Engine::discover(&system_args(hints.clone()), &Scope::System, None)
        .expect("system discovery");
    assert_module_identified(
        &engine1,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_module_absent(&engine1, &population.fixtures.late, WHAT);
    assert_slots_target(&engine1, &["early.so"], WHAT);

    // The late owner arrives: late identifies with its own physical
    // identity while early stays retained; still no calls, still no
    // coverage from counts alone.
    let late_pid = population.spawn_late(WHAT);
    assert!(
        maps_text(late_pid).contains("late.so"),
        "{WHAT}: the late owner really maps late.so"
    );
    let engine2 = Engine::discover(&system_args(hints.clone()), &Scope::System, None)
        .expect("system rediscovery");
    assert_module_identified(&engine2, late_pid, &population.fixtures.late, WHAT);
    assert_module_identified(
        &engine2,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_slots_target(&engine2, &["early.so", "late.so"], WHAT);
    let late_module = engine2
        .discovery()
        .modules
        .iter()
        .find(|module| module.path.ends_with("late.so"))
        .unwrap();
    let late_maps = maps_triple(late_pid, "late.so", WHAT);
    assert_eq!(
        (late_module.dev, late_module.ino),
        ((late_maps.0 as u64, late_maps.1 as u64), late_maps.2),
        "{WHAT}: late joins its own (dev, ino), not early's"
    );
    assert_ne!(
        late_maps,
        maps_triple(population.children[0].pid(), "early.so", WHAT),
        "{WHAT}: late and early keep distinct maps identities"
    );

    // After release the warm tables publish: both providers join fully
    // with their own slots, all owned.
    population.release_and_wait_ledgers();
    let engine3 =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("post-call discovery");
    assert_module_joined(&engine3, late_pid, &population.fixtures.late, WHAT);
    assert_module_joined(
        &engine3,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_slots_target(&engine3, &["early.so", "late.so"], WHAT);

    // The late ledger and TARGETs join the late file after release.
    let late_child = population
        .children
        .iter()
        .find(|child| child.pid() == late_pid)
        .unwrap();
    let late_text = late_child.log_text();
    let late_ledgers = parse_provider_ledgers(&late_text, WHAT);
    assert_eq!(
        late_ledgers.len(),
        1,
        "{WHAT}: single-burst late emits one LEDGER"
    );
    let late_ledger = &late_ledgers[0];
    assert_eq!(late_ledger.mode, "late");
    assert_eq!(late_ledger.burst, 1);
    assert!(late_ledger.complete);
    assert!(
        late_ledger
            .functions
            .iter()
            .all(|(_, attempts, successful)| (*attempts, *successful)
                == (UNPRIVILEGED_REPEAT as u64, UNPRIVILEGED_REPEAT as u64))
    );
    let late_maps = maps_triple(late_pid, "late.so", WHAT);
    for target in parse_targets(&late_text) {
        assert_eq!(
            (target.major, target.minor, target.ino),
            late_maps,
            "{WHAT}: late TARGET joins late.so"
        );
    }

    drop(engine1);
    drop(engine2);
    drop(engine3);
    population.terminate_all(WHAT, &|_| 0);
    println!(
        "g18: late-not-ambient: absent under 255 background, admitted by its owner, wall={:?}",
        wall_start.elapsed()
    );
}

/// Module identification without slot coverage: the kernel's identity
/// rendering plus the fixture digest. For cold tables (no call yet),
/// where planning slots would be dishonest.
fn assert_module_identified(engine: &Engine, pid: u32, object: &Path, what: &str) {
    let name = object.file_name().unwrap().to_string_lossy().into_owned();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("owned maps must read");
    let mut found = None;
    for line in maps.lines() {
        let fields: Vec<&str> = line.splitn(6, ' ').collect();
        if fields.len() == 6 && fields[5].ends_with(&name) {
            let (major, minor) = fields[3].split_once(':').unwrap();
            found = Some((
                (
                    u64::from_str_radix(major, 16).unwrap(),
                    u64::from_str_radix(minor, 16).unwrap(),
                ),
                fields[4].parse::<u64>().unwrap(),
            ));
            break;
        }
    }
    let (dev, ino) = found
        .unwrap_or_else(|| panic!("{what}: owned pid {pid} maps no object ending with {name}"));
    let module = engine
        .discovery()
        .modules
        .iter()
        .find(|module| module.path.ends_with(&name))
        .unwrap_or_else(|| panic!("{what}: {name} must be a discovered module"));
    assert_eq!(
        (module.dev, module.ino),
        (dev, ino),
        "{what}: {name} joins (dev, ino)"
    );
    assert_eq!(
        module.sha256.as_deref(),
        Some(sha256_file(object).as_str()),
        "{what}: {name} joins the fixture digest"
    );
    println!("t8: {what}: {name} identified: ino={ino}");
}

/// A discovered module carries the kernel's identity rendering and the
/// fixture digest, and every planned slot into it resolves inside the
/// object's own bytes. Mirrors the C7 join (the same public shape).
fn assert_module_joined(engine: &Engine, pid: u32, object: &Path, what: &str) {
    let name = object.file_name().unwrap().to_string_lossy().into_owned();
    let (dev, ino) = {
        let maps =
            std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("owned maps must read");
        let mut found = None;
        for line in maps.lines() {
            let fields: Vec<&str> = line.splitn(6, ' ').collect();
            if fields.len() == 6 && fields[5].ends_with(&name) {
                let (major, minor) = fields[3].split_once(':').unwrap();
                found = Some((
                    (
                        u64::from_str_radix(major, 16).unwrap(),
                        u64::from_str_radix(minor, 16).unwrap(),
                    ),
                    fields[4].parse::<u64>().unwrap(),
                ));
                break;
            }
        }
        found.unwrap_or_else(|| panic!("{what}: owned pid {pid} maps no object ending with {name}"))
    };
    let module = engine
        .discovery()
        .modules
        .iter()
        .find(|module| module.path.ends_with(&name))
        .unwrap_or_else(|| panic!("{what}: {name} must be a discovered module"));
    assert_eq!(
        (module.dev, module.ino),
        (dev, ino),
        "{what}: {name} joins (dev, ino)"
    );
    assert_eq!(
        module.sha256.as_deref(),
        Some(sha256_file(object).as_str()),
        "{what}: {name} joins the fixture digest"
    );
    let len = std::fs::metadata(object).unwrap().len();
    let slots: Vec<_> = engine
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.object_path.ends_with(&name))
        .collect();
    assert!(
        !slots.is_empty(),
        "{what}: {name} admits at least one planned slot"
    );
    for slot in &slots {
        assert!(
            slot.file_offset < len,
            "{what}: {name} slot offset resolves inside {len} bytes"
        );
    }
    println!(
        "t8: {what}: {name} admitted: {} slot(s), ino={ino}",
        slots.len()
    );
}

fn assert_module_absent(engine: &Engine, object: &Path, what: &str) {
    let name = object.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        !engine
            .discovery()
            .modules
            .iter()
            .any(|module| module.path.ends_with(&name)),
        "{what}: nothing maps {name} yet"
    );
    assert!(
        !engine
            .plan()
            .slots
            .iter()
            .any(|slot| slot.object_path.ends_with(&name)),
        "{what}: no slot targets unmapped {name}"
    );
}

/// Every admitted slot targets one of the named owned objects: ambient
/// coverage can never substitute for owned admission.
fn assert_slots_target(engine: &Engine, allowed: &[&str], what: &str) {
    for slot in &engine.plan().slots {
        assert!(
            allowed.iter().any(|name| slot.object_path.ends_with(name)),
            "{what}: slot targets ambient object {}",
            slot.object_path
        );
    }
}

/// Every minted loader ticket (any state): with no removals this is the
/// exact allocated set, insensitive to the prepared/attached distinction.
fn minted_ids(engine: &Engine) -> BTreeSet<u16> {
    let mut ids = BTreeSet::new();
    for view in &engine.views {
        ids.extend(
            engine
                .loader_registry
                .ids_for_view(view.id())
                .iter()
                .map(|id| id.get()),
        );
    }
    ids
}

/// Which clock a freed-slot wait tick charges (binding ruling 17:58).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FreedSlotWaitPhase {
    /// A worker batch is genuinely pending on a running worker: exempt
    /// from the engine budget, bounded by the derived wall bound instead.
    WorkerPending,
    /// The batch failed, lost its worker, or the ticket carries no
    /// batch: the leg fails at once (the engine quarantines).
    Refused,
    /// Every other tick, including queued retirements or rejected keys
    /// without a pending batch: counts against the one engine budget.
    Engine,
}

/// Typed freed-slot wait state for one tick, read side-effect-free
/// from the engine (ticket presence, queue presence) and the session
/// (batch status, worker liveness). Never by polling (which would
/// consume `Settled`) and never from log text.
#[derive(Debug, Clone, Copy)]
struct FreedSlotWaitState {
    ticket_present: bool,
    /// The ticket's batch status; meaningful only with a ticket
    /// (`None` there means a batchless ticket).
    batch: Option<BatchStatus>,
    worker_running: bool,
    retirements_queued: bool,
    rejected_keys_queued: bool,
}

/// Worker-pending wall-bound margin over the measured serial close
/// cost (test timeout, not a product budget): covers close slowdown
/// under load. Validated by the Fedora loaded control.
const FREED_SLOT_CLOSE_MARGIN: u64 = 4;
/// Worker-pending wall-bound floor in ms (test timeout): worker wakeup
/// plus loaded scheduling plus engine frames around the closes.
const FREED_SLOT_CLOSE_FLOOR_MS: u64 = 60_000;

/// Classify one freed-slot wait tick from typed retirement state.
/// Mirrors `NativeRetirement::poll` without its side effects (no
/// `refused` latching, no `pending` consumption): `WorkerPending` only
/// while a batch is actually pending on a running worker; queued
/// retirements or rejected keys without a pending batch are engine
/// work, never worker waiting.
fn freed_slot_wait_phase(state: FreedSlotWaitState) -> FreedSlotWaitPhase {
    let Some(batch) = state.batch.filter(|_| state.ticket_present) else {
        // No ticket, or a ticket without a batch: without a ticket the
        // engine is free to admit whatever queues (M2: queues alone
        // never exempt); a batchless ticket is already refused.
        let _ = (state.retirements_queued, state.rejected_keys_queued);
        if state.ticket_present {
            return FreedSlotWaitPhase::Refused;
        }
        return FreedSlotWaitPhase::Engine;
    };
    match batch {
        BatchStatus::Pending if state.worker_running => FreedSlotWaitPhase::WorkerPending,
        BatchStatus::Pending | BatchStatus::Failed => FreedSlotWaitPhase::Refused,
        BatchStatus::Released => FreedSlotWaitPhase::Engine,
    }
}

/// Phase-helper truth table on scripted states (binding ruling 17:58,
/// M2): queued retirements or rejected keys without a pending batch
/// are engine ticks; only a pending batch on a running worker is
/// exempt; failed, workerless and batchless tickets refuse; a
/// released batch is engine work (the engine's next poll settles it).
#[test]
fn freed_slot_wait_phase_classifies_typed_retirement_state() {
    use FreedSlotWaitPhase::{Engine, Refused, WorkerPending};
    // (ticket, batch, worker, retirements, rejected keys, phase)
    type PhaseRow = (
        bool,
        Option<BatchStatus>,
        bool,
        bool,
        bool,
        FreedSlotWaitPhase,
    );
    let rows: &[PhaseRow] = &[
        (false, None, false, false, false, Engine),
        (false, None, true, false, false, Engine),
        (false, None, true, true, false, Engine),
        (false, None, false, false, true, Engine),
        (false, None, true, true, true, Engine),
        (
            false,
            Some(BatchStatus::Pending),
            true,
            false,
            false,
            Engine,
        ),
        (
            true,
            Some(BatchStatus::Pending),
            true,
            false,
            false,
            WorkerPending,
        ),
        (
            true,
            Some(BatchStatus::Pending),
            true,
            true,
            true,
            WorkerPending,
        ),
        (
            true,
            Some(BatchStatus::Pending),
            false,
            false,
            false,
            Refused,
        ),
        (true, Some(BatchStatus::Pending), false, true, true, Refused),
        (true, Some(BatchStatus::Failed), true, false, false, Refused),
        (true, Some(BatchStatus::Failed), false, true, true, Refused),
        (true, None, true, false, false, Refused),
        (true, None, false, true, true, Refused),
        (true, Some(BatchStatus::Released), true, true, true, Engine),
        (
            true,
            Some(BatchStatus::Released),
            false,
            false,
            false,
            Engine,
        ),
    ];
    for (ticket_present, batch, worker_running, retirements_queued, rejected_keys_queued, phase) in
        rows.iter().copied()
    {
        assert_eq!(
            freed_slot_wait_phase(FreedSlotWaitState {
                ticket_present,
                batch,
                worker_running,
                retirements_queued,
                rejected_keys_queued,
            }),
            phase,
            "ticket={ticket_present} batch={batch:?} worker={worker_running} \
             retirements={retirements_queued} keys={rejected_keys_queued}"
        );
    }
}

/// Tick-start snapshot for the ledger-witnessed suffix census: the
/// resident `(view id, pid, allocation generation)` set, each view's
/// loader ids (live and tombstoned: tombstoning leaves no ledger
/// entry, so only removal or overwrite moves the count), each view's
/// tombstoned loader ids, and the three log lengths (loader attempts,
/// arm outcomes, view log). The
/// allocation generation is the view log ordinal of the id's latest
/// `Allocated` entry (0 if never logged): numeric view IDs recycle
/// (`allocate_view_id_inner` prefers retired IDs), so the bare id
/// never identifies a view. The per-tick reader diffs this against
/// the tick-end engine state plus the log slices since the boundary.
#[derive(Debug, Clone)]
struct SuffixTickStart {
    views: BTreeSet<(ProcessViewId, u32, usize)>,
    per_view: BTreeMap<ProcessViewId, BTreeSet<u16>>,
    tombstoned: BTreeMap<ProcessViewId, BTreeSet<u16>>,
    ledger_len: usize,
    trace_len: usize,
    viewlog_len: usize,
    map_start: usize,
    refresh_len: usize,
}

/// Snapshot the suffix census start state, read side-effect-free from
/// typed engine state; never from log text. Views owned by `head_pid`
/// are excluded (a tracking view for the deferred head is legitimate;
/// the head is pinned separately: unarmed and ticketless end-state
/// here, admission and service by the latch over the refresh
/// ledger); pass `None` when the engine has no head.
fn suffix_tick_snapshot(engine: &Engine, head_pid: Option<u32>) -> SuffixTickStart {
    let mut alloc_ord: BTreeMap<ProcessViewId, usize> = BTreeMap::new();
    for entry in engine.view_log() {
        if entry.kind == super::ViewLogKind::Allocated {
            alloc_ord.insert(entry.view, entry.ordinal);
        }
    }
    let mut views = BTreeSet::new();
    let mut per_view = BTreeMap::new();
    let mut tombstoned = BTreeMap::new();
    for view in &engine.views {
        if Some(view.pid()) == head_pid {
            continue;
        }
        views.insert((
            view.id(),
            view.pid(),
            alloc_ord.get(&view.id()).copied().unwrap_or(0),
        ));
        let mut all = BTreeSet::new();
        let mut dead = BTreeSet::new();
        for id in engine.loader_registry.ids_for_view(view.id()) {
            all.insert(id.get());
            if engine.loader_registry.is_tombstoned(id) {
                dead.insert(id.get());
            }
        }
        per_view.insert(view.id(), all);
        tombstoned.insert(view.id(), dead);
    }
    SuffixTickStart {
        views,
        per_view,
        tombstoned,
        ledger_len: engine.loader_registry.attempts().len(),
        trace_len: engine.arm_outcomes().len(),
        viewlog_len: engine.view_log().len(),
        map_start: engine.refresh_queue.len(),
        refresh_len: engine.refresh_queue.refresh_ledger().len(),
    }
}

/// Whether an arm-outcome kind is a failed rearm: ordinary and
/// generation-lost failures plus invariants fail; successful,
/// deferred and unarmable attempts pass.
fn arm_outcome_failed(kind: ArmOutcomeKind) -> bool {
    matches!(
        kind,
        ArmOutcomeKind::OrdinaryFailure
            | ArmOutcomeKind::GenerationLost
            | ArmOutcomeKind::Invariant
    )
}

/// Views owned by one pid, any liveness: tracking views count
/// (ruling: tracking is legitimate observer behaviour; service is
/// what deferral defers).
fn head_view_ids(engine: &Engine, head_pid: u32) -> Vec<ProcessViewId> {
    engine
        .views
        .iter()
        .filter(|view| view.pid() == head_pid)
        .map(|view| view.id())
        .collect()
}

/// Loader contexts (tickets) held on one pid's views, in view order.
fn head_loader_ids(engine: &Engine, head_pid: u32) -> Vec<u16> {
    head_view_ids(engine, head_pid)
        .iter()
        .flat_map(|id| engine.loader_registry.ids_for_view(*id))
        .map(|id| id.get())
        .collect()
}

/// Whether a pid holds no view at all. Only pinned at dispatch (no
/// service has run yet); later a tracking view is legitimate and the
/// head is governed by [`head_service_state`] instead.
fn head_viewless(engine: &Engine, head_pid: u32) -> bool {
    head_view_ids(engine, head_pid).is_empty()
}

/// Sticky unfinished rows for consumed refresh overflows: the
/// defer-not-drop accounting ("work remains unfinished") filed when
/// the all-blocked head deferred. Sticky by design: later service
/// never erases it, and retry overflows file a distinct reason, so
/// exactly one row names the head's deferral for the episode.
fn unfinished_rows(engine: &Engine) -> usize {
    engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished"
        })
        .count()
}

/// Whether the sticky deferral accounting holds: exactly one
/// unfinished row names the head's deferral for the episode (filed
/// once at dispatch, never erased, retries file a distinct reason).
/// Absence and duplication both fail closed.
fn head_rows_ok(unfinished_rows: usize) -> bool {
    unfinished_rows == 1
}

/// Sticky-row violation for one observed head state, if any: a queued
/// request must carry its row, and a drained-but-admitted request
/// must not lose it. Single source for the verdict and every
/// gap/kill quantum; admission and service are the latch's job.
fn head_row_violation(
    requested: bool,
    admitted: bool,
    unfinished_rows: usize,
) -> Option<&'static str> {
    if requested && !head_rows_ok(unfinished_rows) {
        Some("the head request lacks its unfinished row")
    } else if !requested && admitted && !head_rows_ok(unfinished_rows) {
        Some("the admitted head lost its unfinished row")
    } else {
        None
    }
}

/// Admission latch for the deferred head request: every head queue
/// event replays here in ledger order, every quantum, with no
/// uncensored window. Service is proven only by a `Completed` record
/// for an exact lineage serial — never by absence, and never by an
/// escalation shed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HeadLatch {
    /// No head admission observed yet.
    Unadmitted,
    /// Head request admitted; lineage holds every serial the
    /// request held (admission plus renewals).
    Admitted { lineage: BTreeSet<u64> },
    /// A `Completed` record matched the lineage: service proven.
    Serviced,
}

/// Exact latch violation (fail-closed reasons, tabled).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadLatchViolation {
    /// Admission at/above map capacity without a kill freed slot.
    AtCapacity { occupancy: usize },
    /// The request left the queue with no matching completion
    /// record (immediate cause when the ledger names one).
    SilentRemoval { cause: Option<RefreshRemovalCause> },
    /// A completion names a serial outside the lineage.
    ForeignGeneration { serial: u64 },
    /// The request was shed by the repeated-drop escalation: its
    /// inventory transaction failed, so the removal proves nothing
    /// about service even when the serial matches the lineage.
    DroppedPassEscalation { serial: u64 },
    /// Queue and ledger disagree; the detail names the trigger.
    LedgerGap { detail: &'static str },
}

impl HeadLatchViolation {
    fn reason(&self) -> String {
        match self {
            HeadLatchViolation::AtCapacity { occupancy } => {
                format!("the head request was admitted at map capacity (occupancy {occupancy})")
            }
            HeadLatchViolation::SilentRemoval { cause: Some(cause) } => {
                format!("the head request was removed without service ({cause:?})")
            }
            HeadLatchViolation::SilentRemoval { cause: None } => {
                "the head request left the queue without a completion record".to_string()
            }
            HeadLatchViolation::ForeignGeneration { serial } => {
                format!("the head completion names a foreign generation ({serial})")
            }
            HeadLatchViolation::DroppedPassEscalation { serial } => {
                format!(
                    "the head request was shed by the repeated-drop escalation after failed inventory (serial {serial})"
                )
            }
            HeadLatchViolation::LedgerGap { detail } => {
                format!("head queue and ledger disagree ({detail})")
            }
        }
    }
}

/// Advances the head latch over one quantum: replays this quantum's
/// ledger slice in order (non-head entries skipped), then applies
/// the end-state checks. `freed_slot` (kill ticks only: the twin's
/// retirement completed this tick) excuses an at-capacity intake.
/// Service is proven only by a `Completed` record matching the
/// lineage; a `CompletedEscalated` record (repeated-drop shed after
/// failed inventory) is removal, and disappearance without either is
/// a silent removal even when the sticky row is present (the row
/// proves deferral carriage, not service). Returns the new latch
/// plus the first violation, if any. Pure: scripted tests drive
/// every transition.
fn head_latch_tick(
    state: &HeadLatch,
    head_pid: u32,
    requested: bool,
    freed_slot: bool,
    ledger: &[RefreshLedgerEntry],
) -> (HeadLatch, Option<HeadLatchViolation>) {
    let mut state = state.clone();
    for entry in ledger {
        if entry.pid != head_pid {
            continue;
        }
        match (&state, entry.kind) {
            (_, RefreshEventKind::Removed) => {
                return (
                    state,
                    Some(HeadLatchViolation::SilentRemoval { cause: entry.cause }),
                );
            }
            (_, RefreshEventKind::CompletedEscalated) => {
                return (
                    state,
                    Some(HeadLatchViolation::DroppedPassEscalation {
                        serial: entry.serial,
                    }),
                );
            }
            (HeadLatch::Unadmitted, RefreshEventKind::Admitted) => {
                if entry.occupancy >= MAX_PENDING_REFRESH && !freed_slot {
                    return (
                        state,
                        Some(HeadLatchViolation::AtCapacity {
                            occupancy: entry.occupancy,
                        }),
                    );
                }
                let mut lineage = BTreeSet::new();
                lineage.insert(entry.serial);
                state = HeadLatch::Admitted { lineage };
            }
            (HeadLatch::Serviced, RefreshEventKind::Admitted) => {
                if entry.occupancy >= MAX_PENDING_REFRESH && !freed_slot {
                    return (
                        state,
                        Some(HeadLatchViolation::AtCapacity {
                            occupancy: entry.occupancy,
                        }),
                    );
                }
                // Re-queue after service: fresh item, fresh proof
                // obligation.
                let mut lineage = BTreeSet::new();
                lineage.insert(entry.serial);
                state = HeadLatch::Admitted { lineage };
            }
            (HeadLatch::Admitted { .. }, RefreshEventKind::Admitted) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "admission while already admitted",
                    }),
                );
            }
            (HeadLatch::Admitted { lineage }, RefreshEventKind::Renewed) => {
                let Some(prev) = entry.prev_serial else {
                    return (
                        state,
                        Some(HeadLatchViolation::LedgerGap {
                            detail: "renewal without previous serial",
                        }),
                    );
                };
                if !lineage.contains(&prev) {
                    return (
                        state,
                        Some(HeadLatchViolation::LedgerGap {
                            detail: "renewal of unknown generation",
                        }),
                    );
                }
                let mut lineage = lineage.clone();
                lineage.insert(entry.serial);
                state = HeadLatch::Admitted { lineage };
            }
            (HeadLatch::Unadmitted, RefreshEventKind::Renewed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "renewal without admission",
                    }),
                );
            }
            (HeadLatch::Serviced, RefreshEventKind::Renewed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "renewal after service",
                    }),
                );
            }
            (HeadLatch::Admitted { lineage }, RefreshEventKind::Completed) => {
                if !lineage.contains(&entry.serial) {
                    return (
                        state,
                        Some(HeadLatchViolation::ForeignGeneration {
                            serial: entry.serial,
                        }),
                    );
                }
                state = HeadLatch::Serviced;
            }
            (HeadLatch::Unadmitted, RefreshEventKind::Completed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "completion without admission",
                    }),
                );
            }
            (HeadLatch::Serviced, RefreshEventKind::Completed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "completion after service",
                    }),
                );
            }
        }
    }
    match (&state, requested) {
        (HeadLatch::Unadmitted, true) => (
            state,
            Some(HeadLatchViolation::LedgerGap {
                detail: "queue without admission record",
            }),
        ),
        (HeadLatch::Admitted { .. }, false) => (
            state,
            Some(HeadLatchViolation::SilentRemoval { cause: None }),
        ),
        (HeadLatch::Serviced, true) => (
            state,
            Some(HeadLatchViolation::LedgerGap {
                detail: "reappearance without re-admission",
            }),
        ),
        // Serviced and gone is terminal carriage; the row count at
        // rest is pinned by the boundary pins, not here.
        _ => (state, None),
    }
}

/// Whether the kill leg exits this tick: normally at first
/// admission sighting (latch left Unadmitted); when pre-admitted,
/// only at proven service (latch Serviced), since mere presence
/// was already established pre-kill.
fn kill_should_exit(latch: &HeadLatch, pre_kill_admitted: bool) -> bool {
    !matches!(latch, HeadLatch::Unadmitted)
        && (!pre_kill_admitted || matches!(latch, HeadLatch::Serviced))
}

/// Whether a pre-admitted kill leg ends at the engine budget
/// carrying the sticky row (controller ruling): service was never
/// disproven (every tick censused clean) but no completion arrived
/// within the window, so the row must exist at the boundary.
fn kill_budget_exit(pre_kill_admitted: bool, engine_ticks: u32) -> bool {
    pre_kill_admitted && engine_ticks >= 30
}

/// Whether the twin's retirement completed this tick: the pending
/// ticket was present before service and is gone after. Only this
/// frees a slot the twin itself created (the kill-leg admission
/// exemption needs exactly this fact).
fn slot_freed_this_tick(prev_ticket: bool, now_ticket: bool) -> bool {
    prev_ticket && !now_ticket
}

/// Outcome of one gap/kill service quantum for the head: the
/// advanced latch plus any latch or row violation. The live loops
/// unwrap both; scripted tests drive every arm through the real
/// post functions below.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ServiceQuantumViolation {
    Latch(HeadLatchViolation),
    Rows(&'static str),
}

struct ServiceQuantumOut {
    latch: HeadLatch,
    violation: Option<ServiceQuantumViolation>,
}

fn service_quantum_post(
    engine: &Engine,
    head_pid: u32,
    floor: usize,
    latch: &HeadLatch,
    freed_slot: bool,
) -> ServiceQuantumOut {
    let requested = engine.refresh_queue.contains_key(&head_pid);
    let rows = unfinished_rows(engine);
    let admitted = !matches!(latch, HeadLatch::Unadmitted);
    let slice = &engine.refresh_queue.refresh_ledger()[floor..];
    let (latch, latch_violation) = head_latch_tick(latch, head_pid, requested, freed_slot, slice);
    let violation = match latch_violation {
        Some(v) => Some(ServiceQuantumViolation::Latch(v)),
        None => head_row_violation(requested, admitted, rows).map(ServiceQuantumViolation::Rows),
    };
    ServiceQuantumOut { latch, violation }
}

/// The post-suffix drain as one censused quantum: no service window
/// goes unobserved between the last suffix tick and kill start. No
/// twin ticket exists pre-kill, so only below-capacity intake
/// legitimizes here.
fn gap_quantum_post(
    engine: &Engine,
    head_pid: u32,
    floor: usize,
    latch: &HeadLatch,
) -> ServiceQuantumOut {
    service_quantum_post(engine, head_pid, floor, latch, false)
}

/// One kill service quantum: same observation as the gap, plus the
/// twin's freed-slot fact for the designed single-tick free+admit
/// path.
fn kill_quantum_post(
    engine: &Engine,
    head_pid: u32,
    floor: usize,
    latch: &HeadLatch,
    freed_slot: bool,
) -> ServiceQuantumOut {
    service_quantum_post(engine, head_pid, floor, latch, freed_slot)
}

/// Outcome of one suffix service quantum: typed census and verdict
/// for the mechanics plus the latch transition for admission and
/// service over this tick's ledger slice. Pure over engine state:
/// the live loop and scripted tests call the same function.
struct SuffixQuantumOut {
    census: SuffixTickCensus,
    verdict: Result<SuffixTickVerdict, &'static str>,
    latch: HeadLatch,
    latch_violation: Option<HeadLatchViolation>,
}

fn suffix_quantum_post(
    engine: &Engine,
    owned: &BTreeSet<u32>,
    head_pid: u32,
    start: &SuffixTickStart,
    latch: &HeadLatch,
) -> SuffixQuantumOut {
    let admitted = !matches!(latch, HeadLatch::Unadmitted);
    let census = suffix_tick_census(engine, owned, Some(head_pid), start, admitted);
    let verdict = suffix_tick_verdict(census);
    // No twin ticket exists pre-kill: only below-capacity intake
    // legitimizes here.
    let slice = &engine.refresh_queue.refresh_ledger()[start.refresh_len..];
    let (latch, latch_violation) =
        head_latch_tick(latch, head_pid, census.head_requested, false, slice);
    SuffixQuantumOut {
        census,
        verdict,
        latch,
        latch_violation,
    }
}

/// Typed head-service state at a live boundary: loader tickets held
/// on the head's views, a queued request for the head pid,
/// arm-outcome records attributing the head pid since a trace floor,
/// and whether every live head view is arming-gated. Gated views
/// record nothing, so any attributed record proves an ungated attempt
/// ran, whatever its outcome kind. All four read clean while the
/// head is deferred (the kill-leg latch is the request field turning).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeadServiceState {
    contexts: usize,
    requested: bool,
    arm_attempts: usize,
    all_gated: bool,
}

/// Read one head-service state from typed engine state against an
/// arm-outcome trace floor. The log is append-only, so the floor
/// slices exactly; live boundaries pass 0 (the head cannot be
/// attempted before it exists, so any head record pre-admission
/// violates). Read side-effect-free; never from log text.
fn head_service_state(engine: &Engine, head_pid: u32, trace_floor: usize) -> HeadServiceState {
    let views = head_view_ids(engine, head_pid);
    HeadServiceState {
        contexts: views
            .iter()
            .flat_map(|id| engine.loader_registry.ids_for_view(*id))
            .count(),
        requested: engine.refresh_queue.contains_key(&head_pid),
        arm_attempts: engine.arm_outcomes()[trace_floor..]
            .iter()
            .filter(|record| record.pid == Some(head_pid))
            .count(),
        all_gated: views.iter().all(|id| engine.loader_arming_gated(*id)),
    }
}

/// Typed per-tick suffix census for one service tick, witnessed from
/// the loader attempt ledger (recycled slots:
/// `loader_registry_reuses_freed_slots_and_retires_contexts`,
/// `loader_257th_arm_succeeds_after_one_retirement`; tombstoned slots
/// are free per `LoaderRegistry::free_slot`): live minted counts
/// before/after, resident view departures in the tick slice (releases
/// or evictions naming a tick-start resident id; transient
/// allocate/release pairs on never-resident ids are benign scheduling
/// noise), whether the resident view set (id, pid and allocation
/// generation) is unchanged, failed rearm attempts (ledger refusals,
/// rolled-back prepares and failed arm outcomes), successful prepares
/// split into foreign/occupied/valid, successful removes, implicit
/// retirements (tombstoned slots overwritten in place), whether every
/// view's ids balance against the slice, the widest per-view load,
/// and the head end-state (loader contexts held, request queued,
/// arm attempts recorded, map occupancy at both tick bounds for
/// forensics, sticky unfinished-row count). Identity, minted counts
/// and per-view maps exclude the head's views (tracking is
/// legitimate). Admission and service are judged by the latch over
/// the refresh ledger, not here: this census carries end-state only.
/// Read side-effect-free from the engine by [`suffix_tick_census`];
/// never from log text.
#[derive(Debug, Clone, Copy)]
struct SuffixTickCensus {
    minted_before: usize,
    minted_after: usize,
    resident_view_events: usize,
    views_stable: bool,
    failed_attempts: usize,
    foreign_prepares: usize,
    occupied_prepares: usize,
    prepares_ok: usize,
    removes_ok: usize,
    implicit_retires: usize,
    views_balanced: bool,
    max_contexts_per_view: usize,
    head_contexts: usize,
    head_requested: bool,
    head_arm_attempts: usize,
    map_start: usize,
    map_end: usize,
    unfinished_rows: usize,
    head_admitted: bool,
}

/// What one suffix tick did. Recycled-slot rearm is ordinary service,
/// not a stall: the serviced prefix retires first, and once the
/// 256-request rotation completes, further ticks rearm retired owned
/// views through recycled loader slots. Whether rearm lands inside
/// the fixed tick window depends on the host-speed-dependent
/// per-tick prefix (wall-quantum-bound), so the verdict pins the
/// causal shape, never a monotonic minted curve. `Rearmed` names net
/// growth, but every net-new context is proven by a validated
/// successful ledger `Prepare` (conservation plus per-prepare
/// validation), never by the attempt counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuffixTickVerdict {
    /// The live set shrank: retirements outran any rearm.
    Retired,
    /// The live set held: an idle tick, or churn that netted flat.
    Steady,
    /// The live set grew through ledger-proven rearm.
    Rearmed,
}

/// Read one suffix tick's census from typed engine state against its
/// start snapshot. All three logs are append-only, so length
/// boundaries slice exactly the tick's entries; a shrunk log would
/// panic here rather than mis-slice. Ownership resolves through the
/// live views (the live path records without pid/owner stamping); a
/// prepare for a gone view counts foreign, fail-safe. Entries the
/// reader cannot attribute (a successful remove/prepare without
/// view/id, unreachable through the registry) are skipped from the
/// per-view maps, which unbalances the equation below instead of
/// passing silently.
///
/// The ledger slice replays in order. A successful remove that closes
/// an unmatched in-slice prepare of the same `(view, id)` is a
/// rolled-back arm (the `PrecheckFailed` shape): both events net out
/// of the per-view maps and the pair counts as one failed attempt, so
/// the tick fails as an arm failure rather than an imbalance.
fn suffix_tick_census(
    engine: &Engine,
    owned: &BTreeSet<u32>,
    head_pid: Option<u32>,
    start: &SuffixTickStart,
    head_admitted: bool,
) -> SuffixTickCensus {
    let end = suffix_tick_snapshot(engine, head_pid);
    let entries = engine.loader_registry.attempts();
    let slice = &entries[start.ledger_len..];
    let mut failed_attempts = 0usize;
    let mut prepares_ok = 0usize;
    let mut removes_ok = 0usize;
    let mut foreign_prepares = 0usize;
    let mut occupied_prepares = 0usize;
    let mut removed: BTreeMap<ProcessViewId, BTreeSet<u16>> = BTreeMap::new();
    let mut prepared: BTreeMap<ProcessViewId, BTreeSet<u16>> = BTreeMap::new();
    // Unmatched successful prepares per (view, id), in slice order.
    let mut unmatched: BTreeMap<(ProcessViewId, u16), usize> = BTreeMap::new();
    // First pass: refusals, prepares and removes with rollback
    // matching. Remove refusals stay silent: several retire paths
    // probe removal as control flow, and a failed remove changes
    // nothing, so conservation is unaffected.
    for entry in slice {
        match entry.kind {
            LoaderAttemptKind::Preflight | LoaderAttemptKind::Prepare
                if entry.refusal.is_some() =>
            {
                failed_attempts += 1;
            }
            LoaderAttemptKind::Prepare if entry.refusal.is_none() => {
                prepares_ok += 1;
                if let (Some(view), Some(id)) = (entry.view, entry.context_id) {
                    *unmatched.entry((view, id.get())).or_default() += 1;
                    prepared.entry(view).or_default().insert(id.get());
                }
            }
            LoaderAttemptKind::Remove if entry.refusal.is_none() => {
                removes_ok += 1;
                if let (Some(view), Some(id)) = (entry.view, entry.context_id) {
                    match unmatched.get_mut(&(view, id.get())) {
                        Some(open) if *open > 0 => {
                            *open -= 1;
                            failed_attempts += 1;
                            if *open == 0 {
                                unmatched.remove(&(view, id.get()));
                                if let Some(ids) = prepared.get_mut(&view) {
                                    ids.remove(&id.get());
                                }
                            }
                        }
                        _ => {
                            removed.entry(view).or_default().insert(id.get());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // Arm attempts on the deferred head are prohibited service no
    // matter how they end: gated views record nothing, so any typed
    // record attributing the head pid proves an ungated attempt ran,
    // even when it left no ticket behind (`Changed` without a bound
    // context, `Deferred`, `NotArmable`). Failing kinds count here
    // and in the global failure bucket; the verdict orders failed
    // attempts first.
    let mut head_arm_attempts = 0usize;
    for record in &engine.arm_outcomes()[start.trace_len..] {
        if arm_outcome_failed(record.kind) {
            failed_attempts += 1;
        }
        if head_pid.is_some_and(|pid| record.pid == Some(pid)) {
            head_arm_attempts += 1;
        }
    }
    // Unfiltered on purpose: head views resolve here so the match
    // below can route them to the head pins instead of foreign.
    let live_pids: BTreeMap<ProcessViewId, u32> = engine
        .views
        .iter()
        .map(|view| (view.id(), view.pid()))
        .collect();
    // Second pass: net successful prepares, each validated. Eligible
    // means a vacated view: every start id removed or overwritten
    // in this slice (retire-then-rearm may take a different slot than
    // the one retired; a tombstoned start id overwritten in place
    // also vacates, which `free_slot` allows). A view outside the
    // start set trips the view-set check first; it counts here as
    // occupied, deterministically.
    // Implicit retirements leave their start views: a tombstoned id
    // overwritten anywhere stops belonging to its start view.
    // Tombstoned sets are disjoint across views (each slot lives on
    // one view), so every overwritten id counts exactly once.
    let mut overwritten: BTreeMap<ProcessViewId, BTreeSet<u16>> = BTreeMap::new();
    for (view, dead) in &start.tombstoned {
        for id in dead {
            if prepared.values().any(|ids| ids.contains(id)) {
                overwritten.entry(*view).or_default().insert(*id);
            }
        }
    }
    let implicit_retires: usize = overwritten.values().map(BTreeSet::len).sum();
    for (view, ids) in &prepared {
        let start_ids = start.per_view.get(view).cloned().unwrap_or_default();
        let vacated = start_ids.iter().all(|id| {
            removed
                .get(view)
                .is_some_and(|retired| retired.contains(id))
                || overwritten.get(view).is_some_and(|gone| gone.contains(id))
        });
        for _id in ids {
            match live_pids.get(view) {
                Some(pid) if Some(*pid) == head_pid => {
                    // Head-governed: the head service pins own it.
                }
                Some(pid) if owned.contains(pid) => {
                    if !(start.per_view.contains_key(view) && vacated) {
                        occupied_prepares += 1;
                    }
                }
                _ => foreign_prepares += 1,
            }
        }
    }
    // Per-view conservation: each start view's end ids must equal
    // its retained ids plus its net slice prepares, with no
    // double-hold formed; views outside the start set must hold
    // nothing.
    let mut views_balanced = true;
    for (view, start_ids) in &start.per_view {
        let end_ids = end.per_view.get(view).cloned().unwrap_or_default();
        let removed_ids = removed.get(view).cloned().unwrap_or_default();
        let overwritten_ids = overwritten.get(view).cloned().unwrap_or_default();
        let prepared_ids = prepared.get(view).cloned().unwrap_or_default();
        let retired: BTreeSet<u16> = removed_ids.union(&overwritten_ids).copied().collect();
        let retained: BTreeSet<u16> = start_ids.difference(&retired).copied().collect();
        if !prepared_ids.is_disjoint(&retained)
            || end_ids != retained.union(&prepared_ids).copied().collect()
        {
            views_balanced = false;
            break;
        }
    }
    if views_balanced {
        for (view, end_ids) in &end.per_view {
            if !start.per_view.contains_key(view) && !end_ids.is_empty() {
                views_balanced = false;
                break;
            }
        }
    }
    let minted_before: usize = start.per_view.values().map(BTreeSet::len).sum();
    let minted_after: usize = end.per_view.values().map(BTreeSet::len).sum();
    let (head_contexts, head_requested) = match head_pid {
        Some(pid) => (
            head_loader_ids(engine, pid).len(),
            engine.refresh_queue.contains_key(&pid),
        ),
        None => (0, false),
    };
    // Resident departures: releases or evictions naming a tick-start
    // resident id. Allocations are not counted (admissions surface in
    // the identity check instead), and transient pairs on
    // never-resident ids are benign scheduling noise.
    let start_ids: BTreeSet<ProcessViewId> = start.per_view.keys().copied().collect();
    let resident_view_events = engine.view_log()[start.viewlog_len..]
        .iter()
        .filter(|entry| {
            matches!(
                entry.kind,
                super::ViewLogKind::Released | super::ViewLogKind::Evicted
            ) && start_ids.contains(&entry.view)
        })
        .count();
    SuffixTickCensus {
        minted_before,
        minted_after,
        resident_view_events,
        views_stable: end.views == start.views,
        failed_attempts,
        foreign_prepares,
        occupied_prepares,
        prepares_ok,
        removes_ok,
        implicit_retires,
        views_balanced,
        max_contexts_per_view: end.per_view.values().map(BTreeSet::len).max().unwrap_or(0),
        head_contexts,
        head_requested,
        head_arm_attempts,
        map_start: start.map_start,
        map_end: engine.refresh_queue.len(),
        unfinished_rows: unfinished_rows(engine),
        head_admitted,
    }
}

/// Classify one suffix tick from its typed census, direct cause
/// evidence before derived state: any resident view departure fails
/// first (no resident churn is expected; transient pairs on
/// never-resident ids are benign and uncounted); then an unstable
/// resident set (a lost view is not a retirement); failed rearm
/// attempts fail (no silent loss); the deferred head must suffer no
/// arm attempt and must hold no loader contexts (tracking views are
/// legitimate; service is deferred); the sticky row count must read
/// exactly one with or without a queued request (admission
/// legitimacy and service are judged by the latch, never here);
/// foreign and occupied prepares fail (rearm is owned-only onto
/// retired slots); the global conservation equation must hold exactly
/// (every net-new context proven by a successful prepare, counting
/// tombstone overwrites as implicit retirements); then per-view
/// balance (no cross-view compensation) and the single-per-view
/// tripwire. Anything else is ordinary FIFO service, named by net
/// delta. The global equation is implied by per-view balance; it
/// stays as defense in depth (and carries Devin's count-expressible
/// counterexample rows), with one table row pinning that it is
/// evaluated.
fn suffix_tick_verdict(census: SuffixTickCensus) -> Result<SuffixTickVerdict, &'static str> {
    if census.resident_view_events > 0 {
        return Err("a resident view was released or evicted during the suffix");
    }
    if !census.views_stable {
        return Err("the resident view set changed during the suffix");
    }
    if census.failed_attempts > 0 {
        return Err("a loader rearm attempt failed");
    }
    if census.head_arm_attempts > 0 {
        return Err("an arm attempt targeted the deferred head");
    }
    if census.head_contexts > 0 {
        return Err("the deferred head holds loader contexts");
    }
    // Sticky-row accounting only: admission legitimacy and service
    // are judged by the latch over the refresh ledger, never here.
    if let Some(reason) = head_row_violation(
        census.head_requested,
        census.head_admitted,
        census.unfinished_rows,
    ) {
        return Err(reason);
    }
    if census.foreign_prepares > 0 {
        return Err("a rearm prepared a non-owned view");
    }
    if census.occupied_prepares > 0 {
        return Err("a rearm targeted an occupied view");
    }
    if census
        .minted_after
        .saturating_add(census.removes_ok)
        .saturating_add(census.implicit_retires)
        != census.minted_before.saturating_add(census.prepares_ok)
    {
        return Err("loader contexts changed without ledger cause");
    }
    if !census.views_balanced {
        return Err("per-view loader contexts do not balance");
    }
    if census.max_contexts_per_view > 1 {
        return Err("a view holds two loader contexts");
    }
    match census.minted_after.cmp(&census.minted_before) {
        std::cmp::Ordering::Greater => Ok(SuffixTickVerdict::Rearmed),
        std::cmp::Ordering::Less => Ok(SuffixTickVerdict::Retired),
        std::cmp::Ordering::Equal => Ok(SuffixTickVerdict::Steady),
    }
}

/// Verdict-helper truth table on scripted censuses: retire, steady
/// and churn ticks pass; minted growth passes only with exact ledger
/// cover (the hosted Shape B rearm trace classifies Rearmed: the old
/// monotonic pin failed it); Devin's cardinality counterexample
/// (growth of 21 with 1 successful prepare) fails conservation, as
/// does conjured growth with none; tombstone overwrites pass with
/// implicit retirements counted; view-log events fail before identity;
/// failed attempts (refusals, rollbacks, failed arm outcomes) fail
/// even when growth is accounted; head contexts and head requests
/// fail (service, not tracking, is deferred); foreign and occupied
/// prepares, view-set change, per-view imbalance and double-holds
/// fail, with check order pinned (events, views, failed, head
/// service, foreign, occupied, conservation, balance, double-hold).
#[test]
fn suffix_tick_verdict_classifies_typed_suffix_census() {
    use SuffixTickVerdict::{Rearmed, Retired, Steady};
    // (minted before/after, view events, views stable, failed,
    // head contexts, head requested, foreign, occupied, prepares ok,
    // removes ok, implicit retires, balanced, max per view, verdict)
    type CensusRow = (
        usize,
        usize,
        usize,
        bool,
        usize,
        usize,
        bool,
        usize,
        usize,
        usize,
        usize,
        usize,
        bool,
        usize,
        Result<SuffixTickVerdict, &'static str>,
    );
    let rows: &[CensusRow] = &[
        // Hosted retire tick (Shape B tick 0, c7/triage2).
        (
            256,
            194,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            0,
            62,
            0,
            true,
            1,
            Ok(Retired),
        ),
        // Hosted rearm tick (Shape B tick 4: minted 3->24, 21 prepares).
        (
            3,
            24,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            21,
            0,
            0,
            true,
            1,
            Ok(Rearmed),
        ),
        // Steady ticks: idle and churn.
        (
            61,
            61,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            0,
            0,
            0,
            true,
            1,
            Ok(Steady),
        ),
        (
            100,
            100,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            3,
            3,
            0,
            true,
            1,
            Ok(Steady),
        ),
        // Retirements plus churn.
        (
            10,
            7,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            2,
            5,
            0,
            true,
            1,
            Ok(Retired),
        ),
        // Minimal owned rearm.
        (
            100,
            101,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            1,
            0,
            0,
            true,
            1,
            Ok(Rearmed),
        ),
        // Tombstone-overwrite accept: one prepare reuses a start-
        // tombstoned slot, counted as an implicit retirement.
        (
            100,
            100,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            1,
            0,
            1,
            true,
            1,
            Ok(Steady),
        ),
        // Overwrite plus vacant rearm: growth with exact cover.
        (
            100,
            101,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            2,
            0,
            1,
            true,
            1,
            Ok(Rearmed),
        ),
        // Devin's cardinality counterexample: growth of 21 with 1
        // successful prepare fails conservation (consistent shape).
        (
            3,
            24,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            1,
            0,
            0,
            false,
            1,
            Err("loader contexts changed without ledger cause"),
        ),
        // Defense in depth: the global equation is evaluated even when
        // per-view balance claims to hold (kills a dropped equation).
        (
            3,
            24,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            1,
            0,
            0,
            true,
            1,
            Err("loader contexts changed without ledger cause"),
        ),
        // Conjured growth with no prepares at all.
        (
            24,
            30,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            0,
            0,
            0,
            false,
            1,
            Err("loader contexts changed without ledger cause"),
        ),
        (
            0,
            5,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            0,
            0,
            0,
            false,
            1,
            Err("loader contexts changed without ledger cause"),
        ),
        // Failed attempts fail, even when growth is accounted.
        (
            100,
            100,
            0,
            true,
            1,
            0,
            false,
            0,
            0,
            0,
            0,
            0,
            true,
            1,
            Err("a loader rearm attempt failed"),
        ),
        (
            100,
            105,
            0,
            true,
            1,
            0,
            false,
            0,
            0,
            5,
            0,
            0,
            true,
            1,
            Err("a loader rearm attempt failed"),
        ),
        // Rolled-back arm: prepare and remove net out, balanced holds,
        // but the failure is reported as an arm failure.
        (
            100,
            100,
            0,
            true,
            1,
            0,
            false,
            0,
            0,
            1,
            1,
            0,
            true,
            1,
            Err("a loader rearm attempt failed"),
        ),
        // Foreign prepares fail, many or single.
        (
            200,
            205,
            0,
            true,
            0,
            0,
            false,
            2,
            0,
            5,
            0,
            0,
            true,
            1,
            Err("a rearm prepared a non-owned view"),
        ),
        (
            100,
            101,
            0,
            true,
            0,
            0,
            false,
            1,
            0,
            1,
            0,
            0,
            true,
            1,
            Err("a rearm prepared a non-owned view"),
        ),
        // Occupied prepares fail (the double they form trips max next).
        (
            200,
            205,
            0,
            true,
            0,
            0,
            false,
            0,
            1,
            5,
            0,
            0,
            true,
            2,
            Err("a rearm targeted an occupied view"),
        ),
        // Two eligible prepares on one vacant view: conservation and
        // balance hold, the single-per-view tripwire fires.
        (
            200,
            202,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            2,
            0,
            0,
            true,
            2,
            Err("a view holds two loader contexts"),
        ),
        // Cross-view compensation: counts hold but per-view balance fails.
        (
            100,
            100,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            1,
            1,
            0,
            false,
            1,
            Err("per-view loader contexts do not balance"),
        ),
        // View loss with proper removal: conservation holds, identity fails.
        (
            200,
            190,
            0,
            false,
            0,
            0,
            false,
            0,
            0,
            0,
            10,
            0,
            true,
            1,
            Err("the resident view set changed during the suffix"),
        ),
        // View loss in a rearm shape still reports the view set first.
        (
            3,
            24,
            0,
            false,
            0,
            0,
            false,
            0,
            0,
            21,
            0,
            0,
            true,
            1,
            Err("the resident view set changed during the suffix"),
        ),
        // Resident departures fail before identity, single or paired.
        // Transient pairs on never-resident ids are uncounted by the
        // reader (scripted phase below), so they never reach this arm.
        (
            100,
            100,
            1,
            true,
            0,
            0,
            false,
            0,
            0,
            0,
            0,
            0,
            true,
            1,
            Err("a resident view was released or evicted during the suffix"),
        ),
        (
            200,
            190,
            2,
            false,
            0,
            0,
            false,
            0,
            0,
            0,
            10,
            0,
            true,
            1,
            Err("a resident view was released or evicted during the suffix"),
        ),
        // Check order: events over views, views over failed, failed
        // over head service, head service over foreign, foreign over
        // occupied, occupied over conservation, balanced over
        // double-hold.
        (
            3,
            24,
            2,
            false,
            1,
            1,
            true,
            1,
            1,
            1,
            0,
            0,
            false,
            2,
            Err("a resident view was released or evicted during the suffix"),
        ),
        (
            100,
            100,
            0,
            false,
            1,
            0,
            false,
            0,
            0,
            0,
            0,
            0,
            true,
            1,
            Err("the resident view set changed during the suffix"),
        ),
        (
            100,
            105,
            0,
            true,
            1,
            0,
            false,
            2,
            0,
            5,
            0,
            0,
            true,
            1,
            Err("a loader rearm attempt failed"),
        ),
        (
            200,
            205,
            0,
            true,
            0,
            0,
            false,
            2,
            1,
            5,
            0,
            0,
            true,
            2,
            Err("a rearm prepared a non-owned view"),
        ),
        (
            3,
            24,
            0,
            true,
            0,
            0,
            false,
            0,
            1,
            1,
            0,
            0,
            false,
            2,
            Err("a rearm targeted an occupied view"),
        ),
        (
            100,
            100,
            0,
            true,
            0,
            0,
            false,
            0,
            0,
            1,
            1,
            0,
            false,
            2,
            Err("per-view loader contexts do not balance"),
        ),
        // The deferred head holds contexts: armed, ticketed service.
        (
            100,
            100,
            0,
            true,
            0,
            1,
            false,
            0,
            0,
            0,
            0,
            0,
            true,
            1,
            Err("the deferred head holds loader contexts"),
        ),
        // The deferred head holds a queued request with its row:
        // admission legitimacy is the latch's job (ledger intake
        // occupancy), so the verdict passes mechanics and rows.
        (
            100,
            100,
            0,
            true,
            0,
            0,
            true,
            0,
            0,
            0,
            0,
            0,
            true,
            1,
            Ok(Steady),
        ),
        // Order: head contexts over row rule over foreign.
        (
            100,
            101,
            0,
            true,
            0,
            1,
            true,
            1,
            0,
            1,
            0,
            0,
            true,
            1,
            Err("the deferred head holds loader contexts"),
        ),
        (
            100,
            101,
            0,
            true,
            0,
            0,
            true,
            1,
            0,
            1,
            0,
            0,
            true,
            1,
            Err("a rearm prepared a non-owned view"),
        ),
    ];
    for (
        minted_before,
        minted_after,
        resident_view_events,
        views_stable,
        failed_attempts,
        head_contexts,
        head_requested,
        foreign_prepares,
        occupied_prepares,
        prepares_ok,
        removes_ok,
        implicit_retires,
        views_balanced,
        max_per_view,
        verdict,
    ) in rows.iter().copied()
    {
        assert_eq!(
            suffix_tick_verdict(SuffixTickCensus {
                minted_before,
                minted_after,
                resident_view_events,
                views_stable,
                failed_attempts,
                foreign_prepares,
                occupied_prepares,
                prepares_ok,
                removes_ok,
                implicit_retires,
                views_balanced,
                max_contexts_per_view: max_per_view,
                head_contexts,
                head_requested,
                head_arm_attempts: 0,
                map_start: 256,
                map_end: 256,
                unfinished_rows: 1,
                head_admitted: false,
            }),
            verdict,
            "minted={minted_before}->{minted_after} events={resident_view_events} stable={views_stable} failed={failed_attempts} \
             head_ctx={head_contexts} head_req={head_requested} foreign={foreign_prepares} occupied={occupied_prepares} \
             p={prepares_ok} r={removes_ok} i={implicit_retires} balanced={views_balanced} max_per_view={max_per_view}"
        );
    }
    // Head arm attempts: (attempts, failed, contexts, requested,
    // verdict). Everything else reads clean. The arm pin owns its
    // reason except against the global failure bucket, which orders
    // first; it orders before the end-state head pins.
    let clean = SuffixTickCensus {
        minted_before: 100,
        minted_after: 100,
        resident_view_events: 0,
        views_stable: true,
        failed_attempts: 0,
        foreign_prepares: 0,
        occupied_prepares: 0,
        prepares_ok: 0,
        removes_ok: 0,
        implicit_retires: 0,
        views_balanced: true,
        max_contexts_per_view: 1,
        head_contexts: 0,
        head_requested: false,
        head_arm_attempts: 0,
        map_start: 256,
        map_end: 256,
        unfinished_rows: 1,
        head_admitted: false,
    };
    for (attempts, failed, contexts, requested, verdict) in [
        (
            1,
            0,
            0,
            false,
            Err("an arm attempt targeted the deferred head"),
        ),
        (
            2,
            0,
            0,
            false,
            Err("an arm attempt targeted the deferred head"),
        ),
        (1, 1, 0, false, Err("a loader rearm attempt failed")),
        (
            1,
            0,
            1,
            false,
            Err("an arm attempt targeted the deferred head"),
        ),
        (
            1,
            0,
            0,
            true,
            Err("an arm attempt targeted the deferred head"),
        ),
    ]
        as [(
            usize,
            usize,
            usize,
            bool,
            Result<SuffixTickVerdict, &'static str>,
        ); 5]
    {
        assert_eq!(
            suffix_tick_verdict(SuffixTickCensus {
                failed_attempts: failed,
                head_contexts: contexts,
                head_requested: requested,
                head_arm_attempts: attempts,
                ..clean
            }),
            verdict,
            "attempts={attempts} failed={failed} ctx={contexts} req={requested}"
        );
    }
    // Sticky-row accounting: (requested, admitted, rows, failed,
    // contexts, map start/end, verdict). Admission legitimacy and
    // service live in the latch now; the verdict only pins the row:
    // queued requests carry it, drained-but-admitted requests keep
    // it, and map occupancy is invisible here by design (last two
    // rows). Order: failed first, then contexts, then rows.
    for (requested, admitted, rows, failed, contexts, map_start, map_end, verdict) in [
        (true, false, 1, 0, 0, 256, 256, Ok(Steady)),
        (
            true,
            false,
            0,
            0,
            0,
            256,
            256,
            Err("the head request lacks its unfinished row"),
        ),
        (
            true,
            false,
            2,
            0,
            0,
            256,
            256,
            Err("the head request lacks its unfinished row"),
        ),
        (true, true, 1, 0, 0, 256, 256, Ok(Steady)),
        (
            true,
            true,
            0,
            0,
            0,
            256,
            256,
            Err("the head request lacks its unfinished row"),
        ),
        (false, true, 1, 0, 0, 256, 256, Ok(Steady)),
        (
            false,
            true,
            0,
            0,
            0,
            256,
            256,
            Err("the admitted head lost its unfinished row"),
        ),
        (
            false,
            true,
            2,
            0,
            0,
            256,
            256,
            Err("the admitted head lost its unfinished row"),
        ),
        (false, false, 0, 0, 0, 256, 256, Ok(Steady)),
        (false, false, 1, 0, 0, 256, 256, Ok(Steady)),
        (false, false, 2, 0, 0, 256, 256, Ok(Steady)),
        (
            true,
            false,
            0,
            1,
            0,
            256,
            256,
            Err("a loader rearm attempt failed"),
        ),
        (
            true,
            false,
            0,
            0,
            1,
            256,
            256,
            Err("the deferred head holds loader contexts"),
        ),
        (
            false,
            true,
            0,
            0,
            1,
            256,
            256,
            Err("the deferred head holds loader contexts"),
        ),
        (true, false, 1, 0, 0, 234, 234, Ok(Steady)),
        (true, false, 1, 0, 0, 0, 0, Ok(Steady)),
    ]
        as [(
            bool,
            bool,
            usize,
            usize,
            usize,
            usize,
            usize,
            Result<SuffixTickVerdict, &'static str>,
        ); 16]
    {
        assert_eq!(
            suffix_tick_verdict(SuffixTickCensus {
                failed_attempts: failed,
                head_contexts: contexts,
                head_requested: requested,
                head_admitted: admitted,
                map_start,
                map_end,
                unfinished_rows: rows,
                ..clean
            }),
            verdict,
            "req={requested} adm={admitted} rows={rows} failed={failed} ctx={contexts} map={map_start}->{map_end}"
        );
    }
}

/// Arm-outcome mapping truth table: ordinary and generation-lost
/// failures plus invariants fail; successful, deferred and unarmable
/// attempts pass.
#[test]
fn arm_outcome_failed_classifies_arm_kinds() {
    use ArmOutcomeKind::{
        Changed, Deferred, GenerationLost, Invariant, NotArmable, OrdinaryFailure,
    };
    for (kind, failed) in [
        (Changed, false),
        (
            Deferred {
                site: ArmDeferralSite::PinsWait,
            },
            false,
        ),
        (
            Deferred {
                site: ArmDeferralSite::ApplyDenied,
            },
            false,
        ),
        (NotArmable, false),
        (OrdinaryFailure, true),
        (GenerationLost, true),
        (Invariant, true),
    ] {
        assert_eq!(arm_outcome_failed(kind), failed, "{kind:?}");
    }
}

/// Sticky-row and kill-decision truth tables: exactly one row
/// holds (absence and duplication fail closed); the row violation
/// splits queued from drained-but-admitted; the kill exits at first
/// admission sighting normally and at proven service (or budget end
/// carrying the row) when pre-admitted; only a completing twin
/// ticket frees a slot.
#[test]
fn head_row_and_exit_predicates_classify() {
    for (rows, ok) in [(0, false), (1, true), (2, false)] {
        assert_eq!(head_rows_ok(rows), ok, "rows={rows}");
    }
    for (requested, admitted, rows, violated) in [
        (true, false, 1, false),
        (true, false, 0, true),
        (true, false, 2, true),
        (true, true, 1, false),
        (true, true, 0, true),
        (false, true, 1, false),
        (false, true, 0, true),
        (false, true, 2, true),
        (false, false, 0, false),
        (false, false, 1, false),
        (false, false, 2, false),
    ] {
        assert_eq!(
            head_row_violation(requested, admitted, rows).is_some(),
            violated,
            "req={requested} adm={admitted} rows={rows}"
        );
    }
    assert_eq!(
        head_row_violation(true, false, 0),
        Some("the head request lacks its unfinished row")
    );
    assert_eq!(
        head_row_violation(false, true, 0),
        Some("the admitted head lost its unfinished row")
    );
    let admitted = HeadLatch::Admitted {
        lineage: BTreeSet::from([7]),
    };
    for (latch, pre, exit) in [
        (&HeadLatch::Unadmitted, false, false),
        (&HeadLatch::Unadmitted, true, false),
        (&admitted, false, true),
        (&admitted, true, false),
        (&HeadLatch::Serviced, false, true),
        (&HeadLatch::Serviced, true, true),
    ] {
        assert_eq!(
            kill_should_exit(latch, pre),
            exit,
            "latch={latch:?} pre={pre}"
        );
    }
    for (pre, ticks, exit) in [
        (false, 0, false),
        (false, 30, false),
        (true, 0, false),
        (true, 29, false),
        (true, 30, true),
        (true, 31, true),
    ] {
        assert_eq!(kill_budget_exit(pre, ticks), exit, "pre={pre} t={ticks}");
    }
    for (prev, now, freed) in [
        (false, false, false),
        (false, true, false),
        (true, false, true),
        (true, true, false),
    ] {
        assert_eq!(
            slot_freed_this_tick(prev, now),
            freed,
            "prev={prev} now={now}"
        );
    }
}

/// Builds a synthetic ledger entry for latch transition tests (the
/// latch reads order and fields, never ordinals).
fn refresh_test_entry(
    pid: u32,
    serial: u64,
    prev_serial: Option<u64>,
    occupancy: usize,
    kind: RefreshEventKind,
    cause: Option<RefreshRemovalCause>,
) -> RefreshLedgerEntry {
    RefreshLedgerEntry {
        ordinal: 0,
        pid,
        serial,
        prev_serial,
        occupancy,
        kind,
        cause,
    }
}

/// Latch transition table: every state/input edge of
/// `head_latch_tick` over synthetic ledger slices. Admission needs
/// below-capacity intake (or a kill freed slot); service needs an
/// exact-lineage `Completed` record; every removal, escalation shed,
/// foreign generation and queue/ledger divergence fails closed with
/// its exact violation.
#[test]
fn head_latch_transitions_classify() {
    use HeadLatch::{Admitted, Serviced, Unadmitted};
    use HeadLatchViolation::{
        AtCapacity, DroppedPassEscalation, ForeignGeneration, LedgerGap, SilentRemoval,
    };
    use RefreshEventKind::{
        Admitted as EvAdmitted, Completed, CompletedEscalated, Removed, Renewed,
    };
    use RefreshRemovalCause::{ExitReclaim, OwnerClear};
    const HEAD: u32 = 4242;
    const OTHER: u32 = 777;
    let lin = |serials: &[u64]| Admitted {
        lineage: serials.iter().copied().collect(),
    };
    let adm = |pid: u32, serial: u64, occ: usize| {
        refresh_test_entry(pid, serial, None, occ, EvAdmitted, None)
    };
    let comp = |pid: u32, serial: u64| refresh_test_entry(pid, serial, None, 0, Completed, None);
    let esc =
        |pid: u32, serial: u64| refresh_test_entry(pid, serial, None, 0, CompletedEscalated, None);
    // (state, requested, freed, entries, next, violation)
    type LatchRow = (
        HeadLatch,
        bool,
        bool,
        Vec<RefreshLedgerEntry>,
        HeadLatch,
        Option<HeadLatchViolation>,
    );
    let rows: Vec<LatchRow> = vec![
        (Unadmitted, false, false, vec![], Unadmitted, None),
        (
            Unadmitted,
            true,
            false,
            vec![adm(HEAD, 10, 100)],
            lin(&[10]),
            None,
        ),
        (
            Unadmitted,
            true,
            false,
            vec![adm(HEAD, 10, 256)],
            Unadmitted,
            Some(AtCapacity { occupancy: 256 }),
        ),
        (
            Unadmitted,
            true,
            true,
            vec![adm(HEAD, 10, 256)],
            lin(&[10]),
            None,
        ),
        (
            Unadmitted,
            true,
            false,
            vec![adm(HEAD, 10, 257)],
            Unadmitted,
            Some(AtCapacity { occupancy: 257 }),
        ),
        (
            Unadmitted,
            true,
            false,
            vec![],
            Unadmitted,
            Some(LedgerGap {
                detail: "queue without admission record",
            }),
        ),
        (
            Unadmitted,
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(10), 0, Renewed, None)],
            Unadmitted,
            Some(LedgerGap {
                detail: "renewal without admission",
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![comp(HEAD, 10)],
            Unadmitted,
            Some(LedgerGap {
                detail: "completion without admission",
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![refresh_test_entry(
                HEAD,
                10,
                None,
                0,
                Removed,
                Some(ExitReclaim),
            )],
            Unadmitted,
            Some(SilentRemoval {
                cause: Some(ExitReclaim),
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![adm(OTHER, 1, 5), comp(OTHER, 1)],
            Unadmitted,
            None,
        ),
        (lin(&[10]), true, false, vec![], lin(&[10]), None),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(10), 0, Renewed, None)],
            lin(&[10, 11]),
            None,
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(9), 0, Renewed, None)],
            lin(&[10]),
            Some(LedgerGap {
                detail: "renewal of unknown generation",
            }),
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, None, 0, Renewed, None)],
            lin(&[10]),
            Some(LedgerGap {
                detail: "renewal without previous serial",
            }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![comp(HEAD, 10)],
            Serviced,
            None,
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![comp(HEAD, 99)],
            lin(&[10]),
            Some(ForeignGeneration { serial: 99 }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![],
            lin(&[10]),
            Some(SilentRemoval { cause: None }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![refresh_test_entry(
                HEAD,
                10,
                None,
                0,
                Removed,
                Some(OwnerClear),
            )],
            lin(&[10]),
            Some(SilentRemoval {
                cause: Some(OwnerClear),
            }),
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(
                HEAD,
                10,
                None,
                0,
                Removed,
                Some(OwnerClear),
            )],
            lin(&[10]),
            Some(SilentRemoval {
                cause: Some(OwnerClear),
            }),
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![adm(HEAD, 11, 5)],
            lin(&[10]),
            Some(LedgerGap {
                detail: "admission while already admitted",
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![adm(HEAD, 10, 100), comp(HEAD, 10)],
            Serviced,
            None,
        ),
        (Serviced, false, false, vec![], Serviced, None),
        (
            Serviced,
            true,
            false,
            vec![],
            Serviced,
            Some(LedgerGap {
                detail: "reappearance without re-admission",
            }),
        ),
        (
            Serviced,
            false,
            false,
            vec![comp(HEAD, 10)],
            Serviced,
            Some(LedgerGap {
                detail: "completion after service",
            }),
        ),
        (
            Serviced,
            false,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(10), 0, Renewed, None)],
            Serviced,
            Some(LedgerGap {
                detail: "renewal after service",
            }),
        ),
        (
            Serviced,
            true,
            false,
            vec![adm(HEAD, 11, 100)],
            lin(&[11]),
            None,
        ),
        (
            Serviced,
            true,
            false,
            vec![adm(HEAD, 11, 256)],
            Serviced,
            Some(AtCapacity { occupancy: 256 }),
        ),
        (
            Serviced,
            true,
            true,
            vec![adm(HEAD, 11, 256)],
            lin(&[11]),
            None,
        ),
        // An escalation shed is removal in every latch state, even
        // when the serial matches the lineage: the inventory
        // transaction failed, so it proves no service.
        (
            Unadmitted,
            false,
            false,
            vec![esc(HEAD, 10)],
            Unadmitted,
            Some(DroppedPassEscalation { serial: 10 }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![esc(HEAD, 10)],
            lin(&[10]),
            Some(DroppedPassEscalation { serial: 10 }),
        ),
        (
            Serviced,
            false,
            false,
            vec![esc(HEAD, 10)],
            Serviced,
            Some(DroppedPassEscalation { serial: 10 }),
        ),
    ];
    for (i, (state, requested, freed, entries, next, violation)) in rows.into_iter().enumerate() {
        assert_eq!(
            head_latch_tick(&state, HEAD, requested, freed, &entries),
            (next, violation),
            "row {i}"
        );
    }
}

/// Census-reader integration on a scripted engine: drives the real
/// registry seam (preflight/prepare/tombstone/remove with real ledger
/// entries) through retire, recycled-slot rearm, dangling preflight,
/// refusal, foreign prepare, occupied prepare and view-drop phases,
/// asserting the exact census facts plus the classifier verdict at
/// each phase. The rearm phase proves the `Rearmed` branch end to end
/// (census to verdict) with a genuinely recycled slot id and a
/// stamped incarnation.
#[test]
fn suffix_tick_census_accounts_ledger_events_on_a_scripted_engine() {
    const WHAT: &str = "suffix-census-scripted";
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    fn sleeper() -> Sleeper {
        Sleeper {
            child: Command::new("sleep")
                .arg("120")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("a sleeper peer"),
        }
    }
    fn spec(view: ProcessViewId) -> LoaderContextSpec {
        LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: p11scope_manifest::elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        }
    }
    let owned_peer = sleeper();
    let foreign_peer = sleeper();
    let owned_pid = owned_peer.child.id();
    let foreign_pid = foreign_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    let view_a = ProcessViewId(0);
    let view_b = ProcessViewId(1);
    engine
        .views
        .push(ProcessView::open(view_a, owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(view_b, foreign_pid).expect("foreign view"));
    engine.next_view_id = 2;
    // Fill to capacity on filler views over the owned pid (254 more
    // views, one context each): later rearms must recycle, never take
    // fresh ids.
    for _ in 0..(MAX_LOADER_CONTEXTS - 2) {
        let view = ProcessViewId(engine.next_view_id);
        engine.next_view_id += 1;
        engine
            .views
            .push(ProcessView::open(view, owned_pid).expect("filler view"));
    }
    let prepare_on = |engine: &mut Engine, view: ProcessViewId| {
        let prepared = engine
            .loader_registry
            .preflight(spec(view))
            .expect("scripted preflight");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("scripted prepare")
    };
    let id_a = prepare_on(&mut engine, view_a);
    assert_eq!(id_a.get(), 1, "{WHAT}: first id");
    let id_b = prepare_on(&mut engine, view_b);
    assert_eq!(id_b.get(), 2, "{WHAT}: second id");
    for view in engine
        .views
        .iter()
        .skip(2)
        .map(ProcessView::id)
        .collect::<Vec<_>>()
    {
        prepare_on(&mut engine, view);
    }
    assert_eq!(engine.loader_registry.successful_prepare_count(), 256);
    engine.loader_registry.mark_attached(id_a).unwrap();

    // Retire: the owned context leaves through tombstone+remove.
    let start = suffix_tick_snapshot(&engine, None);
    assert_eq!(minted_ids(&engine).len(), 256);
    engine.loader_registry.tombstone(id_a).unwrap();
    engine.loader_registry.remove(id_a).unwrap();
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.minted_before, census.minted_after), (256, 255));
    assert_eq!((census.prepares_ok, census.removes_ok), (0, 1));
    assert_eq!(census.failed_attempts, 0);
    assert!(census.views_stable);
    assert!(census.views_balanced);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Retired));

    // Rearm: the owned view takes back its own freed slot (lowest
    // free), with a stamped incarnation on the reused slot.
    let start = suffix_tick_snapshot(&engine, None);
    let rearmed = prepare_on(&mut engine, view_a);
    assert_eq!(rearmed.get(), 1, "{WHAT}: the freed slot recycles");
    assert!(
        engine
            .loader_registry
            .context(rearmed)
            .unwrap()
            .incarnation_start_ns
            .is_some(),
        "{WHAT}: the reused slot stamps its incarnation"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.minted_before, census.minted_after), (255, 256));
    assert_eq!((census.prepares_ok, census.removes_ok), (1, 0));
    assert_eq!(census.failed_attempts, 0);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(census.occupied_prepares, 0);
    assert!(census.views_balanced);
    assert_eq!(census.max_contexts_per_view, 1);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Rearmed));

    // Refusal at capacity: no free slot, so the preflight fails with
    // the named capacity reason and the tick fails on it.
    let start = suffix_tick_snapshot(&engine, None);
    let refusal = engine.loader_registry.preflight(spec(view_a)).unwrap_err();
    assert_eq!(
        refusal,
        crate::discovery::loader::LOADER_CAPACITY_EXHAUSTED_REASON
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.failed_attempts, 1);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a loader rearm attempt failed")
    );

    // Dangling preflight: free one filler slot, then preflight
    // without preparing (the Deferred shape). No allocation, no
    // failure: an ordinary retire tick.
    let filler_three = crate::discovery::loader::LoaderContextId::from_case_id(2);
    engine
        .loader_registry
        .cancel_prepared(filler_three)
        .unwrap();
    let start = suffix_tick_snapshot(&engine, None);
    engine.loader_registry.remove(filler_three).unwrap();
    let _dangling = engine
        .loader_registry
        .preflight(spec(view_a))
        .expect("a freed slot preflights");
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.prepares_ok, census.removes_ok), (0, 1));
    assert_eq!(census.failed_attempts, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Retired));

    // Foreign prepare: the freed slot goes to the foreign view.
    let start = suffix_tick_snapshot(&engine, None);
    let foreign_id = prepare_on(&mut engine, view_b);
    assert_eq!(foreign_id.get(), 3, "{WHAT}: the freed slot recycles");
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.foreign_prepares, 1);
    assert_eq!(census.max_contexts_per_view, 2);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a rearm prepared a non-owned view")
    );

    // Occupied prepare: the owned view already holds a context.
    let filler_four = crate::discovery::loader::LoaderContextId::from_case_id(3);
    engine.loader_registry.cancel_prepared(filler_four).unwrap();
    let start = suffix_tick_snapshot(&engine, None);
    engine.loader_registry.remove(filler_four).unwrap();
    let _second_on_a = prepare_on(&mut engine, view_a);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.occupied_prepares, 1);
    assert_eq!(census.max_contexts_per_view, 2);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a rearm targeted an occupied view")
    );

    // View drop: the owned view leaves with its contexts still
    // registered. Conservation breaks too, but the view set reports
    // first: a lost view is not a retirement.
    let start = suffix_tick_snapshot(&engine, None);
    engine.views.retain(|view| view.id() != view_a);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert!(!census.views_stable);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("the resident view set changed during the suffix")
    );
}

/// Census-reader integration, second engine: tombstoned-in-place
/// overwrite (accepted with an implicit retirement), rolled-back arm
/// (fails as an arm failure, not an imbalance), same-id view reuse
/// through the real allocate/release funnel (fails on generation,
/// not just membership), and a doubled identical gap failure (one
/// deduped skip row, two traced failures).
#[test]
fn suffix_tick_census_accepts_contract_recycling_shapes() {
    const WHAT: &str = "suffix-census-recycling";
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    fn spec(view: ProcessViewId) -> LoaderContextSpec {
        LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: p11scope_manifest::elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        }
    }
    let peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a sleeper peer"),
    };
    let owned_pid = peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    let view_a = ProcessViewId(0);
    let view_c = ProcessViewId(1);
    let view_d = ProcessViewId(2);
    for view in [view_a, view_c, view_d] {
        engine
            .views
            .push(ProcessView::open(view, owned_pid).expect("owned view"));
    }
    engine.next_view_id = 100;
    // Fill to capacity without views (registry mechanics only): later
    // prepares must recycle, never take fresh ids.
    for ordinal in 0..(MAX_LOADER_CONTEXTS - 2) {
        let prepared = engine
            .loader_registry
            .preflight(spec(ProcessViewId(1000 + ordinal as u32)))
            .expect("envelope fill must preflight");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    let prepare_on = |engine: &mut Engine, view: ProcessViewId| {
        let prepared = engine
            .loader_registry
            .preflight(spec(view))
            .expect("scripted preflight");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("scripted prepare")
    };
    let id_a = prepare_on(&mut engine, view_a);
    assert_eq!(id_a.get(), 255, "{WHAT}: owned id");
    let id_c = prepare_on(&mut engine, view_c);
    assert_eq!(id_c.get(), 256, "{WHAT}: owned id");
    assert_eq!(engine.loader_registry.successful_prepare_count(), 256);
    engine.loader_registry.mark_attached(id_c).unwrap();

    // Tombstoned-in-place overwrite: the slot retires without any
    // `Remove` entry (the `free_slot` contract), then a cross-view
    // prepare takes it. Accepted: one implicit retirement, balanced.
    engine.loader_registry.tombstone(id_c).unwrap();
    let start = suffix_tick_snapshot(&engine, None);
    let overwrite = prepare_on(&mut engine, view_d);
    assert_eq!(overwrite.get(), 256, "{WHAT}: the tombstoned slot recycles");
    assert!(
        engine
            .loader_registry
            .context(overwrite)
            .unwrap()
            .incarnation_start_ns
            .is_some(),
        "{WHAT}: the reused slot stamps its incarnation"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.minted_before, census.minted_after), (2, 2));
    assert_eq!((census.prepares_ok, census.removes_ok), (1, 0));
    assert_eq!(census.implicit_retires, 1);
    assert_eq!(census.failed_attempts, 0);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(census.occupied_prepares, 0);
    assert!(census.views_balanced);
    assert_eq!(census.max_contexts_per_view, 1);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Rolled-back arm: prepare then cancel+remove of a fresh id in one
    // slice (the `PrecheckFailed` shape). Netted out of the maps and
    // reported as an arm failure, not an imbalance.
    let filler = crate::discovery::loader::LoaderContextId::from_case_id(6);
    engine.loader_registry.cancel_prepared(filler).unwrap();
    engine.loader_registry.remove(filler).unwrap();
    let view_e = ProcessViewId(3);
    engine
        .views
        .push(ProcessView::open(view_e, owned_pid).expect("owned view"));
    let start = suffix_tick_snapshot(&engine, None);
    let rolled = prepare_on(&mut engine, view_e);
    assert_eq!(rolled.get(), 7, "{WHAT}: the freed slot recycles");
    engine.loader_registry.cancel_prepared(rolled).unwrap();
    engine.loader_registry.remove(rolled).unwrap();
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.prepares_ok, census.removes_ok), (1, 1));
    assert_eq!(census.failed_attempts, 1);
    assert!(census.views_balanced);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a loader rearm attempt failed")
    );

    // Same-id reuse through the real funnel: drop a view, release its
    // id, and readmit the same pid under the recycled numeric id. The
    // `(id, pid)` pair is identical and the pin still matches, but the
    // allocation generation differs, so the census fails on the
    // resident departure first (the release names a start-resident
    // id; the re-allocation is uncounted).
    let recycled = engine.allocate_view_id().unwrap();
    let view_f = recycled;
    engine
        .views
        .push(ProcessView::open(view_f, owned_pid).expect("owned view"));
    let start = suffix_tick_snapshot(&engine, None);
    engine.views.retain(|view| view.id() != view_f);
    engine.release_view_id(view_f);
    let reused = engine.allocate_view_id().unwrap();
    assert_eq!(reused, view_f, "{WHAT}: the retired id is reused");
    let replacement = ProcessView::open(reused, owned_pid).expect("replacement view");
    assert!(
        replacement.still_the_same(),
        "{WHAT}: the pin cannot tell the generations apart"
    );
    engine.views.push(replacement);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.resident_view_events, 1);
    assert!(!census.views_stable);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a resident view was released or evicted during the suffix")
    );

    // Transient pair on a never-resident id: allocate and release
    // without ever pushing a view (the scheduling-noise shape
    // ordinary service produces). Both entries are visible in the
    // slice, but neither names a resident, so the tick proceeds.
    let start = suffix_tick_snapshot(&engine, None);
    let transient = engine.allocate_view_id().unwrap();
    engine.release_view_id(transient);
    assert_eq!(
        engine.view_log()[start.viewlog_len..].len(),
        2,
        "{WHAT}: both transient entries are visible in the slice"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.resident_view_events, 0);
    assert!(census.views_stable);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Doubled identical gap failure: two `loader_arm_gap` losses with
    // the same constant reason file one deduped skip row but two
    // traced failures, so the tick still fails.
    let start = suffix_tick_snapshot(&engine, None);
    let skips_before = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live loader arming")
        .count();
    engine.loader_arm_gap(view_a, "test gap reason").unwrap();
    engine.loader_arm_gap(view_a, "test gap reason").unwrap();
    let skips_after = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live loader arming")
        .count();
    assert_eq!(
        skips_after,
        skips_before + 1,
        "{WHAT}: the identical reason dedupes to one skip row"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.failed_attempts, 2);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a loader rearm attempt failed")
    );

    // Arm-outcome trace: arming an already-armed view through the real
    // `arm_loader_or_partial` funnel records exactly one `Changed`
    // entry (not a failure) and advances the arm counter by one, so
    // every attempt has exactly one trace entry.
    engine.scope = Scope::Pid(owned_pid);
    let position = engine
        .views
        .iter()
        .position(|view| view.id() == view_a)
        .expect("owned view still resident");
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let arms_before = engine.loader_arms;
    let trace_before = engine.arm_outcomes().len();
    let armed = engine
        .arm_loader_or_partial(
            position,
            &mut session,
            &mut additions_allowed,
            &mut pending_views,
        )
        .expect("an already-armed view arms without invariant failure");
    assert!(!armed, "{WHAT}: the armed view needs no new arm");
    assert_eq!(engine.loader_arms, arms_before + 1);
    let trace = &engine.arm_outcomes()[trace_before..];
    assert_eq!(trace.len(), 1, "{WHAT}: one trace entry per attempt");
    assert_eq!(trace[0].view, view_a);
    assert_eq!(trace[0].pid, Some(owned_pid));
    assert_eq!(trace[0].kind, ArmOutcomeKind::Changed);
}

/// Head-service pins on a scripted engine: a tracking view for the
/// head is tolerated (identity excludes it), while a loader context
/// or a queued request on the head fails with the head-specific
/// verdicts (before the foreign bucket, which would otherwise claim
/// head prepares).
#[test]
fn suffix_head_view_pins_service_without_tracking() {
    const WHAT: &str = "suffix-head-pins";
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    assert!(head_view_ids(&engine, head_pid).is_empty());
    assert!(head_loader_ids(&engine, head_pid).is_empty());
    let view_owned = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view_owned, owned_pid).expect("owned view"));
    engine.next_view_id = 1;
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_owned,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: p11scope_manifest::elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("scripted preflight");
    engine
        .loader_registry
        .prepare(prepared)
        .expect("scripted prepare");

    // Appearance tolerated: the head view joins mid-slice and the
    // owned identity is unchanged, so the tick proceeds.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert_eq!(start.views.len(), 1);
    let view_head = ProcessViewId(1);
    engine
        .views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));
    assert_eq!(head_view_ids(&engine, head_pid), vec![view_head]);
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert!(census.views_stable);
    assert_eq!(census.head_contexts, 0);
    assert!(!census.head_requested);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Queued request below capacity is legitimate admission (Shape C
    // ruling): the scripted map is nearly empty, so free space
    // verifiably exists and the verdict passes; the live loop would
    // latch here. The deferral row is filed first: any queued
    // request must carry it. At-capacity requests still fail
    // (dedicated latch tests below).
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(1_000)),
        "{WHAT}: the head request queues"
    );
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert!(census.head_requested);
    assert_eq!(census.map_start, 0);
    assert_eq!(census.map_end, 1);
    assert_eq!(census.unfinished_rows, 1);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Armed head fails as head service with the contexts message
    // first (the request is still queued from above).
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_head,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: p11scope_manifest::elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("head preflight succeeds while slots are free");
    engine
        .loader_registry
        .prepare(prepared)
        .expect("head prepare succeeds");
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_contexts, 1);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("the deferred head holds loader contexts")
    );
}

/// Fill the refresh queue scripted: `others` distinct fake pids plus
/// optionally the head, asserting every intake is accepted (a refusal
/// would mean the premise miscounted). Fake pids never touch /proc:
/// admission short of capacity is pure map insertion.
fn fill_refresh_queue(
    engine: &mut Engine,
    head_pid: u32,
    others: usize,
    with_head: bool,
    base: u32,
) {
    for i in 0..others {
        assert!(
            engine.request_refresh_consumed(base + i as u32, Some(1_000_000 + i as u64)),
            "filler {i} queues"
        );
    }
    if with_head {
        assert!(
            engine.request_refresh_consumed(head_pid, Some(2_000_000)),
            "the head request queues"
        );
    }
    assert_eq!(engine.refresh_queue.len(), others + usize::from(with_head));
}

/// Killing test 1: at-capacity head intake is RED, judged at intake
/// time from the ledger (not tick bounds). A full owned queue refuses
/// the head (bound pin, nothing queued); a relief intake at occupancy
/// 256 fails even after a later drain (hungerg twin: end-map space
/// does not excuse intake-time fullness); a last-slot intake at
/// occupancy 255 is legitimate. Snapshots precede intakes so every
/// ledger slice covers its quantum, exactly like the live floors.
#[test]
fn suffix_head_request_at_capacity_fails() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let spawn_views = |engine: &mut Engine| {
        engine
            .views
            .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
        engine
            .views
            .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
        engine.next_view_id = 2;
    };
    // Phase A (bound pin): 256 owned fillers admit; the head waiter
    // finds no relief victim and refuses, filing the deferral row.
    // Nothing queues, so the latch stays put and clean.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    for i in 0..256 {
        assert!(
            engine.request_refresh_consumed_for_view(
                5_000_000 + i,
                Some(1_000_000 + i as u64),
                ProcessViewId(9_000 + i),
            ),
            "owned filler {i} queues"
        );
    }
    assert_eq!(engine.refresh_queue.len(), 256);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        !engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head refuses at a full owned map"
    );
    assert!(
        engine
            .refresh_queue
            .refresh_ledger()
            .iter()
            .all(|entry| !(entry.pid == head_pid && entry.kind == RefreshEventKind::Admitted)),
        "no head admission is recorded"
    );
    assert_eq!(unfinished_rows(&engine), 1);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.latch, HeadLatch::Unadmitted);
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    // Phase B (relief RED): 256 dead ownerless fillers admit; the
    // live head waiter evicts one and takes its slot at occupancy
    // 256. Intake at capacity fails closed with the occupancy.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 256, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits at a full dead map"
    );
    let admission = engine
        .refresh_queue
        .refresh_ledger()
        .iter()
        .find(|entry| entry.pid == head_pid && entry.kind == RefreshEventKind::Admitted)
        .expect("head admission recorded")
        .clone();
    assert_eq!(admission.occupancy, 256);
    assert!(
        engine
            .refresh_queue
            .refresh_ledger()
            .iter()
            .any(|entry| entry.kind == RefreshEventKind::Removed),
        "relief evicts a departed filler"
    );
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::AtCapacity { occupancy: 256 })
    );
    // Phase C (relief plus drain still RED): the hungerg twin
    // verbatim — a filler drains after the relief intake, so the end
    // map shows space, but the intake instant was full.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 256, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits"
    );
    engine.refresh_queue.remove_for_test(&5_000_001);
    assert_eq!(engine.refresh_queue.len(), 255);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::AtCapacity { occupancy: 256 })
    );
    // Phase D (last-slot GREEN control): 255 fillers plus the head
    // takes the final slot at occupancy 255.
    let mut engine = Engine::empty();
    spawn_views(&mut engine);
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 255, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_002)),
        "the head takes the last slot"
    );
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
}

/// Killing test 2 (brief): the run 46325124434 shape (head request
/// at map 234) is GREEN, and stays GREEN only while service follows.
/// Driven through the real suffix post function with chained floors:
/// admission latches the exact serial, a serviced production
/// completion proves service, renewal extends the lineage, and
/// carriage persists.
/// Every quantum asserts verdict and latch separately (layered).
#[test]
fn suffix_head_request_below_capacity_admits_then_pins_service() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    // The deferral row, as filed live at dispatch.
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    let mut latch = HeadLatch::Unadmitted;
    // Tick A (admission at 234): snapshot first so the slice covers
    // the intake, then 233 fillers plus the head. The head takes
    // serial 234 on a fresh engine.
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head admits at map 233"
    );
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 233);
    assert_eq!(out.census.map_end, 234);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(
        out.latch,
        HeadLatch::Admitted {
            lineage: BTreeSet::from([234])
        }
    );
    latch = out.latch;
    // Tick B (carried): no queue events; the request persists with
    // its row and the latch holds.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 234);
    assert_eq!(out.census.map_end, 234);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert!(matches!(out.latch, HeadLatch::Admitted { .. }));
    latch = out.latch;
    // Tick C (renewed then serviced): a consumed re-queue bumps the
    // serial (lineage extends), then a serviced production
    // completion drops the renewed generation and the latch proves
    // service.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_001)),
        "the head renews"
    );
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(
        head_pid,
        *snapshot.get(&head_pid).expect("head snapshotted"),
    );
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 234);
    assert_eq!(out.census.map_end, 233);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
    latch = out.latch;
    // Tick D (carried after service): nothing queued, row sticky.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.census.map_start, 233);
    assert_eq!(out.census.map_end, 233);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
}
/// Killing test 3: absence without a completion record is RED even
/// when the sticky row is present (the row proves deferral carriage,
/// never service); row loss is RED in every combination. Each phase
/// asserts both layers. Violations terminate a latch chain, so each
/// RED shape gets a fresh engine.
#[test]
fn suffix_head_request_without_service_or_row_fails() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let row = || crate::discovery::scan::Skipped {
        subject: "live discovery refresh".to_string(),
        reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
            .to_string(),
    };
    // Queued-row variants share one engine: admit once, then mutate
    // only the rows (the latch never sees a removal).
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head admits"
    );
    let mut latch = HeadLatch::Unadmitted;
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    // Queued without the row: verdict RED, latch clean.
    engine.counters.object_skips.clear();
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.verdict,
        Err("the head request lacks its unfinished row")
    );
    assert_eq!(out.latch_violation, None);
    // Queued with a duplicated row: same verdict failure.
    engine.counters.object_skips.push(row());
    engine.counters.object_skips.push(row());
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.verdict,
        Err("the head request lacks its unfinished row")
    );
    assert_eq!(out.latch_violation, None);
    // Silent removal WITH the row: the verdict stays green (row
    // accounting holds) but the latch fails — disappearance without
    // a completion record is never service. Fresh engine.
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head admits"
    );
    let mut latch = HeadLatch::Unadmitted;
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    engine.refresh_queue.remove_for_test(&head_pid);
    assert_eq!(unfinished_rows(&engine), 1);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::SilentRemoval { cause: None })
    );
    // Drained with the row vanished: both layers fail, each with its
    // own reason (silent removal + lost accounting).
    engine.counters.object_skips.clear();
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.verdict,
        Err("the admitted head lost its unfinished row")
    );
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::SilentRemoval { cause: None })
    );
}

/// Ledger completeness: every production queue mutation records
/// exactly its event (admission with intake occupancy, renewal with
/// both serials, serviced completion, escalation-shed completion,
/// each removal cause), while idempotent retries, mismatched
/// completions, failed reclaims and foreign clears record nothing.
/// The latch trusts only this ledger.
#[test]
fn refresh_ledger_records_every_queue_event() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let spawn = || Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a sleeper"),
    };
    let owned_peer = spawn();
    let head_peer = spawn();
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine.next_view_id = 1;
    // Admission records pid, serial and intake occupancy.
    assert!(engine.request_refresh_consumed(head_pid, Some(1_000)));
    let entry = engine.refresh_queue.refresh_ledger()[0].clone();
    assert_eq!(entry.pid, head_pid);
    assert_eq!(entry.serial, 1);
    assert_eq!(entry.occupancy, 0);
    assert_eq!(entry.kind, RefreshEventKind::Admitted);
    assert_eq!(entry.ordinal, 1);
    // Consumed re-queue records a renewal with both serials.
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000)));
    let entry = engine.refresh_queue.refresh_ledger()[1].clone();
    assert_eq!(entry.kind, RefreshEventKind::Renewed);
    assert_eq!(entry.serial, 2);
    assert_eq!(entry.prev_serial, Some(1));
    // Idempotent retry records nothing.
    let before = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_with(head_pid, Some(3_000), false, None, None));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Production completion drops the renewed generation and records
    // exactly it.
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let entry = engine.refresh_queue.refresh_ledger()[2].clone();
    assert_eq!(entry.kind, RefreshEventKind::Completed);
    assert_eq!(entry.pid, head_pid);
    assert_eq!(entry.serial, 2);
    // A marked completion (the repeated-drop escalation) records the
    // shed generation as escalated, never serviced; the mark is
    // consumed by that call, so the next completion reads plain.
    assert!(engine.request_refresh_consumed(head_pid, Some(5_000)));
    engine.refresh_queue.mark_next_complete_escalated_for_test();
    let snapshot = engine.refresh_queue.snapshot();
    engine.refresh_queue.complete(&snapshot, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::CompletedEscalated);
    assert_eq!(entry.pid, head_pid);
    assert_eq!(entry.serial, 3);
    assert!(engine.request_refresh_consumed(head_pid, Some(6_000)));
    let snapshot = engine.refresh_queue.snapshot();
    engine.refresh_queue.complete(&snapshot, &BTreeSet::new());
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::Completed);
    // Stale-snapshot completion drops nothing and records nothing.
    assert!(engine.request_refresh_consumed(head_pid, Some(4_000)));
    let mut stale = BTreeMap::new();
    stale.insert(head_pid, 2);
    let before = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&stale, &BTreeSet::new());
    assert!(engine.refresh_queue.contains_key(&head_pid));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Failed entries stay and record nothing.
    let snapshot = engine.refresh_queue.snapshot();
    let mut failed = BTreeSet::new();
    failed.insert(head_pid);
    engine.refresh_queue.complete(&snapshot, &failed);
    assert!(engine.refresh_queue.contains_key(&head_pid));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Exit reclaim records its cause; a successor renewal defeats it
    // (fail-closed) and records only the renewal.
    assert!(engine.request_refresh_consumed(5_000_001, Some(100)));
    assert!(engine.refresh_queue.reclaim_on_exit(5_000_001, 999));
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::Removed);
    assert_eq!(entry.cause, Some(RefreshRemovalCause::ExitReclaim));
    assert!(engine.request_refresh_consumed(5_000_002, Some(100)));
    assert!(engine.request_refresh_consumed(5_000_002, Some(200)));
    let before = engine.refresh_queue.refresh_ledger().len();
    assert!(!engine.refresh_queue.reclaim_on_exit(5_000_002, 150));
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Owner clear records its cause; a foreign view is a no-op.
    assert!(engine.request_refresh_consumed(owned_pid, Some(300)));
    engine
        .refresh_queue
        .clear_for_view(ProcessViewId(0), owned_pid);
    let entry = engine
        .refresh_queue
        .refresh_ledger()
        .last()
        .expect("row")
        .clone();
    assert_eq!(entry.kind, RefreshEventKind::Removed);
    assert_eq!(entry.cause, Some(RefreshRemovalCause::OwnerClear));
    let before = engine.refresh_queue.refresh_ledger().len();
    engine
        .refresh_queue
        .clear_for_view(ProcessViewId(7), owned_pid);
    assert_eq!(engine.refresh_queue.refresh_ledger().len(), before);
    // Relief records the victim eviction, then the waiter admission
    // carries occupancy 256.
    engine.refresh_queue.clear_for_test();
    for i in 0..256 {
        assert!(
            engine.request_refresh_consumed(6_000_000 + i, Some(1_000 + i as u64)),
            "dead filler {i} queues"
        );
    }
    let before = engine.refresh_queue.refresh_ledger().len();
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits"
    );
    let rows = &engine.refresh_queue.refresh_ledger()[before..];
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].kind, RefreshEventKind::Removed);
    assert_eq!(rows[0].cause, Some(RefreshRemovalCause::ReliefEvict));
    assert_eq!(rows[1].kind, RefreshEventKind::Admitted);
    assert_eq!(rows[1].pid, head_pid);
    assert_eq!(rows[1].occupancy, 256);
    // Ordinals stay gapless across every path above.
    assert!(
        engine
            .refresh_queue
            .refresh_ledger()
            .iter()
            .enumerate()
            .all(|(i, entry)| entry.ordinal == i + 1),
        "ledger ordinals stay gapless"
    );
}

/// Gap quanta: the post-suffix drain admits, completes, carries and
/// reds exactly like a suffix tick through the shared post function.
/// Admission in the gap latches; silent removal and row loss fail
/// with their exact violations.
#[test]
fn gap_quantum_post_covers_gap_service() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let head_pid = head_peer.child.id();
    let row = || crate::discovery::scan::Skipped {
        subject: "live discovery refresh".to_string(),
        reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
            .to_string(),
    };
    // Admission in the gap latches with its lineage.
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 100, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(out.violation, None);
    // Serviced completion in the gap proves service.
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    let floor = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    let out = gap_quantum_post(&engine, head_pid, floor, &out.latch);
    assert_eq!(out.violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
    // Silent removal in the gap fails even with the row present.
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 100, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(out.violation, None);
    let latch = out.latch;
    engine.refresh_queue.remove_for_test(&head_pid);
    let floor = engine.refresh_queue.refresh_ledger().len();
    let out = gap_quantum_post(&engine, head_pid, floor, &latch);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Latch(
            HeadLatchViolation::SilentRemoval { cause: None }
        ))
    );
    // Row loss in the gap fails with the row reason.
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    fill_refresh_queue(&mut engine, head_pid, 100, true, 5_000_000);
    let floor = 0;
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Rows(
            "the head request lacks its unfinished row"
        ))
    );
    // Relief intake in the gap fails: no twin ticket exists pre-kill,
    // so the exemption never applies here.
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine.counters.object_skips.push(row());
    fill_refresh_queue(&mut engine, head_pid, 256, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(
        engine.request_refresh_consumed(head_pid, Some(2_000_000)),
        "the head relief-admits"
    );
    let out = gap_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Latch(
            HeadLatchViolation::AtCapacity { occupancy: 256 }
        ))
    );
}

/// Kill quanta: normal sighting latches, the freed-slot exemption
/// covers only the designed single-tick free+admit path, and
/// serviced completion proves service. Every arm runs through the
/// real kill post function.
#[test]
fn kill_quantum_post_covers_kill_service() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let head_pid = head_peer.child.id();
    let row = || crate::discovery::scan::Skipped {
        subject: "live discovery refresh".to_string(),
        reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
            .to_string(),
    };
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine.counters.object_skips.push(row());
    // Normal sighting below capacity latches clean.
    fill_refresh_queue(&mut engine, head_pid, 200, false, 5_000_000);
    let floor = engine.refresh_queue.refresh_ledger().len();
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = kill_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted, false);
    assert_eq!(out.violation, None);
    let latch = out.latch;
    // Serviced completion proves service.
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    let floor = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    let out = kill_quantum_post(&engine, head_pid, floor, &latch, false);
    assert_eq!(out.violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
    // Freed-slot exemption: at-capacity intake is legitimate only
    // when the twin freed the slot this tick.
    for (freed, clean) in [(true, true), (false, false)] {
        let mut engine = Engine::empty();
        engine
            .views
            .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
        engine.next_view_id = 2;
        engine.counters.object_skips.push(row());
        fill_refresh_queue(&mut engine, head_pid, 256, false, 5_000_000);
        let floor = engine.refresh_queue.refresh_ledger().len();
        assert!(
            engine.request_refresh_consumed(head_pid, Some(2_000_000)),
            "the head relief-admits"
        );
        let out = kill_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted, freed);
        if clean {
            assert_eq!(out.violation, None);
        } else {
            assert_eq!(
                out.violation,
                Some(ServiceQuantumViolation::Latch(
                    HeadLatchViolation::AtCapacity { occupancy: 256 }
                ))
            );
        }
    }
    drop(latch);
    // Row loss in a kill tick fails with the row reason, not the
    // latch: the request is legitimately admitted and carried.
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    fill_refresh_queue(&mut engine, head_pid, 100, true, 5_000_000);
    let floor = 0;
    let out = kill_quantum_post(&engine, head_pid, floor, &HeadLatch::Unadmitted, false);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Rows(
            "the head request lacks its unfinished row"
        ))
    );
}

/// Total dropped passes filed on this engine (diagnostic
/// aggregates by error text). The live twin pins zero at every
/// boundary; the escalation twin pins its three forced drops.
fn dropped_pass_total(engine: &Engine) -> u64 {
    engine.dropped_pass_gaps.values().map(|gap| gap.count).sum()
}

/// Drop escalation (false-green close): three consecutive dropped
/// passes shed the head request through the real
/// `complete_serviced_after_repeated_drops` path. The shed
/// generation records `CompletedEscalated`, never `Completed`; the
/// shared kill post fails the quantum with the typed escalation
/// violation and the latch never reaches `Serviced`. RED by typed
/// record, not by terminal state alone.
#[test]
fn head_request_drop_escalation_completion_is_not_service() {
    const HEAD_PID: u32 = 6_000_001;
    let row = || crate::discovery::scan::Skipped {
        subject: "live discovery refresh".to_string(),
        reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
            .to_string(),
    };
    let mut engine = Engine::empty();
    engine.counters.object_skips.push(row());
    assert!(
        engine.request_refresh_consumed(HEAD_PID, Some(1_000_000)),
        "the head request admits"
    );
    let serial = *engine
        .refresh_queue
        .snapshot()
        .get(&HEAD_PID)
        .expect("snapshotted");
    let out = kill_quantum_post(&engine, HEAD_PID, 0, &HeadLatch::Unadmitted, false);
    assert_eq!(out.violation, None);
    let latch = out.latch;
    let floor = engine.refresh_queue.refresh_ledger().len();
    // Two drops retain the serviced request for retry (transient
    // recovery); the third sheds it (escalation).
    let error = anyhow::anyhow!("test-forced escalation drop");
    let serviced = engine.refresh_queue.snapshot();
    let failed = BTreeSet::new();
    engine.note_dropped_tick(&error, &serviced, &failed);
    engine.note_dropped_tick(&error, &serviced, &failed);
    assert!(
        engine.refresh_queue.contains_key(&HEAD_PID),
        "fewer than three drops retain the serviced request for retry"
    );
    engine.note_dropped_tick(&error, &serviced, &failed);
    assert!(
        !engine.refresh_queue.contains_key(&HEAD_PID),
        "the third consecutive drop sheds the serviced request"
    );
    // Provenance: the shed generation reads escalated; no serviced
    // completion exists for the head; three drops were filed.
    let ledger = engine.refresh_queue.refresh_ledger();
    assert!(
        ledger.iter().any(|entry| entry.pid == HEAD_PID
            && entry.serial == serial
            && entry.kind == RefreshEventKind::CompletedEscalated),
        "the escalation shed records its provenance"
    );
    assert!(
        !ledger
            .iter()
            .any(|entry| entry.pid == HEAD_PID && entry.kind == RefreshEventKind::Completed),
        "no serviced completion exists for the shed head"
    );
    assert_eq!(
        dropped_pass_total(&engine),
        3,
        "three drops ran through the real drop path"
    );
    // The shared kill post fails the shed quantum with the typed
    // escalation violation; the latch never claims service.
    let out = kill_quantum_post(&engine, HEAD_PID, floor, &latch, false);
    assert_eq!(
        out.violation,
        Some(ServiceQuantumViolation::Latch(
            HeadLatchViolation::DroppedPassEscalation { serial }
        ))
    );
    assert_ne!(out.latch, HeadLatch::Serviced);
}

/// Slow host (brief): the serviced completion record arrives after
/// the suffix. Carried quanta stay green across suffix, gap and kill
/// boundaries, and the record proves service when it lands.
#[test]
fn head_request_slow_host_completes_late() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    let mut latch = HeadLatch::Unadmitted;
    // Suffix admission, then a carried suffix tick with no events.
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    latch = out.latch;
    // Gap carries, then the kill completion lands.
    let floor = engine.refresh_queue.refresh_ledger().len();
    let out = gap_quantum_post(&engine, head_pid, floor, &latch);
    assert_eq!(out.violation, None);
    latch = out.latch;
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    let floor = engine.refresh_queue.refresh_ledger().len();
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    let out = kill_quantum_post(&engine, head_pid, floor, &latch, false);
    assert_eq!(out.violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
}

/// Fast host (brief): admission and completion land in one quantum.
/// The ordered replay transitions through Admitted to Serviced
/// instead of missing the admission (hungerg twin).
#[test]
fn head_request_fast_host_completes_early() {
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let snapshot = engine.refresh_queue.snapshot();
    let mut serviced = BTreeMap::new();
    serviced.insert(head_pid, *snapshot.get(&head_pid).expect("snapshotted"));
    engine.refresh_queue.complete(&serviced, &BTreeSet::new());
    assert!(!engine.refresh_queue.contains_key(&head_pid));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.verdict, Ok(SuffixTickVerdict::Steady));
    assert_eq!(out.latch_violation, None);
    assert_eq!(out.latch, HeadLatch::Serviced);
}

/// Foreign generation (brief): a completion record for a serial the
/// head never held does not prove service; neither does a forged
/// early completion nor a double completion. Forged records can only
/// be injected (production record/drop atomicity forbids them).
#[test]
fn head_request_foreign_generation_fails() {
    use RefreshEventKind::Completed;
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    assert_eq!(out.latch_violation, None);
    let latch = out.latch;
    // Foreign completion, then the drain: the record matches no
    // lineage serial, and the disappearance has no proof.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    engine
        .refresh_queue
        .inject_refresh_event_for_test(head_pid, 999_999, None, 0, Completed, None);
    engine.refresh_queue.remove_for_test(&head_pid);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::ForeignGeneration { serial: 999_999 })
    );
    // Forged early completion while still queued: Serviced-with-work
    // is a contradiction.
    let mut engine = Engine::empty();
    engine
        .views
        .push(ProcessView::open(ProcessViewId(0), owned_pid).expect("owned view"));
    engine
        .views
        .push(ProcessView::open(ProcessViewId(1), head_pid).expect("head view"));
    engine.next_view_id = 2;
    engine
        .counters
        .object_skips
        .push(crate::discovery::scan::Skipped {
            subject: "live discovery refresh".to_string(),
            reason: "refresh requests exceeded the bounded pending queue; work remains unfinished"
                .to_string(),
        });
    fill_refresh_queue(&mut engine, head_pid, 233, false, 5_000_000);
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    assert!(engine.request_refresh_consumed(head_pid, Some(2_000_000)));
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &HeadLatch::Unadmitted);
    let latch = out.latch;
    let serial = engine
        .refresh_queue
        .get(&head_pid)
        .expect("head queued")
        .serial;
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    engine
        .refresh_queue
        .inject_refresh_event_for_test(head_pid, serial, None, 0, Completed, None);
    let out = suffix_quantum_post(&engine, &owned, head_pid, &start, &latch);
    assert_eq!(
        out.latch_violation,
        Some(HeadLatchViolation::LedgerGap {
            detail: "reappearance without re-admission"
        })
    );
}

/// Killing negative twin for the head arm-attempt witness: an
/// injected early arm attempt makes the census fail with its exact
/// reason, whatever the outcome kind. Gated views record nothing, so
/// each injected record stands for an ungated attempt the product
/// ran; kinds that leave no ticket (`Changed` without a bound
/// context, `Deferred`, `NotArmable`) are still service. Failing
/// kinds surface the global failure reason first (verdict order).
#[test]
fn suffix_head_arm_attempts_fail_regardless_of_kind() {
    use ArmOutcomeKind::{
        Changed, Deferred, GenerationLost, Invariant, NotArmable, OrdinaryFailure,
    };
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let owned_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an owned sleeper"),
    };
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let owned_pid = owned_peer.child.id();
    let head_pid = head_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    let view_owned = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view_owned, owned_pid).expect("owned view"));
    engine.next_view_id = 1;
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_owned,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: p11scope_manifest::elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("scripted preflight");
    engine
        .loader_registry
        .prepare(prepared)
        .expect("scripted prepare");
    let view_head = ProcessViewId(1);
    engine
        .views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));

    // Clean slice: the tolerated tracking view with no service.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_arm_attempts, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Every outcome kind counts as an attempt; none mints a ticket
    // here, so the head stays context-free while the attempt pin
    // fires (non-failing kinds) or the global failure bucket fires
    // (failing kinds).
    for (kind, verdict) in [
        (Changed, Err("an arm attempt targeted the deferred head")),
        (
            Deferred {
                site: ArmDeferralSite::PinsWait,
            },
            Err("an arm attempt targeted the deferred head"),
        ),
        (
            Deferred {
                site: ArmDeferralSite::ApplyDenied,
            },
            Err("an arm attempt targeted the deferred head"),
        ),
        (NotArmable, Err("an arm attempt targeted the deferred head")),
        (OrdinaryFailure, Err("a loader rearm attempt failed")),
        (GenerationLost, Err("a loader rearm attempt failed")),
        (Invariant, Err("a loader rearm attempt failed")),
    ] as [(ArmOutcomeKind, Result<SuffixTickVerdict, &'static str>); 7]
    {
        let start = suffix_tick_snapshot(&engine, Some(head_pid));
        engine.record_arm_outcome(view_head, Some(head_pid), kind);
        let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
        assert_eq!(census.head_arm_attempts, 1, "{kind:?}");
        assert_eq!(census.head_contexts, 0, "{kind:?}");
        assert_eq!(suffix_tick_verdict(census), verdict, "{kind:?}");
    }

    // Attribution is exact: records for other pids and unattributed
    // records never count as head attempts.
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    engine.record_arm_outcome(view_owned, Some(owned_pid), Changed);
    engine.record_arm_outcome(view_owned, None, OrdinaryFailure);
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_arm_attempts, 0);
    assert_eq!(census.failed_attempts, 1);

    // Slicing is exact: a pre-snapshot head record stays out.
    engine.record_arm_outcome(
        view_head,
        Some(head_pid),
        Deferred {
            site: ArmDeferralSite::PinsWait,
        },
    );
    let start = suffix_tick_snapshot(&engine, Some(head_pid));
    let census = suffix_tick_census(&engine, &owned, Some(head_pid), &start, false);
    assert_eq!(census.head_arm_attempts, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // No head, no attribution: the same record reads zero.
    let start = suffix_tick_snapshot(&engine, None);
    engine.record_arm_outcome(view_head, Some(head_pid), NotArmable);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.head_arm_attempts, 0);
}

/// The live-boundary head-service helper reads all four fields and
/// the dispatch viewless predicate both ways: each violation is
/// visible, each clean state reads clean.
#[test]
fn head_service_state_pins_all_four_fields() {
    use ArmOutcomeKind::{Deferred, NotArmable};
    const WHAT: &str = "head-service-helper";
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let head_peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a head sleeper"),
    };
    let head_pid = head_peer.child.id();
    let mut engine = Engine::empty();
    // Viewless both ways: absent before the view joins, present after.
    assert!(head_viewless(&engine, head_pid));
    let view_head = ProcessViewId(0);
    engine
        .views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));
    engine.next_view_id = 1;
    assert!(!head_viewless(&engine, head_pid));

    // Clean under a generations scope: no ticket, no request, no
    // attempt, and the provider-free view stays gated.
    engine.scope = Scope::System;
    assert_eq!(
        head_service_state(&engine, head_pid, 0),
        HeadServiceState {
            contexts: 0,
            requested: false,
            arm_attempts: 0,
            all_gated: true,
        }
    );
    // A loader context on the head view reads as service.
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: view_head,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: p11scope_manifest::elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .expect("head preflight succeeds while slots are free");
    engine
        .loader_registry
        .prepare(prepared)
        .expect("head prepare succeeds");
    assert_eq!(head_service_state(&engine, head_pid, 0).contexts, 1);

    // A queued head request reads as service.
    let mut engine = Engine::empty();
    engine.scope = Scope::System;
    engine
        .views
        .push(ProcessView::open(view_head, head_pid).expect("head view"));
    assert!(
        engine.request_refresh_consumed(head_pid, Some(1_000)),
        "{WHAT}: the head request queues"
    );
    let state = head_service_state(&engine, head_pid, 0);
    assert!(state.requested);
    assert_eq!(state.contexts, 0);

    // An attributed arm record reads as an attempt, sliced by floor.
    engine.record_arm_outcome(view_head, Some(head_pid), NotArmable);
    let floor = engine.arm_outcomes().len();
    engine.record_arm_outcome(
        view_head,
        Some(head_pid),
        Deferred {
            site: ArmDeferralSite::PinsWait,
        },
    );
    assert_eq!(head_service_state(&engine, head_pid, 0).arm_attempts, 2);
    assert_eq!(head_service_state(&engine, head_pid, floor).arm_attempts, 1);

    // Ungated scope reads every view ungated.
    engine.scope = Scope::Pid(head_pid);
    assert!(!head_service_state(&engine, head_pid, 0).all_gated);
}

/// Zero episode loss: no queue refusal, no dropped newcomer, and no
/// request-queue or loader-arming loss entry. Discovery-informational
/// skips (scope notes, ambient misses, cold-table notes) are expected
/// on a shared host and are not episode loss.
fn assert_no_episode_loss(engine: &Engine, what: &str) {
    assert_eq!(
        engine.discovery_truncated, 0,
        "{what}: no refusal in the episode"
    );
    assert_eq!(
        engine.newcomer_ages.dropped_unknown, 0,
        "{what}: no dropped newcomer in the episode"
    );
    let loss: Vec<_> = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery refresh" || skip.subject == "live loader arming"
        })
        .collect();
    assert!(loss.is_empty(), "{what}: zero episode loss: {loss:?}");
}

/// Resolve the live view position for an owned pid, fresh on every call
/// (arming may reshape the view list, so positions never persist).
/// One-line live census for the twin/control phase boundaries: total
/// views, owned views, minted loader ids (count plus any missing from
/// 1..=256), ambient views, queued retirements and exploratory evictions.
fn twin_census(engine: &Engine, owned: &BTreeSet<u32>, tag: &str, what: &str) {
    let minted = minted_ids(engine);
    let missing: Vec<u16> = (1..=256).filter(|id| !minted.contains(id)).collect();
    let owned_views = engine
        .views
        .iter()
        .filter(|view| owned.contains(&view.pid()))
        .count();
    let ambient_views = engine.views.len().saturating_sub(owned_views);
    println!(
        "t8: {what}: census {tag}: views={} owned_views={} ambient_views={} minted={} missing={:?} retire_intents={} pending_retire={} explore_evict={} truncated={}",
        engine.views.len(),
        owned_views,
        ambient_views,
        minted.len(),
        missing,
        engine.retirement_intents.len(),
        engine.pending_retirements.len(),
        engine.exploratory_evictions,
        engine.discovery_truncated
    );
}

fn live_position(engine: &Engine, pid: u32, what: &str) -> usize {
    engine
        .views
        .iter()
        .position(|view| view.pid() == pid && view.still_the_same())
        .unwrap_or_else(|| panic!("{what}: owned pid {pid} has no live view"))
}

/// A tiny hand-rolled group for the gate/envelope test: two provider
/// children on distinct files plus the head. Small on purpose: static
/// discovery attributes one module per unique file, so per-view arming
/// at 255 needs live EXEC upgrades (the privileged control proves the
/// full 255 live); this test pins the ownership gate, the head-0 rule
/// and the exact 256 envelope instead.
struct SmallGroup {
    dir: tempfile::TempDir,
    gate: PathBuf,
    children: Vec<LiveChild>,
}

impl SmallGroup {
    fn spawn(fixtures: &FixtureBuild, second: &Path, what: &str) -> Self {
        let tmp = tempfile::Builder::new()
            .prefix("t8-ticket-gate-")
            .tempdir()
            .expect("gate dir must create");
        let gate = tmp.path().join("gate");
        let mut children = Vec::new();
        for (role, name, provider) in [
            ("retain", "one", fixtures.early.to_str().unwrap()),
            ("retain", "two", second.to_str().unwrap()),
        ] {
            let log = tmp.path().join(format!("{name}.log"));
            let out = std::fs::File::create(&log).expect("child log must create");
            let err = out.try_clone().unwrap();
            let child = Command::new(&fixtures.driver)
                .arg(provider)
                .arg(role)
                .arg(UNPRIVILEGED_REPEAT.to_string())
                .arg(gate.to_str().unwrap())
                .env_clear()
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .die_with_parent()
                .spawn()
                .unwrap_or_else(|error| panic!("{what}: spawn {name}: {error}"));
            children.push(LiveChild { role, child, log });
        }
        let head_log = tmp.path().join("head.log");
        let head_out = std::fs::File::create(&head_log).expect("head log must create");
        let head_err = head_out.try_clone().unwrap();
        let head = Command::new(&fixtures.head)
            .arg(gate.to_str().unwrap())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(head_out)
            .stderr(head_err)
            .die_with_parent()
            .spawn()
            .unwrap_or_else(|error| panic!("{what}: spawn head: {error}"));
        children.push(LiveChild {
            role: "head",
            child: head,
            log: head_log,
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        while children.iter().any(|child| !child.has_prefix("READY pid=")) {
            assert!(Instant::now() < deadline, "{what}: READY wave timed out");
            assert!(
                children.iter_mut().all(|child| child
                    .child
                    .try_wait()
                    .expect("try_wait")
                    .is_none()),
                "{what}: a child exited before READY"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Self {
            dir: tmp,
            gate,
            children,
        }
    }

    fn pids(&self) -> BTreeSet<u32> {
        self.children.iter().map(LiveChild::pid).collect()
    }

    fn release_and_wait_ledgers(&mut self, what: &str) {
        std::fs::write(&self.gate, b"release\n").expect("gate release must write");
        let deadline = Instant::now() + Duration::from_secs(60);
        while self
            .children
            .iter()
            .any(|child| !child.has_prefix("LEDGER "))
        {
            assert!(Instant::now() < deadline, "{what}: LEDGER wave timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn terminate_all(&mut self, what: &str) {
        for child in &mut self.children {
            assert_eq!(child.terminate(what), 0, "{what}: {} exits 0", child.role);
        }
        for pid in self.pids() {
            assert!(proc_reaped(pid), "{what}: owned child {pid} must reap");
        }
        self.children.clear();
        let dir = self.dir.path().to_path_buf();
        std::fs::remove_dir_all(&dir).expect("the cell removes its gate dir");
        assert!(!dir.exists(), "{what}: the cell removes its gate dir");
    }
}

impl Drop for SmallGroup {
    fn drop(&mut self) {
        for child in &mut self.children {
            // SAFETY: best-effort SIGTERM to the owned child pid.
            unsafe {
                libc::kill(child.pid() as libc::pid_t, libc::SIGTERM);
            }
        }
        for child in &mut self.children {
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.child.try_wait().unwrap_or(None).is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = child.child.kill();
            let _ = child.child.wait();
        }
    }
}

/// Ticket mechanics under the first live control: the real
/// ownership-gated arming path arms each owned provider view exactly
/// once, the provider-free head arms nothing, the envelope fills to
/// exactly 256, and the 257th prepare refuses. Any ambient
/// provider-bearing view refuses the cell. The full live256 spend
/// (255 same-file views via live EXEC upgrades) is proved privileged.
#[test]
fn pressure_ticket_spend_fits_256_without_ambient() {
    const WHAT: &str = "t8-ticket-spend";
    let wall_start = Instant::now();
    let fixtures = FixtureBuild::compile_all("tickets");
    // Two distinct provider files (same bytes): static discovery gives
    // each mapper its own module, so both views arm for real.
    let second = fixtures.dir.path().join("second.so");
    std::fs::copy(&fixtures.early, &second).expect("second provider must copy");
    assert_ne!(
        std::fs::metadata(&fixtures.early).unwrap().ino(),
        std::fs::metadata(&second).unwrap().ino()
    );
    let mut group = SmallGroup::spawn(&fixtures, &second, WHAT);
    let owned = group.pids();
    assert_eq!(owned.len(), 3);

    let hints = vec![fixtures.early.clone(), second.clone()];
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("system discovery");
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: discovery alone arms nothing"
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: discovery alone mints nothing"
    );

    // Every provider-owned view must be an owned pid, and both owned
    // provider children must own one: no missing child, no ambient
    // provider-bearing process.
    let provider_pids: BTreeSet<u32> = group
        .children
        .iter()
        .filter(|child| child.role != "head")
        .map(LiveChild::pid)
        .collect();
    let mut provider_views = BTreeSet::new();
    for view in &engine.views {
        let owned_provider = engine
            .modules
            .iter()
            .any(|module| module.scanned.view == view.id());
        if owned_provider {
            assert!(
                owned.contains(&view.pid()),
                "{WHAT}: REFUSED: ambient provider-bearing view for foreign pid {}",
                view.pid()
            );
            provider_views.insert(view.pid());
        }
    }
    assert_eq!(
        provider_views, provider_pids,
        "{WHAT}: exactly the 2 owned provider views, no more, no fewer"
    );

    // Arm both owned provider views through the real ownership-gated
    // path: one ticket each, nothing ambient.
    let mut session = ScriptedSession::default();
    // The scripted session must report the attach like a real one, or
    // every arm mints but reports false (engine_tests precedent).
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut owned_pids: Vec<u32> = provider_pids.iter().copied().collect();
    owned_pids.sort_unstable();
    for pid in &owned_pids {
        let position = live_position(&engine, *pid, WHAT);
        let view_id = engine.views[position].id();
        assert!(
            !engine.loader_arming_gated(view_id),
            "{WHAT}: owned pid {pid} is provider-owned, not gated"
        );
        // The bool is candidate-changed bookkeeping (ORed into batch
        // state by production callers), not the armed signal: a fully
        // successful arm still reports false when its candidate applies
        // no change. The armed signal is the minted context, like the
        // pressure oracle's "really rearmed" check.
        let _candidate_changed: bool = engine
            .arm_loader_or_partial(
                position,
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
            )
            .unwrap_or_else(|error| panic!("{WHAT}: arming owned pid {pid} failed: {error:#}"));
        assert_eq!(
            engine.loader_registry.ids_for_view(view_id).len(),
            1,
            "{WHAT}: owned pid {pid} must arm exactly one context; skips={:?} attach_calls={} minted={:?}",
            engine.counters.object_skips,
            session.dynamic_loader_attach_calls,
            minted_ids(&engine)
        );
    }
    assert_eq!(engine.loader_arms, 2, "{WHAT}: 2 real arm attempts");
    assert_eq!(
        minted_ids(&engine),
        [1, 2].into_iter().collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=2 minted exactly once"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    // Fill the envelope to exactly 256 through direct registry commits
    // (registry mechanics, like the loader's own tests): tickets stay
    // capture-lifetime monotonic and each mints once.
    let first_view = engine.views[live_position(&engine, owned_pids[0], WHAT)].id();
    for _ in 3..=MAX_LOADER_CONTEXTS as u16 {
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: first_view,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: p11scope_manifest::elf::SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    // The provider-free head spends nothing: gated when visible, absent
    // otherwise, and the counters never move either way.
    let head_pid = group
        .children
        .iter()
        .find(|child| child.role == "head")
        .map(LiveChild::pid)
        .unwrap();
    match engine
        .views
        .iter()
        .position(|view| view.pid() == head_pid && view.still_the_same())
    {
        Some(position) => {
            let head_view = engine.views[position].id();
            assert!(
                engine.loader_arming_gated(head_view),
                "{WHAT}: the head view stays gated"
            );
            let head_armed = engine
                .arm_loader_or_partial(
                    position,
                    &mut session,
                    &mut additions_allowed,
                    &mut pending_views,
                )
                .expect("head arming probes nothing invariantly");
            assert!(!head_armed, "{WHAT}: the gated head must not arm");
        }
        None => {
            println!("t8: {WHAT}: the head has no provider view (provider-free processes stay out)")
        }
    }
    assert_eq!(
        engine.loader_arms, 2,
        "{WHAT}: the head adds no arm attempt"
    );
    assert_eq!(
        minted_ids(&engine).len(),
        256,
        "{WHAT}: the head mints no ticket"
    );

    // The envelope edge: a 257th prepare refuses before any validation,
    // so the positive sequence fits exactly and ticket 257 needs G16.
    let probe = engine.loader_registry.preflight(LoaderContextSpec {
        view: first_view,
        loader: PinnedObjectId(9),
        mapping: None,
        hook: p11scope_manifest::elf::SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    });
    assert_eq!(
        probe.unwrap_err(),
        "loader context capacity 256 is exhausted",
        "{WHAT}: the 257th ticket refuses"
    );

    group.release_and_wait_ledgers(WHAT);
    for child in &group.children {
        if child.role == "head" {
            continue;
        }
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1);
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }
    drop(engine);
    group.terminate_all(WHAT);
    println!(
        "t8: ticket-spend: gate 2+0 exact, envelope 256 exact, 257th refused, wall={:?} VmHWM={}KiB",
        wall_start.elapsed(),
        vm_hwm_kb()
    );
}

/// T-P2 ledger prototype (unprivileged): every loader prepare lands in the
/// attempt ledger with its ordinal, pid, owned/ambient tag, view, outcome
/// and caller deltas, and prepare reasons derive per pid (first = initial,
/// same view = rearm, new view = readmit). Live arms come through the real
/// ownership-gated path (SmallGroup, like the ticket-spend control); the
/// envelope fill uses recorded direct commits; the 257th refuses with the
/// exact capacity reason. Successful prepares equal the minted ticket count
/// (the private allocation count's observable proxy with no removals);
/// ordinals are gapless 1..=n.
#[test]
fn pressure_ticket_ledger_records_every_prepare() {
    const WHAT: &str = "t8-ticket-ledger";
    let wall_start = Instant::now();
    let fixtures = FixtureBuild::compile_all("ledger");
    let second = fixtures.dir.path().join("second.so");
    std::fs::copy(&fixtures.early, &second).expect("second provider must copy");
    assert_ne!(
        std::fs::metadata(&fixtures.early).unwrap().ino(),
        std::fs::metadata(&second).unwrap().ino()
    );
    let mut group = SmallGroup::spawn(&fixtures, &second, WHAT);
    let owned = group.pids();
    assert_eq!(owned.len(), 3);

    let hints = vec![fixtures.early.clone(), second.clone()];
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("system discovery");
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: discovery alone arms nothing"
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: discovery alone mints nothing"
    );
    assert!(
        engine.loader_registry.attempts().is_empty(),
        "{WHAT}: discovery alone records nothing"
    );

    let provider_pids: BTreeSet<u32> = group
        .children
        .iter()
        .filter(|child| child.role != "head")
        .map(LiveChild::pid)
        .collect();
    let mut provider_views = BTreeSet::new();
    for view in &engine.views {
        let owned_provider = engine
            .modules
            .iter()
            .any(|module| module.scanned.view == view.id());
        if owned_provider {
            assert!(
                owned.contains(&view.pid()),
                "{WHAT}: REFUSED: ambient provider-bearing view for foreign pid {}",
                view.pid()
            );
            provider_views.insert(view.pid());
        }
    }
    assert_eq!(
        provider_views, provider_pids,
        "{WHAT}: exactly the 2 owned provider views, no more, no fewer"
    );

    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut owned_pids: Vec<u32> = provider_pids.iter().copied().collect();
    owned_pids.sort_unstable();
    for pid in &owned_pids {
        let position = live_position(&engine, *pid, WHAT);
        let view_id = engine.views[position].id();
        assert!(
            !engine.loader_arming_gated(view_id),
            "{WHAT}: owned pid {pid} is provider-owned, not gated"
        );
        let _candidate_changed: bool = engine
            .arm_loader_or_partial(
                position,
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
            )
            .unwrap_or_else(|error| panic!("{WHAT}: arming owned pid {pid} failed: {error:#}"));
        assert_eq!(
            engine.loader_registry.ids_for_view(view_id).len(),
            1,
            "{WHAT}: owned pid {pid} must arm exactly one context"
        );
    }
    assert_eq!(engine.loader_arms, 2, "{WHAT}: 2 real arm attempts");
    assert_eq!(
        minted_ids(&engine),
        [1, 2].into_iter().collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=2 minted exactly once"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    // Ledger after the live arms: every prepare recorded, counts match the
    // minted set, ordinals gapless. Live arms carry views (joinable to owned
    // pids below); pid annotation for Engine-driven arms is future work
    // (a v0.5.0 follow-up lane), not part of this port.
    let attempts = engine.loader_registry.attempts();
    assert_eq!(attempts.len(), 4, "{WHAT}: 2 preflights + 2 prepares");
    let ordinals: Vec<usize> = attempts.iter().map(|entry| entry.ordinal).collect();
    assert_eq!(ordinals, vec![1, 2, 3, 4], "{WHAT}: gapless ordinals");
    let live_prepares: Vec<_> = attempts
        .iter()
        .filter(|entry| entry.kind == LoaderAttemptKind::Prepare && entry.refusal.is_none())
        .collect();
    assert_eq!(live_prepares.len(), 2, "{WHAT}: 2 live prepares recorded");
    assert_eq!(
        engine.loader_registry.successful_prepare_count(),
        minted_ids(&engine).len(),
        "{WHAT}: ledger prepares equal minted tickets"
    );
    for entry in &live_prepares {
        let view = entry.view.expect("{WHAT}: live prepare names its view");
        let pid = engine
            .views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(|candidate| candidate.pid())
            .expect("{WHAT}: live view still live");
        assert!(
            owned.contains(&pid),
            "{WHAT}: REFUSED: ledger prepare for foreign pid {pid}"
        );
    }

    // Envelope fill to 256 through recorded direct commits. Two synthetic
    // pids alternate views in blocks so the reason oracle sees all three
    // shapes: first per pid = initial, same view = rearm, new view = readmit.
    let first_view = engine.views[live_position(&engine, owned_pids[0], WHAT)].id();
    let second_view = engine.views[live_position(&engine, owned_pids[1], WHAT)].id();
    let hook = p11scope_manifest::elf::SymbolFact {
        virtual_address: 0x2100,
        file_offset: 0x2100,
    };
    for ticket in 3..=MAX_LOADER_CONTEXTS as u16 {
        let index = ticket - 3;
        let pid = 6000 + u32::from(index % 2);
        let view = if index < 100 { first_view } else { second_view };
        let prepared = engine
            .loader_registry
            .preflight_recorded(
                LoaderContextSpec {
                    view,
                    loader: PinnedObjectId(9),
                    mapping: None,
                    hook,
                    state_address: None,
                },
                pid,
                true,
                u64::from(ticket),
                u64::from(ticket) + 1000,
            )
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare_recorded(
                prepared,
                pid,
                true,
                u64::from(ticket) + 1,
                u64::from(ticket) + 1001,
            )
            .expect("envelope fill must prepare");
    }
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_eq!(
        engine.loader_registry.successful_prepare_count(),
        256,
        "{WHAT}: 256 ledger prepares equal 256 minted"
    );
    let attempts = engine.loader_registry.attempts();
    assert_eq!(attempts.len(), 512, "{WHAT}: 256 preflights + 256 prepares");
    let ordinals: Vec<usize> = attempts.iter().map(|entry| entry.ordinal).collect();
    assert_eq!(
        ordinals,
        (1..=512usize).collect::<Vec<_>>(),
        "{WHAT}: ordinals 1..=512 without gaps"
    );
    let mut last_view: BTreeMap<u32, crate::process::ProcessViewId> = BTreeMap::new();
    let mut expected: Vec<(usize, u32, LoaderPrepareReason)> = Vec::new();
    for entry in attempts.iter().filter(|entry| {
        entry.kind == LoaderAttemptKind::Prepare && entry.refusal.is_none() && entry.pid.is_some()
    }) {
        let pid = entry.pid.unwrap();
        let view = entry.view.unwrap();
        let reason = match last_view.get(&pid) {
            None => LoaderPrepareReason::Initial,
            Some(previous) if *previous == view => LoaderPrepareReason::Rearm,
            Some(_) => LoaderPrepareReason::Readmit,
        };
        last_view.insert(pid, view);
        expected.push((entry.ordinal, pid, reason));
    }
    assert_eq!(
        engine.loader_registry.prepare_reasons(),
        expected,
        "{WHAT}: derived reasons match the per-pid oracle"
    );
    let initials = expected
        .iter()
        .filter(|(_, _, reason)| *reason == LoaderPrepareReason::Initial)
        .count();
    let rearms = expected
        .iter()
        .filter(|(_, _, reason)| *reason == LoaderPrepareReason::Rearm)
        .count();
    let readmits = expected
        .iter()
        .filter(|(_, _, reason)| *reason == LoaderPrepareReason::Readmit)
        .count();
    assert_eq!(
        (initials, rearms, readmits),
        (2, 250, 2),
        "{WHAT}: all three shapes"
    );
    let fill_prepare = attempts.iter().find(|entry| entry.ordinal == 6).unwrap();
    assert_eq!(fill_prepare.pid, Some(6000));
    assert_eq!(fill_prepare.owner, Some(LoaderAttemptOwner::Owned));
    assert_eq!(fill_prepare.truncated_delta, 4);
    assert_eq!(fill_prepare.failures_delta, 1004);

    // The 257th refuses with the exact capacity reason and is recorded.
    let refusal = engine
        .loader_registry
        .preflight_recorded(
            LoaderContextSpec {
                view: first_view,
                loader: PinnedObjectId(9),
                mapping: None,
                hook,
                state_address: None,
            },
            7000,
            true,
            99,
            199,
        )
        .unwrap_err();
    assert_eq!(refusal, "loader context capacity 256 is exhausted");
    assert_eq!(
        engine.loader_registry.successful_prepare_count(),
        256,
        "{WHAT}: refusal adds no prepare"
    );
    let attempts = engine.loader_registry.attempts();
    assert_eq!(attempts.len(), 513, "{WHAT}: refusal recorded");
    let refused = attempts.last().unwrap();
    assert_eq!(refused.ordinal, 513);
    assert_eq!(refused.kind, LoaderAttemptKind::Preflight);
    assert_eq!(refused.refusal.as_deref(), Some(refusal.as_str()));

    // The head still spends nothing and records nothing.
    let ledger_len = engine.loader_registry.attempts().len();
    let head_pid = group
        .children
        .iter()
        .find(|child| child.role == "head")
        .map(LiveChild::pid)
        .unwrap();
    if let Some(position) = engine
        .views
        .iter()
        .position(|view| view.pid() == head_pid && view.still_the_same())
    {
        let head_view = engine.views[position].id();
        assert!(
            engine.loader_arming_gated(head_view),
            "{WHAT}: the head view stays gated"
        );
        let head_armed = engine
            .arm_loader_or_partial(
                position,
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
            )
            .expect("head arming probes nothing invariantly");
        assert!(!head_armed, "{WHAT}: the gated head must not arm");
    }
    assert_eq!(
        engine.loader_arms, 2,
        "{WHAT}: the head adds no arm attempt"
    );
    assert_eq!(
        minted_ids(&engine).len(),
        256,
        "{WHAT}: the head mints no ticket"
    );
    assert_eq!(
        engine.loader_registry.attempts().len(),
        ledger_len,
        "{WHAT}: the gated head records no attempt"
    );

    group.release_and_wait_ledgers(WHAT);
    for child in &group.children {
        if child.role == "head" {
            continue;
        }
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1);
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }
    drop(engine);
    group.terminate_all(WHAT);
    println!(
        "t8: ticket-ledger: 2 live + 254 recorded fills = 256 prepares, 513 attempts, reasons 2/250/2, 257th refused, wall={:?} VmHWM={}KiB",
        wall_start.elapsed(),
        vm_hwm_kb()
    );
}

/// OD34: the 257th loader context through the real ownership-gated arm path
/// is a named, counted gap, not silence: `arm_loader_or_partial` refuses
/// with the 256-capacity skip and `discovery_truncated` counts it. Twin:
/// the first arm (ticket 1, room below) succeeds with no skip and no count.
#[test]
fn pressure_257th_loader_arm_through_real_path_is_a_named_gap() {
    const WHAT: &str = "life-257-arm";
    let fixtures = FixtureBuild::compile_all("life257");
    // Two distinct provider files (same bytes): static discovery gives
    // each mapper its own module, so both views arm for real.
    let second = fixtures.dir.path().join("second.so");
    std::fs::copy(&fixtures.early, &second).expect("second provider must copy");
    let mut group = SmallGroup::spawn(&fixtures, &second, WHAT);
    let owned = group.pids();
    assert_eq!(owned.len(), 3);

    let hints = vec![fixtures.early.clone(), second.clone()];
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("system discovery");
    let provider_pids: BTreeSet<u32> = group
        .children
        .iter()
        .filter(|child| child.role != "head")
        .map(LiveChild::pid)
        .collect();
    let mut provider_views = BTreeSet::new();
    for view in &engine.views {
        let owned_provider = engine
            .modules
            .iter()
            .any(|module| module.scanned.view == view.id());
        if owned_provider {
            assert!(
                owned.contains(&view.pid()),
                "{WHAT}: REFUSED: ambient provider-bearing view for foreign pid {}",
                view.pid()
            );
            provider_views.insert(view.pid());
        }
    }
    assert_eq!(
        provider_views, provider_pids,
        "{WHAT}: exactly the 2 owned provider views, no more, no fewer"
    );

    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut owned_pids: Vec<u32> = provider_pids.iter().copied().collect();
    owned_pids.sort_unstable();
    let arm = |engine: &mut Engine,
               session: &mut ScriptedSession,
               additions_allowed: &mut bool,
               pending_views: &mut PendingViewRetirements,
               pid: u32| {
        let position = live_position(engine, pid, WHAT);
        let view_id = engine.views[position].id();
        assert!(
            !engine.loader_arming_gated(view_id),
            "{WHAT}: owned pid {pid} is provider-owned, not gated"
        );
        engine
            .arm_loader_or_partial(position, session, additions_allowed, pending_views)
            .unwrap_or_else(|error| panic!("{WHAT}: arming owned pid {pid} failed: {error:#}"))
    };

    // Twin: the first arm mints ticket 1 with no skip and no count.
    let _candidate_changed: bool = arm(
        &mut engine,
        &mut session,
        &mut additions_allowed,
        &mut pending_views,
        owned_pids[0],
    );
    assert_eq!(engine.capture_facts().discovery_truncated, 0);
    assert!(
        !engine
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live loader arming"),
        "{WHAT}: a successful arm marks no arming skip"
    );

    // Fill the envelope to exactly 256 through direct registry commits.
    let first_view = engine.views[live_position(&engine, owned_pids[0], WHAT)].id();
    for _ in 2..=MAX_LOADER_CONTEXTS as u16 {
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: first_view,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: p11scope_manifest::elf::SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    assert_eq!(minted_ids(&engine).len(), 256);
    // The 257th arm through the real path refuses as a named gap.
    let _candidate_changed: bool = arm(
        &mut engine,
        &mut session,
        &mut additions_allowed,
        &mut pending_views,
        owned_pids[1],
    );
    assert_eq!(
        engine.capture_facts().discovery_truncated,
        1,
        "{WHAT}: the 257th arm counts exactly one truncation"
    );
    assert!(
        engine.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader arming"
                && skip
                    .reason
                    .contains("loader context capacity 256 is exhausted")
        }),
        "{WHAT}: the 257th arm names the capacity: {:?}",
        engine.counters.object_skips
    );
    // Engine->render seam pin: the skip the engine actually produced must
    // match the render allowlist byte-exactly and project to the named
    // public reason and text line. Wording drift at the producing literal
    // or a formatting change on the arm path fails here, not silently.
    let found = engine
        .counters
        .object_skips
        .iter()
        .find(|skip| {
            skip.subject == "live loader arming"
                && skip
                    .reason
                    .contains("loader context capacity 256 is exhausted")
        })
        .expect("the 257th arm names the capacity");
    assert_eq!(
        found.reason, "loader context capacity 256 is exhausted",
        "{WHAT}: the produced reason matches the render allowlist exactly"
    );
    let projected = crate::render::capture_skipped_out(found);
    assert_eq!(
        projected.name, "discovery subject",
        "{WHAT}: the produced skip projects to the discovery name"
    );
    assert_eq!(
        projected.reason, "loader context capacity 256 is exhausted",
        "{WHAT}: the produced skip projects to the named reason"
    );
    let mut ev = crate::render::tests::evidence();
    ev.skipped = vec![projected];
    ev.verdict();
    let text = crate::render::scope_summary("pid", &[], &ev);
    assert!(
        text.contains("loader context capacity 256 is exhausted: 1"),
        "{WHAT}: the text line names the limit: {text}"
    );
    assert_eq!(
        engine.loader_discovery().strategies.unavailable,
        1,
        "{WHAT}: the refused view aggregates as unbound"
    );
    assert_eq!(engine.loader_arms, 2, "{WHAT}: 2 real arm attempts");
    assert_no_ambient_arms(&engine, &owned, WHAT);
    group.release_and_wait_ledgers(WHAT);
    for child in &group.children {
        if child.role == "head" {
            continue;
        }
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1);
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }
    drop(engine);
    group.terminate_all(WHAT);
}

// ---------------------------------------------------------------------------
// Privileged live cells (root + BPF + the exclusive privileged lane).
// ---------------------------------------------------------------------------

/// Root owns the live lane; anything else is a loud failure, never a skip.
fn assert_privileged_lane(what: &str) {
    // SAFETY: geteuid only reads this process's effective user identity.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "{what}: run as root under the privileged lane"
    );
    assert!(
        Path::new("/sys/kernel/btf/vmlinux").exists(),
        "{what}: the live lane needs host vmlinux BTF"
    );
}

fn record_pid(record: &DiscoveryRecord) -> u32 {
    (record.pid_tgid >> 32) as u32
}

/// EXEC pids in a collected batch that no owned child produced: any of
/// these in the burst batch refuses the cell (uncontrolled ambient).
fn ambient_exec_pids(records: &[DiscoveryRecord], owned: &BTreeSet<u32>) -> Vec<u32> {
    records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && !owned.contains(&record_pid(record)))
        .map(record_pid)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The ambient gate flags any non-owned EXEC, however the capture is
/// scoped: cgroup scoping keeps unrelated host EXECs out of the batch
/// at event time, but an EXEC from inside the workload that no owned
/// child produced — an in-scope ambient — must still refuse the cell.
/// This pins that the gate classifies by owned membership alone: owned
/// EXECs pass, a non-owned EXEC is flagged, and non-EXEC records never
/// trip the EXEC gate.
#[test]
fn ambient_exec_gate_flags_any_non_owned_exec() {
    const WHAT: &str = "ambient-gate-pin";
    let owned: BTreeSet<u32> = [1001, 1002].into_iter().collect();
    let record = |pid: u32, kind: u8| DiscoveryRecord {
        hook_ts_ns: 1,
        pid_tgid: (u64::from(pid) << 32) | u64::from(pid),
        table_ptr: 0,
        interface_flags: 0,
        pointers: [0; DISCOVERY_POINTERS],
        kind,
        case_id: 0,
        interface_index: 0,
        name_class: 0,
        status_flags: 0,
        usable_n: 0,
        pointers_attempted: 0,
        completed_prefix: 0,
        version_major: 0,
        version_minor: 0,
        selection_version_class: 0,
        reserved_zero: [0; 1],
        symbol_id: 0,
        announced_count: 0,
        reserved_tail_zero: [0; 4],
        send_signal_rc: 0,
        return_rv: 0,
        request_flags: 0,
        binding_id: 0,
    };
    let records = vec![
        record(1001, DISCOVERY_KIND_EXEC),
        record(1002, DISCOVERY_KIND_EXEC),
        record(2001, DISCOVERY_KIND_EXEC),
        record(2002, DISCOVERY_KIND_LOADER),
    ];
    assert_eq!(
        ambient_exec_pids(&records, &owned),
        vec![2001],
        "{WHAT}: exactly the non-owned EXEC is flagged"
    );
    let clean = vec![
        record(1001, DISCOVERY_KIND_EXEC),
        record(1002, DISCOVERY_KIND_EXEC),
    ];
    assert!(
        ambient_exec_pids(&clean, &owned).is_empty(),
        "{WHAT}: an owned-only batch passes"
    );
}

fn cgroup_args(hints: Vec<PathBuf>, path: PathBuf) -> CaptureArgs {
    CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: hints,
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Cgroup(path),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
    }
}

fn start_live_system_capture(hints: Vec<PathBuf>, what: &str) -> (Engine, crate::attach::Session) {
    let started = Instant::now();
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("live system discovery");
    let session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{what}: start_session failed: {error:#}"));
    println!("t8: {what}: capture live after {:?}", started.elapsed());
    assert_eq!(
        engine.loader_arms, 0,
        "{what}: capture startup arms nothing"
    );
    (engine, session)
}

struct SettleReport {
    ticks: u64,
    pending_high_water: usize,
    requested_high_water: usize,
    inter_drain_max: Duration,
    wall: Duration,
}

/// The waits [`wait_for_global_retirement`] spent behind in-flight
/// global native retirements: every poll, and the summed wall time.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetirementWaits {
    pub(crate) polls: u64,
    pub(crate) total: Duration,
}

/// Waits out an in-flight global native retirement through the
/// production backlog poll, only while one is actually pending, and
/// records the wait in `waits`. Returns this call's wait. A close that
/// never settles fails by name at [`SETTLE_DEADLINE`], with this tick's
/// and the accumulated waits: the wait is for the worker's actual close,
/// never a skipped check.
pub(crate) fn wait_for_global_retirement(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    waits: &mut RetirementWaits,
    tick: u32,
    what: &str,
) -> Duration {
    let start = Instant::now();
    let mut polls = 0u64;
    while engine.pending_global_retirement.is_some() {
        let waited = start.elapsed();
        assert!(
            waited < SETTLE_DEADLINE,
            "{what}: the global native retirement did not settle within {SETTLE_DEADLINE:?} \
             (tick {tick}: {polls} polls over {waited:?}; total {} polls over {:?})",
            waits.polls + polls,
            waits.total + waited,
        );
        engine
            .service_backlog_quantum(session)
            .unwrap_or_else(|error| panic!("{what}: retirement poll failed: {error:#}"));
        polls += 1;
        if engine.pending_global_retirement.is_some() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let waited = if polls == 0 {
        Duration::ZERO
    } else {
        start.elapsed()
    };
    waits.polls += polls;
    waits.total += waited;
    waited
}

/// Drive the production cadence (shallow drains, periodic full frames,
/// one service quantum per tick) until every owned pid has settled and
/// no pressure episode remains. Ambient newcomers may come and go; they
/// must never block owned settlement.
fn settle_live_episode(
    engine: &mut Engine,
    session: &mut crate::attach::Session,
    owned: &BTreeSet<u32>,
    what: &str,
) -> SettleReport {
    let start = Instant::now();
    let deadline = start + SETTLE_DEADLINE;
    let mut last_tick = Instant::now();
    let mut report = SettleReport {
        ticks: 0,
        pending_high_water: 0,
        requested_high_water: 0,
        inter_drain_max: Duration::ZERO,
        wall: Duration::ZERO,
    };
    loop {
        let tick_start = Instant::now();
        report.inter_drain_max = report
            .inter_drain_max
            .max(tick_start.duration_since(last_tick));
        last_tick = tick_start;
        let force_full = report.ticks.is_multiple_of(20);
        engine
            .drain_discovery_shallow(session, force_full)
            .unwrap_or_else(|error| panic!("{what}: shallow drain failed: {error:#}"));
        engine
            .service_backlog_quantum(session)
            .unwrap_or_else(|error| panic!("{what}: service quantum failed: {error:#}"));
        report.ticks += 1;
        report.pending_high_water = report
            .pending_high_water
            .max(engine.pending_discovery_records.len());
        report.requested_high_water = report.requested_high_water.max(engine.refresh_queue.len());
        let owned_pending_request = engine.refresh_queue.keys().any(|pid| owned.contains(pid));
        let owned_pending_record = engine
            .pending_discovery_records
            .iter()
            .any(|queued| owned.contains(&record_pid(&queued.record)));
        if !owned_pending_request
            && !owned_pending_record
            && engine.pressure_episode.is_none()
            && !engine.pressure_rotation_pending
        {
            report.wall = start.elapsed();
            println!(
                "t8: {what}: settled in {} ticks ({:?}), pending high-water {}, requested high-water {}",
                report.ticks, report.wall, report.pending_high_water, report.requested_high_water
            );
            return report;
        }
        if Instant::now() >= deadline {
            let episode_loss: Vec<_> = engine
                .counters
                .object_skips
                .iter()
                .filter(|skip| {
                    skip.subject == "live discovery refresh"
                        || skip.subject == "live loader arming"
                        || skip.subject == "pressure service"
                        || skip.subject == "live discovery tick"
                })
                .collect();
            let sample_requests: Vec<u32> = engine
                .refresh_queue
                .keys()
                .filter(|pid| owned.contains(pid))
                .copied()
                .take(5)
                .collect();
            let pending_owned_records = engine
                .pending_discovery_records
                .iter()
                .filter(|queued| owned.contains(&record_pid(&queued.record)))
                .count();
            // Minimal stuck-state census: owned views alive now, and how
            // many hold a loader context. Known limit (lane-A runtime):
            // the 256-view capacity is shared with ambient in System
            // scope, so reconcile evicts unadmitted owned views faster
            // than pressure admits them; viewless requests strand and the
            // rotation stalls. See the T8 report before rerunning.
            let owned_views = engine
                .views
                .iter()
                .filter(|view| owned.contains(&view.pid()))
                .count();
            let owned_armed = engine
                .views
                .iter()
                .filter(|view| owned.contains(&view.pid()))
                .filter(|view| !engine.loader_registry.ids_for_view(view.id()).is_empty())
                .count();
            panic!(
                "{what}: unsettled after {:?}: owned-requests={} pending-owned-records={} requested-hw={} views={} owned-views={} owned-armed={} rotation={} truncated={} dropped={} passes={} attempts={} arms={} minted={} scans={} sample={sample_requests:?} episode_loss={episode_loss:?}",
                start.elapsed(),
                engine
                    .refresh_queue
                    .keys()
                    .filter(|pid| owned.contains(pid))
                    .count(),
                pending_owned_records,
                report.requested_high_water,
                engine.views.len(),
                owned_views,
                owned_armed,
                engine.pressure_rotation_pending,
                engine.discovery_truncated,
                engine.newcomer_ages.dropped_unknown,
                engine.pressure_service_passes,
                engine.pressure_attempts,
                engine.loader_arms,
                minted_ids(engine).len(),
                engine.deep_scans,
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// FIRST live control: prove ticket spend fits and refuse on ambient
/// arming. A quiet window with no owned population must arm nothing;
/// then a small owned probe (3 provider children + the head) must spend
/// exactly 3 tickets on owned pids only, with zero loss. Any ambient
/// arming refuses the cell: G16 does not gate T8 only while the episode
/// is free of uncontrolled spend (the ticket-257 NO-NEED boundary).
#[test]
#[ignore = "privileged: live BPF system capture; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live_ticket_spend_control_refuses_ambient() {
    const WHAT: &str = "t8-live-control";
    assert_privileged_lane(WHAT);
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    // Fixtures compile before capture: no forks inside the window.
    let fixtures = FixtureBuild::compile_all("live-control");
    let hints = vec![fixtures.early.clone(), fixtures.late.clone()];
    let (mut engine, mut session) = start_live_system_capture(hints, WHAT);

    // Quiet window: no owned population. Ambient EXECs may queue and
    // complete, but nothing may arm (no hinted provider is mapped).
    std::thread::sleep(Duration::from_secs(2));
    engine.drain_discovery(&mut session).expect("quiet drain");
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: REFUSED: ambient arming during the quiet window ({} arms); the host is not controlled",
        engine.loader_arms
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: REFUSED: ambient minted tickets in the quiet window"
    );

    // Owned probe: 3 provider children plus the head, behind one gate.
    let mut probe = Population::spawn_on(fixtures, 3, 3, false, true, None);
    let owned = probe.pids();
    let head_pid = probe.head_pid;
    assert_eq!(owned.len(), 4);
    probe.release_and_wait_ledgers();

    let settle = settle_live_episode(&mut engine, &mut session, &owned, WHAT);
    for child in &probe.children {
        if child.role == "head" {
            continue;
        }
        let ledgers = parse_provider_ledgers(&child.log_text(), WHAT);
        assert_eq!(
            ledgers.len(),
            1,
            "{WHAT}: single-burst probe emits one LEDGER"
        );
        assert_eq!(ledgers[0].burst, 1);
        assert!(ledgers[0].complete, "{WHAT}: probe ledger complete");
    }
    assert_eq!(
        engine.loader_arms, 3,
        "{WHAT}: exactly the 3 owned probe arms"
    );
    assert_eq!(
        minted_ids(&engine),
        [1, 2, 3].into_iter().collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=3"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);
    // The head completed with no ticket: it has no loader context.
    if let Some(head_view) = engine.views.iter().find(|view| view.pid() == head_pid) {
        assert!(
            engine
                .loader_registry
                .ids_for_view(head_view.id())
                .is_empty(),
            "{WHAT}: the probe head must hold no loader context"
        );
    }
    assert_no_episode_loss(&engine, WHAT);

    probe.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    let fds_end = fd_count();
    println!(
        "t8: live-control: PASS: quiet 0 arms, probe 3 owned tickets, head 0, zero loss; ticks={} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle.ticks,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}

/// A privately owned cgroup v2 scope for the 257 wave (the i3a owned-cgroup
/// shape): one pid-suffixed directory under /sys/fs/cgroup holding exactly
/// the owned loads, removed once they are reaped. Creation heals a stale
/// EMPTY directory (a crashed run's litter) and refuses loudly on a live
/// one; `Drop` best-effort removes for panic paths.
struct OwnedCgroup {
    path: PathBuf,
}

impl OwnedCgroup {
    fn create(tag: &str, what: &str) -> Self {
        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/p11scope-{tag}-{}",
            std::process::id()
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                std::fs::remove_dir(&path).unwrap_or_else(|error| {
                    panic!(
                        "{what}: stale cgroup {} is live, refusing: {error}",
                        path.display()
                    )
                });
                std::fs::create_dir(&path).unwrap_or_else(|error| {
                    panic!("{what}: creating cgroup {} failed: {error}", path.display())
                });
            }
            Err(error) => panic!("{what}: creating cgroup {} failed: {error}", path.display()),
        }
        assert!(
            path.join("cgroup.procs").is_file(),
            "{what}: {} is not a live cgroup (no cgroup.procs)",
            path.display()
        );
        Self { path }
    }

    fn move_in(&self, pid: u32, what: &str) {
        std::fs::write(self.path.join("cgroup.procs"), pid.to_string()).unwrap_or_else(|error| {
            panic!(
                "{what}: moving {pid} into {} failed: {error}",
                self.path.display()
            )
        });
    }

    fn members(&self, what: &str) -> BTreeSet<u32> {
        let text =
            std::fs::read_to_string(self.path.join("cgroup.procs")).unwrap_or_else(|error| {
                panic!("{what}: reading {} failed: {error}", self.path.display())
            });
        text.lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .collect()
    }

    fn remove(&self, what: &str) {
        std::fs::remove_dir(&self.path).unwrap_or_else(|error| {
            panic!(
                "{what}: removing cgroup {} failed: {error}",
                self.path.display()
            )
        });
    }
}

impl Drop for OwnedCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// Returns one pid to the parent cgroup when dropped unless disarmed.
/// Armed immediately after the test moves itself into the owned cgroup:
/// a panic before the explicit move-out then still vacates the cgroup,
/// so `OwnedCgroup::Drop` can remove the directory instead of littering
/// a root-owned one. Best-effort and panic-free by construction (`Drop`
/// ignores the write result); a `kill -9` of the harness still litters,
/// by design of signals, and refuses loudly on the next run.
struct CgroupMoveOutGuard {
    pid: u32,
    dest: PathBuf,
    armed: bool,
}

impl CgroupMoveOutGuard {
    fn arm(pid: u32, dest: PathBuf) -> Self {
        Self {
            pid,
            dest,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CgroupMoveOutGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::write(&self.dest, self.pid.to_string());
        }
    }
}

/// A panic between the cgroup move-in and move-out must not strand the
/// test thread in the owned cgroup (whose `remove_dir` would then fail,
/// littering a root-owned dir). The guard moves the pid back to the
/// parent cgroup when dropped unless disarmed; dropping never panics.
/// The file twin pins that disarming suppresses the write.
#[test]
fn cgroup_move_out_guard_returns_pid_to_parent_on_drop() {
    let dest = std::env::temp_dir().join(format!(
        "p11scope-guard-{}-cgroup.procs",
        std::process::id()
    ));
    std::fs::write(&dest, b"").unwrap();
    let pid = std::process::id();
    drop(CgroupMoveOutGuard::arm(pid, dest.clone()));
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), pid.to_string());
    std::fs::write(&dest, b"").unwrap();
    let mut guard = CgroupMoveOutGuard::arm(pid, dest.clone());
    guard.disarm();
    drop(guard);
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "");
    std::fs::remove_file(&dest).unwrap();
}

/// Panic-path twin of the move-out guard: a real panic unwinding through an
/// armed guard still runs the move-out write (the file carries the pid
/// afterwards), while a disarmed guard stays silent under the same panic.
/// The unwind must be caught — the guard's drop never panics itself.
#[test]
fn cgroup_move_out_guard_moves_pid_out_while_unwinding() {
    let dest = std::env::temp_dir().join(format!(
        "p11scope-guard-panic-{}-cgroup.procs",
        std::process::id()
    ));
    std::fs::write(&dest, b"").unwrap();
    let pid = std::process::id();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = CgroupMoveOutGuard::arm(pid, dest.clone());
        panic!("boom");
    }));
    assert!(
        caught.is_err(),
        "the panic must unwind through the armed guard"
    );
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        pid.to_string(),
        "unwinding through the guard runs the move-out write"
    );
    std::fs::write(&dest, b"").unwrap();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut guard = CgroupMoveOutGuard::arm(pid, dest.clone());
        guard.disarm();
        panic!("boom");
    }));
    assert!(
        caught.is_err(),
        "the panic must unwind through the disarmed guard"
    );
    assert_eq!(
        std::fs::read_to_string(&dest).unwrap(),
        "",
        "a disarmed guard writes nothing while unwinding"
    );
    std::fs::remove_file(&dest).unwrap();
}

/// OD34 release-path cell 3.6 (loader half), corrected routing: 257 genuine
/// provider loads on a real kernel. Views gate loader arms, and the view
/// table holds 256, so the overflow strands at the VIEW gate: the 257th
/// process never gets a view, never attempts a loader arm, and the
/// loader-context refusal cannot fire here. The engine must name the
/// view-capacity gap (finite: emitted on the first at-capacity tick, and
/// published toward the report/JSON, where any skip forces PARTIAL) instead
/// of dropping the process silently; the stranded request stays queued for
/// a later slot ("queued is not loss"); and no loader arm ever refuses.
/// The 257th-ARM refusal itself is proven unprivileged through the real arm
/// path by `pressure_257th_loader_arm_through_real_path_is_a_named_gap`
/// (plus the owned twin `owned_prearm_at_256_contexts_names_the_capacity_gap`);
/// the ordinary view-exhaustion skip/retention shapes are pinned unprivileged
/// by `id_exhaustion_publishes_skip_instead_of_failing` and
/// `probationary_probe_keeps_provider_bearing_newcomer_queued_at_capacity`,
/// and the pressure twin by
/// `pressure_service_pass_without_evictable_view_rules_out_after_refusing_probe`
/// ("ruled out is not refused"). The healthy twin is the live control
/// `pressure_live_ticket_spend_control_refuses_ambient`: below capacity the
/// wave settles fully with zero loss and no capacity skip.
///
/// Cgroup-scoped by determinism, not by product need: under System scope
/// ambient processes share the 256 view slots, so whether the table sits
/// exactly full when the wave lands is host churn luck, and the skip's
/// timing flaps with it. The owned cgroup holds exactly the 257 loads — no
/// ambient anywhere — so the end state (256 housed, 1 stranded, skip
/// published) is forced on every host. The engine paths are
/// scope-independent: same admission gate, same skip text, same arm path.
/// Setup order is load-bearing: EXEC records are scope-gated at event time
/// (BPF `scope_auth`), so the test moves itself into the cgroup, spawns
/// the wave there (every EXEC in scope), then moves itself back out; no
/// tick runs until the wait loop, so enumeration never observes the test.
///
/// Bounded wait, never full settlement: the stranded request cannot settle
/// while the table is full, so the loop stops once every owned pid is
/// viewed or refresh-queued and the view-capacity skip is published. The
/// cell fails if the gap is missing (no skip), if a process is dropped
/// silently (owned neither viewed nor queued), or if a loader arm refuses.
/// One wave on a single provider file, released, then the bounded wait.
/// Expected ~2-4 min (bounded ~7 min on a loaded host), 257 sleeping
/// children (<512 MiB); any ambient arming refuses the cell as a scope leak.
#[test]
#[ignore = "privileged: live BPF cgroup-scoped 257-provider-load view-capacity gap; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_257_provider_loads_name_the_view_capacity_gap() {
    const WHAT: &str = "life-257-live";
    const LOADS: usize = 257;
    assert_privileged_lane(WHAT);
    // Explicit 256 below: this cell pins the view-capacity gap shape at a
    // fixed cap (257 loads over 256 views), not the production default
    // (pinned by default_deep_scan_cap_is_1024_by_guard_round).
    assert_eq!(
        MAX_LOADER_CONTEXTS, 256,
        "{WHAT}: views gate the 256 loader contexts one to one"
    );
    let wall_start = Instant::now();

    // Fixtures compile before capture: no forks inside the window.
    let fixtures = FixtureBuild::compile_all("life-257");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("life257", WHAT);
    let started = Instant::now();
    let scope = crate::scope::capture_cgroup(&cgroup.path)
        .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
    let mut cgroup_capture_args = cgroup_args(hints, cgroup.path.clone());
    cgroup_capture_args.max_scan_pids = Some(256);
    let mut engine =
        Engine::discover(&cgroup_capture_args, &scope, None).expect("live cgroup discovery");
    let mut session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: start_session failed: {error:#}"));
    println!("t8: {WHAT}: capture live after {:?}", started.elapsed());
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: capture startup arms nothing"
    );

    // Born inside the scope: the test moves itself in, spawns the wave
    // there, then moves itself back out. No tick runs on this path, so
    // enumeration only ever sees the wave.
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    // Armed before any fallible step: a panic below still vacates the
    // cgroup, so the directory removes instead of littering root-owned.
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    assert!(
        cgroup.members(WHAT).contains(&this),
        "{WHAT}: the test must spawn from inside the cgroup"
    );
    let mut population = Population::spawn_on(fixtures, LOADS, LIVE_REPEAT, false, false, None);
    assert_eq!(population.children.len(), LOADS);
    let owned = population.pids();
    assert_eq!(owned.len(), LOADS);
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    assert_eq!(
        cgroup.members(WHAT),
        owned,
        "{WHAT}: the cgroup holds exactly the 257 owned loads"
    );
    population.release_and_wait_ledgers();
    for child in &population.children {
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1, "{WHAT}: {} bursts once", child.pid());
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }

    // Bounded wait for the stable stranded state: every owned pid viewed
    // or refresh-queued (nothing silently dropped), and the view-capacity
    // skip published. Full settlement is impossible by design — the
    // overflow request stays queued while the table is full — so this
    // loop never waits for it. Production cadence per tick, as in
    // `settle_live_episode`. The bound is a hang guard, not a bar: one
    // tick costs ~20 s when the host is loaded (reconcile sweeps over
    // 257 members plus the burst-event drain), 4-8 ticks house the wave,
    // and 300 s holds twice the worst observed ~170 s — the same shape
    // as the quota cell's 600 s wave bound for its slow spawns.
    const STRANDED_WAIT: Duration = Duration::from_secs(300);
    let start = Instant::now();
    let deadline = start + STRANDED_WAIT;
    let mut ticks = 0u64;
    let view_gap_reason = "capture process-view capacity 256 was exhausted".to_string();
    // A pid is accounted when viewed or queued; the union cannot
    // double-count a pid that is both.
    let accounted_owned = |engine: &Engine| -> BTreeSet<u32> {
        engine
            .views
            .iter()
            .map(|view| view.pid())
            .filter(|pid| owned.contains(pid))
            .chain(
                engine
                    .refresh_queue
                    .keys()
                    .filter(|pid| owned.contains(pid))
                    .copied(),
            )
            .collect()
    };
    loop {
        let force_full = ticks.is_multiple_of(20);
        engine
            .drain_discovery_shallow(&mut session, force_full)
            .unwrap_or_else(|error| panic!("{WHAT}: shallow drain failed: {error:#}"));
        engine
            .service_backlog_quantum(&mut session)
            .unwrap_or_else(|error| panic!("{WHAT}: service quantum failed: {error:#}"));
        ticks += 1;
        let viewed: usize = engine
            .views
            .iter()
            .filter(|view| owned.contains(&view.pid()))
            .count();
        let queued: usize = engine
            .refresh_queue
            .keys()
            .filter(|pid| owned.contains(pid))
            .count();
        let accounted = accounted_owned(&engine);
        let gap_in_counters =
            engine.counters.object_skips.iter().any(|skip| {
                skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
            });
        if ticks.is_multiple_of(10) {
            println!(
                "life: {WHAT}: tick {ticks}: views={} owned-viewed={viewed} owned-queued={queued} accounted={} gap={gap_in_counters} arms={} expired_quantum={}",
                engine.views.len(),
                accounted.len(),
                engine.loader_arms,
                engine
                    .counters
                    .object_skips
                    .iter()
                    .any(|skip| skip.reason.contains("quantum exhausted")),
            );
        }
        if accounted.len() == LOADS && gap_in_counters {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{WHAT}: stranded state unreachable after {:?}: ticks={ticks} views={} owned-viewed={viewed} owned-queued={queued} accounted={} gap_in_counters={gap_in_counters} arms={} minted={} truncated={} skips={:?}",
            start.elapsed(),
            engine.views.len(),
            accounted.len(),
            engine.loader_arms,
            minted_ids(&engine).len(),
            engine.capture_facts().discovery_truncated,
            engine
                .counters
                .object_skips
                .iter()
                .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                .collect::<Vec<_>>(),
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // The real gap: the view gate names its capacity, in the counters and
    // published toward the report/JSON (any skip forces PARTIAL there).
    // Missing in either place is silence, and fails.
    assert!(
        engine.counters.object_skips.iter().any(|skip| {
            skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
        }),
        "{WHAT}: the overflow names the view capacity in the counters: {:?}",
        engine.counters.object_skips
    );
    assert!(
        engine.plan.skipped.iter().any(|skip| {
            skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
        }),
        "{WHAT}: the view-capacity gap reaches the published plan: {:?}",
        engine.plan.skipped
    );
    // Engine->render seam pin: the skip the engine actually produced must
    // carry the full structural sentence and project to the normalized
    // named reason and text line. Drift in the engine sentence fails here.
    let full_view_reason =
        "capture process-view capacity 256 was exhausted; remaining generations were not scanned"
            .to_string();
    for (label, found) in [
        (
            "counters",
            engine
                .counters
                .object_skips
                .iter()
                .find(|skip| {
                    skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
                })
                .expect("the overflow names the view capacity in the counters"),
        ),
        (
            "plan",
            engine
                .plan
                .skipped
                .iter()
                .find(|skip| {
                    skip.subject == "process view" && skip.reason.contains(&view_gap_reason)
                })
                .expect("the view-capacity gap reaches the published plan"),
        ),
    ] {
        assert_eq!(
            found.reason, full_view_reason,
            "{WHAT}: the produced {label} reason matches the render allowlist exactly"
        );
        let projected = crate::render::capture_skipped_out(found);
        assert_eq!(
            projected.name, "discovery subject",
            "{WHAT}: the produced {label} skip projects to the discovery name"
        );
        assert_eq!(
            projected.reason,
            "capture process-view capacity was exhausted; remaining generations were not scanned",
            "{WHAT}: the produced {label} skip projects to the named reason"
        );
    }
    let text = {
        let mut ev = crate::render::tests::evidence();
        ev.skipped = engine
            .plan
            .skipped
            .iter()
            .map(crate::render::capture_skipped_out)
            .collect();
        ev.verdict();
        crate::render::scope_summary("pid", &[], &ev)
    };
    assert!(
        text.contains(
            "capture process-view capacity was exhausted; remaining generations were not scanned: 1"
        ),
        "{WHAT}: the text line names the limit: {text}"
    );
    // Nothing silently dropped: every owned pid is still viewed or queued.
    let accounted = accounted_owned(&engine);
    assert_eq!(
        accounted, owned,
        "{WHAT}: every owned load is viewed or queued, none silently dropped"
    );
    // Views gated first: no loader arm ever refused.
    assert_eq!(
        engine.loader_registry.discovery_truncated(),
        0,
        "{WHAT}: no loader arm refused"
    );
    assert_eq!(
        engine.loader_arms,
        minted_ids(&engine).len() as u64,
        "{WHAT}: every arm attempt minted"
    );
    // Non-vacuity: the wave really flowed through views into arms.
    assert!(
        engine.loader_arms > 0,
        "{WHAT}: at least one owned view armed"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    println!(
        "life: 257-live: PASS: view capacity named, nothing dropped, no loader refusal; ticks={ticks} wall={:?} VmHWM={}KiB",
        wall_start.elapsed(),
        vm_hwm_kb(),
    );
}

/// OD34 release-path cell 3.6 (image half): 262,145 genuine process births
/// on a real kernel spend the 262,144 image tickets; births past the budget
/// are counted identity refusals, never silence. Each `/usr/bin/true`
/// spawn burns at least one ticket through the Detailed fork wrapper, so
/// the full wave must cross the budget on any controlled host; the cell
/// then proves the ceiling holds (no reset, no reuse) and the production
/// evidence names the refusals. Expected ~2-6 min, live 8 children, bounded
/// 10 min. The wave runs 8-wide so the widened budget still fits the
/// unchanged 600 s wave bound (ADR identity-design R1: sequential spawns
/// measured ~400/s would need ~11 min for 262,145 births). Deliberate
/// exception to the no-fork-during-capture rule: the owned, counted,
/// in-loop-reaped spawns are the stimulus, and nothing is drained while
/// they run.
#[test]
#[ignore = "privileged: live BPF 262145-image ticket-quota gap; run as root with --ignored --test-threads=1 under the privileged lane"]
fn image_quota_262145_births_are_counted_identity_refusals() {
    use p11scope_ebpf_common::{IMAGE_IDENTITY_TICKET_LIMIT, ImageIdentityControl};
    const WHAT: &str = "life-quota-live";
    const BIRTHS: usize = IMAGE_IDENTITY_TICKET_LIMIT as usize + 1;
    const WAVE_DEADLINE: Duration = Duration::from_secs(600);
    const WAVE_WIDTH: usize = 8;
    assert_privileged_lane(WHAT);
    assert_eq!(
        IMAGE_IDENTITY_TICKET_LIMIT, 262_144,
        "{WHAT}: the cell proves the real 262,144"
    );
    let wall_start = Instant::now();
    let true_bin = ["/usr/bin/true", "/bin/true"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{WHAT}: no true binary to spawn"));

    // One hint keeps discovery shaped like production; nothing maps it, so
    // nothing arms and no ticket is spent by the observer itself.
    let fixtures = FixtureBuild::compile_all("life-quota");
    let hints = vec![fixtures.early.clone()];
    let (engine, session) = start_live_system_capture(hints, WHAT);
    let read_control = |session: &crate::attach::Session| {
        let map: aya::maps::Array<_, ImageIdentityControl> = aya::maps::Array::try_from(
            session
                .ebpf
                .map("COOKIE_CTL")
                .unwrap_or_else(|| panic!("{WHAT}: COOKIE_CTL map missing")),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: COOKIE_CTL map: {error}"));
        map.get(&0, 0)
            .unwrap_or_else(|error| panic!("{WHAT}: COOKIE_CTL cell: {error}"))
    };
    let start_control = read_control(&session);
    assert_eq!(
        start_control.limit, 262_144,
        "{WHAT}: the loader publishes the real limit"
    );
    assert!(
        start_control.next_ticket < 262_144,
        "{WHAT}: REFUSED: ambient already spent the budget (next_ticket={}); the host is not controlled",
        start_control.next_ticket
    );

    // Bounded-parallel wave: at most WAVE_WIDTH owned children alive, every
    // child reaped in the loop, exits still asserted one by one.
    let mut in_flight: VecDeque<Child> = VecDeque::with_capacity(WAVE_WIDTH);
    let mut spawned = 0usize;
    let mut reaped = 0usize;
    while reaped < BIRTHS {
        while spawned < BIRTHS && in_flight.len() < WAVE_WIDTH {
            spawned += 1;
            in_flight.push_back(
                Command::new(&true_bin)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .env_clear()
                    .spawn()
                    .unwrap_or_else(|error| panic!("{WHAT}: spawn {spawned}: {error}")),
            );
        }
        let mut child = in_flight.pop_front().expect("in-flight birth");
        let status = child
            .wait()
            .unwrap_or_else(|error| panic!("{WHAT}: reap {}: {error}", reaped + 1));
        reaped += 1;
        assert!(status.success(), "{WHAT}: owned birth {reaped} exits 0");
        if reaped.is_multiple_of(4096) {
            assert!(
                wall_start.elapsed() < WAVE_DEADLINE,
                "{WHAT}: birth wave exceeded its bound at {reaped}/{BIRTHS}"
            );
            println!(
                "life: {WHAT}: {reaped}/{BIRTHS} births after {:?}",
                wall_start.elapsed()
            );
        }
    }
    let quota = read_control(&session);
    assert_eq!(
        quota.next_ticket, 262_144,
        "{WHAT}: 262,145 owned births spend the whole budget"
    );
    assert!(
        quota.unavailable >= 1,
        "{WHAT}: births past the budget are counted refusals: {quota:?}"
    );
    let kernel = crate::metrics::kernel_evidence(&session)
        .unwrap_or_else(|error| panic!("{WHAT}: kernel evidence: {error:#}"));
    assert!(
        kernel.control.identity_unavailable >= 1,
        "{WHAT}: the refusal count reaches production evidence"
    );
    assert!(
        kernel.control.identity_budget_exhausted,
        "{WHAT}: production evidence names the spent budget"
    );

    // The ceiling holds: 100 more births spend nothing and stay counted.
    for birth in 1..=100 {
        let status = Command::new(&true_bin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .spawn()
            .unwrap_or_else(|error| panic!("{WHAT}: extra spawn {birth}: {error}"))
            .wait()
            .unwrap_or_else(|error| panic!("{WHAT}: extra reap {birth}: {error}"));
        assert!(status.success(), "{WHAT}: extra birth {birth} exits 0");
    }
    let held = read_control(&session);
    assert_eq!(
        held.next_ticket, 262_144,
        "{WHAT}: the ticket counter never resets or reuses"
    );
    assert!(
        held.unavailable >= quota.unavailable,
        "{WHAT}: refusals keep counting: {} -> {}",
        quota.unavailable,
        held.unavailable
    );

    drop(session);
    drop(engine);
    drop(fixtures);
    println!(
        "life: quota-live: PASS: 262,145 births, next_ticket=262144, unavailable={} (start {}); wall={:?} VmHWM={}KiB",
        held.unavailable,
        start_control.next_ticket,
        wall_start.elapsed(),
        vm_hwm_kb(),
    );
}

/// The genuine live256 positive episode (Tasks 1+2): 255 retained
/// provider children plus the eligible late owner plus one genuine
/// fresh EXEC head, all real native processes. Burst 1 warms every
/// provider table and ledgers the old calls; the burst is then collected
/// from the kernel ring (every key traces to an actual DISCOVERY record,
/// the head is last by hook clock, and any ambient EXEC in the burst
/// refuses the cell); the episode runs the nonempty late-provider rescan,
/// physical publication and loader rearm (ticket 256), admits the
/// original head, and settles with zero unexplained loss; burst 2
/// ledgers post-admission independent calls.
///
/// Former known limit (lane-A runtime, 2026-10-19, fixed by waiter-
/// driven eviction): the 256-view capacity is shared with ambient in
/// System scope, so reconcile used to evict unadmitted owned views faster
/// than pressure admitted them; the viewless requests stranded and the
/// rotation stalled. The cell now converges (14-tick settle) and runs in
/// the privileged campaign; see the T8 report.
///
/// Cgroup-scoped by determinism, not by product need (the 257 cell's
/// pattern): under System scope ambient EXECs share the burst batch,
/// so batch purity is host-churn luck and any unrelated host exec
/// refuses the cell. The engine paths are scope-independent, so the
/// episode pins the identical admission with the ambient lottery
/// removed; the REFUSED gate below stays as a scope-leak detector.
#[test]
#[ignore = "privileged: live BPF 256-request pressure episode; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live256_genuine_episode_admits_late_then_head() {
    const WHAT: &str = "t8-live256";
    assert_privileged_lane(WHAT);
    assert_eq!(
        MAX_PENDING_REFRESH, 256,
        "the request map holds exactly 256 keys"
    );
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    let fixtures = FixtureBuild::compile_all("live256");
    let late_path = fixtures.late.clone();
    let hints = vec![fixtures.early.clone(), fixtures.late.clone()];
    let cgroup = OwnedCgroup::create("live256", WHAT);
    let started = Instant::now();
    let scope = crate::scope::capture_cgroup(&cgroup.path)
        .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
    let mut engine = Engine::discover(&cgroup_args(hints, cgroup.path.clone()), &scope, None)
        .expect("live cgroup discovery");
    let mut session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: start_session failed: {error:#}"));
    println!("t8: {WHAT}: capture live after {:?}", started.elapsed());
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: capture startup arms nothing"
    );

    // Capture first, then the population: 255 retained plus the late
    // owner, READY, then the head after a hook-clock separation.
    //
    // Born inside the scope: the test moves itself in, spawns the wave
    // there (every EXEC in scope), then moves itself back out. No tick
    // runs on this path, so enumeration only ever sees the wave.
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    // Armed before any fallible step: a panic below still vacates the
    // cgroup, so the directory removes instead of littering root-owned.
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    assert!(
        cgroup.members(WHAT).contains(&this),
        "{WHAT}: the test must spawn from inside the cgroup"
    );
    let wave_start = Instant::now();
    let mut population = Population::spawn_on(
        fixtures,
        RETAINED_CHILDREN,
        LIVE_REPEAT,
        true,
        false,
        Some(LIVE_REPEAT2),
    );
    assert_eq!(population.children.len(), RETAINED_CHILDREN + 1);
    std::thread::sleep(Duration::from_millis(500));
    let head_pid = population.spawn_head(WHAT);
    let owned = population.pids();
    assert_eq!(owned.len(), RETAINED_CHILDREN + 2);
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    assert_eq!(
        cgroup.members(WHAT),
        owned,
        "{WHAT}: the cgroup holds exactly the 257 owned pids"
    );
    let wave_elapsed = wave_start.elapsed();
    // Nothing drained yet: the whole burst is genuinely pending.
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: no arming before the first drain"
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "{WHAT}: no requests before the first drain"
    );
    assert!(
        engine.pending_discovery_records.is_empty(),
        "{WHAT}: no backlog before the first drain"
    );

    // Release 1 first: burst 1 warms every provider table (cold tables
    // publish nothing) and ledgers the old independent calls.
    let release1_start = Instant::now();
    population.release_and_wait_ledgers();
    let release1_elapsed = release1_start.elapsed();

    // Collect the burst without applying: the construction proof comes
    // from genuine kernel records, never from spawn order.
    let serial_before = engine.refresh_queue.last_serial_for_test();
    let scans_before = engine.deep_scans;
    let (records, malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: burst collect failed: {error:#}"));
    assert_eq!(malformed, 0, "{WHAT}: the burst batch must be clean");
    let owned_execs: BTreeMap<u32, u64> = records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && owned.contains(&record_pid(record)))
        .map(|record| (record_pid(record), record.hook_ts_ns))
        .collect();
    assert_eq!(
        owned_execs.len(),
        owned.len(),
        "{WHAT}: every owned pid produced a genuine EXEC (got {} of {})",
        owned_execs.len(),
        owned.len()
    );
    let ambient_execs = ambient_exec_pids(&records, &owned);
    assert!(
        ambient_execs.is_empty(),
        "{WHAT}: REFUSED: ambient EXECs in the burst batch ({ambient_execs:?}); refuses the cell as a scope leak"
    );
    let head_ts = owned_execs[&head_pid];
    let max_ts = *owned_execs.values().max().unwrap();
    assert_eq!(
        head_ts, max_ts,
        "{WHAT}: REFUSED: the head EXEC is not last by hook clock (scheduling race); rerun"
    );
    println!(
        "t8: {WHAT}: burst collected: {} records, 257 owned EXECs, head last by hook clock",
        records.len()
    );

    // Apply the burst and settle the episode; then release gate 2 so
    // burst 2 ledgers post-admission independent calls.
    let apply_start = Instant::now();
    engine
        .apply_discovery_batch(&mut session, records, malformed)
        .unwrap_or_else(|error| panic!("{WHAT}: burst apply failed: {error:#}"));
    let settle = settle_live_episode(&mut engine, &mut session, &owned, WHAT);
    let apply_elapsed = apply_start.elapsed();
    population.release2_and_wait_ledgers(WHAT);
    let post_start = Instant::now();
    engine
        .drain_discovery(&mut session)
        .expect("post-admission drain");
    let _post_settle = settle_live_episode(&mut engine, &mut session, &owned, WHAT);
    let post_elapsed = post_start.elapsed();

    // Task 1: the construction. A service pass only runs when a head
    // parks at a full map, so passes >= 1 with 257 owned EXECs, zero
    // ambient EXECs and zero refusals proves exactly 256 genuine queued
    // keys behind the parked head.
    assert!(
        engine.pressure_service_passes >= 1,
        "{WHAT}: the episode must run at least one service pass"
    );
    assert!(
        engine.refresh_queue.last_serial_for_test() - serial_before >= owned.len() as u64,
        "{WHAT}: every owned EXEC queued (serial delta {})",
        engine.refresh_queue.last_serial_for_test() - serial_before
    );
    // Task 2: exact tickets on owned pids only, late rearm on 256, head 0.
    assert_eq!(engine.loader_arms, 256, "{WHAT}: exactly 256 arm attempts");
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);
    let late_view = engine
        .views
        .iter()
        .find(|view| view.pid() == population.late_pid)
        .map(ProcessView::id)
        .unwrap();
    assert_eq!(
        engine
            .loader_registry
            .ids_for_view(late_view)
            .iter()
            .map(|id| id.get())
            .collect::<Vec<_>>(),
        vec![256],
        "{WHAT}: the late rearm holds ticket 256"
    );
    if let Some(head_view) = engine.views.iter().find(|view| view.pid() == head_pid) {
        assert!(
            engine
                .loader_registry
                .ids_for_view(head_view.id())
                .is_empty(),
            "{WHAT}: the admitted head holds no loader context"
        );
    }
    // Task 2: nonempty late rescan, physical publication, zero loss.
    assert!(
        engine.deep_scans > scans_before,
        "{WHAT}: the late rescan is nonempty"
    );
    assert_module_joined(&engine, population.late_pid, &late_path, WHAT);
    assert_module_joined(
        &engine,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_slots_target(&engine, &["early.so", "late.so"], WHAT);
    assert_no_episode_loss(&engine, WHAT);
    assert!(
        engine.pressure_episode.is_none(),
        "{WHAT}: the episode settles clean"
    );
    assert!(
        !engine.pressure_rotation_pending,
        "{WHAT}: no rotation outlives the episode"
    );

    // Old/new independent calls: both bursts complete and honest per
    // child, every TARGET joined to its own process's live maps.
    for child in &population.children {
        let text = child.log_text();
        if child.role == "head" {
            assert_eq!(
                parse_targets(&text).len(),
                0,
                "{WHAT}: the head emits no TARGET"
            );
            continue;
        }
        let ledgers = parse_provider_ledgers(&text, WHAT);
        assert_eq!(
            ledgers.len(),
            2,
            "{WHAT}: {} emits both bursts",
            child.pid()
        );
        assert_eq!(
            (ledgers[0].burst, ledgers[1].burst),
            (1, 2),
            "{WHAT}: {} bursts number 1 then 2",
            child.pid()
        );
        for ledger in &ledgers {
            assert_eq!(ledger.pid, child.pid());
            assert!(
                ledger.complete,
                "{WHAT}: {} burst {} ledger complete",
                child.pid(),
                ledger.burst
            );
        }
        assert!(
            ledgers[0]
                .functions
                .iter()
                .all(|(_, attempts, successful)| (*attempts, *successful)
                    == (LIVE_REPEAT as u64, LIVE_REPEAT as u64)),
            "{WHAT}: {} old calls honest",
            child.pid()
        );
        assert!(
            ledgers[1]
                .functions
                .iter()
                .all(|(_, attempts, successful)| (*attempts, *successful)
                    == (LIVE_REPEAT2 as u64, LIVE_REPEAT2 as u64)),
            "{WHAT}: {} new post-admission calls honest",
            child.pid()
        );
        let want = if child.role == "late" {
            maps_triple(child.pid(), "late.so", WHAT)
        } else {
            maps_triple(child.pid(), "early.so", WHAT)
        };
        for target in parse_targets(&text) {
            assert_eq!(
                (target.major, target.minor, target.ino),
                want,
                "{WHAT}: TARGET joins the owner's provider"
            );
        }
    }

    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    let fds_end = fd_count();
    println!(
        "t8: live256: PASS: 256 keys + head admitted, tickets 256 owned-only, zero loss; wave={wave_elapsed:?} release1={release1_elapsed:?} apply+settle={apply_elapsed:?} post={post_elapsed:?} ticks={} inter_drain_max={:?} pending_hw={} requested_hw={} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle.ticks,
        settle.inter_drain_max,
        settle.pending_high_water,
        settle.requested_high_water,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}

/// Cgroup-scope sensitivity probe: out-of-scope EXECs never enter the
/// batch while an in-scope non-owned EXEC is still flagged. One owned
/// sleeper, one in-cgroup ambient sleeper (excluded from the owned
/// set) and one out-of-cgroup sleeper (spawned after the move-out)
/// exec under a cgroup-scoped capture; the batch must hold exactly the
/// two in-scope EXECs, and the ambient gate must flag exactly the
/// ambient one. Fast sleeper stimulus (no LEDGERs, no pressure
/// episode); pins the scope-leak detector's sensitivity for the
/// cgroup-scoped episode cells — the fixed gate is not blind, just
/// deaf to unrelated hosts.
#[test]
#[ignore = "privileged: live BPF cgroup-scope sensitivity probe; run as root with --ignored --test-threads=1 under the privileged lane"]
fn cgroup_scope_probe_flags_in_scope_ambient_only() {
    const WHAT: &str = "scope-probe";
    assert_privileged_lane(WHAT);
    let sleep_bin = ["/usr/bin/sleep", "/bin/sleep"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{WHAT}: no sleep binary to spawn"));

    // One hint keeps discovery shaped like production (the quota
    // cell's shape); nothing maps it, so nothing arms. The batch is
    // collected but never applied: EXEC delivery is the whole probe.
    let fixtures = FixtureBuild::compile_all("scope-probe");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("scopeprobe", WHAT);
    let scope = crate::scope::capture_cgroup(&cgroup.path)
        .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
    let mut engine = Engine::discover(&cgroup_args(hints, cgroup.path.clone()), &scope, None)
        .expect("live cgroup discovery");
    let mut session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: start_session failed: {error:#}"));

    // Owned + ambient born inside; unrelated born outside after move-out.
    let spawn_sleeper = |what: &str| {
        Command::new(&sleep_bin)
            .arg("30")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap_or_else(|error| panic!("{WHAT}: spawn {what} sleeper: {error}"))
    };
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    let mut owned_child = spawn_sleeper("owned");
    let owned_pid = owned_child.id();
    let mut ambient_child = spawn_sleeper("in-scope ambient");
    let ambient_pid = ambient_child.id();
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    let owned: BTreeSet<u32> = [owned_pid].into_iter().collect();
    assert_eq!(
        cgroup.members(WHAT),
        [owned_pid, ambient_pid]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        "{WHAT}: the cgroup holds exactly the two sleepers"
    );
    let mut unrelated_child = spawn_sleeper("unrelated");
    let unrelated_pid = unrelated_child.id();

    // All three EXECs land in the ring before the collect; every
    // sleeper is still asleep then, so no pid can be reused.
    std::thread::sleep(Duration::from_secs(2));
    for (label, child) in [
        ("owned", &mut owned_child),
        ("ambient", &mut ambient_child),
        ("unrelated", &mut unrelated_child),
    ] {
        assert!(
            child
                .try_wait()
                .expect("try_wait on probe sleeper")
                .is_none(),
            "{WHAT}: the {label} sleeper is still asleep at collect"
        );
    }
    let (records, malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: probe collect failed: {error:#}"));
    assert_eq!(malformed, 0, "{WHAT}: the probe batch must be clean");
    let exec_pids: BTreeSet<u32> = records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC)
        .map(record_pid)
        .collect();
    assert!(
        exec_pids.contains(&owned_pid),
        "{WHAT}: the owned EXEC is collected"
    );
    assert!(
        exec_pids.contains(&ambient_pid),
        "{WHAT}: the in-scope ambient EXEC is collected (the gate is not blind)"
    );
    assert!(
        !records
            .iter()
            .any(|record| record_pid(record) == unrelated_pid),
        "{WHAT}: the unrelated EXEC never enters the batch"
    );
    assert_eq!(
        ambient_exec_pids(&records, &owned),
        vec![ambient_pid],
        "{WHAT}: the gate flags exactly the in-scope ambient"
    );

    for child in [&mut owned_child, &mut ambient_child, &mut unrelated_child] {
        child.kill().ok();
        child.wait().ok();
    }
    drop(session);
    drop(engine);
    drop(fixtures);
    cgroup.remove(WHAT);
    println!("scope-probe: PASS: in-scope ambient flagged, unrelated filtered");
}

/// The all-blocked fail-control (deterministic, unprivileged): the
/// twin's exact map shape — 256 consumed requests through the same
/// `request_refresh_consumed` seam — minus the live contexts. With
/// blocking broken (no view holds a loader context anywhere), the held
/// head's episode must SELECT an eligible entry instead of ruling the
/// snapshot out: the lowest-pid entry is selected, nothing is ruled out
/// without an attempt, and no deferral is recorded. This proves the
/// twin's deferral pins per-entry blockedness: make every entry eligible
/// and the verdict flips from defer-once to select. The mirror half
/// (all entries ineligible, no selection, deferred once) stays pinned by
/// the deterministic unit twin and the live twin on genuine records.
/// No capture runs here: selection reads only the request map, the view
/// list and the loader registry, so an empty engine plus the seam-fed
/// map is the whole precondition. The head record is synthesized (this
/// is not the live path) and carries only the fields the episode and
/// protection readers consult.
#[test]
fn pressure_all_blocked_fail_control_selects_eligible() {
    const WHAT: &str = "t8-fail-control";
    let mut engine = Engine::empty();
    assert!(
        engine.views.is_empty(),
        "{WHAT}: the fail-control starts viewless"
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: the fail-control mints nothing"
    );
    for offset in 0..MAX_PENDING_REFRESH {
        let pid = FAKE_PID_FLOOR + offset as u32;
        assert!(
            engine.request_refresh_consumed(pid, Some(1_000 + offset as u64)),
            "{WHAT}: request {offset} consumes"
        );
    }
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "{WHAT}: the map is full"
    );
    assert!(
        engine
            .refresh_queue
            .values()
            .all(|request| request.owner.is_none()),
        "{WHAT}: every entry is ownerless (blocking broken)"
    );
    let head_pid = 6_000_000u32;
    let head = QueuedDiscoveryRecord {
        record: DiscoveryRecord {
            hook_ts_ns: u64::MAX,
            pid_tgid: (u64::from(head_pid) << 32) | u64::from(head_pid),
            table_ptr: 0,
            interface_flags: 0,
            pointers: [0; DISCOVERY_POINTERS],
            kind: DISCOVERY_KIND_EXEC,
            case_id: 0,
            interface_index: 0,
            name_class: 0,
            status_flags: 0,
            usable_n: 0,
            pointers_attempted: 0,
            completed_prefix: 0,
            version_major: 0,
            version_minor: 0,
            selection_version_class: 0,
            reserved_zero: [0; 1],
            symbol_id: 0,
            announced_count: 0,
            reserved_tail_zero: [0; 4],
            send_signal_rc: 0,
            return_rv: 0,
            request_flags: 0,
            binding_id: 0,
        },
        terminal_owner: None,
        terminal_exports: Vec::new(),
    };
    engine.pressure_episode_begin(&head);
    let episode = engine
        .pressure_episode
        .as_ref()
        .expect("{WHAT}: the held head opens an episode");
    assert_eq!(
        episode.snapshot.len(),
        MAX_PENDING_REFRESH,
        "{WHAT}: the episode snapshots the full map"
    );
    let protection = engine.pressure_protection_for(std::slice::from_ref(&head), &[]);
    assert!(
        !protection.block_all,
        "{WHAT}: a plain EXEC head narrows its protection"
    );
    let selection = engine
        .pressure_select_next(&protection)
        .expect("{WHAT}: an eligible entry is selected (blocking broken)");
    assert_eq!(
        selection.pid, FAKE_PID_FLOOR,
        "{WHAT}: selection takes the lowest eligible pid"
    );
    assert!(
        engine
            .pressure_episode
            .as_ref()
            .is_some_and(|episode| episode.ruled_out.is_empty()),
        "{WHAT}: nothing is ruled out without an attempt"
    );
    assert_eq!(
        engine.discovery_truncated, 0,
        "{WHAT}: no deferral without all-blocked"
    );
    assert_eq!(
        engine.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: no dropped newcomer without all-blocked"
    );
}

/// The separately declared all-blocked/N+1 twin: a TRUE live
/// all-blocked episode in two phases, mirroring the deterministic unit
/// twin `pressure_all_blocked_fifo_refuses_once_then_advances` on genuine
/// records. Phase 1 arms 256 retained obligations via burst 1 plus a full
/// settle (exactly 256 arms, tickets 1..=256, zero loss; the map fills
/// to exactly 256 owned keys with no 257th owned arrival). Phase 2 refills
/// the request map through the same `request_refresh_consumed` seam the
/// unit twin uses — the obligations are genuinely live (real pids, real
/// views, real loader contexts from a real settled capture) — then parks
/// a genuine fresh-EXEC head against the full blocked map. Every queued
/// request is ineligible (its owner holds a live loader context), so the
/// head is deferred exactly once with no loss (zero truncation, zero
/// dropped age, one unfinished row), zero safe scans and zero selection
/// attempts. No capacity reset at the deferral: all 256 contexts survive
/// identical, views stay live, no retirements queued. The suffix then
/// advances through ordinary service (FIFO progress): a bounded run of
/// forced full ticks scans the serviced prefix, so scan work grows and
/// the live floor drops below the checkpoint. Map convergence is
/// deliberately not pinned: at live-256 the post-retirement rescan
/// systematically defers behind the tick quantum (the initial scan phase
/// consumes it scan-until-expiry over the 256 refreshed views, and
/// retirement detaches add wall-time, so every refilled request is
/// retained while its contexts retire). Rearm is ordinary service, not
/// a stall: once the rotation nears completion, later ticks may rearm
/// retired owned views through recycled loader slots (slots recycle
/// under pressure with fresh incarnations, per
/// `loader_registry_reuses_freed_slots_and_retires_contexts` and
/// `loader_257th_arm_succeeds_after_one_retirement`; phase 1 spent the
/// fresh IDs, never the slots; hosted traces rearm after near-empty
/// ticks and idle after fully drained ones). Whether rearm lands
/// inside the fixed
/// window depends on the host-speed-dependent per-tick prefix, so each
/// suffix tick carries a typed verdict — retire, steady, or
/// ledger-proven rearm (no owned churn, generation-stable owned views,
/// no failed attempts, no foreign or occupied prepares, exact
/// conservation, head unarmed with accounted request state) —
/// instead of a monotonic minted shape. Only progress, the
/// sticky unfinished row and the head's eventual admission are pinned:
/// the deferral leaves PARTIAL evidence, never loss. Deferral defers
/// SERVICE, not identity tracking: views cap at 1024, so the deferred
/// head may legitimately hold a tracking view once service idles
/// post-rotation — and its first request may legitimately admit
/// pre-kill once the refresh map drains below capacity (Shape C
/// ruling: the pass cursor retries the member into freed space).
/// Arming, tickets and loader slots stay untouched, and a head
/// without a queued request is P3-ineligible since the probe gates
/// on one. The admission latch replays every head queue event in
/// ledger order across suffix, gap drain and kill leg alike, so no
/// service window goes unobserved; a kill-one leg still sacrifices
/// an owned child after the ledgers to force the admission the fast
/// path may already have produced. Own episode, own capture, fresh
/// ticket budget.
///
/// Cgroup-scoped by determinism, not by product need (the 257 cell's
/// pattern): under System scope ambient EXECs share the burst batches,
/// so batch purity is host-churn luck. The engine paths are
/// scope-independent, so the twin pins the identical episode with the
/// ambient lottery removed; the REFUSED gates below stay as scope-leak
/// detectors.
///
/// The pre-twin shape (257 genuine EXECs in one batch, head last) is NOT
/// all-blocked: it converges to admitted-head under any working fix, so
/// its refusal asserts encoded the lane-A stall. That shape is preserved
/// as the `pressure_live256_unparked_head_control_admits` control, which
/// proves the deferral pins the all-blocked precondition: without the full
/// blocked map the same head is admitted with zero loss.
#[test]
#[ignore = "privileged: live BPF all-blocked negative twin; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live256_all_blocked_twin_refuses_once() {
    const WHAT: &str = "t8-twin";
    assert_privileged_lane(WHAT);
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    let fixtures = FixtureBuild::compile_all("twin");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("twin", WHAT);
    let started = Instant::now();
    let scope = crate::scope::capture_cgroup(&cgroup.path)
        .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
    let mut engine = Engine::discover(&cgroup_args(hints, cgroup.path.clone()), &scope, None)
        .expect("live cgroup discovery");
    let mut session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: start_session failed: {error:#}"));
    println!("t8: {WHAT}: capture live after {:?}", started.elapsed());
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: capture startup arms nothing"
    );

    // Phase 1: 256 retained provider children, no head yet. Release 1
    // warms every provider table (cold tables publish nothing) and ledgers
    // the old independent calls.
    //
    // Born inside the scope: the test moves itself in, spawns the wave
    // there, then moves itself back out. No tick runs on this path, so
    // enumeration only ever sees the wave.
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    // Armed before any fallible step: a panic below still vacates the
    // cgroup, so the directory removes instead of littering root-owned.
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    assert!(
        cgroup.members(WHAT).contains(&this),
        "{WHAT}: the test must spawn from inside the cgroup"
    );
    let mut population =
        Population::spawn_on(fixtures, 256, LIVE_REPEAT, false, false, Some(LIVE_REPEAT2));
    assert_eq!(population.children.len(), 256);
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: no arming before the first drain"
    );
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    population.release_and_wait_ledgers();
    let owned: BTreeSet<u32> = population.pids();
    assert_eq!(owned.len(), 256);
    assert_eq!(
        cgroup.members(WHAT),
        owned,
        "{WHAT}: the cgroup holds exactly the 256 owned providers"
    );

    // Burst 1 must be pure-owned: any ambient EXEC would park against the
    // filling map and spend work the armed checkpoint forbids. The cgroup
    // scope gates ambient EXECs at event time, so the gate below is a
    // scope-leak detector, not a noise lottery.
    let serial_before = engine.refresh_queue.last_serial_for_test();
    let (records, malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: burst 1 collect failed: {error:#}"));
    assert_eq!(malformed, 0, "{WHAT}: the burst 1 batch must be clean");
    let owned_execs: BTreeMap<u32, u64> = records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && owned.contains(&record_pid(record)))
        .map(|record| (record_pid(record), record.hook_ts_ns))
        .collect();
    assert_eq!(
        owned_execs.len(),
        owned.len(),
        "{WHAT}: every owned pid produced a genuine EXEC"
    );
    let ambient_execs = ambient_exec_pids(&records, &owned);
    assert!(
        ambient_execs.is_empty(),
        "{WHAT}: REFUSED: ambient EXECs in the burst 1 batch ({ambient_execs:?}); refuses the cell as a scope leak"
    );
    println!(
        "t8: {WHAT}: burst 1 collected: {} records, 256 owned EXECs",
        records.len()
    );

    engine
        .apply_discovery_batch(&mut session, records, malformed)
        .unwrap_or_else(|error| panic!("{WHAT}: burst 1 apply failed: {error:#}"));
    let settle1 = settle_live_episode(&mut engine, &mut session, &owned, WHAT);

    // The armed checkpoint: 256 live obligations, exactly 256 arms, zero
    // loss. Passes and attempts are observations only here: the cgroup
    // scope admits no ambient EXEC to park, so they reflect owned-only
    // service (the positive tolerates the same); only the deferral's own
    // deltas pin zero transactions/attempts.
    assert_eq!(engine.loader_arms, 256, "{WHAT}: exactly 256 arm attempts");
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);
    assert_no_episode_loss(&engine, WHAT);
    println!(
        "t8: {WHAT}: armed checkpoint: passes={} attempts={} arms={} scans={}",
        engine.pressure_service_passes,
        engine.pressure_attempts,
        engine.loader_arms,
        engine.deep_scans
    );
    assert!(
        engine.exec_rearm_views.is_empty(),
        "{WHAT}: no rearm markers before the deferral"
    );
    assert!(
        engine.retirement_intents.is_empty(),
        "{WHAT}: arming queues no retirements"
    );
    let armed_views = engine
        .views
        .iter()
        .filter(|view| owned.contains(&view.pid()))
        .count();
    assert_eq!(armed_views, 256, "{WHAT}: 256 live armed views");
    for view in &engine.views {
        if owned.contains(&view.pid()) {
            assert!(
                view.still_the_same(),
                "{WHAT}: armed pid {} stays live",
                view.pid()
            );
        }
    }
    let contexts_before: BTreeMap<u32, Vec<u16>> = engine
        .views
        .iter()
        .filter(|view| owned.contains(&view.pid()))
        .map(|view| {
            (
                view.pid(),
                engine
                    .loader_registry
                    .ids_for_view(view.id())
                    .iter()
                    .map(|id| id.get())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(contexts_before.len(), 256, "{WHAT}: 256 armed obligations");
    assert!(
        contexts_before.values().all(|ids| ids.len() == 1),
        "{WHAT}: one live obligation per armed pid"
    );
    twin_census(&engine, &owned, "armed", WHAT);

    // One extra drain+service tick for lagging requests: the refill needs
    // an empty map, and a request dispatched in the settle's last drain
    // may still need one service. The cgroup scope admits no ambient, so
    // anything more than one tick of lag — residue or fresh loss — refuses
    // the cell as a scope leak. No extended drain loop: under System scope
    // extra drains only extend storm exposure, and the single tick keeps
    // the twin and the control identical here.
    engine
        .drain_discovery_shallow(&mut session, false)
        .unwrap_or_else(|error| panic!("{WHAT}: lag drain failed: {error:#}"));
    engine
        .service_backlog_quantum(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: lag service failed: {error:#}"));
    assert_eq!(
        engine.discovery_truncated, 0,
        "{WHAT}: REFUSED: fresh loss in the seam window (truncated={}); refuses the cell as a scope leak",
        engine.discovery_truncated
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "{WHAT}: REFUSED: residue in the map ({} keys: {:?}); refuses the cell as a scope leak",
        engine.refresh_queue.len(),
        engine.refresh_queue.keys().take(8).collect::<Vec<_>>()
    );
    twin_census(&engine, &owned, "lagged", WHAT);

    // Phase 2: refill the request map through the same consumed-request
    // seam the unit twin uses. The obligations are genuinely live: real
    // pids, real views, real loader contexts from the settled capture.
    for pid in &owned {
        assert!(
            engine.request_refresh_consumed(*pid, crate::attach::monotonic_ns()),
            "{WHAT}: request for armed pid {pid} consumes"
        );
    }
    assert_eq!(
        engine.refresh_queue.len(),
        256,
        "{WHAT}: the map is full of live obligations"
    );

    // The fresh head parks against the full blocked map. Its batch must
    // hold no other request-creating arrival: at a full blocked map any
    // unknown-pid consumed record would corrupt the exactly-once deferral.
    // Born inside the scope, like the wave: move in, spawn, move out.
    cgroup.move_in(this, WHAT);
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    let head_pid = population.spawn_head(WHAT);
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    let owned2 = population.pids();
    assert_eq!(owned2.len(), 257);
    assert_eq!(
        cgroup.members(WHAT),
        owned2,
        "{WHAT}: the cgroup holds exactly the 257 owned pids"
    );
    let (head_records, head_malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: head collect failed: {error:#}"));
    assert_eq!(head_malformed, 0, "{WHAT}: the head batch must be clean");
    let head_execs: Vec<u64> = head_records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && record_pid(record) == head_pid)
        .map(|record| record.hook_ts_ns)
        .collect();
    assert_eq!(
        head_execs.len(),
        1,
        "{WHAT}: the head produced exactly one genuine EXEC"
    );
    let head_ambient = ambient_exec_pids(&head_records, &owned2);
    assert!(
        head_ambient.is_empty(),
        "{WHAT}: REFUSED: ambient EXECs in the head batch ({head_ambient:?}); refuses the cell as a scope leak"
    );
    let foreign: BTreeSet<u32> = head_records
        .iter()
        .map(record_pid)
        .filter(|pid| !owned2.contains(pid))
        .collect();
    assert!(
        foreign.is_empty(),
        "{WHAT}: REFUSED: foreign records in the head batch ({foreign:?}); refuses the cell as a scope leak"
    );
    println!(
        "t8: {WHAT}: head batch collected: {} records, head EXEC present",
        head_records.len()
    );

    // Dispatch the head batch DIRECTLY through the production dispatch,
    // exactly as the unit twin does: the apply wrapper's trailing
    // inventory tick would begin FIFO service (retire churn) before the
    // deferral is observed. No nested ring pull can run here: with
    // every candidate blocked, no service pass runs to invoke the
    // collector, so the batch in hand is the whole input.
    let passes_before_dispatch = engine.pressure_service_passes;
    let attempts_before_dispatch = engine.pressure_attempts;
    let scans_before_dispatch = engine.deep_scans;
    let mut queued: Vec<QueuedDiscoveryRecord> = head_records
        .into_iter()
        .map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        })
        .collect();
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut queued,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: head dispatch failed: {error:#}"));
    assert!(queued.is_empty(), "{WHAT}: the head batch fully dispatches");
    twin_census(&engine, &owned2, "dispatched", WHAT);

    // The twin predicates, mirroring the unit twin on genuine records.
    //
    // Controller ruling (r5, on r3 PARTIAL 62dd42525): the superseded
    // refuse-on-full pins (truncated 1, dropped 1, explicit loss) are
    // re-cut to the approved design section 5.2 defer-not-drop contract
    // (owner 3a2): the all-blocked head defers — no truncation, no
    // dropped age, one unfinished row — and later service ticks admit
    // it. The negative control below pins that the deferral is neither
    // silent admission nor silent loss.
    assert_eq!(
        engine.discovery_truncated, 0,
        "{WHAT}: the all-blocked head defers without truncation"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished")
            .count(),
        1,
        "{WHAT}: the all-blocked head defers into one unfinished row"
    );
    assert!(
        !head_service_state(&engine, head_pid, 0).requested,
        "{WHAT}: a deferred head leaves no request behind"
    );
    assert_eq!(
        engine.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: a deferred head drops no age; it samples at admission"
    );
    assert!(
        engine
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery refresh"
                && skip.reason.contains("exceeded the bounded pending queue")),
        "{WHAT}: the deferral publishes one unfinished row: {:?}",
        engine.counters.object_skips
    );
    // Negative control: deferral is neither silent admission nor silent
    // loss. At dispatch (no service has run yet) the head holds no view
    // and no loader ticket changed hands — the work is pending, visible
    // only in the one unfinished row above. (Service ticks later may
    // legitimately admit a tracking view for the head; what stays
    // deferred is its service: no request, no arming, no ticket.)
    assert!(
        head_viewless(&engine, head_pid),
        "{WHAT}: the deferred head holds no view before service"
    );
    assert_eq!(
        engine.loader_arms, 256,
        "{WHAT}: the deferred head arms nothing before service"
    );
    assert_eq!(
        engine.deep_scans, scans_before_dispatch,
        "{WHAT}: the all-blocked deferral runs zero safe scans"
    );
    assert_eq!(
        engine.pressure_attempts, attempts_before_dispatch,
        "{WHAT}: no selection was ever attempted"
    );
    assert_eq!(
        engine.pressure_service_passes, passes_before_dispatch,
        "{WHAT}: the deferral runs no service transaction"
    );
    // No capacity reset: every obligation survives identical.
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: all 256 contexts survive"
    );
    let contexts_after: BTreeMap<u32, Vec<u16>> = engine
        .views
        .iter()
        .filter(|view| owned.contains(&view.pid()))
        .map(|view| {
            (
                view.pid(),
                engine
                    .loader_registry
                    .ids_for_view(view.id())
                    .iter()
                    .map(|id| id.get())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        contexts_after, contexts_before,
        "{WHAT}: all 256 live contexts survive the deferral identical"
    );
    assert_no_ambient_arms(&engine, &owned2, WHAT);
    for view in &engine.views {
        if owned.contains(&view.pid()) {
            assert!(
                view.still_the_same(),
                "{WHAT}: retained pid {} stays live",
                view.pid()
            );
        }
    }
    assert!(
        engine.retirement_intents.is_empty(),
        "{WHAT}: the blocked pass queues no retirements"
    );

    // FIFO progress through ordinary service, driven deterministically:
    // a bounded run of forced full ticks. The force flag only runs the
    // production drain+tick when the ring is idle; the tick itself is
    // ordinary service (enumerate, scan, retire, rescan, rearm), the same
    // tick ambient bursts would trigger, minus storm-timing flakiness.
    //
    // Only progress, the sticky unfinished row and the head's eventual
    // admission are pinned here. The map is deliberately NOT pinned
    // empty: at live-256 the post-retirement
    // rescan systematically defers (the initial scan phase consumes the
    // tick quantum scan-until-expiry over the 256 refreshed views, and
    // retirement detaches add wall-time, so refilled requests are
    // retained while their contexts retire). Once the 256-request
    // rotation nears completion, later ticks may rearm retired owned
    // views through recycled loader slots (slots recycle under
    // pressure with fresh incarnations, per
    // `loader_registry_reuses_freed_slots_and_retires_contexts`; never
    // fresh IDs past 256; hosted traces rearm after near-empty ticks
    // and idle after fully drained ones). Whether rearm lands inside
    // the fixed 8-tick
    // window depends on the host-speed-dependent per-tick prefix, so
    // minted growth is ordinary service here, never a stall: each tick
    // carries a typed verdict (retire, steady, or ledger-proven rearm)
    // instead of a monotonic minted shape. The deterministic unit twin
    // drains
    // because its harness never expires the quantum; requiring
    // convergence here pinned an unachievable state (0 of 256 refilled
    // requests completed in 137s of ambient settling while 170
    // contexts retired). Progress is the serviced prefix advancing:
    // each running tick scans its next quantum-bound prefix, so scan
    // work grows and the live floor drops below the checkpoint.
    let minted_before_suffix = minted_ids(&engine).len();
    assert_eq!(
        minted_before_suffix, 256,
        "{WHAT}: the suffix starts with all 256 obligations live"
    );
    assert_eq!(
        engine.loader_arms, 256,
        "{WHAT}: the suffix starts with no arming past the checkpoint"
    );
    let probation_before_suffix = engine.probationary_completions;
    let scans_before_suffix = engine.deep_scans;
    // At-capacity identity: the exact resident view set enters the
    // suffix here. A lost view is not a retirement: the per-tick
    // census fails on any membership change, so drops can never hide
    // as minted shrinkage. Identity carries each view's allocation
    // generation from the view log (numeric IDs recycle), so a
    // same-id replacement fails even with the pid unchanged.
    let views_before_suffix = suffix_tick_snapshot(&engine, Some(head_pid));
    assert_eq!(
        views_before_suffix.views.len(),
        256,
        "{WHAT}: the suffix starts with all 256 owned views resident"
    );
    assert!(
        views_before_suffix
            .views
            .iter()
            .all(|(_, _, generation)| *generation > 0),
        "{WHAT}: every suffix view was allocated through the view log"
    );
    assert!(
        views_before_suffix
            .views
            .iter()
            .all(|(_, pid, _)| owned.contains(pid)),
        "{WHAT}: every suffix view is an owned provider"
    );
    // Lossy arming failures file "live loader arming" skips; the
    // suffix must file none (deferred and unarmable outcomes file
    // nothing and stay allowed).
    let arming_skips_before_suffix = engine
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live loader arming")
        .count();
    let mut minted_floor = minted_before_suffix;
    let mut tick_start = views_before_suffix.clone();
    // Admission latch: every head queue event replays in ledger
    // order through the shared post function (same one the scripted
    // tests drive). Service is proven only by a `Completed` record
    // for an exact lineage serial, never by absence, and never by an
    // escalation shed.
    let mut latch = HeadLatch::Unadmitted;
    for tick in 0..8u32 {
        engine
            .drain_discovery_shallow(&mut session, true)
            .unwrap_or_else(|error| panic!("{WHAT}: suffix drain {tick} failed: {error:#}"));
        engine
            .service_backlog_quantum(&mut session)
            .unwrap_or_else(|error| panic!("{WHAT}: suffix service {tick} failed: {error:#}"));
        // Per-tick census from typed engine state plus the tick's
        // ledger slices: every minted delta must balance against
        // successful prepares/removes, every prepare must target an
        // owned retired slot, and the owned view set must be
        // identical. The head may hold a tracking view (ruling), so
        // identity excludes it; the latch below governs its
        // admission (intake occupancy) and service (completion).
        let out = suffix_quantum_post(&engine, &owned, head_pid, &tick_start, &latch);
        latch = out.latch;
        let census = out.census;
        let verdict = out.verdict.unwrap_or_else(|reason| {
            // Failure-path-only blame: which resident views left or
            // joined, and the tick's view-log slice (bounded).
            let end_views = suffix_tick_snapshot(&engine, Some(head_pid)).views;
            let missing: Vec<_> =
                tick_start.views.difference(&end_views).take(8).collect();
            let extra: Vec<_> =
                end_views.difference(&tick_start.views).take(8).collect();
            let vlog = engine.view_log();
            let vslice = vlog.get(tick_start.viewlog_len..).unwrap_or(&[]);
            let vtail: Vec<_> = vslice.iter().rev().take(8).collect();
            panic!(
                "{WHAT}: suffix tick {tick}: {reason} \
                 (minted {}->{} prepares={} removes={} implicit={} failed={} foreign={} occupied={} \
                 resident_events={} stable={} balanced={} max_per_view={} head_arms={} \
                 map={}->{} rows={} admitted={} \
                 missing={missing:?} extra={extra:?} vlog_tail={vtail:?})",
                census.minted_before,
                census.minted_after,
                census.prepares_ok,
                census.removes_ok,
                census.implicit_retires,
                census.failed_attempts,
                census.foreign_prepares,
                census.occupied_prepares,
                census.resident_view_events,
                census.views_stable,
                census.views_balanced,
                census.max_contexts_per_view,
                census.head_arm_attempts,
                census.map_start,
                census.map_end,
                census.unfinished_rows,
                census.head_admitted,
            )
        });
        if let Some(violation) = out.latch_violation {
            panic!("{WHAT}: suffix tick {tick}: {}", violation.reason());
        }
        minted_floor = minted_floor.min(census.minted_after);
        tick_start = suffix_tick_snapshot(&engine, Some(head_pid));
        println!(
            "t8: {WHAT}: suffix tick {tick}: map={} views={} minted={} arms={} verdict={verdict:?} prepares={} removes={} implicit={} resident_events={} failed={} head_arms={} admit={} scans={} truncated={} dropped={} head_pid={head_pid}",
            engine.refresh_queue.len(),
            engine.views.len(),
            census.minted_after,
            engine.loader_arms,
            census.prepares_ok,
            census.removes_ok,
            census.implicit_retires,
            census.resident_view_events,
            census.failed_attempts,
            census.head_arm_attempts,
            match latch {
                HeadLatch::Unadmitted => "-",
                HeadLatch::Admitted { .. } => "Q",
                HeadLatch::Serviced => "S",
            },
            engine.deep_scans,
            engine.discovery_truncated,
            engine.newcomer_ages.dropped_unknown
        );
    }
    assert!(
        minted_floor < minted_before_suffix,
        "{WHAT}: the suffix reached a live floor below the checkpoint (FIFO progress)"
    );
    assert!(
        engine.deep_scans > scans_before_suffix,
        "{WHAT}: the suffix performed scan work"
    );
    // The deferral is sticky: later service never erases the unfinished
    // row, and no loss count ever appears — the cgroup scope admits no
    // ambient newcomer to defer past the head's one, so the exact pins
    // stand: truncated and dropped stay 0 while the one unfinished row
    // persists. The exact-once pin stands above, taken before the suffix
    // ran.
    assert_eq!(
        engine.discovery_truncated, 0,
        "{WHAT}: later service files no truncation"
    );
    assert_eq!(
        engine.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: later service drops no age"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished")
            .count(),
        1,
        "{WHAT}: the one unfinished row persists across service"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live loader arming")
            .count(),
        arming_skips_before_suffix,
        "{WHAT}: the suffix files no loader arming loss"
    );
    // A dropped pass would degrade the service the latch judges
    // while leaving no queue record, so any dropped-pass row fails
    // the cell (no aggregate and no published gap).
    assert!(
        dropped_pass_total(&engine) == 0 && engine.dropped_pass_gap.is_none(),
        "{WHAT}: the suffix files no dropped pass"
    );
    // At-capacity wait (negative control, part 2): all 256 owned
    // views stay resident (every owned child lives). Resident views
    // are not refresh-queue slots: ordinary service may complete
    // requests mid-suffix (Shape C), in which case the head's §5.2
    // retry legitimately admits below capacity and the latch above
    // carries it — the per-tick latch already judged every such
    // admission, so this boundary only pins the surviving end-state.
    // The P3 probationary probe gates on a queued request; with none
    // (or an accounted one) it files no completion: no ticket, no
    // loss. No arm-count pin here: suffix arming is owned-only rearm
    // through recycled slots (see
    // `loader_registry_reuses_freed_slots_and_retires_contexts`), pinned
    // per tick by the ledger verdicts above (every rearmed context
    // proven by a successful prepare onto a retired owned slot), so the
    // cumulative count legitimately grows past 256.
    assert_eq!(
        suffix_tick_snapshot(&engine, Some(head_pid)).views,
        views_before_suffix.views,
        "{WHAT}: the exact 256 resident views survive the suffix"
    );
    // The deferred head may hold a tracking view (ruling: tracking
    // is legitimate observer behaviour), but no ticketed or armed
    // service: unarmed, ticketless, with no loader delta and no arm
    // attempt; every head view stays arming-gated. A head request
    // admitted pre-kill is governed by the latch (intake occupancy
    // plus serviced-completion lineage), already judged every tick
    // above.
    println!("t8: {WHAT}: head latch at suffix end: {latch:?}");
    let head_service = head_service_state(&engine, head_pid, 0);
    assert_eq!(
        head_service.contexts, 0,
        "{WHAT}: the deferred head holds no loader context at capacity"
    );
    assert_eq!(
        head_service.arm_attempts, 0,
        "{WHAT}: no arm attempt targeted the deferred head at capacity"
    );
    assert!(
        head_service.all_gated,
        "{WHAT}: every head view stays arming-gated at capacity"
    );
    assert_eq!(
        engine.probationary_completions, probation_before_suffix,
        "{WHAT}: no probationary completion without a queued request"
    );
    assert_no_ambient_arms(&engine, &owned2, WHAT);
    for view in &engine.views {
        if owned2.contains(&view.pid()) {
            assert!(
                view.still_the_same(),
                "{WHAT}: serviced pid {} stays live",
                view.pid()
            );
        }
    }

    // Burst 2 ledgers post-admission independent calls; both bursts stay
    // complete and honest per child. No convergence settle follows: the
    // refilled map is not pinned empty (see the suffix above), so the
    // post drain only pulls ring leftovers before the ledger join.
    // The drain is production service, so it is one censused quantum:
    // the latch observes admission, completion and removal across it
    // exactly like a suffix tick. No uncensored window remains
    // between the last suffix tick and kill start.
    population.release2_and_wait_ledgers(WHAT);
    let gap_floor = engine.refresh_queue.refresh_ledger().len();
    engine
        .drain_discovery(&mut session)
        .expect("post-admission drain");
    let gap_out = gap_quantum_post(&engine, head_pid, gap_floor, &latch);
    latch = gap_out.latch;
    if let Some(violation) = gap_out.violation {
        match violation {
            ServiceQuantumViolation::Latch(v) => {
                panic!("{WHAT}: post-suffix drain: {}", v.reason())
            }
            ServiceQuantumViolation::Rows(reason) => {
                panic!("{WHAT}: post-suffix drain: {reason}")
            }
        }
    }
    println!("t8: {WHAT}: head latch after post-suffix drain: {latch:?}");
    assert!(
        dropped_pass_total(&engine) == 0 && engine.dropped_pass_gap.is_none(),
        "{WHAT}: the post-suffix drain files no dropped pass"
    );
    for child in &population.children {
        if child.role == "head" {
            continue;
        }
        let ledgers = parse_provider_ledgers(&child.log_text(), WHAT);
        assert_eq!(
            ledgers.len(),
            2,
            "{WHAT}: {} emits both bursts",
            child.pid()
        );
        assert!(
            ledgers.iter().all(|ledger| ledger.complete),
            "{WHAT}: {} ledgers complete",
            child.pid()
        );
    }

    // Eventual admission (the defer-not-drop liveness half): free one
    // map slot and the deferred head's request admits through the
    // ordinary newcomer window — proving the deferral was a wait, not
    // a drop. (Tracking views are not service: the head may already
    // hold one; admission here means its first request.) Runs after
    // the ledgers so the sacrificed child emitted both bursts; it is
    // removed from the population so the final teardown neither reaps
    // it twice nor waits on its gate.
    let truncated_before_kill = engine.discovery_truncated;
    let exit_ended_before_kill = engine.exit_ended_truncations;
    assert_ne!(
        population.children[0].role, "head",
        "{WHAT}: the sacrificed child is an owned provider, never the head"
    );
    let sacrificed = population.children[0].pid();
    assert_ne!(sacrificed, head_pid);
    let sacrifice_code = population.children[0].terminate(WHAT);
    assert_eq!(
        sacrifice_code, 0,
        "{WHAT}: sacrificed child {sacrificed} exits clean"
    );
    assert!(
        proc_reaped(sacrificed),
        "{WHAT}: sacrificed child {sacrificed} must reap"
    );
    population.children.remove(0);
    // Two-clock bound: only ticks where a worker batch is genuinely
    // pending on a running worker are exempt from the engine budget;
    // every other tick — including queued retirements or rejected keys
    // without a pending batch — counts against ONE 30-tick budget from
    // the kill, never reset. A refused batch fails at once. The
    // worker-pending wait is bounded in wall time derived from the
    // batch's own link total, not by an arbitrary constant. Each tick
    // still services the retained refilled requests, and the head's
    // newcomer window only survives the tick quantum once that service
    // lightens (service may also rearm retired owned views through
    // recycled slots, which legitimately grows the arm count past 256 —
    // only the head's own deferral is pinned below). The loop exits
    // at first admission sighting normally, or at proven service
    // when pre-admitted (budget end carrying the sticky row); every
    // other exit is a bound failure.
    //
    // A tick that starts behind an in-flight global native retirement
    // does no engine work by design: the pending batch owns the whole
    // candidate boundary until the worker has actually closed its links.
    // Such a tick returns in microseconds while the kernel detach takes
    // hundreds of milliseconds, so it is not an admission opportunity:
    // each counted tick first waits out the actual close, within the
    // same settle deadline the episode settles use.
    let kill_instant = Instant::now();
    let dropped_before_kill = engine.newcomer_ages.dropped_unknown;
    let probation_before_kill = engine.probationary_completions;
    // Admission is head SERVICE (first request), not view appearance:
    // a tracking view for the deferred head is legitimate observer
    // behaviour (ruling). The latch carried through suffix and gap
    // already judged every pre-kill quantum, so this leg starts from
    // its state (no gap: child termination runs no engine service).
    let pre_kill_admitted = !matches!(latch, HeadLatch::Unadmitted);
    if pre_kill_admitted {
        println!("t8: {WHAT}: head request admitted pre-kill; the leg pins post-admission service");
    }
    let mut admitted_tick = None;
    let mut engine_ticks = 0u32;
    let mut worker_pending_ticks = 0u32;
    let mut link_total = 0usize;
    let mut waits = RetirementWaits::default();
    let mut kill_floor = engine.refresh_queue.refresh_ledger().len();
    for tick in 0u32.. {
        // Sampled before the wait: the wait drains the ticket, so a
        // post-wait sample is always false and the freed-slot input
        // below would be dead.
        let ticket_before = engine.pending_global_retirement.is_some();
        let tick_wait =
            wait_for_global_retirement(&mut engine, &mut session, &mut waits, tick, WHAT);
        engine
            .drain_discovery_shallow(&mut session, true)
            .unwrap_or_else(|error| panic!("{WHAT}: admission drain {tick} failed: {error:#}"));
        engine
            .service_backlog_quantum(&mut session)
            .unwrap_or_else(|error| panic!("{WHAT}: admission service {tick} failed: {error:#}"));
        // The provider-free head never arms (gated views attempt
        // nothing): any loader context on it, on any tick, is a
        // ticket spent where none is owed; any attributed arm record
        // is an ungated attempt, whatever its outcome kind.
        let head_service = head_service_state(&engine, head_pid, 0);
        assert_eq!(
            head_service.contexts, 0,
            "{WHAT}: the head holds no loader context at tick {tick}"
        );
        assert_eq!(
            head_service.arm_attempts, 0,
            "{WHAT}: no arm attempt targeted the head at tick {tick}"
        );
        assert!(
            head_service.all_gated,
            "{WHAT}: every head view stays arming-gated at tick {tick}"
        );
        // Admission and service through the shared post function
        // (same one the scripted tests drive): intake occupancy
        // judges admission, serviced-completion lineage judges
        // service.
        let freed_slot =
            slot_freed_this_tick(ticket_before, engine.pending_global_retirement.is_some());
        let kill_out = kill_quantum_post(&engine, head_pid, kill_floor, &latch, freed_slot);
        latch = kill_out.latch;
        if let Some(violation) = kill_out.violation {
            match violation {
                ServiceQuantumViolation::Latch(v) => {
                    panic!("{WHAT}: kill tick {tick}: {}", v.reason())
                }
                ServiceQuantumViolation::Rows(reason) => {
                    panic!("{WHAT}: kill tick {tick}: {reason}")
                }
            }
        }
        kill_floor = engine.refresh_queue.refresh_ledger().len();
        let ticket = engine.pending_global_retirement.as_ref();
        if link_total == 0
            && let Some(total) = ticket.and_then(|ticket| ticket.link_total_for_test())
        {
            link_total = total;
        }
        let phase = freed_slot_wait_phase(FreedSlotWaitState {
            ticket_present: ticket.is_some(),
            batch: ticket.and_then(|ticket| ticket.batch_status_for_test()),
            worker_running: session.cleanup_worker_running_for_test(),
            retirements_queued: !engine.pending_retirements.is_empty(),
            rejected_keys_queued: !engine.pending_rejected_keys.is_empty(),
        });
        let elapsed_ms = u64::try_from(kill_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        println!(
            "t8: {WHAT}: admission tick {tick}: map={} views={} head_req={} freed={} phase={phase:?} engine={engine_ticks} worker_pending={worker_pending_ticks} links={link_total} close_ms={elapsed_ms} minted={} truncated={} close_wait={tick_wait:?} close_waits_total={:?}",
            engine.refresh_queue.len(),
            engine.views.len(),
            engine.refresh_queue.contains_key(&head_pid),
            freed_slot,
            minted_ids(&engine).len(),
            engine.discovery_truncated,
            waits,
        );
        match phase {
            FreedSlotWaitPhase::Refused => {
                // Let the engine poll once more so its barrier files the
                // quarantine row for this refusal, then fail on it.
                engine
                    .service_backlog_quantum(&mut session)
                    .unwrap_or_else(|error| panic!("{WHAT}: refusal service failed: {error:#}"));
                assert!(
                    engine.counters.object_skips.iter().any(|skip| skip.subject
                        == "global native retirement"
                        && skip.reason
                            == "original static ownership remains uncertain; replacement admission is blocked"),
                    "{WHAT}: a refused batch files its quarantine row"
                );
                panic!("{WHAT}: the freed slot's batch refused at tick {tick}");
            }
            FreedSlotWaitPhase::WorkerPending => {
                worker_pending_ticks += 1;
                // Behind the barrier the engine runs no service, so no
                // probationary completion can happen (a tracking view
                // may legitimately exist; arming is pinned every tick
                // above).
                assert_eq!(
                    engine.probationary_completions, probation_before_kill,
                    "{WHAT}: no probationary completion while the worker is pending"
                );
                assert_eq!(
                    engine.newcomer_ages.dropped_unknown, dropped_before_kill,
                    "{WHAT}: no age is dropped while the worker is pending"
                );
                assert!(
                    engine
                        .discovery_truncated
                        .saturating_sub(engine.exit_ended_truncations)
                        <= truncated_before_kill.saturating_sub(exit_ended_before_kill),
                    "{WHAT}: worker-pending truncation growth stays exit-explained"
                );
                let bound_ms = u64::try_from(link_total)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(SINGLE_LINK_CLOSE_MS)
                    .saturating_mul(FREED_SLOT_CLOSE_MARGIN)
                    .max(FREED_SLOT_CLOSE_FLOOR_MS);
                assert!(
                    elapsed_ms < bound_ms,
                    "{WHAT}: the worker close exceeded its derived bound (links={link_total} close_ms={elapsed_ms} bound_ms={bound_ms})"
                );
            }
            FreedSlotWaitPhase::Engine => {
                engine_ticks += 1;
                assert!(
                    engine_ticks <= 30,
                    "{WHAT}: the deferred head's request admits within 30 engine ticks of the freed slot"
                );
            }
        }
        // Exit at first sight normally (admission observed); when
        // pre-admitted, at service completion (request drained) or at
        // budget end carrying the sticky row (controller ruling).
        // Exit at first admission sighting normally; when
        // pre-admitted, at proven service — or at budget end carrying
        // the sticky row (the final pin below re-checks it).
        if kill_should_exit(&latch, pre_kill_admitted) {
            admitted_tick = Some(tick);
            break;
        }
        if kill_budget_exit(pre_kill_admitted, engine_ticks) {
            admitted_tick = Some(tick);
            break;
        }
    }
    if pre_kill_admitted {
        println!(
            "t8: {WHAT}: head request admitted pre-kill; kill leg observed {engine_ticks} engine and {worker_pending_ticks} worker-pending ticks ({link_total} links)"
        );
    } else {
        println!(
            "t8: {WHAT}: head request admitted after {engine_ticks} engine and {worker_pending_ticks} worker-pending ticks ({link_total} links)"
        );
    }
    println!("t8: {WHAT}: final head latch: {latch:?}");
    assert!(
        dropped_pass_total(&engine) == 0 && engine.dropped_pass_gap.is_none(),
        "{WHAT}: the kill leg files no dropped pass"
    );
    // The leg exits only on observed admission (sight, service, or
    // carried pre-admission): an Unadmitted latch here means the
    // exit fired before any admission was ever witnessed.
    assert!(
        !matches!(latch, HeadLatch::Unadmitted),
        "{WHAT}: the kill leg exits only after head admission"
    );
    assert!(
        admitted_tick.is_some(),
        "{WHAT}: the head request admits in the suffix or the kill leg"
    );
    let head_service = head_service_state(&engine, head_pid, 0);
    assert_eq!(
        head_service.contexts, 0,
        "{WHAT}: the admitted head holds no loader context"
    );
    assert_eq!(
        head_service.arm_attempts, 0,
        "{WHAT}: no arm attempt targeted the admitted head"
    );
    assert!(
        head_service.all_gated,
        "{WHAT}: every admitted head view stays arming-gated"
    );
    // No cumulative arm-count pin here: servicing the retained
    // refilled requests may rearm retired owned views through recycled
    // slots (3c), so the cumulative arm count legitimately grows past
    // 256. The head-service pins above (no ticket, no attributed arm
    // record, every view gated) prove the head itself took no
    // ticketed or armed service — its queued request is the
    // accounted admission above; the no-ambient-arms check below
    // proves no one else did.
    assert_eq!(
        engine.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: the kill leg drops no age"
    );
    assert_eq!(
        engine.discovery_truncated - truncated_before_kill,
        engine.exit_ended_truncations - exit_ended_before_kill,
        "{WHAT}: any kill-leg truncation growth is exit-explained"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished")
            .count(),
        1,
        "{WHAT}: the one unfinished row persists across the kill leg"
    );
    assert_eq!(
        engine
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live loader arming")
            .count(),
        arming_skips_before_suffix,
        "{WHAT}: the kill leg files no loader arming loss"
    );
    assert_no_ambient_arms(&engine, &owned2, WHAT);
    let serial_delta = engine
        .refresh_queue
        .last_serial_for_test()
        .saturating_sub(serial_before);
    let passes_end = engine.pressure_service_passes;
    let attempts_end = engine.pressure_attempts;
    let arms_end = engine.loader_arms;
    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    let fds_end = fd_count();
    println!(
        "t8: twin: PASS: 1 deferral, sticky unfinished row, FIFO progress (minted 256->{minted_floor}), 256 contexts survive deferral, head request admitted; serial_delta={serial_delta} arm_ticks={} suffix_ticks=8 passes={passes_end} attempts={attempts_end} arms={arms_end} inter_drain_max={:?} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle1.ticks,
        settle1.inter_drain_max,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}

/// The unparked-head control for the all-blocked twin: the identical
/// phase-1 arming (256 obligations, 256 arms, zero loss, never parked),
/// but the fresh head arrives against an EMPTY map (no refilled
/// requests), so it never parks, is never refused, and is admitted with
/// zero loss while consuming no loader ticket (provider-free views stay
/// unarmed). This control proves the twin's deferral pins the all-blocked
/// precondition: break the full blocked map and the same head is
/// admitted, not refused. Release 2, the post drain and the LEDGER checks
/// match the twin (the control's small map additionally settles, which
/// the twin's full map structurally cannot), so the request-map refill
/// is the only variable.
///
/// Cgroup-scoped by determinism like the twin (the 257 cell's pattern):
/// the engine paths are scope-independent, so the control pins the
/// identical admission with the ambient lottery removed; the REFUSED
/// gates below stay as scope-leak detectors.
#[test]
#[ignore = "privileged: live BPF unparked-head control; run as root with --ignored --test-threads=1 under the privileged lane"]
fn pressure_live256_unparked_head_control_admits() {
    const WHAT: &str = "t8-unparked";
    assert_privileged_lane(WHAT);
    let wall_start = Instant::now();
    let cpu_start = self_cpu_jiffies();
    let fds_start = fd_count();

    let fixtures = FixtureBuild::compile_all("unparked");
    let hints = vec![fixtures.early.clone()];
    let cgroup = OwnedCgroup::create("unparked", WHAT);
    let started = Instant::now();
    let scope = crate::scope::capture_cgroup(&cgroup.path)
        .unwrap_or_else(|error| panic!("{WHAT}: cgroup scope failed: {error:#}"));
    let mut engine = Engine::discover(&cgroup_args(hints, cgroup.path.clone()), &scope, None)
        .expect("live cgroup discovery");
    let mut session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: start_session failed: {error:#}"));
    println!("t8: {WHAT}: capture live after {:?}", started.elapsed());
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: capture startup arms nothing"
    );

    // Phase 1, identical to the twin: 256 retained provider children, no
    // head yet; release 1 warms every provider table and ledgers burst 1.
    //
    // Born inside the scope: the test moves itself in, spawns the wave
    // there, then moves itself back out. No tick runs on this path, so
    // enumeration only ever sees the wave.
    let this = std::process::id();
    cgroup.move_in(this, WHAT);
    // Armed before any fallible step: a panic below still vacates the
    // cgroup, so the directory removes instead of littering root-owned.
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    assert!(
        cgroup.members(WHAT).contains(&this),
        "{WHAT}: the test must spawn from inside the cgroup"
    );
    let mut population =
        Population::spawn_on(fixtures, 256, LIVE_REPEAT, false, false, Some(LIVE_REPEAT2));
    assert_eq!(population.children.len(), 256);
    assert_eq!(
        engine.loader_arms, 0,
        "{WHAT}: no arming before the first drain"
    );
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    population.release_and_wait_ledgers();
    let owned: BTreeSet<u32> = population.pids();
    assert_eq!(owned.len(), 256);
    assert_eq!(
        cgroup.members(WHAT),
        owned,
        "{WHAT}: the cgroup holds exactly the 256 owned providers"
    );

    let serial_before = engine.refresh_queue.last_serial_for_test();
    let (records, malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: burst 1 collect failed: {error:#}"));
    assert_eq!(malformed, 0, "{WHAT}: the burst 1 batch must be clean");
    let owned_execs: BTreeMap<u32, u64> = records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && owned.contains(&record_pid(record)))
        .map(|record| (record_pid(record), record.hook_ts_ns))
        .collect();
    assert_eq!(
        owned_execs.len(),
        owned.len(),
        "{WHAT}: every owned pid produced a genuine EXEC"
    );
    let ambient_execs = ambient_exec_pids(&records, &owned);
    assert!(
        ambient_execs.is_empty(),
        "{WHAT}: REFUSED: ambient EXECs in the burst 1 batch ({ambient_execs:?}); refuses the cell as a scope leak"
    );
    println!(
        "t8: {WHAT}: burst 1 collected: {} records, 256 owned EXECs",
        records.len()
    );

    engine
        .apply_discovery_batch(&mut session, records, malformed)
        .unwrap_or_else(|error| panic!("{WHAT}: burst 1 apply failed: {error:#}"));
    let settle1 = settle_live_episode(&mut engine, &mut session, &owned, WHAT);

    // The same armed checkpoint as the twin. Passes and attempts are
    // observations only: the cgroup scope admits no ambient to park, so
    // they reflect owned-only service.
    assert_eq!(engine.loader_arms, 256, "{WHAT}: exactly 256 arm attempts");
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);
    assert_no_episode_loss(&engine, WHAT);
    println!(
        "t8: {WHAT}: armed checkpoint: passes={} attempts={} arms={} scans={}",
        engine.pressure_service_passes,
        engine.pressure_attempts,
        engine.loader_arms,
        engine.deep_scans
    );

    // The broken precondition: no request-map refill, so the map stays
    // empty and the head cannot park. One lag tick first, exactly as the
    // twin does, so the refill step stays the only variable.
    engine
        .drain_discovery_shallow(&mut session, false)
        .unwrap_or_else(|error| panic!("{WHAT}: lag drain failed: {error:#}"));
    engine
        .service_backlog_quantum(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: lag service failed: {error:#}"));
    assert_eq!(
        engine.discovery_truncated, 0,
        "{WHAT}: REFUSED: fresh loss in the seam window (truncated={}); refuses the cell as a scope leak",
        engine.discovery_truncated
    );
    assert!(
        engine.refresh_queue.is_empty(),
        "{WHAT}: REFUSED: residue in the map ({} keys: {:?}); refuses the cell as a scope leak",
        engine.refresh_queue.len(),
        engine.refresh_queue.keys().take(8).collect::<Vec<_>>()
    );

    // The same fresh head against the empty map, under the same batch
    // purity gates as the twin. Born inside the scope, like the wave.
    cgroup.move_in(this, WHAT);
    let mut move_out = CgroupMoveOutGuard::arm(this, PathBuf::from("/sys/fs/cgroup/cgroup.procs"));
    let head_pid = population.spawn_head(WHAT);
    std::fs::write("/sys/fs/cgroup/cgroup.procs", this.to_string())
        .unwrap_or_else(|error| panic!("{WHAT}: moving {this} back out failed: {error}"));
    move_out.disarm();
    let owned2 = population.pids();
    assert_eq!(owned2.len(), 257);
    assert_eq!(
        cgroup.members(WHAT),
        owned2,
        "{WHAT}: the cgroup holds exactly the 257 owned pids"
    );
    let (head_records, head_malformed, _) = engine
        .collect_frame_discovery(&mut session)
        .unwrap_or_else(|error| panic!("{WHAT}: head collect failed: {error:#}"));
    assert_eq!(head_malformed, 0, "{WHAT}: the head batch must be clean");
    let head_execs: Vec<u64> = head_records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && record_pid(record) == head_pid)
        .map(|record| record.hook_ts_ns)
        .collect();
    assert_eq!(
        head_execs.len(),
        1,
        "{WHAT}: the head produced exactly one genuine EXEC"
    );
    let head_ambient = ambient_exec_pids(&head_records, &owned2);
    assert!(
        head_ambient.is_empty(),
        "{WHAT}: REFUSED: ambient EXECs in the head batch ({head_ambient:?}); refuses the cell as a scope leak"
    );
    let foreign: BTreeSet<u32> = head_records
        .iter()
        .map(record_pid)
        .filter(|pid| !owned2.contains(pid))
        .collect();
    assert!(
        foreign.is_empty(),
        "{WHAT}: REFUSED: foreign records in the head batch ({foreign:?}); refuses the cell as a scope leak"
    );
    println!(
        "t8: {WHAT}: head batch collected: {} records, head EXEC present",
        head_records.len()
    );

    // Dispatch directly, exactly as the twin does, so the request-map
    // refill stays the only variable: an empty map consumes the head.
    let mut queued: Vec<QueuedDiscoveryRecord> = head_records
        .into_iter()
        .map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        })
        .collect();
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut queued,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .unwrap_or_else(|error| panic!("{WHAT}: head dispatch failed: {error:#}"));
    assert!(queued.is_empty(), "{WHAT}: the head batch fully dispatches");

    // The control predicates: the unparked head consumes a request and is
    // never refused.
    assert_eq!(
        engine.discovery_truncated, 0,
        "{WHAT}: the unparked head is not refused"
    );
    assert!(
        engine.refresh_queue.contains_key(&head_pid),
        "{WHAT}: the unparked head consumes a request"
    );
    assert_eq!(
        engine.newcomer_ages.dropped_unknown, 0,
        "{WHAT}: the unparked head drops nothing"
    );

    let settle2 = settle_live_episode(&mut engine, &mut session, &owned2, WHAT);
    assert!(
        !engine.refresh_queue.keys().any(|pid| owned2.contains(pid)),
        "{WHAT}: the head request completes"
    );
    assert_no_episode_loss(&engine, WHAT);
    assert_eq!(
        engine.loader_arms, 256,
        "{WHAT}: the admitted head consumes no loader ticket"
    );
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets still 1..=256"
    );
    // The admitted head holds no loader context on either genuine
    // completion path: viewless (P3 probationary completion at full
    // capacity, the expected path with 256 owned views resident) or an
    // exploratory view. Either way no ticket was spent (arms still 256).
    match engine.views.iter().find(|view| view.pid() == head_pid) {
        None => println!("t8: {WHAT}: head completed viewlessly (P3 probationary, no ticket)"),
        Some(view) => assert!(
            engine.loader_registry.ids_for_view(view.id()).is_empty(),
            "{WHAT}: the admitted head holds no loader context"
        ),
    }

    population.release2_and_wait_ledgers(WHAT);
    engine
        .drain_discovery(&mut session)
        .expect("post-admission drain");
    let _post_settle = settle_live_episode(&mut engine, &mut session, &owned2, WHAT);
    for child in &population.children {
        if child.role == "head" {
            continue;
        }
        let ledgers = parse_provider_ledgers(&child.log_text(), WHAT);
        assert_eq!(
            ledgers.len(),
            2,
            "{WHAT}: {} emits both bursts",
            child.pid()
        );
        assert!(
            ledgers.iter().all(|ledger| ledger.complete),
            "{WHAT}: {} ledgers complete",
            child.pid()
        );
    }
    let serial_delta = engine
        .refresh_queue
        .last_serial_for_test()
        .saturating_sub(serial_before);
    let passes_end = engine.pressure_service_passes;
    let attempts_end = engine.pressure_attempts;
    population.terminate_all(WHAT, &|_| 0);
    drop(session);
    drop(engine);
    cgroup.remove(WHAT);
    let fds_end = fd_count();
    println!(
        "t8: unparked: PASS: head admitted with zero loss, 256 tickets intact; serial_delta={serial_delta} arm_ticks={} admit_ticks={} passes={passes_end} attempts={attempts_end} wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end} cpu={} jiffies",
        settle1.ticks,
        settle2.ticks,
        wall_start.elapsed(),
        vm_hwm_kb(),
        self_cpu_jiffies().saturating_sub(cpu_start)
    );
}
