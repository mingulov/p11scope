//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fresh SYSTEM trace readiness through the production scheduler and proof ingress.
//!
//! The provider association, process pins and executable sample are real.
//! Only native CALL production,
//! cookie-map reads, loss-map reads and the clock are scripted. No receipt is
//! constructed by the fixture and no native counter or map is populated.
//! The time-overrun refusal control uses the existing sealed fixture sampler;
//! positive readiness and exploratory progress use actual OS samples.

use super::*;
use crate::attach::detailed_identity::{CgroupCandidate, TraceSeed};
use crate::events::{DiscoveryDrain, EventDrain, ScriptedRecords};
use crate::fixture_guard::DieWithParent as _;
use crate::semantics::ProcessKey;
use crate::trace_identity::TraceIdentityStore;
use p11scope_ebpf_common::{Event, ImageIdentity};
use std::cell::RefCell;
use std::ops::ControlFlow;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};

const FRAME_NS: u64 = 200_000_000;
const ATTEMPT_WAIT_NS: u64 = 500_000_000;
const FIRST_MARKER_NS: u64 = 5_798_412;
const MAX_ATTEMPTS: usize = 20;
const READINESS_NS: u64 = 15_000_000_000;
const START_NS: u64 = 100_000_000;
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

/// Poison-recovery retries for [`lock_with_poison_recovery`]. Not a
/// timing bound (no sleep in the loop — each iteration blocks in
/// `lock()` itself); exhaustion means pathological repeated
/// poisoning and panics loudly. Value is margin, not load-bearing.
const CAPTURE_POISON_RETRIES: u32 = 100;

/// Locks a serial mutex, tolerating poison: on `Err`, clears the
/// flag and re-locks (the guarded value is `()`, so no data
/// invariant is at stake). Releases are reserved for custody
/// transfers, so this deliberately avoids `into_inner`.
fn lock_with_poison_recovery(mutex: &Mutex<()>) -> MutexGuard<'_, ()> {
    for _ in 0..CAPTURE_POISON_RETRIES {
        match mutex.lock() {
            Ok(guard) => return guard,
            Err(_) => mutex.clear_poison(),
        }
    }
    panic!("serial lock poisoned {CAPTURE_POISON_RETRIES} times in a row");
}

#[test]
fn serial_lock_recovers_from_poison() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let local = Mutex::new(());
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _held = local.lock().unwrap();
        panic!("deliberate poison for lock_with_poison_recovery");
    }));
    assert!(local.is_poisoned(), "the probe must actually poison");
    let guard = lock_with_poison_recovery(&local);
    assert!(!local.is_poisoned(), "recovery clears the flag");
    drop(guard);
}

struct ProviderFixture {
    _directory: tempfile::TempDir,
    library: PathBuf,
    driver: PathBuf,
}
impl ProviderFixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let library = directory.path().join("trace-provider.so");
        assert!(
            Command::new("gcc")
                .args(["-shared", "-fPIC", "-DMATRIX_INTERFACES=0", "-o"])
                .arg(&library)
                .arg(root.join("crates/discover/tests/fixture/version_matrix.c"))
                .status()
                .unwrap()
                .success()
        );
        let driver = directory.path().join("trace-caller");
        assert!(
            Command::new("gcc")
                .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&driver)
                .arg(root.join("tests/fixtures/live-discovery-driver.c"))
                .args(["-ldl", "-pthread"])
                .status()
                .unwrap()
                .success()
        );
        Self {
            _directory: directory,
            library,
            driver,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.driver);
        command
            .arg("dlopen")
            .arg(&self.library)
            .env_clear()
            .env("P11SCOPE_FIXTURE_INTERFACES", "0")
            .env("P11SCOPE_FIXTURE_POST_GATE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    fn ready(child: &mut Child) {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let mut output = child.stderr.take().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"P11SCOPE_FIXTURE driver done\n") {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero() && bytes.len() < 4096);
            assert!(
                crate::discovery::test_subject::poll_fd(output.as_raw_fd(), remaining).unwrap()
            );
            let mut byte = [0];
            output.read_exact(&mut byte).unwrap();
            bytes.extend_from_slice(&byte);
        }
    }
}

struct Children(Vec<Child>);
impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn open_spawned_view(
    id: ProcessViewId,
    child: &mut Child,
    image: &Path,
    after_first_observation: impl FnOnce(&mut Child),
) -> (ProcessView, String) {
    use std::os::unix::ffi::OsStrExt as _;

    let image = std::fs::canonicalize(image).unwrap();
    let pid = child.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut after_first = Some(after_first_observation);
    loop {
        let observed = std::fs::read_link(format!("/proc/{pid}/exe"));
        let maps = std::fs::read(format!("/proc/{pid}/maps"))
            .ok()
            .and_then(|bytes| scopekit_procfs::maps::parse_maps(&bytes).ok());
        // As in engine_tests' exec-settling helper, the exe link can switch
        // before load_elf_binary maps the new executable. Require both, and
        // exactly the owned image rather than merely leaving the test runner.
        let settled = observed.as_ref().is_ok_and(|path| path == &image)
            && maps.as_ref().is_some_and(|maps| {
                maps.iter().any(|mapping| {
                    mapping.permissions[2] == b'x'
                        && mapping.raw_path.as_deref() == Some(image.as_os_str().as_bytes())
                })
            });
        if let Some(after_first) = after_first.take() {
            after_first(child);
        }
        if settled {
            let view = ProcessView::open(id, pid).unwrap();
            let path = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
            assert_eq!(path, image);
            return (view, path.to_string_lossy().into_owned());
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "child {pid} exited before {image:?}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "child {pid} never mapped {image:?}; last exe {observed:?}",
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

struct Io {
    proof: ProofSession,
    target: u32,
    cookie: Cell<Option<u64>>,
    overrun_target: bool,
    boundaries: RefCell<Vec<String>>,
}
impl Io {
    fn boundary(&self, kind: &str, result: impl std::fmt::Debug) {
        self.boundaries.borrow_mut().push(format!(
            "{kind} at {}ns: {result:?}",
            self.proof.test_time() - START_NS,
        ));
    }

    fn pending(&self, engine: &Engine, kind: &str) {
        let Some((id, start, completed, witness)) = self.proof.test_pending_times(self.target)
        else {
            self.boundary(kind, "no pending target sample");
            return;
        };
        let status = engine.trace.trace_seeds.get(&id).and_then(|candidate| {
            let TraceCandidateBody::PidSystem(seed) = &candidate.body else {
                return None;
            };
            Some((
                self.proof
                    .seed_status(seed, &engine.view_table.views[candidate.position]),
                self.proof.ready_to_transfer(seed),
            ))
        });
        self.boundary(
            kind,
            (
                start - START_NS,
                completed.saturating_sub(START_NS),
                witness,
                status,
            ),
        );
    }
}
impl TraceIo for Io {
    fn proof(&self) -> Option<&ProofSession> {
        Some(&self.proof)
    }

    fn cookie(
        &self,
        pin: &crate::process::PidPin,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        let result = self.proof.test_cookie_read(
            pin,
            work,
            (pin.pid() == self.target)
                .then(|| self.cookie.get())
                .flatten(),
        );
        if pin.pid() == self.target {
            self.boundary("original-pin cookie read", result);
        }
        result
    }

    fn refresh_health(&self, work: &mut TraceWorkTicket) -> Result<(), TraceWorkError> {
        self.proof.test_refresh_read(work, Ok(0))
    }

    fn sample(
        &self,
        view: &ProcessView,
        work: &mut TraceWorkTicket,
    ) -> Result<TraceSeed, TraceWorkError> {
        let overran = Cell::new(false);
        let result = if view.pid() == self.target && self.overrun_target {
            // This refusal control uses the existing sealed fixture sampler to
            // expire the actual ticket inside the link bracket. Positive and
            // exploratory samples continue to use the real OS sampler.
            self.proof.test_sample_view_after_link(view, work, &mut || {
                overran.set(true);
                self.proof.test_set_time(self.proof.test_time() + 5_000_000);
            })
        } else {
            self.proof.test_sample_os_view(view, work)
        };
        if overran.get() {
            let state = work.state.as_ref().unwrap().lock().unwrap();
            assert!(
                state.reads > 0,
                "this refusal is time, not read-credit exhaustion"
            );
            assert_eq!(state.closed, Some(CgroupWorkRefusal::BudgetDeferred));
            self.boundary("sample time overrun", state.reads);
        }
        if view.pid() == self.target {
            let allowance = work.state.as_ref().map(|state| {
                let state = state.lock().unwrap();
                (
                    state.reads,
                    state.visits,
                    state.deadline.saturating_sub(self.proof.test_time()),
                    state.closed,
                )
            });
            self.boundary(
                if self.overrun_target {
                    "original-view after-link refusal sample"
                } else {
                    "original-view OS sample"
                },
                (result.as_ref().map(|_| ()), allowance),
            );
        }
        result
    }

    fn sample_cgroup(
        &self,
        _: &mut CgroupCandidate,
        _: &ProcessView,
        _: &mut TraceWorkTicket,
    ) -> Result<(), TraceWorkError> {
        panic!("PID/SYSTEM reproduction cannot acquire cgroup proof")
    }

    fn confirm_cgroup(
        &self,
        _: &mut CgroupCandidate,
        _: &ProcessView,
        _: &mut TraceWorkTicket,
    ) -> Result<(), TraceWorkError> {
        panic!("PID/SYSTEM reproduction cannot acquire cgroup proof")
    }
}

struct Capture {
    engine: Engine,
    io: Io,
    store: TraceIdentityStore,
    key: ProcessKey,
    expected_path: String,
    _children: Children,
    _provider: Option<ProviderFixture>,
    _serial: MutexGuard<'static, ()>,
}

#[derive(Clone, Copy)]
enum ProviderStage {
    Absent,
    InitiallyMapped,
    AfterInitialScan,
}

impl Capture {
    fn fresh(unrelated: usize, system: bool) -> Self {
        Self::build(unrelated, system, ProviderStage::Absent)
    }

    fn mapped(unrelated: usize) -> Self {
        Self::build(unrelated, true, ProviderStage::InitiallyMapped)
    }

    fn late_mapped(unrelated: usize) -> Self {
        Self::build(unrelated, true, ProviderStage::AfterInitialScan)
    }

    fn build(unrelated: usize, system: bool, provider_stage: ProviderStage) -> Self {
        // The fixture owns up to 132 processes and their original pidfds. Keep
        // these controls serial even when the unit-test harness is parallel.
        let serial = lock_with_poison_recovery(&CAPTURE_LOCK);
        let provider =
            (!matches!(provider_stage, ProviderStage::Absent)).then(ProviderFixture::new);
        let mut children = Children(Vec::new());
        let mut views = Vec::new();
        let mut expected_path = None;
        for index in 0..=unrelated {
            let child = if index == unrelated {
                if let Some(provider) = &provider {
                    let mut command = provider.command();
                    if matches!(provider_stage, ProviderStage::AfterInitialScan) {
                        command.env("P11SCOPE_FIXTURE_GATE", "1");
                    }
                    command.die_with_parent();
                    command.spawn().unwrap()
                } else {
                    Command::new("/bin/sleep")
                        .arg("600")
                        .die_with_parent()
                        .spawn()
                        .unwrap()
                }
            } else {
                Command::new("/bin/sleep")
                    .arg("600")
                    .die_with_parent()
                    .spawn()
                    .unwrap()
            };
            children.0.push(child);
            if index == unrelated && matches!(provider_stage, ProviderStage::InitiallyMapped) {
                ProviderFixture::ready(children.0.last_mut().unwrap());
            }
            let image = provider
                .as_ref()
                .filter(|_| index == unrelated)
                .map_or(Path::new("/bin/sleep"), |provider| {
                    provider.driver.as_path()
                });
            let (view, path) = open_spawned_view(
                ProcessViewId::for_test(index as u32),
                children.0.last_mut().unwrap(),
                image,
                |_| {},
            );
            if index == unrelated {
                expected_path = Some(path);
            }
            views.push(view);
        }
        let target = views.last().unwrap().pid();
        assert!(views[..unrelated].iter().all(|view| view.pid() < target));
        let expected_path = expected_path.unwrap();
        let mut engine = Engine::empty();
        engine.inputs.scope = if system {
            Scope::System
        } else {
            Scope::Pid(target)
        };
        engine.frame.frame_work_budget_ns = LIVE_FRAME_WORK_BUDGET_NS;
        engine.view_table.views = views;
        if let Some(provider) = &provider {
            engine.inputs.module_hints = vec![provider.library.clone()];
            for position in 0..engine.view_table.views.len() {
                let view = &engine.view_table.views[position];
                let id = view.id();
                let admission = view.view_admission();
                let mut counters = DiscoveryCounters::default();
                let (modules, pins) = scan_and_pin(
                    view,
                    &engine.inputs.module_hints,
                    &engine.inputs.hooks,
                    &mut engine.budget,
                    &mut counters,
                    false,
                    &mut engine.stage_timings,
                )
                .unwrap();
                assert_eq!(
                    modules.is_empty(),
                    position != unrelated
                        || !matches!(provider_stage, ProviderStage::InitiallyMapped),
                    "only an actually mapped PKCS#11 caller contributes a module"
                );
                assert!(modules.iter().all(|module| module.view == id));
                // This is the discover_plan ingress. Scheduling metadata is
                // produced by the real scanner, separately from trace proof.
                engine.note_scan_observed(id, admission, &modules);
                engine.view_table.scan_inputs.insert(
                    id,
                    ScanInput {
                        modules,
                        pins,
                        counters,
                    },
                );
            }
        }
        let proof = ProofSession::test_scope(&engine.inputs.scope, true);
        proof.test_set_time(START_NS);
        let key = ProcessKey {
            domain: proof.test_events_domain().id(),
            pid: target,
            generation: 11,
            exec_id: 0,
        };
        Self {
            engine,
            store: TraceIdentityStore::new(proof.clone()),
            io: Io {
                proof,
                target,
                cookie: Cell::new(None),
                overrun_target: false,
                boundaries: RefCell::new(Vec::new()),
            },
            key,
            expected_path,
            _children: children,
            _provider: provider,
            _serial: serial,
        }
    }

    fn frame(&mut self, at: u64) {
        self.io.proof.test_set_time(START_NS + at);
        let store = &mut self.store;
        self.engine
            .with_trace_frame(&mut self.io, |engine, io, work| {
                let accept = |receipt: VerifiedTraceSeed| {
                    io.boundary(
                        "verified transfer",
                        (receipt.key(), receipt.eligible_after_ns()),
                    );
                    let result = store.admit(receipt);
                    io.boundary("store admission", result);
                    result.unwrap();
                };
                let mut visits = engine.service_trace_images(io, work, accept).visited;
                io.pending(engine, "before discovery drain");
                // This is the same retained lifecycle transport used by the
                // production proof tap. An empty read must follow confirmation.
                let mut drain = DiscoveryDrain::over_domain(
                    ScriptedRecords::records([], 0),
                    io.proof.test_discovery_domain(),
                );
                drain
                    .attach_trace_tap(io.proof.test_discovery_tap())
                    .unwrap();
                assert!(drain.dequeue().is_none());
                visits += engine
                    .service_trace_images(io, work, |receipt| {
                        io.boundary(
                            "verified transfer",
                            (receipt.key(), receipt.eligible_after_ns()),
                        );
                        let result = store.admit(receipt);
                        io.boundary("store admission", result);
                        result.unwrap();
                    })
                    .visited;
                io.pending(engine, "after discovery drain");
                assert!(visits <= 32 && engine.trace.trace_phase_visits <= 8);
                let state = work.state.as_ref().unwrap().lock().unwrap();
                assert!(state.reads <= 32 && state.visits <= 32);
                assert!(state.deadline - state.last_clock.min(state.deadline) <= 5_000_000);
                Ok(())
            })
            .unwrap();
    }

    fn marker(&mut self, at: u64) -> bool {
        self.io.proof.test_set_time(START_NS + at);
        let event = Event {
            pid_tgid: (u64::from(self.key.pid) << 32) | u64::from(self.key.pid),
            ts_ns: START_NS + at,
            image: ImageIdentity {
                task_cookie: self.key.generation,
                exec_id: self.key.exec_id,
            },
            ..Event::default()
        };
        let mut drain = EventDrain::over_domain(
            ScriptedRecords::events([event], 1),
            self.io.proof.test_events_domain(),
        );
        drain
            .attach_trace_tap(self.io.proof.test_events_tap())
            .unwrap();
        let mut count = 0;
        drain.poll(Some(2), |_| {
            count += 1;
            ControlFlow::Continue(())
        });
        assert_eq!(count, 1);
        self.io.cookie.set(Some(self.key.generation));
        self.io.pending(&self.engine, "CALL witness ingress");
        let observed = self.store.lookup(self.key, event.ts_ns).path();
        assert!(
            observed.is_none_or(|path| path == self.expected_path),
            "target {} expected {:?}, observed {:?}, current exe {:?}",
            self.io.target,
            self.expected_path,
            observed,
            std::fs::read_link(format!("/proc/{}/exe", self.io.target)),
        );
        self.io.boundary("emitted row named", observed.is_some());
        observed.is_some()
    }

    fn readiness(&mut self) -> Option<usize> {
        self.readiness_from(0)
    }

    fn readiness_from(&mut self, start: u64) -> Option<usize> {
        let mut next_frame = start;
        for attempt in 1..=MAX_ATTEMPTS {
            let marker = start + FIRST_MARKER_NS + (attempt - 1) as u64 * ATTEMPT_WAIT_NS;
            assert!(marker < READINESS_NS);
            while next_frame <= marker {
                self.frame(next_frame);
                next_frame += FRAME_NS;
            }
            if self.marker(marker) {
                eprintln!(
                    "trace readiness: {} views, {:?}, marker {attempt}, at {marker}ns",
                    self.engine.view_table.views.len(),
                    self.engine.inputs.scope,
                );
                for boundary in self.io.boundaries.borrow().iter().filter(|boundary| {
                    boundary.starts_with("original-view OS sample")
                        || boundary.starts_with("original-pin cookie read")
                        || boundary.starts_with("verified transfer")
                        || boundary.starts_with("store admission")
                        || (boundary.starts_with("CALL witness ingress")
                            && !boundary.contains("no pending target sample"))
                }) {
                    eprintln!("{boundary}");
                }
                return Some(attempt);
            }
        }
        None
    }
}

#[test]
fn late_provider_fixture_waits_for_driver_exec_before_original_view() {
    use std::io::Write as _;

    let _serial = lock_with_poison_recovery(&CAPTURE_LOCK);
    let provider = ProviderFixture::new();
    let mut held = crate::discovery::test_subject::OwnedMapper::from_child(
        Command::new("sh")
            .args([
                "-c",
                "printf 'ready\\n'; read -r ignored; exec \"$@\"",
                "trace-pre-exec",
            ])
            .arg(&provider.driver)
            .arg("dlopen")
            .arg(&provider.library)
            .env_clear()
            .env("P11SCOPE_FIXTURE_INTERFACES", "0")
            .env("P11SCOPE_FIXTURE_POST_GATE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
        std::time::Duration::from_secs(10),
    )
    .unwrap();
    let pid = held.pid();
    let before = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert_ne!(before, provider.driver, "launcher exec'd before release");
    let (view, expected) = open_spawned_view(
        ProcessViewId::for_test(0),
        &mut held.0,
        &provider.driver,
        |child| {
            child.stdin.as_mut().unwrap().write_all(b"!\n").unwrap();
            // SAFETY: OwnedMapper acknowledged and stopped this unreaped child.
            assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGCONT) }, 0);
            ProviderFixture::ready(child);
        },
    );
    let observed = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert_eq!(observed, provider.driver);
    assert!(view.still_the_same());
    assert_eq!(
        expected,
        observed.to_string_lossy(),
        "the fixture recorded the pre-exec launcher {before:?} instead of the mapped caller",
    );
}

#[test]
fn fresh_pid_trace_names_original_view_within_readiness_bounds() {
    let mut capture = Capture::fresh(0, false);
    assert!(
        capture.readiness().is_some(),
        "{}",
        capture.io.boundaries.borrow().join("\n")
    );
}

#[test]
fn fresh_system_trace_names_original_last_view_within_readiness_bounds() {
    // Successful discovery retains unrelated readable views even when they
    // have no provider modules. Their actual original pins remain held here.
    let mut capture = Capture::mapped(131);
    assert!(
        capture.readiness().is_some(),
        "{}",
        capture.io.boundaries.borrow().join("\n")
    );
}

#[test]
fn fresh_system_trace_names_provider_found_after_initial_scan() {
    use std::io::Write as _;

    let mut capture = Capture::late_mapped(131);
    let view = capture.engine.view_table.views.last().unwrap();
    let id = view.id();
    let original = view.view_admission();
    assert_eq!(capture.engine.view_table.scan_inputs.len(), 132);
    assert!(
        capture
            .engine
            .view_table
            .scan_inputs
            .values()
            .all(|input| input.modules.is_empty())
    );
    assert!(capture.engine.trace.trace_provider_views.is_empty());

    // Naming service has started while the original caller remains at its
    // pre-dlopen gate. Releasing stdin changes mappings, never the process or
    // its executable. The post-call gate then retains the mapped provider.
    capture.frame(0);
    let child = capture._children.0.last_mut().unwrap();
    assert_eq!(child.id(), capture.io.target);
    child.stdin.as_mut().unwrap().write_all(b"!").unwrap();
    ProviderFixture::ready(child);
    assert!(
        original.same_allocation(
            &capture
                .engine
                .view_table
                .views
                .last()
                .unwrap()
                .view_admission()
        )
    );
    assert!(
        capture
            .engine
            .view_table
            .views
            .last()
            .unwrap()
            .still_the_same()
    );

    // Use the actual refresh-scan ingress, which performs scan_and_pin and
    // note_scan_observed itself. Keep its real modules and pins held through
    // readiness; do not fill or alter the initial per-view scan input.
    let (late_scans, failed, deferred, _) = capture.engine.scan_inventory_views(
        &BTreeSet::from([id]),
        "late mapped provider refresh",
        &mut crate::attach::monotonic_ns,
    );
    assert!(failed.is_empty() && deferred.is_empty());
    assert_eq!(late_scans.len(), 1);
    assert_eq!(late_scans[0].0, id);
    assert!(!late_scans[0].1.is_empty());
    assert!(late_scans[0].1.iter().all(|module| module.view == id));
    assert!(capture.engine.trace.trace_provider_views.contains_key(&id));
    capture.io.boundary(
        "late mapped provider scan association",
        (
            late_scans[0].1.len(),
            capture
                .engine
                .view_table
                .scan_inputs
                .get(&id)
                .map(|input| input.modules.len()),
            capture
                .engine
                .trace_provider_associated(capture.engine.view_table.views.last().unwrap()),
        ),
    );

    // Start at the next ordinary frame, preserving monotonic proof time and
    // the same twenty markers, 500ms cadence, 15s bound and 8/32/5ms tickets.
    assert!(
        capture.readiness_from(FRAME_NS).is_some(),
        "{}",
        capture.io.boundaries.borrow().join("\n")
    );
}

#[test]
fn fresh_system_trace_provider_target_survives_dead_unreadable_exploratory_first() {
    let mut capture = Capture::mapped(131);
    let mut dead = capture._children.0.remove(0);
    let pid = dead.id();
    dead.kill().unwrap();
    dead.wait().unwrap();
    assert_eq!(capture.engine.view_table.views[0].pid(), pid);
    assert!(
        capture.engine.view_table.views[0]
            .retained_pin()
            .original_exited()
            .unwrap()
    );
    assert!(std::fs::read_link(format!("/proc/{pid}/exe")).is_err());
    assert!(
        capture.readiness().is_some(),
        "{}",
        capture.io.boundaries.borrow().join("\n")
    );
}

#[test]
fn fresh_system_trace_exploratory_sampling_progresses_under_provider_calls() {
    let mut capture = Capture::mapped(131);
    let exploratory = capture.engine.view_table.views[0].pid();
    let mut next_frame = 0;
    let mut named = false;
    for attempt in 0..MAX_ATTEMPTS {
        let marker = FIRST_MARKER_NS + attempt as u64 * ATTEMPT_WAIT_NS;
        while next_frame <= marker {
            capture.frame(next_frame);
            next_frame += FRAME_NS;
        }
        named |= capture.marker(marker);
    }
    assert!(named, "{}", capture.io.boundaries.borrow().join("\n"));
    let (_, start, completed, witness) = capture
        .io
        .proof
        .test_pending_times(exploratory)
        .expect("the original exploratory view must obtain a real completed OS sample");
    assert!(start < completed && completed < START_NS + READINESS_NS);
    assert!(
        witness.is_none(),
        "provider CALLs cannot witness the exploratory process"
    );
}

#[test]
fn fresh_system_trace_provider_time_overrun_preserves_exploratory_progress() {
    let mut capture = Capture::mapped(1);
    let exploratory = capture.engine.view_table.views[0].pid();
    capture.io.overrun_target = true;
    for frame in 0..16 {
        capture.frame(frame * FRAME_NS);
        assert!(
            capture
                .io
                .proof
                .test_pending_times(capture.io.target)
                .is_none()
        );
        assert!(
            capture
                .store
                .lookup(capture.key, START_NS + frame * FRAME_NS)
                .path()
                .is_none()
        );
    }
    assert!(
        capture
            .io
            .boundaries
            .borrow()
            .iter()
            .any(|boundary| boundary.starts_with("sample time overrun")),
        "the provider-associated view must hit the real ticket time refusal"
    );
    let (_, start, completed, witness) = capture
        .io
        .proof
        .test_pending_times(exploratory)
        .expect("provider time overruns must advance to the original exploratory view");
    assert!(start < completed && completed < START_NS + READINESS_NS);
    assert!(witness.is_none());
}

#[test]
fn fresh_system_trace_provider_association_alone_cannot_grant_a_name() {
    for association in [
        "current", "missing", "stale", "foreign", "reused", "replaced",
    ] {
        let mut capture = if association == "missing" {
            Capture::late_mapped(1)
        } else {
            Capture::mapped(1)
        };
        let id = capture.engine.view_table.views.last().unwrap().id();
        assert_eq!(
            capture.engine.trace.trace_provider_views.contains_key(&id),
            association != "missing"
        );
        match association {
            "missing" => {}
            "stale" => {
                let position = capture.engine.view_table.views.len() - 1;
                let unrelated_pid = capture.engine.view_table.views[0].pid();
                capture.engine.view_table.views[position] =
                    ProcessView::open(id, unrelated_pid).unwrap();
                // A real empty refresh on the replacement allocation must
                // clear the formerly observed provider association at ingress.
                let (scans, failed, deferred, _) = capture.engine.scan_inventory_views(
                    &BTreeSet::from([id]),
                    "empty replacement association",
                    &mut crate::attach::monotonic_ns,
                );
                assert!(failed.is_empty() && deferred.is_empty());
                assert_eq!(scans.len(), 1);
                assert!(scans[0].1.is_empty());
                assert!(!capture.engine.trace.trace_provider_views.contains_key(&id));
            }
            "foreign" => {
                // Supply actual discovery data from a different held caller;
                // no ScannedModule is constructed or its origin rewritten.
                let child = capture
                    ._provider
                    .as_ref()
                    .unwrap()
                    .command()
                    .die_with_parent()
                    .spawn()
                    .unwrap();
                let pid = child.id();
                capture._children.0.push(child);
                ProviderFixture::ready(capture._children.0.last_mut().unwrap());
                let foreign =
                    ProcessView::open(ProcessViewId::for_test(id.get() + 1), pid).unwrap();
                let (scan, _) = Engine::scan_retained_view(
                    &foreign,
                    &capture.engine.inputs.module_hints,
                    &capture.engine.inputs.hooks,
                    &mut capture.engine.budget,
                    false,
                    &mut capture.engine.stage_timings,
                    &mut TeardownDeferralBudget::new(),
                    None,
                    None,
                    crate::discovery::handle_table::Filing::Untracked,
                );
                let (modules, _pins, _) = scan.unwrap();
                assert!(!modules.is_empty());
                assert!(modules.iter().all(|module| module.view == foreign.id()));
                let admission = capture
                    .engine
                    .view_table
                    .views
                    .last()
                    .unwrap()
                    .view_admission();
                capture.engine.note_scan_observed(id, admission, &modules);
                assert!(!capture.engine.trace.trace_provider_views.contains_key(&id));
            }
            "reused" => {
                capture.engine.release_view_id(id);
                assert!(!capture.engine.trace.trace_provider_views.contains_key(&id));
                let position = capture.engine.view_table.views.len() - 1;
                let unrelated_pid = capture.engine.view_table.views[0].pid();
                capture.engine.view_table.views[position] =
                    ProcessView::open(id, unrelated_pid).unwrap();
            }
            "replaced" => {
                let position = capture.engine.view_table.views.len() - 1;
                let pid = capture.engine.view_table.views[position].pid();
                let old = capture.engine.view_table.views[position].view_admission();
                capture.engine.view_table.views[position] = ProcessView::open(id, pid).unwrap();
                let new = capture.engine.view_table.views[position].view_admission();
                assert!(!old.same_allocation(&new));
                assert!(
                    !capture
                        .engine
                        .trace_provider_associated(&capture.engine.view_table.views[position])
                );
                assert!(capture.engine.trace.trace_provider_views.contains_key(&id));
            }
            "current" => {}
            _ => unreachable!(),
        }
        // A discovery association, even one cached before becoming stale, is
        // only a scheduling hint. No native CALL is supplied in this control.
        for at in (0..READINESS_NS).step_by(FRAME_NS as usize) {
            capture.frame(at);
            assert!(
                capture
                    .store
                    .lookup(capture.key, START_NS + at)
                    .path()
                    .is_none(),
                "{association} provider association must not construct naming proof"
            );
        }
        assert_eq!(
            capture.engine.trace.trace_provider_views.contains_key(&id),
            association == "current"
        );
    }
}
