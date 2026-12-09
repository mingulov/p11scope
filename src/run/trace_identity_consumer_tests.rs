//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;
use crate::attach::detailed_identity::ProofSession;
use crate::discovery::engine::tests::copy_executable_via_waited_child;
use crate::discovery::engine::tests::detailed_proof_driver as driver;
use crate::events::{EventDrain, EventsDomain, ScriptedRecords};
use crate::fixture_guard::DieWithParent as _;
use crate::trace_identity::TraceIdentityStore;
use p11scope_ebpf_common::{Event, ImageIdentity, capture, event_type};

fn counts(io: &driver::Io) -> (usize, usize, usize) {
    (
        io.samples.get(),
        io.cookie_reads.get(),
        io.health_reads.get(),
    )
}

fn frame(engine: &mut Engine, io: &mut driver::Io, identities: &mut Option<TraceIdentityStore>) {
    with_trace_identity_frame(
        engine,
        io,
        Some(DiscoveryPass::Frame),
        identities,
        |_, _, _| Ok(()),
    )
    .unwrap();
}

// Catches renewed post-tick allowance allowing a lower witness to sample
// after ordinary discovery already consumed the actual frame's ticket.
#[test]
fn cgroup_trace_bracket_frame_only_grants_one_ticket() {
    let (mut engine, mut io) = driver::cgroup_fixture();
    let mut identities = Some(TraceIdentityStore::new(io.proof.clone()));
    let mut exhausted = with_trace_identity_frame(
        &mut engine,
        &mut io,
        Some(DiscoveryPass::Frame),
        &mut identities,
        |engine, io, _| {
            assert_eq!(io.proof.usage(), (1, 0));
            assert_eq!(counts(io), (0, 0, 0));
            driver::calls(io, 101, 11, 0);
            io.cookie.set(Some(11));
            engine.with_trace_frame(io, |_, io, work| {
                let mut reads = 0;
                while work.external_read(&io.proof).is_ok() {
                    reads += 1;
                }
                assert_eq!(reads, 32);
                Ok(work.clone())
            })
        },
    )
    .unwrap();
    // The driver counts entry to the health adapter before it checks the
    // ticket. That denied attempt must produce neither a baseline nor S0.
    assert_eq!(counts(&io), (0, 0, 1));
    assert_eq!(io.proof.test_health_interval(), None);
    assert_eq!(io.proof.usage(), (1, 0));
    assert_eq!(
        exhausted.external_read(&io.proof),
        Err(crate::attach::detailed_identity::TraceWorkError::Deferred),
        "post-tick service must not replenish the shared read allowance"
    );
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(io.samples.get(), 1, "only the next actual frame may sample");
    assert_eq!(io.health_reads.get(), 2);
    assert!(io.proof.test_health_interval().is_some());
}

// Catches readiness/stop ticks registering or reading before a real Frame.
#[test]
fn cgroup_trace_bracket_pending_stop_grants_no_ticket() {
    let (mut engine, mut io) = driver::cgroup_fixture();
    let mut identities = Some(TraceIdentityStore::new(io.proof.clone()));
    for pass in [None, Some(DiscoveryPass::PendingStop)] {
        with_trace_identity_frame(
            &mut engine,
            &mut io,
            pass,
            &mut identities,
            |_, _, _| Ok(()),
        )
        .unwrap();
    }
    assert_eq!(counts(&io), (0, 0, 0));
    assert_eq!(io.proof.usage(), (0, 0));
}

// Catches stop wrappers sampling an incomplete candidate, failing to publish
// an already complete bracket, or renewing its terminal ticket after expiry.
#[test]
fn cgroup_trace_bracket_terminal_store_settlement_never_samples_or_renews() {
    for sampled in [false, true] {
        let (mut engine, mut io) = if sampled {
            let (engine, io, _) = driver::cgroup_sampled();
            (engine, io)
        } else {
            driver::cgroup_fixture()
        };
        let mut identities = Some(TraceIdentityStore::new(io.proof.clone()));
        if !sampled {
            frame(&mut engine, &mut io, &mut identities);
        }
        let ts = io.proof.test_time() + 10;
        driver::calls(&io, ts, 11, 0);
        io.cookie.set(Some(11));
        let key = semantics::ProcessKey::history(
            io.proof.test_events_domain().id(),
            11,
            0,
            std::process::id(),
        );
        let samples = io.samples.get();
        let mut terminal = None;
        begin_trace_identity_stop(
            &mut engine,
            &io,
            &mut identities,
            &mut terminal,
            Duration::from_millis(1),
        );
        io.proof.test_tick();
        driver::empty(&io);
        service_trace_identity_terminal(&mut engine, &io, &mut identities, &mut terminal);
        assert_eq!(io.samples.get(), samples);
        assert_eq!(
            identities.as_ref().unwrap().lookup(key, ts).path(),
            sampled.then_some("/owned/fixture")
        );
        let before = counts(&io);
        io.proof.test_set_time(2_000_000);
        for _ in 0..3 {
            begin_trace_identity_stop(
                &mut engine,
                &io,
                &mut identities,
                &mut terminal,
                Duration::from_secs(100),
            );
            service_trace_identity_terminal(&mut engine, &io, &mut identities, &mut terminal);
        }
        assert_eq!(counts(&io), before);
        assert_eq!(
            identities.as_ref().unwrap().lookup(key, ts).path(),
            sampled.then_some("/owned/fixture")
        );
    }
}

#[test]
fn trace_identity_frame_only_grants_one_ticket() {
    let (mut engine, mut io) = driver::fixture();
    let mut identities = Some(TraceIdentityStore::new(io.proof.clone()));
    let before_post = with_trace_identity_frame(
        &mut engine,
        &mut io,
        Some(DiscoveryPass::Frame),
        &mut identities,
        |engine, io, _| {
            assert_eq!(
                io.samples.get(),
                1,
                "the Frame service must preseed before its tick"
            );
            driver::exhaust_consumer_frame(engine, io);
            Ok(counts(io))
        },
    )
    .unwrap();
    assert_eq!(
        counts(&io),
        before_post,
        "post-tick service must share the exhausted ticket"
    );
    assert_eq!(
        io.health_reads.get(),
        1,
        "one actual frame has one baseline read"
    );
}

#[test]
fn trace_identity_pending_stop_grants_no_ticket() {
    let (mut engine, mut io) = driver::fixture();
    let mut identities = Some(TraceIdentityStore::new(io.proof.clone()));
    let mut ticks = 0;
    for pass in [None, Some(DiscoveryPass::PendingStop)]
        .into_iter()
        .cycle()
        .take(100)
    {
        with_trace_identity_frame(&mut engine, &mut io, pass, &mut identities, |_, _, _| {
            ticks += 1;
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(ticks, 100);
    assert_eq!(
        counts(&io),
        (0, 0, 0),
        "readiness and stop-service ticks do no proof I/O"
    );
    assert_eq!(io.proof.usage(), (0, 0));
}

#[test]
fn trace_identity_terminal_ticket_starts_once_and_never_renews() {
    let (mut engine, mut io) = driver::fixture();
    driver::seed(&mut engine, &mut io);
    assert_eq!(driver::calls(&io, 20, 11, 0), 1);
    io.cookie.set(Some(11));
    let key = semantics::ProcessKey::history(
        io.proof.test_events_domain().id(),
        11,
        0,
        std::process::id(),
    );
    let mut identities = Some(TraceIdentityStore::new(io.proof.clone()));
    let mut terminal = None;
    begin_trace_identity_stop(
        &mut engine,
        &io,
        &mut identities,
        &mut terminal,
        Duration::from_millis(1),
    );
    assert!(
        terminal.is_some(),
        "the first stop must own its sole ticket"
    );
    driver::empty(&io);
    service_trace_identity_terminal(&mut engine, &io, &mut identities, &mut terminal);
    assert_eq!(
        identities.as_ref().unwrap().lookup(key, 20).path(),
        Some("/owned/fixture")
    );
    assert_eq!(
        io.samples.get(),
        1,
        "terminal work must not seed another view"
    );
    let before = counts(&io);
    io.proof.test_set_time(2_000_021);
    for _ in 0..100 {
        begin_trace_identity_stop(
            &mut engine,
            &io,
            &mut identities,
            &mut terminal,
            Duration::from_secs(100),
        );
        service_trace_identity_terminal(&mut engine, &io, &mut identities, &mut terminal);
    }
    assert_eq!(
        counts(&io),
        before,
        "waits, Q and repeated service cannot renew the stop ticket"
    );
    assert_eq!(
        identities.as_ref().unwrap().lookup(key, 20).path(),
        Some("/owned/fixture")
    );
}

fn plan() -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_OpenSession").unwrap() + 1,
        object: crate::plan::TEST_PINNED_OBJECT,
        object_path: "/opt/p11.so".into(),
        file_offset: 0,
        names: vec!["C_OpenSession".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_OpenSession").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    }])
}

fn event(key: semantics::ProcessKey, ts_ns: u64, session: u64) -> Event {
    Event {
        image: ImageIdentity {
            task_cookie: key.generation,
            exec_id: key.exec_id,
        },
        event_type: event_type::CALL,
        pid_tgid: (u64::from(key.pid) << 32) | u64::from(key.pid),
        ts_ns,
        duration_ns: 3_000,
        session,
        slot_id: 3,
        capture: capture::OUTPUT_NON_NULL,
        ..Event::default()
    }
}

fn fixture() -> (ProofSession, semantics::ProcessKey, TraceIdentityStore) {
    let (proof, receipt) = driver::verified_fixture();
    let key = receipt.key();
    let mut store = TraceIdentityStore::new(proof.clone());
    store.admit(receipt).unwrap();
    (proof, key, store)
}

fn cgroup_store_fixture() -> (ProofSession, semantics::ProcessKey, TraceIdentityStore) {
    let (proof, receipt) = driver::cgroup_verified_fixture();
    let key = receipt.key();
    let mut store = TraceIdentityStore::new(proof.clone());
    store.admit(receipt).unwrap();
    (proof, key, store)
}

struct Consumer {
    state: semantics::State,
    tracker: process::Tracker,
    tracer: trace::Tracer,
    scope: Scope,
    remaining: Option<u64>,
    stdout: Vec<u8>,
    stdout_open: bool,
    file: Option<Vec<u8>>,
}
impl Consumer {
    fn new(proof: &ProofSession) -> Self {
        let plan = plan();
        let domain = proof.test_events_domain();
        Self {
            state: semantics::State::for_capture(&plan, CapturePolicy::Allowlisted, domain.clone()),
            tracker: process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT),
            tracer: trace::Tracer::new(&plan),
            scope: if proof.is_cgroup() {
                Scope::Cgroup {
                    id: 1,
                    path: "/retained-only".into(),
                    dir: Arc::new(std::fs::File::open("/dev/null").unwrap()),
                }
            } else {
                Scope::System
            },
            remaining: None,
            stdout: Vec::new(),
            stdout_open: true,
            file: Some(Vec::new()),
        }
    }
    fn feed(
        &mut self,
        domain: EventsDomain,
        records: impl IntoIterator<Item = Event>,
        identities: &TraceIdentityStore,
        quantum: Option<usize>,
    ) {
        self.feed_with_tap(domain, records, identities, quantum, None);
    }
    fn feed_with_tap(
        &mut self,
        domain: EventsDomain,
        records: impl IntoIterator<Item = Event>,
        identities: &TraceIdentityStore,
        quantum: Option<usize>,
        proof: Option<&ProofSession>,
    ) {
        let mut drain =
            EventDrain::over_domain(ScriptedRecords::events(records, usize::MAX), domain);
        if let Some(proof) = proof {
            drain.attach_trace_tap(proof.test_events_tap()).unwrap();
        }
        drain_trace_events_from_with_identities(
            &mut drain,
            (
                &mut self.remaining,
                &mut self.state,
                &mut self.tracker,
                &self.scope,
                &mut self.tracer,
            ),
            Some(identities),
            #[cfg(feature = "h6-reexec-diagnostic")]
            None,
            (&mut self.stdout, &mut self.stdout_open, &mut self.file),
            quantum,
        )
        .unwrap();
    }
    fn lines(&self) -> Vec<&str> {
        std::str::from_utf8(&self.stdout).unwrap().lines().collect()
    }
    fn assert_named(&self, expected: usize) {
        assert_eq!(
            self.stdout,
            *self.file.as_ref().unwrap(),
            "stdout/file bytes must agree"
        );
        let lines = self.lines();
        assert_eq!(lines.len(), expected);
        for line in lines {
            assert!(line.contains("\"fixture\" (PID "), "{line}");
            assert!(line.contains("exe=\"/owned/fixture\" sess#"), "{line}");
            assert!(line.contains(" C_OpenSession "), "{line}");
        }
    }
}

struct ExecChild {
    child: std::process::Child,
    input: std::process::ChildStdin,
    output: std::process::ChildStdout,
}
impl ExecChild {
    fn start(path: &Path, successor: &Path) -> Self {
        let mut child = std::process::Command::new(path)
            .args([std::ffi::OsStr::new("old"), successor.as_os_str()])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        let mut owned = Self {
            input: child.stdin.take().unwrap(),
            output: child.stdout.take().unwrap(),
            child,
        };
        owned.ack(b'O');
        owned
    }
    fn ack(&mut self, expected: u8) {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let mut fd = libc::pollfd {
            fd: self.output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "child acknowledgement timed out");
            let timeout = i32::try_from(remaining.as_millis())
                .unwrap_or(i32::MAX)
                .max(1);
            // SAFETY: one valid pollfd, bounded wait, no borrowed buffer survives.
            let result = unsafe { libc::poll(&mut fd, 1, timeout) };
            if result < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            assert_eq!(result, 1, "child acknowledgement absent");
            break;
        }
        let mut byte = [0];
        self.output.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], expected);
    }
    fn command(&mut self, command: u8, expected: u8) {
        self.input.write_all(&[command]).unwrap();
        self.ack(expected);
    }
}
impl Drop for ExecChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn exec_child_binaries(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = dir.join("exec.c");
    let old = dir.join("old");
    let successor = dir.join("successor");
    std::fs::write(
        &source,
        r#"#include <unistd.h>
#include <string.h>
int main(int argc, char **argv) {
    char stage = argc > 1 && strcmp(argv[1], "next") == 0 ? 'N' : 'O';
    if (write(1, &stage, 1) != 1) return 2;
    char command;
    while (read(0, &command, 1) == 1) {
        if (command == 'f') {
            char *args[] = {"/proc/p11scope-missing-exec", 0};
            execv(args[0], args);
            if (write(1, "F", 1) != 1) return 3;
        } else if (command == 's' || command == 'c') {
            char *path = command == 's' ? argv[0] : argv[2];
            char *args[] = {path, "next", 0};
            execv(path, args);
            return 4;
        }
    }
    return 0;
}
"#,
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&old)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    // Waited-child copy: the child execs the successor on command 'c',
    // and an in-process copy would hold it open for writing across
    // concurrent forks.
    copy_executable_via_waited_child(&old, &successor);
    (old, successor)
}

fn runtime_call(
    c: &mut Consumer,
    io: &driver::Io,
    identities: &Option<TraceIdentityStore>,
    key: semantics::ProcessKey,
    session: u64,
) -> u64 {
    let ts = io.proof.test_time() + 1;
    io.proof.test_set_time(ts + 1);
    c.feed_with_tap(
        io.proof.test_events_domain(),
        [event(key, ts, session)],
        identities.as_ref().unwrap(),
        None,
        Some(&io.proof),
    );
    ts
}

// Catches successor renewal/publication bypassing the original view or
// waiting forever after an invalidated seed. The actual child exec and OS
// executable reads drive the production proof service and trace reducer;
// only native transport records/cookie/health reads use the existing seam.
#[test]
fn automatic_exec_retained_child_publishes_successor_trace_names() {
    let dir = tempfile::tempdir().unwrap();
    let (old_path, successor_path) = exec_child_binaries(dir.path());
    for command in *b"csf" {
        let mut child = ExecChild::start(&old_path, &successor_path);
        let pid = child.child.id();
        let scope = Scope::Pid(pid);
        let (mut engine, mut io, admission) = driver::os_pid_fixture(pid);
        io.cookie.set(Some(11));
        let proof = io.proof.clone();
        let old_key = semantics::ProcessKey::history(proof.test_events_domain().id(), 11, 0, pid);
        let mut identities = Some(TraceIdentityStore::new(proof.clone()));
        let mut c = Consumer::new(&proof);
        c.scope = scope;
        frame(&mut engine, &mut io, &mut identities);
        runtime_call(&mut c, &io, &identities, old_key, 1);
        frame(&mut engine, &mut io, &mut identities);
        driver::empty(&io);
        frame(&mut engine, &mut io, &mut identities);
        let old_ts = runtime_call(&mut c, &io, &identities, old_key, 2);
        let old_named = format!("exe=\"{}\" sess#", old_path.display());
        assert!(c.lines().last().unwrap().contains(&old_named));
        child.command(command, if command == b'f' { b'F' } else { b'N' });
        let next_path = if command == b'c' {
            &successor_path
        } else {
            &old_path
        };
        assert_eq!(
            std::fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
            *next_path
        );
        if command == b'f' {
            runtime_call(&mut c, &io, &identities, old_key, 3);
            assert!(c.lines().last().unwrap().contains(&old_named));
            assert!(driver::retains_view(&engine, &admission));
            assert_eq!(c.stdout, *c.file.as_ref().unwrap());
            assert_eq!(c.tracer.raw_calls(), 3);
            assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
            driver::retire_original_view(&mut engine);
            frame(&mut engine, &mut io, &mut identities);
            drop(identities);
            assert_eq!(proof.usage(), (0, 0), "failed exec releases reservations");
            continue;
        }
        let exec_ts = proof.test_time() + 1;
        proof.test_set_time(exec_ts + 1);
        driver::exec_pid(&io, pid, exec_ts, pid);
        let successor_key = semantics::ProcessKey {
            exec_id: 1,
            ..old_key
        };
        let early = runtime_call(&mut c, &io, &identities, successor_key, 3);
        assert!(!c.lines().last().unwrap().contains("exe=\""));
        let emitted = c.stdout.clone();
        frame(&mut engine, &mut io, &mut identities);
        assert_eq!(
            identities
                .as_ref()
                .unwrap()
                .lookup(successor_key, early)
                .path(),
            None,
            "old receipt cannot name the successor, including same-path exec"
        );
        runtime_call(&mut c, &io, &identities, successor_key, 4);
        frame(&mut engine, &mut io, &mut identities);
        driver::empty(&io);
        frame(&mut engine, &mut io, &mut identities);
        let useful = runtime_call(&mut c, &io, &identities, successor_key, 5);
        let named = format!("exe=\"{}\" sess#", next_path.display());
        let line = c.lines().last().unwrap().to_string();
        assert!(line.contains(&named), "{line}");
        assert!(line.contains(" C_OpenSession "), "{line}");
        assert_eq!(
            identities.as_ref().unwrap().lookup(old_key, useful).path(),
            old_path.to_str(),
            "historical proof keeps its original executable"
        );
        assert_eq!(
            identities
                .as_ref()
                .unwrap()
                .lookup(successor_key, early)
                .path(),
            None,
            "a fresh receipt cannot retroactively name the early call"
        );
        assert!(c.stdout.starts_with(&emitted));
        c.feed_with_tap(
            proof.test_events_domain(),
            [event(old_key, old_ts + 1, 6)],
            identities.as_ref().unwrap(),
            None,
            Some(&proof),
        );
        // The history gate rejects an older exec after observing the
        // successor, even while the immutable old receipt remains stored.
        let delayed = c.lines().last().unwrap().to_string();
        assert!(delayed.contains("Unknown executable"), "{delayed}");
        assert!(!delayed.contains(&named), "{delayed}");
        assert_eq!(c.stdout, *c.file.as_ref().unwrap());
        assert!(driver::retains_view(&engine, &admission));
        assert_eq!(c.tracer.raw_calls(), 6);
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 1);
        driver::retire_original_view(&mut engine);
        frame(&mut engine, &mut io, &mut identities);
        drop(identities);
        assert_eq!(proof.usage(), (0, 0), "all reservations return once");
    }
}

// Catches retroactive repair of emitted warm-up rows, inclusive S1 lookup,
// or naming before the producer actually transfers the verified receipt.
#[test]
fn cgroup_trace_bracket_warmup_rows_and_event_boundary_are_immutable() {
    let (mut engine, mut io) = driver::cgroup_fixture();
    let proof = io.proof.clone();
    let key =
        semantics::ProcessKey::history(proof.test_events_domain().id(), 11, 0, std::process::id());
    let mut identities = Some(TraceIdentityStore::new(proof.clone()));
    let mut c = Consumer::new(&proof);
    frame(&mut engine, &mut io, &mut identities);
    c.feed_with_tap(
        proof.test_events_domain(),
        [event(key, 99, 7)],
        identities.as_ref().unwrap(),
        None,
        Some(&proof),
    );
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(counts(&io), (0, 0, 0), "an old CALL is no lower witness");

    proof.test_set_time(102);
    io.cookie.set(Some(11));
    c.feed_with_tap(
        proof.test_events_domain(),
        [event(key, 101, 8)],
        identities.as_ref().unwrap(),
        None,
        Some(&proof),
    );
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(io.samples.get(), 1);
    assert_eq!(proof.test_time(), 106);
    c.feed_with_tap(
        proof.test_events_domain(),
        [event(key, 106, 9)],
        identities.as_ref().unwrap(),
        None,
        Some(&proof),
    );
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(identities.as_ref().unwrap().lookup(key, 107).path(), None);

    proof.test_set_time(115);
    c.feed_with_tap(
        proof.test_events_domain(),
        [event(key, 114, 10)],
        identities.as_ref().unwrap(),
        None,
        Some(&proof),
    );
    let warmup = c.stdout.clone();
    assert_eq!(c.lines().len(), 4);
    assert!(
        c.lines()
            .iter()
            .all(|line| line.contains("Unknown executable"))
    );
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(identities.as_ref().unwrap().lookup(key, 115).path(), None);
    proof.test_tick();
    driver::empty(&io);
    frame(&mut engine, &mut io, &mut identities);
    let store = identities.as_ref().unwrap();
    assert_eq!(store.lookup(key, 107).path(), Some("/owned/fixture"));
    assert_eq!(c.stdout, warmup, "publication emits and rewrites no row");

    c.feed(
        proof.test_events_domain(),
        [
            event(key, 101, 11),
            event(key, 106, 12),
            event(key, 107, 13),
            event(key, 116, 14),
        ],
        store,
        None,
    );
    assert!(c.stdout.starts_with(&warmup));
    assert_eq!(c.stdout, *c.file.as_ref().unwrap());
    assert_eq!(c.lines().len(), 8);
    assert_eq!(
        c.lines()
            .iter()
            .filter(|line| line.contains("Unknown executable"))
            .count(),
        6
    );
    assert_eq!(
        c.lines()
            .iter()
            .filter(|line| line.contains("exe=\"/owned/fixture\""))
            .count(),
        2
    );
    assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (8, 8));
    assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
}

// Catches a store-owned receipt losing accepted-key suppression or a full
// shared pool discarding the newer-key request rather than deferring it.
#[test]
fn cgroup_trace_bracket_store_ownership_defers_new_key_at_shared_capacity() {
    let (mut engine, mut io, receipt) = driver::cgroup_verified_engine();
    let key = receipt.key();
    let boundary = receipt.eligible_after_ns();
    let mut store = TraceIdentityStore::new(io.proof.clone());
    store.admit(receipt).unwrap();
    let mut identities = Some(store);
    let before = counts(&io);
    for _ in 0..3 {
        driver::calls(&io, io.proof.test_time() + 1, 11, 0);
        frame(&mut engine, &mut io, &mut identities);
    }
    assert_eq!(counts(&io), before, "stored same-key calls never resample");
    let full: Vec<_> = (0..16_383).map(|_| io.proof.reserve(0).unwrap()).collect();
    let request = io.proof.test_time() + 1;
    driver::calls(&io, request, 11, 1);
    io.proof.test_tick();
    for _ in 0..3 {
        frame(&mut engine, &mut io, &mut identities);
    }
    let newer = semantics::ProcessKey { exec_id: 1, ..key };
    assert_eq!(counts(&io), before);
    assert_eq!(io.proof.usage(), (16_384, 14));
    assert_eq!(
        identities.as_ref().unwrap().lookup(newer, request).path(),
        None
    );
    drop(full);
    for _ in 0..3 {
        frame(&mut engine, &mut io, &mut identities);
    }
    assert_eq!(
        io.samples.get(),
        1,
        "the request cannot witness its later registration"
    );
    assert_eq!(io.proof.usage(), (2, 14));
    driver::calls(&io, io.proof.test_time() + 1, 11, 1);
    for _ in 0..3 {
        frame(&mut engine, &mut io, &mut identities);
    }
    assert_eq!(io.samples.get(), 2);
    driver::calls(&io, io.proof.test_time() + 10, 11, 1);
    frame(&mut engine, &mut io, &mut identities);
    io.proof.test_tick();
    driver::empty(&io);
    frame(&mut engine, &mut io, &mut identities);
    let store = identities.as_ref().unwrap();
    assert_eq!(
        store.lookup(newer, io.proof.test_time()).path(),
        Some("/owned/fixture")
    );
    assert_eq!(store.lookup(key, boundary).path(), None);
    assert_eq!(
        store.lookup(key, boundary + 1).path(),
        Some("/owned/fixture")
    );
    assert_eq!(io.proof.usage(), (2, 28));
    drop(identities);
    assert_eq!(
        io.proof.usage(),
        (0, 0),
        "the store owns both accepted charges"
    );
    drop(engine);
    assert_eq!(io.proof.usage(), (0, 0));
}

// Catches a retired/reused view inheriting old sampling authority, or store
// teardown leaving a charged alias after a real redundant-key transfer.
#[test]
fn cgroup_trace_bracket_store_drop_after_retirement_and_alias_transfer() {
    let (mut engine, mut io, receipt) = driver::cgroup_verified_engine();
    let key = receipt.key();
    let boundary = receipt.eligible_after_ns();
    let mut store = TraceIdentityStore::new(io.proof.clone());
    store.admit(receipt).unwrap();
    let mut identities = Some(store);
    driver::retire_original_view(&mut engine);
    let before = counts(&io);
    driver::calls(&io, io.proof.test_time() + 1, 11, 1);
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(counts(&io), before);
    assert_eq!(io.proof.usage(), (1, 14));
    assert_eq!(
        identities
            .as_ref()
            .unwrap()
            .lookup(key, boundary + 1)
            .path(),
        Some("/owned/fixture")
    );

    driver::reopen_original_view(&mut engine);
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(io.proof.usage(), (2, 14));
    driver::calls(&io, io.proof.test_time() + 1, 11, 0);
    for _ in 0..3 {
        frame(&mut engine, &mut io, &mut identities);
    }
    assert_eq!(
        counts(&io),
        before,
        "a known key transfers interest without sample I/O"
    );
    assert_eq!(io.proof.usage(), (1, 14));
    drop(identities);
    assert_eq!(io.proof.usage(), (0, 0));
    let mut identities = Some(TraceIdentityStore::new(io.proof.clone()));
    for _ in 0..3 {
        frame(&mut engine, &mut io, &mut identities);
    }
    assert_eq!(
        io.proof.usage(),
        (1, 0),
        "drop removes accepted-key suppression"
    );
    let stale = io.proof.test_time();
    driver::calls(&io, stale, 11, 0);
    frame(&mut engine, &mut io, &mut identities);
    assert_eq!(
        counts(&io),
        before,
        "an old CALL cannot reuse admission authority"
    );
    driver::calls(&io, io.proof.test_time() + 1, 11, 0);
    for _ in 0..3 {
        frame(&mut engine, &mut io, &mut identities);
    }
    assert_eq!(
        io.samples.get(),
        2,
        "a fresh lower CALL can start a new proof"
    );
    driver::retire_original_view(&mut engine);
    assert_eq!(io.proof.usage(), (0, 0));
}

#[test]
fn trace_identity_all_reduction_routes_use_same_store() {
    assert_reduction_routes(fixture(), 20);
}

#[test]
fn cgroup_trace_bracket_all_reduction_routes_use_same_store() {
    assert_reduction_routes(cgroup_store_fixture(), 115);
}

fn assert_reduction_routes(
    (proof, key, identities): (ProofSession, semantics::ProcessKey, TraceIdentityStore),
    ts: u64,
) {
    // These are the actual ordinary/direct-quiesce/terminal poll helper,
    // the bounded Q helper, and the original-root-tail callback/reducer.
    for route in 0..5 {
        let mut c = Consumer::new(&proof);
        let ev = event(key, ts, 7);
        match route {
            0..=2 => c.feed(
                proof.test_events_domain(),
                [ev],
                &identities,
                match route {
                    0 => Some(1),
                    1 => Some(crate::events::LIVE_POLL_QUANTUM),
                    _ => None,
                },
            ),
            3 => {
                let mut drain = EventDrain::over_domain(
                    crate::events::root_fence_tests::source([ev]),
                    proof.test_events_domain(),
                );
                let stop = crate::events::event_drain_positions(&drain).producer;
                assert_eq!(
                    drain_trace_events_to_position(
                        &mut drain,
                        stop,
                        &mut c.remaining,
                        &mut c.state,
                        &mut c.tracker,
                        &c.scope,
                        &mut c.tracer,
                        Some(&identities),
                        #[cfg(feature = "h6-reexec-diagnostic")]
                        None,
                        &mut c.stdout,
                        &mut c.stdout_open,
                        &mut c.file
                    )
                    .unwrap(),
                    (0, false)
                );
            }
            4 => {
                let domain = proof.test_events_domain();
                let exit = OriginalRootExit::test_reaped(domain.clone());
                let mut tail = crate::events::OwnedRootTail::new(
                    exit,
                    Instant::now() + Duration::from_secs(1),
                );
                let mut drain =
                    EventDrain::over_domain(crate::events::root_fence_tests::source([ev]), domain);
                let mut write_error = None;
                drain.begin_root_tail(&mut tail).unwrap();
                drain
                    .poll_root_tail(&mut tail, 2, |ev| {
                        reduce_trace_event_with_identities(
                            key.domain,
                            (
                                &mut c.remaining,
                                &mut c.state,
                                &mut c.tracker,
                                &c.scope,
                                &mut c.tracer,
                            ),
                            Some(&identities),
                            #[cfg(feature = "h6-reexec-diagnostic")]
                            None,
                            (&mut c.stdout, &mut c.stdout_open, &mut c.file),
                            &mut write_error,
                            ev,
                        )
                    })
                    .unwrap();
                assert!(write_error.is_none());
                tail.complete().unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(c.tracer.raw_calls(), 1, "route {route}");
        assert_eq!(c.state.sessions().opened, 1, "route {route}");
        assert_eq!(
            c.state.semantic_evidence().semantic_history_drops,
            0,
            "route {route}"
        );
        c.assert_named(1);
    }
}

#[test]
fn trace_identity_closed_older_foreign_history_stays_unknown() {
    assert_rejected_history(fixture(), 20);
}

#[test]
fn cgroup_trace_bracket_closed_older_foreign_history_stays_unknown() {
    assert_rejected_history(cgroup_store_fixture(), 115);
}

// Catches receipt admission reopening closed history or accepting an older
// exec after that image was already rejected by the real reducer.
#[test]
fn cgroup_trace_bracket_receipt_cannot_repair_prior_history_rejection() {
    for closed in [false, true] {
        let (proof, receipt) = driver::cgroup_verified_fixture();
        let key = receipt.key();
        let mut identities = TraceIdentityStore::new(proof.clone());
        let mut c = Consumer::new(&proof);
        let first = if closed {
            key
        } else {
            semantics::ProcessKey { exec_id: 1, ..key }
        };
        c.feed(
            proof.test_events_domain(),
            [event(first, 115, 7)],
            &identities,
            None,
        );
        if closed {
            apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        }
        c.feed(
            proof.test_events_domain(),
            [event(key, 116, 8)],
            &identities,
            None,
        );
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 1);
        let rejected = c.stdout.clone();
        identities.admit(receipt).unwrap();
        assert_eq!(identities.lookup(key, 117).path(), Some("/owned/fixture"));
        c.feed(
            proof.test_events_domain(),
            [event(key, 117, 9)],
            &identities,
            None,
        );
        assert!(c.stdout.starts_with(&rejected));
        assert_eq!(c.stdout, *c.file.as_ref().unwrap());
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 2);
        assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 1));
        assert_eq!(c.lines().len(), 3);
        assert!(
            c.lines()
                .iter()
                .all(|line| line.contains("Unknown executable"))
        );
    }
}

fn assert_rejected_history(
    (proof, key, identities): (ProofSession, semantics::ProcessKey, TraceIdentityStore),
    ts: u64,
) {
    for case in 0..4 {
        let mut c = Consumer::new(&proof);
        c.feed(
            proof.test_events_domain(),
            [event(key, ts, 7)],
            &identities,
            None,
        );
        c.assert_named(1);
        let mut ev = event(key, ts + 2, 8);
        let mut domain = proof.test_events_domain();
        match case {
            0 => apply_confirmed_retirement(&mut c.tracker, &mut c.state, key),
            1 => {
                let mut newer = ev;
                newer.image.exec_id += 1;
                c.feed(domain.clone(), [newer], &identities, None);
            }
            2 => domain = EventsDomain::test_standin(key.domain + 1),
            3 => ev.image.task_cookie = 0,
            _ => unreachable!(),
        }
        c.feed(domain, [ev], &identities, None);
        assert!(
            c.lines().last().unwrap().contains("Unknown executable"),
            "case {case}"
        );
        assert_eq!(
            c.state.semantic_evidence().semantic_history_drops,
            1,
            "case {case}"
        );
        assert_eq!(
            identities.lookup(key, ts + 2).path(),
            Some("/owned/fixture"),
            "store alone never authorizes history"
        );
    }
}

#[test]
fn trace_identity_verified_exit_preserves_admissible_delayed_name() {
    let (proof, receipt) = driver::verified_exited_fixture();
    let key = receipt.key();
    let mut identities = TraceIdentityStore::new(proof.clone());
    identities.admit(receipt).unwrap();
    let mut c = Consumer::new(&proof);
    c.feed(
        proof.test_events_domain(),
        [event(key, 22, 7)],
        &identities,
        None,
    );
    assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
    assert_eq!(c.tracer.raw_calls(), 1);
    c.assert_named(1);
}

struct BrokenWriter(std::io::ErrorKind);
impl Write for BrokenWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(self.0))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn trace_identity_output_failure_and_limit_preserve_counts() {
    assert_output_failure_and_limit(fixture(), 20);
}

#[test]
fn cgroup_trace_bracket_output_failure_and_limit_preserve_counts() {
    assert_output_failure_and_limit(cgroup_store_fixture(), 115);
}

fn assert_output_failure_and_limit(
    (proof, key, identities): (ProofSession, semantics::ProcessKey, TraceIdentityStore),
    ts: u64,
) {
    let records = || (7..10).map(|s| event(key, ts + s, s));
    let mut c = Consumer::new(&proof);
    c.remaining = Some(1);
    c.feed(proof.test_events_domain(), records(), &identities, None);
    assert_eq!(c.remaining, Some(0));
    assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 3));
    c.assert_named(1);

    let mut c = Consumer::new(&proof);
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::events(records(), usize::MAX),
        proof.test_events_domain(),
    );
    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut c.remaining,
            &mut c.state,
            &mut c.tracker,
            &c.scope,
            &mut c.tracer,
        ),
        Some(&identities),
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (
            &mut BrokenWriter(io::ErrorKind::BrokenPipe),
            &mut c.stdout_open,
            &mut c.file,
        ),
        None,
    )
    .unwrap();
    assert!(!c.stdout_open);
    assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 3));
    assert_eq!(
        std::str::from_utf8(c.file.as_ref().unwrap())
            .unwrap()
            .lines()
            .count(),
        3
    );

    let mut c = Consumer::new(&proof);
    let mut drain = EventDrain::over_domain(
        ScriptedRecords::events(records(), usize::MAX),
        proof.test_events_domain(),
    );
    let error = drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut c.remaining,
            &mut c.state,
            &mut c.tracker,
            &c.scope,
            &mut c.tracer,
        ),
        Some(&identities),
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (
            &mut c.stdout,
            &mut c.stdout_open,
            &mut Some(BrokenWriter(io::ErrorKind::Other)),
        ),
        None,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("trace output"));
    assert_eq!((c.tracer.raw_calls(), c.state.sessions().opened), (3, 3));
    assert_eq!(drain.source().remaining(), 0);
}
