//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fanotify learn-drain tests (startup).
use super::*;

/// The startup arming composition drives a dense fixture through
/// the real production path — open, measure, bounded multi-slice
/// drive, adoption — with injected leaves and no fanotify group:
/// the 4100-mount table completes in exactly 2 slices with cursor
/// and gap preserved into the pending arming. Replacing the drive
/// with a single slice, or dropping the adoption, fails this twin.
/// (Unprivileged: dummy group fd, generated fixture, pure marks.)
#[test]
fn learn_startup_arming_composition_drives_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let table = write_task_mountinfo(dir.path(), "mountinfo", 4100, 30);
    let (learner, _channel, drive) = super::startup_arming(
        || {
            let dummy = std::fs::File::open("/dev/null").unwrap();
            Ok(std::os::fd::OwnedFd::from(dummy))
        },
        |_| (64, true),
        table,
        |_, _, point, _| marked(task_id_of(point), 8, 1),
    )
    .expect("arming succeeds on the fixture");
    assert_eq!(drive.slices, 2, "4086 + 14 across two charged slices");
    assert_eq!(drive.outcome.attempted, 4100);
    assert_eq!(drive.outcome.uncovered, 0);
    assert!(!drive.outcome.spent);
    assert_eq!(drive.outcome.resume_after, None);
    let pending = learner.pending.as_ref().expect("pending arming");
    assert_eq!(pending.covered.len(), 4100);
    assert!(
        !pending.initial_gap_owed,
        "full coverage owes no initial gap"
    );
    assert_eq!(
        pending.remark_cursor, None,
        "a wrapped rotation resets the first periodic cursor"
    );
    assert_eq!(pending.fionread_unit, 64);
    assert!(pending.fionread_exact);
    // The empty-coverage refusal keeps its exact typed shape
    // through the same composition: nothing marked, all counted.
    let table = write_task_mountinfo(dir.path(), "nomark", 10, 0);
    let absent = super::startup_arming(
        || {
            let dummy = std::fs::File::open("/dev/null").unwrap();
            Ok(std::os::fd::OwnedFd::from(dummy))
        },
        |_| (64, true),
        table,
        |_, _, _, _| unresolved(),
    );
    let Err(absent) = absent else {
        panic!("empty coverage must refuse startup");
    };
    assert_eq!(absent.reason, "no filesystem could be marked (10 skipped)");
}
/// A cancelled arming mark attempts nothing: with cancel set, even
/// an openable directory resolves to nothing (the group is never
/// touched); with cancel clear, the same directory resolves through
/// the attempted mark. Flipping the branch fails this twin.
/// (Unprivileged: dummy group fd, real tempdir.)
#[test]
fn learn_cancel_aware_mark_short_circuits_on_cancel() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let point = dir.path().join("sub");
    std::fs::create_dir(&point).unwrap();
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let cancel = AtomicBool::new(true);
    let cut = super::cancel_aware_mark(&cancel, &group, &point, &[]);
    assert_eq!(
        cut,
        super::MarkOutcome {
            resolved: None,
            marked: None,
        },
        "a cancelled mark resolves nothing"
    );
    cancel.store(false, Ordering::Release);
    let tried = super::cancel_aware_mark(&cancel, &group, &point, &[]);
    assert!(
        tried.resolved.is_some(),
        "an uncancelled mark opens and resolves: {tried:?}"
    );
    assert!(
        tried.marked.is_none(),
        "the dummy group cannot take the mark: {tried:?}"
    );
}
/// Production startup selects the live inputs: the observer's own
/// mount table, and the real group opener — without the grant the
/// real `start()` fails closed with the stable fanotify_init
/// refusal prefix (it only ever proceeds with privileges). Pointing
/// startup anywhere else, or swapping the opener, fails this twin.
/// (Unprivileged in the named gate; root truthfully proceeds.)
#[test]
fn learn_production_startup_leaves_select_live_inputs() {
    assert_eq!(
        super::production_mountinfo_path(),
        std::path::PathBuf::from("/proc/self/mountinfo")
    );
    // The refusal site and shape are stable (`fanotify_init`
    // failed); only the trailing OS errno text varies by
    // kernel/libc/seccomp, so the twin pins the prefix.
    match super::FileLearner::start() {
        Err(absent) => assert!(
            absent.reason.starts_with("fanotify_init failed: "),
            "missing grant fails closed at group open: {}",
            absent.reason
        ),
        Ok(_) => {
            // SAFETY: geteuid takes no arguments and always succeeds.
            let root = unsafe { libc::geteuid() } == 0;
            assert!(root, "startup proceeds only with the grant");
        }
    }
}
/// Static guard over the two thin production wrapper selections no
/// unprivileged test can execute: `FileLearner::start` must route
/// its mount-table path through `production_mountinfo_path()` (never
/// an inline literal), and `begin_drain` must run `drain_loop`
/// (never a substitute body). Swapping either selection fails this
/// twin; the privileged live cells plus the 4100-mount live run
/// execute both selections behaviorally. (Unprivileged: reads its
/// own production source like `resume_io_sites_admit_every_syscall`.)
#[test]
fn learn_production_wrappers_select_pinned_leaves() {
    let production = crate::test_support::split_sources::production("src/fanotify.rs");
    let start_at = production
        .find("pub(crate) fn start()")
        .expect("FileLearner::start exists");
    let begin_at = production
        .find("pub(crate) fn begin_drain(&mut self)")
        .expect("begin_drain exists");
    let with_at = production
        .find("fn begin_drain_with(")
        .expect("begin_drain_with exists");
    assert!(
        start_at < begin_at && begin_at < with_at,
        "impl order assumed by the guard"
    );
    let start_body = &production[start_at..begin_at];
    let begin_body = &production[begin_at..with_at];
    assert!(
        start_body.contains("production_mountinfo_path()"),
        "start routes its table path through the pinned leaf"
    );
    assert!(
        !start_body.contains("/proc/self/mountinfo"),
        "no inline table literal in start"
    );
    assert!(
        begin_body.contains("begin_drain_with(drain_loop)"),
        "begin_drain runs the real drain loop"
    );
}
/// The driver stops between slices once cancelled, preserving the
/// partial rotation: covered mounts stay covered, the cursor points
/// at the last offer, and the remainder counts uncovered with the
/// spent flag set. (Unprivileged: generated fixture.)
#[test]
fn learn_startup_drive_stops_between_slices_on_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let table = write_task_mountinfo(dir.path(), "mountinfo", 4100, 30);
    let driven = super::drive_startup_slices(
        &table,
        |point, _| marked(task_id_of(point), 8, 1),
        || true,
    );
    assert_eq!(driven.slices, 1, "cancel stops after the first slice");
    assert_eq!(driven.outcome.attempted, 4086);
    assert_eq!(driven.outcome.covered.len(), 4086);
    assert_eq!(driven.outcome.uncovered, 14);
    assert!(driven.outcome.spent);
    assert_eq!(
        driven.outcome.resume_after,
        Some(std::path::PathBuf::from("/mnt/m4136"))
    );
    assert!(!driven.outcome.table_gap);
}
/// The drain handoff preserves the startup cursor, gap and
/// FIONREAD unit: the pending arming splits into the drain's owned
/// inputs without dropping any field. (Unprivileged: dummy group.)
#[test]
fn learn_drain_handoff_preserves_cursor() {
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let covered: std::collections::BTreeSet<super::MountIdentity> =
        [mnt(51, 8, 1)].into_iter().collect();
    let pending = super::PendingArming {
        group,
        tx,
        covered: covered.clone(),
        initial_gap_owed: true,
        remark_cursor: Some(std::path::PathBuf::from("/mnt/m4136")),
        fionread_unit: 96,
        fionread_exact: false,
    };
    // The borrowed constructor preserves every field.
    let borrowed = super::RemarkState::from_pending(&pending);
    assert_eq!(borrowed.covered, covered);
    assert_eq!(
        borrowed.cursor,
        Some(std::path::PathBuf::from("/mnt/m4136")),
        "the drain resumes where the startup stopped"
    );
    assert!(borrowed.gap_owed, "the startup gap carries into the drain");
    // The owned split moves the same fields plus the FIONREAD unit.
    let (_group, _tx, remark, fionread) = super::drain_args_from_pending(pending);
    assert_eq!(remark, borrowed, "the owned split matches the borrow");
    assert_eq!(
        fionread,
        super::FionreadUnit {
            bytes: 96,
            exact: false
        },
        "the FIONREAD unit carries exactly"
    );
}
/// The begin-drain composition hands the pending arming to the
/// drain body exactly: a recorder drain receives the covered set,
/// cursor, gap, FIONREAD unit, and production knobs the pending
/// arming carried, and a second call is a no-op. Zeroing any
/// handoff field, skipping the split, or swapping the knobs fails
/// this twin. (Unprivileged: dummy group fd, the recorder thread is
/// joined.)
#[test]
fn learn_begin_drain_handoff_reaches_drain() {
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    let covered: std::collections::BTreeSet<super::MountIdentity> =
        [mnt(51, 8, 1)].into_iter().collect();
    let mut learner = super::FileLearner {
        state: std::sync::Arc::new(super::LearnShutdownState::default()),
        thread: None,
        pending: Some(super::PendingArming {
            group,
            tx,
            covered: covered.clone(),
            initial_gap_owed: true,
            remark_cursor: Some(std::path::PathBuf::from("/mnt/m4136")),
            fionread_unit: 96,
            fionread_exact: false,
        }),
    };
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    learner
        .begin_drain_with(move |_group, _tx, _state, remark, fionread, deps| {
            seen_tx.send((remark, fionread, deps)).unwrap();
        })
        .expect("drain begins");
    assert!(learner.thread.is_some(), "the drain thread exists");
    assert!(learner.pending.is_none(), "pending is consumed");
    let (remark, fionread, deps) = seen_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the recorder drain ran");
    assert_eq!(remark.covered, covered);
    assert_eq!(
        remark.cursor,
        Some(std::path::PathBuf::from("/mnt/m4136")),
        "the drain resumes where the startup stopped"
    );
    assert!(remark.gap_owed, "the startup gap carries into the drain");
    assert_eq!(
        fionread,
        super::FionreadUnit {
            bytes: 96,
            exact: false
        }
    );
    // The production knobs arrive exactly: live table, 30 s period,
    // 200 ms polls, and a spawner that runs the boxed job given.
    assert_eq!(
        deps.mountinfo,
        std::path::PathBuf::from("/proc/self/mountinfo")
    );
    assert_eq!(deps.remark_period, std::time::Duration::from_secs(30));
    assert_eq!(deps.poll_timeout_ms, 200);
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(
        std::os::unix::io::OwnedFd::from(dummy),
    )));
    let prev = std::collections::BTreeSet::new();
    let mut pending = None;
    let expected = super::MarkPassOutcome {
        covered: [mnt(51, 8, 1)].into_iter().collect(),
        uncovered: 1,
        attempted: 1,
        spent: false,
        resume_after: None,
        table_gap: false,
    };
    let job: super::BoxedRemarkJob = Box::new({
        let expected = expected.clone();
        move |_, _| expected.clone()
    });
    assert!((deps.spawner)(&shared, &prev, &mut pending, job));
    let gate = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let landed = loop {
        if let Some(outcome) = super::adopt_remark_result(&prev, &mut pending) {
            break outcome;
        }
        assert!(std::time::Instant::now() < gate, "the job never lands");
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    assert_eq!(landed, expected, "the received spawner runs its job");
    // Idempotent: a second begin runs no drain body.
    learner
        .begin_drain_with(|_, _, _, _, _, _| panic!("must not run again"))
        .expect("second begin ok");
    assert!(
        !learner.shutdown_and_join_pumping(|| {}),
        "a quiet recorder drain loses no tail"
    );
    // Nothing pending: begin is a no-op without spawning.
    let mut empty = super::FileLearner {
        state: std::sync::Arc::new(super::LearnShutdownState::default()),
        thread: None,
        pending: None,
    };
    empty
        .begin_drain_with(|_, _, _, _, _, _| panic!("nothing pending"))
        .expect("empty begin ok");
    assert!(empty.thread.is_none());
}
/// The remark state adopts landed results exactly: the next covered
/// set, the next cursor, and the gap OR-ed (once owed, always
/// owed). A spawn failure owes the gap. Dropping any update fails.
/// (Unprivileged: constructed outcomes.)
#[test]
fn learn_remark_state_adopts_cursor_and_gap() {
    let covered: std::collections::BTreeSet<super::MountIdentity> =
        [mnt(51, 8, 1)].into_iter().collect();
    let mut state = super::RemarkState {
        covered: covered.clone(),
        cursor: Some(std::path::PathBuf::from("/mnt/m4136")),
        gap_owed: false,
    };
    assert_eq!(
        state.resume_for_next(),
        Some(std::path::Path::new("/mnt/m4136")),
        "the next pass resumes after the cursor"
    );
    // A landed pass with a gap adopts every field.
    let next: std::collections::BTreeSet<super::MountIdentity> =
        [mnt(51, 8, 1), mnt(52, 8, 1)].into_iter().collect();
    state.adopt(super::MarkPassOutcome {
        covered: next.clone(),
        uncovered: 1,
        attempted: 14,
        spent: false,
        resume_after: None,
        table_gap: false,
    });
    assert_eq!(state.covered, next);
    assert_eq!(state.cursor, None, "a wrapped pass resets the cursor");
    assert!(state.gap_owed, "one uncovered owes the gap");
    assert_eq!(state.resume_for_next(), None);
    // A clean pass keeps the gap owed (OR, never cleared).
    state.adopt(super::MarkPassOutcome {
        covered: next.clone(),
        uncovered: 0,
        attempted: 0,
        spent: false,
        resume_after: None,
        table_gap: false,
    });
    assert!(state.gap_owed, "the gap stays owed once filed");
    // A spent pass adopts its cursor (not None, not the old one).
    let mut spent = super::RemarkState {
        covered: std::collections::BTreeSet::new(),
        cursor: None,
        gap_owed: false,
    };
    spent.adopt(super::MarkPassOutcome {
        covered: next.clone(),
        uncovered: 14,
        attempted: 4086,
        spent: true,
        resume_after: Some(std::path::PathBuf::from("/mnt/m4136")),
        table_gap: false,
    });
    assert_eq!(
        spent.cursor,
        Some(std::path::PathBuf::from("/mnt/m4136")),
        "a spent pass resumes after its last offer"
    );
    assert!(spent.gap_owed);
    // A spawn failure owes the gap even with no outcome.
    let mut fresh = super::RemarkState {
        covered: next,
        cursor: None,
        gap_owed: false,
    };
    fresh.note_spawn_failure();
    assert!(fresh.gap_owed, "an unstarted pass leaves coverage unproven");
}
/// The remark state's periodic slice spends the shared production
/// allowance and resumes after the state's cursor: with an empty
/// covered set it bounds the 4100-mount table exactly like the
/// startup slice, and with the first slice's cursor it completes
/// the tail. An unlimited budget or a reset cursor fails.
/// (Unprivileged: generated fixture, injected marks.)
#[test]
fn learn_remark_state_slice_uses_cursor_and_finite_budget() {
    let lines = |count: u64| -> String {
        let mut text = String::new();
        for id in 51..51 + count {
            let mut line = format!("{id} 23 8:1 / /mnt/m{id} rw,relatime - ext4 /dev/sda1 rw");
            while line.len() < 99 {
                line.push(' ');
            }
            line.push('\n');
            assert_eq!(line.len(), 100);
            text.push_str(&line);
        }
        text
    };
    fn id_of(point: &std::path::Path) -> u64 {
        point
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix('m'))
            .and_then(|id| id.parse().ok())
            .expect("fixture points carry their mount id")
    }
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big");
    std::fs::write(&big, lines(4100)).unwrap();
    // Empty state bounds the table: the production allowance is
    // finite, not unlimited (which would attempt all 4100). Each
    // mark resolves to its own mount's identity (distinct).
    let empty = super::RemarkState {
        covered: std::collections::BTreeSet::new(),
        cursor: None,
        gap_owed: false,
    };
    let prev = empty.covered.clone();
    let first = empty.run_slice_for_prev(&big, &prev, |point, _| marked(id_of(point), 8, 1));
    assert_eq!(
        first.attempted, 4086,
        "the periodic spends the finite allowance"
    );
    assert_eq!(first.uncovered, 14);
    assert!(first.spent);
    assert_eq!(
        first.resume_after,
        Some(std::path::PathBuf::from("/mnt/m4136"))
    );
    // The adopted cursor completes the tail through the state's
    // explicit-previous slice (the spawn's snapshot path).
    let mut state = empty;
    state.adopt(first);
    assert_eq!(
        state.resume_for_next(),
        Some(std::path::Path::new("/mnt/m4136"))
    );
    assert_eq!(state.covered.len(), 4086, "the head marks distinctly");
    assert!(state.gap_owed, "14 unattempted owes the gap");
    let prev = state.covered.clone();
    let second = state.run_slice_for_prev(&big, &prev, |point, _| marked(id_of(point), 8, 1));
    assert_eq!(second.attempted, 14, "the resume offers the tail only");
    assert_eq!(second.uncovered, 0);
    assert!(!second.spent);
    assert_eq!(second.resume_after, None);
    assert_eq!(second.covered.len(), 4100, "head retained plus tail marked");
    // A failed head (nothing retained) proves the cursor is used:
    // with the cursor the head counts without offers and the tail
    // attempts; resetting the cursor to None would re-spend the
    // allowance on the failed head and never reach the tail.
    let failed_head = super::RemarkState {
        covered: std::collections::BTreeSet::new(),
        cursor: Some(std::path::PathBuf::from("/mnt/m4136")),
        gap_owed: true,
    };
    let prev = failed_head.covered.clone();
    let resumed = failed_head.run_slice_for_prev(&big, &prev, |point, _| {
        let id = id_of(point);
        if id <= 4136 {
            failed(id, 8, 1)
        } else {
            marked(id, 8, 1)
        }
    });
    assert_eq!(resumed.attempted, 14, "only the tail is offered");
    assert_eq!(resumed.uncovered, 4086, "the failed head counts once");
    assert!(!resumed.spent);
    assert_eq!(resumed.covered.len(), 14, "only the tail marks");
}
/// The production spawner runs the boxed job it is given on a
/// helper thread: a canned job lands its exact outcome through the
/// pending slot. Substituting any other job fails this twin.
/// (Unprivileged: dummy shared slot, no mounts touched.)
#[test]
fn learn_production_spawner_runs_boxed_job() {
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(group)));
    let prev = std::collections::BTreeSet::new();
    let mut pending = None;
    let expected = super::MarkPassOutcome {
        covered: [mnt(51, 8, 1)].into_iter().collect(),
        uncovered: 3,
        attempted: 4,
        spent: true,
        resume_after: Some(std::path::PathBuf::from("/mnt/m9")),
        table_gap: false,
    };
    let job: super::BoxedRemarkJob = Box::new(move |_, _| expected.clone());
    assert!(super::production_remark_spawner(
        &shared,
        &prev,
        &mut pending,
        job
    ));
    assert!(pending.is_some(), "the pass stays in flight");
    let gate = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let landed = loop {
        if let Some(outcome) = super::adopt_remark_result(&prev, &mut pending) {
            break outcome;
        }
        assert!(std::time::Instant::now() < gate, "the job never lands");
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    assert_eq!(
        landed,
        super::MarkPassOutcome {
            covered: [mnt(51, 8, 1)].into_iter().collect(),
            uncovered: 3,
            attempted: 4,
            spent: true,
            resume_after: Some(std::path::PathBuf::from("/mnt/m9")),
            table_gap: false,
        }
    );
    assert!(pending.is_none());
}
/// Drives the real drain loop end to end with a scripted spawner:
/// every spawn runs the real production job on the fixture
/// (recorded for exact budget and cursor counts) and feeds a
/// scripted outcome evolving the adopted state, while the sends are
/// collected. The first adoption send precedes the second spawn
/// (prompt every-tick adoption, ~50ms after the first spawn with
/// the next spawn ~500ms out — wall-clock polls force both sides);
/// each spawn is built from the adopted state; the gap is sent
/// exactly once. Dropping either adopt call in the loop, or
/// building the periodic job with the wrong budget or cursor,
/// fails this twin. (Unprivileged: pipe group fd, generated
/// fixture, synchronous scripted spawner; waits are bounded and
/// every decision compares exact typed records.)
#[test]
fn learn_drain_loop_adopts_and_threads_periodic() {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct RecordedJob {
        prev_len: usize,
        attempted: usize,
        uncovered: usize,
        spent: bool,
        covered_len: usize,
    }
    struct Script {
        spawns: Vec<RecordedJob>,
    }
    let dir = tempfile::tempdir().unwrap();
    let table = write_task_mountinfo(dir.path(), "mountinfo", 4100, 30);
    // Scripted outcomes evolve the adopted state with fixture
    // identities: S1 covers the head and stops at the tail cursor
    // with a gap; S2 completes cleanly; steady after.
    let head: std::collections::BTreeSet<super::MountIdentity> =
        (51..4137u64).map(|id| mnt(id, 8, 1)).collect();
    let full: std::collections::BTreeSet<super::MountIdentity> =
        (51..4151u64).map(|id| mnt(id, 8, 1)).collect();
    let scripted_one = super::MarkPassOutcome {
        covered: head,
        uncovered: 14,
        attempted: 4086,
        spent: true,
        resume_after: Some(std::path::PathBuf::from("/mnt/m4136")),
        table_gap: false,
    };
    let scripted_rest = super::MarkPassOutcome {
        covered: full,
        uncovered: 0,
        attempted: 14,
        spent: false,
        resume_after: None,
        table_gap: false,
    };
    let script = Arc::new(Mutex::new(Script { spawns: vec![] }));
    let spawner_script = Arc::clone(&script);
    let spawner: Box<super::RemarkSpawner> = Box::new(
        move |shared: &Arc<Mutex<Option<std::os::unix::io::OwnedFd>>>,
              prev: &std::collections::BTreeSet<super::MountIdentity>,
              pending: &mut Option<std::sync::mpsc::Receiver<super::MarkPassOutcome>>,
              job: super::BoxedRemarkJob|
              -> bool {
            let outcome = job(shared.clone(), prev.clone());
            let mut script = spawner_script.lock().unwrap();
            script.spawns.push(RecordedJob {
                prev_len: prev.len(),
                attempted: outcome.attempted,
                uncovered: outcome.uncovered,
                spent: outcome.spent,
                covered_len: outcome.covered.len(),
            });
            let fed = if script.spawns.len() == 1 {
                scripted_one.clone()
            } else {
                scripted_rest.clone()
            };
            let (tx, rx) = std::sync::mpsc::channel();
            tx.send(fed).unwrap();
            *pending = Some(rx);
            true
        },
    );
    let deps = super::DrainDeps {
        spawner,
        mountinfo: table,
        remark_period: Duration::from_millis(500),
        poll_timeout_ms: 50,
    };
    let (group, _pipe_write) = pipe_group();
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let state = Arc::new(super::LearnShutdownState::default());
    let _stop = StopDrainOnDrop(Arc::clone(&state));
    let remark = super::RemarkState {
        covered: std::collections::BTreeSet::new(),
        cursor: None,
        gap_owed: false,
    };
    let fionread = super::FionreadUnit {
        bytes: 32,
        exact: true,
    };
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let drain_state = Arc::clone(&state);
    let handle = std::thread::Builder::new()
        .name("test-drain-sync".to_string())
        .spawn(move || {
            super::drain_loop(group, tx, drain_state, remark, fionread, deps);
            let _ = done_tx.send(());
        })
        .unwrap();
    // Gate on the first spawn (event-driven, immune to thread
    // startup lag), then prove the adoption send precedes the
    // second spawn: intact, the send lands one tick (~50ms) after
    // the spawn and the next spawn is a full period (~500ms) out,
    // both forced by wall-clock poll timeouts; without the
    // every-tick adopt, nothing is sent until that next due tick.
    let gate = Instant::now() + Duration::from_secs(30);
    while script.lock().unwrap().spawns.is_empty() {
        assert!(Instant::now() < gate, "first spawn never captured");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(250));
    let first = rx.try_recv().expect("the first adoption is sent promptly");
    assert!(matches!(first, super::LearnMsg::Unavailable));
    assert_eq!(
        script.lock().unwrap().spawns.len(),
        1,
        "the send precedes the second spawn"
    );
    // Let the rhythm run two more spawns, then stop and join.
    let gate = Instant::now() + Duration::from_secs(30);
    while script.lock().unwrap().spawns.len() < 3 {
        assert!(Instant::now() < gate, "three spawns never captured");
        std::thread::sleep(Duration::from_millis(1));
    }
    state
        .shutdown
        .store(true, std::sync::atomic::Ordering::Release);
    done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("drain exits on shutdown");
    handle.join().unwrap();
    // Exact recorded production jobs: finite budget on the head,
    // cursor threading on the tail, full retain at steady state.
    // (A fourth spawn may slip in before the stop lands; it runs
    // the steady state and sends nothing.)
    let script = script.lock().unwrap();
    assert!(script.spawns.len() >= 3);
    let (first, second, third) = (&script.spawns[0], &script.spawns[1], &script.spawns[2]);
    assert_eq!(first.prev_len, 0);
    assert_eq!(
        first.attempted, 4086,
        "the spawn spends the finite allowance"
    );
    assert_eq!(first.uncovered, 4100);
    assert!(first.spent);
    assert_eq!(first.covered_len, 0, "failing-open marks retain nothing");
    assert_eq!(
        second.prev_len, 4086,
        "the second spawn builds on the adoption"
    );
    assert_eq!(second.attempted, 14, "the resume offers the tail only");
    assert_eq!(second.uncovered, 14);
    assert!(!second.spent);
    assert_eq!(second.covered_len, 4086);
    assert_eq!(third.prev_len, 4100);
    assert_eq!(third.attempted, 0, "full coverage retains for free");
    assert_eq!(third.uncovered, 0);
    assert!(!third.spent);
    // Exactly one gap send, already consumed above; nothing further.
    assert!(rx.try_recv().is_err(), "the gap is sent exactly once");
    drop(_pipe_write);
}
/// The drain adopts a re-mark result that lands between its
/// every-tick adopt and the spawn check, then spawns from the
/// adopted state instead of filing a false gap: an async helper
/// lands a scripted outcome mid-poll-window of a due tick (500ms
/// into a 1000ms window — wall-clock polls force both margins).
/// Skipping the pre-spawn adopt leaves the spawn refused and
/// unrecorded, failing this twin. (Unprivileged: pipe group fd,
/// small generated fixture, one async landing.)
#[test]
fn learn_drain_loop_adopts_before_spawn() {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct RecordedJob {
        prev_len: usize,
        attempted: usize,
        uncovered: usize,
        proceeded: bool,
    }
    let dir = tempfile::tempdir().unwrap();
    let table = write_task_mountinfo(dir.path(), "mountinfo", 10, 0);
    // The mid-window landing: nothing retained yet, the cursor past
    // the fifth mount, a gap owed.
    let landed = super::MarkPassOutcome {
        covered: std::collections::BTreeSet::new(),
        uncovered: 6,
        attempted: 5,
        spent: true,
        resume_after: Some(std::path::PathBuf::from("/mnt/m55")),
        table_gap: false,
    };
    let recorded: Arc<Mutex<Vec<RecordedJob>>> = Arc::new(Mutex::new(vec![]));
    let recorder = Arc::clone(&recorded);
    let spawner: Box<super::RemarkSpawner> = Box::new(
        move |shared: &Arc<Mutex<Option<std::os::unix::io::OwnedFd>>>,
              prev: &std::collections::BTreeSet<super::MountIdentity>,
              pending: &mut Option<std::sync::mpsc::Receiver<super::MarkPassOutcome>>,
              job: super::BoxedRemarkJob|
              -> bool {
            // Faithful refusal like production: a pending pass
            // starts nothing.
            if pending.is_some() {
                recorder.lock().unwrap().push(RecordedJob {
                    prev_len: prev.len(),
                    attempted: 0,
                    uncovered: 0,
                    proceeded: false,
                });
                return false;
            }
            // The first spawn installs the async landing; later
            // spawns run the real job synchronously and feed
            // nothing, so the only send in this twin is the
            // landing gap from the pre-spawn adopt.
            if !recorder.lock().unwrap().is_empty() {
                let outcome = job(shared.clone(), prev.clone());
                let mut recorded = recorder.lock().unwrap();
                recorded.push(RecordedJob {
                    prev_len: prev.len(),
                    attempted: outcome.attempted,
                    uncovered: outcome.uncovered,
                    proceeded: true,
                });
                return true;
            }
            recorder.lock().unwrap().push(RecordedJob {
                prev_len: prev.len(),
                attempted: 0,
                uncovered: 0,
                proceeded: true,
            });
            let (tx, rx) = std::sync::mpsc::channel();
            *pending = Some(rx);
            // The install runs at the end of a due tick; the next
            // tick polls for 1000ms, so landing 500ms out hits the
            // middle of that window — strictly after its every-tick
            // adopt and strictly before its pre-spawn adopt.
            let landed = landed.clone();
            std::thread::Builder::new()
                .name("test-landing".to_string())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(500));
                    let _ = tx.send(landed);
                })
                .unwrap();
            true
        },
    );
    let deps = super::DrainDeps {
        spawner,
        mountinfo: table,
        remark_period: Duration::from_millis(250),
        poll_timeout_ms: 1000,
    };
    let (group, _pipe_write) = pipe_group();
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let state = Arc::new(super::LearnShutdownState::default());
    let _stop = StopDrainOnDrop(Arc::clone(&state));
    let remark = super::RemarkState {
        covered: std::collections::BTreeSet::new(),
        cursor: None,
        gap_owed: false,
    };
    let fionread = super::FionreadUnit {
        bytes: 32,
        exact: true,
    };
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let drain_state = Arc::clone(&state);
    let handle = std::thread::Builder::new()
        .name("test-drain-race".to_string())
        .spawn(move || {
            super::drain_loop(group, tx, drain_state, remark, fionread, deps);
            let _ = done_tx.send(());
        })
        .unwrap();
    // The async landing is adopted before the next spawn: that
    // spawn is captured with the adopted (empty, cursor) state and
    // offers only the five mounts past the cursor. Without the
    // pre-spawn adopt the spawn is refused and never recorded.
    let gate = Instant::now() + Duration::from_secs(30);
    loop {
        let calls = recorded.lock().unwrap().len();
        if calls >= 2 {
            break;
        }
        assert!(Instant::now() < gate, "second spawn never captured");
        std::thread::sleep(Duration::from_millis(1));
    }
    // The spawn under test ran (its adopt consumed the landing, so
    // no refusal blocks it); the assertions below pin what it ran
    // with. A dropped adopt instead silently discards the consumed
    // landing and its send never fires.
    assert!(
        recorded.lock().unwrap()[1].proceeded,
        "adoption lets the spawn proceed"
    );
    // The adoption send precedes its spawn in program order (same
    // tick, earlier lines), so it is already buffered here; if the
    // pre-spawn send were dropped, nothing arrives until a later
    // tick adopts again.
    let first = rx.try_recv().expect("the adoption send precedes its spawn");
    assert!(matches!(first, super::LearnMsg::Unavailable));
    state
        .shutdown
        .store(true, std::sync::atomic::Ordering::Release);
    done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("drain exits on shutdown");
    handle.join().unwrap();
    let recorded = recorded.lock().unwrap();
    assert!(
        recorded.len() >= 2,
        "install plus at least one spawn after adoption"
    );
    let job = &recorded[1];
    assert_eq!(job.prev_len, 0, "the adopted covered set is empty");
    assert_eq!(job.attempted, 5, "only the tail past the cursor is offered");
    assert_eq!(job.uncovered, 10, "head counted plus tail failing-open");
    assert!(
        rx.try_recv().is_err(),
        "exactly the landing gap is sent, already consumed above"
    );
    drop(_pipe_write);
}
