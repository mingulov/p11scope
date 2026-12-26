//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fanotify learn-drain tests (tail).
use super::*;

/// A tail whose snapshot cannot be read is given up and counted as
/// `other`: without the snapshot nothing can be accounted.
/// (Unprivileged: fd -1 fails `FIONREAD`; the read must not run.)
#[test]
fn learn_tail_fionread_failure_is_counted_as_other() {
    use std::sync::atomic::Ordering;
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: -1,
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    let done = super::drain_final_tail_with(-1, &mut ctx, &mut buf, |_, _| {
        panic!("no snapshot means no read");
    });
    assert!(!done, "an unreadable snapshot gives up the tail");
    assert_eq!(
        state.loss_other.load(Ordering::Acquire),
        1,
        "the snapshot failure attributes to other"
    );
}
/// A drain thread that panicked counts as `other` at the join: the
/// report files the lost tail and the telemetry names the panic.
/// (Unprivileged: a learner assembled around a panicking thread,
/// never started. The child panic prints, as panics do.)
#[test]
fn learn_panicked_drain_join_is_counted_as_other() {
    use std::sync::atomic::Ordering;
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = std::thread::Builder::new()
        .name("p11scope-learn-panic-twin".to_string())
        .spawn(move || {
            drop(done_tx);
            panic!("twin drain panic");
        })
        .unwrap();
    let mut learner = super::FileLearner {
        state: std::sync::Arc::clone(&state),
        thread: Some(super::LearnerThread {
            handle,
            done: done_rx,
        }),
        pending: None,
    };
    assert!(
        learner.shutdown_and_join_pumping(|| {}),
        "a panicked drain files the lost tail"
    );
    assert_eq!(
        state.loss_other.load(Ordering::Acquire),
        1,
        "the panic attributes to other"
    );
}
/// A panicked drain counts once even when both the join and the
/// engine's disconnect path observe it: the first attributes to
/// `other`, the second finds it already filed. (Unprivileged: a
/// panicking join followed by the engine funnel on the same state.)
#[test]
fn learn_panicked_drain_counts_once_across_join_and_disconnect() {
    use std::sync::atomic::Ordering;
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = std::thread::Builder::new()
        .name("p11scope-learn-panic-once-twin".to_string())
        .spawn(move || {
            drop(done_tx);
            panic!("twin drain panic for the once count");
        })
        .unwrap();
    let mut learner = super::FileLearner {
        state: std::sync::Arc::clone(&state),
        thread: Some(super::LearnerThread {
            handle,
            done: done_rx,
        }),
        pending: None,
    };
    assert!(
        learner.shutdown_and_join_pumping(|| {}),
        "a panicked drain files the lost tail"
    );
    learner.note_other_loss();
    assert_eq!(
        state.loss_other.load(Ordering::Acquire),
        1,
        "the join panic plus the disconnect funnel count once"
    );
}
/// The probe decision accepts the snapshot only for exactly one
/// record it fits inside: 24-in-32 (a pre-`68615158c12d` kernel)
/// and 32-in-32 (a newer one). Anything else — no snapshot, a
/// failed or short read, several records, a snapshot larger than
/// the record — falls back to the 24-byte header, the smaller
/// unit, which only ever over-counts. (Unprivileged: pure over
/// synthetic bytes.)
#[test]
fn learn_fionread_unit_accepts_only_a_single_record_probe() {
    let one = synthetic_open_record();
    let mut two = Vec::from(one);
    two.extend_from_slice(&one);
    assert_eq!(
        super::fionread_unit_from_probe(Some(24), 32, &one),
        (24, true),
        "a 24-byte snapshot for one 32-byte record is the old unit"
    );
    assert_eq!(
        super::fionread_unit_from_probe(Some(32), 32, &one),
        (32, true),
        "a 32-byte snapshot for one 32-byte record is the new unit"
    );
    for (snapshot, got, buf, why) in [
        (None, 32, one.as_slice(), "no snapshot"),
        (Some(24), -1, one.as_slice(), "a failed read"),
        (Some(24), 0, one.as_slice(), "an empty read"),
        (Some(0), 32, one.as_slice(), "an empty snapshot"),
        (
            Some(25),
            32,
            one.as_slice(),
            "a snapshot inside the record but neither 24 nor the read size",
        ),
        (
            Some(31),
            32,
            one.as_slice(),
            "a near-miss snapshot is not a unit",
        ),
        (
            Some(64),
            32,
            one.as_slice(),
            "a snapshot larger than the record",
        ),
        (
            Some(48),
            64,
            two.as_slice(),
            "two records are not a unit probe",
        ),
        (Some(24), 32, &[0u8; 32][..], "an unparseable record"),
    ] {
        assert_eq!(
            super::fionread_unit_from_probe(snapshot, got, buf),
            (super::FANOTIFY_META_LEN, false),
            "measurement doubt falls back to the header: {why}"
        );
    }
}
/// Event counting across the `FIONREAD` unit change (unprivileged):
/// on pre-`68615158c12d` kernels one queued event reports 24
/// `FIONREAD` bytes but reads back 32, so a byte-counted tail stops
/// after 75% of any snapshot. The tail owes `snapshot / unit`
/// events minus one per parsed record instead: with a 24-byte unit
/// and a hundred 32-byte records queued, all hundred are decided.
/// The pipe provides the snapshot; the read is injected.
#[test]
fn learn_tail_counts_events_not_bytes_across_fionread_units() {
    use std::os::unix::io::FromRawFd;
    use std::sync::atomic::Ordering;
    const EVENTS: usize = 100;
    const UNIT: usize = 24;
    // SAFETY: libc pipe into a live array; checked before use.
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: fresh owned fds from the pipe above.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    // The old-kernel snapshot for the events: 24 bytes each.
    let snapshot = vec![7u8; EVENTS * UNIT];
    // SAFETY: libc write of a live buffer to the pipe.
    let written = unsafe {
        libc::write(
            writer.as_raw_fd(),
            snapshot.as_ptr() as *const libc::c_void,
            snapshot.len(),
        )
    };
    assert_eq!(written, snapshot.len() as libc::ssize_t);
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: reader.as_raw_fd(),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: UNIT,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    // The records the kernel would return: 32 bytes each, served
    // seven at a time so the accounting spans odd chunk splits.
    let mut queued: Vec<u8> = Vec::with_capacity(EVENTS * 32);
    for _ in 0..EVENTS {
        queued.extend_from_slice(&synthetic_open_record());
    }
    let done = super::drain_final_tail_with(reader.as_raw_fd(), &mut ctx, &mut buf, |_, into| {
        if queued.is_empty() {
            // SAFETY: test-only errno for the injected drain end.
            unsafe {
                *libc::__errno_location() = libc::EAGAIN;
            }
            return -1;
        }
        let take = queued.len().min(7 * 32);
        into[..take].copy_from_slice(&queued[..take]);
        queued.drain(..take);
        take as libc::ssize_t
    });
    assert!(done, "the tail decides the whole snapshot");
    assert_eq!(
        ctx.stats.events, EVENTS as u64,
        "every queued event is decided, not the first 75%"
    );
    assert!(
        !state.lost_tail.load(Ordering::Acquire),
        "a decided snapshot is not a lost tail"
    );
}
/// A tail that reads empty with events still owed and an empty queue
/// counts the lease-blocked last event instead of dropping it silently
/// when the unit is exact: with an exactly measured unit the snapshot
/// divides evenly, so leftover owed means a conflicting-lease
/// `EWOULDBLOCK` consumed the head. After a fallback the same empty
/// queue is the ceiling over-count (harmless, no count). (Unprivileged:
/// the pipe provides the snapshot; the injected read drains it, so the
/// re-check sees empty.)
#[test]
fn learn_tail_empty_with_no_bytes_counts_lease_last_event() {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::sync::atomic::Ordering;
    for (exact, want_unreadable, why) in [
        (true, 1u64, "an exact unit counts the lease-blocked head"),
        (false, 0u64, "a fallback over-count stays silent"),
    ] {
        // SAFETY: libc pipe into a live array; checked before use.
        let fds = crate::test_support::cloexec_pipe();
        // SAFETY: fresh owned fds from the pipe above.
        let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
        // One event owed.
        let payload = [7u8; 24];
        // SAFETY: libc write of a live buffer to the pipe.
        let written = unsafe {
            libc::write(
                writer.as_raw_fd(),
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
            )
        };
        assert_eq!(written, payload.len() as libc::ssize_t);
        let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
        let state = std::sync::Arc::new(super::LearnShutdownState::default());
        let mut ctx = super::DrainCtx {
            group: reader.as_raw_fd(),
            tx: &tx,
            state: &state,
            self_pid: std::process::id(),
            fionread_unit: super::FANOTIFY_META_LEN,
            fionread_exact: exact,
            cache: super::LearnCache::new(),
            stats: super::DrainStats::default(),
            ignore_marks: 0,
            marked_this_period: std::collections::HashSet::new(),
        };
        let mut buf = vec![0u8; 64 * 1024];
        let done =
            super::drain_final_tail_with(reader.as_raw_fd(), &mut ctx, &mut buf, |fd, into| {
                // Drain the pipe (the lease consumed the head), then report
                // empty: the re-check sees no bytes left.
                // SAFETY: libc read into a live buffer; the pipe has one payload.
                let _ =
                    unsafe { libc::read(fd, into.as_mut_ptr() as *mut libc::c_void, into.len()) };
                // SAFETY: test-only errno for the injected lease block.
                unsafe {
                    *libc::__errno_location() = libc::EAGAIN;
                }
                -1
            });
        assert!(done, "the tail decides the drained snapshot: {why}");
        assert_eq!(
            ctx.stats.unreadable, want_unreadable,
            "the empty queue with owed counts once when exact: {why}"
        );
        assert!(
            !state.lost_tail.load(Ordering::Acquire),
            "a counted lease is not a lost tail: {why}"
        );
    }
}
/// A tail that reads empty twice with two events owed and an empty
/// queue counts each lease-blocked head instead of one: with an
/// exactly measured unit the snapshot divides evenly, so leftover
/// owed is the consumed-head count. (Unprivileged: the pipe provides
/// the snapshot; each injected read drains one unit, so the first
/// re-check sees bytes and the second sees empty.)
#[test]
fn learn_tail_empty_with_no_bytes_counts_each_lease_blocked_head() {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::sync::atomic::Ordering;
    // SAFETY: libc pipe into a live array; checked before use.
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: fresh owned fds from the pipe above.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    // Two events owed.
    let payload = [7u8; 48];
    // SAFETY: libc write of a live buffer to the pipe.
    let written = unsafe {
        libc::write(
            writer.as_raw_fd(),
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
        )
    };
    assert_eq!(written, payload.len() as libc::ssize_t);
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: reader.as_raw_fd(),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut calls = 0;
    let done = super::drain_final_tail_with(reader.as_raw_fd(), &mut ctx, &mut buf, |fd, into| {
        calls += 1;
        // Each lease consumes one head: drain one unit, report
        // empty. The first re-check still sees the second event's
        // bytes; the second sees an empty queue with two owed.
        // SAFETY: libc read of one unit into a live buffer.
        let _ = unsafe {
            libc::read(
                fd,
                into.as_mut_ptr() as *mut libc::c_void,
                super::FANOTIFY_META_LEN,
            )
        };
        // SAFETY: test-only errno for the injected lease block.
        unsafe {
            *libc::__errno_location() = libc::EAGAIN;
        }
        -1
    });
    assert!(done, "the tail decides the drained snapshot");
    assert_eq!(calls, 2, "each lease-blocked head takes one empty read");
    assert_eq!(
        ctx.stats.unreadable, 2,
        "two lease-blocked heads count two, not one"
    );
    assert!(
        !state.lost_tail.load(Ordering::Acquire),
        "counted leases are not a lost tail"
    );
}
/// A tail that reads empty with events still owed and bytes still queued
/// continues past the lease block instead of deciding early: the next
/// read's events are still decided. (Unprivileged: the pipe provides the
/// snapshot; the injected reads drain it, so the re-check sees bytes.)
#[test]
fn learn_tail_empty_with_bytes_continues_past_lease() {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    // SAFETY: libc pipe into a live array; checked before use.
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: fresh owned fds from the pipe above.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    // Two events owed.
    let payload = [7u8; 48];
    // SAFETY: libc write of a live buffer to the pipe.
    let written = unsafe {
        libc::write(
            writer.as_raw_fd(),
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
        )
    };
    assert_eq!(written, payload.len() as libc::ssize_t);
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: reader.as_raw_fd(),
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 0,
        marked_this_period: std::collections::HashSet::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut calls = 0;
    let record = synthetic_open_record();
    let done = super::drain_final_tail_with(reader.as_raw_fd(), &mut ctx, &mut buf, |fd, into| {
        calls += 1;
        if calls == 1 {
            // The lease consumes one head: drain one unit, report empty.
            // The re-check still sees the second event's bytes.
            // SAFETY: libc read into a live buffer; the pipe has two payloads.
            let mut dummy = [0u8; 24];
            let _ = unsafe { libc::read(fd, dummy.as_mut_ptr() as *mut libc::c_void, dummy.len()) };
            // SAFETY: test-only errno for the injected lease block.
            unsafe {
                *libc::__errno_location() = libc::EAGAIN;
            }
            return -1;
        }
        if calls == 2 {
            // The next event decides: drain the second unit, serve one record.
            // SAFETY: libc read into a live buffer; one payload remains.
            let mut dummy = [0u8; 24];
            let _ = unsafe { libc::read(fd, dummy.as_mut_ptr() as *mut libc::c_void, dummy.len()) };
            into[..record.len()].copy_from_slice(&record);
            return record.len() as libc::ssize_t;
        }
        // The queue is drained: empty with nothing left.
        // SAFETY: test-only errno for the injected drain end.
        unsafe {
            *libc::__errno_location() = libc::EAGAIN;
        }
        -1
    });
    assert!(done, "the tail continues past the lease and decides");
    assert_eq!(
        ctx.stats.events, 1,
        "the event after the lease is decided, not skipped"
    );
}
/// The period mark state clears only after a successful flush: a
/// failed flush keeps the counter and the per-period set, so the
/// cap keeps bounding new marks instead of undercounting past it.
#[test]
fn learn_mark_period_resets_only_after_a_successful_flush() {
    let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
    let state = std::sync::Arc::new(super::LearnShutdownState::default());
    let mut ctx = super::DrainCtx {
        group: -1,
        tx: &tx,
        state: &state,
        self_pid: std::process::id(),
        fionread_unit: super::FANOTIFY_META_LEN,
        fionread_exact: true,
        cache: super::LearnCache::new(),
        stats: super::DrainStats::default(),
        ignore_marks: 5,
        marked_this_period: std::collections::HashSet::from([super::generation(1, 2, 3, 4, 5)]),
    };
    super::reset_marks_after_flush(&mut ctx, false);
    assert_eq!(ctx.ignore_marks, 5, "a failed flush keeps the counter");
    assert_eq!(
        ctx.marked_this_period.len(),
        1,
        "a failed flush keeps the set"
    );
    super::reset_marks_after_flush(&mut ctx, true);
    assert_eq!(ctx.ignore_marks, 0, "a successful flush resets the counter");
    assert!(
        ctx.marked_this_period.is_empty(),
        "a successful flush clears the set"
    );
}
/// A re-mark spawn never waits for the pass: with an injected
/// mark slower than any bound, the spawn returns at once with the
/// pass in flight and nothing adopted; ticks while it runs adopt
/// nothing, start nothing, and file the gap (unproven coverage);
/// when it lands, the next adopt collects it without spawning. A
/// pass that dies keeps the previous coverage with one uncovered.
/// (Unprivileged: the mark is injected and the group is a dummy fd
/// behind the shared slot.)
#[test]
fn learn_remark_spawn_never_waits_and_later_tick_adopts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(group)));
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let mut pending = None;
    let prev = std::collections::BTreeSet::new();
    // The first pass sleeps 2 s: the spawn returns at once.
    let first = std::sync::Arc::clone(&calls);
    let at = std::time::Instant::now();
    assert!(
        super::spawn_remark_pass(&shared, &prev, &mut pending, move |_, _| {
            first.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_secs(2));
            pass_outcome(7)
        }),
        "the spawn starts the pass"
    );
    assert!(
        at.elapsed() < std::time::Duration::from_secs(1),
        "the spawn never waits for the pass"
    );
    assert!(pending.is_some(), "the pass stays in flight");
    // The spawn returns before the helper runs: wait for the pass
    // to start before asserting start counts.
    let started = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while calls.load(Ordering::SeqCst) != 1 && std::time::Instant::now() < started {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the pass started");
    assert_eq!(
        super::adopt_remark_result(&prev, &mut pending),
        None,
        "a running pass adopts nothing"
    );
    // An immediate second spawn starts nothing while it runs, but
    // the tick files the gap instead of silently skipping.
    let second = std::sync::Arc::clone(&calls);
    assert!(
        !super::spawn_remark_pass(&shared, &prev, &mut pending, move |_, _| {
            second.fetch_add(1, Ordering::SeqCst);
            pass_outcome(0)
        }),
        "a tick while a pass runs files the gap, not silently skipped"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no second thread starts while one runs"
    );
    // Once the pass lands, the next adopt collects it.
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(
        super::adopt_remark_result(&prev, &mut pending),
        Some(pass_outcome(7)),
        "the landed pass result is adopted"
    );
    assert!(pending.is_none(), "no pass in flight afterwards");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "adopting starts no new thread"
    );
    // A pass that dies keeps the previous coverage with a gap.
    let (tx, rx) = std::sync::mpsc::channel();
    drop(tx);
    pending = Some(rx);
    assert_eq!(
        super::adopt_remark_result(&prev, &mut pending),
        Some(super::MarkPassOutcome {
            covered: std::collections::BTreeSet::new(),
            uncovered: 1,
            attempted: 0,
            spent: false,
            resume_after: None,
            table_gap: false,
        }),
        "a dead pass keeps coverage with one uncovered"
    );
    // The next spawn starts fresh again.
    let fourth = std::sync::Arc::clone(&calls);
    assert!(super::spawn_remark_pass(
        &shared,
        &prev,
        &mut pending,
        move |_, _| {
            fourth.fetch_add(1, Ordering::SeqCst);
            pass_outcome(0)
        },
    ));
    let restarted = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while calls.load(Ordering::SeqCst) != 2 && std::time::Instant::now() < restarted {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
/// A re-mark pass still pending at the next 30 s period leaves
/// coverage unproven: the tick files the unavailable-learning gap
/// instead of silently skipping. (Unprivileged: the pass sleeps past
/// any bound, the second spawn is the next period tick.)
#[test]
fn learn_remark_pending_at_next_period_files_gap() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(group)));
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let mut pending = None;
    let prev = std::collections::BTreeSet::new();
    let first = std::sync::Arc::clone(&calls);
    assert!(
        super::spawn_remark_pass(&shared, &prev, &mut pending, move |_, _| {
            first.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_secs(30));
            pass_outcome(0)
        }),
        "the first pass starts"
    );
    let started = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while calls.load(Ordering::SeqCst) != 1 && std::time::Instant::now() < started {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the pass is running");
    let at = std::time::Instant::now();
    let second = std::sync::Arc::clone(&calls);
    assert!(
        !super::spawn_remark_pass(&shared, &prev, &mut pending, move |_, _| {
            second.fetch_add(1, Ordering::SeqCst);
            pass_outcome(0)
        }),
        "a pass still pending at the next period files the gap"
    );
    assert!(
        at.elapsed() < std::time::Duration::from_secs(1),
        "the tick never waits for the stuck pass"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no second thread starts while one runs"
    );
}
/// A re-mark pass that finished before the next 30 s period starts
/// the next pass with no gap: only a still-pending pass is unproven.
/// (Unprivileged: the pass returns at once, the adopt collects it,
/// the second spawn is the next period tick.)
#[test]
fn learn_remark_finished_pass_starts_next_without_gap() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dummy = std::fs::File::open("/dev/null").unwrap();
    let group = std::os::fd::OwnedFd::from(dummy);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(group)));
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let mut pending = None;
    let prev = std::collections::BTreeSet::new();
    let first = std::sync::Arc::clone(&calls);
    assert!(
        super::spawn_remark_pass(&shared, &prev, &mut pending, move |_, _| {
            first.fetch_add(1, Ordering::SeqCst);
            pass_outcome(0)
        }),
        "the first pass starts"
    );
    let landed = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(outcome) = super::adopt_remark_result(&prev, &mut pending) {
            assert_eq!(outcome.uncovered, 0, "the finished pass covered all");
            break;
        }
        assert!(
            std::time::Instant::now() < landed,
            "the quick pass lands before the next period"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(pending.is_none(), "no pass in flight after the adopt");
    let second = std::sync::Arc::clone(&calls);
    assert!(
        super::spawn_remark_pass(&shared, &prev, &mut pending, move |_, _| {
            second.fetch_add(1, Ordering::SeqCst);
            pass_outcome(0)
        }),
        "a finished pass starts the next one with no gap"
    );
    let restarted = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while calls.load(Ordering::SeqCst) != 2 && std::time::Instant::now() < restarted {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
/// A re-mark helper whose group drain exit already took marks
/// nothing and panics nowhere: the slot is empty, so every mark
/// step is refused — the pass resolves what it can and credits
/// nothing. (Unprivileged: the mount table is the test host's.)
#[test]
fn learn_remark_with_taken_group_marks_nothing() {
    let shared: std::sync::Arc<std::sync::Mutex<Option<std::os::fd::OwnedFd>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let outcome = super::mark_visible_filesystems(
        std::path::Path::new("/proc/self/mountinfo"),
        &std::collections::BTreeSet::new(),
        None,
        &mut || true,
        |point, mounts| super::try_mark_filesystem_shared(&shared, point, mounts),
    );
    assert!(
        outcome.covered.is_empty(),
        "no group means no marks: {:?}",
        outcome.covered
    );
    assert!(outcome.uncovered > 0, "unmarked mounts count as uncovered");
}
/// Drain exit closes the group while a re-mark helper is still stuck
/// in its mount open: the take drops the last reference at once,
/// never waiting for the helper. (Unprivileged: a pipe stands in for
/// the group — the reader in the slot, a stuck helper holding only
/// the `Arc`, the take closing the reader so the writer gets `EPIPE`.)
#[test]
fn learn_taken_slot_closes_group_while_helper_stuck() {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let mut fds = [0; 2];
    // Close-on-exec: a child that a sibling test spawns while this
    // pipe is open must not keep the reader past its exec, or the
    // write below succeeds through the child's copy.
    // SAFETY: libc pipe2 into a live array; checked before use.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: fresh owned fds from the pipe above.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    let shared: std::sync::Arc<std::sync::Mutex<Option<std::os::fd::OwnedFd>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Some(reader)));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let helper_shared = std::sync::Arc::clone(&shared);
    let helper = std::thread::Builder::new()
        .name("p11scope-learn-stuck-twin".to_string())
        .spawn(move || {
            let _ = started_tx.send(());
            // A hung mount open: holds the Arc, never the lock.
            let _ = unblock_rx.recv();
            // After the hang clears, the group is gone.
            let guard = helper_shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert!(guard.is_none(), "the taken slot stays empty");
        })
        .unwrap();
    started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let at = std::time::Instant::now();
    drop(
        shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take(),
    );
    assert!(
        at.elapsed() < std::time::Duration::from_secs(1),
        "the take never waits for the stuck helper"
    );
    // A child that another test starts holds a copy of the reader until its
    // exec, so wait until the last copy is gone. The helper stays stuck.
    let mut closed = libc::pollfd {
        fd: writer.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: one live pollfd.
    let gone = unsafe { libc::poll(&mut closed, 1, 5000) };
    assert_eq!(gone, 1, "the take closes the reader");
    // SAFETY: libc write to our own pipe whose reader just closed.
    let rc = unsafe { libc::write(writer.as_raw_fd(), [7u8].as_ptr() as *const libc::c_void, 1) };
    assert_eq!(rc, -1, "a closed reader breaks the writer");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPIPE),
        "the writer gets EPIPE once the slot is taken"
    );
    drop(unblock_tx);
    helper.join().unwrap();
}
/// The arming-timeout dup is read down to `EAGAIN`: the events
/// queued before the flush are consumed and their fds closed, so
/// their mounts unpin without waiting for the hung helper.
/// (Unprivileged: a non-blocking pipe stands in for the group; the
/// records carry no fds. Completing at all proves the `EAGAIN`
/// end: a drain that ignored it would spin forever.)
#[test]
fn learn_arming_dup_drains_to_eagain_closing() {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    // SAFETY: libc pipe into a live array; checked before use.
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: fresh owned fds from the pipe above.
    let reader = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let writer = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    let mut queued = Vec::new();
    for _ in 0..3 {
        queued.extend_from_slice(&synthetic_open_record());
    }
    // SAFETY: libc write of a live buffer to the pipe.
    let written = unsafe {
        libc::write(
            writer.as_raw_fd(),
            queued.as_ptr() as *const libc::c_void,
            queued.len(),
        )
    };
    assert_eq!(written, queued.len() as libc::ssize_t);
    // SAFETY: fcntl on our own pipe end; the group is non-blocking.
    assert_eq!(
        unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        0
    );
    super::drain_group_closing_to_eagain(reader.as_raw_fd());
    assert_eq!(
        super::queued_event_bytes(reader.as_raw_fd()),
        Some(0),
        "the dup is drained down to EAGAIN"
    );
}
/// The tally pid falls back to the metadata capture when the
/// loader is already gone (dead pidfds read `Pid: -1`): a dead pid
/// is still a real missed run for the lower-bound count, but only
/// a live pidfd ever names an executable.
#[test]
fn learn_tally_pid_falls_back_to_metadata_for_dead_loaders() {
    let event = |pid: i32| super::ParsedFanotifyEvent {
        fd: 7,
        pid,
        pidfd: None,
        overflow: false,
        total_len: 24,
    };
    assert_eq!(super::tally_pid(&event(4242), None), Some(4242));
    assert_eq!(super::tally_pid(&event(0), None), None);
    assert_eq!(super::tally_pid(&event(-1), None), None);
}
/// A queue-overflow record parses with no fds: the drain must report
/// the loss as an aggregate gap, never as a file.
#[test]
fn learn_overflow_event_parses_without_fds() {
    let mut buf = vec![0u8; 24];
    buf[0..4].copy_from_slice(&24u32.to_ne_bytes());
    buf[4] = 3;
    buf[6..8].copy_from_slice(&24u16.to_ne_bytes());
    buf[8..16].copy_from_slice(&0x4000u64.to_ne_bytes());
    buf[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
    buf[20..24].copy_from_slice(&(-1i32).to_ne_bytes());
    let event = super::parse_fanotify_event(&buf).unwrap();
    assert!(event.overflow);
    assert_eq!(event.fd, -1);
    assert_eq!(event.pidfd, None);
}
/// The drain asks for its deadline for each event, so a read that the stop
/// finds in work does not carry it past the join bound: before the deadline
/// every event is decided, after it the rest is closed and counted.
/// (Unprivileged: synthetic records and a posed clock.)
#[test]
fn learn_read_past_the_tail_deadline_is_left_undecided_and_counted() {
    use std::io::Read as _;
    use std::os::unix::io::IntoRawFd as _;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    super::real_time_limits::ask();
    let _clock = crate::clock::posed::pose();
    for in_the_tail in [false, true] {
        let (tx, _rx) = std::sync::mpsc::sync_channel::<super::LearnMsg>(16);
        let state = std::sync::Arc::new(super::LearnShutdownState::default());
        let stopped_at = crate::clock::now();
        *state.stop.lock().unwrap() = Some(stopped_at);
        state.shutdown.store(true, Ordering::Release);
        let window = if in_the_tail {
            super::SendWindow::Final(stopped_at + super::FINAL_DRAIN_BOUND)
        } else {
            super::SendWindow::Live
        };
        let mut ctx = super::DrainCtx {
            group: -1,
            tx: &tx,
            state: &state,
            self_pid: std::process::id(),
            fionread_unit: super::FANOTIFY_META_LEN,
            fionread_exact: true,
            cache: super::LearnCache::new(),
            stats: super::DrainStats::default(),
            ignore_marks: 0,
            marked_this_period: std::collections::HashSet::new(),
        };
        let two = [synthetic_open_record(), synthetic_open_record()].concat();
        assert_eq!(ctx.process_read(&two, window), (true, 2));

        crate::clock::sleep(super::FINAL_DRAIN_BOUND + Duration::from_millis(1));
        let (mut reader, writer) = std::io::pipe().unwrap();
        let mut record = synthetic_open_record();
        record[16..20].copy_from_slice(&writer.into_raw_fd().to_ne_bytes());
        assert_eq!(ctx.process_read(&record, window), (false, 0));
        assert_eq!(ctx.stats.events, 2, "nothing is decided past the deadline");
        assert_eq!(state.loss_tail_deadline.load(Ordering::Relaxed), 1);
        assert!(state.lost_tail.load(Ordering::Acquire));
        // The end of the pipe: the writing side of the event was closed.
        assert_eq!(reader.read(&mut [0u8; 1]).unwrap(), 0);
    }
}
