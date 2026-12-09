//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

//! D3 (lifecycle audit 11-25): the pass-heap reclaim never waits
//! on its worker. A value whose drop blocks (a close stuck on a
//! wedged FUSE daemon) must not stop the caller; the busy worker
//! keeps the next value in counted custody until a later pass.
use super::{PassReclaim, RECLAIM_QUEUE_DEPTH, ReclaimCounts};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WATCHDOG: Duration = Duration::from_secs(10);

struct Tracked(Arc<AtomicUsize>);
impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A drop that blocks until released, like a close on a stopped
/// FUSE daemon. It says when it entered and counts when done.
struct Blocking {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    dropped: Arc<AtomicUsize>,
}
impl Drop for Blocking {
    fn drop(&mut self) {
        let _ = self.entered.send(());
        let _ = self.release.recv_timeout(WATCHDOG);
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

fn blocking(dropped: &Arc<AtomicUsize>) -> (Blocking, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (entered, entered_rx) = mpsc::channel();
    let (release_tx, release) = mpsc::channel();
    (
        Blocking {
            entered,
            release,
            dropped: Arc::clone(dropped),
        },
        entered_rx,
        release_tx,
    )
}

fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + WATCHDOG;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    cond()
}

#[derive(Debug, PartialEq, Eq)]
struct LoopRecord {
    /// Drops finished when the first handoff returned.
    dropped_at_return: usize,
    /// Loop iterations that ran while the drop was stuck.
    iterations_while_stuck: usize,
    /// The drop was still stuck after those iterations: the loop
    /// ran alongside the blocked drop, never behind it.
    stuck_throughout: bool,
    /// Counts after filling the worker's queue.
    queued: ReclaimCounts,
    /// Counts after one more handoff to the stuck worker.
    busy: ReclaimCounts,
}

#[test]
fn a_blocked_drop_never_stops_the_main_loop() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let (stuck, entered, release) = blocking(&dropped);
    let (done_tx, done_rx) = mpsc::channel();
    let loop_dropped = Arc::clone(&dropped);
    // The main loop: hand the stuck value off, keep ticking, fill
    // the queue, then hand one more value to the busy worker.
    let main = std::thread::spawn(move || {
        let mut reclaim = PassReclaim::new();
        reclaim.hand_off(stuck);
        let dropped_at_return = loop_dropped.load(Ordering::SeqCst);
        entered
            .recv_timeout(WATCHDOG)
            .expect("the worker took the stuck value");
        let mut iterations_while_stuck = 0;
        for _ in 0..3 {
            iterations_while_stuck += 1;
            std::thread::sleep(super::SERVICE_TICK);
        }
        let stuck_throughout = loop_dropped.load(Ordering::SeqCst) == 0;
        for _ in 0..RECLAIM_QUEUE_DEPTH {
            reclaim.hand_off(Tracked(Arc::clone(&loop_dropped)));
        }
        let queued = reclaim.counts();
        reclaim.hand_off(Tracked(Arc::clone(&loop_dropped)));
        let busy = reclaim.counts();
        let _ = done_tx.send(LoopRecord {
            dropped_at_return,
            iterations_while_stuck,
            stuck_throughout,
            queued,
            busy,
        });
        reclaim
    });
    let Ok(record) = done_rx.recv_timeout(WATCHDOG) else {
        let _ = release.send(());
        panic!("watchdog: the reclaim handoff waited on a blocked drop");
    };
    let depth = RECLAIM_QUEUE_DEPTH as u64;
    assert_eq!(
        record,
        LoopRecord {
            dropped_at_return: 0,
            iterations_while_stuck: 3,
            stuck_throughout: true,
            queued: ReclaimCounts {
                worker_busy: 0,
                held: 0,
                handed: 1 + depth,
                unavailable: 0,
            },
            busy: ReclaimCounts {
                worker_busy: 1,
                held: 1,
                handed: 1 + depth,
                unavailable: 0,
            },
        }
    );
    release.send(()).expect("the stuck drop still waits");
    let mut reclaim = main.join().expect("the main loop returns");
    assert!(
        wait_until(|| dropped.load(Ordering::SeqCst) == 1 + RECLAIM_QUEUE_DEPTH),
        "the worker drains its queue once the drop returns"
    );
    // The next pass hands the custody to the freed worker.
    // Every service attempt that meets the full queue counts one
    // busy; attempts after the worker freed hand off at once.
    let mut attempts = 0u64;
    assert!(
        wait_until(|| {
            attempts += 1;
            reclaim.service();
            reclaim.counts().held == 0
        }),
        "the custody hands off on a later pass"
    );
    assert_eq!(
        reclaim.counts(),
        ReclaimCounts {
            worker_busy: attempts,
            held: 0,
            handed: 2 + depth,
            unavailable: 0,
        }
    );
    assert!(
        wait_until(|| dropped.load(Ordering::SeqCst) == 2 + RECLAIM_QUEUE_DEPTH),
        "every value is reclaimed"
    );
}

/// Spawn failure retains custody: nothing drops on the calling
/// thread even when the drop would block, and the handoff
/// returns promptly.
#[test]
fn spawn_failure_retains_custody_and_returns_promptly() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let (stuck, entered_rx, release_tx) = blocking(&dropped);
    let mut reclaim = PassReclaim::new();
    reclaim.fail_next_spawns(u32::MAX);
    let start = Instant::now();
    reclaim.hand_off(stuck);
    assert!(
        start.elapsed() < WATCHDOG,
        "the handoff returns without waiting on the blocked drop"
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 0, "nothing drops inline");
    assert_eq!(reclaim.counts().held, 1, "the transient stays in custody");
    assert_eq!(reclaim.counts().unavailable, 1, "the stall counts once");
    assert_eq!(reclaim.counts().handed, 0);
    drop(entered_rx);
    drop(release_tx);
}

/// The next pass retries the spawn: one failure retains, then
/// the worker starts and drains the retained custody.
#[test]
fn spawn_failure_recovers_on_the_next_pass() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut reclaim = PassReclaim::new();
    reclaim.fail_next_spawns(1);
    reclaim.hand_off(Tracked(Arc::clone(&dropped)));
    assert_eq!(reclaim.counts().held, 1, "the first pass retains");
    assert_eq!(reclaim.counts().unavailable, 1);
    reclaim.hand_off(Tracked(Arc::clone(&dropped)));
    assert!(
        wait_until(|| dropped.load(Ordering::SeqCst) == 2),
        "the retry hands the retained custody off"
    );
    assert_eq!(reclaim.counts().held, 0);
    assert_eq!(
        reclaim.counts().unavailable,
        1,
        "the retry stalls no further"
    );
}

/// Teardown with the worker still stuck: the owner's drop returns
/// at once, and its custody (itself a blocking drop) is reclaimed
/// off the dropping thread once the daemon recovers.
#[test]
fn teardown_with_a_stuck_worker_never_waits() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let (stuck, entered, release) = blocking(&dropped);
    let (held, _held_entered, held_release) = blocking(&dropped);
    let (done_tx, done_rx) = mpsc::channel();
    let loop_dropped = Arc::clone(&dropped);
    std::thread::spawn(move || {
        let mut reclaim = PassReclaim::new();
        reclaim.hand_off(stuck);
        entered
            .recv_timeout(WATCHDOG)
            .expect("the worker took the stuck value");
        for _ in 0..RECLAIM_QUEUE_DEPTH {
            reclaim.hand_off(Tracked(Arc::clone(&loop_dropped)));
        }
        reclaim.hand_off(held);
        let counts = reclaim.counts();
        drop(reclaim);
        let _ = done_tx.send(counts);
    });
    let Ok(counts) = done_rx.recv_timeout(WATCHDOG) else {
        let _ = held_release.send(());
        let _ = release.send(());
        panic!("watchdog: the reclaim teardown waited on a blocked drop");
    };
    assert_eq!((counts.worker_busy, counts.held), (1, 1));
    assert_eq!(dropped.load(Ordering::SeqCst), 0, "nothing dropped inline");
    release.send(()).expect("the stuck drop still waits");
    held_release.send(()).expect("the held drop still waits");
    assert!(
        wait_until(|| dropped.load(Ordering::SeqCst) == 2 + RECLAIM_QUEUE_DEPTH),
        "the teardown custody is reclaimed off the dropping thread"
    );
}

/// The quiescence wait reports idle once every handed value
/// dropped, and times out while the worker is stuck.
#[test]
fn wait_reclaim_idle_reports_quiescence_and_timeout() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let (stuck, entered, release) = blocking(&dropped);
    let mut reclaim = PassReclaim::new();
    reclaim.hand_off(stuck);
    entered
        .recv_timeout(WATCHDOG)
        .expect("the worker took the stuck value");
    assert!(
        !reclaim.wait_reclaim_idle(Duration::from_millis(50)),
        "a stuck worker never goes idle"
    );
    release.send(()).expect("the stuck drop still waits");
    assert!(
        reclaim.wait_reclaim_idle(WATCHDOG),
        "a freed worker drains to idle"
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

/// A panicking drop does not end the worker: later values still
/// reclaim on it.
#[test]
fn a_panicking_drop_keeps_the_worker() {
    struct Panics;
    impl Drop for Panics {
        fn drop(&mut self) {
            panic!("scripted reclaim drop panic");
        }
    }
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut reclaim = PassReclaim::new();
    reclaim.hand_off(Panics);
    reclaim.hand_off(Tracked(Arc::clone(&dropped)));
    assert!(
        wait_until(|| dropped.load(Ordering::SeqCst) == 1),
        "the worker survives a panicking drop"
    );
    reclaim.hand_off(Tracked(Arc::clone(&dropped)));
    assert!(wait_until(|| dropped.load(Ordering::SeqCst) == 2));
    assert_eq!(reclaim.counts().unavailable, 0);
}
