//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/capture.rs
use super::*;
use std::os::fd::FromRawFd as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct WedgePin;
struct WedgeTargets;
impl CaptureTargets for WedgeTargets {
    fn target(&self, _object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        None
    }
}

/// Dummy lane type, never constructed: these runs are scan-only (`None`
/// lane), but the run loop's type parameter needs a `Send` lane so the
/// run can move into a timeout thread (`F9Lane` holds `Rc`).
struct WedgeLane;
impl NativeIdentity<WedgePin> for WedgeLane {
    fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
        None
    }
    fn query_cookie(&mut self, _domain: NativeDomainId, _pin: &WedgePin) -> CookieQuery {
        CookieQuery::NoCookie
    }
}
impl CaptureLane<WedgePin> for WedgeLane {
    fn backend(&self) -> crate::attach::AttachWay {
        crate::attach::AttachWay::singles()
    }
    fn domain(&self) -> NativeDomainId {
        unreachable!("scan-only wedge runs never construct the lane")
    }
    fn scope_coverage(&self) -> CaptureScopeCoverage {
        unreachable!("scan-only wedge runs never construct the lane")
    }
    fn extend(
        &mut self,
        _delta: TargetDelta,
        _targets: &dyn CaptureTargets,
        _window: ExtendWindow,
    ) -> ExtendReceipt {
        unreachable!("scan-only wedge runs never construct the lane")
    }
    fn service_discovery(&mut self, _window: ReadWindow) -> DiscoveryBatch {
        unreachable!("scan-only wedge runs never construct the lane")
    }
    fn read_witnesses(&mut self, _window: ReadWindow) -> WitnessBatch {
        unreachable!("scan-only wedge runs never construct the lane")
    }
    fn begin_stop(&mut self) {
        unreachable!("scan-only wedge runs never construct the lane")
    }
    fn poll_retirement(&mut self, _deadline: Instant) -> Result<bool> {
        unreachable!("scan-only wedge runs never construct the lane")
    }
    fn cleanup(&self) -> Option<CleanupSummary> {
        unreachable!("scan-only wedge runs never construct the lane")
    }
}

/// Minimal `Send` host: stops and gaps only (no `Rc`, unlike `F9Host`).
struct WedgeHost {
    stops: usize,
    gaps: Vec<(String, String)>,
    targets: WedgeTargets,
}
impl LaneHost<WedgePin> for WedgeHost {
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_extend_receipt(&mut self, _receipt: &ExtendReceipt, _kind: ReceiptKind) {}
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn take_target_delta(&mut self) -> TargetDelta {
        TargetDelta::default()
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.targets
    }
    fn stage_native(
        &mut self,
        _batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<WedgePin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        NativeReceipt::default()
    }
    fn end_capture_coverage(&mut self, _at_ns: u64) {}
    fn note_native_lane(&mut self) {}
    fn note_scope_gap(&mut self, subject: String, reason: String) {
        self.gaps.push((subject, reason));
    }
    fn note_refresh_loss(&mut self, _reason: String) {}
    fn stop_coordinator(&mut self) {
        self.stops += 1;
    }
}

/// Minimal `Send` driver: every collection runs the scripted hook, then
/// fails (a lenient apply still counts the pass, so prior passes exist
/// to publish past an abandoned one).
struct WedgeDriver {
    host: WedgeHost,
    collects: usize,
    applies: usize,
    commits: usize,
    on_collect: Option<Arc<dyn Fn() + Send + Sync>>,
    progress: CollectionProgress,
}
impl PassDriver<WedgePin> for WedgeDriver {
    type Host = WedgeHost;
    fn host(&mut self) -> &mut WedgeHost {
        &mut self.host
    }
    fn collector(&mut self) -> CollectJob {
        self.collects += 1;
        let on_collect = self.on_collect.clone();
        CollectJob::Legacy {
            job: Box::new(move || {
                if let Some(hook) = &on_collect {
                    hook();
                }
                Err(anyhow!("no collection in the wedge probe"))
            }),
            progress: self.progress.clone(),
        }
    }
    fn apply(
        &mut self,
        _collected: CollectedPass,
        _identity: &mut dyn NativeIdentity<WedgePin>,
        _now_ns: u64,
    ) -> Result<PassReport> {
        self.applies += 1;
        Ok(PassReport {
            pass: self.applies as u64,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        })
    }
    fn commit(&mut self, _engine_changed: bool) -> Result<()> {
        self.commits += 1;
        Ok(())
    }
}

/// A pipe whose read end blocks until the test drops the write end: the
/// worker's stand-in for a wedged file read. The read FD is a raw number
/// copied into the worker hook; it stays open while the worker may read
/// (leaked at test end — one FD, test-only — since a detached worker's
/// exit is not joinable).
pub(super) fn blocking_pipe() -> (i32, std::fs::File) {
    let fds = crate::test_support::cloexec_pipe();
    let read_fd = fds[0];
    // SAFETY: `pipe` returned two owned FDs; the write end moves into the File.
    let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    (read_fd, write)
}

pub(super) fn block_on_pipe(read_fd: i32) {
    let mut byte = [0u8; 1];
    // Blocks until the write end closes (EOF) — like a wedged read that
    // never returns data. EOF releases the worker for test cleanup;
    // abandonment detaches it before that.
    let _ = unsafe { libc::read(read_fd, byte.as_mut_ptr() as *mut libc::c_void, 1) };
}

/// Runs a collection wait in a thread bounded by `timeout`: a regression
/// to an unbounded wait fails here instead of hanging the suite.
pub(super) fn collect_with_timeout<T: Send + 'static>(
    timeout: Duration,
    run: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done_tx.send(run());
    });
    done_rx.recv_timeout(timeout).ok()
}

struct WedgeOutcome {
    error: Option<String>,
    gaps: Vec<(String, String)>,
    collects: usize,
    applies: usize,
    commits: usize,
    stops: usize,
    pass_markers: u64,
    stop_markers: u64,
}

/// Runs the classic loop with the scripted collection in an owned thread
/// (the loop's clock borrows thread-local closures, so only `Send`
/// values cross into it), bounded by `timeout`. The wedge releases after
/// the timeout so a hung (RED) run still joins. Returns whether the run
/// finished in time plus its recorded outcome.
#[allow(clippy::too_many_arguments)] // One scripted run: script, triggers, window, bound and spawn fault.
fn run_wedged(
    script: Arc<dyn Fn() + Send + Sync>,
    deadline: Option<Instant>,
    stop_flag: Arc<AtomicBool>,
    write: std::fs::File,
    progress: CollectionProgress,
    stall_window: Duration,
    timeout: Duration,
    fail_spawn: bool,
) -> (bool, WedgeOutcome) {
    let done = Arc::new(AtomicBool::new(false));
    let record = Arc::new(std::sync::Mutex::new(None));
    let pass_markers = Arc::new(AtomicU64::new(0));
    let stop_markers = Arc::new(AtomicU64::new(0));
    let worker = std::thread::spawn({
        let done = Arc::clone(&done);
        let record = Arc::clone(&record);
        let pass_markers = Arc::clone(&pass_markers);
        let stop_markers = Arc::clone(&stop_markers);
        let mut driver = WedgeDriver {
            host: WedgeHost {
                stops: 0,
                gaps: Vec::new(),
                targets: WedgeTargets,
            },
            collects: 0,
            applies: 0,
            commits: 0,
            on_collect: Some(script),
            progress,
        };
        move || {
            let stop_flag = Arc::clone(&stop_flag);
            let stop = move || stop_flag.load(Ordering::SeqCst);
            let clock = LoopClock {
                deadline,
                stop: &stop,
                second_stop: &|| false,
                now: &Instant::now,
                interval: Duration::ZERO,
                tick: Duration::from_millis(1),
                collection_tick: Duration::from_millis(1),
            };
            // The stall-window override must be set on this thread: the
            // no-progress window is thread-local and the run lives here.
            // So must the spawn-failure injection: the wait reads it on
            // this same thread before spawning the pass worker.
            let outcome = collection_stall_window_test::with_window(stall_window, || {
                let mut run = || {
                    run_classic_finalizing(
                        &mut driver,
                        None::<NativeLane<WedgeLane>>,
                        &clock,
                        None,
                        &mut |_, point| {
                            match point {
                                Publish::Pass { .. } => {
                                    pass_markers.fetch_add(1, Ordering::SeqCst);
                                }
                                Publish::Stop { .. } => {
                                    stop_markers.fetch_add(1, Ordering::SeqCst);
                                }
                                Publish::Retiring { .. } => {}
                            }
                            Ok(())
                        },
                    )
                };
                if fail_spawn {
                    worker_spawn_test::fail_next(run)
                } else {
                    run()
                }
            });
            *record.lock().unwrap() = Some(WedgeOutcome {
                error: outcome.error.as_ref().map(|error| format!("{error:#}")),
                gaps: driver.host.gaps.clone(),
                collects: driver.collects,
                applies: driver.applies,
                commits: driver.commits,
                stops: driver.host.stops,
                pass_markers: pass_markers.load(Ordering::SeqCst),
                stop_markers: stop_markers.load(Ordering::SeqCst),
            });
            done.store(true, Ordering::SeqCst);
        }
    });
    let start = Instant::now();
    while !done.load(Ordering::SeqCst) && start.elapsed() < timeout {
        std::thread::sleep(Duration::from_millis(10));
    }
    let in_time = done.load(Ordering::SeqCst);
    // Release the wedge: EOF frees the worker, so the run must finish
    // after this on every code path (the positive control: the hang is
    // the missing abandonment, not the fixture).
    drop(write);
    let start = Instant::now();
    while !done.load(Ordering::SeqCst) && start.elapsed() < timeout {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        done.load(Ordering::SeqCst),
        "releasing the wedge did not free the run (test bug)"
    );
    worker
        .join()
        .expect("the run thread joins after the release");
    let outcome = record.lock().unwrap().take().expect("the run recorded");
    (in_time, outcome)
}

#[test]
fn wedged_pass0_collection_abandons_after_an_operator_stop() {
    let (read_fd, write) = blocking_pipe();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let script = {
        let stop_flag = Arc::clone(&stop_flag);
        Arc::new(move || {
            // Ctrl-C lands as the collection starts, then the read wedges.
            stop_flag.store(true, Ordering::SeqCst);
            block_on_pipe(read_fd);
        })
    };
    let (in_time, outcome) = run_wedged(
        script,
        None,
        stop_flag,
        write,
        CollectionProgress::new(),
        Duration::from_millis(100),
        Duration::from_secs(3),
        false,
    );
    assert!(
        in_time,
        "RED: the run hung on a wedged pass-0 collection past an operator stop"
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(outcome.collects, 1);
    assert_eq!(outcome.applies, 0, "the abandoned pass never applies");
    assert_eq!(
        outcome.commits, 1,
        "the terminal commit publishes the abandonment gap"
    );
    assert_eq!(outcome.pass_markers, 0);
    assert_eq!(
        outcome.stop_markers, 1,
        "the terminal marker streams the gap"
    );
    assert_eq!(outcome.stops, 1, "the host stops exactly once");
    assert_eq!(
        outcome.gaps,
        vec![(
            "collection abandoned (wedged worker)".to_string(),
            "operator stop during pass 0 collection; the worker was still running \
                 after the 2s abandon grace, so this pass was abandoned"
                .to_string()
        )],
    );
}

#[test]
fn wedged_pass0_collection_abandons_after_the_deadline() {
    let (read_fd, write) = blocking_pipe();
    let stop_flag = Arc::new(AtomicBool::new(false));
    // The deadline passes while the worker is wedged (it never returns,
    // so expiry-during-collection holds by construction, never by race).
    let deadline = Instant::now() + Duration::from_millis(50);
    let script = Arc::new(move || {
        block_on_pipe(read_fd);
    });
    let (in_time, outcome) = run_wedged(
        script,
        Some(deadline),
        stop_flag,
        write,
        CollectionProgress::new(),
        Duration::from_millis(100),
        Duration::from_secs(3),
        false,
    );
    assert!(
        in_time,
        "RED: the run hung on a wedged pass-0 collection past the deadline"
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(outcome.collects, 1);
    assert_eq!(outcome.applies, 0, "the abandoned pass never applies");
    assert_eq!(
        outcome.commits, 1,
        "the terminal commit publishes the abandonment gap"
    );
    assert_eq!(outcome.pass_markers, 0);
    assert_eq!(
        outcome.stop_markers, 1,
        "the terminal marker streams the gap"
    );
    assert_eq!(outcome.stops, 1, "the host stops exactly once");
    assert_eq!(
        outcome.gaps,
        vec![(
            "collection abandoned (wedged worker)".to_string(),
            "deadline exceeded during pass 0 collection; the worker published no \
                 progress for 100ms, so this pass was abandoned"
                .to_string()
        )],
    );
}

#[test]
fn wedged_pass1_collection_publishes_the_prior_pass_with_a_gap() {
    let (read_fd, write) = blocking_pipe();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let script = {
        let stop_flag = Arc::clone(&stop_flag);
        let calls = Arc::clone(&calls);
        Arc::new(move || {
            // Pass 0 collects instantly; Ctrl-C lands as pass 1 starts,
            // then its read wedges.
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return;
            }
            stop_flag.store(true, Ordering::SeqCst);
            block_on_pipe(read_fd);
        })
    };
    // A far-future deadline: without one the loop ends after the single
    // snapshot pass and pass 1 never starts.
    let deadline = Instant::now() + Duration::from_secs(600);
    let (in_time, outcome) = run_wedged(
        script,
        Some(deadline),
        stop_flag,
        write,
        CollectionProgress::new(),
        Duration::from_millis(100),
        Duration::from_secs(3),
        false,
    );
    assert!(
        in_time,
        "RED: the run hung on a wedged pass-1 collection past an operator stop"
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(outcome.collects, 2, "both collections started");
    assert_eq!(outcome.applies, 1, "only the prior pass applies");
    assert_eq!(
        outcome.commits, 2,
        "the prior pass commits, then the terminal commit publishes the gap"
    );
    assert_eq!(outcome.pass_markers, 1, "the prior pass publishes");
    assert_eq!(
        outcome.stop_markers, 1,
        "the terminal marker streams the gap"
    );
    assert_eq!(outcome.stops, 1, "the host stops exactly once");
    assert_eq!(
        outcome.gaps,
        vec![(
            "collection abandoned (wedged worker)".to_string(),
            "operator stop during pass 1 collection; the worker was still running \
                 after the 2s abandon grace, so this pass was abandoned"
                .to_string()
        )],
    );
}

#[test]
fn slow_progressing_pass_past_deadline_completes_and_publishes() {
    // A worker that keeps publishing progress past the run deadline
    // is slow, not wedged: its pass completes and publishes with no
    // abandonment gap.
    let (_read_fd, write) = blocking_pipe();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let progress = CollectionProgress::new();
    let deadline = Instant::now() + Duration::from_millis(50);
    let script = {
        let progress = progress.clone();
        Arc::new(move || {
            // Twenty progressing steps over ~2 s: each bump proves a
            // completed bounded step while the deadline is long past.
            for _ in 0..20 {
                progress.bump();
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };
    let (in_time, outcome) = run_wedged(
        script,
        Some(deadline),
        stop_flag,
        write,
        progress,
        // Generous over the 100 ms bump interval: progress must hold
        // the wait open, never race the window.
        Duration::from_secs(5),
        Duration::from_secs(5),
        false,
    );
    assert!(in_time, "the progressing run finishes");
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(outcome.collects, 1);
    assert_eq!(outcome.applies, 1, "the progressing pass applies");
    assert_eq!(outcome.commits, 1, "the kept pass commits once");
    assert_eq!(outcome.pass_markers, 1, "the kept pass publishes");
    assert_eq!(
        outcome.stop_markers, 0,
        "a kept pass needs no terminal diagnostic marker"
    );
    assert_eq!(outcome.stops, 1, "the host stops exactly once");
    assert!(
        outcome.gaps.is_empty(),
        "no abandonment gap for a progressing pass: {:?}",
        outcome.gaps
    );
}

#[test]
fn ctrl_c_on_slow_progressing_abandons_with_output() {
    // Stop keeps the short grace even while the worker progresses: the
    // operator wants out, so the run abandons with prior output rather
    // than waiting out the slow worker.
    let (_read_fd, write) = blocking_pipe();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let progress = CollectionProgress::new();
    let script = {
        let stop_flag = Arc::clone(&stop_flag);
        let progress = progress.clone();
        Arc::new(move || {
            // About 4 s of steps, longer than the grace.
            for step in 0..80 {
                if step == 4 {
                    // Ctrl-C lands mid-collection while progress flows.
                    stop_flag.store(true, Ordering::SeqCst);
                }
                progress.bump();
                std::thread::sleep(Duration::from_millis(50));
            }
        })
    };
    let (in_time, outcome) = run_wedged(
        script,
        None,
        stop_flag,
        write,
        progress,
        // Unread on the stop path (the short grace rules instead).
        Duration::from_millis(100),
        Duration::from_secs(5),
        false,
    );
    assert!(in_time, "the stop abandons the progressing worker");
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(outcome.collects, 1);
    assert_eq!(outcome.applies, 0, "the abandoned pass never applies");
    assert_eq!(
        outcome.commits, 1,
        "the terminal commit publishes the abandonment gap"
    );
    assert_eq!(outcome.pass_markers, 0);
    assert_eq!(
        outcome.stop_markers, 1,
        "the terminal marker streams the gap"
    );
    assert_eq!(outcome.stops, 1, "the host stops exactly once");
    assert_eq!(
        outcome.gaps,
        vec![(
            "collection abandoned (wedged worker)".to_string(),
            "operator stop during pass 0 collection; the worker was still running \
                 after the 2s abandon grace, so this pass was abandoned"
                .to_string()
        )],
    );
}

#[test]
fn direct_wedged_worker_abandons_after_an_operator_stop() {
    // Direct seam with a short grace: the pipe-blocked job never
    // returns, the stop is set, so the wait abandons (it would hang
    // forever without the bound). The elapsed pins the grace from both
    // sides: at least the grace waited, far below any hang.
    let (read_fd, write) = blocking_pipe();
    let grace = Duration::from_millis(100);
    let start = Instant::now();
    let outcome = collect_with_timeout(Duration::from_secs(5), move || {
        collect_off_thread_with_deadline(
            move || {
                block_on_pipe(read_fd);
                7
            },
            Duration::from_millis(1),
            &mut || {},
            None,
            &|| true,
            grace,
            grace,
            &CollectionProgress::new(),
        )
    })
    .expect("the wait stays bounded");
    let elapsed = start.elapsed();
    drop(write);
    assert!(
        matches!(
            outcome,
            CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop)
        ),
        "a wedged worker abandons after a stop"
    );
    assert!(
        elapsed >= grace,
        "the wait honors the grace before abandoning ({elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "the wait stays bounded ({elapsed:?})"
    );
}

#[test]
fn direct_scoped_worker_wedge_abandons_after_an_operator_stop() {
    // Domination pin (class table): sharded inner work (sweep, confirm,
    // proof scopes) wedges on an uninterruptible scope join, exactly
    // like this scoped pipe read — and the outer wait still abandons,
    // so the run never waits on an inner scope. After the release the
    // detached worker's scope joins and the worker drains (no leak).
    let (read_fd, write) = blocking_pipe();
    let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let drained_by_worker = std::sync::Arc::clone(&drained);
    let grace = Duration::from_millis(100);
    let start = Instant::now();
    let outcome = collect_with_timeout(Duration::from_secs(5), move || {
        collect_off_thread_with_deadline(
            move || {
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        block_on_pipe(read_fd);
                    });
                });
                drained_by_worker.store(true, Ordering::SeqCst);
                7
            },
            Duration::from_millis(1),
            &mut || {},
            None,
            &|| true,
            grace,
            grace,
            &CollectionProgress::new(),
        )
    })
    .expect("the wait stays bounded");
    let elapsed = start.elapsed();
    assert!(
        matches!(
            outcome,
            CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop)
        ),
        "a wedged inner scope abandons after a stop"
    );
    assert!(
        elapsed >= grace,
        "the wait honors the grace before abandoning ({elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "the wait stays bounded ({elapsed:?})"
    );
    // Release the wedge: EOF frees the scoped read, the detached
    // worker's scope joins, and the worker drains.
    drop(write);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !drained.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "the detached worker drains after the release"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn direct_wedged_worker_abandons_after_the_deadline() {
    let (read_fd, write) = blocking_pipe();
    // The deadline note is thread-local, so it is taken inside the
    // timeout thread and handed back with the outcome.
    let (outcome, noted) = collect_with_timeout(Duration::from_secs(5), move || {
        take_collection_deadline_noted_for_test();
        let outcome = collect_off_thread_with_deadline(
            move || {
                block_on_pipe(read_fd);
                7
            },
            Duration::from_millis(1),
            &mut || {},
            Some(Instant::now() - Duration::from_secs(1)),
            &|| false,
            Duration::from_millis(50),
            Duration::from_millis(50),
            &CollectionProgress::new(),
        );
        (outcome, take_collection_deadline_noted_for_test())
    })
    .expect("the wait stays bounded");
    drop(write);
    assert!(
        matches!(
            outcome,
            CollectionOutcome::Abandoned(CollectionAbandonCause::Deadline)
        ),
        "a wedged worker abandons past the deadline"
    );
    assert!(
        noted,
        "the deadline is still named once before the abandonment"
    );
}

#[test]
fn direct_stop_wins_over_a_passed_deadline() {
    let (read_fd, write) = blocking_pipe();
    let outcome = collect_with_timeout(Duration::from_secs(5), move || {
        collect_off_thread_with_deadline(
            move || {
                block_on_pipe(read_fd);
                7
            },
            Duration::from_millis(1),
            &mut || {},
            Some(Instant::now() - Duration::from_secs(1)),
            &|| true,
            Duration::from_millis(50),
            Duration::from_millis(50),
            &CollectionProgress::new(),
        )
    })
    .expect("the wait stays bounded");
    drop(write);
    assert!(
        matches!(
            outcome,
            CollectionOutcome::Abandoned(CollectionAbandonCause::OperatorStop)
        ),
        "an operator stop is the salient cause when both end the run"
    );
}

#[test]
fn direct_spawn_failure_abandons_at_once_when_a_stop_pends() {
    // No worker exists to detach: a pending stop refuses at once as a
    // spawn failure (never a wedged worker) without running the
    // (possibly wedged) job inline on the loop thread.
    let ran = Arc::new(AtomicBool::new(false));
    let outcome = worker_spawn_test::fail_next({
        let ran = Arc::clone(&ran);
        move || {
            collect_off_thread_with_deadline(
                move || {
                    ran.store(true, Ordering::SeqCst);
                    7
                },
                Duration::from_millis(1),
                &mut || {},
                None,
                &|| true,
                Duration::from_millis(50),
                Duration::from_millis(50),
                &CollectionProgress::new(),
            )
        }
    });
    assert!(
        matches!(outcome, CollectionOutcome::SpawnFailed),
        "spawn failure with a pending stop refuses at once as a spawn failure"
    );
    assert!(!ran.load(Ordering::SeqCst), "the job never ran inline");
}

#[test]
fn direct_spawn_failure_refuses_without_running_inline() {
    // A spawn failure must never run the job inline on the loop
    // thread: a trigger landing mid-inline-run could not abandon it.
    // Refuse at once, even with no trigger pending at spawn time.
    let (read_fd, write) = blocking_pipe();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let ran = Arc::new(AtomicBool::new(false));
    // A stop lands mid-run: the refusal must not depend on the
    // trigger being already pending when the spawn fails.
    let stopper = std::thread::spawn({
        let stop_flag = Arc::clone(&stop_flag);
        move || {
            std::thread::sleep(Duration::from_millis(50));
            stop_flag.store(true, Ordering::SeqCst);
        }
    });
    let outcome = collect_with_timeout(Duration::from_secs(3), {
        let ran = Arc::clone(&ran);
        let stop_flag = Arc::clone(&stop_flag);
        move || {
            worker_spawn_test::fail_next(move || {
                let stop_flag = Arc::clone(&stop_flag);
                collect_off_thread_with_deadline(
                    move || {
                        ran.store(true, Ordering::SeqCst);
                        block_on_pipe(read_fd);
                        7
                    },
                    Duration::from_millis(1),
                    &mut || {},
                    None,
                    &move || stop_flag.load(Ordering::SeqCst),
                    Duration::from_millis(50),
                    Duration::from_millis(50),
                    &CollectionProgress::new(),
                )
            })
        }
    });
    stopper.join().unwrap();
    drop(write);
    let outcome = outcome.expect("the wait stays bounded past a mid-run stop");
    assert!(
        matches!(outcome, CollectionOutcome::SpawnFailed),
        "spawn failure refuses without running inline"
    );
    assert!(!ran.load(Ordering::SeqCst), "the wedged job never ran");
}

#[test]
fn spawn_failure_at_pass0_refuses_with_a_named_gap() {
    // The run-loop twin: a pass-0 spawn failure publishes prior
    // passes (none here) with the named spawn gap and ends the run
    // with output; the job never runs anywhere.
    let (_read_fd, write) = blocking_pipe();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let ran = Arc::new(AtomicBool::new(false));
    let script = {
        let ran = Arc::clone(&ran);
        Arc::new(move || {
            ran.store(true, Ordering::SeqCst);
        })
    };
    let (in_time, outcome) = run_wedged(
        script,
        None,
        stop_flag,
        write,
        CollectionProgress::new(),
        Duration::from_millis(100),
        Duration::from_secs(3),
        true,
    );
    assert!(in_time, "the refused run finishes");
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(outcome.collects, 1);
    assert_eq!(outcome.applies, 0, "the refused pass never applies");
    assert_eq!(
        outcome.commits, 1,
        "the terminal commit publishes the spawn gap"
    );
    assert_eq!(outcome.pass_markers, 0);
    assert_eq!(
        outcome.stop_markers, 1,
        "the terminal marker streams the gap"
    );
    assert_eq!(outcome.stops, 1, "the host stops exactly once");
    assert!(
        !ran.load(Ordering::SeqCst),
        "the collection job never ran anywhere"
    );
    assert_eq!(
        outcome.gaps,
        vec![(
            "collection abandoned (worker spawn failed)".to_string(),
            "pass 0 collection never started: the worker thread could not be \
                 spawned, so this pass was abandoned"
                .to_string()
        )],
    );
}

#[test]
fn plain_collect_runs_inline_on_spawn_failure() {
    // The statically-unarmed wait keeps the inline fallback: with no
    // deadline and a never-true stop, no trigger can ever arrive, so
    // running here is exactly a direct call.
    let outcome = worker_spawn_test::fail_next(|| {
        collect_off_thread(|| 7, Duration::from_millis(1), &mut || {})
    });
    assert_eq!(outcome, 7, "the unarmed wait still runs inline");
}
