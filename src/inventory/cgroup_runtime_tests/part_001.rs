use scopekit_cgroup::walk::{
    CgroupWalkLimits, CgroupWalkState, CollectionControl, CollectionStop,
};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

type JobWrapper = Box<dyn FnOnce(CgroupCollectJob) -> CgroupCollectJob>;

struct ObservedDriver<'a> {
    inner: ClassicDriver<'a>,
    wrapper: Option<JobWrapper>,
    tick: Option<Box<dyn FnMut()>>,
    collections: Arc<AtomicUsize>,
    log: Rc<RefCell<Vec<String>>>,
    /// Every collection job's worker control, in `collector` order: pins
    /// which deadline (if any) each pass's worker ran under.
    job_controls: Arc<std::sync::Mutex<Vec<CollectionControl>>>,
}

impl<'a> ObservedDriver<'a> {
    fn new(
        coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
        control: CollectionControl,
    ) -> Self {
        let seal_scope = coordinator.engine_scope_for_test();
        Self {
            inner: ClassicDriver {
                coordinator,
                inventory_scope: None,
                scope: InventoryRunScope::Cgroup,
                seal_scope,
                cgroup: Some(CgroupDriverState {
                    observer: None,
                    continuation: Some(CgroupWalkState::default()),
                    limits: CgroupWalkLimits::default(),
                    control,
                    deadline: None,
                    last_outcome: None,
                    resume: SnapshotResumeLedger::default(),
                }),
                max_scan_pids: None,
                guard: UnavailableImageGuard,
                deadline: None,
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
            },
            wrapper: None,
            tick: None,
            collections: Arc::new(AtomicUsize::new(0)),
            log: Rc::default(),
            job_controls: Arc::default(),
        }
    }
}

impl PassDriver<PidPin> for ObservedDriver<'_> {
    type Host = InventoryCoordinator<OsProcessSource>;
    fn host(&mut self) -> &mut Self::Host {
        self.inner.host()
    }
    fn collector(&mut self) -> CollectJob {
        self.collections.fetch_add(1, Ordering::SeqCst);
        let job = self.inner.collector();
        if let CollectJob::Cgroup { control, .. } = &job {
            self.job_controls.lock().unwrap().push(control.clone());
        }
        match (job, self.wrapper.take()) {
            (
                CollectJob::Cgroup {
                    control,
                    task: Ok(task),
                    progress,
                },
                Some(wrapper),
            ) => CollectJob::Cgroup {
                control,
                task: Ok(wrapper(task)),
                progress,
            },
            (job, _) => job,
        }
    }
    fn collection_control(&self) -> Option<CollectionControl> {
        self.inner.collection_control()
    }
    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<PidPin>,
        now: u64,
    ) -> Result<PassReport> {
        self.log.borrow_mut().push("apply".into());
        self.inner.apply(collected, identity, now)
    }
    fn commit(&mut self, changed: bool) -> Result<()> {
        self.log.borrow_mut().push("commit".into());
        self.inner.commit(changed)
    }
    fn finish_pass(&mut self, report: &mut PassReport) -> Result<()> {
        self.log.borrow_mut().push("completion".into());
        self.inner.finish_pass(report)
    }
    fn snapshot_resume_pending(&mut self) -> bool {
        self.inner.snapshot_resume_pending()
    }
    fn on_tick(&mut self) {
        self.inner.on_tick();
        if let Some(tick) = &mut self.tick {
            tick();
        }
    }
}

fn clock(stop: &dyn Fn() -> bool) -> LoopClock<'_> {
    LoopClock {
        deadline: None,
        stop,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::from_millis(1),
    }
}

#[test]
fn cgroup_runtime_stopped_startup_performs_no_collection() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let control = CollectionControl::new(None);
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let calls = driver.collections.clone();
    let mut publications = 0;
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &clock(&|| true),
        None,
        &mut |_, publication| {
            if matches!(publication, Publish::Pass { .. }) {
                publications += 1;
            }
            Ok(())
        },
    );
    assert!(result.error.is_none());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "startup stop precedes the first collection operation"
    );
    assert_eq!(publications, 0);
    assert_eq!(control.check(), Err(CollectionStop::OperatorStop));
    assert_eq!(driver.inner.coordinator.registry().caller_count(), 0);
}

/// The main tick acts only after an actual positive /proc maps read returned.
fn returning_read_gate(stop_on_tick: bool) {
    returning_read_control_gate(
        if stop_on_tick {
            GateStop::Operator
        } else {
            GateStop::Healthy
        },
        false,
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GateStop {
    Healthy,
    Operator,
    Deadline,
}

fn returning_read_control_gate(reason: GateStop, native: bool) {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let expired = Arc::new(AtomicBool::new(false));
    let clock_expired = expired.clone();
    let base = Instant::now();
    let deadline = (reason == GateStop::Deadline).then_some(base + Duration::from_secs(1));
    // Production wires the run control to the shared operator-stop signal,
    // which the pass-0 worker control inherits through `without_deadline`
    // and reads directly in every checkpoint and at `freeze_at_return`. The
    // test must model the stop the same way: a `clock.stop` latch alone races
    // the worker's return (the loop latches the worker control only while
    // `!worker_returned`, after the tick already released the worker).
    let operator_source = Arc::new(AtomicUsize::new(0));
    let control = CollectionControl::with_clock(deadline, move || {
        if clock_expired.load(Ordering::SeqCst) {
            base + Duration::from_secs(1)
        } else {
            base
        }
    })
    .with_operator_stop_source(Arc::clone(&operator_source));
    let (capture, native_log) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let lane = native.then(|| {
        NativeLane::start(capture, &mut coordinator, LaneWindows::PROVISIONAL, None)
            .map_err(|(_, reason)| reason)
            .unwrap()
    });
    let initial_services = native_log
        .borrow()
        .iter()
        .filter(|entry| *entry == "service")
        .count();
    let serviced_while_held = Rc::new(std::cell::Cell::new(false));
    let tick_service = serviced_while_held.clone();
    let tick_native_log = native_log.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let returned = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let (read_sender, read_receiver) = mpsc::sync_channel(1);
    let (release_sender, release_receiver) = mpsc::sync_channel(1);
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let calls = driver.collections.clone();
    let worker_reads = reads.clone();
    let worker_returned = returned.clone();
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            let mut first = true;
            let collection = scopekit_procfs::maps_read::test_hook::observe(
                move |bytes| {
                    if bytes > 0 {
                        worker_reads.fetch_add(1, Ordering::SeqCst);
                        if first {
                            first = false;
                            read_sender.send(()).unwrap();
                            release_receiver
                                .recv_timeout(Duration::from_secs(5))
                                .expect("main service tick must release the returning read");
                        }
                    }
                },
                job,
            );
            worker_returned.store(true, Ordering::SeqCst);
            collection
        })
    }));
    let tick_stop = stop.clone();
    let tick_source = operator_source.clone();
    let tick_count = ticks.clone();
    driver.tick = Some(Box::new(move || {
        if read_receiver.try_recv().is_ok() {
            // Mirrors dashboard quit: drawing sets stop; cancellation must
            // be latched after on_tick returns, before the next worker unit.
            tick_stop.store(reason == GateStop::Operator, Ordering::SeqCst);
            if reason == GateStop::Operator {
                // The production signal reaches the worker control directly
                // through the shared source, so the held worker's checkpoints
                // and its return freeze observe the stop however the loop's
                // own latch interleaves with the worker's return.
                tick_source.store(1, Ordering::SeqCst);
            }
            expired.store(reason == GateStop::Deadline, Ordering::SeqCst);
            if native {
                tick_service.set(
                    tick_native_log
                        .borrow()
                        .iter()
                        .filter(|entry| *entry == "service")
                        .count()
                        > initial_services,
                );
            }
            tick_count.fetch_add(1, Ordering::SeqCst);
            release_sender.send(()).unwrap();
        }
    }));
    let stop_requested = || stop.load(Ordering::SeqCst);
    let mut loop_clock = clock(&stop_requested);
    loop_clock.deadline = deadline;
    let mut terminal_publications = 0;
    let result = run_classic_finalizing(&mut driver, lane, &loop_clock, None, &mut |_, point| {
        if matches!(point, Publish::Stop { .. }) {
            terminal_publications += 1;
        }
        Ok(())
    });
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        reads.load(Ordering::SeqCst) > 0,
        "actual scanner I/O reached the returning-read gate"
    );
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    assert!(
        returned.load(Ordering::SeqCst),
        "the owned worker returned before finalization"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no next or recovery collection after stop"
    );
    if reason == GateStop::Healthy {
        assert_eq!(control.check(), Ok(()));
        assert_eq!(driver.inner.coordinator.registry().caller_count(), 1);
        assert!(driver.inner.coordinator.registry().edges().next().is_some());
    } else if reason == GateStop::Deadline {
        // Owner rule 2026-11-09: pass 0 completes past the deadline,
        // so the run publishes the scanned caller like the healthy
        // twin instead of discarding into 0 callers. The run control
        // still latches, and the staged delta is never taken past
        // the stop.
        assert_eq!(control.check(), Err(CollectionStop::Deadline));
        assert_eq!(driver.inner.coordinator.registry().caller_count(), 1);
        assert!(driver.inner.coordinator.registry().edges().next().is_some());
        assert!(
            !driver
                .inner
                .coordinator
                .take_target_delta()
                .endpoints
                .is_empty(),
            "the completed commit stages its delta; the stopped run takes nothing"
        );
    } else {
        assert_eq!(control.check(), Err(CollectionStop::OperatorStop));
        assert_eq!(
            driver.inner.coordinator.registry().caller_count(),
            0,
            "an operator stop still cancels the worker promptly"
        );
        assert!(
            driver
                .inner
                .coordinator
                .take_target_delta()
                .endpoints
                .is_empty()
        );
    }
    if native {
        assert!(
            serviced_while_held.get(),
            "native lifecycle service continues while the returning read is held"
        );
        let stopped = result
            .stopped
            .as_ref()
            .expect("active native lane finalizes");
        assert_eq!(stopped.summary.passes, 1);
        assert!(matches!(
            stopped.summary.retirement,
            crate::inventory_capture::Retirement::Closed(_)
        ));
        assert_eq!(terminal_publications, 1);
        let log = native_log.borrow();
        let begin_stop = log.iter().position(|entry| entry == "begin_stop").unwrap();
        assert!(log[..begin_stop].iter().any(|entry| entry == "read"));
        assert!(log[begin_stop + 1..].iter().any(|entry| entry == "read"));
    }
}

#[test]
fn cgroup_runtime_explicit_deadline_during_returning_worker_stops_owned_job() {
    returning_read_control_gate(GateStop::Deadline, false);
}

#[test]
fn cgroup_runtime_cancelled_worker_keeps_native_service_join_and_finalization() {
    returning_read_control_gate(GateStop::Operator, true);
}

/// Owner rule 2026-11-09: a timed `--cgroup` run shorter than the
/// first full pass publishes the members its pass-0 collection saw
/// instead of discarding into 0 callers. The deadline expires
/// mid-collection (after the first scanner read returns, like the
/// busy-host shape); the scanned provider caller must still publish.
#[test]
fn cgroup_short_timed_run_publishes_scanned_pass0() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let base = Instant::now();
    let deadline = base + Duration::from_millis(200);
    let control = CollectionControl::new(Some(deadline));
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let calls = driver.collections.clone();
    let reads = Arc::new(AtomicUsize::new(0));
    let worker_reads = reads.clone();
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            let mut first = true;
            scopekit_procfs::maps_read::test_hook::observe(
                move |bytes| {
                    if bytes > 0 {
                        worker_reads.fetch_add(1, Ordering::SeqCst);
                        if first {
                            first = false;
                            let bound = Instant::now() + Duration::from_secs(10);
                            while Instant::now() < deadline {
                                assert!(
                                    Instant::now() < bound,
                                    "the held read must see the deadline pass"
                                );
                                std::thread::yield_now();
                            }
                        }
                    }
                },
                job,
            )
        })
    }));
    let stop_requested = || false;
    let mut loop_clock = clock(&stop_requested);
    loop_clock.deadline = Some(deadline);
    let mut pass_publications = 0;
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &loop_clock,
        None,
        &mut |_, point| {
            if matches!(point, Publish::Pass { .. }) {
                pass_publications += 1;
            }
            Ok(())
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        reads.load(Ordering::SeqCst) > 0,
        "actual scanner I/O reached the held read"
    );
    assert_eq!(
        control.check(),
        Err(CollectionStop::Deadline),
        "the deadline latched during the held collection"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no next or recovery collection after the stop"
    );
    assert_eq!(pass_publications, 1, "pass 0 still publishes");
    assert!(
        result.zero_pass.is_none(),
        "a publishing pass is not a zero-pass run"
    );
    assert_eq!(
        driver.inner.coordinator.registry().caller_count(),
        1,
        "the scanned caller publishes instead of discarding to 0"
    );
    assert!(
        driver.inner.coordinator.registry().edges().next().is_some(),
        "the scanned caller's module edge publishes"
    );
}

/// Pass 0 runs deadline-free inside the worker (`without_deadline`) so a
/// progressing pass completes past the run deadline — but the outer wait
/// still applies the stall rule: a pass-0 worker that publishes no progress
/// past the deadline abandons with the named gap instead of hanging the run.
///
/// The run lives on an owned thread under an outer bound (the domination
/// twin shape): if the outer stall rule regresses, the test fails instead
/// of hanging the suite with the wedge held.
#[test]
fn cgroup_pass0_without_deadline_still_abandons_a_stalled_worker() {
    struct Pass0Record {
        error: Option<String>,
        calls: usize,
        pass_publications: usize,
        seen: Vec<CollectionControl>,
        gaps: Vec<(String, String)>,
        control: CollectionControl,
    }
    // The scene and the run control stay on the run thread: the
    // coordinator borrows `!Send` engine state, so only the channel ends
    // cross into it.
    let (wedge_tx, wedge_rx) = mpsc::channel::<()>();
    // Main-held release: a send frees the worker's hold on every path.
    let release = wedge_tx.clone();
    drop(wedge_tx);
    let (held_tx, held_rx) = mpsc::channel::<()>();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let record = std::sync::Arc::new(std::sync::Mutex::new(None::<Pass0Record>));
    let worker = std::thread::spawn({
        let done = std::sync::Arc::clone(&done);
        let record = std::sync::Arc::clone(&record);
        move || {
            let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
            // The deadline has passed for the wait on the worker. The run
            // itself learns it when the worker holds its collection, so that
            // it starts one, however slow the machine is.
            let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let deadline = Instant::now();
            let clock_held = std::sync::Arc::clone(&held);
            let now = move || {
                if clock_held.load(Ordering::SeqCst) {
                    Instant::now()
                } else {
                    deadline - Duration::from_millis(1)
                }
            };
            let control = CollectionControl::with_clock(Some(deadline), now.clone());
            let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
            let calls = driver.collections.clone();
            let seen = driver.job_controls.clone();
            driver.wrapper = Some(Box::new(move |job| {
                Box::new(move || {
                    // The collect runs first so the release path returns a
                    // real value; the hold models a worker stalled past the
                    // deadline with no further progress.
                    let collected = job();
                    held.store(true, Ordering::SeqCst);
                    let _ = held_tx.send(());
                    let _ = wedge_rx.recv();
                    collected
                })
            }));
            let stop_requested = || false;
            let mut loop_clock = clock(&stop_requested);
            loop_clock.deadline = Some(deadline);
            loop_clock.now = &now;
            let mut pass_publications = 0;
            // The stall-window override is thread-local: it must be set on
            // the run thread, like the domination twins do.
            let result = crate::inventory_capture::collection_stall_window_test::with_window(
                Duration::from_millis(100),
                || {
                    run_classic_finalizing::<PidPin, _, FacadeLane>(
                        &mut driver,
                        None,
                        &loop_clock,
                        None,
                        &mut |_, point| {
                            if matches!(point, Publish::Pass { .. }) {
                                pass_publications += 1;
                            }
                            Ok(())
                        },
                    )
                },
            );
            *record.lock().unwrap() = Some(Pass0Record {
                error: result.error.as_ref().map(|error| format!("{error:?}")),
                calls: calls.load(Ordering::SeqCst),
                pass_publications,
                seen: seen.lock().unwrap().clone(),
                gaps: driver
                    .inner
                    .coordinator
                    .registry()
                    .gaps()
                    .iter()
                    .map(|gap| (gap.subject.clone(), gap.reason.clone()))
                    .collect(),
                control: control.clone(),
            });
            done.store(true, Ordering::SeqCst);
        }
    });
    held_rx.recv().expect("the run starts its pass-0 collection");
    let outer = Duration::from_secs(10);
    let start = Instant::now();
    while !done.load(Ordering::SeqCst) && start.elapsed() < outer {
        std::thread::sleep(Duration::from_millis(10));
    }
    let in_time = done.load(Ordering::SeqCst);
    // Release the wedge in all cases: the detached worker returns its held
    // collection, so the run must finish after this on every code path.
    let _ = release.send(());
    let start = Instant::now();
    while !done.load(Ordering::SeqCst) && start.elapsed() < outer {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        done.load(Ordering::SeqCst),
        "releasing the wedge did not free the run (test bug)"
    );
    worker
        .join()
        .expect("the run thread joins after the release");
    let record = record.lock().unwrap().take().expect("the run recorded");
    assert!(
        in_time,
        "the abandoning run finishes inside the outer bound"
    );
    assert!(record.error.is_none(), "{:?}", record.error);
    assert_eq!(record.calls, 1, "one pass-0 collection ran");
    assert_eq!(
        record.pass_publications, 0,
        "the stalled pass never publishes"
    );
    // The fork held: the run control kept the deadline while the pass-0
    // job's worker control ran without one — and the outer wait abandoned
    // it anyway after the no-progress window.
    assert_eq!(
        record.control.check(),
        Err(CollectionStop::Deadline),
        "the run control saw the deadline pass"
    );
    assert_eq!(record.seen.len(), 1, "one pass-0 job ran");
    assert_eq!(
        record.seen[0].check(),
        Ok(()),
        "the pass-0 worker ran deadline-free"
    );
    assert!(
        record.gaps.iter().any(|(subject, reason)| subject
            == crate::inventory_capture::ABANDONED_COLLECTION_SUBJECT
            && reason
                == "deadline exceeded during pass 0 collection; the worker published no \
                    progress for 100ms, so this pass was abandoned"),
        "the abandonment gap publishes: {:?}",
        record.gaps
    );
}

/// Live twin of the kept pass: with a native lane the completed
/// pass-0 collection publishes its caller beside the
/// `stopped before attach` scope gap (counts never attached; no
/// attach starts after the stop), and the owned stop still drains.
#[test]
fn cgroup_short_timed_run_keeps_live_pass_with_attach_gap() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let (capture, _native_log) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let lane = NativeLane::start(capture, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let base = Instant::now();
    let deadline = base + Duration::from_millis(200);
    let control = CollectionControl::new(Some(deadline));
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let reads = Arc::new(AtomicUsize::new(0));
    let worker_reads = reads.clone();
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            let mut first = true;
            scopekit_procfs::maps_read::test_hook::observe(
                move |bytes| {
                    if bytes > 0 {
                        worker_reads.fetch_add(1, Ordering::SeqCst);
                        if first {
                            first = false;
                            let bound = Instant::now() + Duration::from_secs(10);
                            while Instant::now() < deadline {
                                assert!(
                                    Instant::now() < bound,
                                    "the held read must see the deadline pass"
                                );
                                std::thread::yield_now();
                            }
                        }
                    }
                },
                job,
            )
        })
    }));
    let stop_requested = || false;
    let mut loop_clock = clock(&stop_requested);
    loop_clock.deadline = Some(deadline);
    let result = run_classic_finalizing(&mut driver, Some(lane), &loop_clock, None, &mut |_, _| {
        Ok(())
    });
    assert!(result.error.is_none(), "{:?}", result.error);
    assert!(
        reads.load(Ordering::SeqCst) > 0,
        "actual scanner I/O reached the held read"
    );
    assert_eq!(
        control.check(),
        Err(CollectionStop::Deadline),
        "the deadline latched during the held collection"
    );
    let stopped = result.stopped.as_ref().expect("the owned stop drains");
    assert_eq!(stopped.summary.passes, 1, "the kept pass is the run");
    assert!(
        result.zero_pass.is_none(),
        "a kept pass is not a zero-pass run"
    );
    assert_eq!(
        driver.inner.coordinator.registry().caller_count(),
        1,
        "the scanned caller publishes instead of discarding to 0"
    );
    assert!(
        driver.inner.coordinator.registry().edges().next().is_some(),
        "the scanned caller's module edge publishes"
    );
    let gaps = driver.inner.coordinator.registry().gaps();
    assert!(
        gaps.iter()
            .any(|gap| gap.subject == crate::inventory_capture::STOPPED_BEFORE_ATTACH_SUBJECT),
        "the live kept pass names stopped-before-attach: {:?}",
        gaps.iter().map(|gap| &gap.subject).collect::<Vec<_>>()
    );
}

/// Twin: a run whose deadline already passed before pass 0 starts
/// collected nothing, so it stays an honest empty: 0 callers with
/// the cancelled-before-launch gap and the zero-pass diagnostic.
#[test]
fn cgroup_preexpired_deadline_stays_honest_empty() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let deadline = Instant::now();
    let control = CollectionControl::new(Some(deadline));
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let calls = driver.collections.clone();
    let stop_requested = || false;
    let mut loop_clock = clock(&stop_requested);
    loop_clock.deadline = Some(deadline);
    let mut pass_publications = 0;
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &loop_clock,
        None,
        &mut |_, point| {
            if matches!(point, Publish::Pass { .. }) {
                pass_publications += 1;
            }
            Ok(())
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no collection starts past the deadline"
    );
    assert_eq!(pass_publications, 0, "no pass publishes");
    assert_eq!(
        driver.inner.coordinator.registry().caller_count(),
        0,
        "nothing was seen, so 0 callers is honest"
    );
    let zero = result.zero_pass.expect("the honest empty stays zero-pass");
    assert_eq!(
        zero.cause,
        crate::inventory_capture::ZeroPassCause::Deadline
    );
    assert_eq!(zero.discarded, 0, "no collection ran to discard");
    let gaps = driver.inner.coordinator.registry().gaps();
    assert!(
        gaps.iter()
            .any(|gap| gap.subject == "cgroup collection cancelled before launch"),
        "the before-launch stop is named: {:?}",
        gaps.iter().map(|gap| &gap.subject).collect::<Vec<_>>()
    );
    assert!(
        gaps.iter()
            .any(|gap| gap.subject == crate::inventory_capture::ZERO_PASS_GAP_SUBJECT),
        "the zero-pass diagnostic is staged: {:?}",
        gaps.iter().map(|gap| &gap.subject).collect::<Vec<_>>()
    );
}

#[test]
fn cgroup_runtime_stopped_native_startup_finalizes_without_fabricating_pass() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let (capture, log) = crate::inventory_capture::tests::cgroup_runtime_lane();
    let lane = NativeLane::start(capture, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let control = CollectionControl::new(None);
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let result = run_classic_finalizing(
        &mut driver,
        Some(lane),
        &clock(&|| true),
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { events, .. } => {
                    stop_publications += 1;
                    assert!(
                        !events
                            .iter()
                            .any(|event| matches!(event, CallerEvent::Admitted { .. }))
                    );
                }
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert_eq!(driver.collections.load(Ordering::SeqCst), 0);
    assert_eq!(driver.inner.coordinator.passes(), 0);
    assert_eq!(pass_publications, 0);
    assert_eq!(stop_publications, 1);
    assert_eq!(control.check(), Err(CollectionStop::OperatorStop));
    let stopped = result
        .stopped
        .as_ref()
        .expect("zero-pass active capture retires");
    assert_eq!(stopped.summary.passes, 0);
    assert!(matches!(
        stopped.summary.retirement,
        crate::inventory_capture::Retirement::Closed(_)
    ));
    let log = log.borrow();
    let begin_stop = log.iter().position(|entry| entry == "begin_stop").unwrap();
    assert!(log[..begin_stop].iter().any(|entry| entry == "read"));
    assert!(log[begin_stop + 1..].iter().any(|entry| entry == "read"));
}

#[test]
fn cgroup_runtime_wait_tick_after_draw_latches_operator_stop() {
    returning_read_gate(true);
}

#[test]
fn cgroup_runtime_returning_read_healthy_keeps_useful_snapshot() {
    returning_read_gate(false);
}

#[test]
fn cgroup_runtime_fast_result_stop_is_checked_before_apply_commit() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let stop = Arc::new(AtomicBool::new(false));
    let control = CollectionControl::new(None);
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let worker_stop = stop.clone();
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            let collection = job();
            worker_stop.store(true, Ordering::SeqCst);
            collection
        })
    }));
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &clock(&|| stop.load(Ordering::SeqCst)),
        None,
        &mut |_, _| Ok(()),
    );
    assert!(result.error.is_none());
    assert_eq!(driver.collections.load(Ordering::SeqCst), 1);
    assert_eq!(control.check(), Err(CollectionStop::OperatorStop));
    // Owner rule 2026-11-09: the stop landed after the collection
    // completed, so the completed collection still applies instead
    // of discarding into 0 callers (the cgroup twin of the kept
    // pass-0). The run control still latches, and no second
    // collection starts.
    assert_eq!(driver.inner.coordinator.registry().caller_count(), 1);
    assert!(
        !driver
            .inner
            .coordinator
            .take_target_delta()
            .endpoints
            .is_empty(),
        "the completed commit stages its delta; the stopped run takes nothing"
    );
}
