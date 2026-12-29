
struct F9Pin;
struct F9Targets;
impl CaptureTargets for F9Targets {
    fn target(&self, _object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        None
    }
}

struct F9Host {
    stops: usize,
    stages: usize,
    targets: F9Targets,
    stop_calls: Option<Rc<Cell<u64>>>,
    stage_marks: Vec<(u64, usize)>,
    gaps: Vec<(String, String)>,
    /// Gaps staged but not yet committed (the settle-owed probe).
    staged: Vec<(String, String)>,
    /// Staged gaps a commit published (the settle-owed probe).
    committed: Vec<(String, String)>,
    /// A pending activation delta (the stopped-collection twin seeds
    /// a backlog before pass 0).
    pending_delta: Option<TargetDelta>,
    /// Every extend receipt's (attached, deferred) shape, in order.
    receipts: Vec<(usize, usize)>,
}
impl F9Host {
    fn new() -> Self {
        Self {
            stops: 0,
            stages: 0,
            targets: F9Targets,
            stop_calls: None,
            stage_marks: Vec::new(),
            gaps: Vec::new(),
            staged: Vec::new(),
            committed: Vec::new(),
            pending_delta: None,
            receipts: Vec::new(),
        }
    }
}
impl LaneHost<F9Pin> for F9Host {
    fn begin_capture_coverage(&mut self, _scope: CaptureScopeCoverage) {}
    fn abandon_capture_coverage(&mut self) {}
    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, _kind: ReceiptKind) {
        self.receipts
            .push((receipt.attached.len(), receipt.deferred.endpoints.len()));
    }
    fn note_capture_custody(&mut self, _custody: &ScopeCustody) {}
    fn has_pending_targets(&self) -> bool {
        self.pending_delta.is_some()
    }
    fn take_target_delta(&mut self) -> TargetDelta {
        self.pending_delta.take().unwrap_or_default()
    }
    fn capture_targets(&self) -> &dyn CaptureTargets {
        &self.targets
    }
    fn stage_native(
        &mut self,
        _batch: NativeBatch,
        _identity: &mut dyn NativeIdentity<F9Pin>,
        _now_ns: u64,
    ) -> NativeReceipt {
        self.stages += 1;
        let calls = self.stop_calls.as_ref().map_or(0, |calls| calls.get());
        self.stage_marks.push((calls, self.stops));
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

struct F9Driver {
    host: F9Host,
    collects: usize,
    applies: usize,
    commits: usize,
    applied: Rc<Cell<usize>>,
    arm_stop_on_collect: Option<Rc<Cell<bool>>>,
    /// Runs first inside the worker collection (which joins before
    /// the loop's post-collection gate), so a test can advance its
    /// controlled clock deterministically mid-collection.
    on_collect: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Mirrors `collects` for stop closures that arm on a later pass.
    collect_count: Option<Rc<Cell<usize>>>,
    /// A begun finish pends beside the lane (the settle-owed probe).
    pending: bool,
    /// The settle holds the pending finish and stages its gap.
    settle_stages_held: bool,
}
impl F9Driver {
    fn new() -> Self {
        Self {
            host: F9Host::new(),
            collects: 0,
            applies: 0,
            commits: 0,
            applied: Rc::new(Cell::new(0)),
            arm_stop_on_collect: None,
            on_collect: None,
            collect_count: None,
            pending: false,
            settle_stages_held: false,
        }
    }
    fn report(&self) -> PassReport {
        PassReport {
            pass: self.applies as u64,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        }
    }
}
impl PassDriver<F9Pin> for F9Driver {
    type Host = F9Host;
    fn host(&mut self) -> &mut F9Host {
        &mut self.host
    }
    fn collector(&mut self) -> CollectJob {
        self.collects += 1;
        if let Some(count) = &self.collect_count {
            count.set(self.collects);
        }
        if let Some(arm) = &self.arm_stop_on_collect {
            arm.set(true);
        }
        let on_collect = self.on_collect.clone();
        CollectJob::Legacy {
            job: Box::new(move || {
                if let Some(hook) = &on_collect {
                    hook();
                }
                Err(anyhow!("no collection in the stop-latch probe"))
            }),
            progress: CollectionProgress::new(),
        }
    }
    fn apply(
        &mut self,
        _collected: CollectedPass,
        _identity: &mut dyn NativeIdentity<F9Pin>,
        _now_ns: u64,
    ) -> Result<PassReport> {
        self.applies += 1;
        self.applied.set(self.applies);
        Ok(self.report())
    }
    fn commit(&mut self, _engine_changed: bool) -> Result<()> {
        self.commits += 1;
        // The settle-owed probe: a commit publishes staged gaps.
        // Other probes stage nothing, so this drains nothing.
        self.host.committed.append(&mut self.host.staged);
        Ok(())
    }
    fn publication_pending(&self) -> bool {
        self.pending
    }
    fn settle_joint_finish(&mut self) {
        // The settle-owed probe only: hold the pending finish and
        // stage its gap. Other probes never arm this.
        if self.settle_stages_held {
            self.pending = false;
            self.host.staged.push((
                "joint finish held for exit".to_string(),
                "settle-owed probe hold".to_string(),
            ));
        }
    }
}

struct F9Lane {
    domain: NativeDomainId,
    activated: bool,
    begin_stops: usize,
    extends: usize,
    /// Defer every delta whole, so a backlog forms and only ticks
    /// could drain it (the stopped-collection twin).
    defer_all: bool,
    /// The run's stop flag: extends while set count separately, so
    /// the twin asserts zero extends after the stop precisely.
    stop: Option<Rc<Cell<bool>>>,
    extends_after_stop: usize,
    /// Each extend's delta size, in order: the twin pins that no
    /// tick ever took a backlog prefix after the stop.
    extend_deltas: Vec<usize>,
}
impl F9Lane {
    fn new() -> Self {
        Self {
            domain: NativeDomainId::mint(),
            activated: false,
            begin_stops: 0,
            extends: 0,
            defer_all: false,
            stop: None,
            extends_after_stop: 0,
            extend_deltas: Vec::new(),
        }
    }
}
impl NativeIdentity<F9Pin> for F9Lane {
    fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
        None
    }
    fn query_cookie(&mut self, _domain: NativeDomainId, _pin: &F9Pin) -> CookieQuery {
        CookieQuery::NoCookie
    }
}
impl CaptureLane<F9Pin> for F9Lane {
    fn backend(&self) -> crate::attach::AttachWay {
        crate::attach::AttachWay::singles()
    }
    fn domain(&self) -> NativeDomainId {
        self.domain
    }
    fn scope_coverage(&self) -> CaptureScopeCoverage {
        CaptureScopeCoverage::System
    }
    fn extend(
        &mut self,
        delta: TargetDelta,
        _targets: &dyn CaptureTargets,
        _window: ExtendWindow,
    ) -> ExtendReceipt {
        self.extends += 1;
        self.extend_deltas.push(delta.endpoints.len());
        if self.stop.as_ref().is_some_and(|stop| stop.get()) {
            self.extends_after_stop += 1;
        }
        let mut receipt = ExtendReceipt {
            custody: Some(ScopeCustody::System),
            ..ExtendReceipt::default()
        };
        if self.defer_all {
            receipt.deferred = delta;
        }
        if !self.activated {
            self.activated = true;
            receipt.activated_roots = true;
            receipt.exec_coverage = Some(ExecCoverage::scripted(self.domain, now_ns()));
        }
        receipt
    }
    fn service_discovery(&mut self, _window: ReadWindow) -> DiscoveryBatch {
        DiscoveryBatch::scripted(self.domain, Vec::new(), now_ns())
    }
    fn read_witnesses(&mut self, _window: ReadWindow) -> WitnessBatch {
        let stamp = now_ns();
        WitnessBatch {
            domain: self.domain,
            phase: CapturePhase::Active,
            rows: Vec::new(),
            integrity: Vec::new(),
            integrity_total: 0,
            visited: 0,
            sweep_completed: true,
            sweeps_completed: 1,
            row_bound_reached: false,
            deadline_reached: false,
            read_failures: Vec::new(),
            unrecorded_rows: 0,
            sweep_gaps: false,
            counts: Vec::new(),
            refresh_sweep_completed: true,
            refresh_sweep_gaps: false,
            refresh_deadline_reached: false,
            refresh_sweeps_completed: 1,
            seen_rows: 0,
            pair_limit: 64,
            lifecycle_loss: None,
            lifecycle_proven_ns: 0,
            health: CaptureHealth::default(),
            health_regression: None,
            health_unproven: None,
            health_baseline_ns: 0,
            health_read_ns: stamp,
            rows_anchor_ns: stamp,
            rows_read_ns: stamp,
            counts_read_ns: stamp,
            changed_objects: Vec::new(),
            files: Default::default(),
            custody: ScopeCustody::System,
            custody_proven_ns: None,
            unsettled: false,
        }
    }
    fn begin_stop(&mut self) {
        self.begin_stops += 1;
    }
    fn poll_retirement(&mut self, _deadline: Instant) -> Result<bool> {
        Ok(true)
    }
    fn cleanup(&self) -> Option<CleanupSummary> {
        None
    }
}

fn probe_clock(stop: &dyn Fn() -> bool) -> LoopClock<'_> {
    LoopClock {
        deadline: None,
        stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_secs(60),
        tick: Duration::from_millis(10),
        collection_tick: Duration::from_millis(10),
    }
}

/// `count` fabricated endpoints of one scripted object: the
/// stopped-collection twin's activation backlog (no retained pins;
/// the deferring lane resolves no targets).
fn f9_delta(count: u32) -> TargetDelta {
    use crate::discovery::inventory_attach_set::EndpointId;
    TargetDelta {
        endpoints: (0..count)
            .map(|id| AttachEndpoint {
                id: EndpointId(id),
                object: AttachObjectId::scripted(0),
                file_offset: 0x1000 + u64::from(id) * 16,
                abi: scopekit_elf::ElfAbi::Lp64,
                info_kind: None,
            })
            .collect(),
        objects: vec![AttachObjectId::scripted(0)],
        info_revoked: vec![],
    }
}

#[test]
fn pre_requested_stop_reports_zero_passes_under_a_terminal_marker() {
    let mut driver = F9Driver::new();
    let stop = || true;
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none());
    assert!(outcome.stopped.is_none());
    assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
    assert_eq!(
        driver.applies, 0,
        "no apply, so no attach or successor work"
    );
    assert_eq!(
        driver.commits, 1,
        "only the zero-pass diagnostic gap publishes"
    );
    assert_eq!(pass_publications, 0, "no pass was published");
    assert_eq!(
        stop_publications, 1,
        "the diagnostic gap streams under one terminal marker"
    );
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
}

#[test]
fn mid_pass_stop_keeps_the_collection_as_the_single_pass() {
    // P1-2 (owner rule 2026-11-09): the stop lands mid-pass on a run
    // with no completed pass, so the completed collection applies
    // scan-only and publishes as the run's single pass — no
    // zero-pass diagnostic, no terminal marker.
    let mut driver = F9Driver::new();
    let stop_flag = Rc::new(Cell::new(false));
    driver.arm_stop_on_collect = Some(Rc::clone(&stop_flag));
    let stop = || stop_flag.get();
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none());
    assert!(outcome.stopped.is_none());
    assert_eq!(driver.collects, 1, "the in-flight collection already ran");
    assert_eq!(
        driver.applies, 1,
        "the completed collection applies once, scan-only"
    );
    assert_eq!(driver.commits, 1, "the kept pass commits once");
    assert_eq!(
        pass_publications, 1,
        "the completed collection publishes as one pass"
    );
    assert_eq!(
        stop_publications, 0,
        "a kept pass needs no terminal diagnostic marker"
    );
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
    assert!(
        outcome.zero_pass.is_none(),
        "a kept pass is not a zero-pass run"
    );
    assert!(
        driver.host.gaps.is_empty(),
        "a scan run's kept pass needs no marker: {:?}",
        driver.host.gaps
    );
}

#[test]
fn stop_after_a_completed_pass_still_stops_the_host_exactly_once() {
    let mut driver = F9Driver::new();
    let applied = Rc::clone(&driver.applied);
    let stop = move || applied.get() >= 1;
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none());
    assert!(outcome.stopped.is_none());
    assert_eq!(driver.applies, 1, "the completed pass still applies");
    assert_eq!(driver.commits, 1, "the completed pass still commits");
    assert_eq!(pass_publications, 1, "the completed pass is published");
    assert_eq!(
        stop_publications, 0,
        "a completed scan pass needs no terminal marker"
    );
    assert_eq!(driver.host.stops, 1, "the host stops exactly once");
}

#[test]
fn pre_requested_stop_with_a_lane_drains_without_a_pass() {
    let mut driver = F9Driver::new();
    let started = NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop = || true;
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome =
        run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        });
    assert!(outcome.error.is_none());
    let stopped = outcome.stopped.expect("the owned stop still drains");
    assert_eq!(stopped.summary.passes, 0);
    assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
    assert_eq!(
        driver.applies, 0,
        "no apply, so no attach or successor work"
    );
    assert_eq!(driver.commits, 1, "only the stop's terminal commit runs");
    assert_eq!(pass_publications, 0, "no pass was published");
    assert_eq!(stop_publications, 1, "the stop still publishes");
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
    assert!(driver.host.stages > 0, "the terminal sweep still stages");
    assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
}

#[test]
fn mid_first_pass_stop_with_a_lane_keeps_the_pass_scan_only() {
    // P1-2 (owner rule 2026-11-09): the stop lands mid-pass-0 on a
    // live run, so the completed collection applies scan-only and
    // publishes as the run's single pass, with the stopped-before-
    // attach gap beside it. Attaching after the stop stays blocked:
    // the stopped native half stages no new extension, and the
    // owned stop still drains exactly once.
    let mut driver = F9Driver::new();
    let started = NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop_flag = Rc::new(Cell::new(false));
    driver.arm_stop_on_collect = Some(Rc::clone(&stop_flag));
    let stop = || stop_flag.get();
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let outcome =
        run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
            if matches!(point, Publish::Pass { .. }) {
                pass_publications += 1;
            }
            Ok(())
        });
    assert!(outcome.error.is_none());
    let stopped = outcome.stopped.expect("the owned stop still drains");
    assert_eq!(stopped.summary.passes, 1, "the kept pass is the run");
    assert_eq!(driver.collects, 1, "the in-flight collection already ran");
    assert_eq!(
        driver.applies, 1,
        "the completed collection applies once, scan-only"
    );
    assert_eq!(
        driver.commits, 2,
        "the kept pass commits, then the stop's terminal commit runs"
    );
    assert_eq!(
        pass_publications, 1,
        "the completed collection publishes as one pass"
    );
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
    assert!(
        outcome.zero_pass.is_none(),
        "a kept pass is not a zero-pass run"
    );
    assert_eq!(driver.host.gaps.len(), 1, "{:?}", driver.host.gaps);
    assert_eq!(driver.host.gaps[0].0, STOPPED_BEFORE_ATTACH_SUBJECT);
    assert!(
        driver.host.gaps[0]
            .1
            .contains("the completed collection applied scan-only"),
        "{:?}",
        driver.host.gaps[0].1
    );
    assert!(driver.host.stages > 0, "the terminal sweep still stages");
    assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
}

#[test]
fn passed_deadline_reports_zero_passes_under_a_terminal_marker() {
    let mut driver = F9Driver::new();
    let stop = || false;
    let clock = LoopClock {
        deadline: Some(Instant::now() - Duration::from_secs(1)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_secs(60),
        tick: Duration::from_millis(10),
        collection_tick: Duration::from_millis(10),
    };
    let mut pass_publications = 0;
    let mut stop_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            match point {
                Publish::Pass { .. } => pass_publications += 1,
                Publish::Stop { .. } => stop_publications += 1,
                Publish::Retiring { .. } => {}
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none());
    assert!(outcome.stopped.is_none());
    assert_eq!(driver.collects, 0, "no new scan after a passed deadline");
    assert_eq!(
        driver.applies, 0,
        "no apply, so no attach or successor work"
    );
    assert_eq!(
        driver.commits, 1,
        "only the zero-pass diagnostic gap publishes"
    );
    assert_eq!(pass_publications, 0, "no pass was published");
    assert_eq!(
        stop_publications, 1,
        "the diagnostic gap streams under one terminal marker"
    );
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
}

#[test]
fn stop_during_apply_skips_target_extension_but_commits_applied_data() {
    let mut driver = F9Driver::new();
    let started = NativeLane::start(F9Lane::new(), driver.host(), LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let applied = Rc::clone(&driver.applied);
    let stop = move || applied.get() >= 1;
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let outcome =
        run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
            if matches!(point, Publish::Pass { .. }) {
                pass_publications += 1;
            }
            Ok(())
        });
    assert!(outcome.error.is_none());
    let stopped = outcome.stopped.expect("the owned stop still drains");
    assert_eq!(driver.applies, 1, "the in-flight apply already ran");
    assert_eq!(
        driver.commits, 2,
        "the applied pass commits, then the stop's terminal commit runs"
    );
    assert_eq!(pass_publications, 1, "the completed pass is published");
    assert_eq!(
        stopped.capture.extends, 1,
        "only the startup extend runs: no new target extension starts after the stop"
    );
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
    assert!(driver.host.stages > 0, "the terminal sweep still stages");
    assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
}

#[test]
fn collection_tick_extend_gate_truth_table() {
    // The collection-tick extend gate (F9): a stop, a passed
    // deadline, or a cancelled run/worker control each forbid the
    // extend; a returned worker's collection is frozen, so it never
    // blocks. Each arm is pinned, so a dropped condition fails here.
    let stop_flag = Rc::new(Cell::new(false));
    let stop = || stop_flag.get();
    let healthy = probe_clock(&stop);
    assert!(
        collection_tick_may_extend(&healthy, None, None),
        "a healthy tick extends"
    );
    let run = CollectionControl::new(None);
    let worker = CollectionControl::new(None);
    assert!(
        collection_tick_may_extend(&healthy, Some(&run), Some(&worker)),
        "healthy controls extend"
    );
    stop_flag.set(true);
    assert!(
        !collection_tick_may_extend(&healthy, None, None),
        "an operator stop forbids the extend"
    );
    assert!(
        !collection_tick_may_extend(&healthy, Some(&run), Some(&worker)),
        "an operator stop forbids the extend even with healthy controls"
    );
    stop_flag.set(false);
    let past = LoopClock {
        deadline: Some(Instant::now() - Duration::from_secs(1)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_secs(60),
        tick: Duration::from_millis(10),
        collection_tick: Duration::from_millis(10),
    };
    assert!(
        !collection_tick_may_extend(&past, None, None),
        "a passed deadline forbids the extend"
    );
    run.cancel();
    assert!(
        !collection_tick_may_extend(&healthy, Some(&run), None),
        "a cancelled run control forbids the extend"
    );
    worker.cancel();
    assert!(
        !collection_tick_may_extend(&healthy, None, Some(&worker)),
        "a cancelled worker control forbids the extend while it runs"
    );
    worker.mark_worker_returned();
    assert!(
        collection_tick_may_extend(&healthy, None, Some(&worker)),
        "a returned worker's frozen collection never blocks the extend"
    );
}

#[test]
fn collection_ticks_after_a_stop_start_no_new_extension() {
    // The stop lands when pass 0's collection starts (armed on
    // collect) with a 200-endpoint backlog already deferred at
    // activation. The collection outlasts several 10 ms ticks, so
    // every collection tick runs with the stop pending: each must
    // drain only — zero extends after the stop, the backlog
    // untouched — while the kept pass still applies scan-only and
    // the owned stop still drains.
    let mut driver = F9Driver::new();
    let stop_flag = Rc::new(Cell::new(false));
    driver.arm_stop_on_collect = Some(Rc::clone(&stop_flag));
    driver.on_collect = Some(Arc::new(|| {
        std::thread::sleep(Duration::from_millis(60));
    }));
    driver.host.pending_delta = Some(f9_delta(200));
    let mut lane = F9Lane::new();
    lane.defer_all = true;
    lane.stop = Some(Rc::clone(&stop_flag));
    let started = NativeLane::start(lane, driver.host(), LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop = || stop_flag.get();
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let outcome =
        run_classic_finalizing(&mut driver, Some(started), &clock, None, &mut |_, point| {
            if matches!(point, Publish::Pass { .. }) {
                pass_publications += 1;
            }
            Ok(())
        });
    assert!(outcome.error.is_none());
    let stopped = outcome.stopped.expect("the owned stop still drains");
    assert_eq!(stopped.summary.passes, 1, "the kept pass is the run");
    assert_eq!(driver.collects, 1, "the in-flight collection already ran");
    assert_eq!(
        driver.applies, 1,
        "the completed collection applies once, scan-only"
    );
    assert_eq!(
        driver.commits, 2,
        "the kept pass commits, then the stop's terminal commit runs"
    );
    assert_eq!(
        pass_publications, 1,
        "the completed collection publishes as one pass"
    );
    assert_eq!(
        driver.host.stops, 1,
        "the latch stops the host exactly once"
    );
    assert!(
        outcome.zero_pass.is_none(),
        "a kept pass is not a zero-pass run"
    );
    assert_eq!(driver.host.gaps.len(), 1, "{:?}", driver.host.gaps);
    assert_eq!(driver.host.gaps[0].0, STOPPED_BEFORE_ATTACH_SUBJECT);
    assert_eq!(
        stopped.capture.extends, 1,
        "only the activation extend runs: no tick extends after the stop"
    );
    assert_eq!(
        stopped.capture.extends_after_stop, 0,
        "zero extends start after the stop, however many ticks the collection outlasts"
    );
    assert_eq!(
        stopped.capture.extend_deltas,
        vec![200],
        "no tick ever took a backlog prefix after the stop: the 200-endpoint \
             activation backlog is untouched"
    );
    assert_eq!(
        driver.host.receipts,
        vec![(0, 200)],
        "only the activation receipt forwards: no tick progress was ever \
             buffered after the stop: {:?}",
        driver.host.receipts
    );
    assert!(driver.host.stages > 0, "the terminal sweep still stages");
    assert_eq!(stopped.capture.begin_stops, 1, "retirement still begins");
}

#[test]
fn scan_terminal_commit_publishes_settled_hold_after_completed_passes() {
    // The settle-owed trigger: one scan pass completes (so neither
    // an error nor a zero-pass diagnostic forces the terminal
    // commit) while a begun Joint finish pends. The settle holds
    // the finish and stages its gap; the terminal commit must
    // still run and publish the hold. Without `|| settle_owed`
    // the gap strands unpublished.
    let mut driver = F9Driver::new();
    driver.pending = true;
    driver.settle_stages_held = true;
    let applied = Rc::clone(&driver.applied);
    let stop = move || applied.get() >= 1;
    let clock = probe_clock(&stop);
    let mut pass_publications = 0;
    let outcome = run_classic_finalizing(
        &mut driver,
        None::<NativeLane<F9Lane>>,
        &clock,
        None,
        &mut |_, point| {
            if matches!(point, Publish::Pass { .. }) {
                pass_publications += 1;
            }
            Ok(())
        },
    );
    assert!(outcome.error.is_none(), "no error forces the commit");
    assert!(
        outcome.zero_pass.is_none(),
        "a completed pass forces no diagnostic"
    );
    assert_eq!(pass_publications, 1, "one pass completes");
    assert!(
        !driver.pending,
        "the settle resolved the pending publication"
    );
    assert!(
        driver
            .host
            .committed
            .iter()
            .any(|(subject, _)| subject == "joint finish held for exit"),
        "the settled hold publishes with the stop: staged={:?} committed={:?}",
        driver.host.staged,
        driver.host.committed
    );
}

#[test]
fn collect_off_thread_notes_a_passed_deadline_and_stays_silent_without_one() {
    // The main-thread collection wait checks the run deadline: a
    // passed deadline is named once (stderr in production,
    // recorded here) while the worker's value still crosses back;
    // without a deadline the wait stays silent. The jobs outlast
    // one tick so the wait actually waits (an instant job never
    // ticks, so there is no overrun to name).
    take_collection_deadline_noted_for_test();
    let CollectionOutcome::Completed(value) = collect_off_thread_with_deadline(
        || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            7
        },
        std::time::Duration::from_millis(1),
        &mut || {},
        Some(std::time::Instant::now() - std::time::Duration::from_secs(1)),
        &|| false,
        COLLECTION_ABANDON_GRACE,
        COLLECTION_ABANDON_GRACE,
        &CollectionProgress::new(),
    ) else {
        panic!("a healthy worker completes inside the grace");
    };
    assert_eq!(value, 7, "the worker's value still crosses back");
    assert!(
        take_collection_deadline_noted_for_test(),
        "a passed deadline is named once"
    );
    let CollectionOutcome::Completed(silent) = collect_off_thread_with_deadline(
        || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            7
        },
        std::time::Duration::from_millis(1),
        &mut || {},
        None,
        &|| false,
        COLLECTION_ABANDON_GRACE,
        COLLECTION_ABANDON_GRACE,
        &CollectionProgress::new(),
    ) else {
        panic!("a healthy worker completes without a trigger");
    };
    assert_eq!(silent, 7);
    assert!(
        !take_collection_deadline_noted_for_test(),
        "no deadline means no note"
    );
}
