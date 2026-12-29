
/// A `Send` scripted facade for the startup drainer, which services the
/// lane from its own thread: it activates on the first extend, returns
/// `records_per_service` non-exec records per discovery quantum and
/// records every quantum's start stamp in drain order.
struct DrainLane {
    domain: NativeDomainId,
    stamps: Stamps,
    activated: bool,
    records_per_service: usize,
    drained: std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
    drained_ns: u64,
    stopping: bool,
    /// Endpoints the next extend defers (from the end), once: the
    /// activation backlog for the stop-during-load twin.
    defer_next: usize,
    /// The run's stop flag, shared with the test: extends and
    /// services while set count separately, so the twin asserts zero
    /// extends after the stop precisely.
    stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    extends: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    extends_after_stop: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stopped_services: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl DrainLane {
    fn new(records_per_service: usize) -> Self {
        Self {
            domain: NativeDomainId::mint(),
            stamps: Stamps::default(),
            activated: false,
            records_per_service,
            drained: std::sync::Arc::default(),
            drained_ns: 0,
            stopping: false,
            defer_next: 0,
            stop: None,
            extends: std::sync::Arc::default(),
            extends_after_stop: std::sync::Arc::default(),
            stopped_services: std::sync::Arc::default(),
        }
    }
}

impl NativeIdentity<Pin> for DrainLane {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, _: NativeDomainId, _: &Pin) -> CookieQuery {
        CookieQuery::NoCookie
    }
}

impl CaptureLane<Pin> for DrainLane {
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
        mut delta: TargetDelta,
        _: &dyn CaptureTargets,
        _: ExtendWindow,
    ) -> ExtendReceipt {
        use std::sync::atomic::Ordering;
        let mut receipt = ExtendReceipt {
            custody: Some(ScopeCustody::System),
            ..ExtendReceipt::default()
        };
        if !self.activated {
            self.activated = true;
            receipt.activated_roots = true;
            receipt.exec_coverage = Some(ExecCoverage::scripted(self.domain, self.stamps.next()));
        }
        self.extends.fetch_add(1, Ordering::SeqCst);
        if self
            .stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::SeqCst))
        {
            self.extends_after_stop.fetch_add(1, Ordering::SeqCst);
        }
        if self.defer_next > 0 && !delta.endpoints.is_empty() {
            let keep = delta.endpoints.len().saturating_sub(self.defer_next);
            receipt
                .deferred
                .endpoints
                .extend(delta.endpoints.split_off(keep));
            self.defer_next = 0;
            let deferred = receipt.deferred.endpoints.clone();
            for endpoint in deferred {
                if !receipt.deferred.objects.contains(&endpoint.object) {
                    receipt.deferred.objects.push(endpoint.object);
                }
            }
        }
        for endpoint in delta.endpoints {
            receipt.attached.push(AttachedEndpoint {
                id: endpoint.id,
                object: endpoint.object,
                at_ns: self.stamps.next(),
            });
        }
        receipt
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        use std::sync::atomic::Ordering;
        if self
            .stop
            .as_ref()
            .is_some_and(|stop| stop.load(Ordering::SeqCst))
        {
            self.stopped_services.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: `DiscoveryRecord` is a plain `repr(C)` integer record; all
        // zeroes is a valid value (kind 0: no exec, the binder ignores it).
        let records = (0..self.records_per_service.min(window.max_rows()))
            .map(|_| unsafe { std::mem::zeroed::<p11scope_ebpf_common::DiscoveryRecord>() })
            .collect();
        let batch = DiscoveryBatch::scripted(self.domain, records, self.stamps.next());
        self.drained.lock().unwrap().push(batch.started_ns);
        if batch.drained() {
            self.drained_ns = batch.started_ns;
        }
        batch
    }

    fn read_witnesses(&mut self, _: ReadWindow) -> WitnessBatch {
        let health_read_ns = self.stamps.next();
        let rows_read_ns = self.stamps.next();
        WitnessBatch {
            domain: self.domain,
            phase: if self.stopping {
                CapturePhase::Retiring
            } else {
                CapturePhase::Active
            },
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
            lifecycle_proven_ns: self.drained_ns,
            health: CaptureHealth {
                discovery_counters: Some([0, 0, 0, 0, 0]),
                ..CaptureHealth::default()
            },
            health_regression: None,
            health_unproven: None,
            health_baseline_ns: 0,
            health_read_ns,
            rows_anchor_ns: rows_read_ns,
            rows_read_ns,
            counts_read_ns: rows_read_ns,
            changed_objects: Vec::new(),
            files: Default::default(),
            custody: ScopeCustody::System,
            custody_proven_ns: None,
            unsettled: self.stopping,
        }
    }

    fn begin_stop(&mut self) {
        self.stopping = true;
    }

    fn poll_retirement(&mut self, _: Instant) -> Result<bool> {
        Ok(true)
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        Some(CleanupSummary {
            attempted: 2,
            closed: 2,
            failures: Vec::new(),
            retained_links: 0,
            info_teardown_unproven: false,
            info_scrub_error: None,
        })
    }
}

/// The startup drain services the lifecycle ring while the semantic
/// lane loads: what it drains is only held (nothing reaches the host
/// during the load), and the first pass stages every held quantum in
/// drain order before its own fresh service quanta.
#[test]
fn startup_drain_holds_records_and_stages_them_first_in_drain_order() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = DrainLane::new(1);
    let drained = std::sync::Arc::clone(&lane.drained);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let loaded = crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        None,
        None,
        || {
            // Long enough for several drainer ticks (10 ms each).
            std::thread::sleep(Duration::from_millis(80));
            "loaded"
        },
    );
    assert_eq!(loaded, "loaded");
    let held: Vec<u64> = drained.lock().unwrap().clone();
    assert!(
        held.len() >= 2,
        "the drainer serviced the ring during the load: {held:?}"
    );
    assert_eq!(
        started.held.len(),
        held.len(),
        "every drained quantum is held"
    );
    assert_eq!(started.held_records, held.len());
    assert!(
        scene.staged_lifecycle.is_empty(),
        "nothing reaches the host during the load"
    );
    started.after_pass(&mut scene);
    let all = drained.lock().unwrap().clone();
    assert!(all.len() > held.len(), "the pass services fresh quanta");
    assert_eq!(
        scene.staged_lifecycle[..held.len()],
        held[..],
        "the held quanta stage first, in drain order"
    );
    assert_eq!(
        scene.staged_lifecycle, all,
        "each quantum stages exactly once"
    );
    assert!(started.held.is_empty());
    assert_eq!(started.held_records, 0);
}

/// A load that panics releases the drainer and re-raises: the startup
/// never waits on a drainer that would otherwise run forever.
#[test]
fn startup_drain_releases_its_drainer_when_the_load_panics() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = DrainLane::new(0);
    let drained = std::sync::Arc::clone(&lane.drained);
    let mut started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::inventory::draining_lifecycle::<Pin, _, (), _>(
            Some(&mut started),
            None,
            None,
            || {
                std::thread::sleep(Duration::from_millis(20));
                panic!("scripted load panic")
            },
        )
    }));
    let payload = outcome.expect_err("the load's panic is re-raised");
    assert_eq!(
        payload.downcast_ref::<&str>().copied(),
        Some("scripted load panic")
    );
    let after = drained.lock().unwrap().len();
    assert!(after >= 1, "the drainer ran its final quantum");
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(
        drained.lock().unwrap().len(),
        after,
        "the drainer stopped with the load"
    );
}

/// Without a native lane the load runs once, on the caller's thread.
#[test]
fn startup_drain_without_a_lane_runs_the_load_once() {
    let mut runs = 0;
    let caller = std::thread::current().id();
    let ran_on =
        crate::inventory::draining_lifecycle::<Pin, DrainLane, _, _>(None, None, None, || {
            runs += 1;
            std::thread::current().id()
        });
    assert_eq!(runs, 1);
    assert_eq!(ran_on, caller);
}

/// A stop during the semantic BPF load turns every later startup tick
/// drain-only: the 600-endpoint pre-arm backlog stays queued, the
/// stopped run ends before pass 0 (F9), and no tick that starts after
/// the stop extends, while the ring drain continues. The lane
/// classifies each extend by the flag at extend time, like the
/// collection-tick twin; extends before the stop stay legal and
/// uncounted.
#[test]
fn startup_drain_extends_nothing_after_a_stop_during_the_load() {
    use std::sync::atomic::Ordering;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut lane = DrainLane::new(1);
    lane.defer_next = 600;
    lane.stop = Some(std::sync::Arc::clone(&stop));
    let extends_after_stop = std::sync::Arc::clone(&lane.extends_after_stop);
    let stopped_services = std::sync::Arc::clone(&lane.stopped_services);
    let mut host = ReverseOrderHost {
        set: InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap()),
        delta: fabricated_delta(600),
        start_pending: true,
    };
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the activation defers the whole pre-arm delta"
    );
    crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        Some(&crate::run::StopToken::over(&stop)),
        None,
        || {
            // The operator stop lands as the semantic load starts, like a
            // Ctrl-C during the BPF load; the load then outlasts several
            // 10 ms drainer ticks plus the final quantum.
            stop.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(80));
        },
    );
    // The tick that asked just before the stop still takes its one bounded
    // step; every later tick, the last one included, only drains.
    let extended = extends_after_stop.load(Ordering::SeqCst);
    assert!(extended <= 1, "{extended} drain extends after the stop");
    assert!(
        stopped_services.load(Ordering::SeqCst) > extended,
        "the drainer ticked while the stop pended"
    );
}

/// Healthy twin: with no stop the startup ticks extend the backlog, so
/// the load window makes attach progress for the first pass to forward.
#[test]
fn startup_drain_extends_the_backlog_while_no_stop_pends() {
    use std::sync::atomic::Ordering;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut lane = DrainLane::new(1);
    lane.defer_next = 600;
    lane.stop = Some(std::sync::Arc::clone(&stop));
    let extends = std::sync::Arc::clone(&lane.extends);
    let mut host = ReverseOrderHost {
        set: InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap()),
        delta: fabricated_delta(600),
        start_pending: true,
    };
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the activation defers the whole pre-arm delta"
    );
    crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        Some(&crate::run::StopToken::over(&stop)),
        None,
        || {
            std::thread::sleep(Duration::from_millis(80));
        },
    );
    assert!(
        extends.load(Ordering::SeqCst) >= 2,
        "the drainer extended during the load"
    );
    assert!(
        started.backlog.endpoints.len() < 600,
        "drain extends shrink the backlog before the first pass"
    );
}

/// A passed --duration deadline turns every startup tick drain-only:
/// the 600-endpoint pre-arm backlog stays queued and zero drain
/// extends start after the deadline — while the ring drain continues.
/// The stop stays clear, so only the deadline gate is under test;
/// the extend count is read before the load because the activation
/// itself extends once.
#[test]
fn startup_drain_extends_nothing_after_the_duration_deadline_passes() {
    use std::sync::atomic::Ordering;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut lane = DrainLane::new(1);
    lane.defer_next = 600;
    lane.stop = Some(std::sync::Arc::clone(&stop));
    let extends = std::sync::Arc::clone(&lane.extends);
    let drained = std::sync::Arc::clone(&lane.drained);
    let mut host = ReverseOrderHost {
        set: InventoryAttachSet::new(InventoryBudget::new(4096, 4096 * 8).unwrap()),
        delta: fabricated_delta(600),
        start_pending: true,
    };
    let mut started = NativeLane::start(lane, &mut host, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the activation defers the whole pre-arm delta"
    );
    let extends_before_load = extends.load(Ordering::SeqCst);
    // Already passed: any tick's `now` reads past it, so the gate is
    // established by the fixture, never raced on the wall clock.
    let passed = Instant::now()
        .checked_sub(Duration::from_secs(60))
        .unwrap_or_else(Instant::now);
    crate::inventory::draining_lifecycle::<Pin, _, _, _>(
        Some(&mut started),
        Some(&crate::run::StopToken::over(&stop)),
        Some(passed),
        || {
            std::thread::sleep(Duration::from_millis(80));
        },
    );
    assert!(
        !drained.lock().unwrap().is_empty(),
        "the drainer ticked while the deadline pended"
    );
    assert_eq!(
        extends.load(Ordering::SeqCst),
        extends_before_load,
        "zero drain extends start after the deadline"
    );
    assert_eq!(
        started.backlog.endpoints.len(),
        600,
        "the backlog stays queued past the deadline"
    );
}

/// On a busy host the ring may not run empty for more than a pass. Then a tick
/// between two passes decides whose row it is, before a scan has seen the
/// provider in that process: two readings of the same calls wait for the next
/// publication, and the mapping comes between them. Rows and gaps still add up
/// to the kernel's count.
#[test]
fn a_row_decided_by_a_tick_before_its_mapping_is_told_once() {
    use crate::discovery::caller_registry::REFUSED_COUNT_SUBJECTS;
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.source.spawn(8, 800);
    scene.joiner = Some((8, 800, 1));
    scene.joiner_maps_from = 3;
    let mut lane = ScriptedLane::new(&log);
    lane.cookies.insert((8, 800), 43);
    lane.undrained_until_reads = 2;
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: 8,
        ticket: 43,
    }]);
    lane.refreshes.extend([3, 10, 25, 40].map(|count| {
        vec![CountSpec {
            endpoint: 0,
            ticket: 43,
            exec: 1,
            count,
        }]
    }));
    let mut lane = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let mut decided_by_the_tick = 0;
    for pass in 1..=4 {
        scene.scans += 1;
        let catalog = CollectedPass::Legacy(Ok(Box::new(scene.catalog())));
        let report = scene.apply(catalog, lane.identity(), now_ns()).unwrap();
        lane.after_pass(&mut scene);
        scene.commit(report.engine_changed).unwrap();
        let before = scene.decided;
        lane.tick(&mut scene);
        if pass == 2 {
            decided_by_the_tick = scene.decided - before;
        }
    }
    assert!(decided_by_the_tick > 0, "the tick decided the row");
    // The end of a capture names the later calls of a refused pair.
    scene.coordinator.disclose_settled_aggregates_for_final();
    scene.commit(false).unwrap();
    let caller = scene.caller(8);
    let registry = scene.coordinator.registry();
    let rows: u64 = registry
        .edges()
        .filter(|edge| edge.caller == caller)
        .map(|edge| edge.entry_count)
        .sum();
    let gaps: u64 = registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats())
        .filter(|(gap, _)| {
            gap.caller == Some(caller) && REFUSED_COUNT_SUBJECTS.contains(&gap.subject.as_str())
        })
        .map(|(gap, repeats)| gap.units.expect("a refused count has its number") * repeats)
        .sum();
    assert_eq!(rows + gaps, 40, "{rows} in rows, {gaps} in gaps");
}
