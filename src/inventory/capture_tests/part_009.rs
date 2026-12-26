
/// The actual generic loop and finalizer consume the same Retiring action as
/// the production classic/dashboard callbacks. A delivery inside that action
/// must not be absorbed by a boundary captured after native stop returns.
fn native_output_boundary_control(
    dashboard: bool,
    key_stop: bool,
    before: usize,
    during: bool,
    with_sinks: bool,
) {
    use crate::inventory::{
        EventLogState, StreamState, begin_scan_stdout, finish_output, retiring_stdout,
    };
    use crate::inventory_output::{FdStdout, FinalStdout, StdoutResult};
    use std::cell::Cell;
    use std::os::fd::AsRawFd;
    struct Recorded<'a> {
        inner: FdStdout<'a>,
        log: Log,
        sinks: Option<(std::path::PathBuf, std::path::PathBuf)>,
    }
    impl FinalStdout for Recorded<'_> {
        fn begin_finalization(&mut self) {
            self.log.borrow_mut().push("stdout:begin".into());
            self.inner.begin_finalization();
        }
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.log.borrow_mut().push("stdout:attempt".into());
            if let Some((report, events)) = &self.sinks {
                assert_eq!(
                    std::fs::read(report).unwrap(),
                    bytes,
                    "requested report was not committed before stdout cancellation/acquisition"
                );
                assert!(
                    std::fs::read_to_string(events)
                        .unwrap()
                        .lines()
                        .any(
                            |line| serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                                == "ended"
                        ),
                    "requested event completion was not attempted before stdout"
                );
            }
            self.inner.write_document(bytes)
        }
    }
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let lane = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let delivered = Cell::new(0);
    let key = Cell::new(false);
    let stop = || delivered.get() > 0 || key.get();
    let clock = LoopClock {
        deadline: (!key_stop && before == 0).then(Instant::now),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let file = tempfile::NamedTempFile::new().unwrap();
    let count = || delivered.get();
    let sinks = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        sinks.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let report = sinks.path().join("report.json");
    let events = sinks.path().join("events.jsonl");
    let mut stdout = Recorded {
        inner: FdStdout::new(file.as_raw_fd(), &count),
        log: log.clone(),
        sinks: with_sinks.then(|| (report.clone(), events.clone())),
    };
    let stopped = run_classic(
        &mut scene,
        Some(lane),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => {
                    delivered.set(before);
                    key.set(key_stop);
                    scene.note("publish:pass");
                }
                Publish::Retiring { .. } => {
                    scene.note("publish:retiring");
                    retiring_stdout(&mut stdout, || {
                        scene.note(if dashboard {
                            "restore"
                        } else {
                            "classic-notice"
                        });
                        if during {
                            delivered.set(1);
                            scene.note("delivery:acknowledged-1");
                        }
                    });
                }
                Publish::Stop { .. } => {
                    scene.note("publish:stop");
                    assert_eq!(delivered.get(), if during { 1 } else { before });
                }
            }
            Ok(())
        },
    )
    .unwrap();
    begin_scan_stdout(&mut stdout, stopped.is_some());
    let now = now_ns();
    let view =
        crate::inventory_present::Presentation::capture(&scene.coordinator, "system", now, now, 1);
    let sink = with_sinks.then(|| crate::output::AtomicFile::create(&report).unwrap());
    let writer = with_sinks
        .then(|| crate::inventory_events::EventWriter::create(&events, 1 << 20, 2).unwrap());
    let outcome = finish_native(
        stopped,
        |summary| {
            let outcome = finish_output(
                sink,
                &mut EventLogState::new(writer),
                &mut StreamState::new(),
                &view,
                true,
                false,
                &mut stdout,
                summary,
                None,
            );
            log.borrow_mut().push("output:result".into());
            outcome
        },
        &|| {
            log.borrow_mut().push("armed".into());
            false
        },
        &mut |_| {},
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    let cancelled = during || before == 2;
    assert_eq!(
        outcome.exit_code(),
        i32::from(cancelled),
        "{outcome:?}; {:?}",
        entries(&log)
    );
    assert_eq!(outcome.stdout_cancelled(), cancelled, "{outcome:?}");
    let bytes = std::fs::read(file.path()).unwrap();
    if cancelled {
        assert!(
            bytes.is_empty(),
            "cancelled output accepted a late document"
        );
    } else {
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(document["observation"]["lane"], "native");
    }
    let entries = entries(&log);
    let at = |name| entries.iter().position(|entry| entry == name).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.as_str() == "stdout:begin")
            .count(),
        1
    );
    assert!(
        at("stdout:begin")
            < at(if dashboard {
                "restore"
            } else {
                "classic-notice"
            })
    );
    assert!(at("stdout:begin") < at("begin_stop"));
    assert!(at("begin_stop") < at("publish:stop"));
    assert!(at("publish:stop") < at("stdout:attempt"));
    assert!(at("output:result") < at("armed") && at("armed") < at("drop"));
}

#[test]
fn native_signal_during_retiring_cancels_stdout() {
    for dashboard in [false, true] {
        for key in [false, true] {
            native_output_boundary_control(dashboard, key, 0, true, false);
        }
    }
}

#[test]
fn native_first_capture_stop_signal_preserves_stdout() {
    for dashboard in [false, true] {
        native_output_boundary_control(dashboard, false, 1, false, false);
    }
}

#[test]
fn native_second_delivery_before_retiring_cancels_stdout() {
    for dashboard in [false, true] {
        native_output_boundary_control(dashboard, false, 2, false, false);
    }
}

#[test]
fn native_retiring_signal_preserves_requested_event_and_report() {
    for dashboard in [false, true] {
        for key in [false, true] {
            native_output_boundary_control(dashboard, key, 0, true, true);
        }
        native_output_boundary_control(dashboard, false, 1, false, true);
    }
}

#[test]
fn stop_flag_counts_distinct_deliveries_child() {
    if std::env::var_os("P11SCOPE_COUNT_CHILD").is_none() {
        return;
    }
    let flag = crate::run::install_stop_flag_for(&crate::run::STOP_SIGNALS).unwrap();
    assert_eq!(flag.stop_requests(), 0);
    // The first two arrive as one: `timeout` and a service manager send so.
    for (signal, wait, expected) in [
        (libc::SIGTERM, false, 1),
        (libc::SIGHUP, false, 1),
        (libc::SIGINT, true, 2),
        (libc::SIGTERM, true, 2),
    ] {
        if wait {
            std::thread::sleep(crate::run::DUPLICATE_STOP_WINDOW + Duration::from_millis(20));
        }
        unsafe {
            libc::raise(signal);
        }
        assert_eq!(
            flag.stop_requests(),
            expected,
            "signal {signal}: the count of stop requests is wrong"
        );
        assert!(flag.interrupted());
    }
}

#[test]
fn distinct_stop_deliveries_saturate_without_arming_force_exit() {
    struct Owned(std::process::Child);
    impl Drop for Owned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut child = Owned(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inventory_capture::tests::stop_flag_counts_distinct_deliveries_child",
                "--nocapture",
            ])
            .env("P11SCOPE_COUNT_CHILD", "1")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            panic!("owned signal-count child watchdog");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(status.success(), "delivered-count child failed: {status}");
}

/// The auto fallback seam: a refused activation hands the capture back and
/// the coordinator forgets the coverage, so the run is the scan lane again.
#[test]
fn a_refused_activation_hands_back_the_capture_and_forgets_coverage() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.refuse_activation = true;
    let Err((mut lane, reason)) = NativeLane::start(lane, &mut scene, windows(), None) else {
        panic!("a refused activation must not start the lane");
    };
    assert!(reason.contains("scripted activation refusal"), "{reason}");
    assert_eq!(
        entries(&log),
        [
            "begin_capture_coverage",
            "extend[]",
            "abandon_capture_coverage"
        ]
    );
    retire_refused(&mut lane, Duration::from_millis(50));
    assert!(lane.retired);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    run_classic(&mut scene, none, &clock, &mut |_, _| Ok(())).unwrap();
    assert_eq!(
        scene.coverage(),
        UseCoverage::Unknown(UnknownReason::ScanOnly)
    );
}

/// The scan lane runs the same loop with no native call at all.
#[test]
fn the_scan_lane_makes_no_native_call() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    let stopped = run_classic(&mut scene, none, &clock, &mut |scene: &mut Scene, _| {
        scene.note("publish");
        Ok(())
    })
    .unwrap();
    assert!(stopped.is_none());
    assert_eq!(entries(&log), ["collect", "scan", "commit", "publish"]);
}

/// Invariant 3: between passes each tick drains one discovery quantum and
/// stages it at once.
#[test]
fn ticks_between_passes_stage_each_discovery_quantum() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_millis(40),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, _| {
            scene.note("publish:pass");
            Ok(())
        },
    )
    .unwrap();
    let log = entries(&log);
    let first = log
        .iter()
        .position(|entry| entry == "publish:pass")
        .unwrap();
    let second = log.iter().rposition(|entry| entry == "collect").unwrap();
    let between = &log[first + 1..second];
    assert!(between.len() >= 4, "{between:?}");
    for pair in between.chunks(2) {
        assert_eq!(pair, ["service", "stage:lifecycle"], "{between:?}");
    }
}

/// C5.3: the dashboard draws on the loop's own service ticks, each after
/// the lane's quantum is staged, so the native lane runs under the
/// dashboard exactly as on the classic path: the passes and the stop keep
/// the contract order, and every tick still services the ring first.
#[test]
fn the_display_ticks_after_each_lane_service_without_reordering_it() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    // Completed passes stop after publication (F9): counting scans
    // would fire during the second apply and skip its extension.
    let publishes = {
        let log = Rc::clone(&log);
        move || {
            log.borrow()
                .iter()
                .filter(|entry| *entry == "publish:pass")
                .count()
        }
    };
    let stop = move || publishes() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_millis(40),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            match point {
                Publish::Pass { .. } => scene.note("publish:pass"),
                Publish::Retiring {
                    attached, budget, ..
                } => scene.note(format!(
                    "publish:retiring {attached} {}",
                    budget.as_millis()
                )),
                Publish::Stop { .. } => scene.note("publish:stop"),
            }
            Ok(())
        },
    )
    .unwrap();
    let log = entries(&log);
    let first = log
        .iter()
        .position(|entry| entry == "publish:pass")
        .unwrap();
    let second = log.iter().rposition(|entry| entry == "scan").unwrap();
    // A pass's collection entry (C5.7) belongs to the pass, not the ticks.
    let between: Vec<&str> = log[first + 1..second]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry != "collect")
        .collect();
    assert!(between.len() >= 6, "{between:?}");
    for tick in between.chunks(3) {
        assert_eq!(
            tick,
            ["service", "stage:lifecycle", "display"],
            "{between:?}"
        );
    }
    // Without the display's entries the run is the classic contract order.
    let classic: Vec<String> = log
        .iter()
        .filter(|entry| !matches!(entry.as_str(), "display" | "service" | "stage:lifecycle"))
        .cloned()
        .collect();
    let mut expected: Vec<String> = STARTUP.map(String::from).to_vec();
    for extend in ["extend[0,1]", "extend[]"] {
        expected.extend(pass(extend));
    }
    expected.extend(STOP.map(String::from));
    expected.push("drop".into());
    expected.retain(|entry| !matches!(entry.as_str(), "service" | "stage:lifecycle"));
    assert_eq!(classic, expected);
    // The stop never draws: the display is given back before it.
    let retiring = log
        .iter()
        .position(|entry| entry.starts_with("publish:retiring"))
        .unwrap();
    assert!(!log[retiring..].iter().any(|entry| entry == "display"));
}

/// The scan lane's dashboard still draws on every tick.
#[test]
fn the_display_ticks_in_the_scan_lane_too() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_millis(30),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    run_classic(&mut scene, none, &clock, &mut |scene: &mut Scene, _| {
        scene.note("publish");
        Ok(())
    })
    .unwrap();
    let log = entries(&log);
    let first = log.iter().position(|entry| entry == "publish").unwrap();
    let second = log.iter().rposition(|entry| entry == "scan").unwrap();
    // A pass's collection entry (C5.7) belongs to the pass, not the ticks.
    let between: Vec<&str> = log[first + 1..second]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry != "collect")
        .collect();
    assert!(between.len() >= 2, "{log:?}");
    assert!(between.iter().all(|entry| *entry == "display"), "{log:?}");
}

/// C5.3 with C5.7: while a pass collects, each collection tick services the
/// lifecycle ring first and only then lets the dashboard draw.
#[test]
fn the_ring_is_serviced_before_the_display_while_a_pass_collects() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    let mut lane = ScriptedLane::new(&log);
    let (serviced, gate) = mpsc::channel();
    lane.serviced = Some(serviced);
    scene.collect_gate = Some((gate, 3));
    run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
    let log = entries(&log);
    let collect = log.iter().position(|entry| entry == "collect").unwrap();
    let scan = log.iter().position(|entry| entry == "scan").unwrap();
    let during = &log[collect + 1..scan];
    assert!(during.len() >= 6, "{log:?}");
    for tick in during.chunks(2) {
        assert_eq!(tick, ["service", "display"], "{log:?}");
    }
}

#[test]
fn active_lane_handle_reaches_every_poll_and_collection_tick() {
    // The pass loop threads the active lane's acquisition handle
    // into every commit poll and collection tick; an inactive lane
    // forwards no handle anywhere.
    for active in [true, false] {
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let mut lane = ScriptedLane::new(&log);
        let domain = lane.domain();
        lane.acquisition = Some(ScriptedAcquisition::new(domain));
        lane.acquisition_active = active;
        let (serviced, gate) = mpsc::channel();
        lane.serviced = Some(serviced);
        scene.collect_gate = Some((gate, 3));
        run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
        let expected = active.then_some(domain);
        assert!(
            !scene.poll_acquisitions.is_empty(),
            "the commit poll recorded its handle (active={active})"
        );
        assert!(
            scene.poll_acquisitions.iter().all(|seen| *seen == expected),
            "every poll forwards the lane state (active={active}): {:?}",
            scene.poll_acquisitions
        );
        assert!(
            scene.tick_acquisitions.len() >= 3,
            "the gated collection ticked (active={active}): {:?}",
            scene.tick_acquisitions
        );
        assert!(
            scene.tick_acquisitions.iter().all(|seen| *seen == expected),
            "every tick forwards the lane state (active={active}): {:?}",
            scene.tick_acquisitions
        );
    }
}

#[test]
fn scan_lane_polls_forward_no_acquisition() {
    // With no native lane at all, commit polls still run and carry
    // no handle: handle-less is an explicit `None`, never a stale
    // or invented acquisition.
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    let stopped = run_classic(&mut scene, none, &clock, &mut |_, _| Ok(())).unwrap();
    assert!(stopped.is_none());
    assert_eq!(scene.poll_acquisitions, [None]);
}

#[test]
fn native_jobs_share_the_retained_owner_between_ring_and_display() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    scene.native_service_ticks = true;
    let mut lane = ScriptedLane::new(&log);
    let (serviced, gate) = mpsc::channel();
    lane.serviced = Some(serviced);
    scene.collect_gate = Some((gate, 3));
    run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
    let log = entries(&log);
    let collect = log.iter().position(|entry| entry == "collect").unwrap();
    let scan = log.iter().position(|entry| entry == "scan").unwrap();
    let during = &log[collect + 1..scan];
    assert!(
        during.len() >= 9,
        "the gated real collection must service three times: {log:?}"
    );
    for tick in during.chunks(3) {
        assert_eq!(tick, ["service", "native-service", "display"], "{log:?}");
    }
    let retiring = log
        .iter()
        .position(|entry| entry.starts_with("publish:retiring"))
        .unwrap();
    assert!(
        !log[retiring..]
            .iter()
            .any(|entry| entry == "native-service")
    );
}

#[test]
fn native_jobs_receive_explicit_unavailability_in_scan_ticks() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.display_ticks = true;
    scene.native_service_ticks = true;
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::from_millis(30),
        tick: Duration::from_millis(5),
        collection_tick: NO_COLLECTION_TICK,
    };
    let none: Option<NativeLane<ScriptedLane>> = None;
    run_classic(&mut scene, none, &clock, &mut |scene: &mut Scene, _| {
        scene.note("publish");
        Ok(())
    })
    .unwrap();
    let log = entries(&log);
    let first = log.iter().position(|entry| entry == "publish").unwrap();
    let second = log.iter().rposition(|entry| entry == "scan").unwrap();
    let between: Vec<&str> = log[first + 1..second]
        .iter()
        .map(String::as_str)
        .filter(|entry| *entry != "collect")
        .collect();
    assert!(between.len() >= 4, "{log:?}");
    for tick in between.chunks(2) {
        assert_eq!(tick, ["native-unavailable", "display"], "{log:?}");
    }
    assert!(!log.iter().any(|entry| entry == "native-service"));
}

/// C5.3: the tick schedule is fixed-rate: a tick's own work (the draw after
/// the ring's service) does not move the next tick later, and a tick that
/// overran a whole period makes the next one due at once.
#[test]
fn a_tick_schedule_keeps_its_rate_through_the_work_of_a_tick() {
    let start = Instant::now();
    let period = Duration::from_millis(10);
    let mut schedule = TickSchedule::starting(start, period);
    assert_eq!(schedule.wait(start), period);
    // The tick due at 10 ms ran until 13 ms: the next is due at 20 ms.
    schedule.advance(start + Duration::from_millis(13));
    assert_eq!(
        schedule.wait(start + Duration::from_millis(13)),
        Duration::from_millis(7)
    );
    // The tick due at 20 ms ran until 45 ms: the next is due at once.
    schedule.advance(start + Duration::from_millis(45));
    assert_eq!(
        schedule.wait(start + Duration::from_millis(45)),
        Duration::ZERO
    );
    // And the one after keeps the period from there.
    schedule.advance(start + Duration::from_millis(46));
    assert_eq!(
        schedule.wait(start + Duration::from_millis(46)),
        Duration::from_millis(9)
    );
}

/// C5.3: a slow draw inside each collection tick (15 ms of a 20 ms tick)
/// does not slow the ring's service cadence: over a 400 ms collection the
/// ring is serviced about every 20 ms (about 19 times), not every 35 ms
/// (about 11 times) as a schedule restarted after each tick's work would.
#[test]
fn a_slow_draw_never_delays_the_ring_service_while_a_pass_collects() {
    let mut starts = Vec::new();
    collect_off_thread(
        || std::thread::sleep(Duration::from_millis(400)),
        Duration::from_millis(20),
        &mut || {
            starts.push(Instant::now());
            // The draw that follows the ring's service.
            std::thread::sleep(Duration::from_millis(15));
        },
    );
    // Judge the typical spacing between services, not the count: a loaded
    // host can oversleep any single tick, but only a schedule restarted
    // after each tick's work spaces services by the period plus the draw
    // (about 35 ms) as a rule. The fixed-rate schedule keeps about 20 ms.
    assert!(
        starts.len() >= 5,
        "the ring was serviced {} times",
        starts.len()
    );
    let mut gaps: Vec<Duration> = starts.windows(2).map(|w| w[1] - w[0]).collect();
    gaps.sort();
    let median = gaps[gaps.len() / 2];
    assert!(
        median < Duration::from_millis(30),
        "median service spacing {median:?} over {} services",
        starts.len()
    );
}

/// Ruling D1: a run whose watches cannot be proven (a foreign PID
/// namespace) marks coverage unproven from activation on: witnesses still
/// bind, but no edge ever reads watched.
#[test]
fn a_lossy_start_never_claims_a_watch() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(
        lane,
        &mut scene,
        windows(),
        Some("scripted foreign pid namespace".into()),
    )
    .map_err(|(_, reason)| reason)
    .unwrap();
    let scans = {
        let log = Rc::clone(&log);
        move || log.borrow().iter().filter(|entry| *entry == "scan").count()
    };
    let stop = move || scans() >= 2;
    let clock = LoopClock {
        deadline: Some(Instant::now() + Duration::from_secs(600)),
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    run_classic(&mut scene, Some(started), &clock, &mut |_, _| Ok(())).unwrap();
    assert!(
        matches!(
            scene.coverage(),
            UseCoverage::Unknown(UnknownReason::Loss(ref reason))
                if reason.contains("scripted foreign pid namespace")
        ),
        "{:?}",
        scene.coverage()
    );
    assert!(entries(&log).contains(&"note_capture_custody".to_string()));
}

/// The native lane's stop re-projection: an edge whose first projection fell
/// in a pass whose health was unproven (so no coverage note reached it then),
/// but whose endpoints attached with proven health by stop, reads watched —
/// never `scan_only`, and no longer `not_attached`. (Historical test name:
/// the `not_attached` pin predates the stop re-projection.)
#[test]
fn an_edge_no_coverage_note_reached_reads_not_attached_in_the_native_lane() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    scene.source.spawn(8, 800);
    scene.joiner = Some((8, 800, 2));
    let mut lane = ScriptedLane::new(&log);
    lane.unproven_reads = 1;
    run(&mut scene, lane, 2);
    // Controller ruling (round 3): 4e38345da replays the withheld projection
    // with the final attach state at stop, so this fully attached edge reads
    // watched. The stamps ride the wall clock, so pin the state structurally.
    let UseCoverage::WatchedNoUse { since_ns, until_ns } = scene.coverage_of(8) else {
        panic!("{:?}", scene.coverage_of(8));
    };
    let until = until_ns.expect("the stop freezes the watch");
    assert!(since_ns <= until, "{since_ns} {until}");
}

/// C5.7 (ruling D8), the threading boundary: the pass's collection runs on
/// a worker while the loop services the lifecycle ring. The gated
/// collection cannot finish until the ring was serviced three times while
/// it ran (servicing only between passes fails it). Nothing is staged
/// while it runs; the held quanta stage after the scan applied and the
/// extend receipt, ahead of the pass's own quantum, and every quantum ever
/// drained stages exactly once, in drain order.
#[test]
fn the_ring_is_serviced_while_a_pass_collects_and_staged_after_its_scan() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    let (serviced, gate) = mpsc::channel();
    lane.serviced = Some(serviced);
    scene.collect_gate = Some((gate, 3));
    let drained = Rc::clone(&lane.service_stamps);
    run_ticking(&mut scene, lane, 1, Duration::from_millis(1));
    let log = entries(&log);
    let collect = log.iter().position(|entry| entry == "collect").unwrap();
    let scan = log.iter().position(|entry| entry == "scan").unwrap();
    let during = &log[collect + 1..scan];
    assert!(during.len() >= 3, "{log:?}");
    assert!(during.iter().all(|entry| entry == "service"), "{log:?}");
    let after_scan = &log[scan..];
    let mut expected: Vec<String> = [
        "scan",
        "take_target_delta",
        "extend[0,1]",
        "note_extend_receipt",
    ]
    .map(String::from)
    .to_vec();
    expected.extend(std::iter::repeat_n(
        "stage:lifecycle".to_string(),
        during.len(),
    ));
    expected.extend(["service", "stage:lifecycle", "read"].map(String::from));
    assert_eq!(
        &after_scan[..expected.len()],
        expected.as_slice(),
        "{log:?}"
    );
    assert_eq!(scene.staged_lifecycle, *drained.borrow());
}

/// C5.7: collection ticks hold at most `held_records` drained records, a
/// strict bound: each quantum is capped at the room left, and past the
/// bound they drain nothing (the ring keeps the rest, and the kernel counts
/// what it cannot hold). The held quanta stage with the pass, which frees
/// the bound.
#[test]
fn collection_ticks_hold_at_most_the_record_bound() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.records_per_service = 2;
    let windows = LaneWindows {
        held_records: 3,
        ..windows()
    };
    let mut started = NativeLane::start(lane, &mut scene, windows, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    for _ in 0..5 {
        started.collecting_tick(true);
        assert!(started.held_records <= 3, "{}", started.held_records);
    }
    let services = |log: &Log| {
        log.borrow()
            .iter()
            .filter(|entry| *entry == "service")
            .count()
    };
    // Two records, then the one record of room left, then nothing.
    assert_eq!(services(&log), 2);
    assert_eq!(started.held_records, 3);
    assert!(!entries(&log).contains(&"stage:lifecycle".to_string()));
    started.after_pass(&mut scene);
    assert_eq!(scene.staged_lifecycle.len(), 3, "two held, one serviced");
    // Staging frees the bound.
    started.collecting_tick(true);
    assert_eq!(services(&log), 4);
}
