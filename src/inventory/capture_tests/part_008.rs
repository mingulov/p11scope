
/// Each Singles link pays its own kernel detach (about 73 ms on host 7.0,
/// 68 links in 4.9 s), so the budget grows with the attached endpoints —
/// but the report never waits more than `PRE_OUTPUT_RETIREMENT_WAIT`
/// (R-C51-4); the rest of the detach runs after the report.
#[test]
fn the_retirement_budget_grows_with_the_attached_endpoints_up_to_its_cap() {
    let windows = LaneWindows::PROVISIONAL;
    let singles = |links| RetirementLoad {
        backend: AttachBackend::Singles,
        links,
        endpoints: links,
    };
    assert_eq!(PRE_OUTPUT_RETIREMENT_WAIT, Duration::from_secs(10));
    assert_eq!(
        windows.retirement_budget(singles(0)),
        Duration::from_secs(5)
    );
    assert_eq!(
        windows.retirement_budget(singles(8)),
        Duration::from_millis(6_200)
    );
    assert_eq!(
        windows.retirement_budget(singles(68)),
        PRE_OUTPUT_RETIREMENT_WAIT
    );
    assert_eq!(
        windows.retirement_budget(singles(usize::MAX)),
        PRE_OUTPUT_RETIREMENT_WAIT
    );
}

/// C5.11: Multi's share is per group link plus each member's walk, so a
/// system scope of hundreds of endpoints in a few groups budgets seconds,
/// not the cap; the same endpoints as Singles links reach the cap.
#[test]
fn the_multi_retirement_budget_counts_group_links_and_member_walks() {
    let windows = LaneWindows::PROVISIONAL;
    let multi = RetirementLoad {
        backend: AttachBackend::Multi,
        links: 12,
        endpoints: 400,
    };
    // 5 s + 12 x 100 ms + 400 x 10 ms = 10.2 s, capped.
    assert_eq!(windows.retirement_budget(multi), PRE_OUTPUT_RETIREMENT_WAIT);
    let small = RetirementLoad {
        backend: AttachBackend::Multi,
        links: 3,
        endpoints: 68,
    };
    assert_eq!(
        windows.retirement_budget(small),
        Duration::from_millis(5_000 + 300 + 680)
    );
    let as_singles = RetirementLoad {
        backend: AttachBackend::Singles,
        links: 70,
        endpoints: 68,
    };
    assert_eq!(
        windows.retirement_budget(as_singles),
        PRE_OUTPUT_RETIREMENT_WAIT
    );
}

/// R-C51-4: the report is written first, the immediate exit on a second
/// signal is armed next, and only then does an unsettled retirement's
/// blocking detach run, between two progress lines.
#[test]
fn the_report_is_written_before_the_blocking_detach() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    assert_eq!(stopped.summary.retirement.label(), "unsettled");
    log.borrow_mut().clear();
    let note = |entry: &str| log.borrow_mut().push(entry.to_string());
    let code = finish_native(
        Some(stopped),
        |summary| {
            assert_eq!(summary.unwrap().retirement.label(), "unsettled");
            note("report");
            7
        },
        &|| {
            note("armed");
            false
        },
        &mut |line| {
            note(if line.contains("detached") {
                "progress:done"
            } else {
                "progress:start"
            })
        },
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(code, 7);
    assert_eq!(
        entries(&log),
        ["report", "armed", "progress:start", "drop", "progress:done"]
    );
}

/// A pass callback failure still gets one bounded native stop and terminal
/// read. Later stop-publication failures cannot replace the first error or
/// drop the unsettled capture before the caller's final sinks.
#[test]
fn failed_pass_publication_retains_native_stop_for_final_sinks() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut publications = Vec::new();
    let outcome =
        run_classic_finalizing(&mut scene, Some(started), &clock, None, &mut |_, point| {
            let stage = match point {
                Publish::Pass { .. } => "pass",
                Publish::Retiring { .. } => "retiring",
                Publish::Stop { .. } => "stop",
            };
            publications.push(stage);
            Err(anyhow!("{stage} publication failed"))
        });
    assert_eq!(
        outcome.error.unwrap().to_string(),
        "pass publication failed"
    );
    assert_eq!(publications, ["pass", "retiring", "stop"]);
    let captured = entries(&log);
    assert_eq!(captured.iter().filter(|entry| *entry == "scan").count(), 1);
    assert_eq!(
        captured
            .iter()
            .filter(|entry| *entry == "begin_stop")
            .count(),
        1
    );
    assert!(captured.iter().any(|entry| entry == "stage:finish"));
    assert!(!captured.iter().any(|entry| entry == "drop"));
    let stopped = outcome
        .stopped
        .expect("native ownership survives the error");
    log.borrow_mut().clear();
    finish_native(
        Some(stopped),
        |_| {
            log.borrow_mut().push("report".into());
            log.borrow_mut().push("diagnostics".into());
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
    assert_eq!(entries(&log), ["report", "diagnostics", "armed", "drop"]);
}

/// Live-lane twin of the pass-0 abandonment: the collection wedges on an
/// unserviced gate (the lane's `serviced` tap stays `None`, so no tick
/// releases it), Ctrl-C lands mid-collection, and the run abandons with
/// the exact gap while the lane still retires — retiring and stop
/// markers, one terminal commit, exactly one host stop. The gate's 5 s
/// timeout bounds even the regression path: a lost abandonment fails on
/// elapsed (the first gate timeout at 5 s) instead of hanging the suite.
#[test]
fn wedged_live_lane_collection_abandons_with_retirement_and_one_host_stop() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let (_never_serviced, gate) = mpsc::channel();
    scene.collect_gate = Some((gate, 1));
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Deterministic Ctrl-C: the run reaches its wedged pass-0 collection
    // in microseconds (no sleeps on that path), so a 100 ms delay always
    // lands mid-collection, far inside the 5 s gate.
    let stopper = std::thread::spawn({
        let stop_flag = std::sync::Arc::clone(&stop_flag);
        move || {
            std::thread::sleep(Duration::from_millis(100));
            stop_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let clock = LoopClock {
        deadline: None,
        stop: &|| stop_flag.load(std::sync::atomic::Ordering::SeqCst),
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::from_millis(1),
    };
    let mut publications = Vec::new();
    let start = Instant::now();
    let outcome =
        run_classic_finalizing(&mut scene, Some(started), &clock, None, &mut |_, point| {
            publications.push(match point {
                Publish::Pass { .. } => "pass",
                Publish::Retiring { .. } => "retiring",
                Publish::Stop { .. } => "stop",
            });
            Ok(())
        });
    let elapsed = start.elapsed();
    stopper.join().expect("the stopper joins");
    assert!(
        elapsed < Duration::from_secs(4),
        "the wedged live-lane run abandons before the 5 s gate ({elapsed:?})"
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(
        publications,
        ["retiring", "stop"],
        "the abandoned pass publishes no pass marker"
    );
    let gaps = scene.coordinator.registry().gaps();
    let abandoned: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "collection abandoned (wedged worker)")
        .collect();
    assert_eq!(abandoned.len(), 1, "exactly one abandonment gap: {gaps:?}");
    assert_eq!(
        abandoned[0].reason,
        "operator stop during pass 0 collection; the worker was still running \
         after the 2s abandon grace, so this pass was abandoned",
        "the exact abandonment reason"
    );
    let captured = entries(&log);
    assert_eq!(
        captured.iter().filter(|entry| *entry == "collect").count(),
        1,
        "pass 0 collected once: {captured:?}"
    );
    assert!(
        !captured.iter().any(|entry| *entry == "scan"),
        "the abandoned pass never applies: {captured:?}"
    );
    assert_eq!(
        captured.iter().filter(|entry| *entry == "commit").count(),
        1,
        "the terminal commit publishes the abandonment gap: {captured:?}"
    );
    assert_eq!(scene.stops, 1, "the host stops exactly once");
    assert!(
        captured.iter().any(|entry| entry == "begin_stop"),
        "the live lane stops: {captured:?}"
    );
    assert!(
        captured.iter().any(|entry| entry == "poll"),
        "the live lane retires: {captured:?}"
    );
}

#[test]
fn failed_pass_application_still_reads_terminal_state_and_keeps_first_error() {
    struct FailedDriver<'a>(&'a mut Scene);
    impl PassDriver<Pin> for FailedDriver<'_> {
        type Host = Scene;
        fn host(&mut self) -> &mut Scene {
            self.0
        }
        fn collector(&mut self) -> CollectJob {
            self.0.collector()
        }
        fn apply(
            &mut self,
            _: CollectedPass,
            _: &mut dyn NativeIdentity<Pin>,
            _: u64,
        ) -> Result<PassReport> {
            self.0.note("apply:failed");
            Err(anyhow!("first application error"))
        }
        fn commit(&mut self, _: bool) -> Result<()> {
            self.0.note("commit:failed");
            Err(anyhow!("later terminal commit error"))
        }
        fn on_tick(&mut self) {}
    }
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let outcome = run_classic_finalizing(
        &mut FailedDriver(&mut scene),
        Some(started),
        &clock,
        None,
        &mut |_, _| Ok(()),
    );
    assert_eq!(
        outcome.error.unwrap().to_string(),
        "first application error"
    );
    assert!(outcome.stopped.is_some());
    let captured = entries(&log);
    assert_eq!(
        captured
            .iter()
            .filter(|entry| *entry == "apply:failed")
            .count(),
        1
    );
    assert_eq!(
        captured
            .iter()
            .filter(|entry| *entry == "commit:failed")
            .count(),
        1
    );
    assert!(captured.iter().any(|entry| entry == "stage:finish"));
    assert!(!captured.iter().any(|entry| entry == "drop"));
}

#[test]
#[should_panic(expected = "stop before any pass after activation")]
fn zero_pass_successful_stop_keeps_the_full_pass_guard() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let started = NativeLane::start(ScriptedLane::new(&log), &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.stop(&mut scene, &|| false);
}

#[test]
fn zero_pass_prologue_failure_still_finishes_terminal_reads() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let started = NativeLane::start(ScriptedLane::new(&log), &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let mut publications = Vec::new();
    let outcome = run_classic_finalizing(
        &mut scene,
        Some(started),
        &clock,
        Some(anyhow!("started append failure")),
        &mut |_, point| {
            publications.push(match point {
                Publish::Retiring { .. } => "retiring",
                Publish::Stop { .. } => "stop",
                Publish::Pass { .. } => "pass",
            });
            Ok(())
        },
    );
    assert_eq!(outcome.error.unwrap().to_string(), "started append failure");
    assert_eq!(publications, ["retiring", "stop"]);
    let stopped = outcome.stopped.unwrap();
    assert_eq!(stopped.summary.passes, 0);
    let captured = entries(&log);
    assert!(
        !captured
            .iter()
            .any(|entry| entry == "collect" || entry == "scan")
    );
    assert!(captured.iter().any(|entry| entry == "stage:finish"));
    assert!(!captured.iter().any(|entry| entry == "drop"));
    log.borrow_mut().clear();
    finish_native(
        Some(stopped),
        |_| log.borrow_mut().push("outputs".into()),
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
    assert_eq!(entries(&log), ["outputs", "armed", "drop"]);
}

#[test]
fn failed_output_attempt_arms_escape_before_detach() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.retire_after = None;
    let (stopped, _) = run(&mut scene, lane, 1);
    log.borrow_mut().clear();
    let result = finish_native(
        Some(stopped),
        |_| {
            log.borrow_mut().push("output:failed".into());
            Err::<(), _>("sink failed")
        },
        &|| {
            log.borrow_mut().push("armed".into());
            false
        },
        &mut |line| log.borrow_mut().push(line),
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(result, Err("sink failed"));
    let entries = entries(&log);
    assert_eq!(&entries[..2], ["output:failed", "armed"]);
    assert!(
        !entries
            .iter()
            .any(|line| line.contains("report written") || line.contains("report saved")),
        "{entries:?}"
    );
    assert!(entries[2].contains("detaching"));
    assert_eq!(entries[3], "drop");
    assert!(entries[4].contains("detached"));
}

/// Exercise the real native stop publication, then the shared output
/// finalizer: a final-pass append failure retires only its event writer.
#[test]
fn stop_event_failure_keeps_native_cleanup_report_and_stdout() {
    use crate::inventory::{EventLogState, StreamState, emit_stop_events, finish_output};
    use crate::inventory_events::{EventFault, EventWriter, started_payload};
    use crate::inventory_present::Presentation;
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let started = NativeLane::start(lane, &mut scene, windows(), None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
    let attempts = Rc::new(RefCell::new(Vec::new()));
    writer.fault = Some(EventFault {
        kind: "pass_committed",
        final_pass_only: true,
        after_ended: false,
        attempts: attempts.clone(),
    });
    let now = now_ns();
    let initial = Presentation::capture(&scene.coordinator, "system", now, now, 0);
    writer
        .append("started", started_payload("system", now, &initial), now)
        .unwrap();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let scans = log.clone();
    let stop = || scans.borrow().iter().any(|entry| entry == "scan");
    let clock = LoopClock {
        deadline: None,
        stop: &stop,
        second_stop: &|| false,
        now: &Instant::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: NO_COLLECTION_TICK,
    };
    let stopped = run_classic(
        &mut scene,
        Some(started),
        &clock,
        &mut |scene: &mut Scene, point| {
            if let Publish::Stop { events, now_ns } = point {
                scene.note("publish:stop");
                let view = Presentation::capture(
                    &scene.coordinator,
                    "system",
                    now,
                    now_ns,
                    scene.coordinator.passes(),
                );
                let error = stream.attempt("stop publication", |writer| {
                    emit_stop_events(
                        writer,
                        &mut state,
                        events,
                        scene.coordinator.passes(),
                        &view,
                        now_ns,
                    )
                });
                assert!(error.unwrap().contains("event log stop publication"));
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(stream.first_error().is_some());
    assert!(
        stream
            .attempt("must stay retired", |_| panic!(
                "retired event writer reused"
            ))
            .is_none()
    );
    let view = Presentation::capture(
        &scene.coordinator,
        "system",
        now,
        now_ns(),
        scene.coordinator.passes(),
    );
    let mut stdout = Vec::new();
    let outcome = finish_native(
        stopped,
        |summary| {
            finish_output(
                Some(crate::output::AtomicFile::create(&report).unwrap()),
                &mut stream,
                &mut state,
                &view,
                true,
                false,
                &mut crate::inventory_output::WriterStdout(&mut stdout),
                summary,
                None,
            )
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
    assert_eq!(outcome.exit_code(), 1);
    assert_eq!(std::fs::read(report).unwrap(), stdout);
    assert!(log.borrow().iter().any(|entry| entry == "publish:stop"));
    let entries = entries(&log);
    assert!(
        entries.iter().position(|entry| entry == "armed").unwrap()
            < entries.iter().position(|entry| entry == "drop").unwrap()
    );
    assert_eq!(
        attempts
            .borrow()
            .iter()
            .filter(|kind| *kind == "pass_committed")
            .count(),
        1
    );
    assert!(!attempts.borrow().iter().any(|kind| kind == "ended"));
}

/// A closed retirement has nothing left to detach: no progress lines.
#[test]
fn a_closed_retirement_reports_without_a_detach_phase() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let lane = ScriptedLane::new(&log);
    let (stopped, _) = run(&mut scene, lane, 1);
    log.borrow_mut().clear();
    let note = |entry: &str| log.borrow_mut().push(entry.to_string());
    finish_native(
        Some(stopped),
        |_| note("report"),
        &|| {
            note("armed");
            false
        },
        &mut |_| note("progress"),
        |s| {
            drop(s);
            ExitRelease::Reclaimed
        },
    );
    assert_eq!(entries(&log), ["report", "armed", "drop"]);
}

/// The most links whose removal is estimated at `seconds`.
fn links_for_seconds(seconds: usize) -> usize {
    seconds * 1000 / crate::attach::SINGLE_LINK_CLOSE_MS as usize
}

/// The post-report progress lines for an unsettled retirement with
/// `attached` endpoints on `backend`.
fn detach_lines_for(backend: LaneBackend, attached: usize, stop_seen: bool) -> Vec<String> {
    let log = Log::default();
    let stopped = Stopped {
        events: Vec::new(),
        summary: LaneSummary {
            retirement: Retirement::Unsettled("the probes did not detach within 10000 ms".into()),
            backend,
            passes: 2,
            attached,
            failed: 0,
            lifecycle: LifecycleTally::default(),
            lifecycle_high_water_bytes: None,
            removal: std::time::Duration::ZERO,
        },
        capture: ScriptedLane::new(&log),
    };
    let mut lines = Vec::new();
    finish_native(
        Some(stopped),
        |_| {},
        &|| stop_seen,
        &mut |line| lines.push(line),
        |stopped| {
            drop(stopped);
            ExitRelease::Reclaimed
        },
    );
    lines
}

/// The unsettled Singles detach line states the remaining wait as an
/// upper bound in plain English and offers the stop-waiting exit: the
/// removal of 375 s reads "up to about 6 minutes".
#[test]
fn unsettled_singles_detach_line_estimates_remaining_minutes() {
    let links = links_for_seconds(375);
    assert_eq!(
        detach_lines_for(LaneBackend::singles(), links, true),
        [
            format!("p11scope: output attempts finished; detaching the remaining native probes of \
             {links} endpoints, up to about 6 minutes remaining (press Ctrl-C again to stop waiting; \
             the kernel may still take this long to release the probes)").as_str(),
            "p11scope: native probes detached",
        ]
    );
}

/// The estimate renders seconds below a minute and a half, minutes
/// below an hour and a half, and hours past that, with a singular
/// for one second only: the round-half-up 90 thresholds leave
/// minutes == 1 and hours == 1 unreachable.
#[test]
fn unsettled_singles_detach_estimate_renders_plain_durations() {
    for (seconds, duration) in [
        (0, "about 0 seconds"),
        (1, "about 1 second"),
        (89, "about 89 seconds"),
        (90, "about 2 minutes"),
        (375, "about 6 minutes"),
        (5370, "about 2 hours"),
    ] {
        let attached = links_for_seconds(seconds);
        let lines = detach_lines_for(LaneBackend::singles(), attached, true);
        assert_eq!(lines.len(), 2, "attached={attached}: {lines:?}");
        assert!(
            lines[0].contains(&format!("{duration} remaining")),
            "attached={attached}: {lines:?}"
        );
    }
}

/// Multi carries no estimate for lack of a measured per-link rate
/// (its detach can still outlast the report under load): the unsettled
/// line keeps the endpoint count and the stop-waiting exit.
#[test]
fn unsettled_multi_detach_line_carries_no_estimate() {
    assert_eq!(
        detach_lines_for(
            LaneBackend {
                selection: BackendSelection::Multi,
                backend: AttachBackend::Multi,
                fallback: None,
                scope_filter: ScopeFilter::None,
            },
            20167,
            true,
        ),
        [
            "p11scope: output attempts finished; detaching the remaining native probes of \
             20167 endpoints (press Ctrl-C again to stop waiting; \
             the kernel releases the remaining probes on exit)",
            "p11scope: native probes detached",
        ]
    );
}

/// The detach hint matches the stop count: `again` after a counted
/// stop, `twice` after a `--duration` end whose first signal is only
/// counted. Both backends, exact lines.
#[test]
fn unsettled_detach_hint_names_again_or_twice() {
    let links = links_for_seconds(375);
    assert_eq!(
        detach_lines_for(LaneBackend::singles(), links, false),
        [
            format!("p11scope: output attempts finished; detaching the remaining native probes of \
             {links} endpoints, up to about 6 minutes remaining (press Ctrl-C twice to stop waiting; \
             the kernel may still take this long to release the probes)").as_str(),
            "p11scope: native probes detached",
        ]
    );
    assert_eq!(
        detach_lines_for(
            LaneBackend {
                selection: BackendSelection::Multi,
                backend: AttachBackend::Multi,
                fallback: None,
                scope_filter: ScopeFilter::None,
            },
            20167,
            false,
        ),
        [
            "p11scope: output attempts finished; detaching the remaining native probes of \
             20167 endpoints (press Ctrl-C twice to stop waiting; \
             the kernel releases the remaining probes on exit)",
            "p11scope: native probes detached",
        ]
    );
}

/// The child half of the second-signal test: inert unless its parent sets
/// the environment.
#[test]
fn stop_flag_child_exits_on_the_armed_signal() {
    if std::env::var_os("P11SCOPE_STOPFLAG_CHILD").is_none() {
        return;
    }
    let flag = crate::run::install_stop_flag_for(&crate::run::STOP_SIGNALS).unwrap();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGINT) };
    // Positive control: before arming, a signal only requests the stop.
    assert!(flag.interrupted());
    println!("FIRST_SIGNAL_STOPPED");
    flag.note_outputs_attempted();
    // Two signals this close together would be one request.
    std::thread::sleep(crate::run::DUPLICATE_STOP_WINDOW + Duration::from_millis(20));
    // SAFETY: as above.
    unsafe { libc::raise(libc::SIGTERM) };
    println!("SURVIVED_SECOND_SIGNAL");
    std::process::exit(0);
}

/// R-C51-4: once the report is written, a second SIGINT/SIGTERM ends the
/// process at once (128 + signal), whatever the drop is still doing.
#[test]
fn after_the_report_a_second_signal_exits_at_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "inventory_capture::tests::stop_flag_child_exits_on_the_armed_signal",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("P11SCOPE_STOPFLAG_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FIRST_SIGNAL_STOPPED"), "{stdout}");
    assert!(!stdout.contains("SURVIVED_SECOND_SIGNAL"), "{stdout}");
    assert_eq!(
        output.status.code(),
        Some(128 + libc::SIGTERM),
        "{output:?}"
    );
}

/// The child half of the duration-end test: inert unless its parent
/// sets the environment. A run that ended on `--duration` (no stop
/// counted) arms the detach, takes one SIGTERM, and must survive to
/// exit with the report's own code.
#[test]
fn stop_flag_child_first_signal_after_duration_end_keeps_report_code() {
    if std::env::var_os("P11SCOPE_STOPFLAG_FIRST_SURVIVES").is_none() {
        return;
    }
    let flag = crate::run::install_stop_flag_for(&crate::run::STOP_SIGNALS).unwrap();
    flag.note_outputs_attempted();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGTERM) };
    assert!(flag.interrupted());
    println!("FIRST_SIGNAL_SURVIVED");
    std::process::exit(7);
}

/// Audit test 5: after a `--duration` end, the first SIGTERM during
/// the detach is counted, not fatal — the exit code is the report's
/// own, never 128 + signal.
#[test]
fn first_signal_during_detach_keeps_the_report_code() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "inventory_capture::tests::stop_flag_child_first_signal_after_duration_end_keeps_report_code",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("P11SCOPE_STOPFLAG_FIRST_SURVIVES", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FIRST_SIGNAL_SURVIVED"), "{stdout}");
    assert_eq!(output.status.code(), Some(7), "{output:?}");
}

/// The child half of the two-during-detach test: inert unless its
/// parent sets the environment. A duration-ended run takes two
/// SIGTERMs during the detach; the second one stops the wait.
#[test]
fn stop_flag_child_second_signal_during_detach_exits() {
    if std::env::var_os("P11SCOPE_STOPFLAG_TWO_DURING_DETACH").is_none() {
        return;
    }
    let flag = crate::run::install_stop_flag_for(&crate::run::STOP_SIGNALS).unwrap();
    flag.note_outputs_attempted();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGTERM) };
    assert!(flag.interrupted());
    println!("FIRST_SIGNAL_SURVIVED");
    // Two signals this close together would be one request.
    std::thread::sleep(crate::run::DUPLICATE_STOP_WINDOW + Duration::from_millis(20));
    // SAFETY: as above.
    unsafe { libc::raise(libc::SIGTERM) };
    println!("SURVIVED_SECOND_SIGNAL");
    std::process::exit(0);
}

/// The second stop during the detach still stops the userspace wait
/// at once (128 + signal), even when the run ended on `--duration`.
#[test]
fn second_signal_during_detach_exits_at_once() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "inventory_capture::tests::stop_flag_child_second_signal_during_detach_exits",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("P11SCOPE_STOPFLAG_TWO_DURING_DETACH", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FIRST_SIGNAL_SURVIVED"), "{stdout}");
    assert!(!stdout.contains("SURVIVED_SECOND_SIGNAL"), "{stdout}");
    assert_eq!(
        output.status.code(),
        Some(128 + libc::SIGTERM),
        "{output:?}"
    );
}
