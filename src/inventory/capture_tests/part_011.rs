/// Sol P2 residual: a scan-only zero-pass stop streams its diagnostic
/// gap under a terminal `final` marker, so the consumer's
/// AGREE-GAP-ACCOUNTING check (`sum(pass_committed.new_gaps)` equals the
/// streamed `gap_recorded` count) passes through the real finalizer: the
/// real loop, a real coordinator, the real per-commit emitters and the
/// real `finish_output` — not a unit seam.
mod scan_terminal_accounting_tests {
    use super::*;
    use crate::inventory::{
        EventLogState, StreamState, emit_pass_events, emit_stop_events, finish_output,
        start_event_log,
    };
    use crate::inventory_events::EventWriter;
    use crate::inventory_output::{FinalStdout, StdoutResult};
    use crate::inventory_present::Presentation;

    const SCOPE: &str = "s";

    struct DiscardStdout;
    impl FinalStdout for DiscardStdout {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            Ok(bytes.len())
        }
    }

    /// The production classic stream wiring (minus stderr progress
    /// lines): the real prologue, the real per-commit emitters on
    /// publication, the real `finish_output`.
    struct StreamRun {
        _dir: tempfile::TempDir,
        path: PathBuf,
        stream: EventLogState,
        state: StreamState,
        started_ns: u64,
    }

    impl StreamRun {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
            Self {
                _dir: dir,
                path,
                stream: EventLogState::new(Some(writer)),
                state: StreamState::new(),
                started_ns: now_ns(),
            }
        }

        fn publish(&mut self, scene: &mut Scene, point: Publish<'_>) {
            let started_ns = self.started_ns;
            let error = match point {
                Publish::Pass { report, now_ns } => {
                    self.stream.attempt("pass publication", |writer| {
                        let presentation = Presentation::capture(
                            &scene.coordinator,
                            SCOPE,
                            started_ns,
                            now_ns,
                            scene.coordinator.passes(),
                        );
                        emit_pass_events(writer, &mut self.state, report, &presentation, now_ns)
                    })
                }
                Publish::Retiring { .. } => None,
                Publish::Stop { events, now_ns } => {
                    self.stream.attempt("stop publication", |writer| {
                        let presentation = Presentation::capture(
                            &scene.coordinator,
                            SCOPE,
                            started_ns,
                            now_ns,
                            scene.coordinator.passes(),
                        );
                        emit_stop_events(
                            writer,
                            &mut self.state,
                            events,
                            scene.coordinator.passes(),
                            &presentation,
                            now_ns,
                        )
                    })
                }
            };
            assert!(error.is_none(), "publication streams: {error:?}");
        }

        fn finish(mut self, scene: &mut Scene) -> Vec<serde_json::Value> {
            let ended_ns = now_ns();
            let presentation = Presentation::capture(
                &scene.coordinator,
                SCOPE,
                self.started_ns,
                ended_ns,
                scene.coordinator.passes(),
            );
            let outcome = finish_output(
                None,
                &mut self.stream,
                &mut self.state,
                &presentation,
                false,
                true,
                &mut DiscardStdout,
                None,
                None,
            );
            assert!(
                outcome.failures().is_empty(),
                "final sinks confirm: {:?}",
                outcome.failures()
            );
            assert_eq!(outcome.event_log_confirmed(), Some(true));
            std::fs::read_to_string(&self.path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    fn kinds(lines: &[serde_json::Value]) -> Vec<&str> {
        lines
            .iter()
            .map(|line| line["kind"].as_str().unwrap())
            .collect()
    }

    /// The consumer's AGREE-GAP-ACCOUNTING check verbatim: the markers'
    /// `new_gaps` sums to the streamed `gap_recorded` count.
    fn assert_gap_accounting(lines: &[serde_json::Value]) {
        let streamed = lines
            .iter()
            .filter(|line| line["kind"] == "gap_recorded")
            .count() as u64;
        let accounted: u64 = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .map(|line| line["event"]["new_gaps"].as_u64().unwrap())
            .sum();
        assert_eq!(
            accounted, streamed,
            "new_gaps sums to the streamed gaps: {lines:?}"
        );
    }

    fn scan_clock(stop: &dyn Fn() -> bool) -> LoopClock<'_> {
        LoopClock {
            deadline: None,
            stop,
            second_stop: &|| false,
            now: &Instant::now,
            interval: Duration::ZERO,
            tick: Duration::from_millis(1),
            collection_tick: NO_COLLECTION_TICK,
        }
    }

    #[test]
    fn scan_only_zero_pass_stop_streams_its_gap_under_a_terminal_marker() {
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let mut run = StreamRun::new();
        let initial_error =
            start_event_log(&mut run.stream, &scene.coordinator, SCOPE, run.started_ns);
        assert!(initial_error.is_none());
        // A pre-requested stop: the zero-pass shape with no timing.
        let stop = || true;
        let clock = scan_clock(&stop);
        let outcome = run_classic_finalizing(
            &mut scene,
            None::<NativeLane<ScriptedLane>>,
            &clock,
            initial_error,
            &mut |scene, point| {
                run.publish(scene, point);
                Ok(())
            },
        );
        assert!(outcome.error.is_none(), "exit 0 is preserved");
        assert!(outcome.stopped.is_none());
        assert!(outcome.zero_pass.is_some(), "a zero-pass stop is reported");
        let lines = run.finish(&mut scene);
        let kinds = kinds(&lines);
        assert_eq!(kinds.first(), Some(&"started"));
        assert_eq!(kinds.last(), Some(&"ended"));
        let gaps: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "gap_recorded")
            .collect();
        assert_eq!(gaps.len(), 1, "{lines:?}");
        assert_eq!(gaps[0]["event"]["subject"], ZERO_PASS_GAP_SUBJECT);
        let markers: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .collect();
        assert_eq!(markers.len(), 1, "{lines:?}");
        let marker = &markers[0]["event"];
        assert_eq!(marker["final"], true, "terminal, not a scan pass");
        assert_eq!(marker["pass"], 0);
        assert_eq!(marker["scanned"], 0, "no completed pass is claimed");
        assert_eq!(marker["new_gaps"], 1);
        assert_eq!(
            marker["totals"],
            serde_json::json!({"callers": 0, "modules": 0, "edges": 0}),
            "nothing was admitted: {marker}"
        );
        assert_gap_accounting(&lines);
    }

    #[test]
    fn scan_snapshot_streams_its_pass_without_a_terminal_marker() {
        // The healthy twin: an in-budget scan pass streams under its own
        // pass marker, with no diagnostic gap and no terminal marker.
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let mut run = StreamRun::new();
        let initial_error =
            start_event_log(&mut run.stream, &scene.coordinator, SCOPE, run.started_ns);
        assert!(initial_error.is_none());
        let stop = || false;
        let clock = scan_clock(&stop);
        let outcome = run_classic_finalizing(
            &mut scene,
            None::<NativeLane<ScriptedLane>>,
            &clock,
            initial_error,
            &mut |scene, point| {
                run.publish(scene, point);
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.zero_pass.is_none(), "no zero-pass stop happened");
        let lines = run.finish(&mut scene);
        let markers: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .collect();
        assert_eq!(markers.len(), 1, "{lines:?}");
        assert!(
            markers[0]["event"].get("final").is_none(),
            "a scan pass carries no terminal flag: {}",
            markers[0]["event"]
        );
        assert!(
            !lines.iter().any(|line| line["kind"] == "gap_recorded"
                && line["event"]["subject"] == ZERO_PASS_GAP_SUBJECT),
            "no diagnostic gap fires in budget: {lines:?}"
        );
        assert_gap_accounting(&lines);
    }

    #[test]
    fn native_zero_pass_stop_streams_its_gap_under_a_terminal_marker() {
        // The native control: the pre-existing terminal path already
        // accounts the diagnostic gap; the same harness proves it.
        let log = Log::default();
        let mut scene = Scene::new(&log);
        let lane = ScriptedLane::new(&log);
        let started = NativeLane::start(lane, &mut scene, windows(), None)
            .map_err(|(_, reason)| reason)
            .unwrap();
        let mut run = StreamRun::new();
        let initial_error =
            start_event_log(&mut run.stream, &scene.coordinator, SCOPE, run.started_ns);
        assert!(initial_error.is_none());
        let stop = || true;
        let clock = scan_clock(&stop);
        let outcome = run_classic_finalizing(
            &mut scene,
            Some(started),
            &clock,
            initial_error,
            &mut |scene, point| {
                run.publish(scene, point);
                Ok(())
            },
        );
        assert!(outcome.error.is_none(), "exit 0 is preserved");
        assert!(outcome.stopped.is_some(), "the owned stop still drains");
        assert!(outcome.zero_pass.is_some(), "a zero-pass stop is reported");
        let lines = run.finish(&mut scene);
        let gaps: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "gap_recorded")
            .collect();
        assert!(
            gaps.iter()
                .any(|gap| gap["event"]["subject"] == ZERO_PASS_GAP_SUBJECT),
            "the diagnostic gap streams: {lines:?}"
        );
        let markers: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|line| line["kind"] == "pass_committed")
            .collect();
        assert_eq!(markers.len(), 1, "{lines:?}");
        assert_eq!(markers[0]["event"]["final"], true);
        assert_gap_accounting(&lines);
    }
}

mod promotion_baseline_lane_tests {
    //! DR37 baseline acquisition through the lane trait: lanes without
    //! the inventory baseline program refuse honestly through the
    //! default, and the facade refuses outside Active. Both through
    //! `&mut dyn`, exactly as the scheduler calls them.
    use super::*;

    fn presented_frame() -> std::sync::Arc<crate::inventory_present::Presentation> {
        let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
        harness.stage_scale(&ScaleSpec {
            name: "baseline-lane",
            callers: 1,
            modules: 1,
            edges_per_caller: 1,
            endpoints_per_module: 1,
            first_pid: 90_000,
        });
        harness.commit();
        std::sync::Arc::new(crate::inventory_present::Presentation::capture(
            harness.coordinator(),
            "pid",
            1,
            2,
            1,
        ))
    }

    fn window() -> ReadWindow {
        ReadWindow::new(1, Instant::now() + Duration::from_secs(1)).unwrap()
    }

    #[test]
    fn scripted_lane_refuses_promotion_baselines_through_dyn() {
        let (mut lane, _) = cgroup_runtime_lane();
        let lane: &mut dyn CaptureLane<crate::process::PidPin> = &mut lane;
        let error = lane
            .query_promotion_baselines(
                crate::inventory_promotion::CaptureId::new(7),
                presented_frame(),
                &[],
                window(),
                &mut |_| unreachable!("a refusing lane reserves nothing"),
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("unavailable"),
            "honest refusal: {error:#}"
        );
    }

    #[test]
    fn facade_lane_outside_active_refuses_promotion_baselines() {
        let mut facade = FacadeLane {
            domain: NativeDomainId::mint(),
            scope_coverage: CaptureScopeCoverage::System,
            backend: LaneBackend::singles(),
            state: FacadeState::Moving,
        };
        let lane: &mut dyn CaptureLane<crate::process::PidPin> = &mut facade;
        let error = lane
            .query_promotion_baselines(
                crate::inventory_promotion::CaptureId::new(7),
                presented_frame(),
                &[],
                window(),
                &mut |_| unreachable!("a refusing lane reserves nothing"),
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("unavailable"),
            "honest refusal: {error:#}"
        );
    }
}

/// Runs one pass and one of the two stops over a lane. The clock is posed: only
/// the readings and the pauses take time.
fn stop_after_a_pass(
    lane: ScriptedLane,
    host: &mut ContinuationHost,
    phased: bool,
    second_stop: &dyn Fn() -> bool,
) -> Vec<bool> {
    let _posed = crate::clock::posed::pose();
    let short = LaneWindows {
        terminal_sweep_budget: Duration::from_millis(50),
        ..windows()
    };
    let mut started = NativeLane::start(lane, host, short, None)
        .map_err(|(_, reason)| reason)
        .unwrap();
    started.after_pass(host);
    if !phased {
        return started.stop(host, second_stop).capture.last_reads.clone();
    }
    let mut stop = started
        .into_finite_stop(NativeStopDisposition::Completed, None)
        .ok()
        .expect("a completed pass admits the phased stop");
    let clock = LoopClock {
        deadline: None,
        stop: &|| false,
        second_stop,
        now: &crate::clock::now,
        interval: Duration::ZERO,
        tick: Duration::from_millis(1),
        collection_tick: Duration::ZERO,
    };
    loop {
        let now = crate::clock::now();
        match stop.step(host, now, now + Duration::from_secs(60), &clock) {
            NativeStopProgress::Pending(next) => {
                stop = next;
                crate::clock::sleep(clock.tick);
            }
            NativeStopProgress::Stopped(stopped) => return stopped.capture.last_reads.clone(),
        }
    }
}

/// Calls that wait for a library file being read again are read before the
/// counting ends, also when that takes longer than a sweep may.
#[test]
fn both_stops_wait_for_files_before_the_counting_ends() {
    for phased in [false, true] {
        let log = Log::default();
        let mut host = ContinuationHost::new(&log, Vec::new());
        let mut lane = ScriptedLane::new(&log);
        // Read 1 is the pass's. The next ones take more than twice the time of
        // a sweep, and calls wait in all of them.
        lane.waiting_reads.extend(2..=6);
        lane.read_delay = Duration::from_millis(25);
        let last = stop_after_a_pass(lane, &mut host, phased, &|| false);
        let log = entries(&log);
        let ended = log.iter().position(|entry| entry == "begin_stop").unwrap();
        let reads = log[..ended].iter().filter(|entry| *entry == "read").count();
        assert_eq!(reads, 7, "phased {phased}: {log:?}");
        assert_eq!(
            host.last_counts, 0,
            "phased {phased}: the counts are placed"
        );
        assert!(host.refresh_losses.is_empty(), "{:?}", host.refresh_losses);
        assert!(!last[0], "a pass follows the first read");
        assert!(
            last[1..].iter().all(|last| *last),
            "phased {phased}: {last:?}"
        );
    }
}

/// The same after the counting has ended: the last reading of all is not one
/// that left calls waiting.
#[test]
fn both_stops_wait_for_files_after_the_counting_ended() {
    for phased in [false, true] {
        let log = Log::default();
        let mut host = ContinuationHost::new(&log, Vec::new());
        let mut lane = ScriptedLane::new(&log);
        lane.waiting_reads.extend(3..=7);
        lane.read_delay = Duration::from_millis(25);
        let last = stop_after_a_pass(lane, &mut host, phased, &|| false);
        assert_eq!(last.len(), 8, "phased {phased}");
        assert!(host.refresh_losses.is_empty(), "{:?}", host.refresh_losses);
    }
}

/// The user asks a second time to stop while files are read again: the next
/// reading gives them up, and none after it waits.
#[test]
fn both_stops_end_the_wait_for_files_when_asked_twice() {
    for phased in [false, true] {
        let log = Log::default();
        let mut host = ContinuationHost::new(&log, Vec::new());
        let mut lane = ScriptedLane::new(&log);
        lane.waiting_reads.extend(2..=1_000);
        lane.read_delay = Duration::from_millis(25);
        // The stop looks once before each of its readings.
        let looks = std::cell::Cell::new(0);
        let second_stop = || {
            looks.set(looks.get() + 1);
            looks.get() > 2
        };
        let reads = stop_after_a_pass(lane, &mut host, phased, &second_stop);
        // The pass's, two that wait, one that does not, and one after the end.
        assert_eq!(reads.len(), 5, "phased {phased}");
        assert!(host.refresh_losses.is_empty(), "{:?}", host.refresh_losses);
    }
}

/// All files and both rounds of readings share one limit.
#[test]
fn the_wait_for_files_is_limited_once_for_all() {
    let budget = Duration::from_millis(500);
    let began = Instant::now();
    let end = began + budget;
    let at = |ms| began + Duration::from_millis(ms);
    let mut wait = FileWait::default();
    assert_eq!(wait.extend(end, false, at(100), budget), end);
    assert_eq!(wait.extend(end, true, at(100), budget), at(600));
    let limit = at(100) + LAST_READING_TIME;
    let (before, end) = (limit - Duration::from_millis(1), limit + budget);
    assert_eq!(wait.extend(at(600), true, before, budget), before + budget);
    assert_eq!(wait.extend(end, true, limit, budget), end);
    let later = at(9_000);
    assert_eq!(wait.extend(later, true, at(8_600), budget), later);
}

/// A count that waits for its file when the stop comes reaches the row of its
/// program, and no gap speaks of calls after the end.
#[test]
fn a_count_that_waits_at_the_stop_reaches_its_row() {
    let log = Log::default();
    let mut scene = Scene::new(&log);
    let mut lane = ScriptedLane::new(&log);
    lane.reads.push_back(vec![RowSpec {
        endpoint: 0,
        tgid: PID,
        ticket: TICKET,
    }]);
    lane.waiting_reads.extend([2, 3]);
    let count = CountSpec {
        endpoint: 0,
        ticket: TICKET,
        exec: 1,
        count: 25,
    };
    lane.refreshes.extend([vec![], vec![], vec![], vec![count]]);
    run(&mut scene, lane, 1);
    scene.coordinator.disclose_settled_aggregates_for_final();
    scene.coordinator.commit_batch(false).unwrap();
    let registry = scene.coordinator.registry();
    let edges = registry.edges_of(scene.caller(PID));
    let calls: u64 = edges.map(|edge| edge.entry_count).sum();
    assert_eq!(calls, 25);
    assert!(
        !registry
            .gaps()
            .iter()
            .any(|gap| gap.reason.contains("unattributed calls")),
        "{:?}",
        registry.gaps()
    );
}
