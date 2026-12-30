
/// DR-K8S-4 through the real per-pass emitter: one identical gap over
/// three passes is one `gap_recorded` plus `gap_repeated` deltas, and
/// replaying the stream reproduces the snapshot's `repeats` exactly.
#[test]
fn the_real_pass_emitter_streams_repeats_that_equal_the_snapshot() {
    use crate::discovery::caller_registry::RegistryGap;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let mut coordinator = coordinator();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    for pass in 1..=3u64 {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "overlay collapse".into(),
            reason: "two overlay instances map one inode".into(),
            budget: None,
            units: None,
        });
        if pass == 2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(9),
                subject: "once".into(),
                reason: "only on pass 2".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.commit_batch(false).unwrap();
        let report = PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let presentation = Presentation::capture(&coordinator, "pid", 0, pass, pass);
        emit_pass_events(&mut writer, &mut state, &report, &presentation, pass).unwrap();
    }
    // The pre-`ended` flush makes the last value per index exact.
    let last = Presentation::capture(&coordinator, "pid", 0, 3, 3);
    // Through the real terminal path: flush, then `ended`.
    let mut sink = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(Some(writer)),
            &mut state,
            &last,
            false,
            true,
            &mut WriterStdout(&mut sink),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document = render_json(&coordinator, "pid", 0, 3, 3);
    let snapshot = document["gaps"].as_array().unwrap();
    let mut replayed: Vec<serde_json::Value> = Vec::new();
    let mut kinds = Vec::new();
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        kinds.push(line["kind"].as_str().unwrap().to_string());
        match line["kind"].as_str().unwrap() {
            "gap_recorded" => {
                let mut gap = line["event"].clone();
                assert!(gap.get("repeats").is_none(), "identity only: {gap}");
                assert_eq!(gap["index"], replayed.len(), "ordinal index");
                gap.as_object_mut().unwrap().remove("index");
                gap["repeats"] = 1.into();
                replayed.push(gap);
            }
            "gap_repeated" => {
                let index = line["event"]["index"].as_u64().unwrap() as usize;
                replayed[index]["repeats"] = line["event"]["repeats"].clone();
            }
            _ => {}
        }
    }
    assert_eq!(snapshot.len(), 2, "{snapshot:?}");
    assert_eq!(snapshot[0]["repeats"], 3);
    assert_eq!(replayed, *snapshot, "stream replay == snapshot");
    assert_eq!(kinds.last().map(String::as_str), Some("ended"));
    assert_eq!(
        kinds.iter().rposition(|k| k == "gap_repeated").unwrap() + 1,
        kinds.len() - 1,
        "the exact flush sits right before ended: {kinds:?}"
    );
    assert_eq!(kinds.iter().filter(|k| *k == "gap_recorded").count(), 2);
    assert_eq!(kinds.iter().filter(|k| *k == "gap_repeated").count(), 2);
}

/// Shed filings across passes stream exactly once with their final
/// total: the aggregate discloses one immutable row at settle, so a
/// consumer replaying `gap_recorded`/`gap_repeated` reconstructs
/// exactly the snapshot — never a stale mid-run total.
#[test]
fn shed_filings_across_passes_stream_once_with_the_final_total() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let mut coordinator = coordinator();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    for (pass, refused) in [(1u64, 2u64), (2u64, 3u64)] {
        coordinator.registry_mut().record_aggregated_shed(
            "refresh interests refused".into(),
            refused,
            None,
        );
        coordinator.commit_batch(false).unwrap();
        let report = PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let presentation = Presentation::capture(&coordinator, "pid", 0, pass, pass);
        emit_pass_events(&mut writer, &mut state, &report, &presentation, pass).unwrap();
    }
    // The settle disclosure retains the one immutable row.
    let _ = coordinator.disclose_settled_aggregates_for_final();
    coordinator.commit_batch(false).unwrap();
    // Through the real terminal path: flush, then `ended`.
    let last = Presentation::capture(&coordinator, "pid", 0, 2, 2);
    let mut sink = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(Some(writer)),
            &mut state,
            &last,
            false,
            true,
            &mut WriterStdout(&mut sink),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document = render_json(&coordinator, "pid", 0, 2, 2);
    let snapshot = document["gaps"].as_array().unwrap();
    assert_eq!(snapshot.len(), 1, "{snapshot:?}");
    assert_eq!(
        snapshot[0]["reason"],
        "5 refresh interests refused at the take boundary (requeue- or ingress-refused)",
    );
    let mut replayed: Vec<serde_json::Value> = Vec::new();
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        match line["kind"].as_str().unwrap() {
            "gap_recorded" => {
                let mut gap = line["event"].clone();
                assert!(gap.get("repeats").is_none(), "identity only: {gap}");
                assert_eq!(gap["index"], replayed.len(), "ordinal index");
                gap.as_object_mut().unwrap().remove("index");
                gap["repeats"] = 1.into();
                replayed.push(gap);
            }
            "gap_repeated" => {
                let index = line["event"]["index"].as_u64().unwrap() as usize;
                replayed[index]["repeats"] = line["event"]["repeats"].clone();
            }
            _ => {}
        }
    }
    assert_eq!(replayed, *snapshot, "stream replay == snapshot");
}

/// A gap that recurs on every pass must let the stream go quiet:
/// `gap_repeated` only at power-of-two crossings (O(log passes)
/// lines), then one exact flush for whatever is outstanding.
#[test]
fn a_steady_recurring_gap_emits_logarithmic_repeat_lines() {
    use crate::discovery::caller_registry::RegistryGap;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let mut coordinator = coordinator();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    let passes = 100u64;
    let mut per_pass = Vec::new();
    for pass in 1..=passes {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "steady".into(),
            reason: "every pass".into(),
            budget: None,
            units: None,
        });
        coordinator.commit_batch(false).unwrap();
        let report = PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let presentation = Presentation::capture(&coordinator, "pid", 0, pass, pass);
        let before = writer.live_events();
        emit_pass_events(&mut writer, &mut state, &report, &presentation, pass).unwrap();
        per_pass.push(writer.live_events() - before);
    }
    let last = Presentation::capture(&coordinator, "pid", 0, passes, passes);
    state
        .gaps
        .emit(&mut writer, &last.gaps, true, passes)
        .unwrap();
    drop(writer);
    let repeated: Vec<u64> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["kind"] == "gap_repeated")
        .map(|line| line["event"]["repeats"].as_u64().unwrap())
        .collect();
    // Crossings 2,4,8,16,32,64, then the flush's exact 100.
    assert_eq!(repeated, vec![2, 4, 8, 16, 32, 64, 100]);
    // A quiet pass is exactly the pass marker (3..=3 means no repeat line).
    assert_eq!(per_pass[69], 1, "pass 70 is only pass_committed");
    assert_eq!(per_pass[98], 1, "pass 99 is only pass_committed");
}

/// C5.3: a terminal the dashboard cannot take over (here: an fd that
/// cannot be reopened) degrades to the classic path with its report,
/// never to an error or a half-entered screen.
#[test]
fn a_terminal_the_dashboard_cannot_take_over_degrades_to_the_classic_path() {
    let mut stdout = Vec::new();
    let terminal = DashboardIo {
        output: -1,
        input: None,
        account: None,
        stderr_fd: 2,
        stderr: StderrRoute::Leave,
    };
    let code = run_with_terminal(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        true,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        true,
        &mut WriterStdout(&mut stdout),
        &terminal,
    )
    .unwrap();
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert!(!stdout.contains(&0x1b), "no ANSI on the degraded path");
}

/// C5.3 review M2: for the same input a dashboard run streams exactly
/// what a classic run streams. The dashboard's display reads activity
/// through its trailing 5 s window, the stream through the classic
/// cumulative one: here a counted edge last used 10 s ago is recent for
/// the stream and not for the display, and the stream records still
/// match the classic ones byte for byte.
#[test]
fn a_dashboard_run_streams_what_a_classic_run_streams() {
    use crate::discovery::caller_registry::CoverageNote;
    use crate::discovery::inventory_workload::{Harness, ScaleSpec};
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "m2-stream",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 2,
        first_pid: 83_000,
    });
    harness.commit();
    let started = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(83_000).unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 100_000), Some("sha000000".into()));
    harness.advance(1_000);
    let at = harness.now_ns();
    {
        let registry = harness.coordinator_mut().registry_mut();
        registry.note_coverage(caller, &key, CoverageNote::Counted { since_ns: at });
        registry.note_counted_use(None, caller, &key, 3, at, at, 0);
    }
    harness.commit();
    harness.advance(10_000_000_000);
    let now = harness.now_ns();
    let coordinator = harness.coordinator();
    let classic = stream_presentation(coordinator, "pid:83000", started, now);
    let (stream_view, display_view) = dashboard_pass_views(
        coordinator,
        "pid:83000",
        started,
        now,
        crate::inventory_semantics::SemanticCaptureSummary::default(),
    );
    let activity = |view: &Presentation| {
        view.edges
            .iter()
            .map(|edge| format!("{:?}", edge.activity))
            .collect::<Vec<_>>()
    };
    assert_eq!(activity(&classic).len(), 1);
    assert_eq!(activity(&stream_view), activity(&classic));
    assert_ne!(
        activity(&display_view),
        activity(&classic),
        "the scenario must make the windows disagree"
    );
    let report = PassReport {
        pass: 1,
        scanned: 1,
        maps_matched: 1,
        native_callers: 0,
        scan_callers: 1,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let dir = private_tempdir();
    let stream = |name: &str, view: &Presentation| {
        let path = dir.path().join(name);
        let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
        let mut state = StreamState::new();
        emit_pass_events(&mut writer, &mut state, &report, view, now).unwrap();
        let mut sink = Vec::new();
        assert_eq!(
            finish_output(
                None,
                &mut EventLogState::new(Some(writer)),
                &mut state,
                view,
                false,
                true,
                &mut WriterStdout(&mut sink),
                None,
                None,
            )
            .exit_code(),
            0
        );
        std::fs::read(&path).unwrap()
    };
    assert_eq!(
        stream("dashboard.jsonl", &stream_view),
        stream("classic.jsonl", &classic)
    );
    assert_eq!(
        render_json_from_presentation(&stream_view),
        render_json_from_presentation(&classic)
    );
}
