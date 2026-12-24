
#[test]
fn presentation_guard_startup_keeps_prior_view() {
    // While a publication pends, the startup prologue writes
    // nothing: the stream keeps its prior bytes (here, the first
    // prologue) instead of a second live-read prologue.
    let pending = harness_pending_verdict(true);
    assert!(pending, "the harness driver pends");
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    assert!(start_event_log(&mut stream, &coordinator, "system", 1).is_none());
    let baseline = stream_sink_records(&mut reader);
    assert_eq!(baseline.len(), 1, "one prologue before the pending drive");
    // The registry advances behind the pending publication...
    coordinator.note_scope_gap("staged behind pending".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    // ...but the guarded prologue neither reads nor emits.
    assert!(start_event_log_guarded(&mut stream, &coordinator, "system", 1, pending).is_none());
    assert_eq!(
        stream_sink_records(&mut reader),
        baseline,
        "no second prologue while pending"
    );
}

#[test]
fn presentation_guard_startup_advances_without_pending() {
    // Twin: with no publication pending, the guarded prologue
    // writes the `started` record from a fresh read.
    let pending = harness_pending_verdict(false);
    assert!(!pending, "the idle driver does not pend");
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    assert!(start_event_log_guarded(&mut stream, &coordinator, "system", 1, pending).is_none());
    let records = stream_sink_records(&mut reader);
    assert_eq!(records.len(), 1, "one prologue: {records:?}");
    assert_eq!(records[0]["kind"], "started");
}

#[test]
fn presentation_guard_stream_keeps_prior_view() {
    // While a publication pends, the stream view is None: the
    // caller emits nothing, so the emitted bytes and the emitter
    // baselines equal the pre-pending snapshot.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    // Baseline: the unpending pass publishes and retains.
    let view = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 2)
        }),
        None
    );
    let baseline = stream_sink_records(&mut reader);
    assert!(
        baseline
            .iter()
            .any(|record| record["kind"] == "pass_committed"),
        "the baseline publishes: {baseline:?}"
    );
    // The registry advances behind the pending publication...
    driver
        .coordinator_mut()
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.seat_mut().set_commit_pending(true);
    assert!(driver.publication_pending(), "the harness driver pends");
    // ...but the guarded view is None, so nothing emits.
    assert!(
        stream_view_guarded(&driver, &mut state, "system", 1, 3).is_none(),
        "no live view while pending"
    );
    assert_eq!(
        stream_sink_records(&mut reader),
        baseline,
        "no emit while pending"
    );
    // The skip left emitter baselines untouched: resolving the
    // publication streams the staged gap fresh.
    driver.seat_mut().set_commit_pending(false);
    assert!(!driver.publication_pending(), "the commit resolved");
    let view = stream_view_guarded(&driver, &mut state, "system", 1, 3)
        .expect("the resolved pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 3)
        }),
        None
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.iter().any(|record| record["kind"] == "gap_recorded"
            && record["event"]["subject"] == "staged behind pending"),
        "the staged gap still streams fresh: {records:?}"
    );
}

#[test]
fn presentation_guard_stream_advances_without_pending() {
    // Twin: with no publication pending, successive views see
    // staged content and the bytes grow.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    let view =
        stream_view_guarded(&driver, &mut state, "system", 1, 2).expect("the first pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 2)
        }),
        None
    );
    let baseline = stream_sink_records(&mut reader);
    driver
        .coordinator_mut()
        .note_scope_gap("second gap".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    let view = stream_view_guarded(&driver, &mut state, "system", 1, 3)
        .expect("the second pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 3)
        }),
        None
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.len() > baseline.len(),
        "the second view advances the bytes"
    );
    assert!(
        records
            .iter()
            .any(|record| record["kind"] == "gap_recorded"
                && record["event"]["subject"] == "second gap"),
        "the staged gap streams: {records:?}"
    );
}

#[test]
fn presentation_guard_dashboard_helper_keeps_prior_view() {
    // While a publication pends, the dashboard pass helper
    // yields no views: the caller skips both the stream emit and
    // the display offer, so both keep their prior view.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    // Baseline: the unpending pass publishes and retains.
    let (display, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 2)
            .expect("the unpending pass publishes");
    assert!(error.is_none(), "no stream error on the baseline");
    assert!(
        display.gaps.iter().any(|gap| gap.subject == "baseline gap"),
        "the display view sees the baseline"
    );
    let baseline = stream_sink_records(&mut reader);
    assert!(
        baseline
            .iter()
            .any(|record| record["kind"] == "pass_committed"),
        "the baseline publishes: {baseline:?}"
    );
    // The registry advances behind the pending publication...
    driver
        .coordinator_mut()
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.seat_mut().set_commit_pending(true);
    assert!(driver.publication_pending(), "the harness driver pends");
    // ...but the guarded helper yields no views: no emit, and no
    // display view for the caller to offer.
    assert!(
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 3).is_none(),
        "no live views while pending"
    );
    assert_eq!(
        stream_sink_records(&mut reader),
        baseline,
        "no emit while pending"
    );
    // The skip left emitter baselines untouched: resolving the
    // publication streams the staged gap fresh.
    driver.seat_mut().set_commit_pending(false);
    assert!(!driver.publication_pending(), "the commit resolved");
    let (display, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 3)
            .expect("the resolved pass publishes");
    assert!(error.is_none(), "no stream error on resolve");
    assert!(
        display
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged behind pending"),
        "the resolved display view advances"
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.iter().any(|record| record["kind"] == "gap_recorded"
            && record["event"]["subject"] == "staged behind pending"),
        "the staged gap still streams fresh: {records:?}"
    );
}

#[test]
fn presentation_guard_dashboard_helper_advances_without_pending() {
    // Twin: with no publication pending, the helper yields both
    // views from fresh reads and the bytes grow.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    let (_, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 2)
            .expect("the first pass publishes");
    assert!(error.is_none());
    let baseline = stream_sink_records(&mut reader);
    driver
        .coordinator_mut()
        .note_scope_gap("second gap".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    let (display, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 3)
            .expect("the second pass publishes");
    assert!(error.is_none());
    assert!(
        display.gaps.iter().any(|gap| gap.subject == "second gap"),
        "the display view advances"
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.len() > baseline.len(),
        "the second view advances the bytes"
    );
}

#[test]
fn presentation_guard_classic_final_keeps_prior_view() {
    // While a publication pends, the classic final reuses the
    // prior stream view instead of a fresh live read.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    let mut state = StreamState::new();
    // The last completed pass retains the prior (with the seated
    // lane's summary, which the reuse keeps).
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    // The registry advances behind the pending publication...
    driver
        .coordinator_mut()
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    driver.seat_mut().set_commit_pending(true);
    assert!(driver.publication_pending(), "the harness driver pends");
    // ...but the final reuses the prior view.
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    assert_eq!(
        render_json_from_presentation(&final_view),
        render_json_from_presentation(&prior),
        "the final reuses the prior view"
    );
    assert!(
        final_view
            .gaps
            .iter()
            .all(|gap| gap.subject != "staged behind pending"),
        "no live read while pending"
    );
}

#[test]
fn presentation_guard_classic_final_advances_without_pending() {
    // Twin: with no publication pending, the classic final reads
    // fresh, including staged content the prior predates.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let mut state = StreamState::new();
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    driver
        .coordinator_mut()
        .note_scope_gap("staged late gap".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    assert!(
        final_view
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged late gap"),
        "the fresh final sees staged content"
    );
    assert!(
        prior
            .gaps
            .iter()
            .all(|gap| gap.subject != "staged late gap"),
        "the prior predates it"
    );
}

#[test]
fn presentation_guard_dashboard_final_keeps_prior_view() {
    // While a publication pends, the dashboard final reuses the
    // prior stream view instead of a fresh live read. It shares
    // the final-view core with the classic final; this test pins
    // it from the dashboard-final call shape.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    let mut state = StreamState::new();
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    driver
        .coordinator_mut()
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    driver.seat_mut().set_commit_pending(true);
    assert!(driver.publication_pending(), "the harness driver pends");
    let final_view = final_view_guarded(&driver, &state, "system", 1, 99);
    assert_eq!(
        render_json_from_presentation(&final_view),
        render_json_from_presentation(&prior),
        "the final reuses the prior view"
    );
    assert!(
        final_view
            .gaps
            .iter()
            .all(|gap| gap.subject != "staged behind pending"),
        "no live read while pending"
    );
}

#[test]
fn presentation_guard_dashboard_final_advances_without_pending() {
    // Twin: with no publication pending, the dashboard final
    // reads fresh, including staged content.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let mut state = StreamState::new();
    stream_view_guarded(&driver, &mut state, "system", 1, 2).expect("the unpending pass publishes");
    driver
        .coordinator_mut()
        .note_scope_gap("staged late gap".into(), "y".into());
    driver.coordinator_mut().commit_batch(false).unwrap();
    let final_view = final_view_guarded(&driver, &state, "system", 1, 99);
    assert!(
        final_view
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged late gap"),
        "the fresh final sees staged content"
    );
}

#[test]
fn presentation_guard_failed_startup_final_keeps_prior_view() {
    // While a publication pends, the failed-startup final
    // renders the prior view; the failure bookkeeping (the
    // retired stream, the committed failure gap) still runs.
    let pending = harness_pending_verdict(true);
    assert!(pending, "the harness driver pends");
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let prior = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        pending,
        Some(&prior),
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    assert_eq!(
        std::fs::read(&report_path).unwrap(),
        stdout,
        "the report and stdout render the same document"
    );
    assert!(
        std::fs::read(&events_path).unwrap().is_empty(),
        "no event observation started"
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["observation"]["passes"], 1,
        "the prior view renders: {document:?}"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .all(|gap| gap["subject"] != "inventory capture failed"),
        "no live read while pending: {gaps:?}"
    );
}

#[test]
fn failed_startup_discloses_settled_aggregates() {
    // The failed-startup tail is a terminal path too: pending
    // aggregates disclose through the one shared finish
    // function into the failure report (no native Finish ever
    // stages here). Fresh view (nothing pends), one unrouted
    // filing plus one INFO note.
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    finish_failed_startup_guarded(
        false,
        None,
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| false,
        None,
    );
    assert_eq!(
        coordinator.registry().pending_aggregate_loss(),
        0,
        "failed startup drains every pending aggregate"
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let gaps = document["gaps"].as_array().unwrap();
    for subject in ["semantic calls unrouted", "provider info"] {
        assert!(
            gaps.iter().any(|gap| gap["subject"] == subject),
            "failed startup discloses {subject}: {gaps:?}"
        );
    }
}

#[test]
fn presentation_guard_failed_startup_final_advances_without_pending() {
    // Twin: with no publication pending, the failed-startup
    // final reads fresh (ignoring any prior) and reports the
    // failure gap it just committed.
    let pending = harness_pending_verdict(false);
    assert!(!pending, "the idle driver does not pend");
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let prior = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        pending,
        Some(&prior),
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["observation"]["passes"],
        coordinator.passes(),
        "the fresh view renders"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory capture failed"),
        "the fresh final reports the failure gap: {gaps:?}"
    );
}

#[test]
fn presentation_guard_final_without_prior_falls_back_to_fresh_capture() {
    // Pending without a prior (only before the opening seed)
    // falls back to a fresh capture: the stop must still write
    // its report. Lock-in: the fallback is the specified
    // behavior, so it holds with and without the guard.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("staged late gap".into(), "y".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    driver.seat_mut().set_commit_pending(true);
    assert!(driver.publication_pending(), "the harness driver pends");
    let state = StreamState::new();
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    let fresh = Presentation::capture(
        driver.coordinator(),
        "system",
        1,
        9,
        driver.coordinator().passes(),
    );
    assert_eq!(final_view.passes, fresh.passes);
    assert_eq!(final_view.ended_ns, fresh.ended_ns);
    assert_eq!(final_view.gaps.len(), fresh.gaps.len());
    assert!(
        final_view
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged late gap"),
        "the fallback reads fresh"
    );
}

#[test]
fn presentation_guard_failed_startup_without_prior_falls_back_to_fresh_capture() {
    // Pending without a prior falls back to a fresh capture:
    // the failure must still be reported. Lock-in like the
    // final-view fallback above.
    let pending = harness_pending_verdict(true);
    assert!(pending, "the harness driver pends");
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        pending,
        None,
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory capture failed"),
        "the fallback reports the failure gap: {gaps:?}"
    );
}

/// Pre-arm pinning over one tiny proved-exports provider, compiled
/// like the coordinator twins' fixture: two standard-name functions
/// (proved) — enough to open a watch and end it terminally.
fn prearm_pinning_for_test(
    dir: &tempfile::TempDir,
    name: &str,
) -> crate::discovery::identity::PrearmProvedPinning {
    let src = dir.path().join(format!("{name}.c"));
    std::fs::write(
        &src,
        "unsigned long C_Initialize(void *p){(void)p;return 0;}\n\
             unsigned long C_GetFunctionList(void *l){(void)l;return 0;}\n",
    )
    .unwrap();
    let so = dir.path().join(format!("{name}.so"));
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &[so],
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves")
}

#[test]
fn lane_stopped_close_ends_stop_for_operator_stop() {
    // The Stop branch through the staged hooks: an operator stop (frozen
    // probe true) ends watches `Stop` in `on_lane_stopped` before the
    // final commit. Kills the mutant that always ends `ScopeEnd`.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "stop-branch"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let stop = || true;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().set_probe(Some(&stop));
    driver.on_stop_requested();
    assert_eq!(driver.stop().frozen(), Some(true));
    driver.on_lane_stopped();
    let watch = *driver.coordinator().prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(crate::render::PrearmWatchEnd::Stop));
    assert!(watch.until_ns.is_some());
}

#[test]
fn lane_stopped_close_ends_scope_end_for_deadline() {
    // Deadline twin: a frozen probe false (no operator stop, no failure)
    // ends watches `ScopeEnd` through the same staged hooks.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "deadline-branch"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let stop = || false;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().set_probe(Some(&stop));
    driver.on_stop_requested();
    assert_eq!(driver.stop().frozen(), Some(false));
    driver.on_lane_stopped();
    let watch = *driver.coordinator().prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::Ended);
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
    assert!(watch.until_ns.is_some());
}

#[test]
fn lane_stopped_keeps_first_prearm_probe_result() {
    // First-wins probe: a deadline freeze (probe false) on entry to the
    // retained drain stands even when a Ctrl-C lands during the detach
    // (the probe now reads stop). Without first-wins, the late sample
    // relabels the deadline end as `stop`.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "probe-first-wins"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    // Entry freeze: deadline, no operator stop. Both probes outlive the
    // driver (declared before it), so the late reassignment borrowsck's.
    let deadline = || false;
    let intruded = || true;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_mut().set_probe(Some(&deadline));
    driver.stop_mut().pose_frozen(Some(false));
    driver.coordinator_mut().freeze_prearm_stop(Some(5_000));
    // Ctrl-C during detach: the probe now reads stop, but the lane stop
    // keeps the entry freeze.
    driver.stop_mut().set_probe(Some(&intruded));
    driver.on_lane_stopped();
    assert_eq!(driver.stop().frozen(), Some(false));
    let watch = *driver.coordinator().prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
}

#[test]
fn presentation_guard_final_refreshes_terminal_prearm_rows() {
    // While a publication pends, the final keeps the prior view —
    // except `prearm[]`, which refreshes to the terminal watches
    // from the live coordinator: the terminal hook already ended
    // them, and the row assembly is a pure read, not a registry
    // publication. Every other section still reuses the prior.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "pending-final"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(joint_lane(WindDownIo::completing(), false));
    let mut state = StreamState::new();
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    assert_eq!(
        prior.prearm[0].watch.as_ref().unwrap().state,
        crate::render::PrearmWatchState::PinnedUnarmed,
        "the prior carries the live watch"
    );
    // The terminal close lands, then the publication pends behind
    // it: the hook's commit refuses and the final keeps the prior.
    driver
        .coordinator_mut()
        .finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(9_000));
    driver.seat_mut().set_commit_pending(true);
    assert!(driver.publication_pending(), "the harness driver pends");
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    let watch = final_view.prearm[0].watch.as_ref().unwrap();
    assert_eq!(
        watch.state,
        crate::render::PrearmWatchState::Ended,
        "the pending final shows the terminal watch, not the prior's live one"
    );
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
    assert_eq!(watch.until_ns, Some(9_000));
    assert_eq!(
        render_json_from_presentation(&final_view)["gaps"],
        render_json_from_presentation(&prior)["gaps"],
        "every other section still reuses the prior view"
    );
}

#[test]
fn failed_startup_final_publishes_stop_watches_with_failure_gap() {
    // The failure choke ends pre-arm watches `Stop` (6.13 maps errors
    // to stop) and stages the failure gap before the one commit, so the
    // fresh final publishes both together.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "failed-startup"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let output = private_tempdir();
    let report_path = output.path().join("report.json");
    let events_path = output.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        false,
        None,
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let rows = document["prearm"]
        .as_array()
        .expect("the fresh final renders prearm[]");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["watch"]["state"], "ended");
    assert_eq!(rows[0]["watch"]["ended_by"], "stop");
    assert!(
        rows[0]["watch"]["until_ns"].as_u64().unwrap() > 0,
        "the choke ends the watch: {rows:?}"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory capture failed"),
        "the failure gap publishes beside the watches: {gaps:?}"
    );
    // A capture startup failure retires the event writer too: the
    // event log's own outcome is `failed`, beside the failed capture.
    assert_eq!(
        document["event_output"],
        serde_json::json!({
            "status": "failed", "lines_lost": 0, "bytes_lost": 0,
            "reason": "event_log_error",
        })
    );
}
