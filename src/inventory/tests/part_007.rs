
/// D3d: a system document discloses the sweep identity backend
/// and its finite fallback in `-o` and on stdout alike (exact
/// bytes); without identity the key is absent.
#[test]
fn d3d_system_document_discloses_identity_backend_and_fallback() {
    use crate::inspect_system::{IdentityBackend, IdentitySummary};
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for (summary, backend, fallback) in [
        (
            IdentitySummary {
                backend: IdentityBackend::Userspace,
                fallback: None,
            },
            "userspace",
            serde_json::Value::Null,
        ),
        (
            IdentitySummary {
                backend: IdentityBackend::Kernel,
                fallback: None,
            },
            "kernel",
            serde_json::Value::Null,
        ),
        (
            IdentitySummary {
                backend: IdentityBackend::Kernel,
                fallback: Some("below_threshold".into()),
            },
            "kernel",
            serde_json::json!("below_threshold"),
        ),
        (
            IdentitySummary {
                backend: IdentityBackend::Userspace,
                fallback: Some("no_btf".into()),
            },
            "userspace",
            serde_json::json!("no_btf"),
        ),
    ] {
        let dir = private_tempdir();
        let out = dir.path().join("doc.json");
        let sink = AtomicFile::create(&out).unwrap();
        let mut stdout = Vec::new();
        assert_eq!(
            finish_output(
                Some(sink),
                &mut EventLogState::new(None),
                &mut StreamState::new(),
                &presentation,
                true,
                false,
                &mut WriterStdout(&mut stdout),
                None,
                Some(&summary),
            )
            .exit_code(),
            0
        );
        let file = std::fs::read(&out).unwrap();
        assert_eq!(file, stdout, "-o and stdout agree for {backend}/{fallback}");
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let identity = &document["observation"]["identity"];
        assert_eq!(identity["backend"], backend, "{fallback}");
        assert_eq!(identity["fallback"], fallback, "{backend}");
        // Approved shape only: no counters, no lifecycle, no events.
        assert_eq!(identity.as_object().unwrap().len(), 2, "{identity}");
        let text = identity.to_string();
        assert!(!text.contains('/'), "{text}");
        assert!(!text.contains("pid"), "{text}");
    }
    // Absent without identity (e.g. `--pid`): no key at all.
    let mut stdout = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(None),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert!(
        document["observation"].get("identity").is_none(),
        "{}",
        document["observation"]
    );
}

/// An `-o` write failure (ENOSPC here) saves the finished
/// in-memory capture to the recovery dir instead of dropping it:
/// the command still fails (exit 1, the requested `-o` does not
/// exist), the failure names the fallback, the saved bytes are
/// the complete document, and no temp litters the destination.
#[test]
fn finish_output_write_failure_saves_the_capture_to_recovery() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let out = dir.path().join("report.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut sink = AtomicFile::create(&out).unwrap();
    sink.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut stdout = Vec::new();
    let outcome = finish_output(
        Some(sink),
        &mut EventLogState::new(None),
        &mut StreamState::new(),
        &presentation,
        false,
        true,
        &mut WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 1, "a failed -o fails the command");
    assert!(!out.exists(), "the requested -o does not exist");
    let failures = outcome.failures();
    assert!(
        failures
            .iter()
            .any(|failure| failure.contains("capture saved to")),
        "the failure names the fallback, got: {failures:?}"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file: {saved:?}");
    let expected = render_json_from_presentation(&presentation);
    let mut expected_bytes = serde_json::to_vec_pretty(&expected).unwrap();
    expected_bytes.push(b'\n');
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        expected_bytes,
        "the fallback holds the complete document"
    );
    assert!(
        failures
            .iter()
            .any(|failure| failure.contains(&saved[0].display().to_string())),
        "the failure names the fallback path, got: {failures:?}"
    );
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        assert!(
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".p11scope."),
            "no temp litters the destination"
        );
    }
}

/// D3d: the fixed target-run-limit detail renders as
/// `fd_headroom: target_run_limit`, still finite.
#[test]
fn d3d_identity_target_limit_detail_is_finite() {
    use crate::inspect_system::{IdentityBackend, IdentitySummary};
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let summary = IdentitySummary {
        backend: IdentityBackend::Kernel,
        fallback: Some("fd_headroom: target_run_limit".into()),
    };
    let mut stdout = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(None),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            Some(&summary),
        )
        .exit_code(),
        0
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["observation"]["identity"]["fallback"],
        "fd_headroom: target_run_limit"
    );
}

/// C5.11: a native document discloses the attach mechanism, the
/// operator's selection and any `auto` fallback reason; the start and
/// stop lines name the mechanism too.
#[test]
fn a_native_document_discloses_its_attach_backend_and_fallback() {
    use crate::attach::{AttachBackend, BackendSelection};
    use crate::inventory_capture::{LaneBackend, Retirement};
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let multi = LaneBackend {
        selection: BackendSelection::Auto,
        backend: AttachBackend::Multi,
        fallback: None,
        scope_filter: crate::inventory_capture::ScopeFilter::None,
    };
    let fell_back = LaneBackend {
        selection: BackendSelection::Auto,
        backend: AttachBackend::Singles,
        fallback: Some("the uprobe-multi functional probe failed: EOPNOTSUPP".into()),
        scope_filter: crate::inventory_capture::ScopeFilter::None,
    };
    for (backend, mechanism, fallback) in [
        (multi.clone(), "uprobe-multi", serde_json::Value::Null),
        (
            fell_back.clone(),
            "per-offset",
            serde_json::json!("the uprobe-multi functional probe failed: EOPNOTSUPP"),
        ),
    ] {
        let mut summary = lane_summary(Retirement::Closed(Default::default()));
        summary.backend = backend.clone();
        let mut stdout = Vec::new();
        assert_eq!(
            finish_output(
                None,
                &mut EventLogState::new(None),
                &mut StreamState::new(),
                &presentation,
                true,
                false,
                &mut WriterStdout(&mut stdout),
                Some(&summary),
                None,
            )
            .exit_code(),
            0
        );
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let attach = &document["observation"]["attach"];
        assert_eq!(attach["selection"], "auto");
        assert_eq!(attach["mechanism"], mechanism);
        assert_eq!(attach["fallback"], fallback);
        assert!(stop_line(&summary).contains(&format!("({mechanism} links)")));
        let active = lane_active_line(&backend);
        assert!(active.contains(mechanism) && active.contains("--attach-backend auto"));
        assert_eq!(
            active.contains("fallback"),
            backend.fallback.is_some(),
            "{active}"
        );
    }
}

/// C5.1: a native document states its lane, its settlement (always
/// unsettled, ruling D3) and how retirement ended, in `-o` and on stdout
/// alike; a scan document carries none of the three keys.
#[test]
fn a_native_document_states_lane_settlement_and_retirement() {
    use crate::inventory_capture::Retirement;
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for (summary, retirement) in [
        (
            lane_summary(Retirement::Closed(Default::default())),
            "closed",
        ),
        (
            lane_summary(Retirement::Unsettled("budget".into())),
            "unsettled",
        ),
    ] {
        let dir = private_tempdir();
        let out = dir.path().join("doc.json");
        let sink = AtomicFile::create(&out).unwrap();
        let mut stdout = Vec::new();
        assert_eq!(
            finish_output(
                Some(sink),
                &mut EventLogState::new(None),
                &mut StreamState::new(),
                &presentation,
                true,
                false,
                &mut WriterStdout(&mut stdout),
                Some(&summary),
                None,
            )
            .exit_code(),
            0
        );
        let file = std::fs::read(&out).unwrap();
        assert_eq!(file, stdout, "-o and stdout agree");
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let observation = &document["observation"];
        assert_eq!(observation["lane"], "native");
        assert_eq!(observation["settlement"], "unsettled");
        assert_eq!(observation["retirement"], retirement);
        assert_eq!(
            observation["lifecycle"],
            serde_json::json!({
                "records": 40,
                "ring_loss": 3,
                "malformed": 0,
                "failed_quanta": 0,
                "recovery_rescans": 1,
            })
        );
    }
    let mut stdout = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(None),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    for key in ["lane", "settlement", "retirement", "lifecycle"] {
        assert!(document["observation"].get(key).is_none(), "{key}");
    }
}

/// C5.1: the native stop's commit reaches the stream as its events, its
/// fresh gaps, and one `pass_committed` marked `final` whose `new_gaps`
/// counts them, so pass accounting still sums to the streamed gaps.
/// R-C51-2: each pass marker carries this pass's unbound witness rows
/// per (module, reason) — the cumulative module counts' delta since
/// the previous marker — bounded, with the rest summed as truncated.
#[test]
fn pass_markers_count_this_passes_unbound_rows_per_module_and_reason() {
    use crate::discovery::caller_registry::UnboundUse;
    let unbound = |pairs: &[(&'static str, u64)]| UnboundUse {
        first_ns: 1,
        rows: pairs.iter().map(|(_, n)| n).sum(),
        reasons: pairs.iter().copied().collect(),
        entries: 0,
        ..Default::default()
    };
    let mut state = StreamState::new();
    let first = [(ModuleId(3), unbound(&[("no_live_caller", 2)]))];
    let (rows, truncated) = unbound_rows_delta(&mut state, first.iter().map(|(id, u)| (*id, u)), 8);
    assert_eq!(
        serde_json::Value::from(rows),
        serde_json::json!([{"module": "m3", "reason": "no_live_caller", "rows": 2}])
    );
    assert_eq!(truncated, 0);
    let second = [
        (
            ModuleId(3),
            unbound(&[("before_admission", 1), ("no_live_caller", 3)]),
        ),
        (ModuleId(4), unbound(&[("no_live_caller", 5)])),
    ];
    let (rows, truncated) =
        unbound_rows_delta(&mut state, second.iter().map(|(id, u)| (*id, u)), 2);
    assert_eq!(
        serde_json::Value::from(rows),
        serde_json::json!([
            {"module": "m3", "reason": "before_admission", "rows": 1},
            {"module": "m3", "reason": "no_live_caller", "rows": 1},
        ])
    );
    assert_eq!(truncated, 5);
    // Nothing new: an empty list.
    let (rows, truncated) =
        unbound_rows_delta(&mut state, second.iter().map(|(id, u)| (*id, u)), 2);
    assert!(rows.is_empty() && truncated == 0);
}

#[test]
fn the_stop_commit_streams_its_events_and_gaps_under_a_final_pass() {
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("first".into(), "pass gap".into());
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let report = PassReport {
        pass: 0,
        scanned: 1,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 1,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    emit_pass_events(&mut writer, &mut state, &report, &presentation, 2).unwrap();
    coordinator.note_scope_gap("native capture retirement unsettled".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 3, 1);
    let exited = CallerEvent::Exited {
        id: crate::discovery::caller_registry::CallerId(4),
        reason: "gone".into(),
    };
    emit_stop_events(&mut writer, &mut state, &[exited], 1, &presentation, 3).unwrap();
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let kinds: Vec<&str> = lines.iter().map(|l| l["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "gap_recorded",
            "pass_committed",
            "caller_event",
            "gap_recorded",
            "pass_committed"
        ]
    );
    assert_eq!(
        lines[3]["event"]["subject"],
        "native capture retirement unsettled"
    );
    let last = &lines[4]["event"];
    assert_eq!(last["final"], true);
    assert_eq!(last["pass"], 0);
    assert_eq!(last["new_gaps"], 1);
    assert!(lines[1]["event"].get("final").is_none());
    let streamed_new: u64 = lines
        .iter()
        .filter(|line| line["kind"] == "pass_committed")
        .map(|line| line["event"]["new_gaps"].as_u64().unwrap())
        .sum();
    assert_eq!(streamed_new, 2);
}

fn stream_identity_fixture(callers: usize) -> (Presentation, Vec<CallerEvent>) {
    use crate::discovery::inventory_workload::{Harness, ScaleSpec};
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    let events = harness.stage_scale(&ScaleSpec {
        name: "inline-identity",
        callers,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 91_000,
    });
    harness.commit();
    (
        Presentation::capture(harness.coordinator(), "workload", 1, 2, 1),
        events,
    )
}

fn stream_identity_sink() -> (EventWriter, std::fs::File) {
    let file = tempfile::tempfile().expect("private disk TMPDIR is writable");
    let reader = file.try_clone().unwrap();
    (EventWriter::anonymous_test_sink(file), reader)
}

fn stream_sink_records(reader: &mut std::fs::File) -> Vec<serde_json::Value> {
    use std::io::{Read as _, Seek as _};
    reader.rewind().unwrap();
    let mut bytes = String::new();
    reader.read_to_string(&mut bytes).unwrap();
    bytes
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn stream_identity_report(events: Vec<CallerEvent>) -> PassReport {
    PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    }
}

fn stream_edge_records(records: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    records
        .iter()
        .filter(|record| record["kind"] == "edge_observed")
        .map(|record| &record["event"])
        .collect()
}

fn stream_inline_keys_are_allowed(context: &serde_json::Value) -> bool {
    fn keys(value: &serde_json::Value, expected: &[&str]) -> bool {
        value.as_object().is_some_and(|object| {
            object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
        })
    }
    let caller_keys = [
        "id",
        "pid",
        "incarnation",
        "start_time",
        "authority",
        "lifecycle",
        "executable",
        "status",
    ];
    if !keys(context, &["version", "caller", "module"])
        || context["version"] != 1
        || !keys(&context["caller"], &caller_keys)
        || !keys(
            &context["module"],
            &[
                "id",
                "device_major",
                "device_minor",
                "inode",
                "path",
                "status",
            ],
        )
    {
        return false;
    }
    context["caller"]["executable"].is_null()
        || keys(
            &context["caller"]["executable"],
            &["dev", "ino", "mtime_secs", "mtime_nanos", "path"],
        )
}

// Catches a contextless production commit and forbidden adjacent identity
// fields; the positive expected paths are independent fixture literals.
#[test]
fn stream_inline_identity_exact_privacy_keys() {
    let (mut view, events) = stream_identity_fixture(1);
    view.callers[0].authority = ImageAuthority::NativeExact {
        image: crate::discovery::native_binding::BoundImage::scripted(
            crate::attach::capture::NativeDomainId::mint(),
            0xfedc_ba98_7654_3210,
            0xabcd_ef01_2345_6789,
        )
        .unwrap(),
    };
    view.callers[0].lifecycle_reason = Some("FORBIDDEN_ARGV_ENV_COMM".into());
    view.modules[0].admission_reasons = vec!["FORBIDDEN_MODULE_REASON".into()];
    view.modules[0].sha256 = Some("FORBIDDEN_HASH".into());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(events),
        &view,
        false,
        2,
    )
    .unwrap();
    view.callers[0].lifecycle = crate::discovery::caller_registry::CallerLifecycle::Exited;
    emit_stop_events(
        &mut writer,
        &mut state,
        &[CallerEvent::Exited {
            id: view.callers[0].id,
            reason: "exited".into(),
        }],
        1,
        &view,
        3,
    )
    .unwrap();
    let mut stream = EventLogState::new(Some(writer));
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &view,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None
        )
        .exit_code(),
        0
    );
    let records = stream_sink_records(&mut reader);
    let edge = stream_edge_records(&records)[0];
    let context = &edge["identity_context"];
    assert!(stream_inline_keys_are_allowed(context), "{context}");
    for edge in stream_edge_records(&records) {
        assert!(stream_inline_keys_are_allowed(&edge["identity_context"]));
        assert_eq!(
            edge["identity_context"]["caller"]["executable"]["path"],
            "/bin/driver"
        );
    }
    for event in records
        .iter()
        .filter(|record| record["kind"] == "caller_event")
    {
        let caller_context = &event["event"]["identity_context"];
        assert_eq!(caller_context.as_object().unwrap().len(), 2);
        assert_eq!(caller_context["version"], 1);
        assert_eq!(
            caller_context["caller"]["executable"]["path"],
            "/bin/driver"
        );
        assert!(stream_inline_keys_are_allowed(&serde_json::json!({
            "version": 1, "caller": caller_context["caller"], "module": context["module"],
        })));
    }
    assert_eq!(context["caller"]["executable"]["path"], "/bin/driver");
    assert_eq!(context["module"]["path"], "/scale/m0.so");
    assert_eq!(context["caller"]["authority"], "native_exact");
    let encoded = context.to_string();
    for forbidden in [
        "FORBIDDEN_",
        "task_cookie",
        "exec_id",
        "tgid",
        "comm",
        "argv",
        "environ",
    ] {
        assert!(!encoded.contains(forbidden), "{encoded}");
    }
    // The checker must detect an otherwise-valid adjacent-field leak.
    for forbidden in ["argv", "environ", "comm", "tgid", "task_cookie", "exec_id"] {
        let mut leaked = context.clone();
        leaked["caller"][forbidden] = "MUST_DETECT_SENTINEL".into();
        assert!(!stream_inline_keys_are_allowed(&leaked));
    }
    for forbidden in [
        "sha256",
        "build_id",
        "admission_reasons",
        "admission_history",
        "paths",
    ] {
        let mut leaked = context.clone();
        leaked["module"][forbidden] = "MUST_DETECT_MODULE_NEIGHBOR".into();
        assert!(!stream_inline_keys_are_allowed(&leaked));
    }
}

// Catches borrowed-index implementations that serialize or clone a shared
// multi-MiB module record for each edge. Total allocation is a conservative
// upper bound on peak owned allocations within this real production commit.
#[test]
fn stream_compact_context_ignores_large_shared_metadata() {
    let (mut view, _) = stream_identity_fixture(4000);
    view.modules[0].admission_reasons = vec!["FORBIDDEN_SHARED_METADATA".repeat(350_000)];
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    let (_, _, allocated) = crate::test_alloc::count_allocs_during(|| {
        emit_commit(
            &mut writer,
            &mut state,
            &stream_identity_report(Vec::new()),
            &view,
            false,
            2,
        )
        .unwrap();
    });
    assert!(
        allocated < 256 * 1024 * 1024,
        "commit allocated {allocated} bytes"
    );
    let records = stream_sink_records(&mut reader);
    let edges = stream_edge_records(&records);
    assert_eq!(edges.len(), 4000);
    let mut additional_bytes = 0;
    for edge in edges {
        let context = &edge["identity_context"];
        assert_eq!(context["module"]["path"], "/scale/m0.so");
        let bytes = context.to_string().len();
        assert!(bytes <= 65536);
        additional_bytes += bytes;
        assert!(!context.to_string().contains("FORBIDDEN_SHARED_METADATA"));
    }
    eprintln!(
        "compact shared-module: context value bytes={additional_bytes}, allocation upper bound={allocated}"
    );
}

// Catches identity-only changes omitted by ordinary due detection and
// queued reversion, while proving that such changes obey the existing cap.
#[test]
fn stream_metadata_only_change_and_reversion_obey_cap() {
    let (mut view, _) = stream_identity_fixture(3);
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    state.edges = EdgeEmitter::with_cap(1);
    let report = stream_identity_report(Vec::new());
    for now in 2..=4 {
        emit_commit(&mut writer, &mut state, &report, &view, false, now).unwrap();
    }
    for caller in &mut view.callers {
        caller.exe.as_mut().unwrap().path = Some("/bin/renamed".into());
    }
    emit_commit(&mut writer, &mut state, &report, &view, false, 5).unwrap();
    view.callers[1].exe.as_mut().unwrap().path = Some("/bin/driver".into());
    emit_commit(&mut writer, &mut state, &report, &view, false, 6).unwrap();
    emit_commit(&mut writer, &mut state, &report, &view, false, 7).unwrap();
    let records = stream_sink_records(&mut reader);
    let edges = stream_edge_records(&records);
    assert_eq!(
        edges.len(),
        5,
        "three originals, two metadata changes; reverted queued edge is omitted"
    );
    assert_eq!(
        edges[3]["identity_context"]["caller"]["executable"]["path"],
        "/bin/renamed"
    );
    assert_eq!(edges[4]["caller"], "c2");
    let markers: Vec<_> = records
        .iter()
        .filter(|record| record["kind"] == "pass_committed")
        .collect();
    assert_eq!(markers[3]["event"]["edge_events"], 1);
    assert_eq!(markers[3]["event"]["edge_events_deferred"], 2);
    assert_eq!(markers[4]["event"]["edge_events"], 1);
    assert_eq!(markers[4]["event"]["edge_events_deferred"], 0);
    assert_eq!(markers[5]["event"]["edge_events"], 0);
}

fn stream_gap_fixture_row(subject: &str, reason: &str) -> crate::inventory_present::GapView {
    crate::inventory_present::GapView {
        caller: None,
        module: None,
        pid: None,
        subject: subject.into(),
        reason: reason.into(),
        budget: None,
        repeats: 1,
    }
}

fn stream_gap_boot_synth() -> crate::inventory_present::GapView {
    stream_gap_fixture_row(
        crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT,
        "joint_birth_unoffered",
    )
}

fn stream_gap_records(records: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    records
        .iter()
        .filter(|record| record["kind"] == "gap_recorded")
        .map(|record| &record["event"])
        .collect()
}

// Catches a presentation-synthesized gap row corrupting the streamed
// gap index space: the bootstrap `joint_birth_unoffered` row is
// synthesized per pass while no Joint-birth refusal is recorded, then
// vanishes once the real refusal lands. The positional gap emitter
// then swallows the real cause row (fedora kc13 never streamed its
// Capacity row) and misaddresses every later index.
#[test]
fn stream_synthetic_bootstrap_gap_never_shifts_gap_indexes() {
    let (mut view, _) = stream_identity_fixture(1);
    let report = stream_identity_report(Vec::new());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 2).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 3).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
        stream_gap_fixture_row(
            crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT,
            "joint_birth_registration_Capacity",
        ),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 4).unwrap();
    let records = stream_sink_records(&mut reader);
    let gaps = stream_gap_records(&records);
    assert!(
        gaps.iter()
            .all(|gap| gap["reason"] != "joint_birth_unoffered"),
        "the synthetic row must never stream mid-run: {gaps:?}"
    );
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        ["first", "second", "joint_birth_registration_Capacity",],
        "the real cause row must stream at its retained index"
    );
    for (position, gap) in gaps.iter().enumerate() {
        assert_eq!(
            gap["index"].as_u64().unwrap(),
            position as u64,
            "stream indexes must match the final gaps[] order"
        );
    }
    let fresh: Vec<u64> = records
        .iter()
        .filter(|record| record["kind"] == "pass_committed")
        .map(|record| record["event"]["new_gaps"].as_u64().unwrap())
        .collect();
    assert_eq!(fresh, [1, 1, 1]);
}

// The still-silent shape: when no Joint-birth refusal ever lands, the
// final flush carries the synthesized row once, at the retained tail
// index, so the replayed stream still equals the snapshot.
#[test]
fn stream_synthetic_bootstrap_gap_flushes_at_end_when_still_silent() {
    let (mut view, _) = stream_identity_fixture(1);
    let report = stream_identity_report(Vec::new());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 2).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 3).unwrap();
    state.gaps.emit(&mut writer, &view.gaps, true, 4).unwrap();
    let records = stream_sink_records(&mut reader);
    let gaps = stream_gap_records(&records);
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["first", "second", "joint_birth_unoffered"]);
    for (position, gap) in gaps.iter().enumerate() {
        assert_eq!(
            gap["index"].as_u64().unwrap(),
            position as u64,
            "stream indexes must match the final gaps[] order"
        );
    }
}
