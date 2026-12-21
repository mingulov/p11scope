
/// Healthy twin: a good frame and a good `-o` write publish with no
/// rescue bytes on stdout. The frame result comes from the real
/// `write_stdout`/`flush_stdout`, like every twin below.
#[test]
fn terminal_publish_succeeds_when_frame_and_report_are_healthy() {
    use std::cell::Cell;
    let mut frame_sink = Vec::new();
    let mut frame_open = true;
    let frame_error = write_stdout(&mut frame_sink, &mut frame_open, b"frame\n")
        .and_then(|()| flush_stdout(&mut frame_sink, &mut frame_open))
        .err();
    assert!(frame_error.is_none());
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let attempted = Cell::new(false);
    let mut sink = Vec::new();
    let mut sink_open = true;
    publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || {
            attempted.set(true);
            Ok(())
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect("healthy sinks publish");
    assert!(attempted.get(), "the -o write ran");
    assert!(sink.is_empty(), "no rescue bytes on the healthy path");
}

/// A hard stdout failure on the live frame still attempts the `-o`
/// write; the frame failure surfaces after the report publishes.
#[test]
fn terminal_publish_still_attempts_the_report_after_a_hard_frame_error() {
    use std::cell::Cell;
    let mut broken = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    };
    let mut frame_open = true;
    let frame_error = write_stdout(&mut broken, &mut frame_open, b"frame\n").err();
    assert!(frame_error.is_some(), "the injected frame write must fail");
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let attempted = Cell::new(false);
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || {
            attempted.set(true);
            Ok(())
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("the frame failure still surfaces");
    assert!(attempted.get(), "the -o write runs despite the frame error");
    let text = format!("{error:#}");
    assert!(text.contains("writing stdout"), "{text}");
}

/// A failed `-o` write rescues the rendered document to stdout as one
/// compact JSON document on its own line, marked inside with the
/// failed path, and still exits nonzero naming the `-o` error.
#[test]
fn terminal_publish_rescues_the_rendered_report_to_stdout_when_output_fails() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("/tmp/observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    let mut expected = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    expected["delivery"] = serde_json::json!({
        "rescued_after_output_failure": "/tmp/observed.json",
        "output_error": "simulated disk-full on -o write",
    });
    let mut framed = vec![b'\n'];
    serde_json::to_writer(&mut framed, &expected).unwrap();
    framed.push(b'\n');
    assert_eq!(
        sink, framed,
        "the rendered document is rescued as one marked compact line"
    );
    // Machine-separable on stdout alone: exactly one JSON line.
    assert_eq!(sink.first(), Some(&b'\n'));
    assert_eq!(sink.last(), Some(&b'\n'));
    let inner = &sink[1..sink.len() - 1];
    assert!(
        !inner.contains(&b'\n'),
        "the rescued document is one line even without stderr"
    );
    let parsed: serde_json::Value = serde_json::from_slice(inner).unwrap();
    assert_eq!(parsed, expected);
    assert_eq!(parsed["n"], 1, "the rendered payload survives the rescue");
    assert_eq!(
        parsed["delivery"]["rescued_after_output_failure"],
        "/tmp/observed.json"
    );
    assert!(
        parsed["delivery"]["output_error"]
            .as_str()
            .unwrap()
            .contains("simulated disk-full"),
        "the rescue names its -o cause inside the document: {parsed}"
    );
}

/// A commit the output layer already saved to the recovery dir
/// suppresses the stdout rescue: the `-o` error still surfaces
/// (nonzero exit), but stdout stays empty — the bytes are safe in
/// the fallback, so a rescue would deliver twice. Arranged with a
/// read-only destination (EACCES at rename) and a writable
/// recovery override, through the production helper and publisher.
#[test]
fn terminal_publish_suppresses_the_rescue_when_the_recovery_dir_already_saved() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    let permissions = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let out_path = dir.path().join("observed.json");
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    write_json_report(out_file.file(), &json).expect("the report renders into the temp");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(&out_path),
        || commit_streamed_report(out_file),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let text = format!("{error:#}");
    assert!(text.contains("capture saved to"), "{text}");
    assert!(
        error
            .downcast_ref::<crate::output::CommitFailure>()
            .is_some_and(|failure| failure.saved_to_recovery().is_some()),
        "the surfaced error stays typed as a recovery-dir save: {text}"
    );
    assert!(
        sink.is_empty(),
        "no stdout rescue when the recovery dir already saved"
    );
    assert!(!out_path.exists(), "the requested -o does not exist");
    let saved = std::fs::read_dir(&recovered_base).unwrap().count();
    assert_eq!(saved, 1, "one fallback file holds the capture");
}

/// A double failure (`capture lost`: a read-only destination plus
/// a refused recovery dir) still rescues to stdout as the last
/// resort: the surfaced error stays plain and names both
/// failures, and stdout carries the marked document.
#[test]
fn terminal_publish_still_rescues_when_the_recovery_dir_also_failed() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    let permissions = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let out_path = dir.path().join("observed.json");
    let plant = tempfile::tempdir().unwrap();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    write_json_report(out_file.file(), &json).expect("the report renders into the temp");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let _override = crate::output::hold_recovered_override(&link);
    let mut sink = Vec::new();
    let mut sink_open = true;
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(&out_path),
        || commit_streamed_report(out_file),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let text = format!("{error:#}");
    assert!(text.contains("capture lost"), "{text}");
    assert!(
        error
            .downcast_ref::<crate::output::CommitFailure>()
            .is_none(),
        "a lost capture stays a plain error so the rescue fires: {text}"
    );
    assert!(
        !sink.is_empty(),
        "the last-resort rescue still delivers to stdout"
    );
    assert!(!out_path.exists(), "the requested -o does not exist");
    // Machine-separable on stdout alone: exactly one marked JSON line.
    assert_eq!(sink.first(), Some(&b'\n'));
    assert_eq!(sink.last(), Some(&b'\n'));
    let inner = &sink[1..sink.len() - 1];
    assert!(!inner.contains(&b'\n'), "the rescued document is one line");
    let parsed: serde_json::Value = serde_json::from_slice(inner).unwrap();
    assert_eq!(parsed["n"], 1, "the rendered payload survives the rescue");
    assert!(
        parsed["delivery"]["output_error"]
            .as_str()
            .unwrap()
            .contains("capture lost"),
        "the rescue names its -o cause inside the document: {parsed}"
    );
}

/// Healthy twin for the recovery-aware commit: a writable
/// destination publishes through the helper with no error.
#[test]
fn commit_streamed_report_publishes_a_healthy_report() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let dir = tempfile::tempdir().unwrap();
    let permissions = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    let out_path = dir.path().join("observed.json");
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    write_json_report(out_file.file(), &json).expect("the report renders into the temp");
    commit_streamed_report(out_file).expect("a healthy report publishes");
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(parsed["schema"], "p11scope/observed-profile/v3");
}

/// A rescue shed by backpressure is drained and named: the terminal
/// tick budget is spent (the frame already used it), the socket buffer
/// is full, so the rescue flush drops with counters. The drop
/// accounting must still run on the `Err` path and the returned error
/// must name the shed — the JSON is already sealed, so stderr/error
/// text is the only honest record.
#[test]
fn terminal_publish_names_a_rescue_shed_under_backpressure() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    let (writer, reader) = UnixStream::pair().unwrap();
    // Fill the socket buffer so no reader drains: the bounded flush
    // must time out instead of blocking.
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    let mut sink = crate::sink::SinkWriter::new(writer).unwrap();
    // Spent terminal budget: the frame already used the tick's 250 ms.
    sink.begin_tick(std::time::Duration::ZERO);
    let mut sink_open = true;
    let mut scheduling = SchedulingAccumulator::default();
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let error = publish_streamed_report_with_drop_accounting(
        &mut sink,
        &mut sink_open,
        &mut scheduling,
        Some(Path::new("/tmp/observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("the -o failure still exits nonzero");
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(
        text.contains("shed") && text.contains("stdout fallback"),
        "a backpressure shed rescue names its loss: {text}"
    );
    assert!(
        scheduling.sink_dropped_bytes > 0 && scheduling.sink_timeouts > 0,
        "the rescue shed is drained into the accumulator: {} bytes in {} timeouts",
        scheduling.sink_dropped_bytes,
        scheduling.sink_timeouts
    );
    assert_eq!(
        sink.take_drops(),
        crate::sink::SinkDrops::default(),
        "the post-publish drain ran even on the rescue path"
    );
    drop(reader);
}

/// Both sinks failing surfaces both errors; stdout just hard-failed
/// on the frame, so no rescue is retried to the same fd.
#[test]
fn terminal_publish_combines_frame_and_report_failures_without_a_doomed_retry() {
    use std::cell::Cell;
    let mut sink = FailAfterLines {
        allowed_lines: 0,
        bytes: Vec::new(),
        attempts: Vec::new(),
    };
    let mut sink_open = true;
    let frame_error = write_stdout(&mut sink, &mut sink_open, b"frame\n").err();
    assert!(frame_error.is_some(), "the injected frame write must fail");
    assert_eq!(sink.attempts.len(), 1);
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let attempted = Cell::new(false);
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || {
            attempted.set(true);
            Err(anyhow!("simulated disk-full on -o write"))
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("both failures surface");
    assert!(attempted.get(), "the -o write runs despite the frame error");
    assert_eq!(
        sink.attempts.len(),
        1,
        "no rescue retry to the just-failed stdout"
    );
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(text.contains("writing stdout"), "{text}");
}

/// A failed `-o` write after stdout already closed (EPIPE) cannot
/// rescue anywhere; the error says stdout is closed.
#[test]
fn terminal_publish_reports_a_closed_stdout_when_output_fails_after_epipe() {
    let mut broken = FailingWriter {
        kind: std::io::ErrorKind::BrokenPipe,
        fail_flush: false,
    };
    let mut sink_open = true;
    let frame_error = write_stdout(&mut broken, &mut sink_open, b"frame\n").err();
    assert!(frame_error.is_none(), "EPIPE is tolerated");
    assert!(!sink_open, "EPIPE closes the sink");
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let error = publish_streamed_report_with_fallback(
        &mut broken,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("the -o failure still surfaces");
    assert!(!sink_open);
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(text.contains("closed"), "{text}");
}

/// A hard failure on the stdout rescue itself combines with the `-o`
/// error instead of replacing it.
#[test]
fn terminal_publish_combines_a_failed_stdout_fallback_with_the_output_error() {
    let mut sink = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    };
    let mut sink_open = true;
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        Some(Path::new("observed.json")),
        || Err(anyhow!("simulated disk-full on -o write")),
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect_err("both failures surface");
    let text = format!("{error:#}");
    assert!(text.contains("simulated disk-full"), "{text}");
    assert!(text.contains("stdout fallback"), "{text}");
}

/// Without `-o` nothing is written anywhere else: a healthy frame
/// publishes, a failed frame surfaces, and no rescue runs.
#[test]
fn terminal_publish_without_output_reports_only_the_frame_result() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let mut sink = Vec::new();
    let mut sink_open = true;
    publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        None,
        || -> Result<()> {
            panic!("no -o means no -o write");
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        None,
    )
    .expect("a healthy frame without -o publishes");
    let mut broken = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    };
    let mut frame_open = true;
    let frame_error = write_stdout(&mut broken, &mut frame_open, b"frame\n").err();
    let error = publish_streamed_report_with_fallback(
        &mut sink,
        &mut sink_open,
        None,
        || -> Result<()> {
            panic!("no -o means no -o write");
        },
        |bytes, failed_path, out_error| {
            serde_json::to_writer(
                bytes,
                &with_rescue_delivery_mark(&json, failed_path, out_error),
            )
        },
        frame_error,
    )
    .expect_err("a frame failure without -o still surfaces");
    assert!(format!("{error:#}").contains("writing stdout"));
    assert!(sink.is_empty(), "no rescue without an -o failure");
}

/// The unsafe policy is refused by `CapturePolicy::from_cli` on the parsed
/// arguments alone — before the manifest path is ever opened.
#[cfg(not(feature = "unsafe-unvalidated-metadata"))]
#[test]
fn policy_output_unsafe_flag_is_refused_before_manifest_loading() {
    let a = cli::parse_capture(
        Kind::Profile,
        [
            "--unsafe-unvalidated-metadata",
            "--manifest",
            "/definitely/not/a/manifest.json",
            "--pid",
            "1",
        ]
        .into_iter()
        .map(str::to_string),
    )
    .unwrap();
    let error = CapturePolicy::from_cli(
        "profile",
        a.unsafe_requested,
        cfg!(feature = "unsafe-unvalidated-metadata"),
    )
    .unwrap_err();
    let rendered = format!("{error:#}");
    assert!(rendered.contains("Cargo feature"), "{rendered}");
    assert!(!rendered.contains("reading manifest"), "{rendered}");
}

/// A planted flavor mismatch refuses capture policy before anything
/// else runs. Fails while policy derives the flavor from the feature.
#[test]
fn capture_policy_refuses_flavor_mismatch() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let error = capture_policy(Kind::Profile, false, false, None, false, None).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
}

/// Capture policy follows the probed unsafe presence, not the feature:
/// a planted presence disagreement refuses as a mismatch in both
/// directions, naming the unsafe decoders. Fails while policy passes
/// the feature through.
#[test]
fn capture_policy_uses_probed_unsafe_presence() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let error = capture_policy(Kind::Profile, false, true, None, false, None).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("unsafe-unvalidated-metadata"), "{message}");
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        assert!(message.contains("lack"), "{message}");
    } else {
        assert!(message.contains("contain"), "{message}");
    }
}

/// Output evidence carries the session's object-capture status: the
/// evidence builder takes it as a parameter instead of re-reading the
/// global cache. (The production call sites are pinned from the render
/// side.) Fails while the builder re-reads the cache.
#[test]
fn evidence_for_carries_the_session_object_capture() {
    fn contract(built: &str) -> std::result::Result<(), String> {
        if !built.contains("object_capture,") {
            return Err("evidence_for must take the session's object capture".to_string());
        }
        if built.contains("object_capture_evidence") {
            return Err("evidence_for must not re-read the global cache".to_string());
        }
        Ok(())
    }

    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn evidence_for");
    contract(body).unwrap();
    let mutant = body.replacen(
            "object_capture,",
            "object_capture: render::ObjectCaptureEvidence::for_build(crate::attach::embedded_flavor().map(|flavor| flavor.stubbed).unwrap_or(false)),",
            1,
        );
    assert_ne!(mutant, body, "the mutant reverts the builder");
    assert!(contract(&mutant).is_err());
}

/// The uretprobe preflight refuses a flavor mismatch with the plain
/// gate message: no capture lane can work, so the override is not
/// offered. Fails while the mismatch classifies as an unknown kernel.
#[test]
fn uretprobe_preflight_reports_a_flavor_mismatch_without_an_override_hint() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    for overridden in [false, true] {
        let error = preflight_uretprobe_hazard(None, overridden)
            .expect_err("a flavor mismatch must refuse the preflight");
        let message = format!("{error:#}");
        assert!(message.contains("stale or mismatched"), "{message}");
        assert!(!message.contains("allow-uretprobe"), "{message}");
    }
}

#[test]
fn an_override_exit_warning_does_not_invent_target_or_kernel_facts() {
    let capture =
        crate::test_support::split_sources::item_body("src/run.rs", "fn capture_with_host");
    let warning = capture
        .split_once("    if accepted_uretprobe_risk && engine.expected_target_exit() {")
        .unwrap()
        .1
        .split_once("\n    }")
        .unwrap()
        .0;
    assert!(warning.contains("risk was explicitly accepted"));
    assert!(warning.contains("does not establish whether"));
    assert!(!warning.contains("syscall-confined"));
    assert!(!warning.contains("kernel measured to kill"));
    assert!(!warning.contains("death's fingerprint"));
}

#[test]
fn broken_stdout_closes_only_that_sink_and_file_continues() {
    let mut stdout = FailingWriter {
        kind: std::io::ErrorKind::BrokenPipe,
        fail_flush: false,
    };
    let mut stdout_open = true;
    let mut file = Some(Vec::new());
    emit_trace_line("final", &mut stdout, &mut stdout_open, &mut file).unwrap();
    assert!(!stdout_open);
    assert_eq!(file.unwrap(), b"final\n");
}

#[test]
fn trace_file_write_and_flush_errors_propagate() {
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut file = Some(FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: false,
    });
    assert!(emit_trace_line("x", &mut stdout, &mut stdout_open, &mut file).is_err());

    let mut flush = FailingWriter {
        kind: std::io::ErrorKind::Other,
        fail_flush: true,
    };
    let mut open = true;
    assert!(flush_stdout(&mut flush, &mut open).is_err());
}

#[test]
fn discovery_stage_quantum_bounds_ticks_by_shared_allowance() {
    use crate::discovery::engine::{DISCOVERY_HELD_CAP, LIVE_DISCOVERY_DRAIN_QUANTUM};
    assert_eq!(discovery_stage_quantum(0, 0), LIVE_DISCOVERY_DRAIN_QUANTUM);
    assert_eq!(
        discovery_stage_quantum(100, 100),
        LIVE_DISCOVERY_DRAIN_QUANTUM
    );
    assert_eq!(
        discovery_stage_quantum(DISCOVERY_HELD_CAP - 96, 0),
        96,
        "the last room stages a partial quantum"
    );
    assert_eq!(
        discovery_stage_quantum(0, DISCOVERY_HELD_CAP - 96),
        96,
        "Engine-held records count against the same allowance"
    );
    assert_eq!(discovery_stage_quantum(DISCOVERY_HELD_CAP, 0), 0);
    assert_eq!(discovery_stage_quantum(0, DISCOVERY_HELD_CAP), 0);
    assert_eq!(
        discovery_stage_quantum(DISCOVERY_HELD_CAP, DISCOVERY_HELD_CAP),
        0,
        "saturation never underflows"
    );
    assert_eq!(
        discovery_stage_quantum(DISCOVERY_HELD_CAP + 1, 0),
        0,
        "over full still stages nothing"
    );
}

/// RED twin: one tick's staging drains the ring in pinned quanta
/// until it runs dry or the shared allowance fills, so a burst
/// drains in one tick instead of one quantum per tick.
#[test]
fn discovery_rounds_drain_bursts_in_pinned_quanta() {
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::engine::{DISCOVERY_HELD_CAP, LIVE_DISCOVERY_DRAIN_QUANTUM};
    fn records(count: u32) -> Vec<p11scope_ebpf_common::DiscoveryRecord> {
        (0..count)
            .map(|offset| {
                let mut record: p11scope_ebpf_common::DiscoveryRecord =
                    unsafe { std::mem::zeroed() };
                record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
                record.pid_tgid = u64::from(5_000_000 + offset) << 32;
                record
            })
            .collect()
    }
    // 600 scripted records: three rounds (256, 256, 88), not one.
    let mut session = ScriptedSession::with_records(records(600), 0);
    let total = drain_discovery_rounds(&mut session, 0).unwrap();
    assert_eq!(total, 600);
    assert_eq!(session.staged_discovery_len(), 600);
    assert_eq!(
        session.stage_calls,
        600usize.div_ceil(LIVE_DISCOVERY_DRAIN_QUANTUM)
    );
    // The shared allowance still bounds the drain: 5000 scripted
    // records stop at the cap in full rounds only.
    let mut session = ScriptedSession::with_records(records(5000), 0);
    let total = drain_discovery_rounds(&mut session, 0).unwrap();
    assert_eq!(total, DISCOVERY_HELD_CAP);
    assert_eq!(session.staged_discovery_len(), DISCOVERY_HELD_CAP);
    assert_eq!(
        session.stage_calls,
        DISCOVERY_HELD_CAP / LIVE_DISCOVERY_DRAIN_QUANTUM
    );
    // An empty ring stages nothing in one empty round.
    let mut session = ScriptedSession::with_records(records(0), 0);
    let total = drain_discovery_rounds(&mut session, 0).unwrap();
    assert_eq!(total, 0);
    assert_eq!(session.stage_calls, 1);
    // A saturated allowance stages nothing without touching the ring.
    let mut session = ScriptedSession::with_records(records(10), 0);
    let total = drain_discovery_rounds(&mut session, DISCOVERY_HELD_CAP).unwrap();
    assert_eq!(total, 0);
    assert_eq!(session.stage_calls, 0);
}

#[test]
fn stage_quiesced_discovery_items_stops_at_cap_with_overflow() {
    fn record(pid: u32) -> p11scope_ebpf_common::DiscoveryRecord {
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.pid_tgid = (u64::from(pid)) << 32;
        record
    }
    use crate::events::DiscoveryItem;
    // Under the cap everything stages in order, malformed items count
    // without consuming room, and an empty read ends the poll.
    let script = vec![
        Some(DiscoveryItem::Record(record(1))),
        Some(DiscoveryItem::Malformed),
        Some(DiscoveryItem::Record(record(2))),
        None,
        Some(DiscoveryItem::Record(record(3))),
    ];
    let mut script = script.into_iter();
    let mut staged = Vec::new();
    let mut malformed = 0u64;
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| panic!("the probe runs only at the cap"),
        &mut staged,
        &mut malformed,
        4096,
        &mut overflow,
    );
    assert_eq!(
        staged
            .iter()
            .map(|record| record.pid_tgid)
            .collect::<Vec<_>>(),
        vec![1u64 << 32, 2u64 << 32]
    );
    assert_eq!(malformed, 1);
    assert!(!overflow);
    // At the cap the poll stops before dequeuing anything further: the
    // next record stays unread and the overflow flag trips exactly once.
    let script = vec![
        Some(DiscoveryItem::Record(record(10))),
        Some(DiscoveryItem::Record(record(11))),
    ];
    let mut script = script.into_iter();
    let mut staged = vec![record(9)];
    let mut malformed = 0u64;
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged,
        &mut malformed,
        1,
        &mut overflow,
    );
    assert_eq!(staged.len(), 1, "nothing past the cap is staged");
    assert_eq!(malformed, 0);
    assert!(overflow);
    assert_eq!(script.len(), 2, "the next record stays unread in the ring");
    // A zero cap overflows immediately without consuming anything.
    let script = vec![Some(DiscoveryItem::Record(record(20)))];
    let mut script = script.into_iter();
    let mut staged = Vec::new();
    let mut malformed = 0u64;
    let mut overflow = false;
    stage_quiesced_discovery_items(
        &mut script,
        |script| script.next().unwrap(),
        |_| false,
        &mut staged,
        &mut malformed,
        0,
        &mut overflow,
    );
    assert!(staged.is_empty() && malformed == 0 && overflow);
    assert_eq!(script.len(), 1);
}
