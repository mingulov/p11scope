
/// A real pipe for `--event-log -` wiring tests: the event
/// writer acquires its own private description of the write end,
/// so the test's ends only close, fill and observe.
fn event_stdout_test_pipe() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd as _;
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `pipe` returned two fresh owned descriptors.
    let read = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    // SAFETY: same call, the write end.
    let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    (read, write)
}

#[test]
fn event_stdout_runtime_refuses_json_and_dashboard() {
    // The parser refuses these combinations; the runner repeats
    // the refusal for programmatic callers, before any sink
    // opens (no `-` file may appear).
    for (json, dashboard) in [(true, false), (false, true)] {
        let mut stdout = Vec::new();
        let error = super::run_with_writer(
            super::InspectScope::System,
            &[],
            &super::HookRegistry::builtin(),
            json,
            Some(1),
            None,
            None,
            None,
            dashboard,
            Some(std::path::Path::new("-")),
            None,
            None,
            None,
            super::CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &|| false,
            &|| false,
            false,
            &mut super::WriterStdout(&mut stdout),
        )
        .expect_err("a stdout rival beside --event-log - must fail");
        let message = format!("{error:#}");
        assert!(
            message.contains("--event-log -"),
            "the refusal names the owner: {message}"
        );
        assert!(
            !std::path::Path::new("-").exists(),
            "the refused run must not create a file named `-`"
        );
    }
}

#[test]
fn event_stdout_runtime_refuses_rotation() {
    // The parser refuses these combinations; the runner repeats
    // the refusal for programmatic callers, before any sink
    // opens (no `-` file may appear).
    for (rotate, files) in [
        (Some(1024u64), None),
        (None, Some(2usize)),
        (Some(1024), Some(2)),
    ] {
        let mut stdout = Vec::new();
        let error = super::run_with_writer(
            super::InspectScope::System,
            &[],
            &super::HookRegistry::builtin(),
            false,
            Some(1),
            None,
            None,
            None,
            false,
            Some(std::path::Path::new("-")),
            rotate,
            files,
            None,
            super::CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &|| false,
            &|| false,
            false,
            &mut super::WriterStdout(&mut stdout),
        )
        .expect_err("rotation beside --event-log - must fail");
        let message = format!("{error:#}");
        assert!(
            message.contains("--event-rotate-bytes/--event-max-files")
                && message.contains("stdout is not rotated"),
            "the refusal names the rotation conflict: {message}"
        );
        assert!(
            !std::path::Path::new("-").exists(),
            "the refused run must not create a file named `-`"
        );
    }
}

#[test]
fn event_interval_without_stream_is_refused_at_runtime() {
    // The parser refuses a cadence without a stream; the runner
    // repeats the refusal for programmatic callers, before any
    // sink opens.
    let mut stdout = Vec::new();
    let error = super::run_with_writer(
        super::InspectScope::System,
        &[],
        &super::HookRegistry::builtin(),
        false,
        Some(1),
        None,
        None,
        None,
        false,
        None,
        None,
        None,
        Some(std::time::Duration::from_secs(10)),
        super::CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut super::WriterStdout(&mut stdout),
    )
    .expect_err("a cadence without --event-log must fail");
    let message = format!("{error:#}");
    assert!(
        message.contains("--event-interval requires --event-log"),
        "the refusal names the missing stream: {message}"
    );
}

#[test]
fn event_stdout_loss_surfaces_without_retiring() {
    use std::os::fd::AsRawFd as _;
    let (read, write) = event_stdout_test_pipe();
    let mut stream = super::EventLogState::new(Some(
        super::EventWriter::create_stdout_on_fd(
            write.as_raw_fd(),
            std::time::Duration::from_millis(10),
        )
        .unwrap(),
    ));
    drop(read);
    // A shed batch reports immediately, like a file transport
    // error — but the writer stays live for the next batch.
    let first = stream.attempt("pass publication", |writer| {
        writer.append("pass_committed", serde_json::json!({"pass": 0}), 100)
    });
    assert!(
        first.is_some_and(|line| line.contains("shed")),
        "a shed batch reports its loss"
    );
    assert!(
        stream.writer.is_some(),
        "a shed batch never retires the stdout sink"
    );
    let second = stream.attempt("pass publication", |writer| {
        writer.append("pass_committed", serde_json::json!({"pass": 1}), 200)
    });
    assert!(second.is_some(), "later batches keep reporting");
    assert!(stream.writer.is_some(), "the sink stays live");
}

#[test]
fn event_stdout_ended_gets_a_fresh_batch() {
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsRawFd as _;
    let (mut read, write) = event_stdout_test_pipe();
    let mut writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(200),
    )
    .unwrap();
    writer.begin_batch();
    writer
        .append("pass_committed", serde_json::json!({"pass": 0}), 100)
        .unwrap();
    // Fill the pipe with no reader draining, then expire the batch:
    // a further append sheds immediately (pipe full, no budget left).
    // Filler lines are valid JSONL the reader filters out.
    let mut filler = write.try_clone().unwrap();
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the fd is an open pipe end owned by the test.
        let flags = unsafe { libc::fcntl(filler.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(filler.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
    }
    let chunk = b"{\"filler\":true}\n";
    while filler.write_all(chunk).is_ok() {}
    std::thread::sleep(std::time::Duration::from_millis(250));
    writer
        .append("pass_committed", serde_json::json!({"pass": 1}), 200)
        .unwrap();
    let (shed_lines, _) = writer.stdout_lost();
    assert_eq!(shed_lines, 1, "the expired batch sheds");
    // A draining reader frees room: `ended` gets its own fresh
    // batch, so it waits for room instead of shedding on the
    // expired deadline.
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        read.read_to_end(&mut bytes).unwrap();
        bytes
    });
    drop(filler);
    writer
        .finish(serde_json::json!({"ended_ns": 300}), 300)
        .unwrap();
    let (shed_after, _) = writer.stdout_lost();
    assert_eq!(
        shed_after, 1,
        "ended rides a fresh batch, not the expired one"
    );
    drop(writer);
    drop(write);
    let bytes = reader.join().unwrap();
    let lines: Vec<serde_json::Value> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter(|line| !line.starts_with(b"{\"filler\""))
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert!(
        lines.iter().any(|line| line["kind"] == "ended"),
        "ended reached the draining reader"
    );
}

#[test]
fn event_stdout_moves_the_text_summary_to_stderr() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let (mut read, write) = event_stdout_test_pipe();
    let mut writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(50),
    )
    .unwrap();
    writer.begin_batch();
    let mut stream = super::EventLogState::new(Some(writer));
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = super::finish_output(
        None,
        &mut stream,
        &mut super::StreamState::new(),
        &view,
        false,
        false,
        &mut super::WriterStdoutWithStderr(&mut stdout, &mut stderr),
        None,
        None,
    );
    assert!(
        stdout.is_empty(),
        "stdout carries events only, never the human summary"
    );
    assert_eq!(
        stderr,
        super::render_snapshot(&view).as_bytes(),
        "the moved summary is the verbatim text document"
    );
    assert_eq!(outcome.exit_code(), 0);
    // The stream itself completed: `ended` reached the pipe with
    // zero loss.
    drop(stream);
    drop(write);
    let mut bytes = Vec::new();
    read.read_to_end(&mut bytes).unwrap();
    let lines: Vec<&str> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    assert!(!lines.is_empty());
    let ended: serde_json::Value = serde_json::from_str(lines[lines.len() - 1]).unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["stdout_lost"]["lines"], 0);
}

/// The report's `event_output` twins over one view: a drained
/// reader reads `complete` with zero loss, and an early-closed
/// reader reads `truncated` (`broken_pipe`) losing exactly the
/// lines and bytes the drained twin received.
#[test]
fn event_output_reports_the_exact_stdout_loss() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let run = |close_reader: bool| {
        let (mut read, write) = event_stdout_test_pipe();
        let mut writer = super::EventWriter::create_stdout_on_fd(
            write.as_raw_fd(),
            std::time::Duration::from_millis(50),
        )
        .unwrap();
        writer.begin_batch();
        let reader = if close_reader {
            drop(read);
            None
        } else {
            Some(std::thread::spawn(move || {
                let mut bytes = Vec::new();
                read.read_to_end(&mut bytes).unwrap();
                bytes
            }))
        };
        let mut stream = super::EventLogState::new(Some(writer));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let outcome = super::finish_output(
            None,
            &mut stream,
            &mut super::StreamState::new(),
            &view,
            true,
            false,
            &mut super::WriterStdoutWithStderr(&mut stdout, &mut stderr),
            None,
            None,
        );
        drop(stream);
        drop(write);
        let received = reader.map(|reader| reader.join().unwrap());
        let document: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        (outcome.exit_code(), document, received)
    };
    let (rc, complete, received) = run(false);
    let received = received.unwrap();
    let lines = received.iter().filter(|byte| **byte == b'\n').count() as u64;
    assert_eq!(rc, 0);
    assert!(lines > 0, "the drained twin received the completion tail");
    assert_eq!(
        complete["event_output"],
        serde_json::json!({
            "status": "complete", "lines_lost": 0, "bytes_lost": 0, "reason": "none",
        })
    );
    let (rc, truncated, _) = run(true);
    assert_eq!(rc, 1, "measured loss fails the command");
    assert_eq!(
        truncated["event_output"],
        serde_json::json!({
            "status": "truncated",
            "lines_lost": lines,
            "bytes_lost": received.len() as u64,
            "reason": "broken_pipe",
        })
    );
    // Additive only: every other field is the drained twin's.
    let strip = |mut document: serde_json::Value| {
        document.as_object_mut().unwrap().remove("event_output");
        document
    };
    assert_eq!(strip(complete), strip(truncated));
}

/// Only the terminal `ended` line sheds: the snapshot is taken after
/// it, so it counts that one line (which no reader sees and whose own
/// `stdout_lost` cannot include itself).
#[test]
fn event_output_counts_a_shed_ended_line_alone() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let (mut read, write) = event_stdout_test_pipe();
    let writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(50),
    )
    .unwrap();
    let mut stream = super::EventLogState::new(Some(writer));
    assert_eq!(
        stream.attempt("startup", |writer| writer.append(
            "started",
            serde_json::json!({}),
            1
        )),
        None
    );
    let mut delivered = vec![0_u8; 4096];
    let n = read.read(&mut delivered).unwrap();
    assert!(
        n > 0 && delivered[n - 1] == b'\n',
        "the started line was delivered whole"
    );
    drop(read);
    stream.attempt("completion", |writer| {
        writer.finish(serde_json::json!({"passes": 0}), 2)
    });
    let output = stream.event_output().unwrap();
    assert_eq!(output["status"], "truncated");
    assert_eq!(output["lines_lost"], 1, "only `ended` shed: {output}");
    assert_eq!(output["reason"], "broken_pipe");
    let bytes = output["bytes_lost"].as_u64().unwrap();
    assert!(bytes > 1 && bytes < 4096, "{output}");
    drop(stream);
    drop(write);
}

/// No event log, no `event_output`: the field never appears in a
/// report that streamed nothing.
#[test]
fn event_output_is_absent_without_an_event_log() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let mut stream = super::EventLogState::new(None);
    let mut stdout = Vec::new();
    let outcome = super::finish_output(
        None,
        &mut stream,
        &mut super::StreamState::new(),
        &view,
        true,
        false,
        &mut super::WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert!(document.get("event_output").is_none(), "{document}");
    assert_eq!(document, super::render_json_from_presentation(&view));
}

#[test]
fn event_stdout_move_failure_is_reported_like_stdout() {
    use crate::inventory_output::StdoutFailure;
    use std::os::fd::AsRawFd as _;
    struct CancelledMove;
    impl FinalStdout for CancelledMove {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            Err(StdoutFailure {
                accepted: 3,
                total: bytes.len(),
                reason: StdoutFailureReason::Cancelled,
            })
        }
    }
    // The default `write_document_to` delegates to `write_document`,
    // so this double cancels the move exactly like a counted signal.
    let (_read, write) = event_stdout_test_pipe();
    let mut writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(50),
    )
    .unwrap();
    writer.begin_batch();
    let mut stream = super::EventLogState::new(Some(writer));
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let outcome = super::finish_output(
        None,
        &mut stream,
        &mut super::StreamState::new(),
        &view,
        false,
        false,
        &mut CancelledMove,
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 1);
    let total = super::render_snapshot(&view).len();
    assert!(
            outcome
                .failures()
                .iter()
                .any(|failure| failure
                    .contains("inventory stderr failed: cancelled by a later signal")),
            "the cancel names its reason: {:?}",
            outcome.failures()
        );
    assert!(
        outcome
            .failures()
            .iter()
            .any(|failure| failure.contains(&format!(
                "accepted 3 of {total} bytes; remaining {} not written",
                total - 3
            ))),
        "the cancel counts exact bytes: {:?}",
        outcome.failures()
    );
    let mut notices = Vec::new();
    outcome.notices(None, &mut |line| notices.push(line.to_string()));
    assert!(
        notices.iter().any(|line| line.contains(
            "inventory outputs: event log complete; \
                 stderr summary incomplete (may contain a prefix)"
        )),
        "the status line names the failed move: {notices:?}"
    );
}

/// One fake-clock pass through the real commit path, for totals
/// cadence tests: no threads, no sleeps, just `now_ns`. The
/// presentation carries `pass + 1` completed passes, as
/// production's `coordinator.passes()` does after pass `pass`.
fn totals_test_pass(
    writer: &mut EventWriter,
    state: &mut StreamState,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pass: u64,
    now_ns: u64,
) {
    let presentation = Presentation::capture(coordinator, "system", 1, now_ns, pass + 1);
    let report = PassReport {
        pass,
        scanned: 1,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 1,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    emit_pass_events(writer, state, &report, &presentation, now_ns).unwrap();
}

#[test]
fn event_totals_follow_a_fake_clock_cadence() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    state.totals = Some(TotalsCadence::new(
        std::time::Duration::from_secs(10),
        1_000,
    ));
    // Passes every fake second: totals land after the 10s and 20s
    // passes only, each behind its pass_committed marker.
    for pass in 1..=21u64 {
        totals_test_pass(
            &mut writer,
            &mut state,
            &coordinator,
            pass,
            1_000 + pass * 1_000_000_000,
        );
    }
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let totals: Vec<(usize, &serde_json::Value)> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line["kind"] == "totals")
        .collect();
    assert_eq!(totals.len(), 2, "totals at 10s and 20s only");
    for (_, line) in &totals {
        assert_eq!(line["schema"], "p11scope/inventory-events/v1");
    }
    assert_eq!(totals[0].1["event"]["pass"], 10);
    assert_eq!(totals[1].1["event"]["pass"], 20);
    assert_eq!(totals[0].1["event"]["passes"], 11);
    assert_eq!(totals[1].1["event"]["passes"], 21);
    for (index, line) in &totals {
        let marker = &lines[index - 1];
        assert_eq!(
            marker["kind"], "pass_committed",
            "a totals trails its pass marker"
        );
        assert_eq!(marker["event"]["pass"], line["event"]["pass"]);
    }
}

#[test]
fn event_totals_carry_the_current_report_counts() {
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("first".into(), "pass gap".into());
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let deferred = DeferredCounts {
        edge_events: 3,
        instance_events: 5,
        semantic_edge_events: 7,
        key_operation_events: 11,
    };
    let totals = crate::inventory_events::totals_payload(0, &presentation, &deferred, &writer);
    // Every section mirrors a count the report already carries.
    // `pass` trails the pass marker; `passes` counts completed passes.
    assert_eq!(totals["pass"], 0);
    assert_eq!(totals["passes"], presentation.passes);
    assert_eq!(totals["callers"], presentation.callers.len() as u64);
    assert_eq!(totals["modules"], presentation.modules.len() as u64);
    assert_eq!(totals["edges"], presentation.edges.len() as u64);
    assert_eq!(totals["instances"], presentation.instances.len() as u64);
    assert_eq!(
        totals["semantic_edges"],
        presentation.semantic_edges.len() as u64
    );
    assert_eq!(totals["gaps"], presentation.gaps.len() as u64);
    assert_eq!(totals["gaps_suppressed"], presentation.gaps_suppressed);
    assert_eq!(totals["refusals"], presentation.budgets.refusals());
    let logical = crate::inventory_present::entry_sum(&presentation).calls;
    assert_eq!(totals["entries"]["logical"], logical);
    assert_eq!(totals["entries"]["forwarding"], 0);
    assert_eq!(totals["entries"]["made_by_recorded"], false);
    let observations = &presentation.object_observations;
    assert_eq!(totals["key_operations"]["revision"], observations.revision);
    assert_eq!(
        totals["key_operations"]["status"],
        observations.status.label()
    );
    assert_eq!(
        totals["key_operations"]["objects"],
        observations.objects.len() as u64
    );
    assert_eq!(
        totals["key_operations"]["known_rows"],
        observations.key_operations.len() as u64
    );
    assert_eq!(
        totals["key_operations"]["unknown_rows"],
        observations.unknown_key_operations.len() as u64
    );
    assert_eq!(totals["deferred"]["edge_events"], 3);
    assert_eq!(totals["deferred"]["instance_events"], 5);
    assert_eq!(totals["deferred"]["semantic_edge_events"], 7);
    assert_eq!(totals["deferred"]["key_operation_events"], 11);
    assert_eq!(totals["stream"]["rotations"], 0);
    assert_eq!(totals["stream"]["evicted_events"], 0);
    assert_eq!(totals["stream"]["evicted_bytes"], 0);
    assert_eq!(totals["stdout_lost"]["lines"], 0);
    assert_eq!(totals["stdout_lost"]["bytes"], 0);
    assert_eq!(
        totals["pending_aggregates"],
        presentation.pending_aggregate_loss
    );
}

#[test]
fn event_payloads_carry_pending_aggregates_until_the_final_flush() {
    // The event markers read the same pending-aggregate loss as
    // the text coverage line: nonzero mid-run while settled
    // aggregates await disclosure, zero after the final flush
    // discloses them. Without this a mid-run `totals` reads
    // gaps:0 while text says partial.
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    assert_eq!(
        presentation.pending_aggregate_loss, 2,
        "both aggregates stage pending"
    );
    let report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let deferred = DeferredCounts::default();
    let marker = crate::inventory_events::pass_payload(
        &report,
        &presentation,
        &presentation.object_observations,
        0,
        0,
    );
    assert_eq!(marker["pending_aggregates"], 2);
    let totals = crate::inventory_events::totals_payload(0, &presentation, &deferred, &writer);
    assert_eq!(totals["pending_aggregates"], 2);
    assert!(
        coordinator.registry_mut().stage_settled_aggregates(),
        "the final flush stages the disclosure"
    );
    coordinator.commit_batch(false).unwrap();
    let settled = Presentation::capture(&coordinator, "system", 1, 2, 2);
    assert_eq!(
        settled.pending_aggregate_loss, 0,
        "settle drains every accumulator"
    );
    let marker = crate::inventory_events::pass_payload(
        &report,
        &settled,
        &settled.object_observations,
        0,
        0,
    );
    assert_eq!(marker["pending_aggregates"], 0);
    let totals = crate::inventory_events::totals_payload(0, &settled, &deferred, &writer);
    assert_eq!(totals["pending_aggregates"], 0);
}

#[test]
fn event_totals_emit_on_stdout_sinks_too() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let (mut read, write) = event_stdout_test_pipe();
    let mut writer =
        EventWriter::create_stdout_on_fd(write.as_raw_fd(), std::time::Duration::from_millis(50))
            .unwrap();
    let mut state = StreamState::new();
    state.totals = Some(TotalsCadence::new(
        std::time::Duration::from_secs(10),
        1_000,
    ));
    totals_test_pass(
        &mut writer,
        &mut state,
        &coordinator,
        10,
        1_000 + 10_000_000_000,
    );
    drop(writer);
    drop(write);
    let mut bytes = Vec::new();
    read.read_to_end(&mut bytes).unwrap();
    let lines: Vec<serde_json::Value> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    let totals: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|line| line["kind"] == "totals")
        .collect();
    assert_eq!(totals.len(), 1);
    assert_eq!(totals[0]["schema"], "p11scope/inventory-events/v1");
    assert_eq!(totals[0]["event"]["pass"], 10);
    assert_eq!(totals[0]["event"]["passes"], 11);
}

#[test]
fn event_totals_stay_off_without_an_interval() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    assert!(state.totals.is_none(), "totals are off by default");
    for pass in 1..=3u64 {
        totals_test_pass(
            &mut writer,
            &mut state,
            &coordinator,
            pass,
            1_000 + pass * 1_000_000_000,
        );
    }
    let body = std::fs::read_to_string(&path).unwrap();
    let kinds: Vec<String> = body
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(
        !kinds.iter().any(|kind| kind == "totals"),
        "no totals without --event-interval: {kinds:?}"
    );
}

#[test]
fn event_totals_never_emit_on_the_stop_commit() {
    // The stop commit's `ended` and the final report already
    // carry the final counts; a totals there would be noise.
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    state.totals = Some(TotalsCadence::new(
        std::time::Duration::from_secs(10),
        1_000,
    ));
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    emit_stop_events(
        &mut writer,
        &mut state,
        &[],
        1,
        &presentation,
        1_000 + 10_000_000_000,
    )
    .unwrap();
    let body = std::fs::read_to_string(&path).unwrap();
    let kinds: Vec<String> = body
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(
        !kinds.iter().any(|kind| kind == "totals"),
        "the due stop commit still emits no totals: {kinds:?}"
    );
}
