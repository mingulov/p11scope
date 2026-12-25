
/// Observer-side settlements return the terminal handoff note for
/// their own end, so the terminal path prints the true reason: an
/// exhausted event budget must never read as an expired `--duration`.
#[test]
fn observer_end_settlements_return_their_own_handoff_note() {
    for end in [CaptureEnd::Error, CaptureEnd::LimitReached] {
        let mut child = spawn("/bin/sleep", &["30"]);
        let pid = child.pid();
        child.release().unwrap();
        let signals = SignalState::new();
        let mut retained = Some(child);
        let mut pending = None;
        let mut exit_code = Some(999);
        let mut requested_kill = true;
        let mut still_running = false;
        let note = settle_owned_child(
            &mut retained,
            end,
            true,
            false,
            &signals,
            &mut pending,
            &mut exit_code,
            &mut requested_kill,
            &mut still_running,
        )
        .unwrap();
        assert_eq!(exit_code, None, "{end:?} must not report a status");
        assert!(still_running, "{end:?} must hand back the live child");
        assert_eq!(
            note,
            Some(format_observer_end_handoff_note(end, pid)),
            "{end:?} must return its own terminal note"
        );
        if end == CaptureEnd::LimitReached {
            assert!(
                !note
                    .as_deref()
                    .unwrap_or_default()
                    .contains("duration expired"),
                "{end:?} printed the duration note: {note:?}"
            );
        }
        drop(retained);
        drop(pending);
        assert_eq!(
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
            0,
            "{end:?} killed the observed program"
        );
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
            pid as libc::pid_t
        );
    }
}

/// A `--duration` expiry without `--kill-on-timeout` stages the
/// handoff and returns the duration note for the terminal path.
#[test]
fn duration_expiry_settlement_returns_the_duration_handoff_note() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = Some(999);
    let mut requested_kill = true;
    let mut still_running = false;
    let note = settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, None);
    assert!(still_running);
    assert_eq!(note, Some(format_handoff_note(pid)));
    let mut staged = pending.take().expect("a staged running handoff");
    staged.terminate_and_reap().unwrap();
}

/// The shared routine recovers when temp setup fails: a
/// `/dev/full` temp fails at `set_len`, before any content write,
/// so the complete render lands in the recovery dir byte-exact
/// and the error suppresses the stdout rescue. All four streamed
/// sites call this routine.
#[test]
fn streamed_routine_recovers_when_temp_setup_fails() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("observed.json");
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    out_file.set_temp_file_for_test(std::fs::File::open("/dev/full").unwrap());
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let error = match write_streamed_report_with_recovery(out_file, &json) {
        Err(error) => error,
        Ok(_) => panic!("the /dev/full temp must fail the write"),
    };
    let text = format!("{error:#}");
    assert!(text.contains("capture saved to"), "{text}");
    assert!(
        commit_saved_to_recovery(&error),
        "a saved capture suppresses the stdout rescue: {text}"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the capture");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        serde_json::to_vec_pretty(&json).unwrap(),
        "the saved render equals the written document byte-exact"
    );
}

/// The shared routine stays plain when temp setup fails and
/// recovery is refused: the double failure names both causes with
/// `capture lost` and the rescue gate stays open.
#[test]
fn streamed_routine_setup_failure_with_refused_recovery_stays_plain() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3", "n": 1});
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("observed.json");
    let plant = tempfile::tempdir().unwrap();
    let target = plant.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let link = plant.path().join("p11scope-recovered");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut out_file = AtomicFile::create(&out_path).unwrap();
    out_file.set_temp_file_for_test(std::fs::File::open("/dev/full").unwrap());
    let _override = crate::output::hold_recovered_override(&link);
    let error = match write_streamed_report_with_recovery(out_file, &json) {
        Err(error) => error,
        Ok(_) => panic!("the /dev/full temp must fail the write"),
    };
    let text = format!("{error:#}");
    assert!(text.contains("capture lost"), "{text}");
    assert!(
        !commit_saved_to_recovery(&error),
        "no suppression without a save: {text}"
    );
}

/// Healthy twin for the shared routine: a writable temp writes
/// through and keeps its sink for the commit, publishing the
/// exact document.
#[test]
fn streamed_routine_publishes_a_healthy_report() {
    let json = serde_json::json!({"schema": "p11scope/observed-profile/v3"});
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("observed.json");
    let out_file = AtomicFile::create(&out_path).unwrap();
    let out_file = write_streamed_report_with_recovery(out_file, &json)
        .expect("a healthy temp writes through the routine");
    commit_streamed_report(out_file).expect("a healthy report publishes");
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(parsed["schema"], "p11scope/observed-profile/v3");
}

/// The streamed fault-point table: for N in {0, 1, middle, len-1}
/// the routine lands exactly N bytes, fails, and recovers the
/// complete emitted render byte-exact with the typed note and
/// suppression. All four streamed sites share this routine.
#[test]
fn streamed_routine_recovers_exact_bytes_at_every_fault_point() {
    let doc = serde_json::json!({
        "schema": "p11scope/observed-profile/v3",
        "n": 1,
        "pad": "0123456789abcdef".repeat(8),
    });
    let rendered = serde_json::to_vec_pretty(&doc).unwrap();
    assert!(
        rendered.len() > 8,
        "the fixture must separate all four fault points"
    );
    let middle = rendered.len() / 2;
    for n in [0usize, 1, middle, rendered.len() - 1] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let out_path = dir.path().join("observed.json");
        let recovered_parent = tempfile::tempdir().unwrap();
        let recovered_base = recovered_parent.path().join("p11scope-recovered");
        let out_file = AtomicFile::create(&out_path).unwrap();
        let _override = crate::output::hold_recovered_override(&recovered_base);
        let _arm = fault_seam::arm(n);
        let error = match write_streamed_report_with_recovery(out_file, &doc) {
            Err(error) => error,
            Ok(_) => panic!("N={n}: the armed seam must fail the write"),
        };
        let text = format!("{error:#}");
        assert!(text.contains("capture saved to"), "N={n}: {text}");
        assert!(
            commit_saved_to_recovery(&error),
            "N={n}: a saved capture suppresses the stdout rescue: {text}"
        );
        assert_eq!(
            fault_seam::emitted(),
            rendered,
            "N={n}: the seam captured the complete emitted render"
        );
        let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(saved.len(), 1, "N={n}: one fallback file holds the capture");
        assert_eq!(
            std::fs::read(&saved[0]).unwrap(),
            rendered,
            "N={n}: the saved render equals the emitted bytes byte-exact"
        );
        assert_eq!(
            fault_seam::landed(),
            n.min(rendered.len()),
            "N={n}: exactly N bytes landed before the fault"
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "N={n}: the failed temp is unlinked, no litter"
        );
    }
}

/// The trace fault-point table: for N in {0, 1, mid, len-1}
/// the seam fails the Nth handed line write (and, separately,
/// the flush), and the recovery file equals EXACTLY the byte
/// sequence handed to the sink up to the failure — the durable
/// on-disk prefix plus every accepted-but-not-durable line
/// including the in-flight one — byte for byte, with the typed
/// note. The oracle is the seam's own handed log, never stdout
/// (stdout keeps growing after the file failure). A successful
/// flush after the first line seeds a durable prefix for N>=1,
/// so N=0 covers the nothing-durable corner and the rest cover
/// prefix+tail+in-flight.
#[test]
fn trace_sink_recovers_handed_bytes_at_every_fault_point() {
    use std::io::Write as _;
    const LINES: usize = 9;
    let lines: Vec<Vec<u8>> = (0..LINES)
        .map(|i| format!("trace line {i:02} with payload padding\n").into_bytes())
        .collect();
    let middle = LINES / 2;
    for n in [0usize, 1, middle, LINES - 1] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let out_path = dir.path().join("trace.jsonl");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&out_path)
            .unwrap();
        let recovered_parent = tempfile::tempdir().unwrap();
        let recovered_base = recovered_parent.path().join("p11scope-recovered");
        let _override = crate::output::hold_recovered_override(&recovered_base);
        let mut writer =
            TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
        let _arm = fault_seam::arm_trace(fault_seam::TraceFault::WriteN(n));
        for (i, line) in lines.iter().enumerate().take(n + 1) {
            if i == n {
                let error = writer
                    .write_all(line)
                    .expect_err("write-N: the armed seam must fail this write");
                let message = error.to_string();
                assert!(message.contains("capture saved to"), "N={n}: {message}");
                assert!(message.contains("trace.jsonl"), "N={n}: {message}");
            } else {
                writer.write_all(line).expect("earlier lines buffer");
                if i == 0 {
                    writer.flush().expect("the seed flush lands a prefix");
                }
            }
        }
        let handed = fault_seam::trace_handed();
        let expected: Vec<u8> = lines.iter().take(n + 1).flatten().copied().collect();
        assert_eq!(
            handed, expected,
            "N={n}: the seam logged every handed byte including the in-flight line"
        );
        let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(saved.len(), 1, "N={n}: one fallback file holds the save");
        assert_eq!(
            std::fs::read(&saved[0]).unwrap(),
            handed,
            "N={n}: durable prefix + tail + in-flight, byte-exact"
        );
        // The stream ends failed: finish anyway, so the drop
        // guard sees an explicit end, not an abandoned stream.
        let _ = writer.finish();
    }
    // The flush row: every line accepted, the flush itself fails.
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&out_path)
        .unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    let _arm = fault_seam::arm_trace(fault_seam::TraceFault::FlushN(0));
    for line in &lines {
        writer.write_all(line).expect("flush-row lines buffer");
    }
    let error = writer
        .flush()
        .expect_err("the armed seam must fail the flush");
    let message = error.to_string();
    assert!(message.contains("capture saved to"), "flush: {message}");
    let handed = fault_seam::trace_handed();
    let expected: Vec<u8> = lines.iter().flatten().copied().collect();
    assert_eq!(handed, expected, "flush: the seam logged every line");
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "flush: one fallback file holds the save");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        handed,
        "flush: every accepted line lands, byte-exact"
    );
    let _ = writer.finish();
}

/// A real (non-seam) write failure also saves the rejected
/// in-flight input: a single write larger than the buffer
/// bypasses it, so the syscall fails with the whole input in
/// flight. A read-only handle fails deterministically and
/// unprivileged.
#[test]
fn trace_file_writer_saves_in_flight_input_on_a_real_write_failure() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::File::open(&out_path).unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    let big = vec![b'x'; 9000];
    let error = writer
        .write_all(&big)
        .expect_err("the read-only file fails the bypass write");
    let message = error.to_string();
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the save");
    let mut expected = b"line1\n".to_vec();
    expected.extend_from_slice(&big);
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        expected,
        "on-disk prefix plus the rejected in-flight input"
    );
    let _ = writer.finish();
}

/// A failing trace file saves its partial prefix with the typed
/// note: on-disk bytes plus the unflushed tail land in the
/// recovery dir, and the returned error of the same kind carries
/// the standard line. A read-only handle fails writes while
/// staying readable, deterministically and unprivileged.
#[test]
fn trace_file_writer_saves_the_partial_prefix_with_the_typed_note() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::File::open(&out_path).unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    writer.write_all(b"line2\n").expect("the tail buffers");
    let error = writer
        .flush()
        .expect_err("the read-only file fails the flush");
    let probe = std::io::Error::from_raw_os_error(libc::EBADF);
    assert_eq!(error.kind(), probe.kind(), "the kind survives the note");
    let message = error.to_string();
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    assert!(
        message.contains("Bad file descriptor"),
        "the saved cause is the raw I/O text (the stage label stays with the caller): {message}"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the prefix");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        b"line1\nline2\n",
        "on-disk prefix plus unflushed tail"
    );
    let _ = writer.finish();
}

/// Only the first trace file failure saves: later failures return
/// their own cause unchanged, with no second save and no second
/// note.
#[test]
fn trace_file_writer_saves_once_then_returns_plain_causes() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::File::open(&out_path).unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    writer.write_all(b"line2\n").expect("the tail buffers");
    let first = writer.flush().expect_err("the read-only file fails");
    assert!(
        first.to_string().contains("capture saved to"),
        "the first failure carries the note"
    );
    let second = writer.flush().expect_err("the file stays broken");
    assert!(
        !second.to_string().contains("capture saved to"),
        "no second note: {second}"
    );
    let saved = std::fs::read_dir(&recovered_base).unwrap().count();
    assert_eq!(saved, 1, "one fallback file holds the prefix");
    let _ = writer.finish();
}

/// When the live trace file cannot even be re-read, the save is
/// attempted and honestly reports the loss: `capture lost` with
/// both causes, and the standard empty-base residue of a double
/// failure. (`O_PATH` reads and writes both fail, deterministically
/// and unprivileged.)
#[test]
fn trace_file_writer_without_a_readable_prefix_reports_capture_lost() {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let out_path = dir.path().join("trace.jsonl");
    std::fs::write(&out_path, b"line1\n").unwrap();
    let recovered_parent = tempfile::tempdir().unwrap();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(&out_path)
        .unwrap();
    let mut writer =
        TraceFileWriter::new_for_tests(std::io::BufWriter::new(file), out_path.clone());
    writer.write_all(b"line2\n").expect("the tail buffers");
    let error = writer.flush().expect_err("the O_PATH file fails");
    let message = error.to_string();
    assert!(message.contains("capture lost"), "{message}");
    assert!(
        !message.contains("capture saved to"),
        "no save claimed without readable bytes: {message}"
    );
    assert_eq!(
        std::fs::read_dir(&recovered_base).unwrap().count(),
        0,
        "the failed save leaves the base empty"
    );
    let _ = writer.finish();
}

/// An error-end settlement hands a live child back and stores its
/// note; the print helper yields that note exactly once (the failed-
/// loop seal and the quiesce-error settle both rely on it).
#[test]
fn an_error_end_handoff_names_its_live_child_once() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    let mut note = settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert!(still_running, "the live child is handed back");
    assert!(pending.is_none(), "an error-end handoff commits at once");
    assert_eq!(
        take_committed_handoff_note(&pending, &mut note),
        Some(format_observer_end_handoff_note(CaptureEnd::Error, pid))
    );
    assert_eq!(
        take_committed_handoff_note(&pending, &mut note),
        None,
        "a committed handoff prints at most once"
    );
    // SAFETY: signaling and reaping the exact handed-back child only.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A duration handoff is only staged at settlement: no note prints
/// until it is handed back (its outer commit, or an error-return
/// abort that hands it back), and an abort that reaps it instead
/// drops the note, so stderr never claims a handback that did not
/// happen.
#[test]
fn a_staged_duration_handoff_prints_nothing_until_committed() {
    let mut child = spawn("/bin/sleep", &["30"]);
    child.release().unwrap();
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    let mut note = settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert!(pending.is_some(), "a duration handoff stays staged");
    assert!(note.is_some(), "the staged note is stored");
    assert_eq!(take_committed_handoff_note(&pending, &mut note), None);
    assert!(note.is_some(), "the note waits for the commit");
    pending.take().unwrap().terminate_and_reap().unwrap();
}

/// Aborting a staged duration handoff reports what it did: a live
/// staged child is handed back (`true`), a staged child that exited
/// before the abort is reaped and reported as not handed back
/// (`false`), and an empty slot reports `false`.
#[test]
fn aborting_a_staged_handoff_reports_whether_it_handed_back() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert!(
        abort_pending_handoff(&mut pending).unwrap(),
        "a live child is handed back"
    );
    assert!(pending.is_none());
    // SAFETY: signaling and reaping the exact handed-back child only.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
    assert!(
        !abort_pending_handoff(&mut pending).unwrap(),
        "nothing staged"
    );

    // A staged child that exits before the abort is reaped, never
    // reported as handed back live.
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    // SAFETY: signaling the exact staged child only; the abort reaps it.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().still_running(),
        "the staged child never died",
    );
    assert!(
        !abort_pending_handoff(&mut pending).unwrap(),
        "an exited staged child is reaped, not handed back"
    );
    assert!(pending.is_none(), "the reaped child leaves the slot");
    // SAFETY: probing the exact pid; the abort already reaped it.
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) },
        -1,
        "the abort left the exited staged child unreaped"
    );
}
