
/// A retargeted stdio fd must not use the saved description: after
/// the save, a fresh pipe takes over fd 1 (the dashboard's capture
/// takes over fd 2 the same way), and the transport must write the
/// new pipe — never the startup file. The child asserts the line
/// reached the new pipe; the parent asserts it never reached the
/// saved one (the child's original stdout).
#[test]
fn retargeted_stdout_ignores_the_preserved_description() {
    preserve_child("retargeted_stdout_ignores_the_preserved_description");
    let output = preserve_command(
        "retargeted_stdout_ignores_the_preserved_description",
        "retarget",
    )
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "retargeted stdout must write the new pipe: {output:?}"
    );
    assert!(
        !output
            .stdout
            .windows(PRESERVED_LINE.len())
            .any(|bytes| bytes == PRESERVED_LINE),
        "retargeted stdout must not write the saved description: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn unpreserved_stdout_still_uses_the_reopen() {
    preserve_child("unpreserved_stdout_still_uses_the_reopen");
    let output = preserve_command("unpreserved_stdout_still_uses_the_reopen", "no-preserve")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        !output
            .stdout
            .windows(PRESERVED_LINE.len())
            .any(|bytes| bytes == PRESERVED_LINE),
        "unpreserved stdout must not deliver without the reopen: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// v070-stderr-stall: a diagnostic past the tick buffer still delivers
/// whole to a draining reader. The tick-buffered write would flush
/// mid-line with a zero budget and drop the head, delivering the tail.
#[test]
fn diagnostic_line_delivers_a_whole_oversized_line_to_a_draining_reader() {
    let (writer, mut reader) = pair();
    let line = "d".repeat(SINK_BUFFER_BYTES * 3 + 17);
    let expected = format!("{line}\n");
    let expected_len = expected.len();
    let reader_thread = std::thread::spawn(move || {
        reader
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut got = vec![0u8; expected_len];
        reader.read_exact(&mut got).unwrap();
        got
    });
    let drops = try_diagnostic_line_on_fd(writer.as_raw_fd(), &line).unwrap();
    let got = reader_thread.join().unwrap();
    assert_eq!(got, expected.as_bytes());
    assert_eq!(drops, SinkDrops::default());
}

/// v070-stderr-stall: the no-newline diagnostic (the bounded `eprint!`)
/// writes its bytes verbatim, with no wait and no added newline.
#[test]
fn diagnostic_text_writes_bytes_verbatim_without_a_newline() {
    let (writer, mut reader) = pair();
    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let drops = try_diagnostic_bytes_on_fd(writer.as_raw_fd(), b"partial").unwrap();
    let mut received = [0; 7];
    reader.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"partial");
    assert_eq!(drops, SinkDrops::default());
}

/// v070-stderr-stall: drivers that own their own text (detach
/// progress) write stderr through a transport that never waits: a
/// full pipe fails fast — the driver drops the line — instead of
/// parking the run past its stop.
#[test]
fn bounded_writer_on_a_full_pipe_fails_fast_without_waiting() {
    let (writer, _reader) = pair();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    while filler.write(&[7; 65536]).is_ok() {}
    filler.set_nonblocking(false).unwrap();
    let mut out = bounded_writer_on_fd(writer.as_raw_fd());
    let started = Instant::now();
    let result = out.write_all(b"p11scope: cleanup completed, 5/5 links released, 0 s\n");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        result.is_err(),
        "a full pipe must fail fast, not park: {result:?}"
    );
}

/// The same writer delivers whole lines to a draining reader.
#[test]
fn bounded_writer_delivers_whole_lines_to_a_draining_reader() {
    let (writer, mut reader) = pair();
    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut out = bounded_writer_on_fd(writer.as_raw_fd());
    out.write_all(b"p11scope: cleanup completed, 5/5 links released, 0 s\n")
        .unwrap();
    out.flush().unwrap();
    let mut got = vec![0u8; 53];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(
        got,
        b"p11scope: cleanup completed, 5/5 links released, 0 s\n"
    );
}

/// Default stderr drops the routine instant-completed cleanup
/// receipt: `cleanup completed, N/N links released, 0 s` says
/// nothing the exit status does not. Split writes fold the same
/// way as whole ones.
#[test]
fn quiet_cleanup_writer_drops_the_instant_completed_receipt() {
    let (writer, mut reader) = pair();
    let mut out = QuietCleanupWriter::new(bounded_writer_on_fd(writer.as_raw_fd()));
    out.write_all(b"p11scope: cleanup completed, ").unwrap();
    out.write_all(b"4/4 links released, 0 s\n").unwrap();
    out.write_all(b"p11scope: cleanup completed, 5/5 links released, 0 s\n")
        .unwrap();
    out.flush().unwrap();
    drop(out);
    drop(writer);
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    assert!(got.is_empty(), "the quiet receipt leaked: {got:?}");
}

/// ...while everything else passes: progress lines, slow or
/// incomplete or partial receipts, other diagnostics, and an
/// unterminated tail (never a complete receipt).
#[test]
fn quiet_cleanup_writer_keeps_progress_and_real_receipts() {
    let (writer, mut reader) = pair();
    let mut out = QuietCleanupWriter::new(bounded_writer_on_fd(writer.as_raw_fd()));
    let lines = [
        "p11scope: cleanup 4/251 links released, 0 s\n",
        "p11scope: cleanup completed, 251/251 links released, 1 s\n",
        "p11scope: cleanup incomplete, 1/1 links released, 1 uncertain, 0 s\n",
        "p11scope: cleanup completed, 3/4 links released, 0 s\n",
        "p11scope: capturing: 1466 probes attached; stop with Ctrl-C\n",
    ];
    for line in lines {
        out.write_all(line.as_bytes()).unwrap();
    }
    out.write_all(b"p11scope: cleanup completed, 9/9 links released, 0 s")
        .unwrap();
    out.flush().unwrap();
    drop(out);
    drop(writer);
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    let mut expected = lines.join("");
    expected.push_str("p11scope: cleanup completed, 9/9 links released, 0 s");
    assert_eq!(got, expected.as_bytes());
}

/// A receipt following cleanup narrative is the completion of a
/// visible story, never noise: after progress lines or the stop
/// estimate, the instant receipt stays.
#[test]
fn quiet_cleanup_writer_keeps_the_receipt_after_cleanup_narrative() {
    for narrative in [
        "p11scope: cleanup 4/251 links released, 0 s\n",
        "p11scope: closing 40 probe links one at a time (no batched uprobe detach on this kernel); up to about 2 s, progress follows\n",
    ] {
        let (writer, mut reader) = pair();
        let mut out = QuietCleanupWriter::new(bounded_writer_on_fd(writer.as_raw_fd()));
        out.write_all(narrative.as_bytes()).unwrap();
        out.write_all(b"p11scope: cleanup completed, 4/4 links released, 0 s\n")
            .unwrap();
        out.flush().unwrap();
        drop(out);
        drop(writer);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        let mut expected = narrative.as_bytes().to_vec();
        expected.extend_from_slice(b"p11scope: cleanup completed, 4/4 links released, 0 s\n");
        assert_eq!(got, expected, "narrative: {narrative:?}");
    }
}

/// A dropped writer delivers its held tail instead of eating it:
/// every current caller writes whole lines, but an unterminated
/// tail must survive a drop without an explicit flush.
#[test]
fn quiet_cleanup_writer_flushes_its_tail_on_drop() {
    let (writer, mut reader) = pair();
    let mut out = QuietCleanupWriter::new(bounded_writer_on_fd(writer.as_raw_fd()));
    out.write_all(b"p11scope: capturing: 1466 probes attached")
        .unwrap();
    drop(out);
    drop(writer);
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"p11scope: capturing: 1466 probes attached");
}

/// A fd no transport can be opened on sheds every line to the sink:
/// writes succeed and the driver never learns stderr is gone.
#[test]
fn bounded_writer_on_an_unusable_fd_sheds_to_the_sink() {
    let mut out = bounded_writer_on_fd(-1);
    out.write_all(b"anything").unwrap();
    out.flush().unwrap();
}

/// v070-stderr-stall fix2 (fix1 F1): a preserved stderr pipe
/// under clone exhaustion plus an `EACCES` reopen denial must still
/// deliver through the borrowed preserved description — the clone's
/// `EMFILE` must not be masked by the reopen's `EACCES`. Each
/// diagnostic API has a healthy twin (clone succeeds, `EACCES`
/// never reached) and an exhausted twin (clone `EMFILE`, borrow
/// past `EACCES`); both require the actual refusal line on the
/// pipe, not merely a successful write result. The child runs in a
/// fresh process (a new `OnceLock`, piped stderr, stdout on null so
/// only stderr preservation takes a fd), preserves, then — in the
/// exhausted modes — drops `RLIMIT_NOFILE` to 4 before the call.
const EXHAUST_REFUSAL: &[u8] =
    b"p11scope: inventory --system: live capture did not start: Too many open files\n";

fn exhaust_child(test: &str) {
    let Some(mode) = crate::test_support::isolation::child_key(&scoped_test(test)) else {
        return;
    };
    // The parent piped our stderr: fd 2 must be the FIFO case.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(2, &raw mut stat) }, 0);
    assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFIFO);
    let eacces = || io::Error::from_raw_os_error(libc::EACCES);
    let exhaust = || crate::test_support::isolation::FdLimitGuard::lower_both(4);
    match mode.as_str() {
        "oneshot-healthy" => {
            preserve_stdio_private_descriptions();
            let drops = try_diagnostic_bytes_with_reopen(2, EXHAUST_REFUSAL, |_| Err(eacces()))
                .expect("healthy preserved stderr must deliver past an EACCES reopen");
            assert_eq!(drops, SinkDrops::default());
        }
        "oneshot-exhausted" => {
            preserve_stdio_private_descriptions();
            let _limit = exhaust();
            // Production drops this result (`let _ =`); the parent
            // requires the line itself. Pre-fix this is `EACCES`
            // with zero bytes on the pipe.
            let _ = try_diagnostic_bytes_with_reopen(2, EXHAUST_REFUSAL, |_| Err(eacces()));
        }
        "bounded-healthy" => {
            preserve_stdio_private_descriptions();
            let mut out = bounded_writer_with_reopen(2, |_| Err(eacces()));
            out.write_all(EXHAUST_REFUSAL)
                .expect("healthy bounded writer must deliver past an EACCES reopen");
            out.flush().expect("flush");
        }
        "bounded-exhausted" => {
            preserve_stdio_private_descriptions();
            let _limit = exhaust();
            // Pre-fix this writer is the sink: the write succeeds
            // but no byte reaches the pipe, so the parent — not the
            // result — decides.
            let mut out = bounded_writer_with_reopen(2, |_| Err(eacces()));
            let _ = out.write_all(EXHAUST_REFUSAL);
            let _ = out.flush();
        }
        other => panic!("unknown exhaust child mode {other:?}"),
    }
    std::process::exit(0);
}

fn exhaust_command(test: &str, mode: &str) -> std::process::Command {
    let mut command = crate::test_support::isolation::command(&scoped_test(test), mode);
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    command
}

fn assert_exhaust_delivers(test: &str, mode: &str) {
    exhaust_child(test);
    let output = exhaust_command(test, mode).output().unwrap();
    assert!(
        output.status.success(),
        "{mode} child must exit 0: {output:?}"
    );
    assert!(
        output
            .stderr
            .windows(EXHAUST_REFUSAL.len())
            .any(|bytes| bytes == EXHAUST_REFUSAL),
        "{mode} must deliver the refusal line to preserved stderr: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn diagnostic_oneshot_healthy_preserved_stderr_bypasses_eacces_reopen() {
    assert_exhaust_delivers(
        "diagnostic_oneshot_healthy_preserved_stderr_bypasses_eacces_reopen",
        "oneshot-healthy",
    );
}

#[test]
fn diagnostic_oneshot_borrows_preserved_stderr_past_clone_exhaustion_and_eacces() {
    assert_exhaust_delivers(
        "diagnostic_oneshot_borrows_preserved_stderr_past_clone_exhaustion_and_eacces",
        "oneshot-exhausted",
    );
}

#[test]
fn bounded_writer_healthy_preserved_stderr_bypasses_eacces_reopen() {
    assert_exhaust_delivers(
        "bounded_writer_healthy_preserved_stderr_bypasses_eacces_reopen",
        "bounded-healthy",
    );
}

#[test]
fn bounded_writer_borrows_preserved_stderr_past_clone_exhaustion_and_eacces() {
    assert_exhaust_delivers(
        "bounded_writer_borrows_preserved_stderr_past_clone_exhaustion_and_eacces",
        "bounded-exhausted",
    );
}
