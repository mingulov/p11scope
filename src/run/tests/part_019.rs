
/// After detach the drain is finite and reads the ring whole: past the
/// limit nothing more is printed, but every record still reaches semantics.
#[test]
fn the_terminal_trace_drain_reads_the_ring_whole_past_the_limit() {
    use crate::events::{EventDrain, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(0);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..crate::events::LIVE_POLL_QUANTUM + 5).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);

    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        None,
    )
    .unwrap();

    assert!(stdout.is_empty());
    assert_eq!(remaining, Some(0));
    assert_eq!(drain.source().remaining(), 0);
}

#[test]
fn terminal_trace_count_evidence_counts_before_limit_and_excludes_process_creation() {
    use crate::events::{EventDrain, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let reports = [metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Initialize".to_string()],
        aliased: false,
        semantic_authorized: true,
        argument_reads: crate::metrics::ArgumentReads::Always,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls: 5,
        errors: 0,
        in_flight: 2,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: std::collections::BTreeMap::new(),
        internal_calls: 0,
    }];
    let mut remaining = Some(1);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = [
        call_event(),
        p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::FORK,
            ..Default::default()
        },
        p11scope_ebpf_common::Event {
            event_type: p11scope_ebpf_common::event_type::FORK_INTO_CGROUP,
            ..Default::default()
        },
        call_event(),
        call_event(),
    ];
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);

    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Cgroup {
                id: 0,
                path: PathBuf::from("/"),
                dir: Arc::new(File::open("/").unwrap()),
            },
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut stdout, &mut stdout_open, &mut out_file),
        None,
    )
    .unwrap();

    assert_eq!(tracer.raw_calls(), 3);
    let value: serde_json::Value = serde_json::from_str(
        terminal_trace_count_line(&reports, &tracer)
            .strip_prefix("COUNT_EVIDENCE ")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "stats_entered": 7,
            "stats_returned": 5,
            "raw_calls": 3,
        })
    );
    assert_eq!(remaining, Some(0));
    assert!(stdout.iter().filter(|byte| **byte == b'\n').count() <= 1);
}

#[test]
fn task_8d_terminal_trace_emission_orders_exact_count_before_evidence() {
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let reports = [metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Initialize".to_string()],
        aliased: false,
        semantic_authorized: true,
        argument_reads: crate::metrics::ArgumentReads::Always,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls: 5,
        errors: 0,
        in_flight: 2,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: std::collections::BTreeMap::new(),
        internal_calls: 0,
    }];
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file = Some(Vec::new());
    let mut remaining = None;
    let mut drain = crate::events::EventDrain::over_test_domain(
        crate::events::ScriptedRecords::events([call_event()], usize::MAX),
        1,
    );
    drain_trace_events_from_with_identities(
        &mut drain,
        (
            &mut remaining,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            &mut tracer,
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut Vec::new(), &mut true, &mut None::<Vec<u8>>),
        None,
    )
    .unwrap();

    emit_trace_terminal(
        &reports,
        &tracer,
        "EVIDENCE {}",
        &mut stdout,
        &mut stdout_open,
        &mut out_file,
    )
    .unwrap();

    assert_eq!(out_file.as_ref().unwrap(), &stdout);
    let lines = String::from_utf8(stdout).unwrap();
    let lines = lines.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1], "EVIDENCE {}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            lines[0].strip_prefix("COUNT_EVIDENCE ").unwrap()
        )
        .unwrap(),
        serde_json::json!({
            "stats_entered": 7,
            "stats_returned": 5,
            "raw_calls": 1,
        })
    );
}

fn pipe_pair() -> (File, File) {
    let fds = crate::test_support::cloexec_pipe();
    // SAFETY: `pipe` succeeded, so both ends are open and owned here.
    unsafe {
        (
            std::os::fd::FromRawFd::from_raw_fd(fds[0]),
            std::os::fd::FromRawFd::from_raw_fd(fds[1]),
        )
    }
}

/// A slow sink with a bounded appetite: 1KB reads at ~20KB/s up to
/// 4KB total, then parked until `done`, then a fast drain to EOF.
/// The cap bounds what any test-thread stall can drain (the pipe
/// stays lossy); the `parked` flag bounds what any reader-thread
/// stall can drain during the terminal phase. Returns every byte the
/// pipe delivered, so file/stdout subtraction is valid.
fn spawn_slow_sink_reader(
    mut reader: File,
    parked: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
) -> std::thread::JoinHandle<u64> {
    use std::io::Read as _;
    std::thread::spawn(move || {
        let mut delivered = 0u64;
        let mut taken = 0u64;
        let mut chunk = vec![0u8; 1024];
        loop {
            if done.load(Ordering::SeqCst) {
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) => return delivered,
                        Ok(n) => delivered += n as u64,
                        Err(error) => panic!("slow-sink reader failed: {error}"),
                    }
                }
            }
            if parked.load(Ordering::SeqCst) || taken >= 4096 {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            match reader.read(&mut chunk) {
                Ok(0) => return delivered,
                Ok(n) => {
                    delivered += n as u64;
                    taken += n as u64;
                }
                Err(error) => panic!("slow-sink reader failed: {error}"),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    })
}

fn emit_pre_terminal_lines(
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<Vec<u8>>,
    lines: usize,
    line_len: usize,
) {
    for _ in 0..lines {
        emit_trace_line(&"A".repeat(line_len), stdout, stdout_open, out_file).unwrap();
    }
}

fn terminal_evidence_for(scheduling: render::SchedulingEvidence) -> render::Evidence {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let state = semantics::State::new(engine.plan());
    let mut evidence = evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &Default::default(),
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        scheduling,
        None,
        None,
        0,
        None,
    );
    evidence.mark_terminal_drain_unproven();
    evidence
}

fn parse_terminal_records(file: &[u8]) -> serde_json::Value {
    let text = String::from_utf8(file.to_vec()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let count_pos = lines
        .iter()
        .position(|line| line.starts_with("COUNT_EVIDENCE "));
    let evidence_pos = lines.iter().position(|line| line.starts_with("EVIDENCE "));
    let (Some(count_pos), Some(evidence_pos)) = (count_pos, evidence_pos) else {
        panic!("terminal records missing from {} lines", lines.len());
    };
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("EVIDENCE "))
            .count(),
        1,
        "expected exactly one EVIDENCE record"
    );
    assert_eq!(
        count_pos + 1,
        evidence_pos,
        "COUNT must immediately precede EVIDENCE"
    );
    serde_json::from_str(lines[evidence_pos].strip_prefix("EVIDENCE ").unwrap()).unwrap()
}

/// Runs the accounted terminal emission over a regular-file stdout
/// (no drops) and returns the stdout text with the `-o` file bytes.
/// `stdout_is_file` selects the `-o -` shape (stdout is the sink).
fn terminal_stdout_and_file(
    verbosity: crate::cli::TextVerbosity,
    with_file: bool,
    stdout_is_file: bool,
) -> (String, Option<Vec<u8>>) {
    let file = tempfile::tempfile().unwrap();
    let mut probe = file.try_clone().unwrap();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(file)).unwrap();
    let mut stdout_open = true;
    let mut out_file = with_file.then(Vec::new);
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut out_file,
        stdout_is_file,
        verbosity,
    )
    .unwrap();
    drop(sink);
    use std::io::{Read as _, Seek as _};
    probe.seek(std::io::SeekFrom::Start(0)).unwrap();
    let mut stdout = Vec::new();
    probe.read_to_end(&mut stdout).unwrap();
    (String::from_utf8(stdout).unwrap(), out_file)
}

/// What `terminal_file_with_seam` observes: the emission
/// result, the seam-logged handed bytes, the on-disk `-o` bytes
/// read before the sink drops, the recovery files, and the COUNT
/// line the handed stream must start with.
struct TerminalFileOutcome {
    result: anyhow::Result<()>,
    handed: Vec<u8>,
    on_disk: Vec<u8>,
    recovery: Vec<Vec<u8>>,
    count_line: String,
}

/// Runs the accounted terminal emission over a real trace `-o`
/// sink (production `buffered_sink` shape) with the seam armed.
/// Mirrors `terminal_stdout_and_file` with a failing-capable
/// file.
fn terminal_file_with_seam(fault: crate::output::fault_seam::TraceFault) -> TerminalFileOutcome {
    let stdout_file = tempfile::tempfile().unwrap();
    let mut sink =
        crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(stdout_file)).unwrap();
    let mut stdout_open = true;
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
    let mut out_file = Some(TraceFileWriter::new_for_tests(
        buffered_sink(file),
        out_path.clone(),
    ));
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    // The COUNT line the file must start with (fixture: no
    // truncation, empty reports).
    let count_line = format!("{}\n", terminal_trace_count_line(&[], &tracer));
    let _arm = fault_seam::arm_trace(fault);
    let result = emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut out_file,
        false,
        crate::cli::TextVerbosity::Concise,
    );
    let handed = fault_seam::trace_handed();
    // On-disk bytes before the sink drops (the destructor
    // backstop must never be what the test observes).
    let on_disk = std::fs::read(&out_path).unwrap();
    let mut recovery: Vec<Vec<u8>> = std::fs::read_dir(&recovered_base)
        .map(|entries| {
            entries
                .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
                .collect()
        })
        .unwrap_or_default();
    recovery.sort();
    drop(out_file);
    TerminalFileOutcome {
        result,
        handed,
        on_disk,
        recovery,
        count_line,
    }
}

/// The final-tail killing test: the seam lets the pre-tail flush
/// land and fails exactly the final tail write, through the real
/// terminal emission. The recovered file holds every handed byte
/// with the typed note; the on-disk prefix is a proper prefix
/// (the fault hit after durable progress, not at setup).
#[test]
fn terminal_trace_final_tail_write_failure_recovers_every_handed_byte() {
    let outcome = terminal_file_with_seam(fault_seam::TraceFault::FlushN(1));
    let TerminalFileOutcome {
        result,
        handed,
        on_disk,
        recovery,
        count_line,
    } = outcome;
    let error = result.expect_err("the final tail flush must fail");
    let message = format!("{error:#}");
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    assert_eq!(recovery.len(), 1, "one fallback file holds the save");
    assert_eq!(
        recovery[0], handed,
        "durable prefix + tail + in-flight, byte-exact"
    );
    // The fault hit exactly the final write: every handed byte
    // precedes it, starting with COUNT and ending with the tail.
    assert!(
        handed.starts_with(count_line.as_bytes()),
        "the handed stream starts with COUNT"
    );
    let totals = format!("{}\n", crate::render::totals_line(0, 0, 0));
    assert!(
        handed
            .windows(totals.len())
            .any(|window| window == totals.as_bytes()),
        "the handed stream carries the totals tail line"
    );
    let hint = format!("{}\n", crate::cli::VERBOSE_HINT);
    assert!(
        handed.ends_with(hint.as_bytes()),
        "the handed stream ends with the concise tail hint"
    );
    assert!(!on_disk.is_empty(), "the pre-tail flush landed");
    assert!(
        handed.starts_with(&on_disk) && on_disk.len() < handed.len(),
        "the on-disk prefix is a proper prefix of the handed stream"
    );
}

/// The finished-stream positive: with no fault tripped, the
/// explicit finish lands every handed byte on disk, saves
/// nothing, and satisfies the drop guard on the way out.
#[test]
fn terminal_trace_finish_lands_every_handed_byte() {
    let outcome = terminal_file_with_seam(fault_seam::TraceFault::FlushN(usize::MAX));
    let TerminalFileOutcome {
        result,
        handed,
        on_disk,
        recovery,
        count_line,
    } = outcome;
    result.expect("an untripped finish succeeds");
    assert!(
        handed.starts_with(count_line.as_bytes()) && !handed.is_empty(),
        "the seam recorded a nonempty handed stream"
    );
    assert_eq!(
        on_disk, handed,
        "the explicit finish lands every handed byte"
    );
    assert!(recovery.is_empty(), "no fault, no recovery file");
}

/// The stdout-full killing test: through the real terminal
/// emission, COUNT buffers to the file, a non-`BrokenPipe`
/// stdout flush fails before the finish, and the scope finish
/// fails too. Both causes survive and the recovery holds the
/// COUNT line although nothing was durable yet (the save is the
/// only copy). (`/dev/full`: buffered stdout writes succeed,
/// the flush fails ENOSPC — deterministically, unprivileged.)
#[test]
fn terminal_trace_stdout_flush_failure_and_finish_failure_lose_nothing() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(full)).unwrap();
    let mut stdout_open = true;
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
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    let count_line = format!("{}\n", terminal_trace_count_line(&[], &tracer));
    let _arm = fault_seam::arm_trace(fault_seam::TraceFault::FlushN(0));
    let result = crate::output::with_trace_file_sink(
        Some((out_path.clone(), buffered_sink(file))),
        |out_file| {
            let result = emit_trace_terminal_accounted(
                &mut evidence,
                CapturePolicy::AggregateOnly,
                DEFAULT_TRACE_MAX_EVENTS,
                false,
                &[],
                &tracer,
                &mut scheduling,
                &mut sink,
                &mut stdout_open,
                out_file,
                false,
                crate::cli::TextVerbosity::Concise,
            );
            let error = result.expect_err("the stdout flush must fail the emission");
            // Nothing is durable yet at body-exit time (the only
            // file flush so far is the scope finish below): the
            // recovery save is the only copy. Read here — the
            // destructor backstop may land bytes afterwards.
            assert!(
                std::fs::read(&out_path).unwrap().is_empty(),
                "nothing landed before the scope finish"
            );
            Err::<(), _>(error)
        },
    );
    let error = result.expect_err("stdout and finish both fail");
    let message = format!("{error:#}");
    assert!(message.contains("flushing stdout"), "{message}");
    assert!(message.contains("capture saved to"), "{message}");
    assert!(message.contains("trace.jsonl"), "{message}");
    let handed = fault_seam::trace_handed();
    let text = String::from_utf8_lossy(&handed);
    assert!(
        text.starts_with(&count_line) && text.lines().any(|line| line.starts_with("EVIDENCE ")),
        "the file is handed its records although stdout failed: {text}"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file holds the save");
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        handed,
        "the save is the only copy"
    );
}

/// Default trace stdout stays concise: the multi-kilobyte EVIDENCE
/// blob rides the `-o` file, never default stdout (plain `-o FILE`
/// or omitted; `-o -` is the twin that keeps it). COUNT and the
/// human tail still print there.
#[test]
fn terminal_trace_concise_stdout_omits_evidence() {
    let (stdout, file) = terminal_stdout_and_file(crate::cli::TextVerbosity::Concise, true, false);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "concise stdout must not carry the blob: {stdout}"
    );
    assert!(stdout.contains("0 completed calls"), "{stdout}");
    let file = String::from_utf8(file.unwrap()).unwrap();
    assert!(
        file.lines().any(|line| line.starts_with("EVIDENCE ")),
        "the -o file keeps the record: {file}"
    );
}

/// Plain default (`-o` omitted entirely) stays display-only: concise
/// stdout without a file and without `-o -` omits the blob too. The
/// `-o -` twin below is the only concise shape that keeps it.
#[test]
fn terminal_trace_concise_plain_stdout_omits_evidence() {
    let (stdout, file) = terminal_stdout_and_file(crate::cli::TextVerbosity::Concise, false, false);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "plain concise stdout must not carry the blob: {stdout}"
    );
    assert!(stdout.contains("0 completed calls"), "{stdout}");
    assert!(file.is_none(), "no -o file in the plain shape");
}

/// `-v` restores the EVIDENCE record on stdout for piped consumers.
#[test]
fn terminal_trace_verbose_stdout_keeps_evidence() {
    let (stdout, _) = terminal_stdout_and_file(crate::cli::TextVerbosity::Verbose, false, false);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "{stdout}"
    );
}

/// `-o -` makes stdout the complete sink: concise keeps the EVIDENCE
/// record there, since no file takes it. Plain concise without `-o`
/// stays display-only (the plain twin above pins the omission).
#[test]
fn terminal_trace_concise_stdout_is_file_keeps_evidence() {
    let (stdout, file) = terminal_stdout_and_file(crate::cli::TextVerbosity::Concise, false, true);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("COUNT_EVIDENCE ")),
        "{stdout}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("EVIDENCE ")),
        "stdout-is-file stdout must carry the record: {stdout}"
    );
    assert!(file.is_none(), "no -o file in the stdout-is-file shape");
}

/// F3: the file's EVIDENCE record accounts every terminal drop,
/// byte-exact against trace-file/stdout comparison. Production order
/// (pre-terminal flush, snapshot, accounted emission) over a slow
/// sink that drops in every phase: the reported total equals the
/// actual missing bytes.
#[test]
fn terminal_trace_evidence_accounts_every_terminal_drop_byte_exact() {
    let (reader, writer) = pipe_pair();
    // Make every phase encounter real backpressure, independently of
    // the host's default pipe capacity. A 64 KiB pipe can now accept
    // the bounded sink's first exact 64 KiB batch without any drop.
    assert_eq!(
        unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) },
        4096
    );
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer)).unwrap();
    let mut stdout_open = true;
    let mut file = Some(Vec::new());
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    // 100KB past a 4KB pipe with no reader yet: the mid-write
    // auto-flush delivers a pipeful and drops the rest.
    emit_pre_terminal_lines(&mut sink, &mut stdout_open, &mut file, 100, 1000);
    let parked = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let reader = spawn_slow_sink_reader(reader, Arc::clone(&parked), Arc::clone(&done));
    // Production order: flush every pre-terminal byte, collect, and
    // only then snapshot.
    flush_stdout(&mut sink, &mut stdout_open).unwrap();
    collect_sink_drops(&mut sink, &mut scheduling, &mut None, Instant::now());
    parked.store(true, Ordering::SeqCst);
    let mut evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut file,
        false,
        // Verbose stdout carries EVIDENCE, and this cell needs the
        // terminal-records drop phase it exercises.
        crate::cli::TextVerbosity::Verbose,
    )
    .unwrap();
    done.store(true, Ordering::SeqCst);
    drop(sink);
    let stdout_bytes = reader.join().unwrap();
    let file = file.unwrap();

    let record = parse_terminal_records(&file);
    let reported = record["scheduling"]["sink_dropped_bytes"].as_u64().unwrap();
    let timeouts = record["scheduling"]["sink_timeouts"].as_u64().unwrap();
    let missing = file.len() as u64 - stdout_bytes;
    assert_eq!(
        reported, missing,
        "EVIDENCE sink_dropped_bytes ({reported}) != actual missing bytes ({missing})"
    );
    assert!(reported > 0, "fixture dropped nothing: test is vacuous");
    assert_eq!(timeouts, 4, "expected a drop in every phase");
    assert_eq!(
        record["scheduling"]["sink_policy"].as_str().unwrap(),
        render::SINK_POLICY_BOUNDED_WAIT_DROP,
    );
}

/// F-4: drops that happen only in the terminal flush land after the
/// terminal verdict was taken. When stdout is the data sink (trace
/// without `-o`), they are lost data, so the production terminal helper
/// must re-judge the evidence it returns on the final accounting.
#[test]
fn terminal_trace_drops_on_the_data_sink_settle_the_returned_verdict() {
    let (reader, writer) = pipe_pair();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer)).unwrap();
    let mut stdout_open = true;
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    // 65 KB with no reader: the pipe holds it, so nothing drops before
    // the terminal snapshot, and the terminal records cannot fit.
    emit_pre_terminal_lines(&mut sink, &mut stdout_open, &mut None, 65, 1000);
    flush_stdout(&mut sink, &mut stdout_open).unwrap();
    collect_sink_drops(&mut sink, &mut scheduling, &mut None, Instant::now());
    let snapshot = scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    assert_eq!(snapshot.sink_dropped_bytes, 0, "fixture dropped too early");
    let mut evidence = terminal_evidence_for(snapshot);
    // What the trace terminal does for a capture with no `-o` file.
    evidence.stdout_data_sink = true;
    evidence.verdict_with_selection(true);
    evidence.mark_terminal_drain_unproven();
    let before = evidence.gap_classes.observation.causes.clone();
    assert!(!before.contains(&"scheduling.sink_dropped_bytes"));

    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal_accounted(
        &mut evidence,
        CapturePolicy::AggregateOnly,
        DEFAULT_TRACE_MAX_EVENTS,
        false,
        &[],
        &tracer,
        &mut scheduling,
        &mut sink,
        &mut stdout_open,
        &mut None::<Vec<u8>>,
        false,
        // Verbose stdout carries EVIDENCE, and this cell needs the
        // terminal-flush drop it exercises.
        crate::cli::TextVerbosity::Verbose,
    )
    .unwrap();
    let done = Arc::new(AtomicBool::new(true));
    let reader = spawn_slow_sink_reader(reader, Arc::new(AtomicBool::new(false)), done);
    drop(sink);
    reader.join().unwrap();

    assert!(
        evidence.scheduling.sink_dropped_bytes > 0,
        "fixture dropped nothing in the terminal flush: test is vacuous"
    );
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"scheduling.sink_dropped_bytes"),
        "terminal data-sink drops must reach the returned verdict: {:?}",
        evidence.gap_classes
    );
    assert_eq!(evidence.verdict_detail, render::VERDICT_CONCRETE_GAP);
    assert_eq!(evidence.completeness, "PARTIAL");
}

/// F-4, profile terminal: the document is judged on the final snapshot.
/// A truncation that only the final snapshot carries is a concrete gap;
/// display-frame drops are stated but are no gap for a profile document.
#[test]
fn profile_terminal_settles_on_the_final_scheduling_snapshot() {
    let mut clean = render::tests::evidence();
    clean.verdict();
    clean.mark_terminal_drain_unproven();
    assert_eq!(clean.verdict_detail, render::VERDICT_CLEAN_BUT_UNPROVEN);

    let mut dropped = clean.clone();
    let mut scheduling = dropped.scheduling.clone();
    scheduling.sink_dropped_bytes = 1;
    scheduling.sink_timeouts = 1;
    settle_terminal_scheduling(&mut dropped, scheduling, true);
    assert_eq!(dropped.scheduling.sink_dropped_bytes, 1);
    assert_eq!(dropped.completeness, "PARTIAL");
    assert_eq!(dropped.verdict_detail, render::VERDICT_CLEAN_BUT_UNPROVEN);

    let mut truncated = clean.clone();
    let mut scheduling = truncated.scheduling.clone();
    scheduling.terminal_drain_truncated = true;
    settle_terminal_scheduling(&mut truncated, scheduling, true);
    assert_eq!(truncated.verdict_detail, render::VERDICT_CONCRETE_GAP);
    assert_eq!(
        truncated.gap_classes.observation.causes,
        ["scheduling.terminal_drain_truncated"]
    );
}

/// Sensitivity guard for the byte-exact test above: the OLD order
/// (snapshot, emit, then flush) strands the final flush's drops
/// outside the emitted EVIDENCE — the F3 defect shape. Production
/// must not do this; uses only pre-existing fns.
#[test]
fn terminal_trace_old_order_strands_terminal_drops_outside_evidence() {
    let (reader, writer) = pipe_pair();
    let mut sink = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer)).unwrap();
    let mut stdout_open = true;
    let mut file = Some(Vec::new());
    let mut scheduling = SchedulingAccumulator::default();
    sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
    emit_pre_terminal_lines(&mut sink, &mut stdout_open, &mut file, 100, 1000);
    // Old order: snapshot first (the accumulator is still empty —
    // the auto-flush drops sit in the sink, uncollected), emit, and
    // only then flush.
    let evidence =
        terminal_evidence_for(scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64));
    let (_, _, tracer) = trace_fixture();
    emit_trace_terminal(
        &[],
        &tracer,
        &trace::evidence_line(&evidence, CapturePolicy::AggregateOnly),
        &mut sink,
        &mut stdout_open,
        &mut file,
    )
    .unwrap();
    let parked = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let reader = spawn_slow_sink_reader(reader, parked, Arc::clone(&done));
    flush_stdout(&mut sink, &mut stdout_open).unwrap();
    collect_sink_drops(&mut sink, &mut scheduling, &mut None, Instant::now());
    done.store(true, Ordering::SeqCst);
    drop(sink);
    let stdout_bytes = reader.join().unwrap();
    let file = file.unwrap();

    let record = parse_terminal_records(&file);
    let reported = record["scheduling"]["sink_dropped_bytes"].as_u64().unwrap();
    let missing = file.len() as u64 - stdout_bytes;
    assert_eq!(reported, 0, "old order must snapshot before any collect");
    assert!(
        missing - reported > 20_000,
        "fixture strands nothing: sensitivity guard is vacuous"
    );
}
