//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs

use super::*;

/// One categorical I/O kind word for a run-tree gap reason: names the
/// denial class, never a path.
pub(super) fn io_kind_word(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::PermissionDenied => "permission denied",
        std::io::ErrorKind::NotFound => "not found",
        std::io::ErrorKind::ReadOnlyFilesystem => "read-only filesystem",
        std::io::ErrorKind::AlreadyExists => "already exists",
        _ => "I/O error",
    }
}

/// One run-tree degradation diagnostic: the failed step plus the I/O kind
/// when the failure carries one, always ending in the honest scope.
/// Diagnostics-only — the report keeps the finite
/// `RUN_TREE_DEGRADED` reason while this line carries the detail.
pub(super) fn run_tree_gap_reason(step: &str, error: &anyhow::Error) -> String {
    match error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind)
    {
        Some(kind) => format!(
            "{step} ({}); {}",
            io_kind_word(kind),
            crate::report_reasons::RUN_TREE_DEGRADED
        ),
        None => format!(
            "{step}; {}",
            crate::report_reasons::RUN_TREE_DEGRADED
        ),
    }
}

/// Builds the owned capture scope from a placed run cgroup: the cgroup
/// scope with the active group on success, else the exact child PID
/// with the finite scope-build gap reason and the group retired for
/// cleanup-only (it still holds the placed child, so dropping it here
/// would leak the directory: the removal fails on the nonempty dir and
/// nobody retries after the reap). The failed step prints on stderr;
/// the report keeps the finite vocabulary.
pub(super) fn run_tree_scope_or_exact(
    child_pid: u32,
    group: crate::scope::RunCgroup,
) -> (
    Scope,
    Option<crate::scope::RunCgroup>,
    Option<crate::scope::RunCgroup>,
    Option<String>,
) {
    match crate::scope::capture_cgroup(group.path()) {
        Ok(scope) => (scope, Some(group), None, None),
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: {}",
                run_tree_gap_reason("the run cgroup is not a usable scope", &error)
            ));
            (
                Scope::Pid(child_pid),
                None,
                Some(group),
                Some(crate::report_reasons::RUN_TREE_DEGRADED.to_string()),
            )
        }
    }
}

/// Whether a run-tree discovery keeps its cgroup scope: the held
/// child must have a live member view after discovery, or the run
/// would capture an empty tree believing it is the command. Only a
/// cgroup scope with no live view degrades (exact-PID scopes never
/// consult discovery membership); the caller drops the group,
/// re-discovers the exact child, and files the finite gap.
pub(super) fn run_tree_unretained_gap(scope: &Scope, retained: bool) -> Option<&'static str> {
    if matches!(scope, Scope::Cgroup { .. }) && !retained {
        Some(crate::report_reasons::RUN_TREE_DEGRADED)
    } else {
        None
    }
}

/// Turns a run-end membership read into the published fact and gap: the
/// survivor count when measured, a finite handed-back gap above zero,
/// and a fail-closed gap when the membership itself could not be read.
/// The count rides beside the reason in `run_tree_handed_back`.
pub(super) fn run_tree_survivors_gap(read: std::io::Result<u64>) -> (Option<u64>, Option<String>) {
    match read {
        Ok(0) => (Some(0), None),
        Ok(survivors) => (
            Some(survivors),
            Some(crate::report_reasons::RUN_TREE_SURVIVORS.to_string()),
        ),
        Err(_) => (
            None,
            Some(crate::report_reasons::RUN_TREE_MEMBERSHIP_UNKNOWN.to_string()),
        ),
    }
}

pub(super) fn terminal_trace_count_line(
    reports: &[metrics::SlotReport],
    tracer: &trace::Tracer,
) -> String {
    trace::count_evidence_line(reports, tracer.raw_calls())
}

pub(super) fn emit_trace_terminal<W: Write>(
    reports: &[metrics::SlotReport],
    tracer: &trace::Tracer,
    evidence_line: &str,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<()> {
    emit_trace_line(
        &terminal_trace_count_line(reports, tracer),
        stdout,
        stdout_open,
        out_file,
    )?;
    emit_trace_line(evidence_line, stdout, stdout_open, out_file)
}

/// Byte-exact terminal sink total: the `-o` file's EVIDENCE record must
/// report exactly the bytes the file holds that stdout lacks. That is the
/// counted sink drops, plus the file/stdout EVIDENCE-record length delta
/// (the two records can differ by the terminal flush's own drops, which
/// shifts the digit width at a decimal boundary). `file_line_len` renders
/// the file record's length for a candidate total; the iteration only ever
/// grows (record length never shrinks as the total grows) within a range
/// bounded by the digit width, so it settles in a couple of rounds.
pub(super) fn resolve_terminal_sink_total(
    counted: u64,
    stdout_line_len: usize,
    mut file_line_len: impl FnMut(u64) -> usize,
) -> u64 {
    let mut total = counted;
    for _ in 0..64 {
        let file_len = file_line_len(total);
        let next = counted.saturating_add((file_len as u64).saturating_sub(stdout_line_len as u64));
        if next == total {
            break;
        }
        total = next;
    }
    total
}

/// Terminal trace records with byte-exact sink accounting (F3). The
/// evidence snapshot the caller took already counts every pre-terminal
/// drop (the terminal closure flushes before snapshotting); this emits
/// the terminal records, flushes them, and finalizes the `-o` file's
/// EVIDENCE record AFTER that flush, so it accounts the terminal drops
/// too. The stdout copy keeps the pre-flush count — stdout under loss is
/// best-effort, and a record cannot report its own delivery fate — while
/// the file copy resolves the exact file/stdout byte difference. Without
/// drops both copies report identical drop counts.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_trace_terminal_accounted<W: Write + FinishReportStream>(
    evidence: &mut render::Evidence,
    policy: CapturePolicy,
    trace_limit: u64,
    trace_limit_explicit: bool,
    reports: &[metrics::SlotReport],
    tracer: &trace::Tracer,
    scheduling: &mut SchedulingAccumulator,
    stdout: &mut crate::sink::SinkWriter<crate::sink::StdoutInner>,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    stdout_is_file: bool,
    verbosity: crate::cli::TextVerbosity,
) -> Result<()> {
    // A stdout that fails for good is closed and remembered: the `-o` file
    // still gets every terminal record, and the failure is returned after.
    let mut stdout_error = None;
    let mut to_stdout = |result: Result<()>, open: &mut bool| {
        if let Err(error) = result {
            *open = false;
            stdout_error.get_or_insert(error);
        }
    };
    let written = (|| -> Result<()> {
    if evidence.trace_truncated {
        let line = trace::truncated_line(trace_limit, trace_limit_explicit);
        to_stdout(
            emit_trace_line(&line, stdout, stdout_open, &mut None::<std::io::Sink>),
            stdout_open,
        );
        emit_trace_line(&line, &mut std::io::sink(), &mut true, out_file)?;
    }
    // The stdout terminal records (COUNT plus, under -v or -o -, the
    // pre-flush EVIDENCE copy) go through the shared terminal emitter,
    // best-effort under loss; the file receives COUNT now and its
    // finalized EVIDENCE record after the terminal flush below. Default
    // stdout stays concise: the multi-kilobyte EVIDENCE blob rides the
    // `-o` file (and `-v` stdout), never default stdout — except `-o -`,
    // where stdout IS the file.
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    let emit_evidence = verbose || stdout_is_file;
    let stdout_line = emit_evidence.then(|| {
        trace::evidence_line_with_caller_overflow(evidence, policy, tracer.caller_reasons())
    });
    // Trailing newline included: a withheld line contributes zero bytes,
    // so the file record below counts the whole line as stdout-missing.
    let stdout_line_len = stdout_line.as_ref().map_or(0, |line| line.len() + 1);
    let records = match stdout_line.as_deref() {
        Some(line) => emit_trace_terminal(
            reports,
            tracer,
            line,
            stdout,
            stdout_open,
            &mut None::<std::io::Sink>,
        ),
        None => emit_trace_line(
            &terminal_trace_count_line(reports, tracer),
            stdout,
            stdout_open,
            &mut None::<std::io::Sink>,
        ),
    };
    to_stdout(records, stdout_open);
    {
        let mut discard = std::io::sink();
        let mut discard_open = true;
        emit_trace_line(
            &terminal_trace_count_line(reports, tracer),
            &mut discard,
            &mut discard_open,
            out_file,
        )?;
    }
    // Fresh budget for the terminal records: the pre-terminal flush may
    // have spent the tick's. Bounded like every flush (and prompt under
    // cancellation), so the records still get a delivery chance.
    stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
    to_stdout(flush_stdout(stdout, stdout_open), stdout_open);
    collect_sink_drops(stdout, scheduling, &mut None, crate::clock::now());
    // Refresh from the accumulator — the profile terminal does the same.
    evidence.scheduling = scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    // F-4: the terminal flush's own drops landed after the verdict. Judge the
    // record and the returned evidence on the final data accounting. With `-o`
    // stdout is display only, so this never changes the file record's
    // length and the byte-exact total below stays exact. The verdict judges
    // the data bytes only: the human tail below is display, and its drops
    // must never gate PARTIAL.
    evidence.settle_terminal();
    // The human tail, after the machine records: totals, one coverage
    // line, and the `-v` hint in default text. Its stdout copy flushes
    // with the terminal bytes so the file record's total below stays
    // byte-exact; its file copy lands after the file EVIDENCE so COUNT
    // still immediately precedes EVIDENCE there.
    let tail = trace::terminal_summary(
        &crate::provider_sum::ProviderSum::of_rows(reports, &evidence.discovery.modules),
        evidence,
        verbosity,
        tracer.caller_reasons(),
    );
    for line in &tail {
        let written = emit_trace_line(line, stdout, stdout_open, &mut None::<std::io::Sink>);
        to_stdout(written, stdout_open);
    }
    stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
    to_stdout(flush_stdout(stdout, stdout_open), stdout_open);
    collect_sink_drops(stdout, scheduling, &mut None, crate::clock::now());
    // Refresh again — now including the tail's own drops — then resolve
    // the file record's exact total: counted drops plus any file/stdout
    // record-length delta from the terminal flushes' own drops.
    evidence.scheduling = scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    let counted = evidence.scheduling.sink_dropped_bytes;
    let total = resolve_terminal_sink_total(counted, stdout_line_len, |candidate| {
        evidence.scheduling.sink_dropped_bytes = candidate;
        trace::evidence_line_with_caller_overflow(evidence, policy, tracer.caller_reasons()).len()
            + 1
    });
    evidence.scheduling.sink_dropped_bytes = total;
    if let Some(file) = out_file.as_mut() {
        writeln!(
            file,
            "{}",
            trace::evidence_line_with_caller_overflow(evidence, policy, tracer.caller_reasons())
        )
        .context("writing trace output file")?;
        file.flush().context("flushing trace output file")?;
    }
    {
        let mut discard = std::io::sink();
        let mut discard_open = true;
        for line in &tail {
            emit_trace_line(line, &mut discard, &mut discard_open, out_file)?;
        }
    }
    // The stream ends here: an explicit checked finish, so a final
    // tail failure saves through the typed routine instead of dying
    // silently in the destructor. Covers both terminal callers.
    if let Some(file) = out_file.as_mut() {
        file.finish().context("finishing trace output file")?;
    }
    Ok(())
    })();
    match (written, stdout_error) {
        (written, None) => written,
        (Ok(()), Some(stdout)) => Err(stdout),
        (Err(file), Some(stdout)) => Err(also_failed(stdout, file, "trace output file")),
    }
}

/// Prints (and, if given, appends to the `-o` file) every rendered line.
pub(super) fn emit_trace_line<W: Write>(
    line: &str,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<()> {
    write_stdout(stdout, stdout_open, format!("{line}\n").as_bytes())?;
    if let Some(f) = out_file {
        writeln!(f, "{line}").context("writing trace output file")?;
    }
    Ok(())
}

pub(super) fn write_stdout(writer: &mut dyn Write, open: &mut bool, bytes: &[u8]) -> Result<()> {
    if !*open {
        return Ok(());
    }
    match writer.write_all(bytes) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            *open = false;
            Ok(())
        }
        Err(error) => Err(error).context("writing stdout"),
    }
}

/// How the profile live display reaches stdout (M-10). On a terminal every
/// frame clears the screen and redraws. Anywhere else (systemd, `nohup`,
/// `> file`, a pipe) a redraw is noise — one full ANSI frame per drain
/// interval, and, into a slow reader, display backpressure — so nothing is
/// written per frame and the final frame is written once, as plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LiveDisplay {
    pub(super) terminal: bool,
}

impl LiveDisplay {
    /// An owned run never clears: the child's own output shares the
    /// terminal, so per-frame redraws are suppressed and the final
    /// frame prints once, as plain text.
    pub(super) fn for_capture(owned: bool) -> Self {
        use std::io::IsTerminal as _;
        Self {
            terminal: !owned && std::io::stdout().is_terminal(),
        }
    }

    /// The bytes one frame writes, or `None` for no write at all.
    pub(super) fn frame_bytes(self, frame: &str, final_frame: bool) -> Option<String> {
        if self.terminal {
            Some(format!("\x1b[2J\x1b[H{frame}"))
        } else if final_frame {
            Some(frame.to_string())
        } else {
            None
        }
    }
}

pub(super) fn buffered_sink<W: Write>(writer: W) -> std::io::BufWriter<W> {
    std::io::BufWriter::with_capacity(crate::sink::SINK_BUFFER_BYTES, writer)
}

/// A stall note is due when this window dropped bytes and no note fired in
/// the last five seconds.
pub(super) fn sink_note_due(
    drops: &crate::sink::SinkDrops,
    last_note: Option<Instant>,
    now: Instant,
) -> bool {
    drops.timeouts > 0
        && last_note
            .is_none_or(|noted| now.saturating_duration_since(noted) >= Duration::from_secs(5))
}

/// Drains a tick's sink drops into the accumulator and notes sustained
/// stalls on stderr (throttled): stdout's own evidence line is
/// best-effort under backpressure, so the note is the fallback record.
/// Returns the drained drops so terminal publication can name a rescue
/// shed in its error (the JSON is already sealed by then).
pub(super) fn collect_sink_drops<W: Write + std::os::fd::AsRawFd>(
    sink: &mut crate::sink::SinkWriter<W>,
    acc: &mut SchedulingAccumulator,
    last_note: &mut Option<Instant>,
    now: Instant,
) -> crate::sink::SinkDrops {
    let drops = sink.take_drops();
    acc.note_sink_drops(&drops);
    if sink_note_due(&drops, *last_note, now) {
        *last_note = Some(now);
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: stdout stalled; dropped {} bytes in {} flush timeouts (policy {})",
            drops.dropped_bytes,
            drops.timeouts,
            crate::render::SINK_POLICY_BOUNDED_WAIT_DROP,
        ));
    }
    drops
}

pub(super) fn flush_stdout(writer: &mut dyn Write, open: &mut bool) -> Result<()> {
    if !*open {
        return Ok(());
    }
    match writer.flush() {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            *open = false;
            Ok(())
        }
        Err(error) => Err(error).context("flushing stdout"),
    }
}

pub(super) fn emit_bounded_trace_event<W: Write, F: FnOnce() -> String>(
    remaining: &mut Option<u64>,
    render: F,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> (bool, Option<anyhow::Error>) {
    if matches!(*remaining, Some(0)) {
        return (false, None);
    }
    let line = render();
    let error = emit_trace_line(&line, stdout, stdout_open, out_file).err();
    if error.is_none()
        && let Some(remaining) = remaining.as_mut()
    {
        *remaining = (*remaining).saturating_sub(1);
    }
    (true, error)
}

/// One profile poll: `Some(quantum)` on the live ring, `None` once the
/// producers are detached and the drain is finite. Returns the per-poll
/// malformed delta from the retained drain.
pub(super) fn select_and_drain_events<C, T>(
    context: &mut C,
    select: impl FnOnce(&C) -> Option<usize>,
    drain: impl FnOnce(&mut C, Option<usize>) -> Result<T>,
) -> Result<T> {
    let quantum = select(context);
    drain(context, quantum)
}

/// Per-tick readiness budgets (Task 3.1 repair): finite records plus wall
/// time, so a hot ring yields to duration/signal checks, discovery, maps,
/// and frames instead of draining unboundedly.
pub(crate) const DRAIN_TICK_MAX_RECORDS: usize = 16384;

pub(crate) const DRAIN_TICK_WALL: Duration = Duration::from_millis(50);
