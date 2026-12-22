//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

/// Whether the finished capture ended with its owned target naturally
/// exited: only a proven exit (`Ok(true)`) counts. An unreadable pin —
/// notably `Interrupted` when a second signal lands in the readiness
/// poll — proves nothing and stays `false`, the same fail-closed reading
/// the engine uses for poll failures (`Engine::original_exited`); the
/// selection coverage invalidates instead of the error vetoing
/// settlement and publication, so teardown still publishes the report
/// it owes (SG-I7).
pub(super) fn finish_observation_natural_exit(
    end: CaptureEnd,
    observation: Result<bool, String>,
) -> bool {
    end == CaptureEnd::TargetExit && matches!(observation, Ok(true))
}

pub(super) fn finish_capture_error(
    error: ObserverFatal,
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    signals: &SignalState,
) -> anyhow::Error {
    // Seal-at-site: per-process fatal arms file their already-collected
    // evidence before propagating, so no settlement seal is needed here.
    let finish = match owned {
        Some(owned) => {
            let finish = owned.finish(engine, session, CaptureEnd::Error, signals);
            // The error path never reaches the terminal print: name the
            // handed-back survivor here, before the error surfaces.
            emit_stored_handoff_note(owned);
            finish
        }
        None => Ok(()),
    };
    let detach = session.detach_producers_driven(
        || signals.second_sigint_seen(),
        terminal_diagnostics().as_mut(),
    );
    combine_capture_failure(error.into_inner(), finish, detach)
}

/// A terminal discovery batch that degrades to a named gap: a poisoned
/// terminal batch must not suppress the report, whether the stop was a
/// signal, the child's own exit or the duration. The caller files the
/// gap through `note_gap` (the engine keeps the committed plan, and the
/// gap's truncation fails a strict lossless verdict) and the terminal
/// seal proceeds.
pub(super) fn seal_terminal_discovery_or_gap(
    mut note_gap: impl FnMut(),
    apply: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    match apply() {
        Ok(changed) => Ok(changed),
        Err(error) => {
            // A typed observer-fatal files the same named gap (named and
            // counted in the report), then propagates to the deferring
            // caller: terminal draining and publication still run from
            // partial state, and the fatal returns after publication so
            // the run exits nonzero. It is never degraded to a silent
            // gap-only outcome. Every other error degrades below exactly
            // as before.
            if error.is::<ObserverFatal>() {
                note_gap();
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal discovery hit an observer-wide failure; sealing the report from partial state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                return Err(error);
            }
            note_gap();
            emit_capture_diagnostic(&format!(
                "p11scope: terminal discovery failed; sealing the report from partial state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            // Earlier quanta in the same drain may already have committed
            // plan changes before this quantum failed: report changed so
            // the seal syncs to the engine's committed plan. Syncing an
            // unchanged plan is a harmless refresh.
            Ok(true)
        }
    }
}

/// Consume a terminal typed fatal after the gap flag: file the named
/// terminal-discovery-failure row when due (counted once), name the
/// fatal in the report, and hand the fatal back so the caller returns
/// it after publication. All three production seal sites (owned
/// handoff, profile drain, trace drain) route fatal propagation
/// through here, so none can skip the naming. Taking `ObserverFatal`
/// (not `anyhow::Error`) keeps untyped errors out of the defer path:
/// only a downcast-proven fatal is ever deferred past publication.
pub(super) fn terminal_discovery_fatal_after_gap(
    engine: &mut Engine,
    gap_due: bool,
    fatal: ObserverFatal,
) -> ObserverFatal {
    if gap_due {
        engine.note_terminal_discovery_failure();
    }
    engine.note_terminal_observer_fatal(&fatal);
    fatal
}

/// Seals a terminal read from the last good value when the final read
/// fails: on `Ok(value)` returns `(value, None)`; on `Err` with a last
/// good value, runs the caller's diagnostic (naming the failure and the
/// fallback) and returns `(last_good.clone(), Some(error))` — the caller
/// still seals from it, files its named gap, then returns the error to
/// exit nonzero. With no last good value there is nothing to seal from
/// and the error is returned.
pub(super) fn seal_terminal_or_last_good<T: Clone>(
    last_good: Option<&T>,
    acquired: Result<T>,
    diagnose: impl FnOnce(&anyhow::Error),
) -> Result<(T, Option<anyhow::Error>)> {
    match (acquired, last_good) {
        (Ok(value), _) => Ok((value, None)),
        (Err(error), Some(last)) => {
            diagnose(&error);
            Ok((last.clone(), Some(error)))
        }
        (Err(error), None) => Err(error),
    }
}

/// Keep the failure for the named gap and nonzero exit. Both the
/// last-good clone and the events-only seal lack a new acquisition, so
/// neither can prove a quiet watch through the stop.
pub(super) fn seal_terminal_snapshot(
    last_good: Option<&metrics::CaptureSnapshot>,
    acquired: Result<metrics::CaptureSnapshot>,
) -> (metrics::CaptureSnapshot, Option<anyhow::Error>) {
    match seal_terminal_or_last_good(last_good, acquired, |error| {
        emit_capture_diagnostic(&format!(
            "p11scope: terminal snapshot failed; sealing the report from the last good snapshot: {}",
            crate::render::escape_controls(&format!("{error:#}")),
        ));
    }) {
        Ok(pair) => pair,
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal snapshot failed with no last good snapshot; sealing the report with unknown aggregate counts: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            (metrics::CaptureSnapshot::empty(), Some(error))
        }
    }
}

/// Both trace health samples and the owned handoff use strict reads.
/// Keep the error for the gap and mark all cells unknown on failure.
pub(super) fn seal_trace_kernel(
    acquired: Result<metrics::KernelEvidence>,
    diagnose: impl FnOnce(&anyhow::Error),
) -> (metrics::KernelEvidence, Option<anyhow::Error>) {
    match acquired {
        Ok(kernel) => (kernel, None),
        Err(error) => {
            diagnose(&error);
            (metrics::KernelEvidence::unknown(), Some(error))
        }
    }
}

/// Reports a failure deferred past publication (an unusable capture
/// stdout the run degraded around): the sealed result stands, but the
/// run still exits nonzero naming what was degraded.
pub(super) fn combine_deferred_failure<T>(
    sealed: Result<T>,
    deferred: Option<anyhow::Error>,
) -> Result<T> {
    match (sealed, deferred) {
        (result, None) => result,
        (Ok(_), Some(deferred)) => Err(deferred),
        (Err(sealed), Some(deferred)) => Err(also_failed(deferred, sealed, "terminal publication")),
    }
}

/// A terminal provider-identity revalidation whose `fstat` itself failed
/// degrades to a named gap with fail-closed identity: the provider
/// counts as changed, the seal proceeds from partial state, and the
/// caller fails after publication so the run still exits nonzero. A
/// proven outcome — changed or not — keeps its existing path untouched.
pub(super) fn terminal_identity_or_gap(
    note_gap: impl FnOnce(),
    check: std::result::Result<bool, String>,
) -> Result<()> {
    match check {
        Ok(_) => Ok(()),
        Err(failure) => {
            note_gap();
            emit_capture_diagnostic(&format!(
                "p11scope: provider identity revalidation failed; sealing the report with the provider treated as changed: {}",
                crate::render::escape_controls(&failure),
            ));
            Err(anyhow::Error::msg(failure).context("revalidating pinned provider identity"))
        }
    }
}

/// Combines optional terminal errors into one, keeping every layer: `None`
/// when all succeeded, the single failure otherwise, `also_failed` chains
/// when several failed.
pub(super) fn combine_terminal_errors(
    errors: impl IntoIterator<Item = Option<anyhow::Error>>,
) -> Option<anyhow::Error> {
    let mut combined = None;
    for error in errors.into_iter().flatten() {
        combined = Some(match combined {
            None => error,
            Some(prior) => also_failed(prior, error, "terminal seal"),
        });
    }
    combined
}

/// The profile terminal's stored seal errors, in step order: the
/// snapshot read that fell back to the last good snapshot, the degraded
/// snapshot's own read error (a terminal that never acquired one), then
/// the pinned-identity check. A degraded snapshot coinciding with a
/// pinned failure keeps both, and a later publication failure combines
/// with all of them, so no failed step is dropped (data always).
pub(super) fn terminal_seal_errors(
    snapshot_error: Option<anyhow::Error>,
    snapshot: &metrics::CaptureSnapshot,
    pinned_error: Option<anyhow::Error>,
) -> Option<anyhow::Error> {
    let degraded_error = snapshot
        .terminal_error()
        .map(|error| anyhow::Error::msg(error.to_string()));
    combine_terminal_errors([snapshot_error, degraded_error, pinned_error])
}

/// Keeps the stored terminal seal errors alongside a later publication
/// failure, instead of the `?` dropping the stored ones: the combined
/// error names every failed step.
pub(super) fn terminal_publication_error(
    stored: Option<anyhow::Error>,
    error: anyhow::Error,
) -> anyhow::Error {
    match stored {
        None => error,
        Some(prior) => also_failed(prior, error, "terminal publication"),
    }
}

/// A marker probe is not wired in this slice, so the coordinator is told the
/// protected marker was never reached. ponytail: fixed `false` until the Gate B
/// protected-marker probe lands; swap for the real read then.
pub(super) fn marker_never_seen() -> impl Fn() -> std::result::Result<bool, String> {
    || Ok(false)
}

/// The coordinator's cancellation signal is the same stop flag the loops poll,
/// so an accepted stop is never slept through inside a bounded pause cycle.
pub(super) fn cancelled_by(
    interrupted: &SignalState,
) -> impl Fn() -> std::result::Result<bool, String> + '_ {
    move || Ok(interrupted.interrupted())
}

/// Writes the `-o` report — the same call whether the loop above it
/// exited because `--duration` elapsed or because SIGINT set
/// `interrupted`: finalization does not know or care which. Factored out
/// so that fact is directly testable without standing up a real attach session.
/// B2: the single `-o` writer. The report serializes section by section
/// from the production streamer (`serde_json::Value` implements
/// `Serialize`, so small test documents work too), never from a
/// materialized tree. Bytes are identical either way: the same pretty
/// formatter over the same key order.
pub(super) fn write_json_report(
    file: &mut std::fs::File,
    report: &impl serde::Serialize,
) -> Result<()> {
    #[cfg(test)]
    if let Some(n) = fault_seam::take_armed() {
        return write_json_report_seamed(file, report, n);
    }
    file.set_len(0).context("truncating profile output")?;
    file.seek(SeekFrom::Start(0))
        .context("seeking profile output")?;
    {
        let mut writer = std::io::BufWriter::new(&mut *file);
        serde_json::to_writer_pretty(&mut writer, report).context("writing profile output")?;
        writer.flush().context("writing profile output")?;
    }
    file.flush().context("flushing profile output")?;
    file.sync_all().context("syncing profile output")
}

/// Test-only seamed write: renders fully, captures the emitted bytes,
/// lands the first N in the temp, then fails with `ENOSPC`.
#[cfg(test)]
pub(super) fn write_json_report_seamed(
    file: &mut std::fs::File,
    report: &impl serde::Serialize,
    n: usize,
) -> Result<()> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let rendered = serde_json::to_vec_pretty(report).context("writing profile output")?;
    fault_seam::record_emitted(&rendered);
    file.set_len(0).context("truncating profile output")?;
    file.seek(SeekFrom::Start(0))
        .context("seeking profile output")?;
    let cutoff = n.min(rendered.len());
    file.write_all(&rendered[..cutoff])
        .context("writing profile output")?;
    fault_seam::record_landed(cutoff);
    Err(
        anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENOSPC))
            .context("writing profile output"),
    )
}

/// B2: the rescue `delivery` object, shared by the production rescue
/// streamer and the test marker below, so the two can never drift.
pub(super) fn delivery_value(failed_path: &Path, out_error: &anyhow::Error) -> serde_json::Value {
    serde_json::json!({
        "rescued_after_output_failure": failed_path.display().to_string(),
        "output_error": format!("{out_error:#}"),
    })
}

/// Marks a rescued report inside the document itself, so a consumer
/// holding stdout alone (stderr lost) can still tell it is a rescue and
/// which `-o` write failed. No existing top-level `errors`/`notes`/
/// `failure` field carries publication state — `functions[].errors`
/// counts PKCS#11 call errors, evidence counters name capture loss — so
/// the rescue adds a minimal top-level `delivery` object, absent on
/// healthy `-o` files. Publication metadata only: it never feeds
/// verdicts, shares, or completeness. See
/// `docs/schema/observed-profile-v3.md`.
/// Test-only rescue builder for the terminal-publication contracts: the
/// tests exercise the production publishers below with small `Value`
/// documents marked here, keeping `delivery_value` as the single owner
/// of the mark's shape.
#[cfg(test)]
pub(super) fn with_rescue_delivery_mark(
    json: &serde_json::Value,
    failed_path: &Path,
    out_error: &anyhow::Error,
) -> serde_json::Value {
    let mut rescued = json.clone();
    if let Some(object) = rescued.as_object_mut() {
        object.insert("delivery".into(), delivery_value(failed_path, out_error));
    }
    rescued
}

/// The `-o` write or commit failed, so the already-rendered JSON document
/// goes to stdout instead of being lost, after a stderr line naming the
/// failed path: one compact JSON document on its own line, marked inside
/// as a rescue with `delivery_value`, so it stays machine-separable even
/// when stderr is lost. Always returns the `-o` error (plus any rescue
/// failure), so the run still exits nonzero. Skipped when stdout already
/// closed (EPIPE): there is no second sink left to try. The rescue bytes
/// stream from the production section writer via `rescue_to_bytes`,
/// which builds the lane's streamer with its delivery mark and
/// serializes compact.
/// Memory exception: the rescue holds its whole compact document in one
/// `Vec<u8>` (envelope plus full compact bytes plus one section at peak),
/// not the stated envelope-plus-largest-section bound. Keeping one buffer
/// preserves "one line or nothing" on stdout; R5 still reports the
/// healthy bound only.
pub(super) fn fallback_streamed_report_to_stdout(
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    rescue_to_bytes: impl FnOnce(&mut Vec<u8>, &Path, &anyhow::Error) -> Result<(), serde_json::Error>,
    failed_path: &Path,
    out_error: anyhow::Error,
) -> anyhow::Error {
    if !*stdout_open {
        return out_error.context("stdout fallback unavailable: stdout is closed");
    }
    emit_capture_diagnostic(&format!(
        "p11scope: output {} failed: {out_error:#}; the JSON report follows on stdout",
        failed_path.display()
    ));
    let mut bytes = vec![b'\n'];
    if let Err(error) = rescue_to_bytes(&mut bytes, failed_path, &out_error) {
        return also_failed(
            out_error,
            anyhow::Error::msg(error),
            "stdout fallback serialization",
        );
    }
    bytes.push(b'\n');
    match write_stdout(stdout, stdout_open, &bytes).and_then(|()| flush_stdout(stdout, stdout_open))
    {
        Ok(()) => {
            if *stdout_open {
                out_error
            } else {
                out_error.context("stdout fallback unavailable: stdout closed while writing")
            }
        }
        Err(rescue_error) => also_failed(out_error, rescue_error, "stdout fallback write"),
    }
}

/// Commits a streamed `-o` report for terminal publication. A commit
/// the output layer already saved to the recovery dir becomes a typed
/// [`crate::output::CommitFailure`], so the publisher suppresses the
/// stdout rescue (the bytes are safe; a rescue would deliver twice).
/// Every other failure — a double failure (`capture lost`), a kept
/// temp, or a pre-commit write error — stays a plain message, and the
/// stdout rescue remains the last resort.
pub(super) fn commit_streamed_report(out_file: crate::output::AtomicFile) -> Result<()> {
    match out_file.commit_with_outcome() {
        Ok(()) => Ok(()),
        Err(failure) if failure.saved_to_recovery().is_some() => Err(anyhow::Error::new(failure)),
        Err(failure) => Err(anyhow::Error::msg(failure.into_message())),
    }
}

/// Writes one streamed `-o` report, recovering through the shared
/// saver when the temp write itself fails. THE write-or-recover choke
/// point for the streamed sites (terminal profile/metrics, handoff
/// profile/metrics): a temp-write failure otherwise bypasses recovery
/// even though the complete render sits in memory. Returns the sink
/// for the commit on success.
pub(super) fn write_streamed_report_with_recovery(
    mut out_file: crate::output::AtomicFile,
    streamed: &impl serde::Serialize,
) -> Result<crate::output::AtomicFile> {
    if let Err(error) = write_json_report(out_file.file(), streamed) {
        return Err(recover_failed_streamed_write(out_file, streamed, error));
    }
    Ok(out_file)
}

/// Saves a streamed report whose temp write failed: serializes the
/// complete in-memory document in the `-o` (pretty) shape directly
/// into a fresh recovery staging per chain root (bounded writer, no
/// whole-document `Vec`) and saves it with the write cause,
/// unmarked (it stands in for the `-o` file, not for a rescue).
/// Called only from `write_streamed_report_with_recovery`. Saved
/// captures travel typed (the rescue is suppressed, the caller
/// prints the line once); double failures stay plain (the rescue
/// remains the last resort).
pub(super) fn recover_failed_streamed_write(
    out_file: crate::output::AtomicFile,
    streamed: &impl serde::Serialize,
    error: anyhow::Error,
) -> anyhow::Error {
    let dest = out_file.path().to_path_buf();
    let saved = crate::output::save_serialized_report(&dest, streamed);
    drop(out_file);
    let failure =
        crate::output::commit_failure_for_recovery_save(&dest, format!("{error:#}"), saved);
    if failure.saved_to_recovery().is_some() {
        anyhow::Error::new(failure)
    } else {
        anyhow::Error::msg(failure.into_message())
    }
}

/// Whether an `-o` error already names a recovery-dir save: only the
/// typed [`crate::output::CommitFailure`] a streamed commit wraps,
/// never a string match — so only that path suppresses the rescue.
pub(super) fn commit_saved_to_recovery(out_error: &anyhow::Error) -> bool {
    out_error
        .downcast_ref::<crate::output::CommitFailure>()
        .is_some_and(|failure| failure.saved_to_recovery().is_some())
}

/// Terminal publication across its two sinks: the `-o` write runs even
/// when the live frame already hard-failed, and a failed `-o` write
/// rescues the rendered document to stdout — which carries display frames
/// only, never the JSON report, so the rescue is a new delivery, not a
/// duplicate — unless the output layer already saved the capture to the
/// recovery dir, which suppresses the rescue (no second stderr line, no
/// duplicate bytes). `frame_error` is the saved live-frame result (`None`
/// when no frame was due or it wrote); `write_out` performs the real `-o`
/// write plus atomic commit, and `rescue_to_bytes` streams the rescue
/// document. A rescued report still returns the `-o` error, so the run
/// exits nonzero; drops under stdout backpressure stay the caller's
/// `collect_sink_drops` accounting. B2: both sinks stream sections.
pub(super) fn publish_streamed_report_with_fallback<W, R>(
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out: Option<&Path>,
    write_out: W,
    rescue_to_bytes: R,
    frame_error: Option<anyhow::Error>,
) -> Result<()>
where
    W: FnOnce() -> Result<()>,
    R: FnOnce(&mut Vec<u8>, &Path, &anyhow::Error) -> Result<(), serde_json::Error>,
{
    let Some(out_path) = out else {
        return match frame_error {
            None => Ok(()),
            Some(error) => Err(error),
        };
    };
    match write_out() {
        Ok(()) => match frame_error {
            None => Ok(()),
            Some(error) => Err(error),
        },
        Err(out_error) => Err(match frame_error {
            Some(frame) => also_failed(out_error, frame, "terminal stdout frame"),
            // The output layer already saved this capture to the
            // recovery dir and printed its line: suppress the stdout
            // rescue (no second stderr line, no duplicate bytes).
            // Every other `-o` error still rescues — stdout is the
            // last resort after `capture lost`.
            None if commit_saved_to_recovery(&out_error) => out_error,
            None => fallback_streamed_report_to_stdout(
                stdout,
                stdout_open,
                rescue_to_bytes,
                out_path,
                out_error,
            ),
        }),
    }
}

/// Terminal publication with sink-drop accounting: the `-o` write plus
/// the stdout rescue above, then the post-publish drain. The drain must
/// run even when publication fails, and a rescue shed under backpressure
/// must surface in the returned error (the JSON is already sealed).
pub(super) fn publish_streamed_report_with_drop_accounting<W, F, R>(
    sink: &mut crate::sink::SinkWriter<W>,
    stdout_open: &mut bool,
    scheduling: &mut SchedulingAccumulator,
    out: Option<&Path>,
    write_out: F,
    rescue_to_bytes: R,
    frame_error: Option<anyhow::Error>,
) -> Result<()>
where
    W: Write + std::os::fd::AsRawFd,
    F: FnOnce() -> Result<()>,
    R: FnOnce(&mut Vec<u8>, &Path, &anyhow::Error) -> Result<(), serde_json::Error>,
{
    let published = publish_streamed_report_with_fallback(
        sink as &mut dyn Write,
        stdout_open,
        out,
        write_out,
        rescue_to_bytes,
        frame_error,
    );
    let drops = collect_sink_drops(sink, scheduling, &mut None, Instant::now());
    match published {
        Ok(()) => Ok(()),
        Err(error) => {
            if drops.dropped_bytes > 0 {
                Err(error.context(format!(
                    "stdout fallback shed {} bytes in {} flush timeouts under backpressure",
                    drops.dropped_bytes, drops.timeouts
                )))
            } else {
                Err(error)
            }
        }
    }
}

/// Emits `LOST n events` when the ring buffer's loss counter has grown
/// since the last report — mandatory whenever it is nonzero, so a trace
/// that dropped events never ends silently.
pub(super) fn report_trace_loss<W: Write>(
    session: &Session,
    last_reported_loss: &mut u64,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<()> {
    report_trace_loss_with(
        || metrics::kernel_evidence_with_gaps(session),
        last_reported_loss,
        stdout,
        stdout_open,
        out_file,
    )?;
    Ok(())
}

/// One evidence read becomes one loss report: exact ring loss emits the
/// level-triggered LOST line, and every unread cell rides the returned
/// typed unknown bitmask (`LEGACY_UNKNOWN_*`). An unread ring cell keeps
/// the last report instead of failing — the next exact tick self-heals —
/// so only a missing map or a sink error ends the capture.
pub(super) fn report_trace_loss_with<W: Write>(
    read: impl FnOnce() -> Result<metrics::KernelEvidence>,
    last_reported_loss: &mut u64,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<u64> {
    let evidence = read()?;
    let unknown = evidence.unknown_cells;
    if let Ok(lost) = metrics::ring_loss_from_evidence(&evidence)
        && lost > *last_reported_loss
    {
        if let Some(line) = trace::lost_line(lost) {
            emit_trace_line(&line, stdout, stdout_open, out_file)?;
        }
        *last_reported_loss = lost;
    }
    Ok(unknown)
}

/// Evidence built from the plan (skips, aliases, surface/vendor gaps), the
/// session (attach failures, object-capture status), the current reports
/// (in-flight count), and (profile mode only — always 0 in metrics mode)
/// the ring-buffer/semantic gap counters. Calls `.verdict()` itself before
/// returning, so callers must not call it again. `reload_ledger` hands over
/// the capture's staged disclosure ledger for the B17 projection (`None`
/// without a producer — the profile loops stage no semantic lane, so the
/// key stays absent there).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evidence_for(
    engine: &Engine,
    facts: render::CaptureFacts,
    attached_probes: usize,
    dynamic_per_offset_attached: bool,
    multi_attached: bool,
    attach_backend: render::AttachBackendEvidence,
    object_capture: render::ObjectCaptureEvidence,
    attach_failures: &[(u32, String)],
    reports: &[metrics::SlotReport],
    kernel_evidence: metrics::KernelEvidence,
    tracking_evidence: process::TrackingEvidence,
    malformed_records: u64,
    state: &semantics::State,
    provider_changed: bool,
    include_selection: bool,
    pause: crate::discovery::pause::PauseCounters,
    pause_engine_incomplete_retirements: u64,
    pause_refusal: Option<PauseRefusal>,
    child_still_running: Option<bool>,
    capture_tracking_degraded: bool,
    scheduling: render::SchedulingEvidence,
    uretprobe_override: Option<render::UretprobeOverride>,
    handoff_child_pid: Option<u32>,
    reload_ledger: Option<&InventoryCoordinator<OsProcessSource>>,
    unpublished_mechanisms: u64,
) -> render::Evidence {
    let semantic = state.semantic_evidence();
    // The frozen consumer map (plan Task 8 Step 2), in one place:
    //  * metrics and function attribution read the capture aggregate owners
    //    that `reports` already carries;
    //  * semantic attachment decisions read the active topology, which is
    //    `engine.plan()` and is deliberately NOT what evidence is built from;
    //  * final evidence, discovery, and the module heading read the sanitized
    //    capture facts below;
    //  * the coordinator's fields come only from its own finite aggregate.
    // Loader and pause identities are discarded before this point: nothing in
    // `facts` or `pause` can name a process, a path, or a proof.
    let plan = engine.plan();
    let mut scheduling = scheduling;
    scheduling.discovery_deferrals = engine.discovery_deferrals();
    // Internal-only, stderr-only, `skip-attribution` builds only: which site
    // raised each record the document is about to publish.
    attribution::report(&plan.skipped);
    let [
        discovery_ring_loss,
        discovery_state_failures,
        discovery_read_failures,
        discovery_truncated,
    ] = facts.discovery_losses();
    let pause_status = pause.status();
    let pid_descendant_gaps = engine.pid_descendant_gaps();
    let pid_descendant_gaps_admitted = engine.pid_descendant_gaps_admitted();
    let (member_stop_attached, member_stop_unattached) = engine.member_stop_coverage();
    let mut interface_selection = if include_selection {
        engine.interface_selection()
    } else {
        Default::default()
    };
    if pid_descendant_gaps > 0 {
        interface_selection.mark_descendant_gap();
    }
    let mut ev = render::Evidence {
        table_entries: facts.table_entries(),
        slots: facts.slots(),
        active_slots: facts.active_slots(),
        attached_probes,
        attach_failures: attach_failures
            .iter()
            .map(|(_, msg)| render::escape_controls(msg).into_owned())
            .collect(),
        aliased: plan
            .slots
            .iter()
            .filter(|s| s.aliased)
            .map(|s| s.names.clone())
            .collect(),
        skipped: plan
            .skipped
            .iter()
            .map(render::capture_skipped_out)
            .chain(
                engine
                    .table_gap_backstop_skips()
                    .iter()
                    .map(render::capture_skipped_out),
            )
            .collect(),
        discovery_retry_classes: engine.discovery_retry_classes(),
        pin_omission_notes: engine.settled_pin_omission_notes().to_vec(),
        semantic_unverified_slots: plan.semantic_unverified_slot_count(),
        in_flight_at_end: reports.iter().map(|r| r.in_flight).sum(),
        surfaces: plan.surfaces.clone(),
        vendor_interfaces: plan.vendor_interfaces,
        interface_list: plan.interface_list.clone(),
        event_loss: kernel_evidence.ring_loss,
        coverage_retired_slots: engine.coverage_retired_slots(),
        start_insert_failures: kernel_evidence.start_insert_failures,
        unmatched_returns: kernel_evidence.unmatched_returns,
        rv_update_failures: kernel_evidence.rv_update_failures,
        abi_refusals: kernel_evidence.abi_refusals,
        nest_suppressed: kernel_evidence.nest_suppressed,
        nest_untracked: kernel_evidence.nest_untracked,
        cgroup_scope_failures: kernel_evidence.cgroup_scope_failures,
        semantic_capture_failures: kernel_evidence.semantic_capture_failures
            + semantic.semantic_capture_failures,
        unregistered_mechanisms: kernel_evidence.unregistered_mechanisms,
        unpublished_mechanisms,
        template_tail_failures: kernel_evidence.template_tail_failures,
        process_tracking_fallbacks: tracking_evidence.fallbacks,
        process_tracking_failures: tracking_evidence
            .failures
            .saturating_add(u64::from(capture_tracking_degraded)),
        process_tracking_evictions: tracking_evidence.evictions,
        state_reconciliations: semantic.state_reconciliations,
        session_cancel_ambiguities: semantic.session_cancel_ambiguities,
        session_cancel_unknown_flags: semantic.session_cancel_unknown_flags,
        operation_state_imports: semantic.operation_state_imports,
        auth_state_ambiguities: semantic.auth_state_ambiguities,
        async_target_failures: semantic.async_target_failures,
        async_orphans: semantic.async_orphans,
        async_duplicates: semantic.async_duplicates,
        async_evictions: semantic.async_evictions,
        fork_state_ambiguities: semantic.fork_state_ambiguities,
        semantic_key_budget: state.key_limit(),
        semantic_state_drops: semantic.semantic_state_drops,
        mechanism_id_overflow: semantic.mechanism_id_overflow,
        unregistered_standard_layout_mechanisms: semantic.unregistered_standard_layout_mechanisms,
        standard_layout_slots: plan.standard_layout_slot_count(),
        standard_layout_evidence: plan
            .standard_layout_evidence()
            .into_iter()
            .map(str::to_string)
            .collect(),
        semantic_history_drops: semantic.semantic_history_drops,
        pending_at_end: state.pending_at_end(),
        malformed_records,
        orphan_ops: state.orphan_ops(),
        unmatched_closes: state.unmatched_closes(),
        shape_decode_failures: state.shape_decode_failures(),
        shape_decode_total_failures: state.total_shape_decode_failures(),
        templates_truncated: state.templates_truncated(),
        provider_changed,
        attach_gap_ms: facts.attach_gap_ms(),
        pause: match pause_status {
            PauseStatus::None => "none",
            PauseStatus::Sigstop => "sigstop",
            PauseStatus::Partial => "partial",
        },
        pause_attempts: pause.attempts,
        pause_confirmed: pause.confirmed,
        pause_partial: pause.partial,
        pause_unavailable: pause.unavailable,
        pause_engine_incomplete_retirements,
        pause_refused: pause_refusal.map(PauseRefusal::name),
        // Set only by `apply_snapshot_failure` from the terminal
        // snapshot: `evidence_for` never sees a degraded read.
        snapshot_failure: None,
        child_still_running,
        // Run-only like the child flag beside it: `Some` exactly when an
        // owned context exists, carrying the measured survivor count.
        run_tree_handed_back: child_still_running.map(|_| engine.run_tree_handed_back()),
        ring_accounting: render::RingAccountingEvidence::from_readings(
            &facts.ring_readings(),
            kernel_evidence.ring_loss,
        ),
        discovery_ring_loss,
        discovery_state_failures,
        discovery_read_failures,
        discovery_truncated,
        task_uprobe_link_losses: facts.task_uprobe_link_losses(),
        kernel_control: kernel_evidence.control.evidence(),
        loader_discovery: facts.loader_discovery(),
        interface_selection,
        attach_mechanisms: if include_selection {
            attach_mechanisms(attached_probes, dynamic_per_offset_attached, multi_attached)
        } else {
            Vec::new()
        },
        attach_backend,
        object_capture,
        exit_rescans: engine.exit_rescan_evidence(),
        pid_descendant_gaps,
        pid_descendant_gaps_admitted,
        member_stop_attached,
        member_stop_unattached,
        multi_rebuild_gaps: engine.multi_rebuild_gaps(),
        learned_staged_files: engine.learned_staged_files(),
        learned_event_loss: engine.learned_event_loss(),
        learned_cap_skipped: engine.learned_cap_skipped(),
        learned_proof_gaps: engine.learned_proof_gaps(),
        // 6.14 Option B: `None` unless extensive mode armed; the JSON
        // key is then omitted, never null.
        gap_exe_hints: engine.gap_exe_hints().copied(),
        // 7.10b: `None` unless the PID consumer armed; the JSON key
        // is then omitted, never null.
        target_exec_hints: engine.target_exec_hints(),
        // B17: the staged disclosure ledger projects post-hoc below;
        // captures without one keep the key absent, never zero.
        instance_reload_not_excluded: None,
        // Design §5.7: a live-learned attach key is protected only inside a
        // confirmed pause owner's window. An unaccounted debug-state hit is
        // what says a live window happened at all: hits whose records
        // resolved benignly loaded nothing the capture could have missed
        // calls through. The design forbids publishing a count, so this
        // only gates the verdict.
        // A manifest getter's table attaches after the getter returned it,
        // a window no pause covers (`run` pauses at loader hits only).
        unprotected_live_windows: usize::from(
            (facts.loader_discovery().hits > facts.loader_discovery().benign_hits
                && pause_status != PauseStatus::Sigstop)
                || engine.getter_manifest_active(),
        ),
        module_unresolved_slots: reports
            .iter()
            .filter(|report| report.module_unresolved)
            .count(),
        module_unresolved_counted_slots: metrics::counted_without_provider(reports),
        discovery: facts.discovery().clone().with_export_gap(&plan.skipped),
        scheduling,
        stop_quiescence: Default::default(),
        drain_proven: false,
        verdict_detail: render::VERDICT_CONCRETE_GAP,
        gap_classes: render::GapClasses::default(),
        stdout_data_sink: false,
        trace_truncated: false,
        uretprobe_override,
        handoff_child_pid,
        pid_namespace: crate::pidns::PidNamespaceEvidence::of(crate::pidns::numbering()),
        container_only_view: crate::pidns::container_only_warning_live(crate::pidns::numbering())
            .is_some(),
        p11scope_env: render::snapshot_process_env(),
        completeness: "UNKNOWN",
    };
    // B17 lane-backed producer: project the staged disclosure ledger
    // the capture handed over (`None` without a producer — the
    // profile loops stage no semantic lane, so the key stays absent
    // there). Profile-lane only: shares and verdicts never read it.
    ev.instance_reload_not_excluded =
        reload_ledger.and_then(|ledger| ledger.reload_not_excluded_evidence());
    // v0.7.2 metrics disclosure (controller ruling, option B): the
    // metrics lane never arms file learning, so providers mapped
    // only by short-lived processes that exited before any scan
    // examined them are never attached there. One typed scope row
    // names the mode gap when the capture actually lost
    // short-lived processes; profile and trace learn (with their
    // own rows) and owned runs learn from their own tree, so
    // neither owes this row. Mid-run admissions scanned their
    // mappers and attached their providers through the scan, so
    // the row files only for the never-observed remainder (gaps
    // past admitted): an all-admitted capture still reads PARTIAL
    // through the gap cause (pre-admission life is unobserved)
    // but files no scope row. Filed before the verdict so the
    // `skipped` cause carries it like every other named gap.
    // Processes whose memory re-scan failed while they exited: one
    // public record per distinct public form (the counts ride in
    // `exit_rescans`), filed before the verdict like every named gap.
    for skipped in engine.exit_rescan_skips() {
        let out = render::capture_skipped_out(&skipped);
        if !ev.skipped.contains(&out) {
            ev.skipped.push(out);
        }
    }
    if !include_selection
        && pid_descendant_gaps > pid_descendant_gaps_admitted
        && !engine.is_owned_run()
    {
        ev.skipped.push(render::capture_skipped_out(
            &crate::discovery::scan::Skipped {
                subject: render::METRICS_SHORT_LIVED_SUBJECT.into(),
                reason: render::METRICS_SHORT_LIVED_REASON.into(),
            },
        ));
    }
    ev.verdict_with_selection(include_selection);
    ev
}

/// Exercise the real capture projection from a retained Engine test route.
/// The route owns discovery, links and gap history; this adapter adds no gap fact.
#[cfg(test)]
pub(crate) fn physical_gap_public_evidence_for_test(engine: &Engine) -> [serde_json::Value; 3] {
    let state = semantics::State::new(engine.plan());
    let evidence = evidence_for(
        engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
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
        false,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );
    let mut capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let profile = render::profile_json(
        &[],
        render::VersionedEvidence::wrap(&evidence),
        &state,
        &capture,
        false,
    )["evidence"]
        .clone();
    capture.policy = CapturePolicy::AggregateOnly;
    let metrics = render::json(&[], &evidence, &capture, false)["evidence"].clone();
    let trace = serde_json::from_str(
        trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
            .strip_prefix("EVIDENCE ")
            .expect("public terminal evidence"),
    )
    .expect("valid public terminal evidence");
    [profile, metrics, trace]
}

pub(super) fn attach_mechanisms(
    attached_probes: usize,
    dynamic_per_offset_attached: bool,
    multi_attached: bool,
) -> Vec<&'static str> {
    // Sorted to match the capture oracle (`mechanisms == sorted(set)`):
    // static singles and perf-attached dynamic loader/export probes
    // report "per-offset"; static multi group links and multi-attached
    // dynamic probes report "uprobe-multi".
    let mut mechanisms = Vec::new();
    if (attached_probes > 0 && !multi_attached) || dynamic_per_offset_attached {
        mechanisms.push("per-offset");
    }
    if multi_attached {
        mechanisms.push("uprobe-multi");
    }
    mechanisms
}

/// `SystemTime` → an RFC3339-ish UTC timestamp, no `chrono` dependency.
/// Civil-from-days conversion per Howard Hinnant's `civil_from_days`.
pub(super) fn fmt_rfc3339(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}
