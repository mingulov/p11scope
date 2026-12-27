//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs
//! Writes the final report: streamed output, its recovery copy and its delivery.

use super::*;

/// Writes the `-o` report — the same call whether the loop above it
/// exited because `--duration` elapsed or because SIGINT set
/// `interrupted`: finalization does not know or care which. Factored out
/// so that fact is directly testable without standing up a real attach session.
/// B2: the single `-o` writer. The report serializes section by section
/// from the production streamer (`serde_json::Value` implements
/// `Serialize`, so small test documents work too), never from a
/// materialized tree. Bytes are identical either way: the same pretty
/// formatter over the same key order.
///
/// Private on purpose: production reaches it only through
/// [`write_streamed_report_with_recovery`].
fn write_report_file(file: &mut std::fs::File, report: &impl serde::Serialize) -> Result<()> {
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

#[cfg(test)]
pub(super) fn write_json_report(
    file: &mut std::fs::File,
    report: &impl serde::Serialize,
) -> Result<()> {
    write_report_file(file, report)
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

/// The host and time facts of a report's `capture` section, read when the
/// report is written.
pub(super) struct CaptureStamp {
    kernel: String,
    started: String,
    ended: String,
}

impl CaptureStamp {
    pub(super) fn now(wall_start: SystemTime) -> Self {
        Self {
            kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_default()
                .trim()
                .to_string(),
            started: fmt_rfc3339(wall_start),
            ended: fmt_rfc3339(crate::clock::system_now()),
        }
    }

    /// `ring_bytes` is the command line's choice. The disclosure is the
    /// loader's own resolver (4 MiB for metrics): neither a profile run nor
    /// a handoff takes a journal.
    pub(super) fn meta(
        &self,
        policy: CapturePolicy,
        scope: &Scope,
        caller: Option<render::CaptureCaller>,
        ring_bytes: Option<u32>,
        drain: Duration,
    ) -> render::CaptureMeta<'_> {
        render::CaptureMeta {
            started: &self.started,
            ended: &self.ended,
            kernel: &self.kernel,
            policy,
            scope: scope.kind(),
            caller,
            ring_bytes: resolve_capture_ring_bytes(policy, false, ring_bytes),
            drain_interval_ms: drain.as_millis() as u64,
        }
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
    if let Err(error) = write_report_file(out_file.file(), streamed) {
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
    let drops = collect_sink_drops(sink, scheduling, &mut None, crate::clock::now());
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

#[cfg(test)]
mod capture_stamp_tests {
    use super::*;

    /// A metrics capture loads a smaller ring than the plain default, and
    /// the report says the size that was loaded.
    #[test]
    fn the_report_discloses_the_ring_size_the_loader_chose() {
        let stamp = CaptureStamp::now(SystemTime::UNIX_EPOCH);
        let meta = stamp.meta(
            CapturePolicy::AggregateOnly,
            &Scope::System,
            None,
            None,
            Duration::from_secs(1),
        );
        assert_eq!(meta.ring_bytes, 4 << 20);
        assert_eq!(meta.scope, "system");
        assert_eq!(meta.started, "1970-01-01T00:00:00Z");
    }
}
