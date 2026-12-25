//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Independent, atomic delivery of the completed inventory diagnostics.

use crate::inventory_diagnostics::{
    DiagnosticSummary, ExportError, FinishedDiagnostics, RetainedIdentityView,
};
use crate::output::AtomicFile;
use std::cell::RefCell;
use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

// A diagnostics-only validation must not add an unbounded directory walk.
const MAX_DIRECTORY_VISITS: usize = 4096;

#[derive(Debug)]
pub(crate) enum PrepareError {
    Conflict(String),
    Unavailable(String),
}

impl std::fmt::Display for PrepareError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(message) | Self::Unavailable(message) => formatter.write_str(message),
        }
    }
}
impl std::error::Error for PrepareError {}

pub(crate) struct DiagnosticsDestination {
    path: PathBuf,
    report: Option<PathBuf>,
    event_log: Option<PathBuf>,
    output: AtomicFile,
}

impl DiagnosticsDestination {
    /// Must run before creating the event stream, whose open can truncate.
    /// Existing-rotation identity validation visits at most 4,096 directory
    /// entries. An incomplete check is Unavailable, never proof of safety.
    pub(crate) fn prepare(
        path: &Path,
        report: Option<&Path>,
        event_log: Option<&Path>,
    ) -> Result<Self, PrepareError> {
        validate_aliases(path, report, event_log)?;
        let normalized = normalize(path)?;
        let output = AtomicFile::create(path).map_err(PrepareError::Unavailable)?;
        Ok(Self {
            path: normalized,
            report: report.map(normalize).transpose()?,
            event_log: event_log.map(normalize).transpose()?,
            output,
        })
    }

    /// Called after primary report attempts. Cancellation is the second signal.
    ///
    /// The export streams each line (fixed 8 KiB scratch, cancellation
    /// checked between records) to the `-o` temp, with bounded heap:
    /// no in-memory copy of the complete file while the rings and
    /// export indexes are live. The primary keeps priority: no
    /// recovery file or dir is created while it stays healthy, so a
    /// staging cannot consume the space the primary needs. On the
    /// first primary write error the export checks cancellation, then
    /// lazily opens a private disk-backed recovery staging and replays
    /// the confirmed prefix (tracked before each attempted record, so
    /// a partial write cannot duplicate) from the held readable
    /// primary FD with bounded scratch and cancellation checks; the
    /// failing record and the tail then continue there. A short `-o`
    /// write finishes the staging instead of dropping the export.
    /// Cancellation is checked before starting recovery; a cancelled
    /// export aborts its staging and leaves the old destination
    /// intact.
    pub(crate) fn deliver(
        mut self,
        finished: FinishedDiagnostics,
        view: &impl RetainedIdentityView,
        mut second_signal: impl FnMut() -> bool,
    ) -> Result<DiagnosticSummary, String> {
        let base = crate::output::recovered_base_dir();
        // Stream the export through the lazy writer; it borrows the
        // `-o` temp only for this block, so the tail below reclaims
        // it. The writer and `write_jsonl` share the cancellation
        // closure through the cell (never called reentrantly: record
        // writes and record-boundary polls strictly alternate).
        let (export, primary_failed, primary_error, staging, attempted_dir, staging_error) = {
            let cancel: RefCell<&mut dyn FnMut() -> bool> = RefCell::new(&mut second_signal);
            let mut writer = LazyRecoveryWriter {
                output: &mut self.output,
                dest: self.path.clone(),
                base: base.clone(),
                confirmed: 0,
                primary_failed: false,
                primary_error: None,
                staging: None,
                staged_confirmed: 0,
                attempted_dir: base.clone(),
                staging_error: None,
                cancel: &cancel,
            };
            let export = finished.write_jsonl(&mut writer, view, || (*cancel.borrow_mut())());
            (
                export,
                writer.primary_failed,
                writer.primary_error,
                writer.staging.take(),
                writer.attempted_dir,
                writer.staging_error,
            )
        };
        // From here the writer is gone; `second_signal`,
        // `self.output` and `staging` are usable again. Both
        // double-failure arms below share one line naming the dir
        // the recovery steps attempted; that dir comes only from
        // step outcomes, never from the requested base.
        let primary = primary_error.unwrap_or_else(|| "unknown error".to_string());
        let second = staging_error.unwrap_or_else(|| "unknown error".to_string());
        let recovery_dir = attempted_dir.as_path();
        match export {
            Ok(summary) => {
                if primary_failed {
                    let Some(staging) = staging else {
                        // Primary failed with no surviving staging
                        // (creation failed, or a staging write failed
                        // mid-export but the export still returned
                        // success, which the lazy writer never does):
                        // both errors, as lost.
                        if second_signal() {
                            return Err(format!(
                                "diagnostics export cancelled: {}",
                                self.path.display()
                            ));
                        }
                        return Err(diagnostics_double_failure_message(
                            &self.path,
                            &primary,
                            &second,
                            recovery_dir,
                        ));
                    };
                    // The `-o` temp holds at most a partial write; the
                    // staging holds the complete export. Check
                    // cancellation before starting recovery.
                    if second_signal() {
                        staging.abort();
                        return Err(format!(
                            "diagnostics export cancelled: {}",
                            self.path.display()
                        ));
                    }
                    // The helper already prints `writing <path> failed:`,
                    // so the caller passes the bare primary cause: a
                    // wrapped prefix would print it twice.
                    let failure = self
                        .output
                        .fail_streaming_write_with_recovery(staging, primary.clone());
                    return Err(failure.into_message());
                }
                // Primary holds the complete export; no staging was
                // created. Dropping the (absent) staging is a no-op.
                drop(staging);
                // Fall through with `summary` to the publication tail.
                Self::publish_tail(self, summary, &mut second_signal)
            }
            Err(error) => {
                // The lazy writer failed both sinks (the primary, then
                // the recovery setup or write), or the export was
                // cancelled, or a line could not serialize. Abort any
                // partial staging and leave the old destination intact.
                drop(staging);
                if second_signal() {
                    return Err(format!(
                        "diagnostics export cancelled: {}",
                        self.path.display()
                    ));
                }
                // A primary I/O failure plus a failed recovery setup or
                // write reports both causes with the loss outcome, as
                // the buffered sites do. Cancellation and serialization
                // stay distinct.
                if primary_failed && matches!(error, ExportError::Io(_)) {
                    return Err(diagnostics_double_failure_message(
                        &self.path,
                        &primary,
                        &second,
                        recovery_dir,
                    ));
                }
                Err(format!(
                    "writing diagnostics {} failed: {error}",
                    self.path.display()
                ))
            }
        }
    }

    /// The post-export publication tail: cancellation, alias
    /// revalidation, cancellation, commit. Split so the streaming head
    /// above returns early on write failure without duplicating it.
    fn publish_tail(
        destination: DiagnosticsDestination,
        summary: DiagnosticSummary,
        second_signal: &mut impl FnMut() -> bool,
    ) -> Result<DiagnosticSummary, String> {
        if second_signal() {
            return Err(format!(
                "diagnostics export cancelled: {}",
                destination.path.display()
            ));
        }
        validate_aliases_with_identity(
            &destination.path,
            || {
                destination
                    .output
                    .destination_identity()
                    .map_err(PrepareError::Unavailable)
            },
            destination.report.as_deref(),
            destination.event_log.as_deref(),
        )
        .map_err(|error| {
            format!(
                "checking diagnostics {} aliases before publication failed: {error}",
                destination.path.display()
            )
        })?;
        if second_signal() {
            return Err(format!(
                "diagnostics export cancelled: {}",
                destination.path.display()
            ));
        }
        // A diagnostics export, not a capture report.
        #[allow(clippy::disallowed_methods)]
        destination.output.commit().map_err(|error| {
            format!(
                "publishing diagnostics {} failed: {error}",
                destination.path.display()
            )
        })?;
        Ok(summary)
    }
}

/// The streaming double-failure line: the primary `-o` cause plus
/// the recovery cause in the dir actually attempted, with the loss
/// outcome. Shared by the export-error arm and the defensive
/// success-without-staging arm so the two cannot diverge.
fn diagnostics_double_failure_message(
    dest: &Path,
    primary: &str,
    second: &str,
    recovery_dir: &Path,
) -> String {
    format!(
        "writing diagnostics {} failed: {}; saving to {} also failed: {second}; capture lost",
        dest.display(),
        primary,
        recovery_dir.display(),
    )
}

/// Streams each export line to the `-o` temp with bounded heap.
/// The primary keeps priority: no recovery file or dir exists while
/// it stays healthy. On the first primary write error the writer
/// checks cancellation, lazily opens a recovery staging, replays the
/// confirmed prefix from the held readable primary FD, and continues
/// the failing record plus the tail there. The confirmed prefix is
/// tracked before each attempted record, so a partial primary write
/// cannot duplicate. Both sinks failed is an I/O error carrying the
/// primary cause; the recovery cause travels in `staging_error`,
/// with the attempted dir in `attempted_dir`, for the delivery
/// boundary to report both as lost.
struct LazyRecoveryWriter<'cell, 'signal> {
    output: &'cell mut AtomicFile,
    dest: PathBuf,
    base: PathBuf,
    confirmed: u64,
    primary_failed: bool,
    primary_error: Option<String>,
    staging: Option<crate::output::RecoveryStaging>,
    /// Bytes confirmed in the current staging: the journal watermark
    /// a later migration re-reads (never the torn tail past it).
    staged_confirmed: u64,
    /// The recovery dir attempted so far: the base until a staging
    /// is held (possibly in a fallback sibling), then that dir;
    /// retained after the staging is dropped, and taken from the
    /// typed creation error when creation itself fails, so the
    /// double-failure line always names the attempted dir.
    attempted_dir: PathBuf,
    staging_error: Option<String>,
    cancel: &'cell RefCell<&'signal mut dyn FnMut() -> bool>,
}

/// Why a confirmed-prefix replay failed: cancellation (the delivery
/// boundary reports `cancelled`) or an I/O cause (reported as the
/// recovery side of a double failure).
enum ReplayOutcome {
    Cancelled,
    Failed(String),
}

impl LazyRecoveryWriter<'_, '_> {
    /// Fails over to recovery after a primary write error: creates
    /// a staging across the recovery chain and fills it (confirmed
    /// prefix replay plus the failing record's bytes), falling
    /// through to the next root with a named reason when one root's
    /// create or fill fails instead of losing the export. Returns
    /// the full length on success; on any failure records the cause
    /// and returns the primary error for the export to abort with.
    /// Cancellation stops the chain with no staging kept.
    fn fail_over(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let chain = crate::output::recovery_base_chain(&self.base);
        // Copy the shared cancel-cell reference out: the cancelled
        // closure borrows the caller's cell, not this writer, so the
        // fill closure can borrow the writer mutably beside it.
        let cancel = self.cancel;
        let cancelled = || (*cancel.borrow_mut())();
        // Failover runs at most once per export (after the first
        // primary write error), so cloning the destination path for
        // the fill closure's mutable borrow costs nothing.
        let dest = self.dest.clone();
        match crate::output::create_staging_over_chain(&chain, &dest, &cancelled, &mut |staging| {
            self.fill_staging(staging, bytes)
        }) {
            Ok(Some(staging)) => {
                self.attempted_dir = staging.actual().to_path_buf();
                self.staging = Some(staging);
                self.staged_confirmed = self.confirmed + bytes.len() as u64;
                Ok(bytes.len())
            }
            Ok(None) => Err(self.primary_io_error()),
            Err(error) => {
                // The create and fill causes share one channel (a
                // single-root chain reports its raw cause exactly as
                // before; a longer chain names every root it tried).
                self.attempted_dir = error.attempted().to_path_buf();
                self.staging_error = Some(error.message().to_string());
                Err(self.primary_io_error())
            }
        }
    }

    /// Fills one failover staging: replays the confirmed prefix from
    /// the held readable primary FD, then writes the failing
    /// record's bytes. Re-readable end to end (a fresh primary clone
    /// per call, the record in hand), so the chain walker retries it
    /// whole on the next root when this root fails.
    fn fill_staging(
        &mut self,
        staging: &mut crate::output::RecoveryStaging,
        bytes: &[u8],
    ) -> Result<(), String> {
        match self.replay_prefix(staging) {
            Ok(()) => {}
            Err(ReplayOutcome::Cancelled) => {
                // Discarded on the walker's cancelled path (the
                // delivery boundary reports `cancelled`, not this
                // string); honest if a non-sticky flag ever surfaces
                // it as one root's reason among others.
                return Err("cancellation observed during recovery fill".to_string());
            }
            Err(ReplayOutcome::Failed(error)) => return Err(error),
        }
        std::io::Write::write_all(staging, bytes).map_err(|error| error.to_string())
    }

    /// Replays the confirmed prefix from the held readable primary FD
    /// into the staging with fixed 8 KiB scratch, checking
    /// cancellation between chunks. The primary is abandoned after
    /// failover, so moving its shared offset is harmless.
    fn replay_prefix(
        &mut self,
        staging: &mut crate::output::RecoveryStaging,
    ) -> Result<(), ReplayOutcome> {
        let mut src = self.output.file().try_clone().map_err(|error| {
            ReplayOutcome::Failed(format!(
                "reading confirmed prefix for recovery failed: {error}"
            ))
        })?;
        use std::io::{Read as _, Seek as _, SeekFrom};
        src.seek(SeekFrom::Start(0)).map_err(|error| {
            ReplayOutcome::Failed(format!(
                "reading confirmed prefix for recovery failed: {error}"
            ))
        })?;
        let mut remaining = self.confirmed;
        let mut scratch = [0u8; 8 * 1024];
        while remaining > 0 {
            if (*self.cancel.borrow_mut())() {
                return Err(ReplayOutcome::Cancelled);
            }
            let want = std::cmp::min(remaining, scratch.len() as u64) as usize;
            let got = src.read(&mut scratch[..want]).map_err(|error| {
                ReplayOutcome::Failed(format!(
                    "reading confirmed prefix for recovery failed: {error}"
                ))
            })?;
            if got == 0 {
                return Err(ReplayOutcome::Failed(
                    "reading confirmed prefix for recovery failed: unexpected end of file"
                        .to_string(),
                ));
            }
            std::io::Write::write_all(staging, &scratch[..got])
                .map_err(|error| ReplayOutcome::Failed(error.to_string()))?;
            remaining -= got as u64;
        }
        Ok(())
    }

    /// Writes to the surviving staging after failover, migrating
    /// the confirmed journal prefix plus the in-flight record across
    /// the chain when this root fails. A migration failure drops
    /// everything and aborts the export with the primary cause; the
    /// recovery cause stays in `staging_error` for the
    /// double-failure line.
    fn write_to_staging(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let write_result = match self.staging.as_mut() {
            Some(staging) => std::io::Write::write_all(staging, bytes),
            None => return Err(self.primary_io_error()),
        };
        match write_result {
            Ok(()) => {
                self.staged_confirmed += bytes.len() as u64;
                Ok(bytes.len())
            }
            Err(_) => self.migrate_staging(bytes),
        }
    }

    /// Moves the failed staging's confirmed journal plus the
    /// in-flight record across the chain: streams the watermarked
    /// prefix from the old journal in bounded passes (never
    /// materialized, never the torn tail past the watermark) and
    /// continues the export on the first root that accepts them.
    /// Records the cause and aborts with the primary error when no
    /// root does.
    fn migrate_staging(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let Some(mut journal) = self.staging.take() else {
            self.staging_error = Some("recovery journal is gone".to_string());
            return Err(self.primary_io_error());
        };
        let chain = crate::output::recovery_base_chain(&self.base);
        let cancel = self.cancel;
        let cancelled = || (*cancel.borrow_mut())();
        let dest = self.dest.clone();
        let watermark = self.staged_confirmed;
        let migrated = crate::output::migrate_staging_over_chain(
            &chain,
            &dest,
            &cancelled,
            &mut journal,
            watermark,
            bytes,
        );
        drop(journal);
        match migrated {
            Ok(Some(staging)) => {
                self.attempted_dir = staging.actual().to_path_buf();
                self.staging = Some(staging);
                self.staged_confirmed = watermark + bytes.len() as u64;
                Ok(bytes.len())
            }
            Ok(None) => Err(self.primary_io_error()),
            Err(error) => {
                self.attempted_dir = error.attempted().to_path_buf();
                self.staging_error = Some(error.message().to_string());
                Err(self.primary_io_error())
            }
        }
    }

    fn primary_io_error(&self) -> std::io::Error {
        std::io::Error::other(
            self.primary_error
                .clone()
                .unwrap_or_else(|| "diagnostics write failed".to_string()),
        )
    }
}

impl std::io::Write for LazyRecoveryWriter<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.primary_failed {
            return self.write_to_staging(bytes);
        }
        match self.output.write_document(bytes) {
            Ok(()) => {
                self.confirmed += bytes.len() as u64;
                Ok(bytes.len())
            }
            Err(error) => {
                self.primary_failed = true;
                self.primary_error = Some(error.to_string());
                self.fail_over(bytes)
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn validate_aliases(
    path: &Path,
    report: Option<&Path>,
    event_log: Option<&Path>,
) -> Result<(), PrepareError> {
    validate_aliases_with_identity(path, || existing_identity(path), report, event_log)
}

fn validate_aliases_with_identity(
    path: &Path,
    identity: impl FnOnce() -> Result<Option<(u64, u64)>, PrepareError>,
    report: Option<&Path>,
    event_log: Option<&Path>,
) -> Result<(), PrepareError> {
    // Independent known aliases take precedence over an unavailable check.
    // Start with lexical equality before touching any filesystem path.
    for (kind, other) in [("report", report), ("event-log", event_log)] {
        if let Some(other) = other
            && path == other
        {
            return Err(conflict(path, kind, other));
        }
    }
    let mut unavailable = None;
    let normalized = available(normalize(path), &mut unavailable);
    let normalized_report = report.and_then(|path| available(normalize(path), &mut unavailable));
    let live = event_log.and_then(|path| available(normalize(path), &mut unavailable));
    for (kind, other) in [
        ("report", normalized_report.as_deref()),
        ("event-log", live.as_deref()),
    ] {
        if let (Some(normalized), Some(other)) = (normalized.as_deref(), other)
            && normalized == other
        {
            return Err(conflict(path, kind, other));
        }
    }
    // rotated_path spells the basename through to_string_lossy, then adds
    // the canonical decimal u64 sequence. Preserve that exact namespace.
    let prefix = live
        .as_ref()
        .map(|live| format!("{}.", live.file_name().unwrap().to_string_lossy()));
    if let (Some(normalized), Some(live), Some(prefix)) =
        (normalized.as_deref(), live.as_deref(), prefix.as_deref())
        && normalized.parent() == live.parent()
        && rotation_name(normalized.file_name().unwrap(), prefix)
    {
        return Err(conflict(path, "event-log rotation", live));
    }
    // Also check identities for spellings AtomicFile will later refuse, and
    // continue other identity/rotation checks if one destination is unreadable.
    let identity = available(identity(), &mut unavailable).flatten();
    if let Some(identity) = identity {
        for (kind, other) in [("report", report), ("event-log", event_log)] {
            if let Some(other) = other
                && available(existing_identity(other), &mut unavailable).flatten() == Some(identity)
            {
                return Err(conflict(path, kind, other));
            }
        }
        if let (Some(live), Some(prefix)) = (live.as_deref(), prefix.as_deref()) {
            let parent = live.parent().unwrap();
            if let Some(mut entries) = available(
                std::fs::read_dir(parent).map_err(|error| unavailable_at(parent, error)),
                &mut unavailable,
            ) {
                let mut complete = false;
                for _ in 0..MAX_DIRECTORY_VISITS {
                    let Some(entry) = entries.next() else {
                        complete = true;
                        break;
                    };
                    let Some(entry) = available(
                        entry.map_err(|error| unavailable_at(parent, error)),
                        &mut unavailable,
                    ) else {
                        continue;
                    };
                    if rotation_name(&entry.file_name(), prefix)
                        && available(existing_identity(&entry.path()), &mut unavailable).flatten()
                            == Some(identity)
                    {
                        return Err(conflict(path, "event-log rotation", &entry.path()));
                    }
                }
                if !complete {
                    unavailable.get_or_insert_with(|| PrepareError::Unavailable(format!(
                        "diagnostics alias validation in {} could not complete within {MAX_DIRECTORY_VISITS} directory visits",
                        parent.display()
                    )));
                }
            }
        }
    }
    unavailable.map_or(Ok(()), Err)
}

fn available<T>(result: Result<T, PrepareError>, error: &mut Option<PrepareError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(unavailable) => {
            error.get_or_insert(unavailable);
            None
        }
    }
}

fn rotation_name(name: &OsStr, prefix: &str) -> bool {
    let Some(number) = name.to_str().and_then(|name| name.strip_prefix(prefix)) else {
        return false;
    };
    number
        .parse::<u64>()
        .is_ok_and(|sequence| sequence.to_string() == number)
}

fn normalize(path: &Path) -> Result<PathBuf, PrepareError> {
    crate::output::normalize_output_path(path.to_path_buf()).map_err(PrepareError::Unavailable)
}

fn existing_identity(path: &Path) -> Result<Option<(u64, u64)>, PrepareError> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unavailable_at(path, error)),
    }
}

fn unavailable_at(path: &Path, error: io::Error) -> PrepareError {
    PrepareError::Unavailable(format!(
        "checking diagnostics destination aliases at {} failed: {error}",
        path.display()
    ))
}

fn conflict(path: &Path, kind: &str, other: &Path) -> PrepareError {
    PrepareError::Conflict(format!(
        "diagnostics {} aliases {kind} destination {}",
        path.display(),
        other.display()
    ))
}

#[cfg(test)]
pub(crate) use tests::fixture_destination;

#[cfg(test)]
#[path = "diagnostics_output/tests.rs"]
mod tests;
