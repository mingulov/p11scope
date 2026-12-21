//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/setup.rs

use super::*;

impl FinalOutputOutcome {
    pub(crate) fn exit_code(&self) -> i32 {
        i32::from(!self.failures.is_empty() || self.diagnostics_failed)
    }

    pub(crate) fn stdout_cancelled(&self) -> bool {
        matches!(
            self.stdout_result,
            Some(Err(crate::inventory_output::StdoutFailure {
                reason: StdoutFailureReason::Cancelled,
                ..
            }))
        )
    }

    /// Recorded failures (tests assert sink-failure disclosure).
    #[cfg(test)]
    pub(crate) fn failures(&self) -> &[String] {
        &self.failures
    }

    /// Whether the event stream confirmed completion (tests).
    #[cfg(test)]
    pub(crate) fn event_log_confirmed(&self) -> Option<bool> {
        self.event_log_confirmed
    }

    pub(in crate::inventory) fn notices(
        &self,
        previously_reported: Option<&str>,
        notice: &mut dyn FnMut(&str),
    ) {
        for error in &self.failures {
            if Some(error.as_str()) != previously_reported {
                notice(&crate::render::escape_controls(error));
            }
        }
        if self.failures.is_empty() {
            return;
        }
        let mut statuses = Vec::new();
        if let Some(confirmed) = self.event_log_confirmed {
            statuses.push(if confirmed {
                if self.event_log_stdout {
                    "event log complete"
                } else {
                    "event log complete and synced"
                }
            } else if self.event_log_stdout {
                "event log incomplete"
            } else {
                "event log incomplete or sync unconfirmed"
            });
        }
        if let Some(committed) = self.report_committed {
            statuses.push(if committed {
                "-o report saved"
            } else {
                "-o report commit failed"
            });
        }
        if let Some(result) = &self.stdout_result {
            statuses.push(if result.is_ok() {
                "stdout complete"
            } else {
                "stdout incomplete (may contain a prefix)"
            });
        }
        if let Some(result) = &self.stderr_result {
            statuses.push(if result.is_ok() {
                "stderr summary complete"
            } else {
                "stderr summary incomplete (may contain a prefix)"
            });
        }
        notice(&format!(
            "p11scope: inventory outputs: {}",
            statuses.join("; ")
        ));
    }
}

/// Resolve the registry gap bound: the `--max-gaps` override when the
/// operator passed one, else the unchanged 1024 default. Every other
/// limit stays at its default either way.
pub(in crate::inventory) fn registry_limits(max_gaps: Option<usize>) -> RegistryLimits {
    let mut limits = RegistryLimits::default_limits();
    if let Some(max_gaps) = max_gaps {
        limits.max_gaps = max_gaps;
    }
    limits
}

/// `p11scope inventory` — observe, render, report. Exit 0 with the text
/// summary (or the JSON document under `--json`) on stdout; `-o` writes
/// the JSON document atomically. `--dashboard` runs the live read-only
/// dashboard when stdout is a terminal and degrades honestly to
/// snapshots/JSON on a pipe, never ANSI. `--event-log` appends the
/// JSONL observation-event stream. Hard failures (an unreadable
/// target, an unwritable `-o` or event stream) are errors, never
/// empty-success reports.
/// RAII display guard for `--quiet`: summary-only pager snapshots and
/// silenced scan progress for the run, restoring both on drop (all
/// exits, including unwinds). `--json`, `-o`, and logs are unaffected.
pub(in crate::inventory) struct QuietGuard {
    pub(in crate::inventory) summary_was: bool,
    pub(in crate::inventory) progress_was: bool,
}

impl QuietGuard {
    pub(in crate::inventory) fn arm(quiet: bool) -> Self {
        #[cfg(test)]
        let progress_was = crate::inspect_system::set_progress_lines_for_test(!quiet);
        #[cfg(not(test))]
        let progress_was = crate::inspect_system::set_progress_lines(!quiet);
        Self {
            summary_was: crate::inventory_present::set_snapshot_summary_only(quiet),
            progress_was,
        }
    }
}

impl Drop for QuietGuard {
    fn drop(&mut self) {
        crate::inventory_present::set_snapshot_summary_only(self.summary_was);
        #[cfg(test)]
        crate::inspect_system::set_progress_lines_for_test(self.progress_was);
        #[cfg(not(test))]
        crate::inspect_system::set_progress_lines(self.progress_was);
    }
}

// A primary-destination validation must not add an unbounded directory walk.
pub(in crate::inventory) const PRIMARY_ALIAS_MAX_DIRECTORY_VISITS: usize = 4096;

/// Sol-full F2: the report (`-o`) and the event stream finalize
/// independently — the stream finishes, then the report commits over its
/// destination. If both names reach one file (or the report lands in the
/// event rotation namespace), the finished JSONL stream is destroyed while
/// both sinks report success. Reject those collisions before either sink
/// opens (the event open truncates), mirroring the diagnostics alias
/// policy: lexical equality, normalized equality, existing-file identity,
/// and the exact `<live>.<canonical-u64>` rotation namespace (see
/// `inventory_events::rotated_path`). Both sinks refuse `..` and symlink
/// ancestors at open, so a side that fails normalization is refused loudly
/// by its own open below; only comparable sides can collide here. An
/// unreadable check refuses loudly rather than risking a silent overwrite.
pub(in crate::inventory) fn validate_primary_destinations(
    report: Option<&Path>,
    event_log: Option<&Path>,
) -> Result<()> {
    let (Some(report), Some(event_log)) = (report, event_log) else {
        return Ok(());
    };
    if report == event_log {
        return Err(primary_alias_conflict(report, "event-log", event_log));
    }
    let normalized_report = crate::output::normalize_output_path(report.to_path_buf()).ok();
    let normalized_event = crate::output::normalize_output_path(event_log.to_path_buf()).ok();
    if let (Some(normalized_report), Some(normalized_event)) =
        (normalized_report.as_deref(), normalized_event.as_deref())
    {
        if normalized_report == normalized_event {
            return Err(primary_alias_conflict(report, "event-log", event_log));
        }
        // rotated_path spells the basename through to_string_lossy, then adds
        // the canonical decimal u64 sequence. Preserve that exact namespace.
        let prefix = format!(
            "{}.",
            normalized_event.file_name().unwrap().to_string_lossy()
        );
        if normalized_report.parent() == normalized_event.parent()
            && primary_rotation_name(normalized_report.file_name().unwrap(), &prefix)
        {
            return Err(primary_alias_conflict(
                report,
                "event-log rotation",
                event_log,
            ));
        }
    }
    let report_identity = primary_existing_identity(report)?;
    let event_identity = primary_existing_identity(event_log)?;
    if let (Some(report_identity), Some(event_identity)) = (report_identity, event_identity)
        && report_identity == event_identity
    {
        return Err(primary_alias_conflict(report, "event-log", event_log));
    }
    // A report hardlinked to an existing rotation is the namespace
    // collision under an unrelated name; the commit would still replace a
    // retained rotation. A missing parent holds no rotations; anything else
    // unreadable refuses loudly.
    if let (Some(identity), Some(live)) = (report_identity, normalized_event.as_deref()) {
        let parent = live.parent().unwrap();
        let prefix = format!("{}.", live.file_name().unwrap().to_string_lossy());
        let entries = match std::fs::read_dir(parent) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "checking report {} against event-log rotations in {} failed: {error}",
                    report.display(),
                    parent.display()
                ));
            }
        };
        for (visits, entry) in entries.enumerate() {
            if visits >= PRIMARY_ALIAS_MAX_DIRECTORY_VISITS {
                return Err(anyhow::anyhow!(
                    "checking report {} against event-log rotations in {} could not complete within {PRIMARY_ALIAS_MAX_DIRECTORY_VISITS} directory visits",
                    report.display(),
                    parent.display()
                ));
            }
            let entry = entry.map_err(|error| {
                anyhow::anyhow!(
                    "checking report {} against event-log rotations in {} failed: {error}",
                    report.display(),
                    parent.display()
                )
            })?;
            if primary_rotation_name(&entry.file_name(), &prefix)
                && primary_existing_identity(&entry.path())? == Some(identity)
            {
                return Err(primary_alias_conflict(
                    report,
                    "event-log rotation",
                    &entry.path(),
                ));
            }
        }
    }
    Ok(())
}

/// Exact rotation-namespace spelling from `inventory_events::rotated_path`:
/// `<live basename>.<canonical decimal u64>`. Keep in sync with the
/// diagnostics alias check.
pub(in crate::inventory) fn primary_rotation_name(name: &std::ffi::OsStr, prefix: &str) -> bool {
    let Some(number) = name.to_str().and_then(|name| name.strip_prefix(prefix)) else {
        return false;
    };
    number
        .parse::<u64>()
        .is_ok_and(|sequence| sequence.to_string() == number)
}

pub(in crate::inventory) fn primary_existing_identity(path: &Path) -> Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(anyhow::anyhow!(
            "checking report/event-log destination aliases at {} failed: {error}",
            path.display()
        )),
    }
}

pub(in crate::inventory) fn primary_alias_conflict(
    report: &Path,
    kind: &str,
    other: &Path,
) -> anyhow::Error {
    anyhow::anyhow!(
        "report {} aliases {kind} destination {}",
        report.display(),
        other.display()
    )
}

/// Pins `--prearm-module` inputs for supported auto/native Inventory capture
/// (packet 6.13 round-2, F5): open-first, `(ino, size, ctime)` bracket,
/// whole-file hash; one bad path gaps (a scope gap per path, staged when
/// the coordinator retains the pinning) while good pins continue.
/// `--pid` resolves against a temporary retained view of the named pid;
/// system/cgroup resolve against the observer root. The pins live in the
/// coordinator for the run.
pub(in crate::inventory) fn pin_inventory_prearm(
    prearm_modules: &[PathBuf],
    scope: InventoryRunScope,
) -> Result<crate::discovery::identity::PrearmProvedPinning> {
    use crate::discovery::identity::pin_prearm_proved_in_views_with_budget;
    use crate::process::{ProcessView, ProcessViewId};
    let (views, named_pid) = match scope {
        InventoryRunScope::Pid(pid) => {
            let view = ProcessView::open(ProcessViewId(u32::MAX), pid)
                .map_err(|error| anyhow::anyhow!("--prearm-module: {error}"))?;
            (vec![view], Some(pid))
        }
        InventoryRunScope::System | InventoryRunScope::Cgroup => (Vec::new(), None),
    };
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    // Round-3 (re-audit finding 3): pre-arm pins first in inventory, so no
    // manifest usage exists to charge here. The shared capture-level
    // budget is enforced on the other side instead — the coordinator
    // retains this pinning's object/byte usage and both the semantic and
    // the count manifest readers charge it when they pin.
    let pinning = pin_prearm_proved_in_views_with_budget(
        prearm_modules,
        &views,
        named_pid,
        0,
        0,
        &mut budget,
    )
    .map_err(|error| {
        for problem in error.problems() {
            eprintln!("p11scope: {problem}");
        }
        anyhow::anyhow!("--prearm-module inputs are not usable trusted inputs; refusing to attach")
    })?;
    // Never-stop: per-path failures become gaps naming the bad path;
    // good pins continue.
    for skip in &pinning.skipped {
        eprintln!(
            "p11scope: discovery skipped {} - {}",
            crate::render::escape_controls(&skip.subject),
            crate::render::escape_controls(&skip.reason)
        );
    }
    Ok(pinning)
}
