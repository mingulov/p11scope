//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/bracket.rs
//!
//! Gap reasons and classification of scan stops.

use super::*;

#[derive(Debug, Clone)]
pub(crate) struct ActiveInventoryWindow {
    pub(crate) token: WindowToken,
    pub(crate) limits: InventoryWindowLimits,
    pub(crate) deadline_ns: u64,
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) decoded_tables: usize,
    pub(crate) decoded_entries: usize,
    pub(crate) interfaces: usize,
    pub(crate) stop_reason: Option<&'static str>,
}

/// One `--exclude-module` hit: a mapped file the scan skipped by operator
/// choice, never a loss. The identity is the opened file's fstat
/// (device + inode), comparable across views; the path is the target-view
/// label for display; `via` is the exclusion input that matched it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExcludedRecord {
    pub pid: u32,
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub via: PathBuf,
}

pub(in crate::discovery::scan) fn scan_skip(subject: &str, reason: String) -> Skipped {
    Skipped {
        subject: if capture_scan_reason(&reason) {
            "capture discovery".into()
        } else {
            subject.into()
        },
        reason,
    }
}

/// Whether a scan skip marks its scan bounded/incomplete at the
/// scan-to-live-candidate boundary. Only verified absence is benign: a fully
/// examined module with no table, a hint verified absent from the maps, and
/// groups unpinnable by construction (unpinnable objects can never be
/// attached modules, so their non-observation carries no absence signal
/// either way). Every ceiling, stop, refusal and partial read truncates,
/// and unknown future reasons fail closed — an unrecognized omission
/// retains coverage rather than retiring it.
///
/// The unusable-path reasons are `scopekit_procfs::maps` vocabulary (see
/// `mapped_path`); a test below pins them so a drift fails loudly instead
/// of silently stalling retirement. `deleted mapping` is deliberately
/// absent: a deleted mapping may still carry executable code, so it
/// truncates (fail closed) like any other unproven omission.
pub(crate) fn scan_skip_truncates(reason: &str) -> bool {
    // Table-cap declines and walked-table floods are stable verdicts,
    // not transient failures: the same pinned bytes re-derive the
    // same decline forever (cached per identity), so truncating
    // would owe a rescan that can never complete; the filed gap
    // names the unproven anchors instead. Format refusals stay
    // truncating: a short or racing file can grow into a provable
    // one, so a rescan is useful. A table the loader has not finished
    // is no absence either.
    reason == unfinished_tables_reason()
        || !(names_unknown_tables(reason)
            || reason == HINT_NOT_MAPPED_REASON
            || reason == NO_ABSOLUTE_PATHNAME_REASON
            || reason == "ambiguous \\012 pathname"
            || reason == "non-UTF-8 pathname"
            || scopekit_elf::is_table_cap_reason(reason)
            || scopekit_elf::is_flood_refusal_reason(reason))
}

/// A visited module left with no decoded table because a table-decode
/// admission refused it: table refusals grew while it was scanned and
/// no table survived. Partially decoded modules do not count — their
/// decoded tables publish, and the ceiling gap covers the shortfall.
pub(in crate::discovery::scan) fn module_refused_undecoded(
    module: &ScannedModule,
    refusals_before: (u64, u64),
    refusals_after: (u64, u64),
) -> bool {
    module.tables.is_empty() && refusals_after.0 > refusals_before.0
}

/// The ceiling that refused table decodes: the discovery-window
/// allowance under the Inventory policy, else the exhausted retained
/// budget (file keys, runtime keys, or both — a runtime-keys refusal
/// is never named a table-key refusal), else the capture-wide
/// candidate ceiling. Shared by the counted remainder gap and the
/// per-file rows so the two name one cause.
pub(in crate::discovery::scan) fn undecoded_cause(budget: &CaptureWorkBudget) -> &'static str {
    if matches!(budget.stopped_reason(), Some(TABLE_WINDOW_CEILING_REASON)) {
        "discovery window table decode allowance reached"
    } else if let Some(limits) = budget.pass_owner_ref().inventory_limits() {
        let files_saturated = budget.admitted_tables.len() >= limits.retained.table_keys;
        let runtime_saturated =
            budget.admitted_runtime_tables.len() >= limits.retained.runtime_keys;
        match (files_saturated, runtime_saturated) {
            (false, true) => "retained runtime-key budget reached",
            (true, true) => "retained table and runtime-key budgets reached",
            _ => "retained table-key budget reached",
        }
    } else {
        "table decode ceiling reached"
    }
}

/// Subject of the counted undecoded gap: the decode stage that refused
/// the files — deliberately not `capture discovery`, which the empty-plan
/// classifier reads as "discovery stopped early" even when the bracket
/// passed and nothing stopped. The classifier skips this subject: each
/// counted file already carries its own per-file ceiling row.
pub(crate) const UNDECODED_GAP_SUBJECT: &str = "table decode";

/// The counted remainder gap for provider files a table-decode ceiling
/// left with no decoded table.
pub(in crate::discovery::scan) fn undecoded_files_reason(
    count: usize,
    budget: &CaptureWorkBudget,
) -> String {
    let cause = undecoded_cause(budget);
    if count == 1 {
        format!("1 provider file was not decoded: {cause}")
    } else {
        format!("{count} provider files were not decoded: {cause}")
    }
}

/// Plain per-file row for a visited provider file a table-decode
/// ceiling left undecoded. No disappearance is claimed and no manifest
/// remedy is offered — a manifest cannot help a ceiling; the file was
/// simply not decoded, and the counted remainder gap carries the total.
/// Truncating: a refused file is bounded evidence, never verified
/// absence (the no-table marker stays out of this string).
pub(in crate::discovery::scan) fn undecoded_file_reason(budget: &CaptureWorkBudget) -> String {
    format!("provider file was not decoded: {}", undecoded_cause(budget))
}

pub(in crate::discovery::scan) fn scan_stopped_before_view(
    started: Instant,
    reason: &'static str,
) -> ScanOutcome {
    ScanOutcome::Scanned {
        modules: Vec::new(),
        skipped: vec![
            scan_skip(
                "capture discovery",
                format!("{INITIAL_MAPS_UNAVAILABLE_REASON}: process view construction stopped"),
            ),
            scan_skip("capture discovery", reason.into()),
        ],
        scan_ms: crate::clock::elapsed(&started).as_millis() as u64,
    }
}

pub(crate) const MAPPING_CHANGED_REASON: &str =
    "memory scan refused: mapping changed during acquisition";

/// The same refusal once no rescan is left or the capture ends. Another
/// process may have the file hooked, so the calls are not said to be lost.
pub(crate) const MAPPINGS_KEPT_CHANGING_REASON: &str = "a program changed its mappings each time \
     p11scope read it, so a library was not looked at in that program; its calls may be missing";

/// A resumed object whose cached rows could not be re-read or
/// re-admitted on a running pass: its carried progress is kept.
pub(in crate::discovery::scan) const REPLAY_UNPROVEN_REASON: &str = "resume replay could not re-read or re-admit its cached rows; the carried progress is kept and the object rescans on a later pass";

pub(in crate::discovery::scan) const FINAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: final mapping validation unavailable";

pub(in crate::discovery::scan) const INITIAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: initial mapping validation unavailable";

pub(in crate::discovery::scan) const SCAN_GENERATION_CHANGED_REASON: &str =
    "memory scan refused: process generation changed during acquisition";

/// The budget stop a gap reason carries, by exact provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanStopKind {
    /// [`WORK_CEILING_REASON`]: the pass's work allowance tripped.
    WorkCeiling,
    /// [`SCAN_DEADLINE_REASON`]: the pass's deadline tripped.
    Deadline,
    /// [`IO_CEILING_REASON`]: the pass's attempted-I/O window tripped.
    IoCeiling,
    /// [`COLLECTION_STOP_REASON`]: the cgroup collection stopped or its
    /// shared allowance ran out.
    CollectionStop,
}

/// Producer-owned refusal prefixes that wrap a budget stop as
/// `{prefix}: {stop}`: initial/final mapping validation and generation
/// change during a scan.
pub(in crate::discovery::scan) const SCAN_STOP_REFUSAL_PREFIXES: [&str; 3] = [
    INITIAL_MAPS_UNAVAILABLE_REASON,
    FINAL_MAPS_UNAVAILABLE_REASON,
    SCAN_GENERATION_CHANGED_REASON,
];

/// The pin-time mount-table read failure for `pid`: the one producer of
/// this wording (`process::read_view_mountinfo`) and the classifier
/// below both use it, so a budget stop met while pinning keeps an exact,
/// pid-bound provenance.
pub(crate) fn mount_table_read_reason(pid: u32, detail: &str) -> String {
    format!("cannot read pid {pid}'s mount table: {detail}")
}

/// The pid and detail of a [`mount_table_read_reason`] row.
pub(crate) fn parse_mount_table_read_reason(reason: &str) -> Option<(u32, &str)> {
    let rest = reason.strip_prefix("cannot read pid ")?;
    let (pid, detail) = rest.split_once("'s mount table: ")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((pid.parse().ok()?, detail))
}

pub(in crate::discovery::scan) fn bare_scan_stop(detail: &str) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// A mount-table-wrapped stop detail (binding ruling 17:58): the work
/// and collection stops like the bare shape, plus the deadline and I/O
/// stops, which classify ONLY here. Bare or refusal-wrapped deadline
/// and I/O rows keep their long-standing treatment (never dropped by
/// the continuation filters); the mount-table wrapper names the exact
/// read that stopped, so its healable stops continue like work stops.
pub(in crate::discovery::scan) fn mount_table_wrapped_scan_stop(
    detail: &str,
) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        SCAN_DEADLINE_REASON => Some(ScanStopKind::Deadline),
        IO_CEILING_REASON => Some(ScanStopKind::IoCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// The single stop-provenance owner: which budget stop, if any, `reason`
/// carries. Matches the exact bare sentence, `{refusal prefix}: {stop}`
/// for a producer-owned scan refusal (work and collection stops only),
/// or the pin-time mount-table wrapper with the exact stop detail —
/// for `pid` only, when given (another process's wrapped stop is not
/// this member's stop). The wrapper additionally classifies deadline
/// and I/O stops; the bare and refusal shapes never do. Never a
/// substring match: producer advice embeds shell-quoted module
/// pathnames, and a path containing the sentence must not classify as a
/// budget stop. Every consumer (the scanner and member continuation
/// filters, the presentation fold) asks this one function.
pub(crate) fn scan_stop_kind(reason: &str, pid: Option<u32>) -> Option<ScanStopKind> {
    if let Some(kind) = bare_scan_stop(reason) {
        return Some(kind);
    }
    for prefix in SCAN_STOP_REFUSAL_PREFIXES {
        if let Some(detail) = reason
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix(": "))
        {
            return bare_scan_stop(detail);
        }
    }
    let (owner, detail) = parse_mount_table_read_reason(reason)?;
    if pid.is_some_and(|pid| pid != owner) {
        return None;
    }
    mount_table_wrapped_scan_stop(detail)
}

/// Whether `reason` is a genuine scan work-ceiling stop under
/// [`scan_stop_kind`]'s provenance rule, from any process.
pub(crate) fn is_work_ceiling_stop(reason: &str) -> bool {
    scan_stop_kind(reason, None) == Some(ScanStopKind::WorkCeiling)
}
