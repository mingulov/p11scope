//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed scan/skip kinds, beside `scan` and `render`.
//!
//! Old owners: `src/discovery/scan.rs` (the `Skipped` record, the ceiling
//! and stop sentences, `ScanStopKind`, `scan_stop_kind`, the mount-table
//! wrapper and the no-table producer) and `src/render.rs`
//! (`capture_skipped_out`, the subject/reason vocabulary). Base "810cadbdb".
//! Every predicate body and every template below is a byte-identical port;
//! the differential tests call the old items directly.
//! No PKCS#11 name appears here. Function-name recognition stays in
//! `kinds`: classification takes the `is_function_subject` verdict as an
//! input, so no `C_*` literal is needed to pin the function arms.

use crate::discovery::scan::Skipped;
use crate::render::SkippedOut;

// ---------------------------------------------------------------------------
// Scan leaf vocabulary (ports of `scan.rs` consts).
// ---------------------------------------------------------------------------

/// A still-mapped executable object whose file was replaced on disk while
/// running. Port of `scan::REPLACED_PROVIDER_REASON`.
pub(crate) const REPLACED_PROVIDER_REASON: &str =
    "replaced on disk while running; not examined, calls not counted";
/// Port of `scan::MAPS_CEILING_REASON`.
pub(crate) const MAPS_CEILING_REASON: &str =
    "capture /proc maps byte ceiling reached; remaining mappings were not read";
/// Port of `scan::MAPS_ENTRY_CEILING_REASON`.
pub(crate) const MAPS_ENTRY_CEILING_REASON: &str =
    "capture /proc maps entry ceiling reached; remaining mappings were not read";
/// Port of `scan::MOUNTINFO_CEILING_REASON`.
pub(crate) const MOUNTINFO_CEILING_REASON: &str =
    "capture mountinfo byte ceiling reached; the incomplete mount table was refused";
/// Port of `scan::MOUNTINFO_ENTRY_CEILING_REASON`.
pub(crate) const MOUNTINFO_ENTRY_CEILING_REASON: &str =
    "capture mountinfo entry ceiling reached; the incomplete mount table was refused";
/// Port of `scan::MOUNTINFO_RESUME_REASON`.
pub(crate) const MOUNTINFO_RESUME_REASON: &str = "capture mountinfo byte ceiling reached for this pass; the incomplete mount table resumes next pass";
/// Port of `scan::MOUNTINFO_PARK_REFUSED_REASON`.
pub(crate) const MOUNTINFO_PARK_REFUSED_REASON: &str = "capture resource pool refused to hold the incomplete mount table across passes; the partial table was discarded";
/// Port of `scan::MOUNTINFO_GENERATION_CHANGED_REASON`.
pub(crate) const MOUNTINFO_GENERATION_CHANGED_REASON: &str = "mount table changed while its read was parked; the partial table was discarded and the read restarts";
/// Port of `scan::IO_CEILING_REASON`.
pub(crate) const IO_CEILING_REASON: &str =
    "capture attempted-I/O ceiling reached; remaining provider bytes were not read";
/// Port of `scan::PER_OBJECT_ALLOWANCE_REASON`.
pub(crate) const PER_OBJECT_ALLOWANCE_REASON: &str =
    "per-object I/O allowance reached; remaining bytes of this object were not read";
/// Port of `scan::WORK_CEILING_REASON`.
pub(crate) const WORK_CEILING_REASON: &str =
    "capture discovery work ceiling reached; remaining provider bytes were not scanned";
/// Port of `scan::SCAN_DEADLINE_REASON`.
pub(crate) const SCAN_DEADLINE_REASON: &str =
    "capture discovery deadline reached; remaining provider bytes were not scanned";
/// Port of `scan::SCAN_CLOCK_REASON`.
pub(crate) const SCAN_CLOCK_REASON: &str =
    "monotonic clock read failed; remaining provider bytes were not scanned";
/// Port of `scan::TABLE_WINDOW_CEILING_REASON`.
pub(crate) const TABLE_WINDOW_CEILING_REASON: &str =
    "discovery window table decode allowance reached; remaining table data was not decoded";
/// Port of `scan::INTERFACE_WINDOW_CEILING_REASON`.
pub(crate) const INTERFACE_WINDOW_CEILING_REASON: &str =
    "discovery window interface decode allowance reached; remaining interface data was not decoded";
/// Port of `scan::COLLECTION_STOP_REASON`.
pub(crate) const COLLECTION_STOP_REASON: &str =
    "cgroup collection stopped or shared work allowance exhausted";
/// Port of `scan::NO_TABLE_FOUND_MARKER`.
pub(crate) const NO_TABLE_FOUND_MARKER: &str =
    "no function table was found in its file-backed data";
/// Port of `exit_rescan::EXIT_RESCAN_REASON` (prefix: the engine
/// appends call counts).
pub(crate) const EXIT_RESCAN_ENGINE_REASON: &str = "memory re-scan failed while it exited";
/// Port of `exit_rescan::EXIT_RESCAN_UNPROVEN_REASON`.
pub(crate) const EXIT_RESCAN_ENGINE_UNPROVEN_REASON: &str =
    "memory re-scan failed and the process was not proven exited";
/// Port of `scan::HINT_NOT_MAPPED_REASON`.
pub(crate) const HINT_NOT_MAPPED_REASON: &str = "not mapped in the target";
/// Port of `scan::NO_ABSOLUTE_PATHNAME_REASON`.
pub(crate) const NO_ABSOLUTE_PATHNAME_REASON: &str = "no absolute pathname in /proc/<pid>/maps";
/// Port of the private `INITIAL_MAPS_UNAVAILABLE_REASON` in `scan.rs`.
/// Verified through `scan_stop_kind`: the old matcher accepts this prefix.
pub(crate) const INITIAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: initial mapping validation unavailable";
/// Port of the private `FINAL_MAPS_UNAVAILABLE_REASON` in `scan.rs`.
pub(crate) const FINAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: final mapping validation unavailable";
/// Port of the private `SCAN_GENERATION_CHANGED_REASON` in `scan.rs`.
pub(crate) const SCAN_GENERATION_CHANGED_REASON: &str =
    "memory scan refused: process generation changed during acquisition";

/// Which budget stop, if any, a reason carries. Mirror of
/// `scan::ScanStopKind`: same variants, same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanStopKind {
    WorkCeiling,
    Deadline,
    IoCeiling,
    CollectionStop,
}

impl ScanStopKind {
    /// The beside kind for an old kind. Exhaustive both ways.
    pub(crate) fn from_old(kind: crate::discovery::scan::ScanStopKind) -> Self {
        match kind {
            crate::discovery::scan::ScanStopKind::WorkCeiling => Self::WorkCeiling,
            crate::discovery::scan::ScanStopKind::Deadline => Self::Deadline,
            crate::discovery::scan::ScanStopKind::IoCeiling => Self::IoCeiling,
            crate::discovery::scan::ScanStopKind::CollectionStop => Self::CollectionStop,
        }
    }
}

/// Producer-owned refusal prefixes that wrap a budget stop as
/// `{prefix}: {stop}`. Port of the private `SCAN_STOP_REFUSAL_PREFIXES`.
const SCAN_STOP_REFUSAL_PREFIXES: [&str; 3] = [
    INITIAL_MAPS_UNAVAILABLE_REASON,
    FINAL_MAPS_UNAVAILABLE_REASON,
    SCAN_GENERATION_CHANGED_REASON,
];

/// Port of the private `bare_scan_stop` in `scan.rs`: the work and
/// collection stops only.
fn bare_scan_stop(detail: &str) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// Port of the private `mount_table_wrapped_scan_stop` in `scan.rs`: the
/// work and collection stops like the bare shape, plus the deadline and
/// I/O stops, which classify ONLY here.
fn mount_table_wrapped_scan_stop(detail: &str) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        SCAN_DEADLINE_REASON => Some(ScanStopKind::Deadline),
        IO_CEILING_REASON => Some(ScanStopKind::IoCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// The single stop-provenance owner. Port of `scan::scan_stop_kind`:
/// same shapes, same pid scoping, never a substring match.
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

/// Whether `reason` is a genuine scan work-ceiling stop. Port of
/// `scan::is_work_ceiling_stop`.
pub(crate) fn is_work_ceiling_stop(reason: &str) -> bool {
    scan_stop_kind(reason, None) == Some(ScanStopKind::WorkCeiling)
}

/// Budget-exhaustion reasons: the capture's own limits. Port of the
/// private `BUDGET_EXHAUSTION_REASONS` membership in `scan.rs`.
pub(crate) fn is_capture_budget_stop_reason(reason: &'static str) -> bool {
    matches!(
        reason,
        _ if reason == WORK_CEILING_REASON
            || reason == SCAN_DEADLINE_REASON
            || reason == SCAN_CLOCK_REASON
            || reason == IO_CEILING_REASON
            || reason == TABLE_WINDOW_CEILING_REASON
            || reason == INTERFACE_WINDOW_CEILING_REASON
            || reason == COLLECTION_STOP_REASON
    )
}

/// Whether a skip reason names a capture-wide budget stop, alone or as
/// the detail of a refusal. Port of `scan::names_capture_budget_stop`.
pub(crate) fn names_capture_budget_stop(reason: &str) -> bool {
    [
        WORK_CEILING_REASON,
        SCAN_DEADLINE_REASON,
        SCAN_CLOCK_REASON,
        IO_CEILING_REASON,
        TABLE_WINDOW_CEILING_REASON,
        INTERFACE_WINDOW_CEILING_REASON,
        COLLECTION_STOP_REASON,
    ]
    .iter()
    .any(|budget| reason.contains(budget))
}

/// The pin-time mount-table read failure for `pid`. Port of
/// `scan::mount_table_read_reason`.
pub(crate) fn mount_table_read_reason(pid: u32, detail: &str) -> String {
    format!("cannot read pid {pid}'s mount table: {detail}")
}

/// The pid and detail of a [`mount_table_read_reason`] row. Port of
/// `scan::parse_mount_table_read_reason`: same digit-only pid rule.
pub(crate) fn parse_mount_table_read_reason(reason: &str) -> Option<(u32, &str)> {
    let rest = reason.strip_prefix("cannot read pid ")?;
    let (pid, detail) = rest.split_once("'s mount table: ")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((pid.parse().ok()?, detail))
}

/// Shell-quote a module path for the suggested discover command. Port of
/// the private `shell_quote_module_path` in `scan.rs`: same safe set,
/// same quoting.
fn shell_quote_module_path(module_path: &str) -> String {
    let safe = !module_path.is_empty()
        && module_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if safe {
        return module_path.to_string();
    }
    let mut quoted = String::with_capacity(module_path.len() + 2);
    quoted.push('\'');
    let mut first = true;
    for part in module_path.split('\'') {
        if !first {
            quoted.push_str("'\\''");
        }
        first = false;
        quoted.push_str(part);
    }
    quoted.push('\'');
    quoted
}

/// Skip reason for a module whose table the memory scan cannot see. Port
/// of `scan::no_table_found_reason`.
pub(crate) fn no_table_found_reason(module_path: &str, hinted: bool) -> String {
    let named = if hinted {
        "matched a --module hint; "
    } else {
        ""
    };
    let quoted = shell_quote_module_path(module_path);
    format!(
        "{named}{NO_TABLE_FOUND_MARKER}; a table built at run time in .bss or on the heap is \
         outside the memory scan's reach; to observe it, run p11scope-discover --module \
         {quoted} -o <manifest.json> and pass --manifest <manifest.json>"
    )
}

// ---------------------------------------------------------------------------
// Capture vocabulary (ports of `render.rs` consts).
// ---------------------------------------------------------------------------

/// The skip reason of a NULL function-table entry. Port of
/// `render::NULL_POINTER_REASON`.
pub(crate) const NULL_POINTER_REASON: &str = "null pointer";
/// Port of `render::DISCOVERY_SUBJECT` (private): the redacted subject.
pub(crate) const DISCOVERY_SUBJECT: &str = "discovery subject";
/// Port of `render::COVERAGE_RETIRED_SUBJECT`.
pub(crate) const COVERAGE_RETIRED_SUBJECT: &str = "counting coverage";
/// Port of `render::COVERAGE_RETIRED_REASON`.
pub(crate) const COVERAGE_RETIRED_REASON: &str =
    "counting probes were retired mid-capture; calls in the retire window were not observed";
/// Port of `render::RUN_TREE_SUBJECT`.
pub(crate) const RUN_TREE_SUBJECT: &str = "run process tree";
/// Port of `render::RUN_TREE_SURVIVORS`.
pub(crate) const RUN_TREE_SURVIVORS: &str = "process-tree members were still present when the command exited; their calls after the run end are out of scope";
/// Port of `render::RUN_TREE_DEGRADED`.
pub(crate) const RUN_TREE_DEGRADED: &str = "only the started command is observed";
/// Port of `render::RUN_TREE_MEMBERSHIP_UNKNOWN`.
pub(crate) const RUN_TREE_MEMBERSHIP_UNKNOWN: &str = "handed-back descendants are unknown";
/// Port of `render::PAUSE_SKIP_SUBJECT`.
pub(crate) const PAUSE_SKIP_SUBJECT: &str = "owned pause";
/// Port of `render::PAUSE_ARM_FAILED_REASON`.
pub(crate) const PAUSE_ARM_FAILED_REASON: &str =
    "the pause arm failed before the first epoch; the owned child ran without pause protection";
/// Port of `render::PAUSE_RELEASE_UNPROVEN_REASON`.
pub(crate) const PAUSE_RELEASE_UNPROVEN_REASON: &str = "the release after a failed pause arm could not be proven; the owned child may have waited stopped";
/// Port of `render::MEMBER_STOP_SKIP_SUBJECT`.
pub(crate) const MEMBER_STOP_SKIP_SUBJECT: &str = "run first-map stop";
/// Port of `render::MEMBER_STOP_UNAVAILABLE_REASON`.
pub(crate) const MEMBER_STOP_UNAVAILABLE_REASON: &str =
    "the run first-map stop was unavailable; descendants ran without first-map protection";
/// Port of `render::LEARNED_SKIP_SUBJECT`.
pub(crate) const LEARNED_SKIP_SUBJECT: &str = "learned provider file";
/// Port of `render::LEARNED_FIRST_RUN_REASON`.
pub(crate) const LEARNED_FIRST_RUN_REASON: &str =
    "a provider file was learned after its first use; its earlier calls were not observed";
/// Port of `render::LEARNED_OVERFLOW_REASON`.
pub(crate) const LEARNED_OVERFLOW_REASON: &str =
    "file-learning events were lost; some provider files may not have been learned";
/// Port of `render::LEARNED_CAP_REASON`.
pub(crate) const LEARNED_CAP_REASON: &str =
    "file learning reached its 32-file per-capture cap; further provider files were not learned";
/// Port of `render::LEARNED_TABLE_CAP_REASON`.
pub(crate) const LEARNED_TABLE_CAP_REASON: &str = "table learning reached its 32-module per-capture cap; further provider tables were not learned";
/// Port of `render::LEARNED_TABLE_UNBOUND_REASON`.
pub(crate) const LEARNED_TABLE_UNBOUND_REASON: &str =
    "a learned provider's tables lost their pinned identity; its calls were not observed";
/// Port of `render::LEARNED_UNAVAILABLE_REASON`.
pub(crate) const LEARNED_UNAVAILABLE_REASON: &str =
    "file learning was unavailable; short-lived first loads of new provider files were not learned";
/// Port of `render::LEARNED_REPLACED_DELETED_REASON`.
pub(crate) const LEARNED_REPLACED_DELETED_REASON: &str =
    "a provider file was replaced or deleted before staging; it was not learned";
/// Port of `render::LEARNED_DISABLED_REASON`.
pub(crate) const LEARNED_DISABLED_REASON: &str = "file learning was disabled by the operator; short-lived first loads of new provider files were not learned";
/// Port of `render::LEARNED_MOUNT_NAMESPACE_REASON`.
pub(crate) const LEARNED_MOUNT_NAMESPACE_REASON: &str = "file learning cannot see filesystems outside the observer's mount namespace; provider files opened only there were not learned";
/// Port of `render::LEARNED_UNMARKED_REASON`.
pub(crate) const LEARNED_UNMARKED_REASON: &str = "some filesystems were not marked for file learning, or a re-mark pass was still pending or could not start; short-lived first loads of new provider files opened only there were not learned";
/// Port of `render::LEARNED_UNJOINED_REASON`.
pub(crate) const LEARNED_UNJOINED_REASON: &str =
    "a learned loader note never joined a planned row; its file is listed unattached";
/// Port of `render::LEARNED_NOTE_AMBIGUOUS_REASON`.
pub(crate) const LEARNED_NOTE_AMBIGUOUS_REASON: &str =
    "a learned note key names more than one live file; the note is listed without file details";
/// Port of `render::LEARNED_NOTE_UNPINNED_REASON`.
pub(crate) const LEARNED_NOTE_UNPINNED_REASON: &str =
    "no live pin remains for a learned note key; the note is listed without file details";
/// Port of `render::LEARNED_PROOF_PAST_RETENTION_REASON`.
pub(crate) const LEARNED_PROOF_PAST_RETENTION_REASON: &str = "a provider file's tables extended past the proof's byte retention, so its exports could not be established; it was not learned";
/// Port of `render::LEARNED_PROOF_SCATTERED_REASON`.
pub(crate) const LEARNED_PROOF_SCATTERED_REASON: &str = "a provider file's section and dynamic-segment views disagreed, so its exports could not be established; it was not learned";
/// Port of `render::LEARNED_PROOF_WITNESS_REASON`.
pub(crate) const LEARNED_PROOF_WITNESS_REASON: &str = "a provider file's exports witness faulted mid-walk, so its exports could not be established; it was not learned";
/// Port of `render::LEARNED_PROOF_REFUSED_REASON`.
pub(crate) const LEARNED_PROOF_REFUSED_REASON: &str = "a provider file refused examination, so its exports could not be established; it was not learned";
/// Port of `render::METRICS_SHORT_LIVED_SUBJECT`.
pub(crate) const METRICS_SHORT_LIVED_SUBJECT: &str = "metrics short-lived scope";
/// Port of `render::METRICS_SHORT_LIVED_REASON`.
pub(crate) const METRICS_SHORT_LIVED_REASON: &str = "providers loaded only by short-lived processes are not attached in metrics mode (no file learning)";

/// Port of the private `DISCOVERY_UNAVAILABLE` in `render.rs`.
pub(crate) const DISCOVERY_UNAVAILABLE: &str = "discovery unavailable";
/// Port of the private `MID_FLIGHT_REASON` in `render.rs`.
pub(crate) const MID_FLIGHT_REASON: &str = "process exited mid-flight";
/// Port of `render::EXIT_RESCAN_PUBLIC_REASON`.
pub(crate) const EXIT_RESCAN_PUBLIC_REASON: &str = "process exited during its memory re-scan";
/// Port of `render::EXIT_RESCAN_UNPROVEN_PUBLIC_REASON`.
pub(crate) const EXIT_RESCAN_UNPROVEN_PUBLIC_REASON: &str = "exit not proven at capture end";
/// Port of the private `SCAN_BUDGET_REASON` in `render.rs`.
pub(crate) const SCAN_BUDGET_REASON: &str = "scan budget exhausted";
/// Port of the private `LOADER_CONTEXT_REASON` in `render.rs`.
pub(crate) const LOADER_CONTEXT_REASON: &str = "no unique attached loader context";
/// Port of the private `ENTRY_UNAVAILABLE` in `render.rs`.
pub(crate) const ENTRY_UNAVAILABLE: &str = "function entry unavailable";
/// Port of the private `TABLE_UNAVAILABLE` in `render.rs`.
pub(crate) const TABLE_UNAVAILABLE: &str = "function table unavailable in file-backed data";
/// Port of the private `SHARED_OVERLAY_UNCERTAINTY` in `render.rs`.
pub(crate) const SHARED_OVERLAY_UNCERTAINTY: &str = "shared-overlay physical identity is uncertain; a distinct byte-identical instance may be unobserved";
/// Port of the private `PHYSICAL_IDENTITY_AMBIGUITY` in `render.rs`.
pub(crate) const PHYSICAL_IDENTITY_AMBIGUITY: &str =
    "physical identity is ambiguous; the collision group was not attached";
/// Port of the private `UNSUPPORTED_TABLE_VERSION` in `render.rs`.
pub(crate) const UNSUPPORTED_TABLE_VERSION: &str =
    "unsupported function-table version; the scanner does not walk this layout";
/// Port of the private `STATIC_GAP_INCOMPLETE` in `render.rs`.
pub(crate) const STATIC_GAP_INCOMPLETE: &str = "static probe coverage gap incomplete";
/// Port of the private `STATIC_GAP_RECOVERED` in `render.rs`.
pub(crate) const STATIC_GAP_RECOVERED: &str = "static probes detached and exact pairs reattached";
/// Port of the private `PROCESS_VIEW_CAPACITY_EXHAUSTED` in `render.rs`.
pub(crate) const PROCESS_VIEW_CAPACITY_EXHAUSTED: &str =
    "capture process-view capacity was exhausted; remaining generations were not scanned";
/// Port of the private `LOADER_CONTEXT_CAPACITY_EXHAUSTED` in `render.rs`.
pub(crate) const LOADER_CONTEXT_CAPACITY_EXHAUSTED: &str =
    "loader context capacity 256 is exhausted";
/// Port of the private `LOADER_CONTEXT_CHILD_RESERVE` in `render.rs`.
pub(crate) const LOADER_CONTEXT_CHILD_RESERVE: &str = "loader contexts 249-256 are reserved for the run's own command; a descendant arm past 248 was refused";
/// Port of the private `LOADER_SCAN_LEDGER_EXCEEDED` in `render.rs`.
pub(crate) const LOADER_SCAN_LEDGER_EXCEEDED: &str =
    "a deferred loader memory scan exceeded the bounded loader-context ledger";
/// Port of the private `LOADER_ARM_LEDGER_FULL` in `render.rs`.
pub(crate) const LOADER_ARM_LEDGER_FULL: &str = "the bounded loader-arm catch-up ledger was full";
/// Port of the private `MANIFEST_OBJECT_UNAVAILABLE` in `render.rs`.
pub(crate) const MANIFEST_OBJECT_UNAVAILABLE: &str = "manifest object unavailable";
/// Port of the private `PREARM_OBJECT_UNAVAILABLE` in `render.rs`.
pub(crate) const PREARM_OBJECT_UNAVAILABLE: &str = "prearm object unavailable";
/// Port of the private `DISCOVERY_TRANSPORT_UNAVAILABLE` in `render.rs`.
pub(crate) const DISCOVERY_TRANSPORT_UNAVAILABLE: &str = "discovery transport unavailable";
/// Port of the private `DEEP_SCAN_SELECTION_CAPPED` in `render.rs`.
pub(crate) const DEEP_SCAN_SELECTION_CAPPED: &str = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";

// ---------------------------------------------------------------------------
// Projection matchers (ports of private `render.rs` helpers).
// ---------------------------------------------------------------------------

/// Split leading ASCII digits. Port of the private `split_leading_digits`
/// in `render.rs`.
fn split_leading_digits(text: &str) -> Option<(&str, &str)> {
    let end = text.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    Some((&text[..end], &text[end..]))
}

/// The engine's view-capacity sentence with its configured limit value
/// still in place. Port of the private `is_view_capacity_exhaustion` in
/// `render.rs`: exact prefix, ASCII digits, exact suffix, whole string
/// consumed.
fn is_view_capacity_exhaustion(reason: &str) -> bool {
    const PREFIX: &str = "capture process-view capacity ";
    const SUFFIX: &str = " was exhausted; remaining generations were not scanned";
    let Some(rest) = reason.strip_prefix(PREFIX) else {
        return false;
    };
    let Some(value) = rest.strip_suffix(SUFFIX) else {
        return false;
    };
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// The engine's three scan-cap sentences with their count values still in
/// place. Port of the private `is_scan_cap_selection` in `render.rs`.
fn is_scan_cap_selection(reason: &str) -> bool {
    // All three open with "{total} processes in scope; ".
    let Some((_, rest)) = split_leading_digits(reason) else {
        return false;
    };
    let rest = match rest.strip_prefix(" processes in scope; ") {
        Some(rest) => rest,
        None => return false,
    };
    // Initial: "discovery selected {selected} for deep scanning by
    // provider rarity (limit {cap}); unselected processes may contain
    // undiscovered providers".
    if let Some(rest) = rest.strip_prefix("discovery selected ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest.strip_prefix(" for deep scanning by provider rarity (limit ") {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == "); unselected processes may contain undiscovered providers";
    }
    // Live: "live discovery selected {selected} new candidate(s) for
    // deep scanning by provider rarity (limit {cap})".
    if let Some(rest) = rest.strip_prefix("live discovery selected ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest.strip_prefix(" new candidate") {
            Some(rest) => rest,
            None => return false,
        };
        // Singular "candidate" or plural "candidates"; both are engine
        // forms (1 vs otherwise). Either suffix is fixed wording.
        let rest = rest.strip_prefix('s').unwrap_or(rest);
        let rest = match rest.strip_prefix(" for deep scanning by provider rarity (limit ") {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == ")";
    }
    // Deferred: "live discovery deferred {deferred} unscanned processes
    // to the periodic reconciliation sweep (limit {cap})".
    if let Some(rest) = rest.strip_prefix("live discovery deferred ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest
            .strip_prefix(" unscanned processes to the periodic reconciliation sweep (limit ")
        {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == ")";
    }
    false
}

/// Closed allowlist of fixed product-limit skips. Port of the private
/// `limit_skip_reason` in `render.rs`: same arms, same order.
fn limit_skip_reason(subject: &str, reason: &str) -> Option<&'static str> {
    if subject == "process view" && is_view_capacity_exhaustion(reason) {
        return Some(PROCESS_VIEW_CAPACITY_EXHAUSTED);
    }
    if (subject == "live loader arming" || subject == "owned initial-set discovery")
        && reason == LOADER_CONTEXT_CAPACITY_EXHAUSTED
    {
        return Some(LOADER_CONTEXT_CAPACITY_EXHAUSTED);
    }
    if subject == "live loader arming" && reason == LOADER_CONTEXT_CHILD_RESERVE {
        return Some(LOADER_CONTEXT_CHILD_RESERVE);
    }
    if subject == "live loader memory discovery" && reason == LOADER_SCAN_LEDGER_EXCEEDED {
        return Some(LOADER_SCAN_LEDGER_EXCEEDED);
    }
    if subject == "post-arm provider discovery" && reason == LOADER_ARM_LEDGER_FULL {
        return Some(LOADER_ARM_LEDGER_FULL);
    }
    if subject == "live discovery work budget"
        && reason == super::deferral::WORK_INTERVAL_GAP_REASON
    {
        return Some(super::deferral::WORK_INTERVAL_GAP_REASON);
    }
    if is_scan_cap_selection(reason) {
        return Some(DEEP_SCAN_SELECTION_CAPPED);
    }
    None
}

/// Whether an internal skip is one of the six mid-flight generation
/// pairs. Port of the private `is_mid_flight_pair` in `render.rs`.
fn is_mid_flight_pair(subject: &str, reason: &str) -> bool {
    matches!(
        (subject, reason),
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
        ) | (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during inventory preflight",
        ) | (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during post-retirement preflight",
        ) | (
            "live discovery generation",
            "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
        ) | (
            "live discovery record",
            "a structurally valid private terminal record failed exact live resolution",
        ) | (
            "process view",
            "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered",
        )
    )
}

/// Whether a subject names one pid's `/proc/<pid>/mem`. Port of the
/// private `is_mem_open_subject` in `render.rs`.
fn is_mem_open_subject(subject: &str) -> bool {
    subject
        .strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/mem"))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether an internal skip is a proven-exit exit-rescan record. Port
/// of the private `is_exit_rescan_pair` in `render.rs`.
fn is_exit_rescan_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject) && reason.starts_with(EXIT_RESCAN_ENGINE_REASON)
}

/// Whether an internal skip is a never-proven exit-rescan record. Port
/// of the private `is_exit_rescan_unproven_pair` in `render.rs`.
fn is_exit_rescan_unproven_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject) && reason == EXIT_RESCAN_ENGINE_UNPROVEN_REASON
}

/// Whether an internal skip is one of the two no-unique-loader-context
/// pairs. Port of the private `is_loader_context_pair` in `render.rs`.
fn is_loader_context_pair(subject: &str, reason: &str) -> bool {
    matches!(
        (subject, reason),
        (
            "live export hook",
            "a refreshed provider had no unique attached loader context",
        ) | (
            "live manifest getter hook",
            "a manifest getter's process had no unique attached loader context",
        )
    )
}

// ---------------------------------------------------------------------------
// Typed skip kinds.
// ---------------------------------------------------------------------------

/// Which finite run-tree reason a run-tree gap carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunTreeReason {
    Survivors,
    Degraded,
    MembershipUnknown,
}

impl RunTreeReason {
    pub(crate) fn all() -> &'static [Self] {
        &[Self::Survivors, Self::Degraded, Self::MembershipUnknown]
    }

    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Survivors => RUN_TREE_SURVIVORS,
            Self::Degraded => RUN_TREE_DEGRADED,
            Self::MembershipUnknown => RUN_TREE_MEMBERSHIP_UNKNOWN,
        }
    }

    fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            _ if reason == RUN_TREE_SURVIVORS => Some(Self::Survivors),
            _ if reason == RUN_TREE_DEGRADED => Some(Self::Degraded),
            _ if reason == RUN_TREE_MEMBERSHIP_UNKNOWN => Some(Self::MembershipUnknown),
            _ => None,
        }
    }
}

/// Which finite pause reason an owned-pause gap carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PauseReason {
    ArmFailed,
    ReleaseUnproven,
}

impl PauseReason {
    pub(crate) fn all() -> &'static [Self] {
        &[Self::ArmFailed, Self::ReleaseUnproven]
    }

    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::ArmFailed => PAUSE_ARM_FAILED_REASON,
            Self::ReleaseUnproven => PAUSE_RELEASE_UNPROVEN_REASON,
        }
    }

    fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            _ if reason == PAUSE_ARM_FAILED_REASON => Some(Self::ArmFailed),
            _ if reason == PAUSE_RELEASE_UNPROVEN_REASON => Some(Self::ReleaseUnproven),
            _ => None,
        }
    }
}

/// Which of the seventeen finite learned-file reasons a learned gap
/// carries. Same order as the old projection arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LearnedReason {
    FirstRun,
    Overflow,
    Cap,
    TableCap,
    TableUnbound,
    Unavailable,
    ReplacedDeleted,
    Disabled,
    MountNamespace,
    Unmarked,
    Unjoined,
    NoteAmbiguous,
    NoteUnpinned,
    ProofPastRetention,
    ProofScattered,
    ProofWitness,
    ProofRefused,
}

impl LearnedReason {
    pub(crate) fn all() -> &'static [Self] {
        use LearnedReason as R;
        &[
            R::FirstRun,
            R::Overflow,
            R::Cap,
            R::TableCap,
            R::TableUnbound,
            R::Unavailable,
            R::ReplacedDeleted,
            R::Disabled,
            R::MountNamespace,
            R::Unmarked,
            R::Unjoined,
            R::NoteAmbiguous,
            R::NoteUnpinned,
            R::ProofPastRetention,
            R::ProofScattered,
            R::ProofWitness,
            R::ProofRefused,
        ]
    }

    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::FirstRun => LEARNED_FIRST_RUN_REASON,
            Self::Overflow => LEARNED_OVERFLOW_REASON,
            Self::Cap => LEARNED_CAP_REASON,
            Self::TableCap => LEARNED_TABLE_CAP_REASON,
            Self::TableUnbound => LEARNED_TABLE_UNBOUND_REASON,
            Self::Unavailable => LEARNED_UNAVAILABLE_REASON,
            Self::ReplacedDeleted => LEARNED_REPLACED_DELETED_REASON,
            Self::Disabled => LEARNED_DISABLED_REASON,
            Self::MountNamespace => LEARNED_MOUNT_NAMESPACE_REASON,
            Self::Unmarked => LEARNED_UNMARKED_REASON,
            Self::Unjoined => LEARNED_UNJOINED_REASON,
            Self::NoteAmbiguous => LEARNED_NOTE_AMBIGUOUS_REASON,
            Self::NoteUnpinned => LEARNED_NOTE_UNPINNED_REASON,
            Self::ProofPastRetention => LEARNED_PROOF_PAST_RETENTION_REASON,
            Self::ProofScattered => LEARNED_PROOF_SCATTERED_REASON,
            Self::ProofWitness => LEARNED_PROOF_WITNESS_REASON,
            Self::ProofRefused => LEARNED_PROOF_REFUSED_REASON,
        }
    }

    fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            _ if reason == LEARNED_FIRST_RUN_REASON => Some(Self::FirstRun),
            _ if reason == LEARNED_OVERFLOW_REASON => Some(Self::Overflow),
            _ if reason == LEARNED_CAP_REASON => Some(Self::Cap),
            _ if reason == LEARNED_TABLE_CAP_REASON => Some(Self::TableCap),
            _ if reason == LEARNED_TABLE_UNBOUND_REASON => Some(Self::TableUnbound),
            _ if reason == LEARNED_UNAVAILABLE_REASON => Some(Self::Unavailable),
            _ if reason == LEARNED_REPLACED_DELETED_REASON => Some(Self::ReplacedDeleted),
            _ if reason == LEARNED_DISABLED_REASON => Some(Self::Disabled),
            _ if reason == LEARNED_MOUNT_NAMESPACE_REASON => Some(Self::MountNamespace),
            _ if reason == LEARNED_UNMARKED_REASON => Some(Self::Unmarked),
            _ if reason == LEARNED_UNJOINED_REASON => Some(Self::Unjoined),
            _ if reason == LEARNED_NOTE_AMBIGUOUS_REASON => Some(Self::NoteAmbiguous),
            _ if reason == LEARNED_NOTE_UNPINNED_REASON => Some(Self::NoteUnpinned),
            _ if reason == LEARNED_PROOF_PAST_RETENTION_REASON => Some(Self::ProofPastRetention),
            _ if reason == LEARNED_PROOF_SCATTERED_REASON => Some(Self::ProofScattered),
            _ if reason == LEARNED_PROOF_WITNESS_REASON => Some(Self::ProofWitness),
            _ if reason == LEARNED_PROOF_REFUSED_REASON => Some(Self::ProofRefused),
            _ => None,
        }
    }
}

/// One internal scan sentence, before capture projection. The leaf
/// vocabulary of `scan.rs`: each variant's template is one producer
/// sentence. Verified against the old consts (public) or the old
/// stop matcher (the three private mapping sentences).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InternalSkip {
    ReplacedProvider,
    MapsCeiling,
    MapsEntryCeiling,
    MountinfoCeiling,
    MountinfoEntryCeiling,
    MountinfoResume,
    MountinfoParkRefused,
    MountinfoGenerationChanged,
    IoCeiling,
    PerObjectAllowance,
    WorkCeiling,
    ScanDeadline,
    ScanClock,
    TableWindowCeiling,
    InterfaceWindowCeiling,
    CollectionStop,
    InitialMapsUnavailable,
    FinalMapsUnavailable,
    GenerationChanged,
    HintNotMapped,
    NoAbsolutePathname,
}

impl InternalSkip {
    /// The producer sentence. Same text as the old const.
    pub(crate) fn template(self) -> &'static str {
        match self {
            Self::ReplacedProvider => REPLACED_PROVIDER_REASON,
            Self::MapsCeiling => MAPS_CEILING_REASON,
            Self::MapsEntryCeiling => MAPS_ENTRY_CEILING_REASON,
            Self::MountinfoCeiling => MOUNTINFO_CEILING_REASON,
            Self::MountinfoEntryCeiling => MOUNTINFO_ENTRY_CEILING_REASON,
            Self::MountinfoResume => MOUNTINFO_RESUME_REASON,
            Self::MountinfoParkRefused => MOUNTINFO_PARK_REFUSED_REASON,
            Self::MountinfoGenerationChanged => MOUNTINFO_GENERATION_CHANGED_REASON,
            Self::IoCeiling => IO_CEILING_REASON,
            Self::PerObjectAllowance => PER_OBJECT_ALLOWANCE_REASON,
            Self::WorkCeiling => WORK_CEILING_REASON,
            Self::ScanDeadline => SCAN_DEADLINE_REASON,
            Self::ScanClock => SCAN_CLOCK_REASON,
            Self::TableWindowCeiling => TABLE_WINDOW_CEILING_REASON,
            Self::InterfaceWindowCeiling => INTERFACE_WINDOW_CEILING_REASON,
            Self::CollectionStop => COLLECTION_STOP_REASON,
            Self::InitialMapsUnavailable => INITIAL_MAPS_UNAVAILABLE_REASON,
            Self::FinalMapsUnavailable => FINAL_MAPS_UNAVAILABLE_REASON,
            Self::GenerationChanged => SCAN_GENERATION_CHANGED_REASON,
            Self::HintNotMapped => HINT_NOT_MAPPED_REASON,
            Self::NoAbsolutePathname => NO_ABSOLUTE_PATHNAME_REASON,
        }
    }

    /// Every leaf variant, for the catalogue and the closed-vocabulary
    /// tests.
    pub(crate) fn all() -> &'static [Self] {
        use InternalSkip as K;
        &[
            K::ReplacedProvider,
            K::MapsCeiling,
            K::MapsEntryCeiling,
            K::MountinfoCeiling,
            K::MountinfoEntryCeiling,
            K::MountinfoResume,
            K::MountinfoParkRefused,
            K::MountinfoGenerationChanged,
            K::IoCeiling,
            K::PerObjectAllowance,
            K::WorkCeiling,
            K::ScanDeadline,
            K::ScanClock,
            K::TableWindowCeiling,
            K::InterfaceWindowCeiling,
            K::CollectionStop,
            K::InitialMapsUnavailable,
            K::FinalMapsUnavailable,
            K::GenerationChanged,
            K::HintNotMapped,
            K::NoAbsolutePathname,
        ]
    }
}

/// The typed kind of one capture skip: one variant per projection arm of
/// `render::capture_skipped_out`, in the same decision order. At the
/// switch `scan::Skipped` gains this kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SkipKind {
    ViewCapacityExhausted,
    LoaderContextCapacity,
    LoaderChildReserve,
    LoaderScanLedger,
    LoaderArmLedger,
    WorkCeilingDeferred,
    DeepScanCapped,
    RunTree(RunTreeReason),
    CoverageRetired,
    Pause(PauseReason),
    MemberStopUnavailable,
    Learned(LearnedReason),
    MetricsShortLived,
    DroppedPass,
    FunctionNull,
    FunctionEntry,
    GatedNull,
    MidFlight,
    ExitRescan,
    ExitRescanUnproven,
    ScanBudget,
    LoaderContextMissing,
    StaticGapIncomplete,
    StaticGapRecovered,
    OverlayUncertainty,
    IdentityAmbiguity,
    TableVersion,
    TableUnavailable,
    ManifestUnavailable,
    PrearmUnavailable,
    TransportUnavailable,
    GenericDiscovery,
}

impl SkipKind {
    /// Classify an internal skip. Same decision order as
    /// `render::capture_skipped_out`. `is_function_subject` is the
    /// `kinds::function_id` verdict, taken as an input so function-name
    /// recognition stays in `kinds`.
    pub(crate) fn classify(subject: &str, reason: &str, is_function_subject: bool) -> Self {
        if let Some(public) = limit_skip_reason(subject, reason) {
            return if public == PROCESS_VIEW_CAPACITY_EXHAUSTED {
                Self::ViewCapacityExhausted
            } else if public == LOADER_CONTEXT_CAPACITY_EXHAUSTED {
                Self::LoaderContextCapacity
            } else if public == LOADER_CONTEXT_CHILD_RESERVE {
                Self::LoaderChildReserve
            } else if public == LOADER_SCAN_LEDGER_EXCEEDED {
                Self::LoaderScanLedger
            } else if public == LOADER_ARM_LEDGER_FULL {
                Self::LoaderArmLedger
            } else if public == super::deferral::WORK_INTERVAL_GAP_REASON {
                Self::WorkCeilingDeferred
            } else {
                debug_assert_eq!(public, DEEP_SCAN_SELECTION_CAPPED);
                Self::DeepScanCapped
            };
        }
        if subject == RUN_TREE_SUBJECT
            && let Some(which) = RunTreeReason::from_reason(reason)
        {
            return Self::RunTree(which);
        }
        if subject == COVERAGE_RETIRED_SUBJECT && reason == COVERAGE_RETIRED_REASON {
            return Self::CoverageRetired;
        }
        if subject == PAUSE_SKIP_SUBJECT
            && let Some(which) = PauseReason::from_reason(reason)
        {
            return Self::Pause(which);
        }
        if subject == MEMBER_STOP_SKIP_SUBJECT && reason == MEMBER_STOP_UNAVAILABLE_REASON {
            return Self::MemberStopUnavailable;
        }
        if subject == LEARNED_SKIP_SUBJECT
            && let Some(which) = LearnedReason::from_reason(reason)
        {
            return Self::Learned(which);
        }
        if subject == METRICS_SHORT_LIVED_SUBJECT && reason == METRICS_SHORT_LIVED_REASON {
            return Self::MetricsShortLived;
        }
        let gated_null =
            subject == crate::plan::UNKNOWN_FUNCTION_NAME && reason == NULL_POINTER_REASON;
        if subject == "live inventory pass" || subject == "live process admission" {
            return Self::DroppedPass;
        }
        if is_function_subject {
            return if reason == NULL_POINTER_REASON {
                Self::FunctionNull
            } else {
                Self::FunctionEntry
            };
        }
        if gated_null {
            return Self::GatedNull;
        }
        if is_mid_flight_pair(subject, reason) {
            return Self::MidFlight;
        }
        if is_exit_rescan_pair(subject, reason) {
            return Self::ExitRescan;
        }
        if is_exit_rescan_unproven_pair(subject, reason) {
            return Self::ExitRescanUnproven;
        }
        if reason.contains(WORK_CEILING_REASON) {
            return Self::ScanBudget;
        }
        if is_loader_context_pair(subject, reason) {
            return Self::LoaderContextMissing;
        }
        if subject == "physical static probe gap"
            && reason
                == "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete"
        {
            return Self::StaticGapIncomplete;
        }
        if subject == "physical static probe gap"
            && reason
                == "static probes detached and final exact pairs reattached; the physical coverage interval remains in history"
        {
            return Self::StaticGapRecovered;
        }
        if reason.contains("cannot prove physical identity across overlay instances") {
            return Self::OverlayUncertainty;
        }
        if reason.contains("physical identity is ambiguous") {
            return Self::IdentityAmbiguity;
        }
        if reason.contains("unsupported function-table version") {
            return Self::TableVersion;
        }
        if reason.contains("table header extends past the object's file-backed data")
            || reason.contains(NO_TABLE_FOUND_MARKER)
        {
            return Self::TableUnavailable;
        }
        if reason.starts_with("manifest object unavailable") {
            return Self::ManifestUnavailable;
        }
        if reason.starts_with("prearm object unavailable") {
            return Self::PrearmUnavailable;
        }
        if reason.starts_with("discovery transport unavailable")
            || (subject == "live discovery transport" && reason.contains("transport failure"))
        {
            return Self::TransportUnavailable;
        }
        Self::GenericDiscovery
    }

    /// The public record for a kind. Same outputs as
    /// `render::capture_skipped_out`: fixed subjects keep theirs, function
    /// subjects keep the subject, everything else folds to the discovery
    /// subject. `is_function_subject` is the same verdict `classify` took.
    pub(crate) fn render(self, subject: &str, is_function_subject: bool) -> SkippedOut {
        let gated_null = subject == crate::plan::UNKNOWN_FUNCTION_NAME && self == Self::GatedNull;
        match self {
            Self::ViewCapacityExhausted => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: PROCESS_VIEW_CAPACITY_EXHAUSTED.into(),
            },
            Self::LoaderContextCapacity => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: LOADER_CONTEXT_CAPACITY_EXHAUSTED.into(),
            },
            Self::LoaderChildReserve => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: LOADER_CONTEXT_CHILD_RESERVE.into(),
            },
            Self::LoaderScanLedger => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: LOADER_SCAN_LEDGER_EXCEEDED.into(),
            },
            Self::LoaderArmLedger => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: LOADER_ARM_LEDGER_FULL.into(),
            },
            Self::WorkCeilingDeferred => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: super::deferral::WORK_INTERVAL_GAP_REASON.into(),
            },
            Self::DeepScanCapped => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: DEEP_SCAN_SELECTION_CAPPED.into(),
            },
            Self::RunTree(which) => SkippedOut {
                name: RUN_TREE_SUBJECT.into(),
                reason: which.reason().into(),
            },
            Self::CoverageRetired => SkippedOut {
                name: COVERAGE_RETIRED_SUBJECT.into(),
                reason: COVERAGE_RETIRED_REASON.into(),
            },
            Self::Pause(which) => SkippedOut {
                name: PAUSE_SKIP_SUBJECT.into(),
                reason: which.reason().into(),
            },
            Self::MemberStopUnavailable => SkippedOut {
                name: MEMBER_STOP_SKIP_SUBJECT.into(),
                reason: MEMBER_STOP_UNAVAILABLE_REASON.into(),
            },
            Self::Learned(which) => SkippedOut {
                name: LEARNED_SKIP_SUBJECT.into(),
                reason: which.reason().into(),
            },
            Self::MetricsShortLived => SkippedOut {
                name: METRICS_SHORT_LIVED_SUBJECT.into(),
                reason: METRICS_SHORT_LIVED_REASON.into(),
            },
            Self::DroppedPass
            | Self::MidFlight
            | Self::ExitRescan
            | Self::ExitRescanUnproven
            | Self::ScanBudget
            | Self::LoaderContextMissing
            | Self::StaticGapIncomplete
            | Self::StaticGapRecovered
            | Self::OverlayUncertainty
            | Self::IdentityAmbiguity
            | Self::TableVersion
            | Self::TableUnavailable
            | Self::ManifestUnavailable
            | Self::PrearmUnavailable
            | Self::TransportUnavailable
            | Self::GenericDiscovery => {
                let reason = match self {
                    Self::DroppedPass | Self::GenericDiscovery => DISCOVERY_UNAVAILABLE,
                    Self::MidFlight => MID_FLIGHT_REASON,
                    Self::ExitRescan => EXIT_RESCAN_PUBLIC_REASON,
                    Self::ExitRescanUnproven => EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
                    Self::ScanBudget => SCAN_BUDGET_REASON,
                    Self::LoaderContextMissing => LOADER_CONTEXT_REASON,
                    Self::StaticGapIncomplete => STATIC_GAP_INCOMPLETE,
                    Self::StaticGapRecovered => STATIC_GAP_RECOVERED,
                    Self::OverlayUncertainty => SHARED_OVERLAY_UNCERTAINTY,
                    Self::IdentityAmbiguity => PHYSICAL_IDENTITY_AMBIGUITY,
                    Self::TableVersion => UNSUPPORTED_TABLE_VERSION,
                    Self::TableUnavailable => TABLE_UNAVAILABLE,
                    Self::ManifestUnavailable => MANIFEST_OBJECT_UNAVAILABLE,
                    Self::PrearmUnavailable => PREARM_OBJECT_UNAVAILABLE,
                    Self::TransportUnavailable => DISCOVERY_TRANSPORT_UNAVAILABLE,
                    _ => unreachable!("matched above"),
                };
                SkippedOut {
                    name: DISCOVERY_SUBJECT.into(),
                    reason: reason.into(),
                }
            }
            Self::FunctionNull => SkippedOut {
                name: subject.to_string(),
                reason: NULL_POINTER_REASON.into(),
            },
            Self::FunctionEntry => SkippedOut {
                name: subject.to_string(),
                reason: ENTRY_UNAVAILABLE.into(),
            },
            Self::GatedNull => {
                // Old code keeps the subject when it is a function or the
                // gated null; every other kind folds above.
                debug_assert!(gated_null || is_function_subject);
                SkippedOut {
                    name: subject.to_string(),
                    reason: NULL_POINTER_REASON.into(),
                }
            }
        }
    }

    /// Every fixed-subject kind's public subject, for the catalogue.
    pub(crate) fn subject_class_hint(self) -> super::gap::SubjectClass {
        use super::gap::SubjectClass as C;
        match self {
            Self::RunTree(_) => C::RunTree,
            Self::CoverageRetired => C::CountingCoverage,
            Self::Pause(_) => C::OwnedPause,
            Self::MemberStopUnavailable => C::RunStop,
            Self::Learned(_) => C::LearnedFile,
            Self::MetricsShortLived => C::MetricsScope,
            Self::FunctionNull | Self::FunctionEntry | Self::GatedNull => C::FunctionEntry,
            Self::StaticGapIncomplete | Self::StaticGapRecovered => C::StaticProbe,
            _ => C::Discovery,
        }
    }
}

/// Convert an untyped internal discovery loss into the finite public
/// capture record. Port of `render::capture_skipped_out`: same
/// `kinds::function_id` verdict, same arms, same outputs.
pub(crate) fn project_skip(s: &Skipped) -> SkippedOut {
    let is_function_subject = crate::kinds::function_id(&s.subject).is_some();
    SkipKind::classify(&s.subject, &s.reason, is_function_subject)
        .render(&s.subject, is_function_subject)
}

// ---------------------------------------------------------------------------
// Owned-handoff vocabulary (ports of private `run.rs` consts).
//
// The handoff seals file these twelve reasons directly into
// `evidence.skipped[]` (schema v3 closed enum); they never flow through
// `capture_skipped_out`, so they form their own typed family instead of
// projection arms. The old consts are private: the texts are pinned by
// the two-way schema test (a typo fails both directions) and the old
// `owned_handoff_gap_reasons_are_schema_reasons` oracle.
// ---------------------------------------------------------------------------

/// Port of the private `HANDOFF_REASON_STEP_PROFILE` in `run.rs`.
pub(crate) const HANDOFF_REASON_STEP_PROFILE: &str = "the owned startup step failed before the capture loop; the report holds what was captured up to the failure";
/// Port of the private `HANDOFF_REASON_STEP_TRACE` in `run.rs`.
pub(crate) const HANDOFF_REASON_STEP_TRACE: &str = "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure";
/// Port of the private `HANDOFF_REASON_IDENTITY` in `run.rs`.
pub(crate) const HANDOFF_REASON_IDENTITY: &str =
    "the terminal identity recheck failed; provider sameness is unproven";
/// Port of the private `HANDOFF_REASON_TAIL_RETIRE` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_RETIRE: &str =
    "the reaped child's tail could not be retired; its events may be missing or double-counted";
/// Port of the private `HANDOFF_REASON_TAIL_CANCELLED` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_CANCELLED: &str =
    "the reaped child's tail drain was cancelled; its events are unproven";
/// Port of the private `HANDOFF_REASON_TAIL_DEADLINE` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_DEADLINE: &str =
    "the reaped child's tail drain reached its deadline; its events are unproven";
/// Port of the private `HANDOFF_REASON_TAIL_DRAIN` in `run.rs`.
pub(crate) const HANDOFF_REASON_TAIL_DRAIN: &str =
    "the reaped child's tail drain failed; its events are unproven";
/// Port of the private `HANDOFF_REASON_EVENTS_DRAIN` in `run.rs`.
pub(crate) const HANDOFF_REASON_EVENTS_DRAIN: &str =
    "the terminal event drain failed; calls past the failure are unproven";
/// Port of the private `HANDOFF_REASON_EVENTS_OPEN` in `run.rs`.
pub(crate) const HANDOFF_REASON_EVENTS_OPEN: &str =
    "the EVENTS reader could not be opened; calls are unproven";
/// Port of the private `HANDOFF_REASON_COUNTER` in `run.rs`.
pub(crate) const HANDOFF_REASON_COUNTER: &str =
    "the terminal counter read failed; counts are unproven";
/// Port of the private `HANDOFF_REASON_RING_LOSS` in `run.rs`.
pub(crate) const HANDOFF_REASON_RING_LOSS: &str =
    "the ring-loss line could not be emitted; loss is unproven";
/// Port of the private `HANDOFF_REASON_KERNEL` in `run.rs`.
pub(crate) const HANDOFF_REASON_KERNEL: &str =
    "the terminal kernel evidence read failed; loss is unproven";
/// Port of the private `HANDOFF_GAP_PROVIDER_IDENTITY` in `run.rs`.
pub(crate) const HANDOFF_GAP_PROVIDER_IDENTITY: &str = "provider identity";
/// Port of the private `HANDOFF_GAP_ORIGINAL_ROOT_TAIL` in `run.rs`.
pub(crate) const HANDOFF_GAP_ORIGINAL_ROOT_TAIL: &str = "original root tail";
/// Port of the private `HANDOFF_GAP_EVENTS_DRAIN` in `run.rs`.
pub(crate) const HANDOFF_GAP_EVENTS_DRAIN: &str = "events drain";
/// Port of the private `HANDOFF_GAP_COUNTER_COLLECTION` in `run.rs`.
pub(crate) const HANDOFF_GAP_COUNTER_COLLECTION: &str = "counter collection";
/// Port of the private `HANDOFF_GAP_RING_LOSS` in `run.rs`.
pub(crate) const HANDOFF_GAP_RING_LOSS: &str = "ring loss report";
/// Port of the private `HANDOFF_GAP_KERNEL_EVIDENCE` in `run.rs`.
pub(crate) const HANDOFF_GAP_KERNEL_EVIDENCE: &str = "kernel evidence";
/// Port of the private `HANDOFF_STEP_PAUSE_ARM` in `run.rs`.
pub(crate) const HANDOFF_STEP_PAUSE_ARM: &str = "pause arm";
/// Port of the private `HANDOFF_STEP_EXEC` in `run.rs`.
pub(crate) const HANDOFF_STEP_EXEC: &str = "exec handoff";
/// Port of the private `HANDOFF_STEP_POST_RELEASE` in `run.rs`.
pub(crate) const HANDOFF_STEP_POST_RELEASE: &str = "post-release pause revalidation";

/// Which owned startup step a step-failure gap names. The failed step
/// rides in `name`; the reason says report or trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandoffStep {
    PauseArm,
    Exec,
    PostRelease,
}

impl HandoffStep {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::PauseArm => HANDOFF_STEP_PAUSE_ARM,
            Self::Exec => HANDOFF_STEP_EXEC,
            Self::PostRelease => HANDOFF_STEP_POST_RELEASE,
        }
    }

    pub(crate) fn all() -> &'static [Self] {
        &[Self::PauseArm, Self::Exec, Self::PostRelease]
    }
}

/// One owned-handoff skip: the twelve finite reasons the handoff seals
/// file in `evidence.skipped[]`, in producer order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandoffKind {
    StepProfile,
    StepTrace,
    Identity,
    TailRetire,
    TailCancelled,
    TailDeadline,
    TailDrain,
    EventsDrain,
    EventsOpen,
    Counter,
    RingLoss,
    Kernel,
}

impl HandoffKind {
    /// Every handoff kind, for the catalogue and the closed-vocabulary
    /// tests.
    pub(crate) fn all() -> &'static [Self] {
        use HandoffKind as K;
        &[
            K::StepProfile,
            K::StepTrace,
            K::Identity,
            K::TailRetire,
            K::TailCancelled,
            K::TailDeadline,
            K::TailDrain,
            K::EventsDrain,
            K::EventsOpen,
            K::Counter,
            K::RingLoss,
            K::Kernel,
        ]
    }

    /// The filed reason. Same text as the old seal.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::StepProfile => HANDOFF_REASON_STEP_PROFILE,
            Self::StepTrace => HANDOFF_REASON_STEP_TRACE,
            Self::Identity => HANDOFF_REASON_IDENTITY,
            Self::TailRetire => HANDOFF_REASON_TAIL_RETIRE,
            Self::TailCancelled => HANDOFF_REASON_TAIL_CANCELLED,
            Self::TailDeadline => HANDOFF_REASON_TAIL_DEADLINE,
            Self::TailDrain => HANDOFF_REASON_TAIL_DRAIN,
            Self::EventsDrain => HANDOFF_REASON_EVENTS_DRAIN,
            Self::EventsOpen => HANDOFF_REASON_EVENTS_OPEN,
            Self::Counter => HANDOFF_REASON_COUNTER,
            Self::RingLoss => HANDOFF_REASON_RING_LOSS,
            Self::Kernel => HANDOFF_REASON_KERNEL,
        }
    }

    /// The filed subject. `None` for the two step reasons, which file
    /// under the failed step's own name.
    pub(crate) const fn fixed_subject(self) -> Option<&'static str> {
        match self {
            Self::StepProfile | Self::StepTrace => None,
            Self::Identity => Some(HANDOFF_GAP_PROVIDER_IDENTITY),
            Self::TailRetire | Self::TailCancelled | Self::TailDeadline | Self::TailDrain => {
                Some(HANDOFF_GAP_ORIGINAL_ROOT_TAIL)
            }
            Self::EventsDrain | Self::EventsOpen => Some(HANDOFF_GAP_EVENTS_DRAIN),
            Self::Counter => Some(HANDOFF_GAP_COUNTER_COLLECTION),
            Self::RingLoss => Some(HANDOFF_GAP_RING_LOSS),
            Self::Kernel => Some(HANDOFF_GAP_KERNEL_EVIDENCE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::scan as old_scan;

    /// Restated scan sentences equal the old consts byte for byte.
    #[test]
    fn restated_scan_consts_equal_old() {
        assert_eq!(REPLACED_PROVIDER_REASON, old_scan::REPLACED_PROVIDER_REASON);
        assert_eq!(MAPS_CEILING_REASON, old_scan::MAPS_CEILING_REASON);
        assert_eq!(
            MAPS_ENTRY_CEILING_REASON,
            old_scan::MAPS_ENTRY_CEILING_REASON
        );
        assert_eq!(MOUNTINFO_CEILING_REASON, old_scan::MOUNTINFO_CEILING_REASON);
        assert_eq!(
            MOUNTINFO_ENTRY_CEILING_REASON,
            old_scan::MOUNTINFO_ENTRY_CEILING_REASON
        );
        assert_eq!(MOUNTINFO_RESUME_REASON, old_scan::MOUNTINFO_RESUME_REASON);
        assert_eq!(
            MOUNTINFO_PARK_REFUSED_REASON,
            old_scan::MOUNTINFO_PARK_REFUSED_REASON
        );
        assert_eq!(
            MOUNTINFO_GENERATION_CHANGED_REASON,
            old_scan::MOUNTINFO_GENERATION_CHANGED_REASON
        );
        assert_eq!(IO_CEILING_REASON, old_scan::IO_CEILING_REASON);
        assert_eq!(
            PER_OBJECT_ALLOWANCE_REASON,
            old_scan::PER_OBJECT_ALLOWANCE_REASON
        );
        assert_eq!(WORK_CEILING_REASON, old_scan::WORK_CEILING_REASON);
        assert_eq!(SCAN_DEADLINE_REASON, old_scan::SCAN_DEADLINE_REASON);
        assert_eq!(SCAN_CLOCK_REASON, old_scan::SCAN_CLOCK_REASON);
        assert_eq!(
            TABLE_WINDOW_CEILING_REASON,
            old_scan::TABLE_WINDOW_CEILING_REASON
        );
        assert_eq!(
            INTERFACE_WINDOW_CEILING_REASON,
            old_scan::INTERFACE_WINDOW_CEILING_REASON
        );
        assert_eq!(COLLECTION_STOP_REASON, old_scan::COLLECTION_STOP_REASON);
        assert_eq!(NO_TABLE_FOUND_MARKER, old_scan::NO_TABLE_FOUND_MARKER);
        assert_eq!(HINT_NOT_MAPPED_REASON, old_scan::HINT_NOT_MAPPED_REASON);
        assert_eq!(
            NO_ABSOLUTE_PATHNAME_REASON,
            old_scan::NO_ABSOLUTE_PATHNAME_REASON
        );
    }

    /// Restated exit-rescan engine sentences equal the old consts.
    #[test]
    fn restated_exit_rescan_consts_equal_old() {
        use crate::discovery::exit_rescan as old_rescan;
        assert_eq!(EXIT_RESCAN_ENGINE_REASON, old_rescan::EXIT_RESCAN_REASON);
        assert_eq!(
            EXIT_RESCAN_ENGINE_UNPROVEN_REASON,
            old_rescan::EXIT_RESCAN_UNPROVEN_REASON
        );
    }

    /// The three private mapping sentences are verified through the old
    /// stop matcher: it accepts exactly these prefixes, and rejects
    /// near misses built from them.
    #[test]
    fn private_mapping_sentences_match_old_matcher() {
        use old_scan::ScanStopKind as OldKind;
        for prefix in [
            INITIAL_MAPS_UNAVAILABLE_REASON,
            FINAL_MAPS_UNAVAILABLE_REASON,
            SCAN_GENERATION_CHANGED_REASON,
        ] {
            let wrapped = format!("{prefix}: {WORK_CEILING_REASON}");
            assert_eq!(
                old_scan::scan_stop_kind(&wrapped, None),
                Some(OldKind::WorkCeiling),
                "{wrapped:?}"
            );
            let wrapped = format!("{prefix}: {COLLECTION_STOP_REASON}");
            assert_eq!(
                old_scan::scan_stop_kind(&wrapped, None),
                Some(OldKind::CollectionStop),
                "{wrapped:?}"
            );
            // The bare sentence alone is not a stop.
            assert_eq!(old_scan::scan_stop_kind(prefix, None), None);
            // Near misses: wrong separator, case, affixes.
            for bad in [
                format!("{prefix} {WORK_CEILING_REASON}"),
                format!("{prefix}:{WORK_CEILING_REASON}"),
                format!("x{prefix}: {WORK_CEILING_REASON}"),
                prefix.to_uppercase(),
            ] {
                assert_eq!(old_scan::scan_stop_kind(&bad, None), None, "{bad:?}");
                assert_eq!(scan_stop_kind(&bad, None), None, "{bad:?}");
            }
        }
    }

    #[test]
    fn stop_kind_from_old_covers_every_variant() {
        use old_scan::ScanStopKind as Old;
        for (old, new) in [
            (Old::WorkCeiling, ScanStopKind::WorkCeiling),
            (Old::Deadline, ScanStopKind::Deadline),
            (Old::IoCeiling, ScanStopKind::IoCeiling),
            (Old::CollectionStop, ScanStopKind::CollectionStop),
        ] {
            assert_eq!(ScanStopKind::from_old(old), new);
        }
    }

    /// `scan_stop_kind` agrees with the old owner on bare, wrapped and
    /// mount-table shapes, pid scoping and near misses.
    #[test]
    fn scan_stop_kind_agrees_with_old() {
        let mut reasons = vec![
            WORK_CEILING_REASON.to_string(),
            SCAN_DEADLINE_REASON.to_string(),
            SCAN_CLOCK_REASON.to_string(),
            IO_CEILING_REASON.to_string(),
            TABLE_WINDOW_CEILING_REASON.to_string(),
            INTERFACE_WINDOW_CEILING_REASON.to_string(),
            COLLECTION_STOP_REASON.to_string(),
            PER_OBJECT_ALLOWANCE_REASON.to_string(),
            String::new(),
            "unrelated".to_string(),
        ];
        for prefix in [
            INITIAL_MAPS_UNAVAILABLE_REASON,
            FINAL_MAPS_UNAVAILABLE_REASON,
            SCAN_GENERATION_CHANGED_REASON,
        ] {
            for stop in [
                WORK_CEILING_REASON,
                SCAN_DEADLINE_REASON,
                IO_CEILING_REASON,
                COLLECTION_STOP_REASON,
                "not a stop",
            ] {
                reasons.push(format!("{prefix}: {stop}"));
            }
        }
        for pid in [0, 1, 4242, u32::MAX] {
            for detail in [
                WORK_CEILING_REASON,
                SCAN_DEADLINE_REASON,
                IO_CEILING_REASON,
                COLLECTION_STOP_REASON,
                SCAN_CLOCK_REASON,
                "not a stop",
                "",
            ] {
                reasons.push(mount_table_read_reason(pid, detail));
            }
        }
        // Near misses: a shell-quoted pathname containing the sentence
        // must never classify.
        reasons.push(format!("/opt/x '{WORK_CEILING_REASON}'"));
        reasons.push(format!("prefix {WORK_CEILING_REASON}"));
        reasons.push(format!("{WORK_CEILING_REASON} suffix"));
        reasons.push(WORK_CEILING_REASON.to_uppercase());
        reasons.push("cannot read pid 7's mount table:".to_string());
        reasons.push("cannot read pid x's mount table: y".to_string());
        reasons.push("cannot read pid 's mount table: y".to_string());
        for reason in &reasons {
            for pid in [None, Some(1), Some(4242), Some(u32::MAX)] {
                let old = old_scan::scan_stop_kind(reason, pid).map(ScanStopKind::from_old);
                assert_eq!(scan_stop_kind(reason, pid), old, "{reason:?} pid={pid:?}");
            }
            assert_eq!(
                is_work_ceiling_stop(reason),
                old_scan::is_work_ceiling_stop(reason),
                "{reason:?}"
            );
            assert_eq!(
                names_capture_budget_stop(reason),
                old_scan::names_capture_budget_stop(reason),
                "{reason:?}"
            );
        }
        // The typed latch: exact membership over the seven stops.
        let stops: [&'static str; 7] = [
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            SCAN_CLOCK_REASON,
            IO_CEILING_REASON,
            TABLE_WINDOW_CEILING_REASON,
            INTERFACE_WINDOW_CEILING_REASON,
            COLLECTION_STOP_REASON,
        ];
        for stop in stops {
            assert!(is_capture_budget_stop_reason(stop));
            assert!(old_scan::is_capture_budget_stop_reason(stop));
        }
        for other in [
            PER_OBJECT_ALLOWANCE_REASON,
            MAPS_CEILING_REASON,
            "unrelated",
            "",
        ] {
            assert!(!is_capture_budget_stop_reason(other));
            assert!(!old_scan::is_capture_budget_stop_reason(other));
        }
    }

    /// Mount-table wrapper round-trips, and parsing agrees with the old
    /// owner on edges.
    #[test]
    fn mount_wrapper_agrees_with_old() {
        for pid in [0, 1, 4242, u32::MAX] {
            for detail in ["", "x", WORK_CEILING_REASON, "a: b 's mount table: c"] {
                let reason = mount_table_read_reason(pid, detail);
                assert_eq!(
                    reason,
                    old_scan::mount_table_read_reason(pid, detail),
                    "render pid={pid} detail={detail:?}"
                );
                assert_eq!(
                    parse_mount_table_read_reason(&reason),
                    old_scan::parse_mount_table_read_reason(&reason),
                );
                assert_eq!(
                    parse_mount_table_read_reason(&reason),
                    Some((pid, detail)),
                    "{reason:?}"
                );
            }
        }
        for bad in [
            "",
            "cannot read pid ",
            "cannot read pid 12",
            "cannot read pid 12's mount table:",
            "cannot read pid 12's mount table: ",
            "cannot read pid -1's mount table: x",
            "cannot read pid 1x's mount table: x",
            "cannot read pid 99999999999999999999's mount table: x",
            "CANNOT READ pid 12's mount table: x",
            "cannot read pid 12's mount table:x",
        ] {
            assert_eq!(
                parse_mount_table_read_reason(bad),
                old_scan::parse_mount_table_read_reason(bad),
                "{bad:?}"
            );
        }
    }

    /// The no-table producer agrees with the old owner on paths, hints
    /// and quoting edges.
    #[test]
    fn no_table_found_agrees_with_old() {
        for path in [
            "/usr/lib/libvendor.so",
            "lib.so",
            "",
            "/opt/with space/lib.so",
            "/opt/quote'lib.so",
            "a'b'c",
            "'; rm -rf /; echo '",
            "trailing/",
            "ünïcödé.so",
            "C:\\windows\\path.dll",
        ] {
            for hinted in [false, true] {
                assert_eq!(
                    no_table_found_reason(path, hinted),
                    old_scan::no_table_found_reason(path, hinted),
                    "path={path:?} hinted={hinted}"
                );
            }
        }
        // The marker the completeness boundary matches stays inside.
        let reason = no_table_found_reason("/x.so", false);
        assert!(reason.contains(NO_TABLE_FOUND_MARKER), "{reason}");
        let hinted = no_table_found_reason("/x.so", true);
        assert!(hinted.starts_with("matched a --module hint; "), "{hinted}");
    }

    /// Restated capture vocabulary equals the old consts.
    #[test]
    fn restated_render_consts_equal_old() {
        use crate::render as old;
        assert_eq!(NULL_POINTER_REASON, old::NULL_POINTER_REASON);
        assert_eq!(EXIT_RESCAN_PUBLIC_REASON, old::EXIT_RESCAN_PUBLIC_REASON);
        assert_eq!(
            EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
            old::EXIT_RESCAN_UNPROVEN_PUBLIC_REASON
        );
        assert_eq!(COVERAGE_RETIRED_SUBJECT, old::COVERAGE_RETIRED_SUBJECT);
        assert_eq!(COVERAGE_RETIRED_REASON, old::COVERAGE_RETIRED_REASON);
        assert_eq!(RUN_TREE_SUBJECT, old::RUN_TREE_SUBJECT);
        assert_eq!(RUN_TREE_SURVIVORS, old::RUN_TREE_SURVIVORS);
        assert_eq!(RUN_TREE_DEGRADED, old::RUN_TREE_DEGRADED);
        assert_eq!(
            RUN_TREE_MEMBERSHIP_UNKNOWN,
            old::RUN_TREE_MEMBERSHIP_UNKNOWN
        );
        assert_eq!(PAUSE_SKIP_SUBJECT, old::PAUSE_SKIP_SUBJECT);
        assert_eq!(PAUSE_ARM_FAILED_REASON, old::PAUSE_ARM_FAILED_REASON);
        assert_eq!(
            PAUSE_RELEASE_UNPROVEN_REASON,
            old::PAUSE_RELEASE_UNPROVEN_REASON
        );
        assert_eq!(MEMBER_STOP_SKIP_SUBJECT, old::MEMBER_STOP_SKIP_SUBJECT);
        assert_eq!(
            MEMBER_STOP_UNAVAILABLE_REASON,
            old::MEMBER_STOP_UNAVAILABLE_REASON
        );
        assert_eq!(LEARNED_SKIP_SUBJECT, old::LEARNED_SKIP_SUBJECT);
        assert_eq!(LEARNED_FIRST_RUN_REASON, old::LEARNED_FIRST_RUN_REASON);
        assert_eq!(LEARNED_OVERFLOW_REASON, old::LEARNED_OVERFLOW_REASON);
        assert_eq!(LEARNED_CAP_REASON, old::LEARNED_CAP_REASON);
        assert_eq!(LEARNED_TABLE_CAP_REASON, old::LEARNED_TABLE_CAP_REASON);
        assert_eq!(
            LEARNED_TABLE_UNBOUND_REASON,
            old::LEARNED_TABLE_UNBOUND_REASON
        );
        assert_eq!(LEARNED_UNAVAILABLE_REASON, old::LEARNED_UNAVAILABLE_REASON);
        assert_eq!(
            LEARNED_REPLACED_DELETED_REASON,
            old::LEARNED_REPLACED_DELETED_REASON
        );
        assert_eq!(LEARNED_DISABLED_REASON, old::LEARNED_DISABLED_REASON);
        assert_eq!(
            LEARNED_MOUNT_NAMESPACE_REASON,
            old::LEARNED_MOUNT_NAMESPACE_REASON
        );
        assert_eq!(LEARNED_UNMARKED_REASON, old::LEARNED_UNMARKED_REASON);
        assert_eq!(LEARNED_UNJOINED_REASON, old::LEARNED_UNJOINED_REASON);
        assert_eq!(
            LEARNED_NOTE_AMBIGUOUS_REASON,
            old::LEARNED_NOTE_AMBIGUOUS_REASON
        );
        assert_eq!(
            LEARNED_NOTE_UNPINNED_REASON,
            old::LEARNED_NOTE_UNPINNED_REASON
        );
        assert_eq!(
            LEARNED_PROOF_PAST_RETENTION_REASON,
            old::LEARNED_PROOF_PAST_RETENTION_REASON
        );
        assert_eq!(
            LEARNED_PROOF_SCATTERED_REASON,
            old::LEARNED_PROOF_SCATTERED_REASON
        );
        assert_eq!(
            LEARNED_PROOF_WITNESS_REASON,
            old::LEARNED_PROOF_WITNESS_REASON
        );
        assert_eq!(
            LEARNED_PROOF_REFUSED_REASON,
            old::LEARNED_PROOF_REFUSED_REASON
        );
        assert_eq!(
            METRICS_SHORT_LIVED_SUBJECT,
            old::METRICS_SHORT_LIVED_SUBJECT
        );
        assert_eq!(METRICS_SHORT_LIVED_REASON, old::METRICS_SHORT_LIVED_REASON);
    }

    /// Every projection arm's exact internal pair, from the old unit-test
    /// vectors. No function-name literal appears: every subject here has
    /// no `kinds::function_id`, asserted below.
    fn arm_corpus() -> Vec<(String, String)> {
        let interval = super::super::deferral::WORK_INTERVAL_GAP_REASON.to_string();
        let mut out = vec![
            (
                "process view".to_string(),
                "capture process-view capacity 512 was exhausted; remaining generations were not scanned".to_string(),
            ),
            (
                "process view".to_string(),
                "capture process-view capacity 0 was exhausted; remaining generations were not scanned".to_string(),
            ),
            (
                "live loader arming".to_string(),
                LOADER_CONTEXT_CAPACITY_EXHAUSTED.to_string(),
            ),
            (
                "owned initial-set discovery".to_string(),
                LOADER_CONTEXT_CAPACITY_EXHAUSTED.to_string(),
            ),
            (
                "live loader arming".to_string(),
                LOADER_CONTEXT_CHILD_RESERVE.to_string(),
            ),
            (
                "live loader memory discovery".to_string(),
                LOADER_SCAN_LEDGER_EXCEEDED.to_string(),
            ),
            (
                "post-arm provider discovery".to_string(),
                LOADER_ARM_LEDGER_FULL.to_string(),
            ),
            ("live discovery work budget".to_string(), interval),
            (
                "system".to_string(),
                "8 processes in scope; discovery selected 3 for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers".to_string(),
            ),
            (
                "pid 9".to_string(),
                "8 processes in scope; live discovery selected 1 new candidate for deep scanning by provider rarity (limit 2)".to_string(),
            ),
            (
                "pid 9".to_string(),
                "8 processes in scope; live discovery selected 2 new candidates for deep scanning by provider rarity (limit 2)".to_string(),
            ),
            (
                "system".to_string(),
                "8 processes in scope; live discovery deferred 5 unscanned processes to the periodic reconciliation sweep (limit 2)".to_string(),
            ),
            (COVERAGE_RETIRED_SUBJECT.to_string(), COVERAGE_RETIRED_REASON.to_string()),
            (
                "live inventory pass".to_string(),
                "pass 2 dropped: test-forced apply failure".to_string(),
            ),
            (
                "live inventory pass".to_string(),
                "pass 7 dropped: provider object 3 has no exact opened identity".to_string(),
            ),
            (
                "live inventory pass".to_string(),
                "pass 4 dropped: physical identity is ambiguous for object 9".to_string(),
            ),
            (
                "live inventory pass".to_string(),
                "pass 5 dropped: no function table was found in its file-backed data".to_string(),
            ),
            (
                "live process admission".to_string(),
                "a process whose data broke the inventory pass is held back from admission and retried later".to_string(),
            ),
            (
                crate::plan::UNKNOWN_FUNCTION_NAME.to_string(),
                "null pointer".to_string(),
            ),
            (
                "live discovery generation".to_string(),
                "candidate generation changed before mutation; canonical identity, plan, and links were unchanged".to_string(),
            ),
            (
                "/proc/4242/mem".to_string(),
                "memory re-scan failed while it exited; 3 calls, 1 unscanned".to_string(),
            ),
            (
                "/proc/4242/mem".to_string(),
                "memory re-scan failed and the process was not proven exited".to_string(),
            ),
            (
                "live inventory generation".to_string(),
                "an exact retained or newly opened process generation changed during inventory preflight".to_string(),
            ),
            (
                "live inventory generation".to_string(),
                "an exact retained or newly opened process generation changed during post-retirement preflight".to_string(),
            ),
            (
                "live discovery generation".to_string(),
                "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred".to_string(),
            ),
            (
                "live discovery record".to_string(),
                "a structurally valid private terminal record failed exact live resolution".to_string(),
            ),
            (
                "process view".to_string(),
                "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered".to_string(),
            ),
            ("scope".to_string(), WORK_CEILING_REASON.to_string()),
            (
                "scope".to_string(),
                format!("refused for pid 9: {WORK_CEILING_REASON}"),
            ),
            (
                "live export hook".to_string(),
                "a refreshed provider had no unique attached loader context".to_string(),
            ),
            (
                "live manifest getter hook".to_string(),
                "a manifest getter's process had no unique attached loader context".to_string(),
            ),
            (
                "physical static probe gap".to_string(),
                "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete".to_string(),
            ),
            (
                "physical static probe gap".to_string(),
                "static probes detached and final exact pairs reattached; the physical coverage interval remains in history".to_string(),
            ),
            (
                "/opt/vendor/libx.so".to_string(),
                "cannot prove physical identity across overlay instances for key 7".to_string(),
            ),
            (
                "/opt/vendor/libx.so".to_string(),
                "physical identity is ambiguous for object 9".to_string(),
            ),
            (
                "/opt/vendor/libx.so".to_string(),
                "unsupported function-table version 9; the scanner does not walk this layout".to_string(),
            ),
            (
                "/opt/vendor/libx.so".to_string(),
                "table header extends past the object's file-backed data".to_string(),
            ),
            (
                "/opt/vendor/libx.so".to_string(),
                NO_TABLE_FOUND_MARKER.to_string(),
            ),
            (
                "/opt/secret/provider.so".to_string(),
                "manifest object unavailable: cannot open the file now (os error 13)".to_string(),
            ),
            (
                "/opt/secret/prearm.so".to_string(),
                "prearm object unavailable: the pre-arm file locator no longer resolves".to_string(),
            ),
            (
                "live discovery transport".to_string(),
                "discovery transport unavailable: dequeue failed after 2 records".to_string(),
            ),
            (
                "live discovery transport".to_string(),
                "a transport failure lost 3 records".to_string(),
            ),
            (
                "/opt/secret/provider.so".to_string(),
                "some unclassified failure (os error 5)".to_string(),
            ),
            (String::new(), String::new()),
            ("subject".to_string(), String::new()),
            (String::new(), "reason".to_string()),
        ];
        for which in RunTreeReason::all() {
            out.push((RUN_TREE_SUBJECT.to_string(), which.reason().to_string()));
        }
        out.push((
            RUN_TREE_SUBJECT.to_string(),
            "1 process-tree member was still present".to_string(),
        ));
        out.push((
            RUN_TREE_SUBJECT.to_string(),
            "the run cgroup could not be created (permission denied)".to_string(),
        ));
        out.push((
            COVERAGE_RETIRED_SUBJECT.to_string(),
            "counting probes were retired: /opt/secret/provider.so (os error 13)".to_string(),
        ));
        for which in PauseReason::all() {
            out.push((PAUSE_SKIP_SUBJECT.to_string(), which.reason().to_string()));
        }
        out.push((
            PAUSE_SKIP_SUBJECT.to_string(),
            "anything else under this subject".to_string(),
        ));
        out.push((
            MEMBER_STOP_SKIP_SUBJECT.to_string(),
            MEMBER_STOP_UNAVAILABLE_REASON.to_string(),
        ));
        out.push((
            MEMBER_STOP_SKIP_SUBJECT.to_string(),
            "anything else under this subject".to_string(),
        ));
        for which in LearnedReason::all() {
            out.push((LEARNED_SKIP_SUBJECT.to_string(), which.reason().to_string()));
        }
        out.push((
            LEARNED_SKIP_SUBJECT.to_string(),
            "provider /opt/vendor/libx.so was first seen loaded by /usr/bin/reader; its earlier calls were not observed".to_string(),
        ));
        out.push((
            LEARNED_SKIP_SUBJECT.to_string(),
            "file learning is unavailable: fanotify_init failed (os error 1)".to_string(),
        ));
        out.push((
            METRICS_SHORT_LIVED_SUBJECT.to_string(),
            METRICS_SHORT_LIVED_REASON.to_string(),
        ));
        out.push((
            METRICS_SHORT_LIVED_SUBJECT.to_string(),
            "anything else under this subject".to_string(),
        ));
        // Limit near-misses from the old redaction tests.
        for reason in [
            "capture process-view capacity was exhausted; remaining generations were not scanned",
            "capture process-view capacity 512x was exhausted; remaining generations were not scanned",
            "capture process-view capacity 512 was exhausted; remaining generations were not scanned!",
            "x8 processes in scope; discovery selected 3 for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers",
            "8 processes in scope; discovery selected x for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers",
        ] {
            out.push(("process view".to_string(), reason.to_string()));
        }
        for (subject, reason) in [
            (
                "discovery subject",
                "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete",
            ),
            (
                "physical static probe gap PRIVATE_SUBJECT_SENTINEL",
                "static probes detached and final exact pairs reattached; the physical coverage interval remains in history",
            ),
            (
                "physical static probe gap",
                "static probes detached and exact pairs reattached",
            ),
        ] {
            out.push((subject.to_string(), reason.to_string()));
        }
        for subject in ["/opt/secret/a.so", "live loader arming", "process view"] {
            for reason in [
                "manifest object unavailable",
                "prearm object unavailable",
                "discovery transport unavailable",
            ] {
                out.push((subject.to_string(), reason.to_string()));
            }
        }
        out
    }

    /// Generated edges: reason mutations and subject swaps for every arm
    /// pair.
    fn pair_edges(subject: &str, reason: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for mutated in [
            reason.to_uppercase(),
            format!(" {reason}"),
            format!("{reason} "),
            format!("x{reason}"),
            format!("{reason}x"),
            format!("/opt/secret/lib.so: {reason}"),
            reason.replace('0', "O"),
        ] {
            out.push((subject.to_string(), mutated));
        }
        for swapped in ["other subject", "", "live inventory pass", "process view"] {
            if swapped != subject {
                out.push((swapped.to_string(), reason.to_string()));
            }
        }
        out
    }

    /// The projection agrees with the old owner on every arm pair and
    /// every generated edge, and the corpus uses no function subject
    /// (function arms are pinned separately, without name literals).
    #[test]
    fn projection_agrees_with_old_on_every_arm() {
        for (subject, reason) in arm_corpus() {
            assert_eq!(
                crate::kinds::function_id(&subject),
                None,
                "corpus subject must not be a function name: {subject:?}"
            );
            let mut pairs = vec![(subject.clone(), reason.clone())];
            pairs.extend(pair_edges(&subject, &reason));
            for (subject, reason) in &pairs {
                let input = Skipped {
                    subject: subject.clone(),
                    reason: reason.clone(),
                };
                assert_eq!(
                    project_skip(&input),
                    crate::render::capture_skipped_out(&input),
                    "project({subject:?}, {reason:?})"
                );
            }
        }
    }

    /// Each arm classifies to its kind, including the function arms
    /// through the verdict parameter (no name literal needed).
    #[test]
    fn classify_names_every_arm() {
        use SkipKind as K;
        assert_eq!(
            SkipKind::classify(
                "process view",
                "capture process-view capacity 7 was exhausted; remaining generations were not scanned",
                false
            ),
            K::ViewCapacityExhausted
        );
        assert_eq!(
            SkipKind::classify(
                "live loader arming",
                LOADER_CONTEXT_CAPACITY_EXHAUSTED,
                false
            ),
            K::LoaderContextCapacity
        );
        assert_eq!(
            SkipKind::classify("live loader arming", LOADER_CONTEXT_CHILD_RESERVE, false),
            K::LoaderChildReserve
        );
        assert_eq!(
            SkipKind::classify(
                "live loader memory discovery",
                LOADER_SCAN_LEDGER_EXCEEDED,
                false
            ),
            K::LoaderScanLedger
        );
        assert_eq!(
            SkipKind::classify("post-arm provider discovery", LOADER_ARM_LEDGER_FULL, false),
            K::LoaderArmLedger
        );
        assert_eq!(
            SkipKind::classify(
                "live discovery work budget",
                super::super::deferral::WORK_INTERVAL_GAP_REASON,
                false
            ),
            K::WorkCeilingDeferred
        );
        assert_eq!(
            SkipKind::classify(
                "system",
                "8 processes in scope; discovery selected 3 for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers",
                false
            ),
            K::DeepScanCapped
        );
        assert_eq!(
            SkipKind::classify(RUN_TREE_SUBJECT, RUN_TREE_DEGRADED, false),
            K::RunTree(RunTreeReason::Degraded)
        );
        assert_eq!(
            SkipKind::classify(COVERAGE_RETIRED_SUBJECT, COVERAGE_RETIRED_REASON, false),
            K::CoverageRetired
        );
        assert_eq!(
            SkipKind::classify(PAUSE_SKIP_SUBJECT, PAUSE_ARM_FAILED_REASON, false),
            K::Pause(PauseReason::ArmFailed)
        );
        assert_eq!(
            SkipKind::classify(
                MEMBER_STOP_SKIP_SUBJECT,
                MEMBER_STOP_UNAVAILABLE_REASON,
                false
            ),
            K::MemberStopUnavailable
        );
        assert_eq!(
            SkipKind::classify(LEARNED_SKIP_SUBJECT, LEARNED_CAP_REASON, false),
            K::Learned(LearnedReason::Cap)
        );
        assert_eq!(
            SkipKind::classify(
                METRICS_SHORT_LIVED_SUBJECT,
                METRICS_SHORT_LIVED_REASON,
                false
            ),
            K::MetricsShortLived
        );
        assert_eq!(
            SkipKind::classify("live inventory pass", "pass 1 dropped: x", false),
            K::DroppedPass
        );
        assert_eq!(
            SkipKind::classify("subject", "null pointer", true),
            K::FunctionNull
        );
        assert_eq!(
            SkipKind::classify("subject", "any other reason", true),
            K::FunctionEntry
        );
        // A function subject keeps its entry row even when the reason
        // matches a later fold: same order as the old arms.
        assert_eq!(
            SkipKind::classify("subject", WORK_CEILING_REASON, true),
            K::FunctionEntry
        );
        assert_eq!(
            SkipKind::classify(
                crate::plan::UNKNOWN_FUNCTION_NAME,
                NULL_POINTER_REASON,
                false
            ),
            K::GatedNull
        );
        assert_eq!(
            SkipKind::classify(
                "live discovery generation",
                "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
                false
            ),
            K::MidFlight
        );
        assert_eq!(
            SkipKind::classify(
                "/proc/4242/mem",
                "memory re-scan failed while it exited; 3 calls, 1 unscanned",
                false
            ),
            K::ExitRescan
        );
        assert_eq!(
            SkipKind::classify(
                "/proc/4242/mem",
                "memory re-scan failed and the process was not proven exited",
                false
            ),
            K::ExitRescanUnproven
        );
        assert_eq!(
            SkipKind::classify("scope", WORK_CEILING_REASON, false),
            K::ScanBudget
        );
        assert_eq!(
            SkipKind::classify(
                "live export hook",
                "a refreshed provider had no unique attached loader context",
                false
            ),
            K::LoaderContextMissing
        );
        assert_eq!(
            SkipKind::classify(
                "physical static probe gap",
                "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete",
                false
            ),
            K::StaticGapIncomplete
        );
        assert_eq!(
            SkipKind::classify(
                "physical static probe gap",
                "static probes detached and final exact pairs reattached; the physical coverage interval remains in history",
                false
            ),
            K::StaticGapRecovered
        );
        assert_eq!(
            SkipKind::classify(
                "x",
                "cannot prove physical identity across overlay instances",
                false
            ),
            K::OverlayUncertainty
        );
        assert_eq!(
            SkipKind::classify("x", "physical identity is ambiguous", false),
            K::IdentityAmbiguity
        );
        assert_eq!(
            SkipKind::classify("x", "unsupported function-table version", false),
            K::TableVersion
        );
        assert_eq!(
            SkipKind::classify("x", NO_TABLE_FOUND_MARKER, false),
            K::TableUnavailable
        );
        assert_eq!(
            SkipKind::classify("x", "manifest object unavailable: y", false),
            K::ManifestUnavailable
        );
        assert_eq!(
            SkipKind::classify("x", "prearm object unavailable: y", false),
            K::PrearmUnavailable
        );
        assert_eq!(
            SkipKind::classify("x", "discovery transport unavailable: y", false),
            K::TransportUnavailable
        );
        assert_eq!(
            SkipKind::classify("x", "something unclassified", false),
            K::GenericDiscovery
        );
    }

    /// Rendered records match the old projection's outputs arm by arm,
    /// including subject handling (fixed, kept, folded).
    #[test]
    fn render_matches_old_outputs() {
        // Fixed subjects keep subject and reason.
        for (kind, subject, reason) in [
            (
                SkipKind::RunTree(RunTreeReason::Survivors),
                RUN_TREE_SUBJECT,
                RUN_TREE_SURVIVORS,
            ),
            (
                SkipKind::CoverageRetired,
                COVERAGE_RETIRED_SUBJECT,
                COVERAGE_RETIRED_REASON,
            ),
            (
                SkipKind::Pause(PauseReason::ReleaseUnproven),
                PAUSE_SKIP_SUBJECT,
                PAUSE_RELEASE_UNPROVEN_REASON,
            ),
            (
                SkipKind::MemberStopUnavailable,
                MEMBER_STOP_SKIP_SUBJECT,
                MEMBER_STOP_UNAVAILABLE_REASON,
            ),
            (
                SkipKind::Learned(LearnedReason::Overflow),
                LEARNED_SKIP_SUBJECT,
                LEARNED_OVERFLOW_REASON,
            ),
            (
                SkipKind::MetricsShortLived,
                METRICS_SHORT_LIVED_SUBJECT,
                METRICS_SHORT_LIVED_REASON,
            ),
        ] {
            let out = kind.render(subject, false);
            assert_eq!(out.name, subject);
            assert_eq!(out.reason, reason);
        }
        // Function subjects keep the subject with the entry reasons.
        let out = SkipKind::FunctionEntry.render("fn-subject", true);
        assert_eq!(out.name, "fn-subject");
        assert_eq!(out.reason, ENTRY_UNAVAILABLE);
        let out = SkipKind::FunctionNull.render("fn-subject", true);
        assert_eq!(out.name, "fn-subject");
        assert_eq!(out.reason, NULL_POINTER_REASON);
        let out = SkipKind::GatedNull.render(crate::plan::UNKNOWN_FUNCTION_NAME, false);
        assert_eq!(out.name, crate::plan::UNKNOWN_FUNCTION_NAME);
        assert_eq!(out.reason, NULL_POINTER_REASON);
        // Everything else folds to the discovery subject.
        for (kind, reason) in [
            (
                SkipKind::ViewCapacityExhausted,
                PROCESS_VIEW_CAPACITY_EXHAUSTED,
            ),
            (
                SkipKind::LoaderContextCapacity,
                LOADER_CONTEXT_CAPACITY_EXHAUSTED,
            ),
            (SkipKind::LoaderChildReserve, LOADER_CONTEXT_CHILD_RESERVE),
            (SkipKind::LoaderScanLedger, LOADER_SCAN_LEDGER_EXCEEDED),
            (SkipKind::LoaderArmLedger, LOADER_ARM_LEDGER_FULL),
            (
                SkipKind::WorkCeilingDeferred,
                super::super::deferral::WORK_INTERVAL_GAP_REASON,
            ),
            (SkipKind::DeepScanCapped, DEEP_SCAN_SELECTION_CAPPED),
            (SkipKind::DroppedPass, DISCOVERY_UNAVAILABLE),
            (SkipKind::MidFlight, MID_FLIGHT_REASON),
            (SkipKind::ExitRescan, EXIT_RESCAN_PUBLIC_REASON),
            (
                SkipKind::ExitRescanUnproven,
                EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
            ),
            (SkipKind::ScanBudget, SCAN_BUDGET_REASON),
            (SkipKind::LoaderContextMissing, LOADER_CONTEXT_REASON),
            (SkipKind::StaticGapIncomplete, STATIC_GAP_INCOMPLETE),
            (SkipKind::StaticGapRecovered, STATIC_GAP_RECOVERED),
            (SkipKind::OverlayUncertainty, SHARED_OVERLAY_UNCERTAINTY),
            (SkipKind::IdentityAmbiguity, PHYSICAL_IDENTITY_AMBIGUITY),
            (SkipKind::TableVersion, UNSUPPORTED_TABLE_VERSION),
            (SkipKind::TableUnavailable, TABLE_UNAVAILABLE),
            (SkipKind::ManifestUnavailable, MANIFEST_OBJECT_UNAVAILABLE),
            (SkipKind::PrearmUnavailable, PREARM_OBJECT_UNAVAILABLE),
            (
                SkipKind::TransportUnavailable,
                DISCOVERY_TRANSPORT_UNAVAILABLE,
            ),
            (SkipKind::GenericDiscovery, DISCOVERY_UNAVAILABLE),
        ] {
            let out = kind.render("whatever subject", false);
            assert_eq!(out.name, DISCOVERY_SUBJECT, "{kind:?}");
            assert_eq!(out.reason, reason, "{kind:?}");
        }
    }

    /// Redaction: secrets in internal subjects and reasons never reach
    /// the public record, same as the old owner.
    #[test]
    fn projection_redacts_like_old() {
        for (subject, reason) in arm_corpus() {
            let input = Skipped {
                subject: subject.clone(),
                reason: reason.clone(),
            };
            let mine = project_skip(&input);
            let old = crate::render::capture_skipped_out(&input);
            assert_eq!(mine, old);
            let json = serde_json::to_string(&mine).unwrap();
            if !matches!(
                SkipKind::classify(&subject, &reason, false),
                SkipKind::FunctionNull | SkipKind::FunctionEntry | SkipKind::GatedNull
            ) {
                assert!(!json.contains("/opt/secret"), "{json}");
                assert!(!json.contains("PRIVATE_"), "{json}");
            }
            assert!(!json.contains("os error"), "{json}");
        }
    }

    /// Every kind's subject hint: fixed subjects name their class,
    /// function rows name the entry class, static rows the probe class,
    /// everything else folds to discovery.
    #[test]
    fn subject_hints_name_the_filing_class() {
        use super::super::gap::SubjectClass as C;
        use SkipKind as K;
        for (kind, class) in [
            (K::RunTree(RunTreeReason::Survivors), C::RunTree),
            (K::CoverageRetired, C::CountingCoverage),
            (K::Pause(PauseReason::ArmFailed), C::OwnedPause),
            (K::MemberStopUnavailable, C::RunStop),
            (K::Learned(LearnedReason::Cap), C::LearnedFile),
            (K::MetricsShortLived, C::MetricsScope),
            (K::FunctionNull, C::FunctionEntry),
            (K::FunctionEntry, C::FunctionEntry),
            (K::GatedNull, C::FunctionEntry),
            (K::StaticGapIncomplete, C::StaticProbe),
            (K::StaticGapRecovered, C::StaticProbe),
            (K::ViewCapacityExhausted, C::Discovery),
            (K::LoaderContextCapacity, C::Discovery),
            (K::LoaderChildReserve, C::Discovery),
            (K::LoaderScanLedger, C::Discovery),
            (K::LoaderArmLedger, C::Discovery),
            (K::WorkCeilingDeferred, C::Discovery),
            (K::DeepScanCapped, C::Discovery),
            (K::DroppedPass, C::Discovery),
            (K::MidFlight, C::Discovery),
            (K::ExitRescan, C::Discovery),
            (K::ExitRescanUnproven, C::Discovery),
            (K::ScanBudget, C::Discovery),
            (K::LoaderContextMissing, C::Discovery),
            (K::OverlayUncertainty, C::Discovery),
            (K::IdentityAmbiguity, C::Discovery),
            (K::TableVersion, C::Discovery),
            (K::TableUnavailable, C::Discovery),
            (K::ManifestUnavailable, C::Discovery),
            (K::PrearmUnavailable, C::Discovery),
            (K::TransportUnavailable, C::Discovery),
            (K::GenericDiscovery, C::Discovery),
        ] {
            assert_eq!(kind.subject_class_hint(), class, "{kind:?}");
        }
    }

    /// The twelve handoff reasons are distinct texts filing under
    /// their subjects; the two step reasons file under the failed
    /// step's own name.
    #[test]
    fn handoff_kinds_file_distinct_reasons() {
        use std::collections::BTreeSet;
        let reasons: Vec<&str> = HandoffKind::all().iter().map(|k| k.reason()).collect();
        assert_eq!(reasons.len(), 12);
        assert_eq!(reasons.iter().collect::<BTreeSet<_>>().len(), 12);
        for kind in HandoffKind::all() {
            match kind {
                HandoffKind::StepProfile | HandoffKind::StepTrace => {
                    assert_eq!(kind.fixed_subject(), None, "{kind:?}");
                }
                _ => assert!(kind.fixed_subject().is_some(), "{kind:?}"),
            }
        }
        assert_eq!(
            HandoffKind::Identity.fixed_subject(),
            Some(HANDOFF_GAP_PROVIDER_IDENTITY)
        );
        assert_eq!(
            HandoffKind::TailDeadline.fixed_subject(),
            Some(HANDOFF_GAP_ORIGINAL_ROOT_TAIL)
        );
        assert_eq!(
            HandoffKind::EventsOpen.fixed_subject(),
            Some(HANDOFF_GAP_EVENTS_DRAIN)
        );
        assert_eq!(
            HandoffKind::Counter.fixed_subject(),
            Some(HANDOFF_GAP_COUNTER_COLLECTION)
        );
        assert_eq!(
            HandoffKind::RingLoss.fixed_subject(),
            Some(HANDOFF_GAP_RING_LOSS)
        );
        assert_eq!(
            HandoffKind::Kernel.fixed_subject(),
            Some(HANDOFF_GAP_KERNEL_EVIDENCE)
        );
        assert_eq!(
            HandoffStep::all()
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>(),
            vec![
                HANDOFF_STEP_PAUSE_ARM,
                HANDOFF_STEP_EXEC,
                HANDOFF_STEP_POST_RELEASE
            ]
        );
    }

    /// The handoff port equals run.rs: every `const HANDOFF_*: &str` under `src/run/` matches live in name, text and order.
    #[test]
    fn handoff_port_matches_run_rs_mechanically() {
        use std::process::Command;
        let root = env!("CARGO_MANIFEST_DIR");
        let output = Command::new("python3")
            .arg("-I")
            .arg(format!("{root}/src/records/handoff_extract.py"))
            .arg("--root")
            .arg(root)
            .arg("--run")
            .arg("src/run")
            .output()
            .expect("run handoff extractor");
        assert!(
            output.status.success(),
            "extractor failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).expect("extractor output is UTF-8");
        let rows: Vec<(&str, &str)> = text
            .lines()
            .map(|line| line.split_once('\t').expect("NAME TAB TEXT"))
            .collect();
        assert_eq!(rows.len(), 21, "expected 21 handoff consts");
        // Every extracted name maps to its live ported const; the
        // texts must match byte for byte.
        fn live(name: &str) -> &'static str {
            match name {
                "HANDOFF_STEP_PAUSE_ARM" => HANDOFF_STEP_PAUSE_ARM,
                "HANDOFF_STEP_EXEC" => HANDOFF_STEP_EXEC,
                "HANDOFF_STEP_POST_RELEASE" => HANDOFF_STEP_POST_RELEASE,
                "HANDOFF_REASON_STEP_PROFILE" => HANDOFF_REASON_STEP_PROFILE,
                "HANDOFF_REASON_STEP_TRACE" => HANDOFF_REASON_STEP_TRACE,
                "HANDOFF_REASON_IDENTITY" => HANDOFF_REASON_IDENTITY,
                "HANDOFF_REASON_TAIL_RETIRE" => HANDOFF_REASON_TAIL_RETIRE,
                "HANDOFF_REASON_TAIL_CANCELLED" => HANDOFF_REASON_TAIL_CANCELLED,
                "HANDOFF_REASON_TAIL_DEADLINE" => HANDOFF_REASON_TAIL_DEADLINE,
                "HANDOFF_REASON_TAIL_DRAIN" => HANDOFF_REASON_TAIL_DRAIN,
                "HANDOFF_REASON_EVENTS_DRAIN" => HANDOFF_REASON_EVENTS_DRAIN,
                "HANDOFF_REASON_EVENTS_OPEN" => HANDOFF_REASON_EVENTS_OPEN,
                "HANDOFF_REASON_COUNTER" => HANDOFF_REASON_COUNTER,
                "HANDOFF_REASON_RING_LOSS" => HANDOFF_REASON_RING_LOSS,
                "HANDOFF_REASON_KERNEL" => HANDOFF_REASON_KERNEL,
                "HANDOFF_GAP_PROVIDER_IDENTITY" => HANDOFF_GAP_PROVIDER_IDENTITY,
                "HANDOFF_GAP_ORIGINAL_ROOT_TAIL" => HANDOFF_GAP_ORIGINAL_ROOT_TAIL,
                "HANDOFF_GAP_EVENTS_DRAIN" => HANDOFF_GAP_EVENTS_DRAIN,
                "HANDOFF_GAP_COUNTER_COLLECTION" => HANDOFF_GAP_COUNTER_COLLECTION,
                "HANDOFF_GAP_RING_LOSS" => HANDOFF_GAP_RING_LOSS,
                "HANDOFF_GAP_KERNEL_EVIDENCE" => HANDOFF_GAP_KERNEL_EVIDENCE,
                other => panic!("unknown handoff const {other:?}"),
            }
        }
        for (name, value) in &rows {
            assert_eq!(live(name), *value, "text drift for {name}");
        }
        // Order: the port sequences follow run.rs file order, so a
        // permutation on either side fails.
        fn kind_name(kind: HandoffKind) -> &'static str {
            match kind {
                HandoffKind::StepProfile => "HANDOFF_REASON_STEP_PROFILE",
                HandoffKind::StepTrace => "HANDOFF_REASON_STEP_TRACE",
                HandoffKind::Identity => "HANDOFF_REASON_IDENTITY",
                HandoffKind::TailRetire => "HANDOFF_REASON_TAIL_RETIRE",
                HandoffKind::TailCancelled => "HANDOFF_REASON_TAIL_CANCELLED",
                HandoffKind::TailDeadline => "HANDOFF_REASON_TAIL_DEADLINE",
                HandoffKind::TailDrain => "HANDOFF_REASON_TAIL_DRAIN",
                HandoffKind::EventsDrain => "HANDOFF_REASON_EVENTS_DRAIN",
                HandoffKind::EventsOpen => "HANDOFF_REASON_EVENTS_OPEN",
                HandoffKind::Counter => "HANDOFF_REASON_COUNTER",
                HandoffKind::RingLoss => "HANDOFF_REASON_RING_LOSS",
                HandoffKind::Kernel => "HANDOFF_REASON_KERNEL",
            }
        }
        fn step_name(step: HandoffStep) -> &'static str {
            match step {
                HandoffStep::PauseArm => "HANDOFF_STEP_PAUSE_ARM",
                HandoffStep::Exec => "HANDOFF_STEP_EXEC",
                HandoffStep::PostRelease => "HANDOFF_STEP_POST_RELEASE",
            }
        }
        let mut steps = Vec::new();
        let mut reasons = Vec::new();
        let mut gaps = Vec::new();
        for (name, _) in &rows {
            if let Some(rest) = name.strip_prefix("HANDOFF_STEP_") {
                steps.push(*name);
                assert!(
                    ["PAUSE_ARM", "EXEC", "POST_RELEASE"].contains(&rest),
                    "{name}"
                );
            } else if name.strip_prefix("HANDOFF_REASON_").is_some() {
                reasons.push(*name);
            } else if name.strip_prefix("HANDOFF_GAP_").is_some() {
                gaps.push(*name);
            } else {
                panic!("unexpected handoff family {name:?}");
            }
        }
        let want_steps: Vec<&str> = HandoffStep::all().iter().map(|s| step_name(*s)).collect();
        assert_eq!(steps, want_steps, "step order drifted");
        let want_reasons: Vec<&str> = HandoffKind::all().iter().map(|k| kind_name(*k)).collect();
        assert_eq!(reasons, want_reasons, "reason order drifted");
        assert_eq!(
            gaps,
            [
                "HANDOFF_GAP_PROVIDER_IDENTITY",
                "HANDOFF_GAP_ORIGINAL_ROOT_TAIL",
                "HANDOFF_GAP_EVENTS_DRAIN",
                "HANDOFF_GAP_COUNTER_COLLECTION",
                "HANDOFF_GAP_RING_LOSS",
                "HANDOFF_GAP_KERNEL_EVIDENCE",
            ],
            "gap order drifted"
        );
    }

    /// The handoff extractor's grammar traps: escapes unescape
    /// (including `\'`), `&'static str` extracts, non-reference
    /// consts are out of scope, and duplicates, off-grammar
    /// values and framing-breaking control chars refuse with
    /// typed reasons.
    #[test]
    fn handoff_extractor_pins_grammar_traps() {
        use std::process::Command;
        let root = env!("CARGO_MANIFEST_DIR");
        let dir = std::env::temp_dir().join(format!("records-handoff-trap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("trap dir");
        let run = |name: &str| {
            Command::new("python3")
                .arg("-I")
                .arg(format!("{root}/src/records/handoff_extract.py"))
                .arg("--root")
                .arg(&dir)
                .arg("--run")
                .arg(name)
                .output()
                .expect("run extractor")
        };
        std::fs::write(
            dir.join("esc.rs"),
            "const HANDOFF_A_B: &str = \"tab\\there \\\"q\\\" slash\\\\ end\\u{41}\\x42\";\n\
             const HANDOFF_U64X: u64 = 3;\n",
        )
        .expect("write trap");
        let output = run("esc.rs");
        assert!(
            output.status.success(),
            "esc failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout).expect("UTF-8"),
            "HANDOFF_A_B\ttab\there \"q\" slash\\ endAB\n"
        );
        std::fs::write(
            dir.join("dup.rs"),
            "const HANDOFF_A_B: &str = \"one\";\nconst HANDOFF_A_B: &str = \"two\";\n",
        )
        .expect("write trap");
        let output = run("dup.rs");
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("handoff-duplicate"),
            "missing duplicate refusal"
        );
        std::fs::write(
            dir.join("bad.rs"),
            "const HANDOFF_A_B: &str = \"ok\";\n\
             const HANDOFF_B_C: &str = concat!(\"a\", \"b\");\n",
        )
        .expect("write trap");
        let output = run("bad.rs");
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("handoff-off-grammar"),
            "missing off-grammar refusal"
        );
        // `&'static str` spells the same type and extracts; `\'`
        // unescapes like any other simple escape.
        std::fs::write(
            dir.join("static.rs"),
            "const HANDOFF_S_T: &'static str = \"it\\'s\";\n",
        )
        .expect("write trap");
        let output = run("static.rs");
        assert!(
            output.status.success(),
            "static failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout).expect("UTF-8"),
            "HANDOFF_S_T\tit's\n"
        );
        // Line breaks cannot cross the NAME<TAB>TEXT framing:
        // both spellings refuse with a typed reason.
        for (name, spelling) in [("nl.rs", "\\n"), ("cr.rs", "\\r")] {
            std::fs::write(
                dir.join(name),
                format!("const HANDOFF_A_B: &str = \"a{spelling}b\";\n"),
            )
            .expect("write trap");
            let output = run(name);
            assert_eq!(output.status.code(), Some(2));
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("handoff-control-char"),
                "missing control-char refusal for {name}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every projected reason is a schema skip reason (the golden
    /// vocabulary): producer, machine schema and release checker agree.
    #[test]
    fn projected_reasons_are_schema_reasons() {
        let enums = schema_skip_reason_enums();
        assert!(!enums.is_empty(), "the schema names its skip reasons");
        for (subject, reason) in arm_corpus() {
            let input = Skipped { subject, reason };
            let projected = project_skip(&input);
            for allowed in &enums {
                assert!(
                    allowed.contains(&projected.reason),
                    "{:?} is not a schema skip reason",
                    projected.reason
                );
            }
        }
        for kind in HandoffKind::all() {
            for allowed in &enums {
                assert!(
                    allowed.contains(&kind.reason().to_string()),
                    "{kind:?} is not a schema skip reason"
                );
            }
        }
    }

    /// Every `reason` enum the published v3 schema allows for a capture's
    /// `evidence.skipped` entries. Same walk as the old owner's test.
    fn schema_skip_reason_enums() -> Vec<Vec<String>> {
        fn walk(value: &serde_json::Value, out: &mut Vec<Vec<String>>) {
            match value {
                serde_json::Value::Object(map) => {
                    if let Some(reasons) = map
                        .get("skipped")
                        .and_then(|skipped| skipped.pointer("/items/properties/reason/enum"))
                        .and_then(serde_json::Value::as_array)
                    {
                        out.push(
                            reasons
                                .iter()
                                .filter_map(|reason| reason.as_str().map(str::to_owned))
                                .collect(),
                        );
                    }
                    map.values().for_each(|child| walk(child, out));
                }
                serde_json::Value::Array(items) => items.iter().for_each(|child| walk(child, out)),
                _ => {}
            }
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/docs/schema/observed-profile-v3.schema.json"
        );
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut out = Vec::new();
        walk(&schema, &mut out);
        out
    }
}
