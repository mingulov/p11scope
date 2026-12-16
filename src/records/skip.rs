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
/// Port of `render::LEARNED_PROOF_BUDGET_REASON`.
pub(crate) const LEARNED_PROOF_BUDGET_REASON: &str = "a provider file exhausted the hash-work budget, so its exports could not be established; it was not learned";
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
/// Port of the private `TICK_QUANTUM_DEFERRED` in `render/verdict_matchers.rs`.
pub(crate) const TICK_QUANTUM_DEFERRED: &str =
    "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick";
/// Port of the private `ADMISSION_WINDOW_PENDING` in `render/verdict_matchers.rs`.
pub(crate) const ADMISSION_WINDOW_PENDING: &str =
    "tick admission window exhausted; pending new processes were deferred to the next tick";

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

/// The engine's newcomer-isolation sentence with its count values
/// still in place. Port of the private `is_newcomer_isolation_deferral`
/// in `render/verdict_matchers.rs`: exact fixed wording plus
/// ASCII-digit counts, whole string consumed.
fn is_newcomer_isolation_deferral(reason: &str) -> bool {
    let Some((_, rest)) = split_leading_digits(reason) else {
        return false;
    };
    let rest = match rest.strip_prefix(" new process") {
        Some(rest) => rest,
        None => return false,
    };
    let rest = rest.strip_prefix("es").unwrap_or(rest);
    let rest = match rest.strip_prefix(" pending; tick admitted ") {
        Some(rest) => rest,
        None => return false,
    };
    let Some((_, rest)) = split_leading_digits(rest) else {
        return false;
    };
    let rest = match rest.strip_prefix(" for deep scanning (tick limit ") {
        Some(rest) => rest,
        None => return false,
    };
    let Some((_, rest)) = split_leading_digits(rest) else {
        return false;
    };
    rest == ")"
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
    if subject == "live discovery tick"
        && (matches!(
            reason,
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
                | "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick"
        ) || is_newcomer_isolation_deferral(reason))
    {
        return Some(TICK_QUANTUM_DEFERRED);
    }
    if subject == "live discovery tick"
        && reason
            == "new processes pending beyond the tick admission limit; deferred to the next tick"
    {
        return Some(ADMISSION_WINDOW_PENDING);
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

/// Which of the eighteen finite learned-file reasons a learned gap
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
    ProofBudget,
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
            R::ProofBudget,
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
            Self::ProofBudget => LEARNED_PROOF_BUDGET_REASON,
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
            _ if reason == LEARNED_PROOF_BUDGET_REASON => Some(Self::ProofBudget),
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
    TickQuantumDeferred,
    AdmissionWindowPending,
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
            } else if public == TICK_QUANTUM_DEFERRED {
                Self::TickQuantumDeferred
            } else if public == ADMISSION_WINDOW_PENDING {
                Self::AdmissionWindowPending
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
            Self::TickQuantumDeferred => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: TICK_QUANTUM_DEFERRED.into(),
            },
            Self::AdmissionWindowPending => SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: ADMISSION_WINDOW_PENDING.into(),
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
mod tests;
