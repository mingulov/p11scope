//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/render.rs

use super::*;
use unicode_width::UnicodeWidthStr as _;
#[path = "verdict_matchers.rs"]
mod matchers;
use matchers::{
    ADMISSION_WINDOW_PENDING, TICK_QUANTUM_DEFERRED, is_newcomer_isolation_deferral,
    is_scan_cap_selection,
};
mod library_gaps;
mod module_gaps;
mod notes;
mod reasons;
mod skip_rows;
pub(crate) use library_gaps::{
    OUT_OF_REACH_START, add_library_gaps, early_calls_line, early_causes, joined_names,
    out_of_reach_advice, out_of_reach_line, standard_functions, unheld_children_line,
};
pub(in crate::render) use library_gaps::{is_partly_watched, says_what_may_be_missing};
pub(crate) use module_gaps::watched_late;
pub(in crate::render) use module_gaps::{
    concise_module_gap_lines, excluded_lines, module_gap_lines, unmatched_module_lines,
};
pub(crate) use notes::coverage_notes;
pub(crate) use reasons::CONCISE_REASONS_PER_FUNCTION;
pub(in crate::render) use reasons::{
    UNPROVEN_END, identity_refusal_fragment, pause_loader_backstop_fold, ring_unexplained,
    semantic_state_counter, verdict_reason_body, verdict_reasons,
};
pub use skip_rows::capture_skipped_out;
#[cfg(test)]
pub(in crate::render) use skip_rows::limit_skip_reason;

/// Target-controlled bytes reach a terminal here. Only control characters —
/// C0, DEL, C1 (including CSI U+009B) — are rewritten; legitimate non-ASCII
/// pathnames still render as themselves. JSON is unaffected.
pub(crate) fn escape_controls(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// One argument of a suggested shell command, copy-pasteable whatever it
/// holds: letters, digits, `/`, `_`, `-` and `.` pass through unchanged,
/// anything else is single-quoted with embedded quotes escaped.
pub(crate) fn shell_quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if plain {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// Terminal verdict detail (SYSPLAN residual F-02): `completeness` alone can
/// no longer distinguish a clean-but-unproven drain from a concrete gap.
pub const VERDICT_CLEAN_PROVEN: &str = "clean_proven";
pub const VERDICT_CLEAN_BUT_UNPROVEN: &str = "clean_but_unproven";
pub const VERDICT_CONCRETE_GAP: &str = "concrete_gap";
/// No observation loss and no semantic degradation: the counts are exact,
/// only a name, owner, mechanism, or semantic interpretation is withheld
/// (review answer (a)). Still `PARTIAL`.
pub const VERDICT_ATTRIBUTION_ONLY: &str = "attribution_only";

/// Whether this build's architecture carries the quiescence proof. The
/// argument rests on x86's lock-prefixed add being a full barrier; arm64
/// JITs the non-fetch add without barriers, so it stays unproven there.
pub(crate) const DRAIN_PROOF_ARCH: bool = cfg!(target_arch = "x86_64");

/// The skip reason of a NULL function-table entry. A NULL pointer can never
/// be called, so no call can be missed through it: it is a published fact,
/// never an observation gap.
pub(crate) const NULL_POINTER_REASON: &str = "null pointer";

/// One closed gap class: its status and the evidence fields that put it
/// there, in the fixed order `Evidence::gap_classes` checks them.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GapClass {
    pub status: &'static str,
    pub causes: Vec<&'static str>,
}

/// The verdict's inputs split into what they mean (review answer (a)):
/// `observation` — could a call or record be missing, or a count be wrong
/// (`exact` | `lossy`); `attribution` — is a name, owner, mechanism, or
/// semantic interpretation withheld while counts stay exact (`attested` |
/// `withheld`); `semantics` — are the event-derived sections degraded
/// (`complete` | `degraded` | `not_applicable` when no slot carries
/// semantics); `open_calls` — calls entered but not returned at the snapshot;
/// `settlement` — whether the terminal drain is proven (`proven` |
/// `unproven`); `stdout_data_sink` — whether stdout carried the capture's
/// data, the only case in which slow-sink drops are an observation loss.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GapClasses {
    pub observation: GapClass,
    pub attribution: GapClass,
    pub semantics: GapClass,
    pub open_calls: u64,
    pub settlement: &'static str,
    pub stdout_data_sink: bool,
}

impl Default for GapClasses {
    fn default() -> Self {
        Self {
            observation: GapClass {
                status: "exact",
                causes: Vec::new(),
            },
            attribution: GapClass {
                status: "attested",
                causes: Vec::new(),
            },
            semantics: GapClass {
                status: "complete",
                causes: Vec::new(),
            },
            open_calls: 0,
            settlement: "unproven",
            stdout_data_sink: false,
        }
    }
}

/// Every `P11SCOPE_*` switch that can change capture behavior, with its
/// effect. `--help` and `docs/usage.md` list exactly these (plus the
/// build/lane inputs usage.md owns); capture evidence records the active
/// value of each (SYSPLAN residual F-26). Test-only re-exec markers and
/// lane-internal plumbing are not operator switches and stay out.
pub const P11SCOPE_ENV_VARS: &[(&str, &str)] = &[
    (
        "P11SCOPE_BROAD_ADMIT",
        "experiment-only broad provider admission; anything but exactly \
         \"1\" keeps the narrow default",
    ),
    (
        "P11SCOPE_LOADER_ENV_SANITIZED",
        "p11scope-discover loader-environment marker; a forged value is \
         rejected, never trusted",
    ),
    (
        "P11SCOPE_DISABLE_FILE_LEARNING",
        "disables kernel file-open learning under --system; exactly \"1\" \
         disables it, anything else keeps learning on",
    ),
];

/// One capture-visible environment switch and its active value: `None`
/// when unset (SYSPLAN residual F-26).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EnvEvidence {
    pub name: &'static str,
    pub effect: &'static str,
    pub value: Option<String>,
}

/// Snapshots [`P11SCOPE_ENV_VARS`] through `get`, so tests inject a fake
/// environment instead of mutating the process's.
pub fn snapshot_env(get: impl Fn(&str) -> Option<String>) -> Vec<EnvEvidence> {
    P11SCOPE_ENV_VARS
        .iter()
        .map(|(name, effect)| EnvEvidence {
            name,
            effect,
            value: get(name),
        })
        .collect()
}

/// Snapshots [`P11SCOPE_ENV_VARS`] from the process environment.
pub fn snapshot_process_env() -> Vec<EnvEvidence> {
    snapshot_env(|name| {
        crate::env_switches::var(name)
            .ok()
            .filter(|value| !value.is_empty())
    })
}

/// A `--allow-uretprobe-on-confined-target` override, recorded durably
/// (SYSPLAN residual F-01): the flag that accepted the risk plus the
/// hazard preflight's reason for requiring it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct UretprobeOverride {
    pub flag: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SkippedOut {
    pub name: String,
    pub reason: String,
}

/// The reasons of a row are a closed list, so a number that a reason carries
/// is written as its own field, `programs`.
impl Serialize for SkippedOut {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let counted = p11scope_unseen::read_last_look_row(&self.name, &self.reason);
        let mut row = serializer.serialize_struct("SkippedOut", 3)?;
        row.serialize_field("name", &self.name)?;
        match counted {
            Some((why, programs)) => {
                row.serialize_field("reason", why)?;
                row.serialize_field("programs", &programs)?;
            }
            None => row.serialize_field("reason", &self.reason)?,
        }
        row.end()
    }
}

/// Settled transient pin omissions: a planned object whose row a merge
/// omitted while pinless, proven whole at capture end (same identity
/// regained, no per-object loss moved). A note, never a skip: it carries
/// the proof (identity, window, loss counts at both ends) and never feeds
/// shares, verdicts, `gap_classes` or `completeness`.
pub const PIN_OMISSION_NOTE_KIND: &str = "transient_pin_omission";

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PinOmissionNote {
    pub kind: &'static str,
    /// The planned path, as the omitted row named it.
    pub path: String,
    pub dev: (u64, u64),
    pub ino: u64,
    pub sha256: String,
    pub omitted_ns: u64,
    pub rejoined_ns: u64,
    pub settled_ns: u64,
    pub duration_ns: u64,
    /// Per-module loss surfaces at omission vs settle: equal pairs prove
    /// nothing for this object moved while its row was omitted.
    pub module_entries_skipped_at_omission: usize,
    pub module_entries_skipped_at_settle: usize,
    pub module_history_skips_at_omission: usize,
    pub module_history_skips_at_settle: usize,
    pub module_refused_at_omission: bool,
    pub module_refused_at_settle: bool,
    pub module_lowered_at_omission: bool,
    pub module_lowered_at_settle: bool,
}

/// A stop that came while the programs were loaded: nothing was attached,
/// so the report says that, not the generic discovery loss. The start-up
/// step in the engine files the row with these two texts.
pub(crate) const CAPTURE_START_SUBJECT: &str = "capture start";
pub(crate) const STOPPED_BEFORE_ATTACH_REASON: &str =
    "stopped before the probes were attached; no call was counted";
/// The hook in the dynamic loader of a program, which tells of a library that
/// is opened later before its first call, was not set. The engine files the
/// row with this text, or with this text and then its cause.
pub(crate) const LOADER_HOOK_UNSET_REASON: &str =
    "the hook that finds libraries opened later could not be set";
/// The same, where a link on the loader is not safe on this kernel.
pub(crate) const LOADER_ON_OVERLAY_REASON: &str = "the hook that finds libraries opened later could not be set: the loader is on an overlay and its file below was not found";
/// A getter handed out a list more often than its hook saw one: the hook was set
/// later, or a forked child has none.
pub(crate) const LIST_NOT_SEEN_REASON: &str = "a program got a function list that p11scope did not see; calls of functions that only this list has may be missing";
pub(crate) const RUN_TREE_SUBJECT: &str = "run process tree";
pub(crate) const RUN_TREE_SURVIVORS: &str = "process-tree members were still present when the command exited; their calls after the run end are out of scope";
pub(crate) const RUN_TREE_DEGRADED: &str = "only the started command is observed";
pub(crate) const RUN_TREE_MEMBERSHIP_UNKNOWN: &str = "handed-back descendants are unknown";
/// Owned-pause gaps file under this subject with finite reasons
/// (schema v3): the failed arm's count rides in
/// `evidence.pause_partial`, never in the reason.
pub(crate) const PAUSE_SKIP_SUBJECT: &str = "owned pause";
pub(crate) const PAUSE_ARM_FAILED_REASON: &str =
    "the pause arm failed before the first epoch; the owned child ran without pause protection";
pub(crate) const PAUSE_STOP_DOUBT_SEEN_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (a stop was seen on the child); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_UNREAD_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the state of the child could not be read); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_HOOKS_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (running hooks could not be waited for); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_REMOVAL_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the key could not be removed); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_KEY_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the key was missing or unreadable); the owned child may have been stopped and was resumed";
pub(crate) const PAUSE_STOP_DOUBT_ARM_REASON: &str = "the owned pause was withdrawn without proof that no hook had used it (the result of the arm is not known); the owned child may have been stopped and was resumed";
/// One reason for each way that the proof can be missing.
pub(crate) const PAUSE_STOP_DOUBT_REASONS: [&str; 6] = [
    PAUSE_STOP_DOUBT_SEEN_REASON,
    PAUSE_STOP_DOUBT_UNREAD_REASON,
    PAUSE_STOP_DOUBT_HOOKS_REASON,
    PAUSE_STOP_DOUBT_REMOVAL_REASON,
    PAUSE_STOP_DOUBT_KEY_REASON,
    PAUSE_STOP_DOUBT_ARM_REASON,
];
pub(crate) const PAUSE_RELEASE_UNPROVEN_REASON: &str = "the release after a failed pause arm could not be proven; the owned child may have waited stopped";
/// Run first-map stop gaps file under this subject with one finite
/// reason (schema v3): no call count is claimed, never guessed.
pub(crate) const MEMBER_STOP_SKIP_SUBJECT: &str = "run first-map stop";
pub(crate) const MEMBER_STOP_UNAVAILABLE_REASON: &str =
    "the run first-map stop was unavailable; descendants ran without first-map protection";
/// Learned-file gaps file under this subject with twenty-four finite reasons
/// (schema v3): the staged-file count rides in
/// `evidence.learned_staged_files`, the loss in
/// `evidence.learned_event_loss`, the cap excess in
/// `evidence.learned_cap_skipped`, never in the reason. The table
/// cap shares the file cap's counter: the row names which budget
/// refused.
pub(crate) const LEARNED_SKIP_SUBJECT: &str = "learned provider file";
pub(crate) const LEARNED_FIRST_RUN_REASON: &str =
    "a provider file was learned after its first use; its earlier calls were not observed";
pub(crate) const LEARNED_OVERFLOW_REASON: &str =
    "file-learning events were lost; some provider files may not have been learned";
pub(crate) const LEARNED_CAP_REASON: &str =
    "file learning reached its 32-file per-capture cap; further provider files were not learned";
pub(crate) const LEARNED_TABLE_CAP_REASON: &str = "table learning reached its 32-module per-capture cap; further provider tables were not learned";
pub(crate) const LEARNED_TABLE_UNBOUND_REASON: &str =
    "a learned provider's tables lost their pinned identity; its calls were not observed";
pub(crate) const LEARNED_TABLE_LATE_REASON: &str = "the function table of a learned provider file was read late or not at all; calls through it to functions that are not exported may be missing before that";
/// A provider can hand out a table that it makes while it runs. Neither the
/// file nor a scan that finds the file's tables in memory tells that. Only a
/// getter seen returning one does.
pub(crate) const LEARNED_TABLE_FILE_ONLY_REASON: &str = "no program was seen receiving the function table of a learned provider file; calls through another table than the ones in the file may be missing";
/// The allowance grows with the bytes that the file occupies. Holes and
/// repeated readings use it up, and some file systems name no bytes at all.
pub(crate) const LEARNED_TABLE_SEARCH_ENDED_REASON: &str = "the search for function tables in a learned provider file used up its allowance before the end of the file; calls through a table it did not reach may be missing";
pub(crate) const LEARNED_TABLE_TOO_MANY_REASON: &str = "a learned provider file has more relocations or function tables than p11scope reads from a file; calls of very short tools through its tables may be missing";
pub(crate) const LEARNED_TABLE_CUT_SHORT_REASON: &str = "a learned provider file became shorter or unreadable while p11scope searched it for function tables; calls through a table it did not reach may be missing";
pub(crate) const LEARNED_UNAVAILABLE_REASON: &str =
    "file learning was unavailable; short-lived first loads of new provider files were not learned";
pub(crate) const LEARNED_REPLACED_DELETED_REASON: &str =
    "a provider file was replaced or deleted before staging; it was not learned";
pub(crate) const LEARNED_UNNAMED_FILE_REASON: &str = "the kernel did not say which file a learned provider in a container is; it got no hooks, so its calls are missing";
pub(crate) const LEARNED_DISABLED_REASON: &str = "file learning was disabled by the operator; short-lived first loads of new provider files were not learned";
pub(crate) const LEARNED_MOUNT_NAMESPACE_REASON: &str = "file learning cannot see filesystems outside the observer's mount namespace; provider files opened only there were not learned";
pub(crate) const LEARNED_UNMARKED_REASON: &str = "some filesystems were not marked for file learning, or a re-mark pass was still pending or could not start; short-lived first loads of new provider files opened only there were not learned";
pub(crate) const LEARNED_UNJOINED_REASON: &str =
    "a learned loader note never joined a planned row; its file is listed unattached";
pub(crate) const LEARNED_NOTE_AMBIGUOUS_REASON: &str =
    "a learned note key names more than one live file; the note is listed without file details";
pub(crate) const LEARNED_NOTE_UNPINNED_REASON: &str =
    "no live pin remains for a learned note key; the note is listed without file details";
pub(crate) const LEARNED_PROOF_PAST_RETENTION_REASON: &str = "a provider file's tables extended past the proof's byte retention, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_SCATTERED_REASON: &str = "a provider file's section and dynamic-segment views disagreed, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_WITNESS_REASON: &str = "a provider file's exports witness faulted mid-walk, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_REFUSED_REASON: &str = "a provider file refused examination, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_BUDGET_REASON: &str = "a provider file exhausted the hash-work budget, so its exports could not be established; it was not learned";
/// Metrics-lane short-lived scope gaps file under this subject with
/// one finite reason (schema v3): metrics captures never arm file
/// learning, so providers mapped only by short-lived processes that
/// exited before any scan examined them are never attached there.
/// The gap count rides in `evidence.pid_descendant_gaps`, never in
/// the reason. Filed only in the metrics lane, and only when the
/// capture actually lost short-lived processes: profile and trace
/// learn (with their own rows), owned runs learn from their own
/// tree, and a metrics capture that scanned every short-lived
/// mapper attached its providers through the scan.
pub(crate) const METRICS_SHORT_LIVED_SUBJECT: &str = "metrics short-lived scope";
pub(crate) const METRICS_SHORT_LIVED_REASON: &str = "providers loaded only by short-lived processes are not attached in metrics mode (no file learning)";
/// The presented path for a discovery row published without file
/// details (an unjoined learned note with no live pin to name):
/// transparent, never a rival claim, always beside the named gap
/// that explains the missing identity.
pub(crate) const UNKNOWN_MODULE_PATH: &str = "unknown";
pub(super) const DISCOVERY_UNAVAILABLE: &str = "discovery unavailable";
/// Gap-noise folds: mid-flight exits, scan-budget stops and
/// loader-context misses project to these finite public reasons
/// instead of the generic redaction. Each folds exact internal pairs
/// only (the ceiling by its fixed reason sentence, whatever subject
/// filed it); function subjects always keep their entry row, and
/// folding renames rows, never drops them.
pub(super) const MID_FLIGHT_REASON: &str = "process exited mid-flight";
pub(super) const SCAN_BUDGET_REASON: &str = "scan budget exhausted";
pub(super) const LOADER_CONTEXT_REASON: &str = "no unique attached loader context";
pub(super) const ENTRY_UNAVAILABLE: &str = "function entry unavailable";
pub(super) const TABLE_UNAVAILABLE: &str = "function table unavailable in file-backed data";
pub(crate) const SHARED_OVERLAY_UNCERTAINTY: &str = "provider files with the same bytes could not be compared by the kernel; a call may be counted at more than one of them, or be missing";
pub(super) const PHYSICAL_IDENTITY_AMBIGUITY: &str =
    "physical identity is ambiguous; the collision group was not attached";
pub(super) const STATIC_GAP_INCOMPLETE: &str = "static probe coverage gap incomplete";
pub(super) const STATIC_GAP_RECOVERED: &str = "static probes detached and exact pairs reattached";
pub(super) const PROCESS_VIEW_CAPACITY_EXHAUSTED: &str =
    "capture process-view capacity was exhausted; remaining generations were not scanned";
pub(super) const LOADER_CONTEXT_CAPACITY_EXHAUSTED: &str =
    "loader context capacity 256 is exhausted";
pub(super) const LOADER_CONTEXT_CHILD_RESERVE: &str = "loader contexts 249-256 are reserved for the run's own command; a descendant arm past 248 was refused";
pub(super) const LOADER_SCAN_LEDGER_EXCEEDED: &str =
    "a deferred loader memory scan exceeded the bounded loader-context ledger";
pub(super) const LOADER_ARM_LEDGER_FULL: &str = "the bounded loader-arm catch-up ledger was full";
/// The renewing work-ceiling gap's finite public reason (controller
/// ruling 11:38): the engine's fixed internal sentence, copied here
/// so public output never drifts with internal rewording. Matches
/// the exact static producer pair only; path-bearing lookalikes
/// keep the generic fallback.
pub(super) const DISCOVERY_WORK_CEILING_DEFERRED: &str = "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval";
/// A program whose mappings changed during each of up to 30 looks at it.
pub(super) const OPEN_FOR_WRITING: &str = p11scope_providers::FileRefusal::OpenForWriting.text();
pub(super) const MAPPINGS_KEPT_CHANGING: &str = "a program changed its mappings each time p11scope read it, so a library was not looked at in that program; its calls may be missing";
pub(super) const MANIFEST_OBJECT_UNAVAILABLE: &str = "manifest object unavailable";
pub(super) const PREARM_OBJECT_UNAVAILABLE: &str = "prearm object unavailable";
pub(super) const DISCOVERY_TRANSPORT_UNAVAILABLE: &str = "discovery transport unavailable";
pub(super) const DEEP_SCAN_SELECTION_CAPPED: &str = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";

pub(super) fn label(r: &SlotReport) -> String {
    let names = crate::plan::presented_label(&r.names, &r.ordinals, r.file_offset);
    if r.aliased {
        format!("{names} (aliased)")
    } else {
        names
    }
}

/// The function table's provider cell: the owning module's file name,
/// `two providers` when two files claim the row, or `unknown` when no
/// file is proven. Escaped and truncated to the column width, so long
/// paths never break the table's alignment.
/// Whether a function row's attributed module is the witness-proven
/// pre-copy-up lower file's row: verbose text marks those rows so two
/// rows sharing one merge path stay distinguishable.
pub(super) fn row_module_is_pre_copy_up(row: &SlotReport, modules: &[DiscoveredModule]) -> bool {
    row.module.is_some_and(|id| {
        modules
            .iter()
            .any(|module| module.id == id && module.layer == Some(ModuleLayer::PreCopyUp))
    })
}

/// The provider column of the function table: the file name, cut and padded to
/// 16 terminal columns, so that wide letters do not shift the counts.
pub(super) fn provider_cell(row: &SlotReport, modules: &[DiscoveredModule]) -> String {
    const WIDTH: usize = 16;
    let cell = if row.module_ambiguous {
        "two providers".to_string()
    } else if let Some(id) = row.module {
        modules
            .iter()
            .find(|module| module.id == id)
            .map(|module| path_basename(&module.path).to_string())
            .unwrap_or_else(|| "unknown".to_string())
    } else {
        "unknown".to_string()
    };
    let short = crate::inventory_dashboard::truncate_cell(&escape_controls(&cell), WIDTH);
    let pad = " ".repeat(WIDTH - short.width());
    short + &pad
}

pub(crate) fn fmt_ns(ns: Option<u64>) -> String {
    match ns {
        None => "-".into(),
        Some(v) if v < 1_000 => format!("{v}ns"),
        Some(v) if v < 1_000_000 => format!("{:.1}us", v as f64 / 1e3),
        Some(v) if v < 1_000_000_000 => format!("{:.1}ms", v as f64 / 1e6),
        Some(v) => format!("{:.2}s", v as f64 / 1e9),
    }
}

pub(super) fn scope_label(scope: &str) -> &'static str {
    match scope {
        "pid" => "PID",
        "cgroup" => "cgroup",
        "system" => "system",
        _ => "selected",
    }
}

/// Named module gaps shown in the terminal summary: at most this many
/// `modules_skipped` lines plus an "and K more" line.
pub(crate) const MODULE_GAPS_SHOWN: usize = 5;

/// Concise module gaps shown in default text: at most this many
/// `modules_skipped` lines plus an "and K more" line. Verbose shows
/// up to `MODULE_GAPS_SHOWN`; quiet shows none.
pub(crate) const CONCISE_MODULE_GAPS_SHOWN: usize = 2;

/// Ownership-gap rows behind the headline, and their completed calls.
pub(super) fn owner_gap_total(reports: &[SlotReport], gap: fn(&SlotReport) -> bool) -> (bool, u64) {
    let mut any = false;
    let mut total = 0u64;
    for row in reports.iter().filter(|row| gap(row)) {
        any = true;
        total = total.saturating_add(row.calls);
    }
    (any, total)
}

/// True when at least one mapped provider has no manifest source at all.
pub(super) fn has_unattested_provider(ev: &Evidence) -> bool {
    !ev.discovery.modules.is_empty()
        && ev
            .discovery
            .modules
            .iter()
            .any(|module| !module.sources.contains(&"manifest"))
}

/// Whether this row's names leave open a mechanism argument the
/// observer could decode with a layout proof: an unnamed slot
/// (nothing rules a mechanism argument out) or a named
/// mechanism-carrying function (`C_*Init` and the direct operations,
/// per the shared [`kinds::descriptor`] table).
pub(super) fn report_may_carry_mechanism(report: &SlotReport) -> bool {
    report.names.is_empty()
        || report.names.iter().any(|name| {
            name == crate::plan::UNKNOWN_FUNCTION_NAME
                || crate::kinds::descriptor(name)
                    .is_some_and(|semantics| semantics.mechanism_arg != ARG_NONE)
        })
}

/// Observed activity (completed or in-flight calls) on slots whose
/// layout the scan never proved, where a mechanism argument is still
/// possible: the only case where `--manifest` could attribute this
/// window's mechanisms. Named non-carrying calls on unproven slots
/// are excluded: a manifest could not decode a mechanism they never
/// carried.
pub(super) fn unproven_mechanism_activity(reports: &[SlotReport]) -> bool {
    reports.iter().any(|report| {
        (report.calls > 0 || report.in_flight > 0)
            && !report.semantic_authorized
            && report_may_carry_mechanism(report)
    })
}

/// Observed activity where a mechanism argument is possible on any
/// slot, proven or not: separates "carrying calls were seen but
/// nothing was attributed" from "no carrying call was seen at all".
pub(super) fn mechanism_activity(reports: &[SlotReport]) -> bool {
    reports.iter().any(|report| {
        (report.calls > 0 || report.in_flight > 0) && report_may_carry_mechanism(report)
    })
}

/// Details of calls (mechanism, session) that were seen and then lost. While
/// there are any, an empty mechanism list does not say that none was used.
pub(super) fn details_lost(ev: &Evidence) -> u64 {
    [
        ev.semantic_capture_failures,
        ev.semantic_history_drops,
        ev.semantic_state_drops,
        ev.event_loss,
    ]
    .into_iter()
    .fold(0, u64::saturating_add)
}

/// Plain-words companion to the `semantic_unverified_slots` verdict
/// fragment: how many mapped providers have no manifest at all, by path.
/// Prints only when unverified slots remain and at least one mapped
/// provider lacks any manifest source; partial manifest coverage keeps
/// the machine fragment alone. Human text only; the JSON is unchanged.
/// Concise states the fact; the `--manifest` remedy lives once in the
/// coverage line, with verbose repeating it here only when the
/// observed calls could use one.
pub(super) fn unattributed_provider_line(
    ev: &Evidence,
    verbose: bool,
    reports: &[SlotReport],
) -> String {
    if ev.semantic_unverified_slots == 0 || !has_unattested_provider(ev) {
        return String::new();
    }
    let modules = &ev.discovery.modules;
    // Same-path providers (one file seen through two mounts) keep their
    // identity beside the path, like the inventory provider lines.
    let mut path_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for module in modules
        .iter()
        .filter(|module| !module.sources.contains(&"manifest"))
    {
        *path_counts.entry(module.path.as_str()).or_default() += 1;
    }
    let mut unattested: Vec<String> = modules
        .iter()
        .filter(|module| !module.sources.contains(&"manifest"))
        .map(|module| {
            if path_counts
                .get(module.path.as_str())
                .is_some_and(|count| *count > 1)
            {
                path_with_file_id(module)
            } else {
                module.path.clone()
            }
        })
        .collect();
    if unattested.is_empty() {
        return String::new();
    }
    unattested.sort();
    let shown: Vec<&str> = unattested.iter().take(3).map(String::as_str).collect();
    let names = if unattested.len() > 3 {
        format!("{}, and {} more", shown.join(", "), unattested.len() - 3)
    } else {
        shown.join(", ")
    };
    let remedy = if verbose && unproven_mechanism_activity(reports) {
        " - rerun with --manifest for provider files with unverified tables (see Coverage) to confirm their layouts for mechanism decoding"
    } else {
        ""
    };
    // The counts are claimed exact only when nothing was lost or unseen.
    let counts = if ev.gap_classes.observation.causes.is_empty() && !ev.end_unproven() {
        "counts since probes attached are exact, "
    } else {
        ""
    };
    format!(
        "Attribution: {} of {} mapped provider file{} {} no manifest ({}); {counts}\
         names are unconfirmed{remedy}.\n",
        unattested.len(),
        modules.len(),
        if modules.len() == 1 { "" } else { "s" },
        if unattested.len() == 1 { "has" } else { "have" },
        escape_controls(&names),
    )
}

/// Whether the row's function opens a session or takes a mechanism.
fn row_is_session_use(report: &SlotReport) -> bool {
    report.names.iter().any(|name| {
        name == "C_OpenSession"
            || crate::kinds::descriptor(name)
                .is_some_and(|semantics| semantics.mechanism_arg != ARG_NONE)
    })
}

/// A path that several files have is told apart by the file's numbers.
fn path_with_file_id(module: &DiscoveredModule) -> String {
    format!(
        "{} [dev {}:{} ino {}]",
        module.path, module.dev.0, module.dev.1, module.ino
    )
}

/// What the report can say about the mechanisms and sessions of a provider.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProviderReads {
    /// p11-kit's proxy and `pkcs11-spy`: no table in their file.
    NeverTableInMemory,
    NeverUnconfirmed,
    AtFirst,
    /// Some functions at first, the others to the end.
    SomeAtFirst,
    Always,
}

/// The providers of one kind: each name once, three at most, then how many
/// more there are. A name that another kind has too is told by its path, and
/// an equal path by the file's numbers, so that no provider seems to be told
/// twice.
fn short_provider_list(told: &[(ProviderReads, &DiscoveredModule)], kind: ProviderReads) -> String {
    const SHOWN: usize = 3;
    fn file(module: &DiscoveredModule) -> &str {
        path_basename(&module.path)
    }
    let mut names: Vec<String> = Vec::new();
    for (_, module) in told.iter().filter(|(of, _)| *of == kind) {
        let mut others = told.iter().filter(|(of, _)| *of != kind);
        let name = if others.clone().any(|(_, other)| other.path == module.path) {
            path_with_file_id(module)
        } else if others.any(|(_, other)| file(other) == file(module)) {
            module.path.clone()
        } else {
            file(module).to_string()
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut list = names[..names.len().min(SHOWN)].join(", ");
    if names.len() > SHOWN {
        list.push_str(&format!(" and {} more", names.len() - SHOWN));
    }
    list
}

/// What the probes of one provider read; `None` when it had no call that
/// would show a mechanism or a session.
fn provider_reads(module: &DiscoveredModule, reports: &[SlotReport]) -> Option<ProviderReads> {
    let rows = || {
        reports
            .iter()
            .filter(|row| row.module == Some(module.id) && row_is_session_use(row))
    };
    let used = |reads| rows().any(|row| row.calls > 0 && row.argument_reads == reads);
    if used(ArgumentReads::AtFirst) {
        let some = rows().any(|row| row.argument_reads == ArgumentReads::Always);
        return Some(if some {
            ProviderReads::SomeAtFirst
        } else {
            ProviderReads::AtFirst
        });
    }
    if used(ArgumentReads::Always) {
        // A call that failed opened no session and started no operation.
        return rows()
            .any(|row| row.argument_reads == ArgumentReads::Always && row.calls > row.errors)
            .then_some(ProviderReads::Always);
    }
    let in_memory =
        |table: &TableSummary| table.linkage == "live_return" && table.file_offset.is_none();
    used(ArgumentReads::Never).then(|| {
        if module.tables.iter().any(in_memory) {
            ProviderReads::NeverTableInMemory
        } else {
            ProviderReads::NeverUnconfirmed
        }
    })
}

/// Names the used providers whose calls are counted only, with the reason, and
/// says where the mechanisms and sessions of the report come from. Without it
/// a user cannot tell such a provider from one that used none.
pub(super) fn counts_only_line(ev: &Evidence, reports: &[SlotReport]) -> String {
    let told: Vec<(ProviderReads, &DiscoveredModule)> = ev
        .discovery
        .modules
        .iter()
        .filter_map(|module| Some((provider_reads(module, reports)?, module)))
        .collect();
    let list = |kind| short_provider_list(&told, kind);
    let any = |kind| told.iter().any(|(of, _)| *of == kind);
    let mut line = String::new();
    for (kind, reason) in [
        (
            ProviderReads::NeverTableInMemory,
            "is built while the program runs",
        ),
        (
            ProviderReads::NeverUnconfirmed,
            "could not be confirmed when p11scope attached to it",
        ),
    ] {
        if any(kind) {
            line.push_str(&format!(
                "Calls only: {}. The function table {reason}, so mechanisms and sessions are \
                 not read there. ",
                list(kind)
            ));
        }
    }
    for (kind, which, what) in [
        (
            ProviderReads::AtFirst,
            "",
            "stopped reading mechanisms and sessions there during the capture; from then on \
             the calls are only counted.",
        ),
        (
            ProviderReads::SomeAtFirst,
            ", some functions",
            "stopped reading mechanisms and sessions there for some functions during the \
             capture; from then on the calls of these are only counted.",
        ),
    ] {
        if any(kind) {
            line.push_str(&format!(
                "Read at first only: {}{which}. p11scope {what} The report has what was read. ",
                list(kind)
            ));
        }
    }
    if line.is_empty() {
        return line;
    }
    let stopped = any(ProviderReads::AtFirst) || any(ProviderReads::SomeAtFirst);
    if any(ProviderReads::Always) {
        let which = if stopped { "others" } else { "ones" };
        line.push_str(&format!(
            "The {which} in this report are from {}.",
            list(ProviderReads::Always)
        ));
    } else if !stopped {
        line.push_str("No other provider with a session was seen, so they are unknown.");
    }
    format!("{}\n", escape_controls(line.trim_end()))
}

/// One coverage line for suppressed same-provider calls: without
/// the option a nonzero total names its exclusion (so the user learns
/// the option exists); with it the total reads as counted separately
/// beside the per-function INTERNAL column. Empty when zero either way.
fn internal_calls_line(reports: &[SlotReport], count_internal: bool) -> String {
    let total = internal_total_calls(reports);
    if total == 0 {
        return String::new();
    }
    let noun = if total == 1 { "call" } else { "calls" };
    if count_internal {
        format!("{total} internal {noun} counted separately (never in totals).\n")
    } else {
        format!("{total} internal {noun} excluded from totals (see --count-internal-calls).\n")
    }
}

/// Human context from aggregate map rows and the existing evidence verdict.
/// Scope is a kind, never a target PID, path or application identity.
/// Renders at the run-scoped verbosity; see [`scope_summary_with_verbosity`].
pub fn scope_summary(scope: &str, reports: &[SlotReport], ev: &Evidence) -> String {
    scope_summary_with_verbosity(scope, reports, ev, crate::cli::text_verbosity())
}

/// [`scope_summary`] at an explicit verbosity: the tests' race-free
/// handle. Concise keeps totals, plain coverage reasons, the
/// attribution hint and the first module gaps; verbose adds every
/// module gap and owner-gap lines; quiet keeps totals and coverage
/// only.
pub fn scope_summary_with_verbosity(
    scope: &str,
    reports: &[SlotReport],
    ev: &Evidence,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    scope_summary_with_verbosity_and_internal(scope, reports, ev, verbosity, false)
}

/// [`scope_summary_with_verbosity`] with the internal-calls display:
/// without the option a nonzero internal total names its exclusion
/// (so the user learns the option exists); with it the total reads
/// as counted-separately beside the per-function column.
pub fn scope_summary_with_verbosity_and_internal(
    scope: &str,
    reports: &[SlotReport],
    ev: &Evidence,
    verbosity: crate::cli::TextVerbosity,
    count_internal: bool,
) -> String {
    use crate::cli::TextVerbosity;
    let verbose = verbosity == TextVerbosity::Verbose;
    let sum = crate::provider_sum::ProviderSum::of_rows(reports, &ev.discovery.modules);
    let mut text = String::new();
    if let Some(line) = out_of_reach_line(ev, sum.calls) {
        text.push_str(&line);
        text.push('\n');
    }
    for (_, line) in &ev.discovery.unused_module_notes {
        text.push_str(line);
        text.push('\n');
    }
    if verbosity != TextVerbosity::Quiet {
        if scope != "pid" {
            text.push_str("Aggregate across the selected scope; counts are not per application.\n");
        }
        if sum.calls == 0 {
            // One coverage statement: counts-complete windows (COMPLETE
            // or attribution-only PARTIAL) read as a quiet result here,
            // with the coverage line below carrying the verdict. Only
            // observation/semantics gaps claim "coverage incomplete".
            let counts_complete = ev.completeness == "COMPLETE"
                || (ev.verdict_detail == VERDICT_ATTRIBUTION_ONLY && !ev.end_unproven());
            text.push_str(if ev.facts.stopped_before_attach {
                "Stopped before the probes were attached; no call was counted.\n"
            } else if counts_complete {
                "No completed calls observed during this window.\n"
            } else {
                "No completed calls observed; coverage incomplete.\n"
            });
            // A quiet window over mapped providers is usually correct —
            // the target simply made no PKCS#11 calls — but it reads as a
            // failure. Say when providers are typically called and name
            // the wider target a narrower scope should try. Only when
            // coverage is COMPLETE: under PARTIAL the assertion would
            // overclaim calls explicitly not counted.
            if ev.completeness == "COMPLETE" && !ev.discovery.modules.is_empty() {
                text.push_str(
                    "No PKCS#11 calls were made in this window; providers are often called only at startup. ",
                );
                if scope == "system" {
                    text.push_str("Attach before the targets start.\n");
                } else {
                    text.push_str(
                        "Attach before the target starts, or use --system when a related process may call them.\n",
                    );
                }
            }
        }
    }
    text.push_str(&totals_line(sum.calls, sum.errors, sum.in_flight));
    text.push('\n');
    if let Some(sentence) = sum.calls_sentence() {
        text.push_str(sentence);
        text.push('\n');
    }
    text.push_str(&internal_calls_line(reports, count_internal));
    text.push_str(&coverage_line(ev, verbose));
    text.push('\n');
    if verbosity != TextVerbosity::Quiet {
        if let Some(line) = early_calls_line(ev) {
            text.push_str(&line);
            text.push('\n');
        }
        if let Some(line) = unheld_children_line(ev) {
            text.push_str(line);
            text.push('\n');
        }
        for note in coverage_notes(ev, verbose, reports) {
            text.push_str(&note);
            text.push('\n');
        }
    }
    if verbose {
        text.push_str(&module_gap_lines(ev));
    } else if verbosity == TextVerbosity::Concise {
        text.push_str(&concise_module_gap_lines(ev));
    }
    text.push_str(&excluded_lines(ev));
    text.push_str(&unmatched_module_lines(ev));
    if verbose {
        for ((has_owner_gap, total), description) in [
            (
                owner_gap_total(reports, |row| row.module_ambiguous),
                "ambiguous",
            ),
            (
                owner_gap_total(reports, |row| row.module_unresolved),
                "unresolved",
            ),
        ] {
            if has_owner_gap {
                text.push_str(&format!(
                    "{total} completed calls have {description} module ownership.\n"
                ));
            }
        }
    }
    text
}

mod quiescence;
pub use self::quiescence::{QuiescenceState, StopQuiescence};
