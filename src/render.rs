//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Rendering. Both renderers state the capture's completeness; a report
//! that lost information never reads as complete.

use crate::attach::CapturePolicy;
use crate::discovery::elf_needed::{
    GapExeHints, STATIC_HINT_LABEL, STATIC_HINT_SCOPE_D_TRANSITIVE,
};
use crate::discovery::scan::{ExcludedRecord, Skipped};
use crate::mechanism_names::{mechanism_label, mechanism_name};
use crate::metrics::{ArgumentReads, SlotReport, percentile_ns};
use crate::plan::{ModuleId, TableSummary};
use crate::semantics::MechStat;
use p11scope_ebpf_common::{ARG_NONE, CounterMode, IMAGE_IDENTITY_TICKET_LIMIT};
use p11scope_manifest::manifest::{SelectionAuthority, SelectionRequest};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;

#[cfg(test)]
use crate::report_reasons::{
    COVERAGE_RETIRED_REASON, DISCOVERY_TRANSPORT_UNAVAILABLE, DISCOVERY_UNAVAILABLE,
    EXIT_RESCAN_PUBLIC_REASON, EXIT_RESCAN_UNPROVEN_PUBLIC_REASON, MANIFEST_OBJECT_UNAVAILABLE,
    MEMBER_STOP_UNAVAILABLE_REASON, METRICS_SHORT_LIVED_REASON, PAUSE_ARM_FAILED_REASON,
    PAUSE_RELEASE_UNPROVEN_REASON, PREARM_OBJECT_UNAVAILABLE, STATIC_GAP_RECOVERED,
    STOPPED_BEFORE_ATTACH_REASON, TABLE_UNAVAILABLE,
};

/// The names of the report documents, for their writers and their readers.
pub(crate) const SCHEMA_INVENTORY_V1: &str = "p11scope/inventory/v1";
pub(crate) const SCHEMA_PROFILE_V3: &str = "p11scope/observed-profile/v3";
pub(crate) const SCHEMA_PROFILE_V3_METRICS: &str = "p11scope/observed-profile/v3-metrics";

/// How every view calls a program whose executable is not known.
pub(crate) const UNKNOWN_EXECUTABLE: &str = "Unknown executable";

/// The file name of a path: its last non-empty part, else the whole text.
pub(crate) fn path_basename(path: &str) -> &str {
    path.rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(path)
}
mod causes;
pub(crate) mod completeness;
pub use completeness::EarlyUse;
mod counted;
mod coverage_line;
mod discovery;
mod evidence_impl;
pub use evidence_impl::{VerdictFacts, VerdictWord};
mod json;
mod live;
mod verdict;

#[cfg(test)]
mod tick_tests;

use self::causes::*;
pub(crate) use self::counted::counted_note;
pub(crate) use self::coverage_line::{coverage_line, totals_line};
pub use self::discovery::*;
pub use self::json::*;
pub use self::live::*;
pub use self::verdict::*;

#[cfg(test)]
pub(crate) fn exit_rescan_entry_line_for_test(entry: &ExitRescanEntry) -> String {
    exit_rescan_entry_line(entry)
}
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Evidence {
    /// Function records discovery decoded across every walked surface, whether
    /// or not they became attachable — a NULL slot and an entry whose object
    /// could not be pinned are both counted here and listed in `skipped`, so
    /// this reads as "seen" against `slots`' "attached".
    pub table_entries: usize,
    /// Unique {object, file_offset} targets planned, allocated over the
    /// whole capture. The plan is append-only: a slot is never reused within
    /// a capture, so a retired target still counts here — this number never
    /// shrinks. See `active_slots` for what is active in the plan.
    pub slots: usize,
    /// The plan's active-slot count when this report was written (owner
    /// decision U-14, 2026-09-23): mirrors `plan.is_active`, not a count of
    /// kernel links, and not capture-lifetime history like `slots`. It is 0
    /// after an ordinary exit of a scan-only `--pid` target (a manifest-
    /// attested object can stay planned and active on its own), and shrinks
    /// independently on a failed live attach or replacement, or a lost
    /// process generation. `slots - active_slots` is not a churn count: it
    /// mixes all of those causes.
    pub active_slots: usize,
    /// Probes successfully attached (2 per fully-attached slot).
    pub attached_probes: usize,
    pub attach_failures: Vec<String>,
    /// Slots that should have left the capture but kept their hooks, so they
    /// may have counted for too long. Absent, never empty, when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_hooks: Vec<String>,
    /// Slots whose counts belong to a name group, not a single name.
    pub aliased: Vec<Vec<String>>,
    /// Discovered entries with no attachable target, and why. Also published
    /// per module in `discovery[].skipped`.
    pub skipped: Vec<SkippedOut>,
    /// Complete per-class discovery retry counts: every folded
    /// discovery retry note, by noise class, over the whole capture
    /// (initial discovery plus live, including merged watch-scan
    /// races). Notes include transient exits and races that file no
    /// `skipped` row, so these counts do not reconcile one-to-one with
    /// `skipped` rows and never feed verdicts. Keyed by the stable
    /// class label; only nonzero classes appear. Absent — never null —
    /// when discovery never retried.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub discovery_retry_classes: BTreeMap<String, u64>,
    /// Pin omissions that healed with proof (same identity regained, no
    /// per-object loss moved): notes, never skips. Absent — never null —
    /// when no omission settled. Never feeds verdicts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin_omission_notes: Vec<PinOmissionNote>,
    /// Planned slots whose names are not authorized for semantic
    /// interpretation (every scan-found slot, whatever its linkage). Counts
    /// through them are exact; only their semantics are withheld, so this is
    /// an attribution gate, never an observation loss.
    pub semantic_unverified_slots: usize,
    /// Present only when the process of `--pid` had child programs, which
    /// the scope leaves out: how many, or `null` when that is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_programs_not_included: Option<Option<u64>>,
    /// Present when some row is in doubt (unread arguments, a shared address
    /// or two provider files): how many calls fell on such rows. A doubt
    /// makes the report partial only when this is not zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls_behind_doubts: Option<completeness::RowDoubts>,
    /// The sentence about calls that were made before the hooks were set,
    /// in the words of the text. Absent when none are known to be possible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls_before_hooks: Option<String>,
    pub in_flight_at_end: u64,
    /// Per-surface discovery provenance (walk outcome, acquisition status).
    /// A surface that was not fully walked or failed to acquire means
    /// functions the manifest declares may never have been probed, even
    /// when `skipped`/`aliased` are empty.
    pub surfaces: Vec<crate::plan::SurfaceSummary>,
    /// Present-but-undecoded vendor interfaces (never walked).
    pub vendor_interfaces: usize,
    /// Outcome of the manifest-level C_GetInterfaceList enumeration.
    pub interface_list: String,
    /// Ring-buffer events the kernel side could not reserve space for
    /// (`metrics::lost_events`). Zero in `--mode metrics`, which never
    /// drains the ring buffer.
    pub event_loss: u64,
    /// Live attached counting slots retired mid-capture across every
    /// coverage-retire window (scope, never a missed-call count). The
    /// windows themselves ride the affected records' `unobserved_windows`
    /// with reason `coverage_retired`.
    pub coverage_retired_slots: u64,
    pub start_insert_failures: u64,
    pub unmatched_returns: u64,
    pub rv_update_failures: u64,
    pub cgroup_scope_failures: u64,
    /// Scoped probe hits whose exact x86 execution-mode selector was neither
    /// conventional LP64 nor ia32. No ABI-dependent read was attempted.
    pub abi_refusals: u64,
    /// Same-object nested entries suppressed as internal, folded from the
    /// kernel evidence cell: counted once at their outer call, never in
    /// app totals. Informational (never a gap cause): the per-slot
    /// internal counts behind `--count-internal-calls` are the same
    /// firings broken down by slot.
    pub nest_suppressed: u64,
    /// Mixed nesting-gap unit: entries counted without nesting
    /// checks (tracker full or breaker tripped) plus userspace
    /// slot-publication failures. Same-provider nesting among the
    /// untracked entries may still be double-counted. Nonzero
    /// forces PARTIAL via the `nest_untracked` observation cause.
    pub nest_untracked: u64,
    pub semantic_capture_failures: u64,
    pub unregistered_mechanisms: u64,
    /// Approved mechanism ids the `MECH_SHAPE` publication could not fit
    /// (ruling JK-22a): the official-first subset published instead of
    /// refusing the session, and these stayed unpublished, counting
    /// through the unregistered path. Zero unless the approval union
    /// exceeded the map.
    pub unpublished_mechanisms: u64,
    pub template_tail_failures: u64,
    pub process_tracking_fallbacks: u64,
    pub process_tracking_failures: u64,
    pub process_tracking_evictions: u64,
    pub state_reconciliations: u64,
    pub session_cancel_ambiguities: u64,
    pub session_cancel_unknown_flags: u64,
    pub operation_state_imports: u64,
    pub auth_state_ambiguities: u64,
    pub async_target_failures: u64,
    pub async_orphans: u64,
    pub async_duplicates: u64,
    pub async_evictions: u64,
    pub fork_state_ambiguities: u64,
    /// The enforced per-capture semantic-state key budget: at most this
    /// many keys are ever admitted, and every refused admission counts
    /// in `semantic_state_drops` below. Always present, so a report
    /// states its own budget; never feeds shares, verdicts, or
    /// completeness.
    pub semantic_key_budget: usize,
    pub semantic_state_drops: u64,
    /// Mechanism observations shed because the per-id table already held
    /// 256 distinct ids (`semantics::SemanticEvidence::mechanism_id_overflow`):
    /// one count per shed observation. The shed ids keep no row anywhere.
    /// Shed observations bypass the shared budget; row calls plus this
    /// count account for every mechanism-bearing observation except those
    /// refused by the shared budget (counted in `semantic_state_drops`).
    /// Forces `PARTIAL`, like every other shed observation.
    pub mechanism_id_overflow: u64,
    /// Mechanism observations through standard-layout-only slots whose
    /// value is outside the registered CKM_* registry: counted only,
    /// the number is never published (ruling 2026-11-11 clause 2).
    pub unregistered_standard_layout_mechanisms: u64,
    /// Planned slots whose semantic authority is standard-layout scan
    /// evidence only. Renderer metadata for the coverage note.
    #[serde(skip)]
    pub standard_layout_slots: u64,
    /// Layout-evidence labels behind those slots, for the note.
    #[serde(skip)]
    pub standard_layout_evidence: Vec<String>,
    /// Provider files refused at first and hooked afterwards: a skip still
    /// stands for them beside counted calls.
    #[serde(skip)]
    pub watched_late: Vec<String>,
    /// Up to when the counts go, `CLOCK_MONOTONIC`: every call that entered
    /// before this is counted unless a gap says otherwise. Absent when that
    /// instant is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counted_until_ns: Option<u64>,
    /// When the report was sealed, `CLOCK_MONOTONIC`: the end the text view
    /// holds `counted_until_ns` against.
    #[serde(skip)]
    pub sealed_ns: Option<u64>,
    pub semantic_history_drops: u64,
    pub pending_at_end: u64,
    /// Ring-buffer records rejected by the size check (`events::OwnedDrain`/`EventDrain`).
    /// A nonzero count means the writer/reader layout drifted mid-capture.
    pub malformed_records: u64,
    /// Operational calls (`C_Sign`, `C_Encrypt`, ...) observed with no
    /// active `*Init` on their session — expected when capture attaches
    /// mid-operation; informational, does not affect `completeness`.
    pub orphan_ops: u64,
    /// `C_CloseSession` calls observed with no matching open — likewise
    /// informational, does not affect `completeness`.
    pub unmatched_closes: u64,
    /// `*Init` calls whose unsafe parameter decode did not apply for a mechanism
    /// id known to have a diagnostic shape this capture
    /// (`semantics::State::shape_decode_failures`) — an inconsistent- or
    /// total-decode-failure signal, by call count. Informational: does not
    /// affect `completeness` on its own, since an inconsistent decode may
    /// reflect provider-side parameter validation rather than a capture
    /// defect. See `shape_decode_total_failures` for the subset (whole
    /// mechanisms, never once decoded) that does gate `completeness`.
    pub shape_decode_failures: u64,
    /// Mechanism ids with a published shape whose decode never once
    /// succeeded this capture (`semantics::State::total_shape_decode_failures`)
    /// — a real decode regression (wrong offsets, too-short
    /// `ulParameterLen`, an unfaulted page, every single call), not
    /// ordinary provider-side rejection variance. Unlike
    /// `shape_decode_failures`, this **does** gate `completeness`: a
    /// mechanism in this state renders `params: null` but is not the
    /// benign "no diagnostic shape" case — see `mechanisms[].note`.
    pub shape_decode_total_failures: u64,
    /// True when any `templates[].operations[]` entry observed
    /// `attr_total > attr_count` — a template longer than the capture's
    /// per-event cap, or a read failure mid-walk. Unlike the informational
    /// counters above, this DOES gate `completeness`: truncation is lost
    /// evidence.
    pub templates_truncated: bool,
    /// A pinned provider object changed (ino, size or ctime) after attach;
    /// probes may no longer describe the mapped bytes.
    pub provider_changed: bool,
    /// Maximum of the defined per-module earliest-causal-event-to-last-
    /// required-attach gaps (design §5.5). `null` — never an invented zero —
    /// when no module has a defined gap.
    pub attach_gap_ms: Option<u64>,
    /// Exactly `none`, `sigstop`, or `partial`, derived only from the three
    /// counters below by the design §5.6 lattice.
    pub pause: &'static str,
    pub pause_attempts: u64,
    pub pause_confirmed: u64,
    pub pause_partial: u64,
    /// `--pause always` degrades that collected unpaused instead of
    /// aborting (never-stop). Each forces `PARTIAL`.
    pub pause_unavailable: u64,
    /// Engine-incomplete cap retirements: `--pause auto` chains that
    /// ended after four straight incomplete cycles. Each is already one
    /// counted `pause_partial`; this count is a subset annotation, not
    /// a lattice member.
    pub pause_engine_incomplete_retirements: u64,
    /// Why the pause did not hold, when a lifecycle failure ended the
    /// run. Absent, never null, otherwise. Annotation beside the pause
    /// lattice, never a member of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pause_refused: Option<&'static str>,
    /// The aggregate read that never landed, when the terminal published
    /// without any snapshot. Absent, never null, otherwise; aggregate
    /// zeros are unknown, not measured, whenever it is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_failure: Option<&'static str>,
    /// Present only for `run`: true only when capture ended while the owned
    /// child was still alive. Absent from every `--pid`/`--cgroup` document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_still_running: Option<bool>,
    /// Present only for `run`: tree members handed back alive at run end
    /// (measured zero when the tree retired cleanly). Annotation beside
    /// the paired `run process tree` skip, which carries the verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_tree_handed_back: Option<u64>,
    /// Per-ring cross-check accounts (kernel produced/dropped against
    /// userspace consumed plus the queued remainder). A ring is absent
    /// when it has no counters in this build or mode.
    pub ring_accounting: RingAccountingEvidence,
    /// Failed `DISCOVERY` ring reservations across loader, exec, and export
    /// records — from the BPF counter, never derived from received records.
    pub discovery_ring_loss: u64,
    /// Export entry-state no-overwrite/cleanup failures (BPF counter).
    pub discovery_state_failures: u64,
    /// Export table/interface bounded user-read failures only (BPF counter);
    /// loader-state reads are excluded and live in `loader_discovery`.
    pub discovery_read_failures: u64,
    /// One discovery-engine accumulator: source-declared record truncations,
    /// userspace decode failures, and every refused/invalid/stale loader
    /// context, each fed exactly once.
    pub discovery_truncated: u64,
    /// Matched leader exits whose retained process generation stayed live,
    /// proving task-uprobe link loss; counted once per process view.
    pub task_uprobe_link_losses: u64,
    /// Native kernel control state (owner poison, identity and root-affiliation
    /// refusals), read at every snapshot. A halt or any loss forces PARTIAL.
    pub kernel_control: crate::metrics::KernelControlEvidence,
    /// The always-present finite live-loader aggregate (design §9.2).
    pub loader_discovery: LoaderDiscovery,
    #[serde(skip)]
    pub interface_selection: InterfaceSelection,
    #[serde(skip)]
    pub attach_mechanisms: Vec<&'static str>,
    pub attach_backend: AttachBackendEvidence,
    /// Object-attribute capture availability in this build (P0-only ship
    /// vehicle): always present, queryable, never inferred from absence.
    pub object_capture: ObjectCaptureEvidence,
    /// Processes that exited during their memory re-scan and are owed a
    /// record (see `crate::discovery::exit_rescan`). Manually serialized
    /// as the `exit_rescan_*` keys, only when nonzero; each listed entry
    /// publishes its pid, start time and sampled executable, never comm
    /// or a command line.
    #[serde(skip)]
    pub exit_rescans: ExitRescanEvidence,
    /// The programs that ran without being read.
    #[serde(skip)]
    pub unseen: p11scope_unseen::Unseen,
    /// Programs that were read only after they had started: what they did
    /// before is not known.
    #[serde(skip)]
    pub read_late: u64,
    /// Run-tree provider mappers the member-stop backstop held until
    /// their probes attached. Manually serialized beside the gap
    /// counts; never part of shares or verdicts.
    #[serde(skip)]
    pub member_stop_attached: u64,
    /// Run-tree provider mappers resumed before their probes attached.
    /// Every one filed a first-use row; manually serialized beside the
    /// gap counts; never part of shares or verdicts.
    #[serde(skip)]
    pub member_stop_unattached: u64,
    #[serde(skip)]
    pub multi_rebuild_gaps: u64,
    /// Provider files the fanotify drain staged (informational: the
    /// learned first-run row carries the verdict, never this count).
    #[serde(skip)]
    pub learned_staged_files: u64,
    /// Learning loss: queue overflows, lost drain tails, drain deaths.
    #[serde(skip)]
    pub learned_event_loss: u64,
    /// Learned candidates refused by the per-capture file cap.
    #[serde(skip)]
    pub learned_cap_skipped: u64,
    /// Settled proofs that stayed unproven, one per parked doubt.
    /// Informational: the fixed-name gap row carries the verdict.
    #[serde(skip)]
    pub learned_proof_gaps: u64,
    /// 6.14 Option B extensive-mode split of the novel unmatched-exit
    /// subpopulation, `None` unless armed. Manually serialized beside
    /// the gap counts; never part of shares or verdicts.
    #[serde(skip)]
    pub gap_exe_hints: Option<GapExeHints>,
    /// 7.10b extensive-mode split of the validated-target-exec
    /// subpopulation under exact-`--pid` scope, `None` unless the PID
    /// consumer armed. Manually serialized beside the gap counts;
    /// never part of shares or verdicts.
    #[serde(skip)]
    pub target_exec_hints: Option<GapExeHints>,
    /// Whether a live window (design §5.7: a first required attach key learned
    /// from a live loader or export event) went unprotected by a confirmed
    /// pause owner: 0 or 1, inferred as `loader_discovery.hits > 0` and
    /// `pause != "sigstop"`. Published so a `PARTIAL` behind it is visible;
    /// §5.7 kept it unpublished only because the inference is inexact, never
    /// for privacy — both inputs are already public.
    pub unprotected_live_windows: usize,
    /// Allocated aggregate cells with no accepted sole owner — the count of
    /// `functions[].module_unresolved` rows.
    pub module_unresolved_slots: usize,
    /// Those of them that counted anything, `None` when all did. An
    /// attribution gate: a row that counted nothing withholds no name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_unresolved_counted_slots: Option<usize>,
    /// Everything discovery learned, flattened into this object.
    #[serde(flatten)]
    pub discovery: DiscoveryEvidence,
    /// Consumer-scheduling evidence: which bound broke, and phase timings.
    pub scheduling: SchedulingEvidence,
    /// The terminal stop gate's outcome and post-Q flags (owner ruling B).
    pub stop_quiescence: StopQuiescence,
    /// Terminal drain settlement latch (SYSPLAN residual F-02). Set only by
    /// [`Evidence::apply_stop_quiescence`] from a proven stop-gate Q with
    /// both drains run to the Q positions and no post-Q record, on x86_64
    /// (owner ruling B). The terminal seal forces PARTIAL while false, so a
    /// COMPLETE requires this latch — never call-site discipline.
    pub drain_proven: bool,
    /// Which terminal story `completeness` tells: [`VERDICT_CLEAN_PROVEN`],
    /// [`VERDICT_CLEAN_BUT_UNPROVEN`], [`VERDICT_ATTRIBUTION_ONLY`], or
    /// [`VERDICT_CONCRETE_GAP`] — derived from `gap_classes` alone.
    pub verdict_detail: VerdictWord,
    /// The closed classes behind `completeness` and `verdict_detail`, with
    /// the evidence fields that put each class where it is.
    pub gap_classes: GapClasses,
    /// Whether stdout carried the capture's data (trace without `-o`). Only
    /// then are slow-sink drops an observation loss; a profile, metrics, or
    /// `-o` capture's stdout carries display frames only.
    #[serde(skip)]
    pub stdout_data_sink: bool,
    /// Whether a trace stopped at its event cap (`--max-events` or the
    /// default cap) and printed no line for the events drained after it.
    /// An observation cause on its own (DR-RETRO-C6-1): the line stream is
    /// short even behind a proven drain, so truncation always forces
    /// `PARTIAL`. Only the trace lane sets it; the trace terminal record
    /// publishes it as `trace_truncated`, so it is not a profile field.
    #[serde(skip)]
    pub trace_truncated: bool,
    /// The uretprobe/hazard override behind this capture, if any (SYSPLAN
    /// residual F-01). `None` exactly when the preflight proceeded clean.
    pub uretprobe_override: Option<UretprobeOverride>,
    /// The PID handed back alive at duration expiry, if any (SYSPLAN
    /// residual F-15). `Some` exactly when the `run` lane left its owned
    /// child running — the operator's own child, nameable, exit still 0.
    pub handoff_child_pid: Option<u32>,
    /// Which PID namespace numbers which PIDs (DR-K8S-1/2): the observer's
    /// own (`initial`, `nested`, `unknown`), kernel-reported PIDs (always
    /// `initial`), and `/proc`-read PIDs (`observer` when the mounted `/proc`
    /// is the observer's own, `foreign` otherwise). Anything but an
    /// `initial` observer is the observation gap `pid_namespace`, and a
    /// `foreign` `/proc` is `proc_namespace_mismatch`: live discovery keys
    /// on kernel PIDs this observer cannot resolve through `/proc`.
    pub pid_namespace: crate::pidns::PidNamespaceEvidence,
    /// A nested observer whose `/proc` showed nothing beyond its own
    /// container when this evidence was built (`docker run` without
    /// `--pid=host`): the `pid_namespace` gap text then names the
    /// container-only view and its remedy. Render-only, never
    /// serialized: the published `pid_namespace` evidence and the
    /// `pid_namespace` cause already carry the machine-readable fact.
    #[serde(skip)]
    pub container_only_view: bool,
    /// Active values of every capture-visible `P11SCOPE_*` switch
    /// ([`P11SCOPE_ENV_VARS`]), so the document says which behavior
    /// switches were live (SYSPLAN residual F-26).
    pub p11scope_env: Vec<EnvEvidence>,
    pub completeness: VerdictWord,
    #[serde(skip)]
    pub facts: VerdictFacts,
}
#[cfg(test)]
#[test]
fn physical_gap_category_requires_exact_internal_subject_and_description() {
    for description in [
        "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete",
        "static probes detached and final exact pairs reattached; the physical coverage interval remains in history",
    ] {
        for (subject, reason) in [
            ("discovery subject".to_string(), description.to_string()),
            (
                "physical static probe gap PRIVATE_SUBJECT_SENTINEL".to_string(),
                description.to_string(),
            ),
            (
                "physical static probe gap".to_string(),
                format!("{description} PRIVATE_REASON_SENTINEL"),
            ),
            (
                "physical static probe gap".to_string(),
                description.to_uppercase(),
            ),
            (
                "physical static probe gap".to_string(),
                format!(" {description}"),
            ),
            (
                "physical static probe gap".to_string(),
                STATIC_GAP_RECOVERED.to_string(),
            ),
        ] {
            let projected = capture_skipped_out(&Skipped { subject, reason });
            assert_eq!(projected.name, "discovery subject");
            assert_eq!(projected.reason, "discovery unavailable");
            assert!(
                !serde_json::to_string(&projected)
                    .unwrap()
                    .contains("PRIVATE_")
            );
        }
    }
}

#[test]
fn an_unknown_table_projects_a_fixed_reason_without_the_file() {
    use crate::discovery::scan::{
        refused_tables_reason, unfinished_tables_reason, unread_tables_reason,
    };
    for reason in [
        unfinished_tables_reason(),
        unread_tables_reason(),
        refused_tables_reason(),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: "/home/PRIVATE_user/PRIVATE_provider.so".into(),
            reason,
        });
        assert_eq!(projected.name, "discovery subject");
        assert_eq!(projected.reason, TABLE_UNAVAILABLE);
    }
}

#[test]
fn pause_arm_and_member_stop_gaps_project_named_without_target_data() {
    for (subject, reason) in [
        (PAUSE_SKIP_SUBJECT, PAUSE_ARM_FAILED_REASON),
        (MEMBER_STOP_SKIP_SUBJECT, MEMBER_STOP_UNAVAILABLE_REASON),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: (*reason).into(),
        });
        assert_eq!(projected.name, subject);
        assert_eq!(projected.reason, *reason);
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("discovery unavailable"), "{json}");
    }
    for (subject, reason) in [
        (
            PAUSE_SKIP_SUBJECT,
            "the pause arm failed: bpf map update failed (os error 1)",
        ),
        (
            MEMBER_STOP_SKIP_SUBJECT,
            "loading the member-stop object failed (os error 1)",
        ),
        (PAUSE_SKIP_SUBJECT, MEMBER_STOP_UNAVAILABLE_REASON),
        (MEMBER_STOP_SKIP_SUBJECT, PAUSE_ARM_FAILED_REASON),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("os error 1"), "{json}");
    }
}
#[test]
fn pause_release_unproven_gap_projects_named_and_redacts_cross_subject() {
    let projected = capture_skipped_out(&Skipped {
        subject: PAUSE_SKIP_SUBJECT.into(),
        reason: (*PAUSE_RELEASE_UNPROVEN_REASON).into(),
    });
    assert_eq!(projected.name, PAUSE_SKIP_SUBJECT);
    assert_eq!(projected.reason, *PAUSE_RELEASE_UNPROVEN_REASON);
    let json = serde_json::to_string(&projected).unwrap();
    assert!(!json.contains("discovery unavailable"), "{json}");
    // The release row names no target data, and under any other
    // subject it fails closed to the generic pair.
    for (subject, reason) in [
        (
            PAUSE_SKIP_SUBJECT,
            "the release failed: pidfd signal 18 for pid 41 failed (os error 3)",
        ),
        (MEMBER_STOP_SKIP_SUBJECT, PAUSE_RELEASE_UNPROVEN_REASON),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("os error 3"), "{json}");
    }
}
#[test]
fn pause_release_unproven_gap_histogram_names_the_row_with_its_count() {
    let mut ev = tests::evidence();
    ev.skipped = vec![SkippedOut {
        name: PAUSE_SKIP_SUBJECT.into(),
        reason: (*PAUSE_RELEASE_UNPROVEN_REASON).into(),
    }];
    ev.verdict();
    let fragments = cause_fragments(&ev, &["skipped"], false);
    assert!(
        fragments
            .iter()
            .any(|fragment| fragment == &format!("{PAUSE_RELEASE_UNPROVEN_REASON}: 1")),
        "{fragments:?}"
    );
}
/// A stop while the programs were loaded is named as such, not as the
/// generic discovery loss. The texts are the ones the start-up step files.
#[cfg(test)]
#[test]
fn a_stop_before_attach_is_a_reason_of_its_own() {
    let projected = capture_skipped_out(&Skipped {
        subject: "capture start".into(),
        reason: STOPPED_BEFORE_ATTACH_REASON.into(),
    });
    assert_eq!(projected.name, "capture start");
    assert_eq!(projected.reason, STOPPED_BEFORE_ATTACH_REASON);
    for allowed in &schema_skip_reason_enums() {
        assert!(allowed.contains(&projected.reason), "{allowed:?}");
    }
}
/// Counting-coverage retirements project under their own subject with
/// their finite reason intact; anything else under the subject fails
/// closed to the generic discovery skip instead of breaking the closed
/// vocabulary.
#[cfg(test)]
#[test]
fn coverage_retired_gaps_project_under_their_own_subject_with_finite_reason() {
    let projected = capture_skipped_out(&Skipped {
        subject: COVERAGE_RETIRED_SUBJECT.into(),
        reason: COVERAGE_RETIRED_REASON.into(),
    });
    assert_eq!(projected.name, COVERAGE_RETIRED_SUBJECT);
    assert_eq!(projected.reason, COVERAGE_RETIRED_REASON);
    let json = serde_json::to_string(&projected).unwrap();
    assert!(!json.contains(DISCOVERY_UNAVAILABLE), "{json}");
    for reason in [
        "counting probes were retired: /opt/secret/provider.so (os error 13)",
        "anything else under this subject",
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: COVERAGE_RETIRED_SUBJECT.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("secret"), "{json}");
    }
}
#[cfg(test)]
#[test]
fn never_stop_gaps_project_to_finite_reasons_without_paths() {
    for (subject, reason, expected) in [
        (
            "/opt/secret/provider.so",
            "manifest object unavailable: cannot open the file now (os error 13)",
            MANIFEST_OBJECT_UNAVAILABLE,
        ),
        (
            "/opt/secret/prearm.so",
            "prearm object unavailable: the pre-arm file locator no longer resolves",
            PREARM_OBJECT_UNAVAILABLE,
        ),
        (
            "live discovery transport",
            "discovery transport unavailable: dequeue failed after 2 records",
            DISCOVERY_TRANSPORT_UNAVAILABLE,
        ),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject");
        assert_eq!(projected.reason, expected);
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("/opt/secret"), "{json}");
        assert!(!json.contains("os error"), "{json}");
    }
}
/// Every `reason` enum the published v3 schema allows for a capture's
/// `evidence.skipped` entries.
#[cfg(test)]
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
/// The exit-rescan record projects to a reason every schema skip-reason
/// enum names (contract pin for the new finite reason).
#[cfg(test)]
#[test]
fn exit_rescan_reason_is_a_schema_reason() {
    let enums = schema_skip_reason_enums();
    assert!(!enums.is_empty(), "the schema names its skip reasons");
    let projected = capture_skipped_out(&Skipped {
        subject: crate::discovery::scan::mem_open_subject(4242),
        reason: format!(
            "{}; 3 captured calls",
            crate::discovery::exit_rescan::EXIT_RESCAN_REASON
        ),
    });
    assert_eq!(projected.name, DISCOVERY_SUBJECT);
    assert_eq!(projected.reason, EXIT_RESCAN_PUBLIC_REASON);
    for allowed in &enums {
        assert!(allowed.contains(&projected.reason), "{allowed:?}");
    }
}
/// A held process never proven exited by capture end projects to its
/// own named schema reason (it still keeps the memory latch); a near
/// miss of the engine reason stays generic.
#[cfg(test)]
#[test]
fn exit_rescan_unproven_reason_is_a_named_schema_reason() {
    let enums = schema_skip_reason_enums();
    let projected = capture_skipped_out(&Skipped {
        subject: crate::discovery::scan::mem_open_subject(4243),
        reason: crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON.into(),
    });
    assert_eq!(projected.name, DISCOVERY_SUBJECT);
    assert_eq!(projected.reason, EXIT_RESCAN_UNPROVEN_PUBLIC_REASON);
    for allowed in &enums {
        assert!(allowed.contains(&projected.reason), "{allowed:?}");
    }
    let near = capture_skipped_out(&Skipped {
        subject: crate::discovery::scan::mem_open_subject(4243),
        reason: format!(
            "{}; extra",
            crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON
        ),
    });
    assert_ne!(near.reason, EXIT_RESCAN_UNPROVEN_PUBLIC_REASON);
    let other_subject = capture_skipped_out(&Skipped {
        subject: "/proc/self/mem".into(),
        reason: crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON.into(),
    });
    assert_ne!(other_subject.reason, EXIT_RESCAN_UNPROVEN_PUBLIC_REASON);
}
/// Dropped inventory passes project to a reason the published schema
/// and the release evidence checker accept (`discovery unavailable`),
/// decided by the subject before any reason-text match, so an error
/// chain that happens to quote another category is not mislabelled.
#[cfg(test)]
#[test]
fn dropped_pass_gaps_project_to_a_schema_reason() {
    let enums = schema_skip_reason_enums();
    assert!(!enums.is_empty(), "the schema names its skip reasons");
    for reason in [
        "pass 2 dropped: test-forced apply failure",
        "pass 7 dropped: provider object 3 has no exact opened identity",
        "pass 4 dropped: physical identity is ambiguous for object 9",
        "pass 5 dropped: no function table was found in its file-backed data",
    ]
    .into_iter()
    .map(|reason| ("live inventory pass", reason))
    .chain([(
        "live process admission",
        "a process whose data broke the inventory pass is held back from admission and retried later",
    )]) {
        let (subject, reason) = reason;
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
        for allowed in &enums {
            assert!(
                allowed.contains(&projected.reason),
                "{:?} is not a schema skip reason",
                projected.reason
            );
        }
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("test-forced"), "{json}");
        assert!(!json.contains("object"), "{json}");
    }
}
/// The metrics short-lived scope row projects to a reason the
/// published schema accepts: producer, machine schema and release
/// checker must agree on the finite row, so a reason the schema omits
/// fails here instead of shipping a document no consumer can validate.
#[cfg(test)]
#[test]
fn metrics_scope_row_projects_to_a_schema_reason() {
    let projected = capture_skipped_out(&Skipped {
        subject: METRICS_SHORT_LIVED_SUBJECT.into(),
        reason: METRICS_SHORT_LIVED_REASON.into(),
    });
    assert_eq!(projected.name, METRICS_SHORT_LIVED_SUBJECT);
    assert_eq!(projected.reason, METRICS_SHORT_LIVED_REASON);
    let enums = schema_skip_reason_enums();
    assert!(!enums.is_empty(), "the schema names its skip reasons");
    for allowed in &enums {
        assert!(
            allowed.contains(&projected.reason),
            "{:?} is not a schema skip reason",
            projected.reason
        );
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
#[path = "render_lossless_tests.rs"]
mod render_lossless_tests;
