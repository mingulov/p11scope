//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rendering. Both renderers state the capture's completeness; a report
//! that lost information never reads as complete.

use crate::attach::CapturePolicy;
use crate::discovery::elf_needed::{
    GapExeHints, STATIC_HINT_LABEL, STATIC_HINT_SCOPE_D_TRANSITIVE,
};
use crate::discovery::scan::{ExcludedRecord, Skipped};
use crate::kinds;
use crate::mechanism_names::{mechanism_label, mechanism_name};
use crate::metrics::{SlotReport, percentile_ns};
use crate::plan::{ModuleId, TableSummary};
use crate::semantic_capture::InstanceReloadNotExcluded;
use crate::semantics::MechStat;
use p11scope_ebpf_common::{ARG_NONE, CounterMode, IMAGE_IDENTITY_TICKET_LIMIT};
use p11scope_manifest::manifest::{SelectionAuthority, SelectionRequest};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Duration;
mod causes;
mod discovery;
mod json;
mod live;
mod verdict;
pub(crate) use self::causes::*;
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
    #[serde(skip)]
    pub pid_descendant_gaps: u64,
    /// Fresh mid-run admissions inside `pid_descendant_gaps`: members the
    /// capture admitted (and scanned) whose pre-admission life is still
    /// unobserved. Never above `pid_descendant_gaps`; the remainder
    /// (exits, prune and finish sweeps, sentinels, removal-boundary
    /// gaps, and the lifecycle floor) was never observed. Manually
    /// serialized beside the gap counts; never part of shares or
    /// verdicts.
    #[serde(skip)]
    pub pid_descendant_gaps_admitted: u64,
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
    /// B17 W2 per-identity reload disclosure, `None` without a
    /// producer. Manually serialized beside the gap counts into the
    /// profile lane only; never part of shares or verdicts.
    #[serde(skip)]
    pub instance_reload_not_excluded: Option<InstanceReloadNotExcluded>,
    /// Whether a live window (design §5.7: a first required attach key learned
    /// from a live loader or export event) went unprotected by a confirmed
    /// pause owner: 0 or 1, inferred as `loader_discovery.hits > 0` and
    /// `pause != "sigstop"`. Published so a `PARTIAL` behind it is visible;
    /// §5.7 kept it unpublished only because the inference is inexact, never
    /// for privacy — both inputs are already public.
    pub unprotected_live_windows: usize,
    /// Allocated aggregate cells with no accepted sole owner — the count of
    /// `functions[].module_unresolved` rows. An attribution gate.
    pub module_unresolved_slots: usize,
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
    pub verdict_detail: &'static str,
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
    pub completeness: &'static str,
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
                "static probes detached and exact pairs reattached".to_string(),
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
/// Run-tree gaps project under their own subject with their finite
/// reason intact; anything else under the subject fails closed to the
/// generic discovery skip instead of breaking the closed vocabulary.
#[cfg(test)]
#[test]
fn run_tree_gaps_project_under_their_own_subject_with_finite_reasons() {
    for reason in [
        RUN_TREE_SURVIVORS,
        RUN_TREE_DEGRADED,
        RUN_TREE_MEMBERSHIP_UNKNOWN,
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: "run process tree".into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "run process tree");
        assert_eq!(projected.reason, reason);
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("discovery unavailable"), "{json}");
    }
    for reason in [
        "1 process-tree member was still present",
        "the run cgroup could not be created (permission denied)",
        "anything else under this subject",
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: "run process tree".into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
        let json = serde_json::to_string(&projected).unwrap();
        assert!(!json.contains("permission denied"), "{json}");
    }
}

/// Tick-quantum and admission-window deferrals project to their
/// finite public reasons; near misses (wrong subject, reworded or
/// count-bearing-but-unshaped text) fail closed to the generic
/// discovery skip instead of breaking the closed vocabulary.
#[test]
fn tick_deferrals_project_to_their_finite_reasons() {
    for (reason, public) in [
        (
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
            "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
        ),
        (
            "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick",
            "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick",
        ),
        (
            "new processes pending beyond the tick admission limit; deferred to the next tick",
            "tick admission window exhausted; pending new processes were deferred to the next tick",
        ),
        (
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)",
            "tick admission window exhausted; pending new processes were deferred to the next tick",
        ),
        (
            "1 new process pending; tick admitted 0 for deep scanning (tick limit 64)",
            "tick admission window exhausted; pending new processes were deferred to the next tick",
        ),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: "live discovery tick".into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{reason}");
        assert_eq!(projected.reason, public, "{reason}");
    }
    for (subject, reason) in [
        (
            "live discovery work budget",
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick",
        ),
        (
            "live discovery tick",
            "tick deep-scan quantum exhausted; refreshed views deferred",
        ),
        (
            "live discovery tick",
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick ",
        ),
        (
            "live discovery tick",
            "new processes pending beyond the tick admission limit",
        ),
        (
            "live discovery tick",
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit many)",
        ),
        ("live discovery tick", "anything else under this subject"),
    ] {
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, "discovery subject", "{subject} :: {reason}");
        assert_eq!(
            projected.reason, DISCOVERY_UNAVAILABLE,
            "{subject} :: {reason}"
        );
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
    assert!(!json.contains("discovery unavailable"), "{json}");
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
            "manifest object unavailable",
        ),
        (
            "/opt/secret/prearm.so",
            "prearm object unavailable: the pre-arm file locator no longer resolves",
            "prearm object unavailable",
        ),
        (
            "live discovery transport",
            "discovery transport unavailable: dequeue failed after 2 records",
            "discovery transport unavailable",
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
impl Evidence {
    /// COMPLETE only when nothing was lost: every planned probe attached,
    /// nothing was skipped, no aliasing ambiguity, no call left in flight,
    /// every surface was fully walked with a successful acquisition, no
    /// vendor interfaces were left undecoded, (profile mode) the ring
    /// buffer neither dropped nor emitted a malformed record, no template
    /// was truncated, no mechanism's parameter decode failed on every
    /// single observed call, and no pinned provider object changed.
    ///
    /// Discovery gates it too, and three of those conditions are the ones a
    /// gap-counting verdict gets wrong on its own: a capture that discovered no
    /// module, one that discovered a module but planned no slot in it (every
    /// ptrace-refused capture: `ScanOutcome::Unavailable` still names the
    /// objects, with no tables), and one whose scan could not read a target at
    /// all. Each has nothing to fail — no attach was attempted, no entry was
    /// skipped — and would otherwise report COMPLETE having observed nothing.
    /// `scan_unavailable` is only transitively covered by `slots` for `--pid`;
    /// a cgroup with one readable and one unreadable process needs its own.
    pub fn verdict(&mut self) {
        self.verdict_with_selection(true);
    }
    pub(crate) fn verdict_with_selection(&mut self, include_selection: bool) {
        let classes = self.gap_classes(include_selection);
        let clean = classes.observation.causes.is_empty()
            && classes.attribution.causes.is_empty()
            && classes.semantics.causes.is_empty();
        self.completeness = if clean { "COMPLETE" } else { "PARTIAL" };
        self.verdict_detail =
            if !classes.observation.causes.is_empty() || !classes.semantics.causes.is_empty() {
                VERDICT_CONCRETE_GAP
            } else if !classes.attribution.causes.is_empty() {
                VERDICT_ATTRIBUTION_ONLY
            } else if self.drain_proven {
                VERDICT_CLEAN_PROVEN
            } else {
                VERDICT_CLEAN_BUT_UNPROVEN
            };
        self.gap_classes = classes;
    }
    /// Every verdict gate, each in exactly one class (review answer (a)).
    /// `completeness` is `COMPLETE` only when all three cause lists are
    /// empty, so the gate stays exactly as strict as the single conjunction
    /// it replaces — except that a NULL-pointer skip is no longer a gate (a
    /// NULL entry cannot be called, so nothing is missed through it) and
    /// slow-sink drops gate only when stdout carried the data.
    ///
    /// Classes are sticky exactly like their counters: the pipeline never
    /// resets one, so a later clean tick cannot subtract a loss.
    /// Loader completeness with the proven module-only carve: when
    /// every module is a proven pure-prearm module (its own record
    /// carries the assembled empty `unobserved_windows` proof, no
    /// other source), the scan-dependent parts — loader hits and
    /// initial-set timing/capture — gate nothing: listed files
    /// attached before any hit could call them, and unlisted loads
    /// are outside the mode by operator choice. Proof is the
    /// positive on-record fact the gap filing consumes, never the
    /// absence of a gap row matched by path and reason text.
    /// Non-scan loader evidence failures (`dlopen_return`, unavailable
    /// strategies, `state_read_failures`) always gate.
    fn loader_discovery_complete(&self) -> bool {
        if self.loader_discovery.complete() {
            return true;
        }
        let loader = &self.loader_discovery;
        if loader.strategies.dlopen_return != 0
            || loader.strategies.unavailable != 0
            || loader.state_read_failures != 0
        {
            return false;
        }
        if self.discovery.discovery_mode.as_deref() != Some("module-only") {
            return false;
        }
        let mut proven_pure_prearm = false;
        for module in &self.discovery.modules {
            if module.sources != ["prearm"] {
                return false;
            }
            if !module
                .unobserved_windows
                .as_ref()
                .is_some_and(Vec::is_empty)
            {
                return false;
            }
            proven_pure_prearm = true;
        }
        proven_pure_prearm
    }
    pub(crate) fn gap_classes(&self, include_selection: bool) -> GapClasses {
        fn cause(causes: &mut Vec<&'static str>, name: &'static str, hit: bool) {
            if hit {
                causes.push(name);
            }
        }
        let mut observation = Vec::new();
        let o = &mut observation;
        cause(o, "discovery", self.discovery.modules.is_empty());
        cause(o, "slots", self.slots == 0);
        cause(
            o,
            "scan_unavailable",
            self.discovery.scan_unavailable.is_some(),
        );
        cause(
            o,
            "modules_skipped",
            !self.discovery.modules_skipped.is_empty(),
        );
        cause(o, "attach_failures", !self.attach_failures.is_empty());
        cause(
            o,
            "skipped",
            self.skipped
                .iter()
                .any(|skip| skip.reason != NULL_POINTER_REASON),
        );
        // F-9: an entry without its return cannot yet be told apart from a
        // lost return, so open calls stay an observation gap for now.
        cause(o, "in_flight_at_end", self.in_flight_at_end > 0);
        cause(
            o,
            "surfaces",
            self.surfaces
                .iter()
                .any(|s| s.walk != "full" || s.acquisition != "ok"),
        );
        cause(o, "vendor_interfaces", self.vendor_interfaces > 0);
        cause(
            o,
            "interface_list",
            self.interface_list.starts_with("error:"),
        );
        cause(o, "event_loss", self.event_loss > 0);
        cause(o, "coverage_retired_slots", self.coverage_retired_slots > 0);
        cause(o, "start_insert_failures", self.start_insert_failures > 0);
        cause(o, "unmatched_returns", self.unmatched_returns > 0);
        cause(o, "rv_update_failures", self.rv_update_failures > 0);
        cause(o, "cgroup_scope_failures", self.cgroup_scope_failures > 0);
        cause(o, "abi_refusals", self.abi_refusals > 0);
        cause(o, "malformed_records", self.malformed_records > 0);
        cause(o, "provider_changed", self.provider_changed);
        // D1: a poisoned owner or refused identity/root accounting halts or
        // thins capture in the kernel; it is loss, never attribution.
        cause(o, "kernel_control", !self.kernel_control.complete());
        // DR-K8S-1/2: outside the initial PID namespace the kernel's PIDs
        // cannot be resolved through this observer's /proc, so every live
        // discovery keyed on them is unproven.
        cause(
            o,
            "pid_namespace",
            !self.pid_namespace.observer_is_initial(),
        );
        // M1: an initial observer reading another namespace's /proc
        // (`nsenter -m` without `-p`) resolves kernel PIDs no better.
        cause(
            o,
            "proc_namespace_mismatch",
            !self.pid_namespace.proc_is_own(),
        );
        // Live discovery (design §5.7, §9.1, §9.2).
        cause(
            o,
            "unprotected_live_windows",
            self.unprotected_live_windows > 0,
        );
        cause(o, "discovery_ring_loss", self.discovery_ring_loss > 0);
        cause(
            o,
            "discovery_ring_unexplained",
            ring_unexplained(&self.ring_accounting.discovery) > 0,
        );
        cause(
            o,
            "events_ring_unexplained",
            ring_unexplained(&self.ring_accounting.events) > 0,
        );
        cause(
            o,
            "discovery_state_failures",
            self.discovery_state_failures > 0,
        );
        cause(
            o,
            "discovery_read_failures",
            self.discovery_read_failures > 0,
        );
        cause(o, "discovery_truncated", self.discovery_truncated > 0);
        cause(
            o,
            "task_uprobe_link_losses",
            self.task_uprobe_link_losses > 0,
        );
        cause(o, "pause_partial", self.pause_partial > 0);
        cause(o, "pause_unavailable", self.pause_unavailable > 0);
        cause(o, "loader_discovery", !self.loader_discovery_complete());
        cause(
            o,
            "scheduling.terminal_drain_truncated",
            self.scheduling.terminal_drain_truncated,
        );
        cause(
            o,
            "scheduling.sink_dropped_bytes",
            self.stdout_data_sink && self.scheduling.sink_dropped_bytes > 0,
        );
        cause(o, "trace_truncated", self.trace_truncated);
        // v0.7.2 metrics disclosure: short-lived descendant gaps gate
        // every lane, metrics included — a run that lost short-lived
        // processes must not read as COMPLETE there either. Only
        // selection state (and rebuild gaps beside it) stays
        // selection-gated below.
        cause(o, "pid_descendant_gaps", self.pid_descendant_gaps > 0);
        if include_selection {
            cause(
                o,
                "interface_selection",
                !self
                    .interface_selection
                    .observation_complete_for(&self.discovery),
            );
            cause(o, "multi_rebuild_gaps", self.multi_rebuild_gaps > 0);
        }
        let mut attribution = Vec::new();
        let a = &mut attribution;
        cause(
            a,
            "semantic_unverified_slots",
            self.semantic_unverified_slots > 0,
        );
        cause(a, "aliased", !self.aliased.is_empty());
        cause(a, "module_ambiguous", self.discovery.module_ambiguous > 0);
        cause(
            a,
            "module_unresolved_slots",
            self.module_unresolved_slots > 0,
        );
        cause(
            a,
            "unregistered_mechanisms",
            self.unregistered_mechanisms > 0,
        );
        cause(a, "unpublished_mechanisms", self.unpublished_mechanisms > 0);
        cause(a, "discovery_conflicts", self.discovery.conflicts > 0);
        cause(
            a,
            "discovery_uncorroborated",
            self.discovery.uncorroborated > 0,
        );
        if include_selection {
            cause(
                a,
                "interface_selection.selection_count_only",
                self.interface_selection.has_count_only_authority(),
            );
        }
        let mut semantics = Vec::new();
        let s = &mut semantics;
        cause(
            s,
            "semantic_capture_failures",
            self.semantic_capture_failures > 0,
        );
        cause(s, "template_tail_failures", self.template_tail_failures > 0);
        cause(
            s,
            "process_tracking_failures",
            self.process_tracking_failures > 0,
        );
        cause(
            s,
            "process_tracking_evictions",
            self.process_tracking_evictions > 0,
        );
        cause(s, "state_reconciliations", self.state_reconciliations > 0);
        cause(
            s,
            "session_cancel_ambiguities",
            self.session_cancel_ambiguities > 0,
        );
        cause(
            s,
            "session_cancel_unknown_flags",
            self.session_cancel_unknown_flags > 0,
        );
        cause(
            s,
            "operation_state_imports",
            self.operation_state_imports > 0,
        );
        cause(s, "auth_state_ambiguities", self.auth_state_ambiguities > 0);
        cause(s, "async_target_failures", self.async_target_failures > 0);
        cause(s, "async_orphans", self.async_orphans > 0);
        cause(s, "async_duplicates", self.async_duplicates > 0);
        cause(s, "async_evictions", self.async_evictions > 0);
        cause(s, "fork_state_ambiguities", self.fork_state_ambiguities > 0);
        cause(s, "semantic_state_drops", self.semantic_state_drops > 0);
        cause(s, "mechanism_id_overflow", self.mechanism_id_overflow > 0);
        cause(s, "semantic_history_drops", self.semantic_history_drops > 0);
        cause(s, "pending_at_end", self.pending_at_end > 0);
        cause(s, "templates_truncated", self.templates_truncated);
        cause(
            s,
            "shape_decode_total_failures",
            self.shape_decode_total_failures > 0,
        );
        let semantics_status = if !semantics.is_empty() {
            "degraded"
        } else if self.slots == 0 || self.semantic_unverified_slots >= self.slots {
            "not_applicable"
        } else {
            "complete"
        };
        GapClasses {
            observation: GapClass {
                status: if observation.is_empty() {
                    "exact"
                } else {
                    "lossy"
                },
                causes: observation,
            },
            attribution: GapClass {
                status: if attribution.is_empty() {
                    "attested"
                } else {
                    "withheld"
                },
                causes: attribution,
            },
            semantics: GapClass {
                status: semantics_status,
                causes: semantics,
            },
            open_calls: self.in_flight_at_end,
            settlement: if self.drain_proven {
                "proven"
            } else {
                "unproven"
            },
            stdout_data_sink: self.stdout_data_sink,
        }
    }
    /// Terminal settlement after the last accounting has landed (F-4):
    /// recompute from every final counter, then seal. Callers run it after
    /// the final scheduling snapshot, never before.
    pub(crate) fn settle_terminal(&mut self, include_selection: bool) {
        self.verdict_with_selection(include_selection);
        self.mark_terminal_drain_unproven();
    }
    /// Records the terminal stop gate's outcome and derives the
    /// `drain_proven` latch from it — the latch's only setter. Run before
    /// the terminal seal: a post-Q flag or an unproven Q leaves the latch
    /// false, so the seal keeps PARTIAL.
    pub(crate) fn apply_stop_quiescence(&mut self, stop: StopQuiescence) {
        self.stop_quiescence = stop;
        self.drain_proven = stop.proves_drain();
    }

    /// A detached perf link stops new invocations but does not wait for BPF
    /// callbacks already executing on another CPU. Only the stop gate's
    /// proven quiescence closes that window, and that proof reaches the
    /// verdict as the `drain_proven` latch, never as this function's
    /// unconditional assignment: [`Evidence::apply_stop_quiescence`] sets
    /// the latch, and only then may a terminal COMPLETE survive the seal.
    /// Without it every terminal document stays PARTIAL, and clean-but-
    /// unproven and concrete-gap runs say which they are (SYSPLAN residual
    /// F-02). PARTIAL is split, never deleted.
    pub fn mark_terminal_drain_unproven(&mut self) {
        if self.drain_proven {
            return;
        }
        // A gap already names its story (`concrete_gap` or
        // `attribution_only`); only a clean run needs the unproven one.
        if self.completeness == "COMPLETE" {
            self.verdict_detail = VERDICT_CLEAN_BUT_UNPROVEN;
        }
        self.completeness = "PARTIAL";
    }
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p11scope_ebpf_common::{CounterMode, LATENCY_BUCKETS, shape};

    /// One evidence mutation for the table-driven gate pins below.
    type EvidenceMutation = fn(&mut Evidence);

    /// A report on a layout-unproven slot: the scan never proved the
    /// table behind it, so mechanism arguments stay unread there.
    fn unverified_report(name: &str, calls: u64) -> SlotReport {
        let mut out = report(name, calls, 0, false);
        out.semantic_authorized = false;
        out
    }
    fn report(name: &str, calls: u64, in_flight: u64, aliased: bool) -> SlotReport {
        SlotReport {
            file_offset: 0,
            target_object: None,
            ordinals: Vec::new(),
            unnamed_reasons: Vec::new(),
            names: vec![name.into()],
            aliased,
            semantic_authorized: true,
            module: None,
            module_ambiguous: false,
            module_unresolved: false,
            mode: CounterMode::Latency,
            calls,
            errors: 0,
            in_flight,
            total_ns: 0,
            max_ns: 0,
            buckets: [0; LATENCY_BUCKETS],
            rv_counts: Default::default(),
        }
    }
    #[test]
    fn counter_modes_render_their_timing_availability() {
        use p11scope_ebpf_common::bucket_of;
        let capture = CaptureMeta {
            policy: CapturePolicy::AggregateOnly,
            ..capture_fixture()
        };
        for (mode, latency) in [
            (CounterMode::Counts, serde_json::Value::Null),
            (
                CounterMode::Timestamps,
                serde_json::json!({
                    "approximate": false, "p50": null, "p95": null, "p99": null,
                    "total": 2_500, "max": 100,
                }),
            ),
            (
                CounterMode::Latency,
                serde_json::json!({
                    "approximate": true, "p50": 64, "p95": 64, "p99": 64,
                    "total": 2_500, "max": 100,
                }),
            ),
        ] {
            let mut row = report("C_Sign", 25, 2, false);
            row.mode = mode;
            row.errors = 3;
            row.total_ns = 2_500;
            row.max_ns = 100;
            row.buckets[bucket_of(100) as usize] = 25;
            row.rv_counts.insert(0, 22);
            row.rv_counts.insert(5, 3);
            let output = json(&[row], &evidence(), &capture);
            let functions = output["functions"].as_array().unwrap();
            assert_eq!(functions.len(), 1);
            assert_eq!(functions[0]["latency_ns"], latency, "{mode:?}");
            assert_eq!(functions[0]["calls"], 25);
            assert_eq!(functions[0]["errors"], 3);
            assert_eq!(functions[0]["in_flight"], 2);
            assert_eq!(
                functions[0]["rv_counts"],
                serde_json::json!({"0x0000000000000000": 22, "0x0000000000000005": 3})
            );
        }
    }
    #[test]
    fn counter_timing_ignores_unavailable_fields_and_preserves_measured_zero() {
        use p11scope_ebpf_common::bucket_of;
        let capture = CaptureMeta {
            policy: CapturePolicy::AggregateOnly,
            ..capture_fixture()
        };
        let mut row = report("C_Sign", 25, 0, false);
        row.mode = CounterMode::Counts;
        row.total_ns = u64::MAX;
        row.max_ns = u64::MAX;
        row.buckets[bucket_of(100) as usize] = 25;
        assert!(
            json(&[row.clone()], &evidence(), &capture)["functions"][0]["latency_ns"].is_null()
        );
        row.mode = CounterMode::Timestamps;
        row.total_ns = 0;
        row.max_ns = 0;
        assert_eq!(
            json(&[row.clone()], &evidence(), &capture)["functions"][0]["latency_ns"],
            serde_json::json!({
                "approximate": false, "p50": null, "p95": null, "p99": null,
                "total": 0, "max": 0,
            })
        );
        row.mode = CounterMode::Latency;
        row.buckets = [0; LATENCY_BUCKETS];
        row.buckets[0] = 25;
        assert_eq!(
            json(&[row], &evidence(), &capture)["functions"][0]["latency_ns"],
            serde_json::json!({
                "approximate": true, "p50": 0, "p95": 0, "p99": 0,
                "total": 0, "max": 0,
            })
        );
    }
    #[test]
    fn human_counter_percentiles_follow_capability_with_poisoned_buckets() {
        use p11scope_ebpf_common::bucket_of;
        for (mode, expected) in [
            (CounterMode::Counts, "-"),
            (CounterMode::Timestamps, "-"),
            (CounterMode::Latency, "64ns"),
        ] {
            let mut row = report("C_Sign", 25, 2, false);
            row.mode = mode;
            row.errors = 3;
            row.buckets[bucket_of(100) as usize] = 25;
            let output = live(
                &[row],
                &evidence(),
                Duration::from_secs(1),
                "/owned/provider.so",
                "metrics",
                CapturePolicy::AggregateOnly,
            );
            let fields: Vec<_> = output
                .lines()
                .find(|line| line.starts_with("C_Sign "))
                .unwrap()
                .split_whitespace()
                .collect();
            assert_eq!(
                fields,
                [
                    "C_Sign", "unknown", "25", "3", expected, expected, expected, "2"
                ],
                "{mode:?}"
            );
        }
    }
    #[test]
    fn protected_counter_snapshot_adapters_preserve_legacy_outputs() {
        for profile in [false, true] {
            let snapshot = crate::metrics::ConsumerFixture::ordinary_snapshot(profile);
            let mut ev = evidence();
            ev.verdict_with_selection(profile);
            let before = serde_json::to_value(&ev).unwrap();
            apply_counter_snapshot(&mut ev, &snapshot);
            assert_eq!(serde_json::to_value(&ev).unwrap(), before);
            let capture = capture_fixture();
            let document = if profile {
                profile_json(
                    snapshot.reports(),
                    VersionedEvidence::wrap(&ev),
                    &state_fixture(),
                    &capture,
                )
            } else {
                json(snapshot.reports(), &ev, &capture)
            };
            assert_eq!(with_counter_snapshot(document.clone(), &snapshot), document);
            assert_eq!(
                live_snapshot_scoped(
                    &snapshot,
                    &ev,
                    Duration::ZERO,
                    "owned",
                    "profile",
                    capture.policy,
                    "pid",
                    &BTreeMap::new(),
                    None,
                    &crate::semantics::SessionStats::default(),
                    &BTreeMap::new()
                ),
                live_scoped(
                    snapshot.reports(),
                    &ev,
                    Duration::ZERO,
                    "owned",
                    "profile",
                    capture.policy,
                    "pid",
                    &BTreeMap::new()
                ),
            );
            assert!(
                !versioned_evidence(&ev)
                    .as_object()
                    .unwrap()
                    .contains_key("counter_collection")
            );
        }
    }
    #[test]
    fn protected_counter_snapshot_metadata_uses_actual_modes_and_aggregate_totals() {
        let mut detail =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
        event.cgroup_id = 111;
        detail.observe(&event);
        detail.observe(&event);
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            let mut fixture = crate::metrics::ConsumerFixture::new();
            let snapshot = fixture.fresh(mode, 1, 5, None).unwrap();
            let mut ev = evidence();
            ev.verdict_with_selection(false);
            let before = serde_json::to_value(&ev).unwrap();
            apply_counter_snapshot(&mut ev, &snapshot);
            assert_eq!(serde_json::to_value(&ev).unwrap(), before);
            for profile in [false, true] {
                let capture = capture_fixture();
                let document = if profile {
                    profile_json(
                        snapshot.reports(),
                        VersionedEvidence::wrap(&ev),
                        &detail,
                        &capture,
                    )
                } else {
                    json(snapshot.reports(), &ev, &capture)
                };
                let document = with_counter_snapshot(document, &snapshot);
                assert_eq!(
                    document["evidence"]["counter_collection"],
                    snapshot.counter_collection().unwrap()
                );
                assert_eq!(
                    document["evidence"]["counter_collection"]["mode"],
                    mode.name()
                );
                assert_eq!(document["functions"][0]["calls"], 5);
                if profile {
                    assert_eq!(
                        document["cgroups"][0]["calls"], 2,
                        "selected detail is nonempty"
                    );
                }
                let timing = &document["functions"][0]["latency_ns"];
                if mode == CounterMode::Counts {
                    assert!(timing.is_null());
                } else if mode == CounterMode::Timestamps {
                    assert_eq!(timing["total"], 500);
                    assert!(timing["p50"].is_null());
                } else {
                    assert_eq!(timing["total"], 500);
                    assert!(!timing["p50"].is_null());
                }
            }
        }
    }
    #[test]
    fn protected_counter_failures_and_discontinuity_cannot_render_complete() {
        for fault in [
            crate::metrics::ConsumerFault::Saturated,
            crate::metrics::ConsumerFault::Contended,
        ] {
            let mut fixture = crate::metrics::ConsumerFixture::new();
            fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
            let stale = fixture
                .fresh(CounterMode::Counts, 1, 8, Some(fault))
                .unwrap();
            let mut ev = evidence();
            ev.verdict_with_selection(false);
            let attribution = ev.gap_classes.attribution.clone();
            let semantics = ev.gap_classes.semantics.clone();
            apply_counter_snapshot(&mut ev, &stale);
            apply_counter_snapshot(&mut ev, &stale);
            assert_eq!(ev.completeness, "PARTIAL");
            assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
            assert_eq!(
                ev.gap_classes
                    .observation
                    .causes
                    .iter()
                    .filter(|&&cause| cause == "counter_collection")
                    .count(),
                1
            );
            assert_eq!(ev.gap_classes.attribution, attribution);
            assert_eq!(ev.gap_classes.semantics, semantics);
            let frame = live_snapshot_scoped(
                &stale,
                &ev,
                Duration::ZERO,
                "owned",
                "metrics",
                CapturePolicy::AggregateOnly,
                "pid",
                &BTreeMap::new(),
                None,
                &crate::semantics::SessionStats::default(),
                &BTreeMap::new(),
            );
            assert!(frame.contains("last read stale"), "{frame}");
            assert!(frame.contains("coverage: partial"), "{frame}");
            let document =
                with_counter_snapshot(json(stale.reports(), &ev, &capture_fixture()), &stale);
            assert!(document["evidence"]["counter_collection"]["health"].is_null());
            assert_eq!(document["functions"][0]["calls"], 5);
        }
        let mut fixture = crate::metrics::ConsumerFixture::new();
        fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
        let changed = fixture.terminal(CounterMode::Counts, 2, 8, None).unwrap();
        let mut ev = evidence();
        ev.settle_terminal(false);
        apply_counter_snapshot(&mut ev, &changed);
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
        assert_eq!(changed.counter_collection().unwrap()["status"], "fresh");
        assert_eq!(changed.counter_collection().unwrap()["discontinuity"], true);
    }
    fn ok_surface() -> crate::plan::SurfaceSummary {
        crate::plan::SurfaceSummary {
            source: "legacy_function_list".into(),
            walk: "full".into(),
            acquisition: "ok".into(),
            functions: 68,
        }
    }
    pub(crate) fn evidence() -> Evidence {
        Evidence {
            table_entries: 68,
            slots: 68,
            active_slots: 68,
            attached_probes: 136,
            attach_failures: vec![],
            aliased: vec![],
            skipped: vec![],
            discovery_retry_classes: BTreeMap::new(),
            pin_omission_notes: vec![],
            semantic_unverified_slots: 0,
            in_flight_at_end: 0,
            surfaces: vec![ok_surface()],
            vendor_interfaces: 0,
            interface_list: "absent".into(),
            event_loss: 0,
            coverage_retired_slots: 0,
            start_insert_failures: 0,
            unmatched_returns: 0,
            rv_update_failures: 0,
            cgroup_scope_failures: 0,
            abi_refusals: 0,
            semantic_capture_failures: 0,
            unregistered_mechanisms: 0,
            unpublished_mechanisms: 0,
            template_tail_failures: 0,
            process_tracking_fallbacks: 0,
            process_tracking_failures: 0,
            process_tracking_evictions: 0,
            state_reconciliations: 0,
            session_cancel_ambiguities: 0,
            session_cancel_unknown_flags: 0,
            operation_state_imports: 0,
            auth_state_ambiguities: 0,
            async_target_failures: 0,
            async_orphans: 0,
            async_duplicates: 0,
            async_evictions: 0,
            fork_state_ambiguities: 0,
            semantic_key_budget: crate::semantics::MAX_STATE_KEYS,
            semantic_state_drops: 0,
            mechanism_id_overflow: 0,
            unregistered_standard_layout_mechanisms: 0,
            standard_layout_slots: 0,
            standard_layout_evidence: Vec::new(),
            semantic_history_drops: 0,
            pending_at_end: 0,
            malformed_records: 0,
            orphan_ops: 0,
            unmatched_closes: 0,
            shape_decode_failures: 0,
            shape_decode_total_failures: 0,
            templates_truncated: false,
            attach_gap_ms: None,
            pause: "none",
            pause_attempts: 0,
            pause_confirmed: 0,
            pause_partial: 0,
            pause_unavailable: 0,
            pause_engine_incomplete_retirements: 0,
            pause_refused: None,
            snapshot_failure: None,
            child_still_running: None,
            run_tree_handed_back: None,
            ring_accounting: RingAccountingEvidence::unknown(),
            discovery_ring_loss: 0,
            discovery_state_failures: 0,
            discovery_read_failures: 0,
            discovery_truncated: 0,
            task_uprobe_link_losses: 0,
            kernel_control: Default::default(),
            loader_discovery: LoaderDiscovery::default(),
            interface_selection: InterfaceSelection::default(),
            attach_mechanisms: vec![],
            attach_backend: Default::default(),
            object_capture: ObjectCaptureEvidence::for_build(false),
            exit_rescans: Default::default(),
            pid_descendant_gaps: 0,
            pid_descendant_gaps_admitted: 0,
            member_stop_attached: 0,
            member_stop_unattached: 0,
            multi_rebuild_gaps: 0,
            learned_staged_files: 0,
            learned_event_loss: 0,
            learned_cap_skipped: 0,
            learned_proof_gaps: 0,
            gap_exe_hints: None,
            target_exec_hints: None,
            instance_reload_not_excluded: None,
            unprotected_live_windows: 0,
            module_unresolved_slots: 0,
            provider_changed: false,
            discovery: DiscoveryEvidence {
                modules: vec![discovered_fixture()],
                ..DiscoveryEvidence::default()
            },
            scheduling: SchedulingEvidence::default(),
            stop_quiescence: Default::default(),
            drain_proven: false,
            verdict_detail: VERDICT_CONCRETE_GAP,
            gap_classes: GapClasses::default(),
            stdout_data_sink: false,
            trace_truncated: false,
            uretprobe_override: None,
            handoff_child_pid: None,
            pid_namespace: crate::pidns::PidNamespaceEvidence::of(
                &crate::pidns::PidNumbering::agreeing(),
            ),
            container_only_view: false,
            p11scope_env: vec![],
            completeness: "UNKNOWN",
        }
    }
    fn selection_tuple(rv: u64, result: bool, authority: SelectionAuthority) -> SelectionTuple {
        let request = SelectionRequest {
            name: p11scope_manifest::manifest::SelectionNameClass::ExactStandard,
            version: p11scope_manifest::manifest::SelectionVersionClass::V3_0,
            flags: 0,
        };
        SelectionTuple {
            module: 0,
            request,
            rv,
            result: result.then_some(request),
            table_match: false,
            inventory_matches: vec![],
            authority,
            count: 1,
        }
    }
    fn exit_rescan_evidence(processes: u32, dropped: u64) -> ExitRescanEvidence {
        let list: Vec<ExitRescanEntry> = (0..processes)
            .map(|index| ExitRescanEntry {
                pid: 4000 + index,
                start_time: Some(77),
                executable: (index == 1).then(|| "/usr/lib/firefox/firefox-bin".to_string()),
                executable_unknown: (index != 1).then_some(EXIT_RESCAN_EXECUTABLE_NOT_RETAINED),
                calls: Some(u64::from(index) * 2),
                unscanned_mapping: index == 2,
            })
            .collect();
        ExitRescanEvidence {
            processes: u64::from(processes) + dropped,
            calls: (dropped == 0).then(|| list.iter().filter_map(|entry| entry.calls).sum()),
            list,
            list_dropped: dropped,
        }
    }
    fn with_exit_rescans(rescans: ExitRescanEvidence) -> Evidence {
        let mut ev = evidence();
        ev.skipped = vec![capture_skipped_out(&Skipped {
            subject: "/proc/4000/mem".into(),
            reason: "memory re-scan failed while it exited; 0 captured calls".into(),
        })];
        ev.exit_rescans = rescans;
        ev.verdict();
        ev
    }

    /// The exit-rescan disclosure: the finite skip row, the four keys
    /// only when owed, pid-ordered entries with a typed unknown
    /// executable, and never a comm or command line anywhere.
    #[test]
    fn exit_rescan_keys_are_exact_and_publish_no_comm() {
        assert_eq!(
            with_exit_rescans(ExitRescanEvidence::default()).skipped,
            vec![SkippedOut {
                name: DISCOVERY_SUBJECT.into(),
                reason: EXIT_RESCAN_PUBLIC_REASON.into(),
            }]
        );
        // Near misses never take the public reason.
        for (subject, reason) in [
            (
                "/proc/x/mem",
                "memory re-scan failed while it exited; 1 captured calls",
            ),
            ("/proc//mem", "memory re-scan failed while it exited"),
            ("/proc/1/maps", "memory re-scan failed while it exited"),
        ] {
            assert_eq!(
                capture_skipped_out(&Skipped {
                    subject: subject.into(),
                    reason: reason.into(),
                })
                .reason,
                DISCOVERY_UNAVAILABLE,
                "{subject} {reason}"
            );
        }
        // The unproven record takes its own named reason, never the
        // proven-exit one.
        assert_eq!(
            capture_skipped_out(&Skipped {
                subject: "/proc/1/mem".into(),
                reason: "memory re-scan failed and the process was not proven exited".into(),
            })
            .reason,
            EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
        );
        let quiet = evidence();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&quiet),
            &state_fixture(),
            &capture_fixture(),
        );
        for key in [
            "exit_rescan_processes",
            "exit_rescan_calls",
            "exit_rescan_list",
            "exit_rescan_list_dropped",
        ] {
            assert!(profile["evidence"].get(key).is_none(), "{key}");
        }
        let ev = with_exit_rescans(exit_rescan_evidence(3, 0));
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        for document in [&profile, &metrics] {
            let evidence = &document["evidence"];
            assert_eq!(evidence["exit_rescan_processes"], 3);
            assert_eq!(evidence["exit_rescan_calls"], 6);
            assert_eq!(evidence["exit_rescan_list_dropped"], 0);
            assert_eq!(
                evidence["exit_rescan_list"],
                serde_json::json!([
                    {"pid": 4000, "start_time": 77, "executable": null,
                     "executable_unknown": "not_retained", "calls": 0,
                     "unscanned_mapping": false},
                    {"pid": 4001, "start_time": 77,
                     "executable": "/usr/lib/firefox/firefox-bin", "calls": 2,
                     "unscanned_mapping": false},
                    {"pid": 4002, "start_time": 77, "executable": null,
                     "executable_unknown": "not_retained", "calls": 4,
                     "unscanned_mapping": true},
                ])
            );
            let text = document.to_string();
            for forbidden in ["\"comm\"", "cmdline", "\"argv\"", "environ"] {
                assert!(!text.contains(forbidden), "{forbidden} in {text}");
            }
            // The pid appears only inside the bounded list.
            let mut without_list = evidence.clone();
            without_list
                .as_object_mut()
                .unwrap()
                .remove("exit_rescan_list");
            assert!(!without_list.to_string().contains("4001"), "{without_list}");
        }
        let unknown = with_exit_rescans(exit_rescan_evidence(16, 2));
        let metrics = json(&reports_fixture(), &unknown, &capture_fixture());
        assert_eq!(
            metrics["evidence"]["exit_rescan_calls"],
            serde_json::Value::Null
        );
        assert_eq!(metrics["evidence"]["exit_rescan_list_dropped"], 2);
        assert_eq!(metrics["evidence"]["exit_rescan_processes"], 18);
    }

    /// Default text: the totals and up to three `pid N (basename)`
    /// fragments then `+N more`; `-v` shows every listed entry, and the
    /// dropped remainder.
    #[test]
    fn exit_rescan_coverage_line_names_processes_with_a_cap() {
        let ev = with_exit_rescans(exit_rescan_evidence(5, 0));
        assert_eq!(ev.completeness, "PARTIAL");
        let concise = coverage_line(&ev, false);
        assert!(
            concise.contains("5 processes exited during their memory re-scan (20 captured calls)"),
            "{concise}"
        );
        assert!(
            concise.contains("pid 4000 (executable unknown): 0 captured calls"),
            "{concise}"
        );
        assert!(
            concise.contains("pid 4001 (firefox-bin): 2 captured calls"),
            "{concise}"
        );
        assert!(
            concise.contains("pid 4002 (executable unknown): 4 captured calls; a provider mapping was not scanned"),
            "{concise}"
        );
        assert!(!concise.contains("pid 4003"), "{concise}");
        assert!(concise.contains("+2 more"), "{concise}");
        assert!(!concise.contains("discovery step"), "{concise}");
        let verbose = coverage_line(&ev, true);
        assert!(
            verbose.contains("pid 4003 (executable unknown): 6 captured calls"),
            "{verbose}"
        );
        assert!(
            verbose.contains("pid 4004 (executable unknown): 8 captured calls"),
            "{verbose}"
        );
        assert!(!verbose.contains("more"), "{verbose}");
        let one = with_exit_rescans(exit_rescan_evidence(1, 0));
        let line = coverage_line(&one, false);
        assert!(
            line.contains("1 process exited during its memory re-scan (0 captured calls)"),
            "{line}"
        );
        assert!(!line.contains("more"), "{line}");
        let dropped = with_exit_rescans(exit_rescan_evidence(16, 4));
        let verbose = coverage_line(&dropped, true);
        assert!(verbose.contains("(captured calls unknown)"), "{verbose}");
        assert!(verbose.contains("+4 more"), "{verbose}");
        assert!(coverage_line(&dropped, false).contains("+17 more"));
    }

    /// A held process never proven exited by capture end renders as its
    /// own named fragment, not as a generic unavailable discovery step.
    #[test]
    fn exit_rescan_unproven_row_renders_named() {
        let mut ev = evidence();
        ev.skipped = vec![capture_skipped_out(&Skipped {
            subject: "/proc/4100/mem".into(),
            reason: crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON.into(),
        })];
        ev.verdict();
        let line = coverage_line(&ev, false);
        assert!(line.contains("exit not proven at capture end: 1"), "{line}");
        assert!(!line.contains("discovery step"), "{line}");
        assert!(!line.contains("4100"), "{line}");
    }
    #[test]
    fn profile_v3_selection_contract_is_exact() {
        let ev = evidence();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(profile["schema"], "p11scope/observed-profile/v3");
        assert_eq!(
            profile["evidence"]["interface_selection"],
            serde_json::json!({
                "providers": [],
                "standard_exports": [],
                "inventory_surfaces": [],
                "tuples": [],
                "selection_truncated": false,
            })
        );
        assert_eq!(
            profile["evidence"]["attach_mechanisms"],
            serde_json::json!([])
        );
        assert_eq!(
            profile["evidence"]["attach_backend"],
            serde_json::json!({"selection": "auto", "fallback": null, "scope_filter": null})
        );
        assert_eq!(profile["evidence"]["pid_descendant_gaps"], 0);
        assert_eq!(profile["evidence"]["multi_rebuild_gaps"], 0);
        // Disarmed: the split key is absent, never null.
        assert!(profile["evidence"].get("gap_exe_hints").is_none());
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(metrics["schema"], "p11scope/observed-profile/v3-metrics");
        assert_eq!(
            metrics["evidence"]["attach_backend"],
            profile["evidence"]["attach_backend"]
        );
        // v0.7.2 metrics disclosure (controller ruling, option B):
        // only selection state stays profile-only; the gap and
        // learned counts ride the metrics evidence too.
        for field in ["interface_selection", "attach_mechanisms"] {
            assert!(metrics["evidence"].get(field).is_none(), "{field}");
        }
        for field in [
            "pid_descendant_gaps",
            "pid_descendant_gaps_admitted",
            "member_stop_attached",
            "member_stop_unattached",
            "multi_rebuild_gaps",
            "learned_staged_files",
            "learned_event_loss",
            "learned_cap_skipped",
            "learned_proof_gaps",
        ] {
            assert_eq!(metrics["evidence"][field], 0, "{field}");
        }
    }
    #[test]
    fn profile_v3_gap_exe_hints_split_is_exact_when_armed() {
        let mut ev = evidence();
        ev.gap_exe_hints = Some(GapExeHints {
            links_provider: 2,
            links_pkcs11_loader: 1,
            no_static_link_within_scope: 4,
            unknown: 3,
        });
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            profile["evidence"]["gap_exe_hints"],
            serde_json::json!({
                "label": "STATIC HINT",
                "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
                "links_provider": 2,
                "links_pkcs11_loader": 1,
                "no_static_link_within_scope": 4,
                "unknown": 3,
            })
        );
        // 7.10b: the metrics lane hoists the armed split with the
        // same closed shape the profile lane publishes.
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(
            metrics["evidence"]["gap_exe_hints"],
            profile["evidence"]["gap_exe_hints"]
        );
    }
    // 614b P2#5: the shares-unchanged twin over a nonzero observed
    // call/attribution surface. Both sides observe the same calls
    // through the semantic state machine and render the same slot
    // aggregates; only the hint evidence differs, so every rendered
    // call, mechanism, cgroup-attribution, verdict and completeness
    // surface must be identical.
    #[test]
    fn profile_v3_gap_exe_hints_do_not_move_call_or_attribution_surfaces() {
        use p11scope_ebpf_common::shape;
        let observed_state = || {
            let mut state =
                crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
            let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
            event.cgroup_id = 111;
            state.observe(&event);
            state.observe(&event);
            state.observe(&event);
            state
        };
        let reports = || {
            let mut sign = report("C_Sign", 25, 2, false);
            sign.module = Some(crate::plan::ModuleId(0));
            sign.errors = 3;
            sign.total_ns = 2_500;
            sign.max_ns = 100;
            sign.rv_counts.insert(0, 22);
            sign.rv_counts.insert(5, 3);
            let mut encrypt = report("C_Encrypt", 7, 0, false);
            encrypt.module = Some(crate::plan::ModuleId(0));
            encrypt.rv_counts.insert(0, 7);
            vec![sign, encrypt]
        };
        let mut plain_ev = evidence();
        plain_ev.pid_descendant_gaps = 2;
        let mut armed_ev = evidence();
        armed_ev.pid_descendant_gaps = 2;
        armed_ev.gap_exe_hints = Some(GapExeHints {
            links_provider: 1,
            links_pkcs11_loader: 0,
            no_static_link_within_scope: 0,
            unknown: 1,
        });
        let plain = profile_json(
            &reports(),
            VersionedEvidence::wrap(&plain_ev),
            &observed_state(),
            &capture_fixture(),
        );
        let mut armed = profile_json(
            &reports(),
            VersionedEvidence::wrap(&armed_ev),
            &observed_state(),
            &capture_fixture(),
        );
        // Both controls really carry calls and attribution, and only
        // the armed side carries a nonzero hint split.
        let total_calls: u64 = plain["functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|function| function["calls"].as_u64().unwrap())
            .sum();
        assert_eq!(total_calls, 32, "twin must observe nonzero calls");
        assert_eq!(plain["mechanisms"][0]["calls"], 3);
        assert_eq!(plain["cgroups"][0]["calls"], 3);
        assert_eq!(plain["cgroups"][0]["mechanisms"][0]["calls"], 3);
        assert!(plain["evidence"].get("gap_exe_hints").is_none());
        assert_eq!(armed["evidence"]["gap_exe_hints"]["links_provider"], 1);
        assert_eq!(armed["evidence"]["gap_exe_hints"]["unknown"], 1);
        // Call/attribution surfaces match exactly, field by field.
        for surface in ["functions", "mechanisms", "sessions", "logins", "cgroups"] {
            assert_eq!(armed[surface], plain[surface], "{surface} must not move");
        }
        assert_eq!(
            armed["evidence"]["completeness"], plain["evidence"]["completeness"],
            "completeness must not move"
        );
        assert_eq!(
            armed["evidence"]["verdict_detail"], plain["evidence"]["verdict_detail"],
            "verdict must not move"
        );
        assert_eq!(
            armed["evidence"]["pid_descendant_gaps"],
            plain["evidence"]["pid_descendant_gaps"]
        );
        // With the hint split removed, the whole documents are equal:
        // the hint evidence is the only difference anywhere.
        armed["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("gap_exe_hints");
        assert_eq!(armed, plain);
    }
    #[test]
    fn profile_v3_gap_exit_mappings_split_is_exact_when_armed() {
        let mut ev = evidence();
        ev.discovery.gap_exit_mappings = Some(GapExitMappings {
            mapped: 2,
            unknown: 3,
        });
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            profile["evidence"]["gap_exit_mappings"],
            serde_json::json!({"mapped": 2, "unknown": 3})
        );
        // 7.10b: the metrics lane hoists the armed split with the
        // same closed shape the profile lane publishes.
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(
            metrics["evidence"]["gap_exit_mappings"],
            profile["evidence"]["gap_exit_mappings"]
        );
    }
    #[test]
    fn profile_v3_gap_exit_mappings_absent_unless_armed() {
        let ev = evidence();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert!(profile["evidence"].get("gap_exit_mappings").is_none());
    }
    // The trace lane renders through the shared `versioned_evidence`
    // hoist, so an armed `Evidence` publishes the split key in a
    // trace terminal record too; 7.10b arms trace captures, so real
    // armed traces carry it.
    #[test]
    fn trace_evidence_line_hoists_armed_gap_exit_mappings() {
        let line_for = |ev: &Evidence| {
            let line = crate::trace::evidence_line(ev, crate::attach::CapturePolicy::Allowlisted);
            serde_json::from_str::<serde_json::Value>(line.strip_prefix("EVIDENCE ").unwrap())
                .unwrap()
        };
        let mut armed = evidence();
        armed.discovery.gap_exit_mappings = Some(GapExitMappings {
            mapped: 1,
            unknown: 2,
        });
        assert_eq!(
            line_for(&armed)["gap_exit_mappings"],
            serde_json::json!({"mapped": 1, "unknown": 2})
        );
        assert!(
            line_for(&evidence()).get("gap_exit_mappings").is_none(),
            "unarmed evidence omits the key in trace too"
        );
    }
    // The exit-mapping split is informational, never a call, share,
    // verdict, or completeness input: armed and plain renders of one
    // observed surface differ only in the split key itself.
    #[test]
    fn profile_v3_gap_exit_mappings_do_not_move_call_or_attribution_surfaces() {
        use p11scope_ebpf_common::shape;
        let observed_state = || {
            let mut state =
                crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
            let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
            event.cgroup_id = 111;
            state.observe(&event);
            state.observe(&event);
            state.observe(&event);
            state
        };
        let reports = || {
            let mut sign = report("C_Sign", 25, 2, false);
            sign.module = Some(crate::plan::ModuleId(0));
            sign.errors = 3;
            sign.total_ns = 2_500;
            sign.max_ns = 100;
            sign.rv_counts.insert(0, 22);
            sign.rv_counts.insert(5, 3);
            let mut encrypt = report("C_Encrypt", 7, 0, false);
            encrypt.module = Some(crate::plan::ModuleId(0));
            encrypt.rv_counts.insert(0, 7);
            vec![sign, encrypt]
        };
        let mut plain_ev = evidence();
        plain_ev.pid_descendant_gaps = 2;
        let mut armed_ev = evidence();
        armed_ev.pid_descendant_gaps = 2;
        armed_ev.discovery.gap_exit_mappings = Some(GapExitMappings {
            mapped: 1,
            unknown: 1,
        });
        let plain = profile_json(
            &reports(),
            VersionedEvidence::wrap(&plain_ev),
            &observed_state(),
            &capture_fixture(),
        );
        let mut armed = profile_json(
            &reports(),
            VersionedEvidence::wrap(&armed_ev),
            &observed_state(),
            &capture_fixture(),
        );
        let total_calls: u64 = plain["functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|function| function["calls"].as_u64().unwrap())
            .sum();
        assert_eq!(total_calls, 32, "twin must observe nonzero calls");
        assert!(plain["evidence"].get("gap_exit_mappings").is_none());
        assert_eq!(armed["evidence"]["gap_exit_mappings"]["mapped"], 1);
        assert_eq!(armed["evidence"]["gap_exit_mappings"]["unknown"], 1);
        for surface in ["functions", "mechanisms", "sessions", "logins", "cgroups"] {
            assert_eq!(armed[surface], plain[surface], "{surface} must not move");
        }
        assert_eq!(
            armed["evidence"]["completeness"], plain["evidence"]["completeness"],
            "completeness must not move"
        );
        assert_eq!(
            armed["evidence"]["verdict_detail"], plain["evidence"]["verdict_detail"],
            "verdict must not move"
        );
        assert_eq!(
            armed["evidence"]["pid_descendant_gaps"],
            plain["evidence"]["pid_descendant_gaps"]
        );
        armed["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("gap_exit_mappings");
        assert_eq!(armed, plain);
    }
    // 7.10b: the metrics lane carries both armed gap splits in its
    // evidence object, with the same closed shapes the profile lane
    // publishes.
    #[test]
    fn metrics_json_carries_armed_gap_splits() {
        let mut ev = evidence();
        ev.gap_exe_hints = Some(GapExeHints {
            links_provider: 2,
            links_pkcs11_loader: 1,
            no_static_link_within_scope: 4,
            unknown: 3,
        });
        ev.discovery.gap_exit_mappings = Some(GapExitMappings {
            mapped: 5,
            unknown: 6,
        });
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(
            metrics["evidence"]["gap_exe_hints"],
            serde_json::json!({
                "label": "STATIC HINT",
                "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
                "links_provider": 2,
                "links_pkcs11_loader": 1,
                "no_static_link_within_scope": 4,
                "unknown": 3,
            })
        );
        assert_eq!(
            metrics["evidence"]["gap_exit_mappings"],
            serde_json::json!({"mapped": 5, "unknown": 6})
        );
        // Disarmed: both keys absent, never null.
        let plain = json(&reports_fixture(), &evidence(), &capture_fixture());
        assert!(plain["evidence"].get("gap_exe_hints").is_none());
        assert!(plain["evidence"].get("gap_exit_mappings").is_none());
    }
    // 7.10b: the profile lane carries the armed target-exec split
    // with the same STATIC HINT shape as the gap split.
    #[test]
    fn profile_json_carries_armed_target_exec_hints() {
        let mut ev = evidence();
        ev.target_exec_hints = Some(GapExeHints {
            links_provider: 1,
            links_pkcs11_loader: 0,
            no_static_link_within_scope: 2,
            unknown: 0,
        });
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            profile["evidence"]["target_exec_hints"],
            serde_json::json!({
                "label": "STATIC HINT",
                "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
                "links_provider": 1,
                "links_pkcs11_loader": 0,
                "no_static_link_within_scope": 2,
                "unknown": 0,
            })
        );
        // The gap keys stay independent: arming the PID consumer
        // publishes no gap split.
        assert!(profile["evidence"].get("gap_exe_hints").is_none());
        assert!(profile["evidence"].get("gap_exit_mappings").is_none());
        // Disarmed: the key absent, never null.
        let plain = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&evidence()),
            &state_fixture(),
            &capture_fixture(),
        );
        assert!(plain["evidence"].get("target_exec_hints").is_none());
    }
    // 7.10b: the metrics lane carries the armed target-exec split,
    // with the same closed shape as the profile lane.
    #[test]
    fn metrics_json_carries_armed_target_exec_hints() {
        let mut ev = evidence();
        ev.target_exec_hints = Some(GapExeHints {
            links_provider: 0,
            links_pkcs11_loader: 1,
            no_static_link_within_scope: 0,
            unknown: 2,
        });
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(
            metrics["evidence"]["target_exec_hints"],
            serde_json::json!({
                "label": "STATIC HINT",
                "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
                "links_provider": 0,
                "links_pkcs11_loader": 1,
                "no_static_link_within_scope": 0,
                "unknown": 2,
            })
        );
        let plain = json(&reports_fixture(), &evidence(), &capture_fixture());
        assert!(plain["evidence"].get("target_exec_hints").is_none());
    }
    // 7.10b: the trace lane renders through the shared
    // `versioned_evidence` hoist, so an armed `Evidence` publishes
    // the target key in a trace terminal record too.
    #[test]
    fn trace_evidence_line_hoists_armed_target_exec_hints() {
        let line_for = |ev: &Evidence| {
            let line = crate::trace::evidence_line(ev, crate::attach::CapturePolicy::Allowlisted);
            serde_json::from_str::<serde_json::Value>(line.strip_prefix("EVIDENCE ").unwrap())
                .unwrap()
        };
        let mut armed = evidence();
        armed.target_exec_hints = Some(GapExeHints {
            links_provider: 1,
            links_pkcs11_loader: 1,
            no_static_link_within_scope: 1,
            unknown: 1,
        });
        assert_eq!(
            line_for(&armed)["target_exec_hints"],
            serde_json::json!({
                "label": "STATIC HINT",
                "scope": STATIC_HINT_SCOPE_D_TRANSITIVE,
                "links_provider": 1,
                "links_pkcs11_loader": 1,
                "no_static_link_within_scope": 1,
                "unknown": 1,
            })
        );
        assert!(
            line_for(&evidence()).get("target_exec_hints").is_none(),
            "unarmed evidence omits the key in trace too"
        );
    }
    // 7.10b twin: arming the gap splits in metrics never moves the
    // call or layer surfaces. The armed side must carry the keys
    // first (otherwise this passes by missing the feature), then
    // every other surface must match the plain twin exactly.
    #[test]
    fn metrics_armed_gap_splits_do_not_move_call_or_layer_surfaces() {
        let reports = || {
            let mut sign = report("C_Sign", 25, 2, false);
            sign.module = Some(crate::plan::ModuleId(0));
            sign.errors = 3;
            sign.total_ns = 2_500;
            sign.max_ns = 100;
            sign.rv_counts.insert(0, 22);
            sign.rv_counts.insert(5, 3);
            vec![sign]
        };
        let mut plain_ev = evidence();
        plain_ev.pid_descendant_gaps = 2;
        let mut armed_ev = evidence();
        armed_ev.pid_descendant_gaps = 2;
        armed_ev.gap_exe_hints = Some(GapExeHints {
            links_provider: 1,
            links_pkcs11_loader: 0,
            no_static_link_within_scope: 0,
            unknown: 1,
        });
        armed_ev.discovery.gap_exit_mappings = Some(GapExitMappings {
            mapped: 1,
            unknown: 1,
        });
        let plain = json(&reports(), &plain_ev, &capture_fixture());
        let mut armed = json(&reports(), &armed_ev, &capture_fixture());
        // Both controls carry calls, and only the armed side carries
        // the splits.
        assert_eq!(plain["functions"][0]["calls"], 25);
        assert_eq!(armed["evidence"]["gap_exe_hints"]["links_provider"], 1);
        assert_eq!(armed["evidence"]["gap_exit_mappings"]["mapped"], 1);
        assert!(plain["evidence"].get("gap_exe_hints").is_none());
        assert!(plain["evidence"].get("gap_exit_mappings").is_none());
        for surface in ["functions", "layer_totals"] {
            assert_eq!(armed[surface], plain[surface], "{surface} must not move");
        }
        assert_eq!(
            armed["evidence"]["completeness"], plain["evidence"]["completeness"],
            "completeness must not move"
        );
        armed["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("gap_exe_hints");
        armed["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("gap_exit_mappings");
        assert_eq!(armed, plain);
    }
    // 7.10b twin: arming the target-exec split in profile never moves
    // the call or attribution surfaces. The armed side must carry the
    // key first, then every other surface must match exactly.
    #[test]
    fn profile_target_exec_hints_do_not_move_call_or_attribution_surfaces() {
        use p11scope_ebpf_common::shape;
        let observed_state = || {
            let mut state =
                crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
            let mut event = init_event(0, 0x0D, shape::NONE, 0, 0, 0);
            event.cgroup_id = 111;
            state.observe(&event);
            state.observe(&event);
            state.observe(&event);
            state
        };
        let reports = || {
            let mut sign = report("C_Sign", 25, 2, false);
            sign.module = Some(crate::plan::ModuleId(0));
            sign.errors = 3;
            sign.total_ns = 2_500;
            sign.max_ns = 100;
            sign.rv_counts.insert(0, 22);
            sign.rv_counts.insert(5, 3);
            vec![sign]
        };
        let plain_ev = evidence();
        let mut armed_ev = evidence();
        armed_ev.target_exec_hints = Some(GapExeHints {
            links_provider: 1,
            links_pkcs11_loader: 0,
            no_static_link_within_scope: 0,
            unknown: 0,
        });
        let plain = profile_json(
            &reports(),
            VersionedEvidence::wrap(&plain_ev),
            &observed_state(),
            &capture_fixture(),
        );
        let mut armed = profile_json(
            &reports(),
            VersionedEvidence::wrap(&armed_ev),
            &observed_state(),
            &capture_fixture(),
        );
        assert_eq!(plain["functions"][0]["calls"], 25);
        assert_eq!(armed["evidence"]["target_exec_hints"]["links_provider"], 1);
        assert!(plain["evidence"].get("target_exec_hints").is_none());
        for surface in ["functions", "mechanisms", "sessions", "logins", "cgroups"] {
            assert_eq!(armed[surface], plain[surface], "{surface} must not move");
        }
        assert_eq!(
            armed["evidence"]["completeness"], plain["evidence"]["completeness"],
            "completeness must not move"
        );
        assert_eq!(
            armed["evidence"]["verdict_detail"], plain["evidence"]["verdict_detail"],
            "verdict must not move"
        );
        armed["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("target_exec_hints");
        assert_eq!(armed, plain);
    }
    // B17 W2 RED: the v3 profile lane renders the ruled per-identity
    // disclosure key with the exact closed shape, without moving the
    // verdict: the disclosure is informational, never a PARTIAL cause.
    // The metrics lane stays blind to it (profile-only, like the hint
    // split above).
    #[test]
    fn profile_v3_reload_disclosure_renders_exact_shape_and_holds_complete() {
        use crate::semantic_capture::ReloadNotExcludedIdentity;
        let mut ev = evidence();
        ev.drain_proven = true;
        ev.instance_reload_not_excluded = Some(InstanceReloadNotExcluded {
            continued_across_global: 1,
            joined_across_global: 1,
            identities: vec![ReloadNotExcludedIdentity {
                file_slot: 0,
                ids: vec![1],
            }],
        });
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        assert_eq!(ev.verdict_detail, VERDICT_CLEAN_PROVEN);
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            profile["evidence"]["instance_reload_not_excluded"],
            serde_json::json!({
                "continued_across_global": 1,
                "joined_across_global": 1,
                "identities": [{"file_slot": 0, "ids": [1]}],
            })
        );
        assert_eq!(profile["evidence"]["completeness"], "COMPLETE");
        assert_eq!(profile["evidence"]["verdict_detail"], "clean_proven");
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        assert!(
            metrics["evidence"]
                .get("instance_reload_not_excluded")
                .is_none()
        );
    }
    // Settled transient pin omissions publish as notes with their proof
    // (identity, window, loss counts at both ends) without moving the
    // verdict in either lane; the key is absent when none settled.
    #[test]
    fn pin_omission_notes_render_exact_shape_and_hold_complete() {
        let mut ev = evidence();
        ev.drain_proven = true;
        ev.pin_omission_notes = vec![PinOmissionNote {
            kind: PIN_OMISSION_NOTE_KIND,
            path: "/opt/p11.so".into(),
            dev: (0, 37),
            ino: 150603,
            sha256: "611254bf118e3c4ef0f3ef3dd25667d984202ef10055b7d6d5da20d60898c5a5".into(),
            omitted_ns: 100,
            rejoined_ns: 150,
            settled_ns: 200,
            duration_ns: 50,
            module_entries_skipped_at_omission: 0,
            module_entries_skipped_at_settle: 0,
            module_history_skips_at_omission: 0,
            module_history_skips_at_settle: 0,
            module_refused_at_omission: false,
            module_refused_at_settle: false,
            module_lowered_at_omission: false,
            module_lowered_at_settle: false,
        }];
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        assert_eq!(ev.verdict_detail, VERDICT_CLEAN_PROVEN);
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            profile["evidence"]["pin_omission_notes"],
            serde_json::json!([{
                "kind": "transient_pin_omission",
                "path": "/opt/p11.so",
                "dev": [0, 37],
                "ino": 150603,
                "sha256": "611254bf118e3c4ef0f3ef3dd25667d984202ef10055b7d6d5da20d60898c5a5",
                "omitted_ns": 100,
                "rejoined_ns": 150,
                "settled_ns": 200,
                "duration_ns": 50,
                "module_entries_skipped_at_omission": 0,
                "module_entries_skipped_at_settle": 0,
                "module_history_skips_at_omission": 0,
                "module_history_skips_at_settle": 0,
                "module_refused_at_omission": false,
                "module_refused_at_settle": false,
                "module_lowered_at_omission": false,
                "module_lowered_at_settle": false,
            }])
        );
        assert_eq!(profile["evidence"]["completeness"], "COMPLETE");
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(
            metrics["evidence"]["pin_omission_notes"][0]["kind"], "transient_pin_omission",
            "metrics carries the settled note too"
        );
        assert_eq!(metrics["evidence"]["completeness"], "COMPLETE");
        let clean = evidence();
        let clean_profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&clean),
            &state_fixture(),
            &capture_fixture(),
        );
        assert!(
            clean_profile["evidence"]
                .get("pin_omission_notes")
                .is_none(),
            "absent when none settled"
        );
    }
    // B17 W2 control twin: without a producer the key is absent, never
    // zero or null.
    #[test]
    fn profile_v3_reload_disclosure_absent_without_producer() {
        let ev = evidence();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert!(
            profile["evidence"]
                .get("instance_reload_not_excluded")
                .is_none()
        );
    }
    #[test]
    fn metrics_serializes_actual_attach_backend_metadata() {
        let pid_fallback = crate::attach::select_session_backend(
            crate::attach::BackendSelection::Auto,
            true,
            || panic!("PID scope must use the PID-filter probe"),
            || Err("not supported".to_owned()),
        )
        .unwrap();
        assert_eq!(pid_fallback.backend, crate::attach::AttachBackend::Singles);
        for (scope, selection, fallback, scope_filter, expected) in [
            (
                "pid",
                "singles",
                None,
                Some("perf-task+bpf"),
                serde_json::json!({"selection": "singles", "fallback": null, "scope_filter": "perf-task+bpf"}),
            ),
            (
                "pid",
                "multi",
                None,
                Some("kernel-pid+bpf"),
                serde_json::json!({"selection": "multi", "fallback": null, "scope_filter": "kernel-pid+bpf"}),
            ),
            (
                "pid",
                "auto",
                pid_fallback.fallback.as_deref(),
                Some("perf-task+bpf"),
                serde_json::json!({"selection": "auto", "fallback": "uprobe-multi under --pid needs a proven kernel pid filter: not supported", "scope_filter": "perf-task+bpf"}),
            ),
            (
                "system",
                "multi",
                None,
                None,
                serde_json::json!({"selection": "multi", "fallback": null, "scope_filter": null}),
            ),
            (
                "cgroup",
                "singles",
                None,
                None,
                serde_json::json!({"selection": "singles", "fallback": null, "scope_filter": null}),
            ),
        ] {
            let mut ev = evidence();
            ev.attach_backend = AttachBackendEvidence {
                selection,
                fallback: fallback.map(str::to_owned),
                scope_filter,
            };
            let capture = CaptureMeta {
                scope,
                caller: None,
                ..capture_fixture()
            };
            let document = json(&reports_fixture(), &ev, &capture);
            assert_eq!(document["evidence"]["attach_backend"], expected);
        }
    }

    /// P0-only ship vehicle: the build flavor maps to a structured
    /// availability status, both directions. Stubbed builds disclaim
    /// attribute coverage with the finite `not_enabled` reason; FULL
    /// builds report available with no reason.
    #[test]
    fn object_capture_status_for_build_both_directions() {
        let stubbed = ObjectCaptureEvidence::for_build(true);
        assert!(!stubbed.available);
        assert_eq!(stubbed.reason, Some("not_enabled"));
        let wired = ObjectCaptureEvidence::for_build(false);
        assert!(wired.available);
        assert_eq!(wired.reason, None);
    }

    /// The profile document carries object-capture status as structured
    /// evidence, both directions; the production builder wires the
    /// session source (pinned alongside, since fixtures pin FULL).
    #[test]
    fn profile_carries_object_capture_status() {
        for stubbed in [false, true] {
            let mut ev = evidence();
            ev.object_capture = ObjectCaptureEvidence::for_build(stubbed);
            let document = json(&reports_fixture(), &ev, &capture_fixture());
            let expected = if stubbed {
                serde_json::json!({"available": false, "reason": "not_enabled"})
            } else {
                serde_json::json!({"available": true, "reason": null})
            };
            assert_eq!(document["evidence"]["object_capture"], expected);
        }
        use crate::test_support::split_sources as ss;
        let profile = ss::item_body("src/run.rs", "fn capture_profile");
        let trace = ss::item_body("src/run.rs", "fn capture_trace");
        let document = ss::item_body("src/run/root_fence_runtime.rs", "fn document");
        assert!(
            profile.contains("session.object_capture_evidence()")
                && profile.contains("context.1.object_capture_evidence()")
                && trace.contains("context.1.object_capture_evidence()")
                && document.contains("session.object_capture_evidence()"),
            "evidence_for must wire the session status"
        );
        ss::assert_absent_in_run(
            "Session::object_capture_evidence()",
            "output evidence never re-reads the global cache",
        );
        let fence = ss::read("src/run/root_fence_runtime.rs");
        assert!(
            !fence.contains("Session::object_capture_evidence()"),
            "output evidence never re-reads the global cache"
        );
    }
    #[test]
    fn profile_v3_selection_variants_have_exact_inner_shapes() {
        use p11scope_manifest::manifest::{
            SelectionNameClass as Name, SelectionVersionClass as Version,
        };
        use std::collections::BTreeSet;
        let names = [
            Name::Null,
            Name::ExactStandard,
            Name::Other,
            Name::Unreadable,
        ];
        let versions = [
            Version::Null,
            Version::Unreadable,
            Version::V2_40,
            Version::V3_0,
            Version::V3_1,
            Version::V3_2,
            Version::Other,
        ];
        let mut ev = evidence();
        ev.interface_selection.providers = [
            "observed",
            "observed_uncovered",
            "absent_covered",
            "absent_uncovered",
        ]
        .into_iter()
        .enumerate()
        .map(|(module, coverage)| SelectionProvider {
            module: module as u32,
            coverage,
        })
        .collect();
        ev.interface_selection.standard_exports = [
            "present",
            "legacy_absent",
            "required_absent",
            "outside_module",
            "unresolved",
        ]
        .into_iter()
        .enumerate()
        .map(|(module, status)| StandardExport {
            module: module as u32,
            status,
        })
        .collect();
        ev.interface_selection.inventory_surfaces = vec![
            SelectionSurface {
                module: 0,
                ordinal: 0,
                kind: "legacy",
            },
            SelectionSurface {
                module: 0,
                ordinal: 1,
                kind: "interface",
            },
        ];
        ev.interface_selection.tuples = versions
            .into_iter()
            .enumerate()
            .map(|(index, version)| {
                let request = SelectionRequest {
                    name: names[index.min(names.len() - 1)],
                    version,
                    flags: index as u64,
                };
                SelectionTuple {
                    module: 0,
                    request,
                    rv: if index == 2 { 1 } else { 0 },
                    result: (index != 2).then_some(request),
                    table_match: false,
                    inventory_matches: vec![],
                    authority: SelectionAuthority::None,
                    count: u64::MAX,
                }
            })
            .collect();
        let exact = SelectionRequest {
            name: Name::ExactStandard,
            version: Version::V3_0,
            flags: 0,
        };
        ev.interface_selection.tuples.extend([
            SelectionTuple {
                module: 0,
                request: exact,
                rv: 0,
                result: Some(exact),
                table_match: true,
                inventory_matches: vec![SelectionMatch {
                    surface: 0,
                    name_agrees: true,
                    version_agrees: true,
                }],
                authority: SelectionAuthority::Inventory,
                count: u64::MAX,
            },
            SelectionTuple {
                module: 0,
                request: exact,
                rv: 0,
                result: Some(exact),
                table_match: false,
                inventory_matches: vec![],
                authority: SelectionAuthority::SelectionCountOnly,
                count: u64::MAX,
            },
        ]);
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let selection = &profile["evidence"]["interface_selection"];
        fn keys(value: &serde_json::Value) -> BTreeSet<&str> {
            value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
        }
        assert_eq!(
            keys(selection),
            BTreeSet::from([
                "inventory_surfaces",
                "providers",
                "selection_truncated",
                "standard_exports",
                "tuples"
            ])
        );
        for provider in selection["providers"].as_array().unwrap() {
            assert_eq!(keys(provider), BTreeSet::from(["coverage", "module"]));
        }
        for export in selection["standard_exports"].as_array().unwrap() {
            assert_eq!(keys(export), BTreeSet::from(["module", "status"]));
        }
        for surface in selection["inventory_surfaces"].as_array().unwrap() {
            assert_eq!(keys(surface), BTreeSet::from(["kind", "module", "ordinal"]));
        }
        for tuple in selection["tuples"].as_array().unwrap() {
            assert_eq!(
                keys(tuple),
                BTreeSet::from([
                    "authority",
                    "count",
                    "inventory_matches",
                    "module",
                    "request",
                    "result",
                    "rv",
                    "table_match"
                ])
            );
            assert_eq!(
                keys(&tuple["request"]),
                BTreeSet::from(["flags", "name", "version"])
            );
            if !tuple["result"].is_null() {
                assert_eq!(
                    keys(&tuple["result"]),
                    BTreeSet::from(["flags", "name", "version"])
                );
            }
            let matches = tuple["inventory_matches"].as_array().unwrap();
            assert_eq!(tuple["table_match"], !matches.is_empty());
            assert!(tuple["count"].as_u64().unwrap() >= 1);
            for matched in matches {
                let surface = matched["surface"].as_u64().unwrap() as usize;
                assert!(surface < selection["inventory_surfaces"].as_array().unwrap().len());
                assert_eq!(
                    selection["inventory_surfaces"][surface]["module"],
                    tuple["module"]
                );
            }
        }
        assert_eq!(
            keys(&selection["tuples"][7]["inventory_matches"][0]),
            BTreeSet::from(["name_agrees", "surface", "version_agrees"])
        );
        assert_eq!(
            selection["providers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["coverage"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "observed",
                "observed_uncovered",
                "absent_covered",
                "absent_uncovered"
            ]
        );
        assert_eq!(
            selection["standard_exports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["status"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "present",
                "legacy_absent",
                "required_absent",
                "outside_module",
                "unresolved"
            ]
        );
        assert_eq!(
            selection["inventory_surfaces"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["kind"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["legacy", "interface"]
        );
        assert_eq!(
            selection["tuples"].as_array().unwrap()[..4]
                .iter()
                .map(|row| row["request"]["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["null", "exact_standard", "other", "unreadable"]
        );
        assert_eq!(
            selection["tuples"].as_array().unwrap()[..7]
                .iter()
                .map(|row| row["request"]["version"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "null",
                "unreadable",
                "v2_40",
                "v3_0",
                "v3_1",
                "v3_2",
                "other"
            ]
        );
        assert_eq!(selection["tuples"][7]["authority"], "inventory");
        assert_eq!(selection["tuples"][8]["authority"], "selection_count_only");
        assert_eq!(selection["tuples"][2]["result"], serde_json::Value::Null);
        assert_eq!(selection["tuples"][2]["authority"], "none");
        for (index, tuple) in selection["tuples"].as_array().unwrap().iter().enumerate() {
            assert_eq!(tuple["result"].is_null(), tuple["rv"] != 0, "tuple {index}");
        }
        assert_eq!(selection["tuples"][0]["count"], u64::MAX);
        assert_eq!(
            selection,
            &trace_evidence_object(&ev)["interface_selection"],
            "profile and terminal trace must serialize identical selection evidence"
        );
    }
    #[test]
    fn metrics_completeness_ignores_hidden_selection_state() {
        let mut baseline = evidence();
        baseline.verdict_with_selection(false);
        let expected = baseline.completeness;
        let expected_json = json(&reports_fixture(), &baseline, &capture_fixture());
        baseline.interface_selection.selection_truncated = true;
        baseline
            .interface_selection
            .providers
            .push(SelectionProvider {
                module: 0,
                coverage: "absent_uncovered",
            });
        baseline.verdict_with_selection(false);
        assert_eq!(baseline.completeness, expected);
        assert_eq!(
            json(&reports_fixture(), &baseline, &capture_fixture()),
            expected_json,
            "selection-only state must not change metrics output or verdict"
        );
        assert!(
            json(&reports_fixture(), &baseline, &capture_fixture())["evidence"]
                .get("interface_selection")
                .is_none()
        );
        baseline.verdict_with_selection(true);
        assert_eq!(baseline.completeness, "PARTIAL");
    }
    /// v0.7.2 metrics disclosure: a metrics run with short-lived
    /// descendant gaps must not read as COMPLETE — the metrics
    /// verdict gates on the gap count (selection state stays
    /// blind), and the coverage line splits the count. A metrics
    /// run with no gaps stays COMPLETE-eligible.
    #[test]
    fn metrics_verdict_gates_on_descendant_gaps() {
        let mut quiet = evidence();
        quiet.verdict_with_selection(false);
        assert_eq!(quiet.completeness, "COMPLETE");
        assert!(
            !quiet
                .gap_classes
                .observation
                .causes
                .contains(&"pid_descendant_gaps"),
            "{:?}",
            quiet.gap_classes.observation.causes
        );
        let mut gapped = evidence();
        gapped.pid_descendant_gaps = 2;
        gapped.pid_descendant_gaps_admitted = 1;
        gapped.verdict_with_selection(false);
        assert_eq!(gapped.completeness, "PARTIAL");
        assert!(
            gapped
                .gap_classes
                .observation
                .causes
                .contains(&"pid_descendant_gaps"),
            "{:?}",
            gapped.gap_classes.observation.causes
        );
        let line = coverage_line(&gapped, false);
        assert!(
            line.contains("2 short-lived process gaps (1 seen after start, 1 never seen)"),
            "{line}"
        );
    }
    /// v0.7.2 metrics disclosure: the metrics short-lived scope row
    /// names itself in the default CLI coverage line with its count,
    /// beside the gap split — never silent, never a bare count.
    #[test]
    fn metrics_short_lived_scope_row_names_itself_in_the_coverage_line() {
        let reason = METRICS_SHORT_LIVED_REASON;
        let mut ev = evidence();
        ev.pid_descendant_gaps = 3;
        ev.skipped = vec![SkippedOut {
            name: METRICS_SHORT_LIVED_SUBJECT.into(),
            reason: reason.into(),
        }];
        ev.verdict_with_selection(false);
        assert_eq!(ev.completeness, "PARTIAL");
        assert!(
            ev.gap_classes.observation.causes.contains(&"skipped"),
            "{:?}",
            ev.gap_classes.observation.causes
        );
        let line = coverage_line(&ev, false);
        assert!(line.contains(reason), "{line}");
        assert!(line.contains("3 short-lived process gaps"), "{line}");
        assert!(
            !line.contains("function skipped"),
            "the named row is not a skipped function: {line}"
        );
    }
    fn discovered_fixture() -> DiscoveredModule {
        let sha = "11".repeat(32);
        DiscoveredModule {
            id: ModuleId(0),
            admission_class: None,
            dev: (8, 1),
            ino: 11,
            sha256: Some(sha.clone()),
            path: "/opt/p11.so".into(),
            build_id: Some("aabb".into()),
            layer: None,
            objects: vec![ObjectSummary {
                dev: (8, 1),
                ino: 11,
                sha256: Some(sha),
                path: "/opt/p11.so".into(),
                build_id: Some("aabb".into()),
                identity_source: "mountinfo",
                note: None,
                sources: vec!["scan"],
            }],
            sources: vec!["scan"],
            corroborated: false,
            corroboration: vec!["single_source"],
            watch: None,
            attached_at_ns: None,
            unobserved_windows: None,
            coverage_retired_folded: None,
            first_attached_at_ns: None,
            first_attach_points: None,
            first_loaded_by: None,
            tables: vec![crate::plan::TableSummary {
                version: (2, 40),
                entries: 68,
                source: "scan",
                file_offset: None,
                linkage: "heuristic",
                exports_agreeing: Some(0),
            }],
            interfaces: 1,
            skipped: vec![],
        }
    }
    /// A learned module carries who loaded it first and how many loads ran
    /// before staging: exe path plus the missed-load count, no pid, no
    /// address, no file bytes.
    #[test]
    fn learned_module_carries_first_loader_without_addresses() {
        let mut module = discovered_fixture();
        module.first_loaded_by = Some(FirstLoadedBy {
            exe: Some("/usr/bin/pkcs11-tool".to_string()),
            exe_unknown_reason: None,
            pre_attach_loads: 1,
        });
        let json = serde_json::to_value(&module).unwrap();
        assert_eq!(
            json["first_loaded_by"]["exe"],
            serde_json::json!("/usr/bin/pkcs11-tool")
        );
        assert_eq!(
            json["first_loaded_by"]["pre_attach_loads"],
            serde_json::json!(1)
        );
        assert!(json["first_loaded_by"]["exe_unknown_reason"].is_null());
        let text = serde_json::to_string(&json["first_loaded_by"]).unwrap();
        assert!(!text.contains("pid"), "{text}");
        assert!(!text.contains("0x"), "{text}");
        let mut unknown = discovered_fixture();
        unknown.first_loaded_by = Some(FirstLoadedBy {
            exe: None,
            exe_unknown_reason: Some("loader exe link unreadable"),
            pre_attach_loads: 2,
        });
        let json = serde_json::to_value(&unknown).unwrap();
        assert!(json["first_loaded_by"]["exe"].is_null());
        assert_eq!(
            json["first_loaded_by"]["exe_unknown_reason"],
            serde_json::json!("loader exe link unreadable")
        );
        let plain = discovered_fixture();
        assert!(
            serde_json::to_value(&plain)
                .unwrap()
                .get("first_loaded_by")
                .is_none(),
            "ordinary modules carry no key"
        );
    }
    /// Learned gaps project under their own subject with their eight
    /// finite reasons; anything else under the subject still redacts to
    /// the generic discovery pair, and no path, pid, or executable ever
    /// reaches output through the row.
    #[test]
    fn learned_gaps_project_named_without_target_data() {
        for reason in [
            LEARNED_FIRST_RUN_REASON,
            LEARNED_OVERFLOW_REASON,
            LEARNED_CAP_REASON,
            LEARNED_UNAVAILABLE_REASON,
            LEARNED_REPLACED_DELETED_REASON,
            LEARNED_DISABLED_REASON,
            LEARNED_MOUNT_NAMESPACE_REASON,
            LEARNED_UNMARKED_REASON,
        ] {
            let projected = capture_skipped_out(&Skipped {
                subject: LEARNED_SKIP_SUBJECT.into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, LEARNED_SKIP_SUBJECT);
            assert_eq!(projected.reason, *reason);
        }
        assert!(
            LEARNED_CAP_REASON.contains("32"),
            "the cap names which limit was hit: {LEARNED_CAP_REASON}"
        );
        for reason in [
            "provider /opt/vendor/libx.so was first seen loaded by /usr/bin/pkcs11-tool; its earlier calls were not observed",
            "file learning is unavailable: fanotify_init failed (os error 1)",
        ] {
            let projected = capture_skipped_out(&Skipped {
                subject: LEARNED_SKIP_SUBJECT.into(),
                reason: reason.into(),
            });
            assert_eq!(projected.name, "discovery subject", "{reason}");
            assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{reason}");
            let json = serde_json::to_string(&projected).unwrap();
            assert!(!json.contains("/opt/vendor/libx.so"), "{json}");
            assert!(!json.contains("pkcs11-tool"), "{json}");
            assert!(!json.contains("os error"), "{json}");
        }
    }
    /// v0.7.2 metrics disclosure: the metrics short-lived scope row
    /// projects under its own subject with its one finite reason;
    /// anything else under the subject still redacts to the generic
    /// discovery pair, and the finite reason never reaches output
    /// under a foreign subject.
    #[test]
    fn metrics_short_lived_scope_row_projects_named_without_target_data() {
        let subject = METRICS_SHORT_LIVED_SUBJECT;
        let reason = METRICS_SHORT_LIVED_REASON;
        let projected = capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(projected.name, subject);
        assert_eq!(projected.reason, reason);
        for lookalike in [
            "providers loaded only by short-lived processes are not attached in metrics mode (no file learning): /opt/vendor/libx.so",
            "file learning was unavailable; short-lived first loads of new provider files were not learned",
        ] {
            let projected = capture_skipped_out(&Skipped {
                subject: subject.into(),
                reason: lookalike.into(),
            });
            assert_eq!(projected.name, "discovery subject", "{lookalike}");
            assert_eq!(projected.reason, DISCOVERY_UNAVAILABLE, "{lookalike}");
            let json = serde_json::to_string(&projected).unwrap();
            assert!(!json.contains("/opt/vendor/libx.so"), "{json}");
        }
        let smuggled = capture_skipped_out(&Skipped {
            subject: "C_Sign".into(),
            reason: reason.into(),
        });
        assert_eq!(smuggled.name, "C_Sign");
        assert_eq!(smuggled.reason, ENTRY_UNAVAILABLE);
    }
    /// v0.7.2 metrics disclosure: the metrics-lane evidence base
    /// carries the in-engine descendant-gap, rebuild-gap,
    /// member-stop and learned-file counts, mirroring the profile
    /// builder — a metrics run with short-lived gaps publishes the
    /// counts instead of dropping them.
    #[test]
    fn metrics_evidence_base_carries_gap_and_learned_counts() {
        let mut ev = evidence();
        ev.pid_descendant_gaps = 7;
        ev.pid_descendant_gaps_admitted = 2;
        ev.member_stop_attached = 3;
        ev.member_stop_unattached = 1;
        ev.multi_rebuild_gaps = 5;
        ev.learned_staged_files = 11;
        ev.learned_event_loss = 13;
        ev.learned_cap_skipped = 17;
        ev.learned_proof_gaps = 19;
        let base = metrics_evidence_base_value(&ev);
        for (key, want) in [
            ("pid_descendant_gaps", 7),
            ("pid_descendant_gaps_admitted", 2),
            ("member_stop_attached", 3),
            ("member_stop_unattached", 1),
            ("multi_rebuild_gaps", 5),
            ("learned_staged_files", 11),
            ("learned_event_loss", 13),
            ("learned_cap_skipped", 17),
            ("learned_proof_gaps", 19),
        ] {
            assert_eq!(base[key], want, "{key}");
        }
        assert!(base.get("interface_selection").is_none());
        assert!(base.get("attach_mechanisms").is_none());
    }
    fn reports_fixture() -> Vec<SlotReport> {
        let mut r = report("C_Sign", 1, 0, false);
        r.module = Some(crate::plan::ModuleId(0));
        vec![r]
    }
    #[test]
    fn functions_out_attributes_a_holey_stable_module_id_to_its_module() {
        let mut b = discovered_fixture();
        b.id = ModuleId(1);
        b.ino = 22;
        b.path = "/opt/b.so".into();
        let mut c = discovered_fixture();
        c.id = ModuleId(2);
        c.ino = 33;
        c.path = "/opt/c.so".into();
        let mut report = report("C_Sign", 1, 0, false);
        report.module = Some(crate::plan::ModuleId(1));
        let out = functions_out(&[report], &[b, c], &std::collections::BTreeSet::new());
        assert_eq!(out[0].module.as_ref().unwrap().ino, 22);
    }
    /// WU-15 round 2: an Initialize row whose completed calls all returned
    /// CKR_OK reports `ok` with the potential-provider likelihood.
    #[test]
    fn initialize_row_with_ok_returns_reports_ok_and_potential_provider() {
        let mut row = report("C_Initialize", 3, 0, false);
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 3);
        let ev = evidence();
        let state = state_fixture();
        let profile = profile_json(
            &[row],
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
        );
        assert_eq!(
            profile["functions"][0]["initialization"],
            serde_json::json!({"outcome": "ok", "potential_provider": true})
        );
    }
    /// The ALREADY class is its own outcome, and it still evidences a
    /// responding Cryptoki: the likelihood is present.
    #[test]
    fn initialize_row_with_already_returns_reports_already_and_potential_provider() {
        let mut row = report("C_Initialize", 2, 0, false);
        row.rv_counts
            .insert(pkcs11_types::CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 2);
        let ev = evidence();
        let state = state_fixture();
        let profile = profile_json(
            &[row],
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
        );
        assert_eq!(
            profile["functions"][0]["initialization"],
            serde_json::json!({"outcome": "already_initialized", "potential_provider": true})
        );
    }
    /// Error-only rows report `error` with no likelihood key: one error RV,
    /// two distinct error RVs (still one class, never `mixed`), and a
    /// PENDING-only row (a non-success return for a synchronous lifecycle
    /// call; the outcome vocabulary has no pending word, and the row
    /// evidenced no successful initialization).
    #[test]
    fn initialize_row_with_errors_only_reports_error_without_potential() {
        use pkcs11_types::CkRv;
        for rvs in [
            vec![(CkRv::GENERAL_ERROR.0, 4)],
            vec![(CkRv::GENERAL_ERROR.0, 2), (CkRv::DEVICE_ERROR.0, 1)],
            vec![(CkRv::PENDING.0, 2)],
        ] {
            let mut row = report("C_Initialize", 4, 0, false);
            row.rv_counts = rvs.into_iter().collect();
            let ev = evidence();
            let state = state_fixture();
            let profile = profile_json(
                &[row],
                VersionedEvidence::wrap(&ev),
                &state,
                &capture_fixture(),
            );
            assert_eq!(
                profile["functions"][0]["initialization"],
                serde_json::json!({"outcome": "error"}),
            );
        }
    }
    /// More than one outcome class over the row's completed calls is
    /// `mixed`. Every mixed pair contains `ok` or `already_initialized`
    /// (a lone `error` class cannot mix with itself), so the likelihood
    /// is always present.
    #[test]
    fn initialize_row_with_mixed_classes_reports_mixed() {
        use pkcs11_types::CkRv;
        for rvs in [
            vec![(CkRv::OK.0, 1), (CkRv::GENERAL_ERROR.0, 1)],
            vec![
                (CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 2),
                (CkRv::GENERAL_ERROR.0, 1),
            ],
            vec![(CkRv::OK.0, 1), (CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 1)],
        ] {
            let mut row = report("C_Initialize", 2, 0, false);
            row.rv_counts = rvs.into_iter().collect();
            let ev = evidence();
            let state = state_fixture();
            let profile = profile_json(
                &[row],
                VersionedEvidence::wrap(&ev),
                &state,
                &capture_fixture(),
            );
            assert_eq!(
                profile["functions"][0]["initialization"],
                serde_json::json!({"outcome": "mixed", "potential_provider": true}),
            );
        }
    }
    /// No completed-call evidence, no claim: an idle row, a row whose only
    /// RV entry carries a zero count, and a row with lost RV detail
    /// (`calls > 0` but empty `rv_counts`) all omit the object. The claim
    /// derives only from `rv_counts`, never from `calls`.
    #[test]
    fn initialize_row_without_completed_calls_omits_initialization() {
        let ev = evidence();
        let state = state_fixture();
        let idle = report("C_Initialize", 0, 0, false);
        let profile = profile_json(
            std::slice::from_ref(&idle),
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
        );
        assert!(
            profile["functions"][0].get("initialization").is_none(),
            "idle row must omit the claim: {}",
            profile["functions"][0]
        );
        let mut zeroed = report("C_Initialize", 0, 0, false);
        zeroed.rv_counts.insert(pkcs11_types::CkRv::OK.0, 0);
        let metrics = json(std::slice::from_ref(&zeroed), &ev, &capture_fixture());
        assert!(
            metrics["functions"][0].get("initialization").is_none(),
            "zero-count RVs assert nothing observed: {}",
            metrics["functions"][0]
        );
        let lost = report("C_Initialize", 3, 0, false);
        let metrics = json(std::slice::from_ref(&lost), &ev, &capture_fixture());
        assert!(
            metrics["functions"][0].get("initialization").is_none(),
            "calls without RV detail stay unknown: {}",
            metrics["functions"][0]
        );
    }
    /// Only rows that name exactly `C_Initialize` carry the claim, however
    /// successful their own calls were.
    #[test]
    fn non_initialize_row_omits_initialization() {
        let ev = evidence();
        let state = state_fixture();
        for name in ["C_Sign", "unknown", "c_initialize"] {
            let mut row = report(name, 5, 0, false);
            row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 5);
            let profile = profile_json(
                std::slice::from_ref(&row),
                VersionedEvidence::wrap(&ev),
                &state,
                &capture_fixture(),
            );
            assert!(
                profile["functions"][0].get("initialization").is_none(),
                "{name} must omit the claim: {}",
                profile["functions"][0]
            );
        }
    }
    /// The claim renders identically in the metrics lane and under every
    /// counter mode: one shared row builder feeds both lanes, and the
    /// counter mode only selects the timing shape beside it.
    #[test]
    fn initialization_claim_renders_in_metrics_lane_and_all_counter_modes() {
        let ev = evidence();
        let state = state_fixture();
        for mode in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            let mut row = report("C_Initialize", 2, 0, false);
            row.mode = mode;
            row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 2);
            let wanted = serde_json::json!({"outcome": "ok", "potential_provider": true});
            let metrics = json(std::slice::from_ref(&row), &ev, &capture_fixture());
            assert_eq!(
                metrics["functions"][0]["initialization"], wanted,
                "{mode:?}"
            );
            let profile = profile_json(
                std::slice::from_ref(&row),
                VersionedEvidence::wrap(&ev),
                &state,
                &capture_fixture(),
            );
            assert_eq!(
                profile["functions"][0]["initialization"], wanted,
                "{mode:?}"
            );
        }
    }
    /// The claim is row-scoped: an aliased row that names `C_Initialize`
    /// among its names reports the row's own outcomes (aliased counts are
    /// never split into guessed per-name shares).
    #[test]
    fn initialize_claim_covers_aliased_rows_by_row_outcomes() {
        let mut row = report("C_Initialize", 2, 0, true);
        row.names.push("C_GetFunctionList".into());
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 2);
        let ev = evidence();
        let state = state_fixture();
        let profile = profile_json(
            &[row],
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
        );
        assert_eq!(
            profile["functions"][0]["initialization"],
            serde_json::json!({"outcome": "ok", "potential_provider": true})
        );
    }

    /// The live function table marks qualifying Initialize rows with the
    /// same outcome and likelihood words the JSON row carries; other rows
    /// and rows without completed calls carry no marker.
    #[test]
    fn live_view_marks_initialize_rows_with_outcome_and_potential() {
        use pkcs11_types::CkRv;
        let mut ok = report("C_Initialize", 2, 0, false);
        ok.rv_counts.insert(CkRv::OK.0, 2);
        let mut already = report("C_Initialize", 1, 0, false);
        already
            .rv_counts
            .insert(CkRv::CRYPTOKI_ALREADY_INITIALIZED.0, 1);
        let mut error = report("C_Initialize", 1, 0, false);
        error.rv_counts.insert(CkRv::GENERAL_ERROR.0, 1);
        let mut mixed = report("C_Initialize", 2, 0, false);
        mixed.rv_counts.insert(CkRv::OK.0, 1);
        mixed.rv_counts.insert(CkRv::GENERAL_ERROR.0, 1);
        let mut other = report("C_Sign", 5, 0, false);
        other.rv_counts.insert(CkRv::OK.0, 5);
        let uncompleted = report("C_Initialize", 0, 1, false);
        let mut ev = evidence();
        ev.verdict();
        let out = live(
            &[ok, already, error, mixed, other, uncompleted],
            &ev,
            Duration::from_secs(65),
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        let init_lines: Vec<&str> = out
            .lines()
            .filter(|line| line.contains("C_Initialize"))
            .collect();
        assert_eq!(init_lines.len(), 5, "{out}");
        for marker in ["[init: ok]", "[init: already_initialized]", "[init: mixed]"] {
            assert!(
                init_lines.iter().any(|line| line.contains(marker)),
                "missing {marker} in:\n{out}"
            );
        }
        assert!(
            !out.contains("potential provider"),
            "no row claims a provider: {out}"
        );
        let error_line = init_lines
            .iter()
            .find(|line| line.contains("[init: error]"))
            .expect("error row carries [init: error]");
        assert!(
            !error_line.contains("potential provider"),
            "error row must not claim the likelihood: {error_line}"
        );
        let sign_line = out
            .lines()
            .find(|line| line.contains("C_Sign"))
            .expect("C_Sign row renders");
        assert!(
            !sign_line.contains("[init:"),
            "non-Initialize row must carry no marker: {sign_line}"
        );
        let unmarked = init_lines
            .iter()
            .filter(|line| !line.contains("[init:"))
            .count();
        assert_eq!(unmarked, 1, "only the in-flight row lacks a marker:\n{out}");
    }
    fn state_fixture() -> crate::semantics::State {
        crate::semantics::State::with_policy(&empty_plan(), CapturePolicy::Allowlisted)
    }
    fn capture_fixture() -> CaptureMeta<'static> {
        CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::Allowlisted,
            scope: "pid",
            caller: Some(CaptureCaller {
                exe: Some("/opt/target/harness".to_string()),
                exe_unknown_reason: None,
                exe_id: None,
                exec_to_exe: None,
            }),
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        }
    }
    #[test]
    fn capture_skip_records_exclude_private_subjects_and_reasons_from_profile_and_metrics() {
        use crate::discovery::scan::Skipped;
        let skips = [
            Skipped {
                subject: "/private/SUBJECT_PATH_SENTINEL".into(),
                reason: "mapped /private/REASON_PATH_SENTINEL could not be read".into(),
            },
            Skipped {
                subject: "pid 424242991".into(),
                reason: "scanning pid 424242992: /proc/424242992/maps: ERROR_CHAIN_SENTINEL"
                    .into(),
            },
            Skipped {
                subject: "/sys/fs/cgroup/CGROUP_SUBJECT_SENTINEL.scope".into(),
                reason: "cgroup /sys/fs/cgroup/CGROUP_REASON_SENTINEL.scope failed".into(),
            },
            Skipped {
                subject: "C_Sign".into(),
                reason: "/private/ENTRY_REASON_SENTINEL.so was not pinned".into(),
            },
            Skipped {
                subject: "/private/OVERLAY_SUBJECT_SENTINEL.so".into(),
                reason: "mapping OVERLAY_KEY_SENTINEL was collapsed by the overlayfs + inode metadata + SHA-256 heuristic, which cannot prove physical identity across overlay instances; /private/OVERLAY_REASON_SENTINEL.so would not be probed".into(),
            },
            Skipped {
                subject: "discovery subject".into(),
                reason: crate::discovery::identity::AMBIGUOUS_REASON.into(),
            },
        ];
        let mut ev = evidence();
        ev.skipped = skips.iter().map(capture_skipped_out).collect();
        ev.verdict();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        let expected = [
            ("discovery subject", "discovery unavailable"),
            ("discovery subject", "discovery unavailable"),
            ("discovery subject", "discovery unavailable"),
            ("C_Sign", "function entry unavailable"),
            (
                "discovery subject",
                "shared-overlay physical identity is uncertain; a distinct byte-identical instance may be unobserved",
            ),
            (
                "discovery subject",
                "physical identity is ambiguous; the collision group was not attached",
            ),
        ];
        for document in [profile, metrics] {
            let records = document["evidence"]["skipped"].as_array().unwrap();
            let actual: Vec<(&str, &str)> = records
                .iter()
                .map(|item| {
                    (
                        item["name"].as_str().unwrap(),
                        item["reason"].as_str().unwrap(),
                    )
                })
                .collect();
            assert_eq!(actual, expected);
            let rendered = serde_json::to_string(&document).unwrap();
            for sentinel in [
                "SUBJECT_PATH_SENTINEL",
                "REASON_PATH_SENTINEL",
                "424242991",
                "424242992",
                "ERROR_CHAIN_SENTINEL",
                "CGROUP_SUBJECT_SENTINEL",
                "CGROUP_REASON_SENTINEL",
                "ENTRY_REASON_SENTINEL",
                "OVERLAY_KEY_SENTINEL",
                "OVERLAY_SUBJECT_SENTINEL",
                "OVERLAY_REASON_SENTINEL",
            ] {
                assert!(
                    !rendered.contains(sentinel),
                    "leaked {sentinel}: {rendered}"
                );
            }
        }
    }
    #[test]
    fn clean_capture_is_complete() {
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
    }

    /// Review answer (a) / F-1: a capture whose only gate is withheld
    /// names/semantics is `attribution_only`, never `concrete_gap`; any
    /// observation loss is `concrete_gap`; `completeness` stays PARTIAL for
    /// both. The inputs that drive it are published.
    #[test]
    fn withheld_attribution_alone_is_not_a_concrete_gap() {
        for (label, mutate) in [
            (
                "semantic_unverified_slots",
                (|ev: &mut Evidence| ev.semantic_unverified_slots = 68) as fn(&mut Evidence),
            ),
            ("aliased", |ev| {
                ev.aliased = vec![vec!["C_A".into(), "C_B".into()]]
            }),
            ("module_unresolved_slots", |ev| {
                ev.module_unresolved_slots = 1
            }),
            ("unregistered_mechanisms", |ev| {
                ev.unregistered_mechanisms = 1
            }),
            ("unpublished_mechanisms", |ev| ev.unpublished_mechanisms = 1),
        ] {
            let mut ev = evidence();
            mutate(&mut ev);
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL", "{label}");
            assert_eq!(ev.verdict_detail, "attribution_only", "{label}");
            ev.mark_terminal_drain_unproven();
            assert_eq!(
                ev.verdict_detail, "attribution_only",
                "{label} after the seal"
            );
        }
        for (label, mutate) in [
            (
                "event_loss",
                (|ev: &mut Evidence| ev.event_loss = 1) as fn(&mut Evidence),
            ),
            ("in_flight_at_end", |ev| ev.in_flight_at_end = 1),
            ("unprotected_live_windows", |ev| {
                ev.unprotected_live_windows = 1
            }),
            ("pending_at_end", |ev| ev.pending_at_end = 1),
        ] {
            let mut ev = evidence();
            ev.semantic_unverified_slots = 68;
            mutate(&mut ev);
            ev.verdict();
            assert_eq!(ev.verdict_detail, "concrete_gap", "{label}");
        }
        let mut ev = evidence();
        ev.semantic_unverified_slots = 68;
        ev.unprotected_live_windows = 1;
        ev.module_unresolved_slots = 2;
        ev.verdict();
        let value = serde_json::to_value(&ev).unwrap();
        assert_eq!(value["semantic_unverified_slots"], 68);
        assert_eq!(value["unprotected_live_windows"], 1);
        assert_eq!(value["module_unresolved_slots"], 2);
    }

    /// `gap_classes` names every contributing counter in its one class.
    #[test]
    fn gap_classes_name_every_contributing_counter() {
        let mut ev = evidence();
        ev.semantic_unverified_slots = 68;
        ev.event_loss = 2;
        ev.state_reconciliations = 1;
        ev.in_flight_at_end = 3;
        ev.verdict();
        assert_eq!(
            serde_json::to_value(&ev).unwrap()["gap_classes"],
            serde_json::json!({
                "observation": {"status": "lossy", "causes": ["in_flight_at_end", "event_loss"]},
                "attribution": {"status": "withheld", "causes": ["semantic_unverified_slots"]},
                "semantics": {"status": "degraded", "causes": ["state_reconciliations"]},
                "open_calls": 3,
                "settlement": "unproven",
                "stdout_data_sink": false,
            })
        );
        // Every slot count-only and nothing degraded: semantics do not apply.
        let mut ev = evidence();
        ev.semantic_unverified_slots = ev.slots;
        ev.verdict();
        assert_eq!(ev.gap_classes.semantics.status, "not_applicable");
        assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
    }

    /// DR-K8S-1/2: an observer outside the initial PID namespace cannot
    /// resolve the kernel's PIDs, so its live discovery is unproven and the
    /// observation is never exact — the cause names it, the line says why,
    /// and the evidence names both numberings.
    #[test]
    fn an_observer_outside_the_initial_pid_namespace_is_never_exact() {
        use crate::pidns::{ObserverPidNs, PidNamespaceEvidence, PidNumbering, ProcView};
        let mut clean = evidence();
        clean.verdict();
        assert!(clean.gap_classes.observation.causes.is_empty());
        assert_eq!(
            serde_json::to_value(&clean).unwrap()["pid_namespace"],
            serde_json::json!({"observer": "initial", "kernel_pids": "initial", "proc_pids": "observer"})
        );
        for observer in [ObserverPidNs::Nested, ObserverPidNs::Unknown("x".into())] {
            let mut ev = evidence();
            ev.pid_namespace = PidNamespaceEvidence::of(&PidNumbering {
                observer: observer.clone(),
                proc_view: ProcView::Own,
            });
            ev.verdict();
            assert_eq!(ev.gap_classes.observation.status, "lossy", "{observer:?}");
            assert_eq!(ev.gap_classes.observation.causes, ["pid_namespace"]);
            assert_eq!(ev.completeness, "PARTIAL");
            assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
            assert_eq!(
                serde_json::to_value(&ev).unwrap()["pid_namespace"]["observer"],
                observer.label()
            );
            let reasons = verdict_reasons(&ev, false);
            assert!(
                reasons.contains(&format!(
                    "calls may be missing (observer PID namespace {}",
                    observer.label()
                )),
                "{reasons}"
            );
        }
    }

    /// `docker run` without `--pid=host`: when the evidence says the
    /// observer saw only its own container, the `pid_namespace` gap in
    /// the report names the container-only view and its remedy — the
    /// same plain words as the start warning. Without the flag the
    /// gap text stays exactly what it was.
    #[test]
    fn a_container_only_view_is_named_in_the_report_gap() {
        use crate::pidns::{PidNamespaceEvidence, PidNumbering};
        let mut ev = evidence();
        ev.pid_namespace = PidNamespaceEvidence::of(&PidNumbering {
            observer: crate::pidns::ObserverPidNs::Nested,
            proc_view: crate::pidns::ProcView::Own,
        });
        ev.container_only_view = true;
        ev.verdict();
        assert_eq!(ev.gap_classes.observation.causes, ["pid_namespace"]);
        let reasons = verdict_reasons(&ev, false);
        assert!(
            reasons.contains("only this container is visible"),
            "{reasons}"
        );
        assert!(reasons.contains("--pid=host"), "{reasons}");
        // The flag is render-only: never serialized, never a new cause.
        let value = serde_json::to_value(&ev).unwrap();
        assert!(value.get("container_only_view").is_none(), "{value}");
        let mut plain = evidence();
        plain.pid_namespace = ev.pid_namespace;
        plain.verdict();
        let reasons = verdict_reasons(&plain, false);
        assert!(!reasons.contains("only this container"), "{reasons}");
    }
    /// M1 (review): an initial observer reading another namespace's /proc
    /// (`nsenter -m` without `-p`) is the cause `proc_namespace_mismatch`;
    /// a nested observer on a stale host /proc carries both causes.
    #[test]
    fn a_foreign_proc_is_never_exact_either() {
        use crate::pidns::{ObserverPidNs, PidNamespaceEvidence, PidNumbering, ProcView};
        for (observer, causes) in [
            (ObserverPidNs::Initial, vec!["proc_namespace_mismatch"]),
            (
                ObserverPidNs::Nested,
                vec!["pid_namespace", "proc_namespace_mismatch"],
            ),
        ] {
            let mut ev = evidence();
            ev.pid_namespace = PidNamespaceEvidence::of(&PidNumbering {
                observer,
                proc_view: ProcView::Foreign("/proc/self: gone".into()),
            });
            ev.verdict();
            assert_eq!(ev.gap_classes.observation.status, "lossy");
            assert_eq!(ev.gap_classes.observation.causes, causes);
            assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
            assert_eq!(
                serde_json::to_value(&ev).unwrap()["pid_namespace"]["proc_pids"],
                "foreign"
            );
            assert!(verdict_reasons(&ev, false).contains("process numbering is foreign"));
        }
    }
    /// A NULL function-table entry cannot be called, so no call is missed
    /// through it: the published skip is a fact, not an observation gap.
    #[test]
    fn a_null_table_entry_is_not_an_observation_loss() {
        let mut ev = evidence();
        ev.skipped = vec![SkippedOut {
            name: "C_GetFunctionStatus".into(),
            reason: "null pointer".into(),
        }];
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        ev.mark_terminal_drain_unproven();
        assert_eq!(ev.verdict_detail, "clean_but_unproven");
        let mut ev = evidence();
        ev.skipped = vec![SkippedOut {
            name: "C_Sign".into(),
            reason: ENTRY_UNAVAILABLE.into(),
        }];
        ev.verdict();
        assert_eq!(ev.verdict_detail, "concrete_gap");
    }
    #[test]
    fn unverified_semantic_authority_alone_forces_partial() {
        let mut ev = evidence();
        ev.semantic_unverified_slots = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let output = live(
            &reports_fixture(),
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(
            output.contains(
                "coverage: partial - counts complete; function names follow the standard PKCS#11 table"
            ),
            "{output}"
        );
    }
    /// Task 1.3 mislabel guard: an admitted scan table carries (file_offset,
    /// entry count, linkage kind) from plan into evidence, and a heuristic
    /// table with no linkage is named `unknown` — never the PKCS#11 label its
    /// ordinals suggest. Only a linkage-or-manifest-authorized table keeps
    /// `function_name` names.
    #[test]
    fn admitted_tables_carry_provenance_and_unlinked_tables_are_unknown() {
        use crate::discovery::identity::ReconciledModule;
        use crate::discovery::scan::{ScannedEntry, ScannedInterface, ScannedModule, ScannedTable};
        use crate::process::{MountNamespaceId, ProcessViewId};
        use p11scope_manifest::maps::{Device, ObjectKey};
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 42,
        };
        let entry = |name: &'static str, file_offset: u64| ScannedEntry {
            name,
            object: key,
            object_path: "/opt/p11.so".into(),
            file_offset,
        };
        let object = crate::plan::TEST_PINNED_OBJECT;
        let plan = crate::plan::build_from_reconciled_modules(&[ReconciledModule {
            exports: Default::default(),
            getter_present: false,
            witness_fault: false,
            object,
            entry_objects: vec![vec![object, object], vec![object]],
            forward_verified: vec![vec![false, false], vec![false]],
            scanned: ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: ProcessViewId(0),
                mount_namespace: MountNamespaceId {
                    device: 1,
                    inode: 1,
                },
                key,
                path: "/opt/p11.so".into(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
                exports: vec!["C_GetFunctionList".into()],
                tables: vec![
                    ScannedTable {
                        version: (2, 40),
                        walk: "full",
                        entries: vec![entry("C_Sign", 0x10), entry("C_Verify", 0x18)],
                        null_entries: vec!["C_GetFunctionStatus"],
                        unpinned: vec![],
                        address: 0x7000,
                        file_offset: Some(0x100),
                        live_return: false,
                        manifest_supported: false,
                        extension_impossible: false,
                    },
                    ScannedTable {
                        version: (2, 40),
                        walk: "full",
                        entries: vec![entry("C_Encrypt", 0x20)],
                        null_entries: vec![],
                        unpinned: vec![],
                        address: 0x8000,
                        file_offset: Some(0x200),
                        live_return: false,
                        manifest_supported: false,
                        extension_impossible: false,
                    },
                ],
                interfaces: vec![ScannedInterface {
                    index: 0,
                    name_class: "exact_standard",
                    name_lossy: None,
                    name_private: Some(b"PKCS 11".to_vec()),
                    flags: 0,
                    table: Some(1),
                }],
            },
        }]);
        assert_eq!(plan.slots.len(), 3);
        let names_of = |offset: u64| {
            plan.slots
                .iter()
                .find(|slot| slot.file_offset == offset)
                .unwrap()
                .names
                .clone()
        };
        assert_eq!(names_of(0x10), ["unknown"]);
        assert_eq!(names_of(0x18), ["unknown"]);
        assert_eq!(names_of(0x20), ["C_Encrypt"]);
        let tables = &plan.modules[0].tables;
        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].file_offset, Some(0x100));
        assert_eq!(tables[0].entries, 2);
        assert_eq!(tables[0].linkage, "heuristic");
        assert_eq!(tables[1].file_offset, Some(0x200));
        assert_eq!(tables[1].entries, 1);
        assert_eq!(tables[1].linkage, "interface");
        // The null slot of the unlinked table stays a null fact without
        // claiming which function was null.
        assert!(
            plan.skipped
                .iter()
                .any(|skip| skip.subject == "unknown" && skip.reason == "null pointer"),
            "{:?}",
            plan.skipped
        );
        // Provenance reaches rendered evidence as JSON keys, not comments.
        let mut discovered = discovered_fixture();
        discovered.tables = tables.clone();
        let value = serde_json::to_value(&discovered).unwrap();
        assert_eq!(value["tables"][0]["file_offset"], 0x100);
        assert_eq!(value["tables"][0]["entries"], 2);
        assert_eq!(value["tables"][0]["linkage"], "heuristic");
        assert_eq!(value["tables"][1]["file_offset"], 0x200);
        assert_eq!(value["tables"][1]["linkage"], "interface");
    }
    #[test]
    fn scan_only_count_only_event_keeps_aggregate_output_and_no_semantic_payload() {
        use crate::discovery::identity::ReconciledModule;
        use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
        use crate::process::{MountNamespaceId, ProcessViewId};
        use p11scope_ebpf_common::{Event, SlotSemantics, bucket_of, capture};
        use p11scope_manifest::maps::{Device, ObjectKey};
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 42,
        };
        let plan = crate::plan::build_from_reconciled_modules(&[ReconciledModule {
            exports: Default::default(),
            getter_present: false,
            witness_fault: false,
            object: crate::plan::TEST_PINNED_OBJECT,
            entry_objects: vec![vec![crate::plan::TEST_PINNED_OBJECT]],
            forward_verified: vec![vec![false]],
            scanned: ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: ProcessViewId(0),
                mount_namespace: MountNamespaceId {
                    device: 1,
                    inode: 1,
                },
                key,
                path: "/opt/p11.so".into(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
                exports: vec!["C_GetFunctionList".into()],
                tables: vec![ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries: vec![ScannedEntry {
                        name: "C_OpenSession",
                        object: key,
                        object_path: "/opt/p11.so".into(),
                        file_offset: 0x10,
                    }],
                    null_entries: vec![],
                    unpinned: vec![],
                    address: 0x7000,
                    file_offset: Some(0),
                    live_return: false,
                    manifest_supported: false,
                    extension_impossible: false,
                }],
                interfaces: vec![],
            },
        }]);
        assert_eq!(plan.entries_seen, 1);
        assert_eq!(plan.slots.len(), 1);
        assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
        assert!(!plan.slots[0].semantic_authorized);
        let mut state = crate::semantics::State::with_policy(&plan, CapturePolicy::Allowlisted);
        let hostile = |index, rv| Event {
            ts_ns: index * 1_000,
            duration_ns: 100,
            pid_tgid: (100u64 << 32) | 1,
            cgroup_id: 7,
            session: 0xdead_beef,
            mechanism: 0xa11c_e000_0000_0000,
            capture: capture::MECHANISM_VALUE,
            rv,
            p0: 0xa11c_e000_0000_0001,
            p1: 0xa11c_e000_0000_0002,
            p2: 0xa11c_e000_0000_0003,
            slot: 0,
            user_type: 0xa11c_e004,
            shape: shape::GCM,
            attr_types: [0xa11c_e005; 8],
            attr_count: 8,
            attr_total: 9,
            attr_bools: 0xff,
            attr_bools_seen: 0xff,
            ..Event::default()
        };
        let events: Vec<_> = (0..25u64)
            .map(|index| {
                hostile(
                    index,
                    if index < 17 {
                        0
                    } else if index < 20 {
                        pkcs11_types::CkRv::GENERAL_ERROR.0
                    } else {
                        pkcs11_types::CkRv::PENDING.0
                    },
                )
            })
            .collect();
        let mut tracer = crate::trace::Tracer::new(&plan);
        let lines: Vec<_> = events
            .iter()
            .map(|event| tracer.on_event(event, &mut state))
            .collect();
        let mut report = report("C_OpenSession", 25, 0, false);
        report.semantic_authorized = false;
        report.module = Some(crate::plan::ModuleId(0));
        report.errors = 3;
        report.total_ns = 2_500;
        report.max_ns = 100;
        report.buckets[bucket_of(100) as usize] = 25;
        report.rv_counts.insert(0, 17);
        report
            .rv_counts
            .insert(pkcs11_types::CkRv::GENERAL_ERROR.0, 3);
        report.rv_counts.insert(pkcs11_types::CkRv::PENDING.0, 5);
        let observed_rvs =
            events
                .iter()
                .fold(std::collections::BTreeMap::new(), |mut counts, event| {
                    counts
                        .entry(event.rv)
                        .and_modify(|count: &mut u64| *count = count.saturating_add(1))
                        .or_insert(1);
                    counts
                });
        assert_eq!(report.rv_counts, observed_rvs);
        assert_eq!(
            report.errors,
            events
                .iter()
                .filter(|event| { event.rv != 0 && event.rv != pkcs11_types::CkRv::PENDING.0 })
                .count() as u64
        );
        assert_eq!(
            report.total_ns,
            events.iter().map(|event| event.duration_ns).sum::<u64>()
        );
        assert_eq!(
            report.max_ns,
            events.iter().map(|event| event.duration_ns).max().unwrap()
        );
        let mut ev = evidence();
        ev.table_entries = plan.entries_seen;
        ev.slots = plan.slots.len();
        ev.active_slots = ev.slots;
        ev.attached_probes = 2;
        ev.semantic_unverified_slots = 1;
        ev.surfaces = plan.surfaces.clone();
        let discovered = &mut ev.discovery.modules[0];
        discovered.dev = (key.device.major, key.device.minor);
        discovered.ino = key.inode;
        discovered.path = plan.modules[0].path.clone();
        discovered.objects[0].dev = discovered.dev;
        discovered.objects[0].ino = discovered.ino;
        discovered.objects[0].path = discovered.path.clone();
        discovered.tables = plan.modules[0].tables.clone();
        discovered.interfaces = plan.modules[0].interfaces;
        ev.verdict();
        assert_eq!(
            state.cgroups()[&7].calls,
            report.calls,
            "the fixture must send every aggregate call through State"
        );
        assert_eq!(state.cgroups()[&7].errors, report.errors);
        assert!(state.mechanisms().is_empty());
        assert_eq!(state.sessions(), crate::semantics::SessionStats::default());
        assert!(state.logins().is_empty());
        assert!(state.templates().is_empty());
        assert_eq!(
            ev.surfaces[0].functions, ev.table_entries,
            "the scan table, surface, and public table-entry count must agree"
        );
        assert_eq!(ev.discovery.modules[0].tables, plan.modules[0].tables);
        assert_eq!(lines.len(), report.calls as usize);
        for (event, line) in events.iter().zip(&lines) {
            let rv = match event.rv {
                0 => "CKR_OK",
                value if value == pkcs11_types::CkRv::GENERAL_ERROR.0 => "CKR_GENERAL_ERROR",
                value if value == pkcs11_types::CkRv::PENDING.0 => "CKR_PENDING",
                value => unreachable!("unexpected fixture RV {value:#x}"),
            };
            // Task 1.3: the scan-only table is unlinked, so the trace never
            // names the slot — it shows the ordinal that reached it as a
            // numbered unnamed function (review answer (c)); the counts
            // and RVs are retained unchanged, with no per-line marker
            // (the header says once that unverified calls are not
            // decoded).
            let ordinal = crate::discovery::scan::standard_ordinal("C_OpenSession").unwrap();
            assert_eq!(
                &line[15..],
                format!(
                    " Unknown executable (PID 100, TID 1) function #{ordinal} (unnamed) -> {rv} 100ns"
                ),
                "the generated trace must retain every aggregate RV without semantic payload"
            );
        }
        let profile = profile_json(
            &[report],
            VersionedEvidence::wrap(&ev),
            &state,
            &capture_fixture(),
        );
        assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
        assert_eq!(
            profile["evidence"]["discovery"][0]["sources"],
            serde_json::json!(["scan"])
        );
        let function = &profile["functions"][0];
        assert_eq!(function["calls"], 25);
        assert_eq!(function["errors"], 3);
        assert_eq!(function["pending_returns"], 5);
        assert_eq!(
            function["rv_counts"],
            serde_json::json!({
                "0x0000000000000000": 17,
                "0x0000000000000005": 3,
                "0x0000000000000204": 5,
            })
        );
        assert_eq!(
            function["latency_ns"],
            serde_json::json!({
                "approximate": true,
                "p50": 64,
                "p95": 64,
                "p99": 64,
                "total": 2_500,
                "max": 100,
            })
        );
        assert_eq!(profile["mechanisms"], serde_json::json!([]));
        assert_eq!(
            profile["sessions"],
            serde_json::json!({
                "opened": 0,
                "inherited": 0,
                "closed": 0,
                "async_opened": 0,
                "peak_concurrent": 0,
                "balance": 0,
            })
        );
        assert_eq!(profile["logins"], serde_json::json!({}));
        assert_eq!(profile["templates"]["operations"], serde_json::json!([]));
        assert_eq!(profile["cgroups"][0]["calls"], 25);
        assert_eq!(profile["cgroups"][0]["errors"], 3);
        assert_eq!(profile["cgroups"][0]["mechanisms"], serde_json::json!([]));
        let rendered = format!("{profile}\n{}", lines.join("\n"));
        for value in [
            events[0].session,
            events[0].mechanism,
            events[0].p0,
            events[0].p1,
            events[0].p2,
            u64::from(events[0].user_type),
            events[0].attr_types[0],
        ] {
            for spelling in [
                value.to_string(),
                format!("0x{value:x}"),
                format!("0x{value:016x}"),
            ] {
                assert!(
                    !rendered.contains(&spelling),
                    "scan-only semantic payload leaked: {spelling} in {rendered}"
                );
            }
        }
    }
    #[test]
    fn a_capture_that_discovered_nothing_is_never_complete() {
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.verdict();
        assert_eq!(
            ev.completeness, "PARTIAL",
            "no modules => nothing was observed"
        );
    }
    /// The sibling of the rule above: a module was discovered, but nothing in it
    /// could be attached. No attach failed (none was attempted) and a scan that
    /// decoded no table produces no skips either.
    #[test]
    fn a_capture_that_attached_nothing_is_never_complete() {
        let mut ev = evidence();
        ev.slots = 0;
        ev.active_slots = 0;
        ev.attached_probes = 0;
        ev.verdict();
        assert_eq!(
            ev.completeness, "PARTIAL",
            "no slots => nothing was observed"
        );
    }
    #[test]
    fn discovery_gaps_each_force_partial() {
        for mutate in [
            (|e: &mut Evidence| e.discovery.conflicts = 1) as fn(&mut Evidence),
            |e: &mut Evidence| e.discovery.uncorroborated = 1,
            |e: &mut Evidence| e.discovery.module_ambiguous = 1,
            |e: &mut Evidence| {
                e.discovery.modules_skipped.push(SkippedOut {
                    name: "/opt/x.so".into(),
                    reason: "capacity".into(),
                })
            },
            // An admitted provider whose growth did not fit stays attached
            // but is only partially covered (G-03).
            |e: &mut Evidence| {
                e.discovery.modules_skipped.push(SkippedOut {
                    name: "/opt/grown.so".into(),
                    reason: GROWTH_OMISSION_RECORD.into(),
                })
            },
            // Only `--pid` gets this transitively from `slots == 0`: a cgroup
            // with one readable and one unreadable process still plans slots.
            |e: &mut Evidence| e.discovery.scan_unavailable = Some("ptrace".into()),
        ] {
            let mut ev = evidence();
            mutate(&mut ev);
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL");
        }
    }
    /// Proven pure-prearm module-only shape: one prearm-sourced module,
    /// mode stamped, no filed gap.
    fn module_only_proved_evidence() -> Evidence {
        let mut module = discovered_fixture();
        module.sources = vec!["prearm"];
        module.tables = vec![];
        module.unobserved_windows = Some(vec![]);
        let mut ev = evidence();
        ev.discovery.modules = vec![module];
        ev.discovery.discovery_mode = Some("module-only".to_string());
        ev
    }
    /// Interface selection has NO module-only carve: an unresolved
    /// standard export gates even for a proven pure-prearm module.
    #[test]
    fn module_only_interface_selection_has_no_carve() {
        let mut ev = module_only_proved_evidence();
        ev.interface_selection.standard_exports = vec![StandardExport {
            module: 0,
            status: "unresolved",
        }];
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "proven export still gates");
        assert!(
            ev.gap_classes
                .observation
                .causes
                .contains(&"interface_selection"),
            "{:?}",
            ev.gap_classes.observation.causes
        );
    }
    /// Semantic-unverified slots have NO module-only carve: the honest
    /// count gates attribution even for a proven pure-prearm module.
    #[test]
    fn module_only_semantic_unverified_slots_still_gate() {
        let mut ev = module_only_proved_evidence();
        ev.semantic_unverified_slots = 2;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert!(
            ev.gap_classes
                .attribution
                .causes
                .contains(&"semantic_unverified_slots")
        );
    }
    /// Global loss counters have NO module-only verdict carve: a
    /// per-module attach proof cannot prove a global loss hid nothing.
    #[test]
    fn module_only_proved_shape_keeps_global_loss_causes() {
        let mut mutations: Vec<fn(&mut Evidence)> = vec![
            |e: &mut Evidence| e.discovery.scan_unavailable = Some("ptrace".into()),
            |e: &mut Evidence| e.discovery_ring_loss = 1,
            |e: &mut Evidence| e.pid_descendant_gaps = 1,
            |e: &mut Evidence| e.unprotected_live_windows = 1,
        ];
        for mutate in mutations.drain(..) {
            let mut ev = module_only_proved_evidence();
            mutate(&mut ev);
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL", "global loss still gates");
        }
    }
    /// The loader carve forgives only scan-dependent parts (hits and
    /// initial-set timing/capture) for proven pure-prearm modules;
    /// non-scan loader evidence failures always gate.
    #[test]
    fn module_only_loader_carve_forgives_only_scan_dependent_parts() {
        let scan_incomplete = |ev: &mut Evidence| {
            ev.loader_discovery.hits = 5;
            ev.loader_discovery.initial_set_capture.none = 1;
            ev.loader_discovery.initial_set_timing.unproven = 1;
        };
        let mut ev = module_only_proved_evidence();
        scan_incomplete(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE", "proved forgives scan parts");
        // Unproved on the record itself (no assembled empty windows):
        // the loader carve closes even with no gap row filed.
        let mut ev = module_only_proved_evidence();
        ev.discovery.modules[0].unobserved_windows = None;
        scan_incomplete(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "unproved windows un-prove");
        assert!(
            ev.gap_classes
                .observation
                .causes
                .contains(&"loader_discovery"),
            "unproved: loader cause present: {:?}",
            ev.gap_classes.observation.causes
        );
        // A filed gap row beside a proved record gates via
        // `modules_skipped` itself; the loader carve reads the
        // record's proof, so no loader cause joins it.
        let mut ev = module_only_proved_evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/p11.so".into(),
            reason: crate::discovery::engine::module_only::MODULE_ONLY_UNPROVEN_REASON.into(),
        });
        scan_incomplete(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "the filed gap still gates");
        assert!(
            !ev.gap_classes
                .observation
                .causes
                .contains(&"loader_discovery"),
            "proved record: no loader cause: {:?}",
            ev.gap_classes.observation.causes
        );
        let mut failures: Vec<fn(&mut Evidence)> = vec![
            |e: &mut Evidence| e.loader_discovery.state_read_failures = 1,
            |e: &mut Evidence| e.loader_discovery.strategies.unavailable = 1,
            |e: &mut Evidence| e.loader_discovery.strategies.dlopen_return = 1,
        ];
        for fail in failures.drain(..) {
            let mut ev = module_only_proved_evidence();
            scan_incomplete(&mut ev);
            fail(&mut ev);
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL", "loader evidence still gates");
            assert!(
                ev.gap_classes
                    .observation
                    .causes
                    .contains(&"loader_discovery")
            );
        }
        let mut ev = evidence();
        ev.discovery.modules = vec![discovered_fixture()];
        ev.discovery.discovery_mode = Some("module-only".to_string());
        scan_incomplete(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "scan-sourced never forgives");
        let mut ev = module_only_proved_evidence();
        ev.discovery.modules.push(discovered_fixture());
        scan_incomplete(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "a non-prearm module blocks");
        let mut ev = module_only_proved_evidence();
        ev.discovery.discovery_mode = None;
        scan_incomplete(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL", "no mode, no carve");
    }
    #[test]
    fn manifest_object_fallback_renders_exact_bounded_path_free_partial_evidence() {
        let mut ev = evidence();
        ev.discovery.uncorroborated = 1;
        ev.discovery.manifest_object_fallbacks = vec![ManifestObjectFallback {
            manifest: 2,
            object: 7,
            reason: "identity_mismatch",
            replacement: ManifestReplacement {
                dev: (8, 1),
                ino: 19,
                sha256: "ab".repeat(32),
            },
        }];
        ev.verdict();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
        assert_eq!(
            profile["evidence"]["manifest_object_fallbacks"],
            serde_json::json!([{
                "manifest": 2,
                "object": 7,
                "reason": "identity_mismatch",
                "replacement": {
                    "dev": [8, 1],
                    "ino": 19,
                    "sha256": "ab".repeat(32),
                },
            }])
        );
        let rendered = profile.to_string();
        assert!(!rendered.contains("/private/"));
        assert!(!rendered.contains("\"pid\":"));
    }
    #[test]
    fn p2_bracket_refusals_remain_distinct_finite_partial_evidence() {
        let mut ev = evidence();
        let reasons = [
            crate::discovery::scan::MAPPING_CHANGED_REASON,
            "memory scan refused: final mapping validation unavailable: PRIVATE_DETAIL",
        ];
        ev.skipped = reasons
            .iter()
            .map(|reason| {
                capture_skipped_out(&crate::discovery::scan::Skipped {
                    subject: "/PRIVATE_PROVIDER_PATH".into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        for document in [
            profile_json(
                &reports_fixture(),
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture_fixture(),
            ),
            json(&reports_fixture(), &ev, &capture_fixture()),
        ] {
            assert_eq!(document["evidence"]["completeness"], "PARTIAL");
            assert_eq!(
                document["evidence"]["skipped"],
                serde_json::json!([
                    {"name":"discovery subject","reason":"discovery unavailable"},
                    {"name":"discovery subject","reason":"discovery unavailable"}
                ])
            );
            assert!(!document.to_string().contains("PRIVATE_"));
        }
    }
    #[test]
    fn bounded_decode_omissions_render_finite_partial_evidence() {
        use crate::discovery::scan::{Skipped, WORK_CEILING_REASON};
        let reasons = [
            (
                "capture table decode ceiling reached (512 candidates, 53248 entries); remaining \
                 table data was not decoded",
                "discovery unavailable",
            ),
            (
                "capture interface decode ceiling reached (512 records); remaining interface data \
                 was not decoded",
                "discovery unavailable",
            ),
            // The work ceiling folds to its own finite reason; the
            // decode ceilings stay generic.
            (WORK_CEILING_REASON, "scan budget exhausted"),
        ];
        for (reason, public) in reasons {
            let mut ev = evidence();
            ev.skipped = vec![capture_skipped_out(&Skipped {
                subject: "/private/provider.so".into(),
                reason: reason.into(),
            })];
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL");
            let profile = profile_json(
                &reports_fixture(),
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture_fixture(),
            );
            assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
            assert_eq!(
                profile["evidence"]["skipped"][0],
                serde_json::json!({
                    "name": "discovery subject",
                    "reason": public,
                })
            );
            assert!(!profile.to_string().contains("/private/provider.so"));
        }
    }
    #[test]
    fn v3_json_publishes_modules_and_per_function_module_identity() {
        let v = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&evidence()),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(v["schema"], "p11scope/observed-profile/v3");
        assert_eq!(v["capture"]["modules"][0]["path"], "/opt/p11.so");
        assert_eq!(
            v["capture"]["modules"][0]["sha256"].as_str().unwrap().len(),
            64
        );
        assert!(
            v["capture"]["module"].is_null(),
            "v1's singular field is gone"
        );
        assert_eq!(v["evidence"]["authority"], "hash-pinned");
        assert_eq!(v["evidence"]["discovery"][0]["sources"][0], "scan");
        assert_eq!(v["functions"][0]["module"]["ino"], 11);
        assert_eq!(
            v["functions"][0]["module"]["dev"],
            serde_json::json!([8, 1])
        );
        assert_eq!(v["functions"][0]["module_ambiguous"], false);
    }
    /// A target two modules both hand out is counted, never attributed: guessing
    /// an owner would attribute one provider's calls to another.
    #[test]
    fn an_ambiguous_slot_is_counted_but_never_attributed_to_a_module() {
        let mut report = report("C_Sign", 3, 0, false);
        report.module = None;
        report.module_ambiguous = true;
        let mut ev = evidence();
        ev.discovery.module_ambiguous = 1;
        ev.verdict();
        let v = profile_json(
            &[report],
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(v["functions"][0]["module"], serde_json::Value::Null);
        assert_eq!(v["functions"][0]["module_ambiguous"], true);
        assert_eq!(v["functions"][0]["calls"], 3);
        assert_eq!(v["evidence"]["module_ambiguous"], 1);
        assert_eq!(v["evidence"]["completeness"], "PARTIAL");
    }
    #[test]
    fn unknown_rows_carry_reasons_and_named_rows_omit_them() {
        // Unknown stays unknown only with a named reason; named rows omit
        // the key (absent, never null or empty).
        let mut unknown = report("unknown", 3, 0, false);
        unknown.unnamed_reasons = vec!["heuristic_table".into()];
        let named = report("C_Sign", 5, 0, false);
        let v = profile_json(
            &[unknown, named],
            VersionedEvidence::wrap(&evidence()),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            v["functions"][0]["unnamed_reasons"],
            serde_json::json!(["heuristic_table"])
        );
        assert!(
            v["functions"][1].get("unnamed_reasons").is_none(),
            "named rows omit the key: {}",
            v["functions"][1]
        );
    }
    #[test]
    fn retire_rename_cycles_keep_reasons_on_unknown_rows_only() {
        // Extend surgery can leave a retired unknown slot and a fresh
        // named slot sharing one AttachKey: retire drops the key from
        // the attach index while the slot keeps rendering, and a
        // reappearing key with different names takes a fresh slot (no
        // revivable clearance, names differ). The mirror happens when
        // the same key later reappears unknown: a retired named hole
        // beside an active unknown row. Reasons live in a per-key map,
        // so the lookup must gate on each slot's own names: unknown
        // rows carry `unnamed_reasons`, named rows omit it. Both
        // shapes and both directions are asserted at the rendered
        // JSON seam.
        use crate::discovery::identity::PinnedObjectId;
        use crate::plan::{AttachKey, AttachPlan, ModuleSummary, SelectionTableTarget};
        use p11scope_manifest::maps::{Device, ObjectKey};
        let object = PinnedObjectId(7);
        let module = || ModuleSummary {
            id: ModuleId(0),
            object,
            key: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 7,
            },
            path: "/opt/module7.so".into(),
            tables: vec![],
            interfaces: 0,
            source: "manifest",
            corroborated: false,
            skipped: vec![],
            admission_class: None,
        };
        let candidate = |name: &'static str, file_offset: u64| {
            let mut plan = AttachPlan::from_slots(vec![]);
            plan.modules = vec![module()];
            let allocated = plan.clone();
            plan.add_selection_table(
                &allocated,
                ModuleId(0),
                [SelectionTableTarget::provider_local(
                    object,
                    "/proc/self/fd/7".into(),
                    file_offset,
                    name,
                )],
            )
            .unwrap();
            plan
        };
        let mut plan = candidate("unknown", 0x10);
        plan.extend_exact(candidate("unknown", 0x20)).unwrap();
        plan.extend_exact(candidate("C_Login", 0x10)).unwrap();
        plan.extend_exact(candidate("unknown", 0x20)).unwrap();
        plan.extend_exact(candidate("unknown", 0x10)).unwrap();
        assert_eq!(plan.slots.len(), 5);
        let (retired, fresh) = (&plan.slots[0], &plan.slots[2]);
        assert_eq!(retired.names, ["unknown"]);
        assert_eq!(fresh.names, ["C_Login"]);
        assert_eq!(AttachKey::of(retired), AttachKey::of(fresh));
        assert!(!plan.is_active(0));
        assert_eq!(
            plan.unnamed_reasons_of(retired),
            ["selection_without_standard_proof"]
        );
        assert!(
            plan.unnamed_reasons_of(fresh).is_empty(),
            "a named slot carries no reason even with an unknown same-key sibling"
        );
        let (retired_named, fresh_unknown) = (&plan.slots[2], &plan.slots[4]);
        assert_eq!(retired_named.names, ["C_Login"]);
        assert_eq!(fresh_unknown.names, ["unknown"]);
        assert_eq!(AttachKey::of(retired_named), AttachKey::of(fresh_unknown));
        assert!(!plan.is_active(2));
        assert!(plan.is_active(4));
        assert_eq!(
            plan.unnamed_reasons_of(fresh_unknown),
            ["selection_without_standard_proof"]
        );
        assert!(
            plan.unnamed_reasons_of(retired_named).is_empty(),
            "a retired named hole reads no reason from its unknown same-key successor"
        );
        // Render level: the rows map names and reasons exactly like
        // the production SlotReport builders (metrics::slot_report and
        // the counter projection), which both delegate to
        // `unnamed_reasons_of` with no further gating.
        let row = |slot: &crate::plan::Slot| {
            let mut out = report(&slot.names.join("|"), 0, 0, slot.names.len() > 1);
            out.names = slot.names.clone();
            out.file_offset = slot.file_offset;
            out.unnamed_reasons = plan
                .unnamed_reasons_of(slot)
                .into_iter()
                .map(str::to_string)
                .collect();
            out
        };
        let v = profile_json(
            &[
                row(retired),
                row(fresh),
                row(fresh_unknown),
                row(retired_named),
            ],
            VersionedEvidence::wrap(&evidence()),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            v["functions"][0]["unnamed_reasons"],
            serde_json::json!(["selection_without_standard_proof"])
        );
        assert!(
            v["functions"][1].get("unnamed_reasons").is_none(),
            "named row omits the key: {}",
            v["functions"][1]
        );
        assert_eq!(
            v["functions"][2]["unnamed_reasons"],
            serde_json::json!(["selection_without_standard_proof"])
        );
        assert!(
            v["functions"][3].get("unnamed_reasons").is_none(),
            "retired named row omits the key: {}",
            v["functions"][3]
        );
    }
    #[test]
    fn interface_name_bytes_never_reach_capture_output() {
        // inspect may show names; capture output may not (spec §4.3, allowlist v1).
        // The count is the evidence; the bytes came out of a provider's memory.
        // Both places a name could reach the document are exercised: the
        // per-module discovery record, and the surface label a `--manifest`
        // interface produces — built here by the real labelling function, so
        // this fails if either starts carrying the recorded name.
        let mut ev = evidence();
        ev.discovery.modules[0].interfaces = 3;
        ev.surfaces.push(crate::plan::SurfaceSummary {
            source: crate::plan::source_label(
                &p11scope_manifest::manifest::SurfaceSource::Interface {
                    index: 0,
                    raw_name_hex: Some("504b4353203131".into()),
                    name_lossy: Some("PKCS 11".into()),
                    name_error: None,
                    flags: 1,
                    classification:
                        p11scope_manifest::manifest::InterfaceClassification::ExactStandard,
                },
            ),
            walk: "full".into(),
            acquisition: "ok".into(),
            functions: 92,
        });
        ev.verdict();
        let v = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let text = serde_json::to_string(&v).unwrap();
        assert!(
            !text.contains("PKCS 11"),
            "interface names must not be rendered in capture output: {text}"
        );
        assert_eq!(v["evidence"]["discovery"][0]["interfaces"], 3);
    }
    /// The copy-up layer marker travels only on the lower file's module
    /// row: ordinary rows keep their exact key set, and the marked row
    /// carries the finite `pre_copy_up` value.
    #[test]
    fn module_layer_serializes_only_on_pre_copy_up_rows() {
        let plain = discovered_fixture();
        let value = serde_json::to_value(&plain).unwrap();
        assert!(
            value.get("layer").is_none(),
            "ordinary rows carry no layer key: {value}"
        );
        let mut marked = plain;
        marked.layer = Some(ModuleLayer::PreCopyUp);
        let value = serde_json::to_value(&marked).unwrap();
        assert_eq!(value["layer"], "pre_copy_up", "{value}");
    }
    /// Under `-v`, function rows attributed to the lower file's module
    /// carry "(file before copy-up)" so two rows sharing one merge path
    /// stay distinguishable; concise shows the same counts unmarked.
    #[test]
    fn verbose_frame_marks_file_before_copy_up_rows() {
        let mut upper = discovered_fixture();
        upper.id = ModuleId(0);
        let mut lower = discovered_fixture();
        lower.id = ModuleId(1);
        lower.layer = Some(ModuleLayer::PreCopyUp);
        lower.sha256 = Some("22".repeat(32));
        let mut ev = evidence();
        ev.discovery.modules = vec![upper, lower];
        let mut fresh = report("C_Sign", 25, 0, false);
        fresh.module = Some(ModuleId(0));
        let mut stale = report("C_Sign", 7, 0, false);
        stale.module = Some(ModuleId(1));
        let frame = |verbosity| {
            live_scoped_with_verbosity(
                &[fresh.clone(), stale.clone()],
                &ev,
                Duration::ZERO,
                "/opt/p11.so (+1 more)",
                "profile",
                CapturePolicy::Allowlisted,
                "selected",
                &BTreeMap::new(),
                verbosity,
            )
        };
        let verbose = frame(crate::cli::TextVerbosity::Verbose);
        assert_eq!(
            verbose.matches("(file before copy-up)").count(),
            1,
            "{verbose}"
        );
        assert!(
            verbose.contains("C_Sign (file before copy-up)"),
            "{verbose}"
        );
        let concise = frame(crate::cli::TextVerbosity::Concise);
        assert!(
            !concise.contains("file before copy-up"),
            "concise stays unmarked: {concise}"
        );
        assert_eq!(
            concise.matches("C_Sign").count(),
            2,
            "concise keeps both rows: {concise}"
        );
        assert!(
            concise.contains("25") && concise.contains('7'),
            "concise keeps both counts: {concise}"
        );
    }
    /// F-13: the evidence line names why a verdict is PARTIAL, from the
    /// same classes the verdict uses — including gates that used to have no
    /// fragment (an unprotected live window) and the terminal seal alone.
    /// The default profile text names capture-wide sessions and
    /// logins from the reducer state the JSON already carries (no new
    /// capture): one concise line beside the mechanisms section, fuller
    /// accounting under `-v`, nothing when no session was opened,
    /// inherited, or logged in.
    #[test]
    fn profile_text_names_sessions_and_logins() {
        use crate::semantics::SessionStats;
        let sessions = SessionStats {
            opened: 3,
            inherited: 0,
            closed: 1,
            async_opened: 0,
            peak_concurrent: 2,
        };
        let logins = BTreeMap::from([(1u32, 1u64)]);
        let frame = |verbosity| {
            live_scoped_with_verbosity_and_sessions(
                &[],
                &evidence(),
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "selected",
                &BTreeMap::new(),
                verbosity,
                &sessions,
                &logins,
            )
        };
        let concise = frame(crate::cli::TextVerbosity::Concise);
        assert!(
            concise.contains("sessions: 3 opened, peak 2 at once, 2 still open; logins: user x1"),
            "{concise}"
        );
        let verbose = frame(crate::cli::TextVerbosity::Verbose);
        assert!(
            verbose.contains(
                "sessions: 3 opened, 0 inherited, 1 closed, peak 2 at once, 2 still open; \
                 logins: user x1"
            ),
            "{verbose}"
        );
        // Control: no sessions, no logins — no line.
        let quiet = live_scoped_with_verbosity_and_sessions(
            &[],
            &evidence(),
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
            &SessionStats::default(),
            &BTreeMap::new(),
        );
        assert!(!quiet.contains("sessions:"), "{quiet}");
    }
    #[test]
    fn live_view_names_why_the_verdict_is_partial() {
        let frame = |mutate: fn(&mut Evidence), seal: bool| {
            let mut ev = evidence();
            mutate(&mut ev);
            ev.verdict();
            if seal {
                ev.mark_terminal_drain_unproven();
            }
            live_scoped_with_verbosity(
                &[],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "selected",
                &BTreeMap::new(),
                crate::cli::TextVerbosity::Verbose,
            )
        };
        let out = frame(|ev| ev.event_loss = 12, false);
        assert!(
            out.contains(
                "-> PARTIAL - calls may be missing (observation lossy) \
                 (12 call records lost (event_loss))"
            ),
            "{out}"
        );
        let out = frame(|ev| ev.semantic_unverified_slots = 68, true);
        assert!(
            out.contains(
                "-> PARTIAL - names unconfirmed (attribution withheld) \
                 (function names follow the standard PKCS#11 table but their layout was not verified \
                 from scan (add --manifest to confirm positions for mechanism decoding) (68 slots; semantic_unverified_slots))"
            ),
            "{out}"
        );
        let out = frame(|ev| ev.unprotected_live_windows = 1, false);
        assert!(
            out.contains(
                "calls made while probes were being attached may be missing \
                 (unprotected_live_windows)"
            ),
            "{out}"
        );
        let out = frame(|ev| ev.pending_at_end = 2, false);
        assert!(
            out.contains("2 session-tracking gaps (pending_at_end)"),
            "{out}"
        );
        let out = frame(|_| {}, true);
        assert!(out.contains("end of capture not fully confirmed"), "{out}");
        let out = frame(|_| {}, false);
        assert!(out.trim_end().ends_with("-> COMPLETE"), "{out}");
    }
    fn ring_unexplained_fixture() -> (Evidence, Evidence) {
        let mut discovery = evidence();
        discovery.ring_accounting.discovery = Some(RingAccountEvidence {
            produced: 100,
            consumed: 80,
            dropped: 3,
            still_queued: Some(10),
            unexplained: Some(7),
        });
        let mut events = evidence();
        events.ring_accounting.events = Some(RingAccountEvidence {
            produced: 200,
            consumed: 190,
            dropped: 0,
            still_queued: Some(0),
            unexplained: Some(10),
        });
        (discovery, events)
    }

    /// RED twin: a measured nonzero unexplained remainder is a named
    /// observation gap on its ring and forces PARTIAL, like any loss.
    #[test]
    fn unexplained_ring_remainder_is_a_named_gap() {
        let (mut discovery, mut events) = ring_unexplained_fixture();
        discovery.verdict();
        assert_eq!(discovery.completeness, "PARTIAL");
        assert!(
            discovery
                .gap_classes
                .observation
                .causes
                .contains(&"discovery_ring_unexplained"),
            "{:?}",
            discovery.gap_classes.observation.causes
        );
        events.verdict();
        assert_eq!(events.completeness, "PARTIAL");
        assert!(
            events
                .gap_classes
                .observation
                .causes
                .contains(&"events_ring_unexplained"),
            "{:?}",
            events.gap_classes.observation.causes
        );
        // Control: a balanced account gaps nothing.
        let mut clean = evidence();
        clean.ring_accounting.discovery = Some(RingAccountEvidence {
            produced: 100,
            consumed: 90,
            dropped: 0,
            still_queued: Some(10),
            unexplained: Some(0),
        });
        clean.ring_accounting.events = Some(RingAccountEvidence {
            produced: 50,
            consumed: 50,
            dropped: 0,
            still_queued: Some(0),
            unexplained: Some(0),
        });
        clean.verdict();
        assert_eq!(clean.completeness, "COMPLETE");
    }

    /// RED twin: -v names each ring's unexplained remainder with its
    /// cause, so the loss is found without opening the JSON.
    #[test]
    fn verbose_view_names_each_rings_unexplained_remainder() {
        let (discovery, events) = ring_unexplained_fixture();
        for (mut ev, cause) in [
            (discovery, "discovery_ring_unexplained"),
            (events, "events_ring_unexplained"),
        ] {
            ev.verdict();
            let out = live_scoped_with_verbosity(
                &[],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "selected",
                &BTreeMap::new(),
                crate::cli::TextVerbosity::Verbose,
            );
            assert!(out.contains(cause), "{out}");
            assert!(out.contains("unexplained"), "{out}");
        }
    }
    #[test]
    fn live_view_shows_every_discovery_gap_behind_a_partial_verdict() {
        let mut ev = evidence();
        ev.discovery.conflicts = 1;
        ev.discovery.uncorroborated = 2;
        ev.discovery.module_ambiguous = 3;
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/x.so".into(),
            reason: "capacity".into(),
        });
        ev.discovery.scan_unavailable = Some("ptrace".into());
        ev.verdict();
        let out = live(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(
            out.contains("manifest and scan disagree on 1 provider file"),
            "{out}"
        );
        assert!(
            out.contains("2 provider files not confirmed from a second source"),
            "{out}"
        );
        assert!(
            out.contains("3 functions claimed by two provider files"),
            "{out}"
        );
        assert!(out.contains("1 provider file not watched"), "{out}");
        assert!(out.contains("memory scan unavailable (ptrace)"), "{out}");
        assert!(out.contains("coverage: partial"), "{out}");
    }

    /// CLI-1/F2: the concise profile summary keeps totals with plain
    /// coverage reasons and no machine names, plus the first module
    /// gaps (file + remedy) so a refused provider is actionable.
    #[test]
    fn concise_profile_summary_keeps_plain_reasons_without_machine_names() {
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.semantic_unverified_slots = 68;
        ev.discovery.conflicts = 1;
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/x.so".into(),
            reason: "capacity".into(),
        });
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("coverage: partial"), "{out}");
        assert!(out.contains("calls may be missing"), "{out}");
        assert!(out.contains("12 call records lost"), "{out}");
        assert!(out.contains("names unconfirmed"), "{out}");
        assert!(
            out.contains(
                "function names follow the standard PKCS#11 table but their layout was not verified \
                 from scan (add --manifest to confirm positions for mechanism decoding)"
            ),
            "{out}"
        );
        assert!(
            out.contains("manifest and scan disagree on 1 provider file"),
            "{out}"
        );
        for machine in [
            "observation lossy",
            "attribution withheld",
            "semantics-unverified",
            "discovery conflicts",
            "event_loss",
        ] {
            assert!(!out.contains(machine), "{machine} leaked: {out}");
        }
        // F2: concise names the refused file with its remedy.
        assert!(out.contains("Module gaps (showing 1 of 1):"), "{out}");
        assert!(out.contains("/opt/x.so"), "{out}");
        assert!(
            out.contains("capture it alone with --module /opt/x.so"),
            "{out}"
        );
    }

    /// Concise default output names whole capacity refusals before proxy
    /// awaiting-publication lines: with two proxy gaps first, the trust
    /// and snap softokn capacity refusals take the two shown lines, so
    /// the reader sees the real gaps without `-v`. Reasons are verbatim
    /// rc16 report text.
    #[test]
    fn concise_gaps_name_capacity_refusals_before_proxy_lines() {
        const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole, as a prefix when named by the operator, or as published tables; an unnamed layer in a detailed capture attaches only its published tables); the providers it forwards to attach when they load";
        const TRUST_CAPACITY: &str = "module needs 68 more; only 512 attach slots are available; 317 are in use (317 active, 0 retired; held by /usr/lib/x86_64-linux-gnu/libsoftokn3.so 212, /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so 105); 128 are reserved for providers with a corroborated function table - refusing to attach a prefix; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>";
        const SNAP_CAPACITY: &str = "module needs 212 more; only 512 attach slots are available; 317 are in use (317 active, 0 retired; held by /usr/lib/x86_64-linux-gnu/libsoftokn3.so 212, /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so 105) - refusing to attach a prefix; to capture one provider, name it with --module <path>; to free slots, exclude an unneeded module with --exclude-module <name>";
        let mut ev = evidence();
        for name in [
            "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8",
            "/snap/snapd-desktop-integration/391/gnome-platform/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.5",
        ] {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: name.into(),
                reason: PROXY_AWAITING.into(),
            });
        }
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so".into(),
            reason: TRUST_CAPACITY.into(),
        });
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/snap/firefox/9057/usr/lib/firefox/libsoftokn3.so".into(),
            reason: SNAP_CAPACITY.into(),
        });
        let out = concise_module_gap_lines(&ev, &reports_fixture());
        assert!(out.contains("Module gaps (showing 2 of 4):"), "{out}");
        assert!(out.contains("p11-kit-trust.so"), "{out}");
        assert!(
            out.contains("snap/firefox/9057/usr/lib/firefox/libsoftokn3.so"),
            "{out}"
        );
        assert!(
            !out.contains("libp11-kit.so"),
            "proxy lines rank below capacity refusals: {out}"
        );
    }

    /// Concise folds identical proxy-closure refusals into one short
    /// line per distinct reason: the count, the family, the status,
    /// and the forwarding parenthetical. The long planner reason
    /// stays in `-v` (and the JSON keeps every row).
    #[test]
    fn concise_gaps_fold_identical_closure_refusals_into_one_short_line() {
        const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole, as a prefix when named by the operator, or as published tables; an unnamed layer in a detailed capture attaches only its published tables); the providers it forwards to attach when they load";
        let mut ev = evidence();
        for name in [
            "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8",
            "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8",
            "/snap/snapd-desktop-integration/391/gnome-platform/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.5",
        ] {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: name.into(),
                reason: PROXY_AWAITING.into(),
            });
        }
        let out = concise_module_gap_lines(&ev, &reports_fixture());
        assert!(out.contains("Module gaps (showing 3 of 3):"), "{out}");
        assert!(
            out.contains(
                "3 p11-kit files not attached (forwarding layer; calls it forwards count at attached providers)"
            ),
            "{out}"
        );
        assert!(!out.contains("lookalike function tables"), "{out}");
        assert!(!out.contains("same-path file"), "{out}");
        // Verbose keeps every row with the long reason.
        let verbose = module_gap_lines(&ev, &reports_fixture());
        assert!(
            verbose.contains("Module gaps (showing 3 of 3):"),
            "{verbose}"
        );
        assert_eq!(
            verbose.matches("lookalike function tables").count(),
            3,
            "{verbose}"
        );
    }

    /// The fold keys on the exact reason: distinct closure reasons
    /// render one short line each, and a lone closure names its file.
    #[test]
    fn concise_gaps_fold_keys_on_the_exact_closure_reason() {
        const FIRST: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
        const SECOND: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 12 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
        let mut ev = evidence();
        for name in ["/opt/liba.so", "/opt/liba.so"] {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: name.into(),
                reason: FIRST.into(),
            });
        }
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libb.so".into(),
            reason: SECOND.into(),
        });
        let out = concise_module_gap_lines(&ev, &reports_fixture());
        assert!(out.contains("Module gaps (showing 3 of 3):"), "{out}");
        assert!(
            out.contains(
                "2 a files not attached (forwarding layer; calls it forwards count at attached providers)"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "/opt/libb.so: not attached (forwarding layer; calls it forwards count at attached providers)"
            ),
            "{out}"
        );
        assert!(!out.contains("lookalike function tables"), "{out}");
    }

    /// Mixed concise rows keep their order and their remedies: the
    /// fold covers only identical closure refusals, while a capacity
    /// refusal beside it keeps its file and `--module` remedy.
    #[test]
    fn concise_gaps_fold_leaves_capacity_remedies_in_place() {
        const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
        let mut ev = evidence();
        for name in ["/opt/liba.so", "/opt/liba.so"] {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: name.into(),
                reason: PROXY_AWAITING.into(),
            });
        }
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/x.so".into(),
            reason: "capacity".into(),
        });
        let out = concise_module_gap_lines(&ev, &reports_fixture());
        assert!(out.contains("Module gaps (showing 3 of 3):"), "{out}");
        assert!(
            out.contains(
                "2 a files not attached (forwarding layer; calls it forwards count at attached providers)"
            ),
            "{out}"
        );
        assert!(
            out.contains("capture it alone with --module /opt/x.so"),
            "{out}"
        );
        // Severity order survives the fold: capacity first.
        let capacity = out.find("/opt/x.so").unwrap();
        let folded = out.find("2 a files").unwrap();
        assert!(capacity < folded, "{out}");
    }

    /// Members disagreeing on a `lib<stem>.so` family fold into the
    /// neutral "provider files" line instead of naming a wrong family.
    #[test]
    fn concise_gaps_fold_mixed_families_into_provider_files() {
        const PROXY_AWAITING: &str = "a proxy closure array in a detailed capture attaches only its published tables, and none of its 67 lookalike function tables is published yet, so calls through it are not counted (a proxy closure array is admitted whole)";
        let mut ev = evidence();
        for name in ["/opt/liba.so", "/opt/libb.so"] {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: name.into(),
                reason: PROXY_AWAITING.into(),
            });
        }
        let out = concise_module_gap_lines(&ev, &reports_fixture());
        assert!(out.contains("Module gaps (showing 2 of 2):"), "{out}");
        assert!(
            out.contains(
                "2 provider files not attached (forwarding layer; calls it forwards count at attached providers)"
            ),
            "{out}"
        );
        assert!(!out.contains("2 a files"), "{out}");
        assert!(!out.contains("2 b files"), "{out}");
        assert!(!out.contains("lookalike function tables"), "{out}");
    }

    /// F2: the concise profile summary names a refused provider with
    /// its file and the `--module` remedy (not just the aggregate
    /// "1 provider file not watched" fragment).
    #[test]
    fn concise_profile_summary_names_refused_provider_with_remedy() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/refused.so".into(),
            reason: "capacity".into(),
        });
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("1 provider file not watched"), "{out}");
        assert!(out.contains("/opt/refused.so"), "{out}");
        assert!(
            out.contains("capture it alone with --module /opt/refused.so"),
            "{out}"
        );
    }

    /// CLI text: one coverage format in capture text — `coverage: partial —
    /// <reasons>` and `coverage: complete` — in every verbosity.
    #[test]
    fn coverage_line_uses_one_lowercase_format() {
        let mut partial = evidence();
        partial.event_loss = 12;
        partial.verdict();
        assert_eq!(partial.completeness, "PARTIAL");
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
            crate::cli::TextVerbosity::Quiet,
        ] {
            let out = scope_summary_with_verbosity("pid", &reports_fixture(), &partial, verbosity);
            assert!(out.contains("coverage: partial - "), "{verbosity:?}: {out}");
            assert!(!out.contains("Coverage PARTIAL"), "{verbosity:?}: {out}");
            assert!(!out.contains("Coverage COMPLETE"), "{verbosity:?}: {out}");
        }
        let mut complete = evidence();
        complete.verdict();
        assert_eq!(complete.completeness, "COMPLETE");
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
            crate::cli::TextVerbosity::Quiet,
        ] {
            let out = scope_summary_with_verbosity("pid", &reports_fixture(), &complete, verbosity);
            assert!(out.contains("coverage: complete"), "{verbosity:?}: {out}");
            assert!(!out.contains("Coverage COMPLETE"), "{verbosity:?}: {out}");
        }
    }

    /// CLI text: every counted coverage fragment uses the singular for
    /// one and the plural otherwise.
    #[test]
    fn coverage_counts_use_singular_for_one() {
        fn summary(mutated: fn(&mut Evidence)) -> String {
            let mut ev = evidence();
            // The loader aggregate is complete by default; keep every
            // other gate clean so each arm below pins only its fragment.
            mutated(&mut ev);
            ev.verdict();
            scope_summary_with_verbosity(
                "pid",
                &reports_fixture(),
                &ev,
                crate::cli::TextVerbosity::Concise,
            )
        }
        fn bad_surface() -> crate::plan::SurfaceSummary {
            crate::plan::SurfaceSummary {
                source: "legacy_function_list".into(),
                walk: "partial".into(),
                acquisition: "ok".into(),
                functions: 68,
            }
        }
        fn refused(module: &str, reason: &str) -> SkippedOut {
            SkippedOut {
                name: module.into(),
                reason: reason.into(),
            }
        }
        // (mutation for one, mutation for two, singular, plural)
        type CountArm = (
            fn(&mut Evidence),
            fn(&mut Evidence),
            &'static str,
            &'static str,
        );
        let arms: Vec<CountArm> = vec![
            (
                |ev| ev.attach_failures.push("slot 3: EPERM".into()),
                |ev| {
                    ev.attach_failures.push("slot 3: EPERM".into());
                    ev.attach_failures.push("slot 4: EPERM".into());
                },
                "1 function could not be watched",
                "2 functions could not be watched",
            ),
            (
                |ev| ev.in_flight_at_end = 1,
                |ev| ev.in_flight_at_end = 2,
                "1 call still running at capture end",
                "2 calls still running at capture end",
            ),
            (
                |ev| ev.surfaces = vec![ok_surface(), bad_surface()],
                |ev| ev.surfaces = vec![bad_surface(), bad_surface()],
                "1 provider table incompletely read",
                "2 provider tables incompletely read",
            ),
            (
                |ev| ev.vendor_interfaces = 1,
                |ev| ev.vendor_interfaces = 2,
                "1 vendor-specific interface not decoded",
                "2 vendor-specific interfaces not decoded",
            ),
            (
                |ev| ev.event_loss = 1,
                |ev| ev.event_loss = 2,
                "1 call record lost",
                "2 call records lost",
            ),
            (
                |ev| ev.start_insert_failures = 1,
                |ev| ev.start_insert_failures = 2,
                "1 call start not recorded",
                "2 call starts not recorded",
            ),
            (
                |ev| ev.unmatched_returns = 1,
                |ev| ev.unmatched_returns = 2,
                "1 return without a recorded start",
                "2 returns without a recorded start",
            ),
            (
                |ev| ev.rv_update_failures = 1,
                |ev| ev.rv_update_failures = 2,
                "1 return value not recorded",
                "2 return values not recorded",
            ),
            (
                |ev| ev.cgroup_scope_failures = 1,
                |ev| ev.cgroup_scope_failures = 2,
                "1 cgroup membership check failed",
                "2 cgroup membership checks failed",
            ),
            (
                |ev| ev.abi_refusals = 1,
                |ev| ev.abi_refusals = 2,
                "1 unexpected probe hit refused",
                "2 unexpected probe hits refused",
            ),
            (
                |ev| ev.malformed_records = 1,
                |ev| ev.malformed_records = 2,
                "1 unreadable kernel record",
                "2 unreadable kernel records",
            ),
            (
                |ev| ev.discovery_ring_loss = 1,
                |ev| ev.discovery_ring_loss = 2,
                "1 discovery record lost",
                "2 discovery records lost",
            ),
            (
                |ev| ev.discovery_state_failures = 1,
                |ev| ev.discovery_state_failures = 2,
                "1 discovery update failed",
                "2 discovery updates failed",
            ),
            (
                |ev| ev.discovery_read_failures = 1,
                |ev| ev.discovery_read_failures = 2,
                "1 discovery read failed",
                "2 discovery reads failed",
            ),
            (
                |ev| ev.discovery_truncated = 1,
                |ev| ev.discovery_truncated = 2,
                "1 discovery record truncated",
                "2 discovery records truncated",
            ),
            (
                |ev| ev.task_uprobe_link_losses = 1,
                |ev| ev.task_uprobe_link_losses = 2,
                "1 probe link lost",
                "2 probe links lost",
            ),
            (
                |ev| ev.pause_partial = 1,
                |ev| ev.pause_partial = 2,
                "1 load only partly paused",
                "2 loads only partly paused",
            ),
            (
                |ev| ev.pause_unavailable = 1,
                |ev| ev.pause_unavailable = 2,
                "1 load could not be paused (collected unpaused)",
                "2 loads could not be paused (collected unpaused)",
            ),
            (
                |ev| ev.multi_rebuild_gaps = 1,
                |ev| ev.multi_rebuild_gaps = 2,
                "1 probe re-attach gap",
                "2 probe re-attach gaps",
            ),
            (
                |ev| ev.aliased = vec![vec!["C_Sign".into(), "C_Encrypt".into()]],
                |ev| {
                    ev.aliased = vec![
                        vec!["C_Sign".into(), "C_Encrypt".into()],
                        vec!["C_Digest".into(), "C_DigestUpdate".into()],
                    ];
                },
                "1 function sharing an address",
                "2 functions sharing an address",
            ),
            (
                |ev| ev.discovery.module_ambiguous = 1,
                |ev| ev.discovery.module_ambiguous = 2,
                "1 function claimed by two provider files",
                "2 functions claimed by two provider files",
            ),
            (
                |ev| ev.module_unresolved_slots = 1,
                |ev| ev.module_unresolved_slots = 2,
                "1 function with no proven provider file",
                "2 functions with no proven provider file",
            ),
            (
                |ev| ev.unregistered_mechanisms = 1,
                |ev| ev.unregistered_mechanisms = 2,
                "1 unregistered mechanism",
                "2 unregistered mechanisms",
            ),
            (
                |ev| ev.unpublished_mechanisms = 1,
                |ev| ev.unpublished_mechanisms = 2,
                "1 vendor mechanism not listed by name",
                "2 vendor mechanisms not listed by name",
            ),
            (
                |ev| ev.discovery.uncorroborated = 1,
                |ev| ev.discovery.uncorroborated = 2,
                "1 provider file not confirmed from a second source",
                "2 provider files not confirmed from a second source",
            ),
            (
                |ev| ev.semantic_capture_failures = 1,
                |ev| ev.semantic_capture_failures = 2,
                "1 mechanism detail not recorded",
                "2 mechanism details not recorded",
            ),
            (
                |ev| ev.template_tail_failures = 1,
                |ev| ev.template_tail_failures = 2,
                "1 attribute-list read not recorded",
                "2 attribute-list reads not recorded",
            ),
            (
                |ev| ev.semantic_history_drops = 1,
                |ev| ev.semantic_history_drops = 2,
                "1 mechanism history dropped",
                "2 mechanism histories dropped",
            ),
            (
                |ev| ev.shape_decode_total_failures = 1,
                |ev| ev.shape_decode_total_failures = 2,
                "1 mechanism never decoded",
                "2 mechanisms never decoded",
            ),
            (
                |ev| ev.pending_at_end = 1,
                |ev| ev.pending_at_end = 2,
                "1 session-tracking gap",
                "2 session-tracking gaps",
            ),
            (
                |ev| ev.pid_descendant_gaps = 1,
                |ev| ev.pid_descendant_gaps = 2,
                "1 short-lived process gap",
                "2 short-lived process gaps",
            ),
            (
                |ev| {
                    ev.stdout_data_sink = true;
                    ev.scheduling.sink_dropped_bytes = 1;
                },
                |ev| {
                    ev.stdout_data_sink = true;
                    ev.scheduling.sink_dropped_bytes = 2;
                },
                "1 output byte dropped",
                "2 output bytes dropped",
            ),
            (
                |ev| ev.discovery.modules_skipped = vec![refused("/opt/a.so", "capacity")],
                |ev| {
                    ev.discovery.modules_skipped = vec![
                        refused("/opt/a.so", "capacity"),
                        refused("/opt/b.so", "capacity"),
                    ];
                },
                "1 provider file not watched",
                "2 provider files not watched",
            ),
            (
                |ev| {
                    ev.discovery.modules_skipped =
                        vec![refused("/opt/a.so", "admitted module needs 5 more slots")];
                },
                |ev| {
                    ev.discovery.modules_skipped = vec![
                        refused("/opt/a.so", "admitted module needs 5 more slots"),
                        refused("/opt/b.so", "admitted module needs 5 more slots"),
                    ];
                },
                "1 provider file partially covered",
                "2 provider files partially covered",
            ),
        ];
        for (one, two, singular, plural) in arms {
            let out = summary(one);
            assert!(out.contains(singular), "missing {singular:?}: {out}");
            let out = summary(two);
            assert!(out.contains(plural), "missing {plural:?}: {out}");
        }
    }

    /// CLI text: discovery-subject skips are unavailable discovery
    /// steps, not skipped functions; verbose lists each item with its
    /// reason.
    #[test]
    fn skipped_discovery_subjects_render_as_unavailable_steps() {
        let subject = || SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        };
        let function = || SkippedOut {
            name: "C_Sign".into(),
            reason: "function entry unavailable".into(),
        };
        // Subjects alone: no "functions skipped" at all.
        let mut ev = evidence();
        ev.skipped = vec![subject()];
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("1 discovery step unavailable"), "{out}");
        assert!(!out.contains("functions skipped"), "{out}");
        assert!(!out.contains("function skipped"), "{out}");
        // Mixed: both fragments, each counted.
        let mut ev = evidence();
        ev.skipped = vec![subject(), subject(), function()];
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("2 discovery steps unavailable"), "{out}");
        assert!(out.contains("1 function skipped"), "{out}");
        // Verbose lists the items with their reasons.
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("C_Sign (function entry unavailable)"), "{out}");
        assert!(
            out.contains("discovery subject (discovery unavailable)"),
            "{out}"
        );
    }

    /// CLI text: folded discovery rows leave the generic bucket and
    /// render as named histogram lines with their counts. Named
    /// product-limit rows keep today's shape (counted in the bucket
    /// beside their histogram line).
    #[test]
    fn folded_rows_leave_the_generic_bucket_with_named_lines() {
        let mut ev = evidence();
        ev.skipped = vec![
            // Two truly generic rows stay in the bucket.
            SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            },
            SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            },
            // One named product-limit row: still bucket-counted (kept).
            SkippedOut {
                name: "discovery subject".into(),
                reason: "loader context capacity 256 is exhausted".into(),
            },
        ];
        for reason in [
            "process exited mid-flight",
            "process exited mid-flight",
            "process exited mid-flight",
            "process exited mid-flight",
            "process exited mid-flight",
            "scan budget exhausted",
            "scan budget exhausted",
            "no unique attached loader context",
        ] {
            ev.skipped.push(SkippedOut {
                name: "discovery subject".into(),
                reason: reason.into(),
            });
        }
        ev.verdict();
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
            assert!(
                out.contains("3 discovery steps unavailable"),
                "{verbosity:?}: {out}"
            );
            for fragment in [
                "loader context capacity 256 is exhausted: 1",
                "process exited mid-flight: 5",
                "scan budget exhausted: 2",
                "no unique attached loader context: 1",
            ] {
                assert!(out.contains(fragment), "{verbosity:?}: {out}");
            }
        }
    }

    /// CLI text: loader and live-window gaps read as plain words,
    /// never as internal mechanism names.
    #[test]
    fn loader_gaps_use_plain_words() {
        let summary = |mutated: fn(&mut Evidence)| {
            let mut ev = evidence();
            mutated(&mut ev);
            ev.verdict();
            scope_summary_with_verbosity(
                "pid",
                &reports_fixture(),
                &ev,
                crate::cli::TextVerbosity::Concise,
            )
        };
        let out = summary(|ev| ev.unprotected_live_windows = 1);
        assert!(
            out.contains("calls made while probes were being attached may be missing"),
            "{out}"
        );
        assert!(!out.contains("unguarded live capture window"), "{out}");
        let out = summary(|ev| ev.loader_discovery.initial_set_capture.none = 1);
        assert!(
            out.contains("library-load tracking could not be confirmed"),
            "{out}"
        );
        assert!(!out.contains("live loader timing unproven"), "{out}");
        let out = summary(|ev| {
            ev.loader_discovery.initial_set_capture.none = 1;
            ev.loader_discovery.strategies.debug_state_every_hit = 2;
        });
        assert!(
            out.contains("library-load tracking missed loads it should have seen"),
            "{out}"
        );
        assert!(!out.contains("uprobe miss suspected"), "{out}");
        let out = summary(|ev| {
            ev.loader_discovery.initial_set_capture.none = 1;
            ev.loader_discovery.strategies.debug_state_every_hit = 1;
        });
        assert!(
            out.contains("library-load tracking received nothing from the kernel"),
            "{out}"
        );
        assert!(!out.contains("delivery failure suspected"), "{out}");
    }

    /// CLI text: one unconfirmed stop renders two rows (the partly
    /// paused load and the unconfirmed loader tracking); when the
    /// member-stop backstop covered the same load they fold into one
    /// row. Every other shape keeps both rows.
    #[test]
    fn pause_loader_backstop_fold_renders_one_row() {
        fn backstopped(ev: &mut Evidence) {
            ev.pause = "partial";
            ev.pause_attempts = 4;
            ev.pause_confirmed = 3;
            ev.pause_partial = 1;
            ev.loader_discovery.initial_set_capture.none = 1;
            ev.loader_discovery.initial_set_timing.unproven = 1;
            ev.loader_discovery.strategies.debug_state_every_hit = 2;
            ev.loader_discovery.hits = 4;
            ev.loader_discovery.benign_hits = 4;
            ev.member_stop_attached = 1;
            ev.member_stop_unattached = 0;
        }
        fn concise(ev: &Evidence) -> String {
            scope_summary_with_verbosity(
                "pid",
                &reports_fixture(),
                ev,
                crate::cli::TextVerbosity::Concise,
            )
        }
        // The fold: one row, in concise and verbose text alike; the
        // verdict stays PARTIAL and JSON keeps both causes.
        let mut ev = evidence();
        backstopped(&mut ev);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert!(
            ev.gap_classes.observation.causes.contains(&"pause_partial"),
            "JSON keeps the pause cause: {:?}",
            ev.gap_classes.observation.causes
        );
        assert!(
            ev.gap_classes
                .observation
                .causes
                .contains(&"loader_discovery"),
            "JSON keeps the loader cause: {:?}",
            ev.gap_classes.observation.causes
        );
        let out = concise(&ev);
        assert!(
            out.contains("1 load held only by the member-stop backstop"),
            "{out}"
        );
        assert!(!out.contains("only partly paused"), "{out}");
        assert!(!out.contains("library-load tracking"), "{out}");
        let verbose = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            verbose.contains(
                "1 load held only by the member-stop backstop (pause_partial, loader_discovery)"
            ),
            "{verbose}"
        );
        // Plural with one proven hold (run-path R5): the row claims only
        // the proven hold out of the partial loads, never all of them.
        let mut ev = evidence();
        backstopped(&mut ev);
        ev.pause_partial = 3;
        ev.pause_attempts = 6;
        ev.verdict();
        let out = concise(&ev);
        assert!(
            out.contains("1 of 3 loads held only by the member-stop backstop"),
            "{out}"
        );
        assert!(
            !out.contains("(3 loads held only by the member-stop backstop"),
            "{out}"
        );
        let verbose = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            verbose.contains(
                "1 of 3 loads held only by the member-stop backstop (pause_partial, loader_discovery)"
            ),
            "{verbose}"
        );
        // Plural with every hold proven: the count rides the folded row.
        let mut ev = evidence();
        backstopped(&mut ev);
        ev.pause_partial = 2;
        ev.pause_attempts = 5;
        ev.member_stop_attached = 2;
        ev.verdict();
        let out = concise(&ev);
        assert!(
            out.contains("2 loads held only by the member-stop backstop"),
            "{out}"
        );
        assert!(!out.contains(" of 2 loads"), "{out}");
        // More proven holds than partial loads still claim only the loads.
        let mut ev = evidence();
        backstopped(&mut ev);
        ev.pause_partial = 2;
        ev.pause_attempts = 5;
        ev.member_stop_attached = 7;
        ev.verdict();
        let out = concise(&ev);
        assert!(
            out.contains("2 loads held only by the member-stop backstop"),
            "{out}"
        );
        assert!(!out.contains(" of 2 loads"), "{out}");
        // Each violated condition unfolds back to the two rows.
        for label in [
            "unbound loader context",
            "loader timing never bound",
            "unaccounted loader hit",
            "no backstop hold",
            "backstop resumed unattached",
            "learned-file row present",
        ] {
            let mut ev = evidence();
            backstopped(&mut ev);
            match label {
                "unbound loader context" => {
                    ev.loader_discovery.strategies.unavailable = 1;
                    ev.loader_discovery.dlopen_timing.none = 1;
                }
                "loader timing never bound" => {
                    ev.loader_discovery.initial_set_timing.none = 1;
                    ev.loader_discovery.initial_set_timing.unproven = 0;
                }
                "unaccounted loader hit" => {
                    ev.loader_discovery.benign_hits = 3;
                }
                "no backstop hold" => {
                    ev.member_stop_attached = 0;
                }
                "backstop resumed unattached" => {
                    ev.member_stop_unattached = 1;
                }
                "learned-file row present" => {
                    ev.skipped = vec![SkippedOut {
                        name: "learned provider file".into(),
                        reason: LEARNED_FIRST_RUN_REASON.into(),
                    }];
                }
                _ => unreachable!("table label {label}"),
            }
            ev.verdict();
            let out = concise(&ev);
            assert!(out.contains("only partly paused"), "{label}: {out}");
            assert!(
                out.contains("library-load tracking could not be confirmed"),
                "{label}: {out}"
            );
            assert!(!out.contains("member-stop backstop"), "{label}: {out}");
        }
        // A single row needs no fold: pause-only and loader-only
        // shapes keep their one row.
        let mut ev = evidence();
        backstopped(&mut ev);
        ev.loader_discovery.initial_set_capture.none = 0;
        ev.loader_discovery.initial_set_timing.unproven = 0;
        ev.verdict();
        let out = concise(&ev);
        assert!(out.contains("1 load only partly paused"), "{out}");
        assert!(!out.contains("library-load tracking"), "{out}");
        assert!(!out.contains("member-stop backstop"), "{out}");
        let mut ev = evidence();
        backstopped(&mut ev);
        ev.pause = "sigstop";
        ev.pause_attempts = 4;
        ev.pause_confirmed = 4;
        ev.pause_partial = 0;
        ev.verdict();
        let out = concise(&ev);
        assert!(!out.contains("only partly paused"), "{out}");
        assert!(
            out.contains("library-load tracking could not be confirmed"),
            "{out}"
        );
        assert!(!out.contains("member-stop backstop"), "{out}");
    }

    /// CLI text: the default text keeps one discovery retry total
    /// while -v keeps the per-class event counts, so a folded row
    /// count no longer hides its multiplicity either way. Empty maps
    /// render nothing, and retries without a skipped row stay quiet.
    #[test]
    fn retry_total_in_default_text_breakdown_under_verbose() {
        let mut ev = evidence();
        ev.skipped = vec![SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        }];
        ev.discovery_retry_classes = BTreeMap::from([
            ("process-view".to_string(), 72),
            ("other".to_string(), 15),
            ("maps-snapshot".to_string(), 0),
        ]);
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("discovery retries: 87"), "{out}");
        assert!(!out.contains("other x15"), "{out}");
        assert!(!out.contains("process view x72"), "{out}");
        assert!(!out.contains("maps-snapshot"), "{out}");
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            out.contains("discovery retries: other x15, process view x72"),
            "{out}"
        );
        assert!(!out.contains("maps-snapshot"), "{out}");
        // Empty maps render no fragment.
        let mut ev = evidence();
        ev.skipped = vec![SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        }];
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(!out.contains("discovery retries"), "{out}");
        // Retries without a skipped row stay quiet: the fragment
        // belongs to the skipped cause.
        let mut ev = evidence();
        ev.pause = "partial";
        ev.pause_attempts = 1;
        ev.pause_partial = 1;
        ev.discovery_retry_classes = BTreeMap::from([("other".to_string(), 9)]);
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("1 load only partly paused"), "{out}");
        assert!(!out.contains("discovery retries"), "{out}");
    }

    /// CLI text: the verbose dominant-class fragment is gone,
    /// subsumed by the retry total in the default text and the full
    /// breakdown under -v.
    #[test]
    fn verbose_drops_the_dominant_class_fragment() {
        let mut ev = evidence();
        ev.skipped = vec![SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        }];
        ev.discovery_retry_classes = BTreeMap::from([
            ("process-view".to_string(), 19861),
            ("process-ended".to_string(), 341),
            ("other".to_string(), 300),
        ]);
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(!out.contains("dominant retry class"), "{out}");
        assert!(out.contains("discovery retries: 20502"), "{out}");
        assert!(!out.contains("other x300"), "{out}");
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(!out.contains("dominant retry class"), "{out}");
        assert!(
            out.contains("discovery retries: other x300, process-ended x341, process view x19861"),
            "{out}"
        );
    }

    /// CLI text: the descendant-gap row splits, in plain words, into
    /// members seen after start versus never seen (run-path R6: no
    /// internal "admitted/scanned" wording). The total still gates the verdict, and
    /// a corrupt split (admitted above the total) clamps instead of
    /// rendering a negative remainder.
    #[test]
    fn descendant_gap_split_names_seen_after_start_and_never_seen() {
        let mut ev = evidence();
        ev.pid_descendant_gaps = 32;
        ev.pid_descendant_gaps_admitted = 5;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
            assert!(
                out.contains("32 short-lived process gaps (5 seen after start, 27 never seen)"),
                "{verbosity:?}: {out}"
            );
            assert!(!out.contains("admitted/scanned"), "{verbosity:?}: {out}");
        }
        // Nothing admitted: the whole count was never observed.
        let mut ev = evidence();
        ev.pid_descendant_gaps = 19;
        ev.pid_descendant_gaps_admitted = 0;
        ev.verdict();
        let out = scope_summary("pid", &reports_fixture(), &ev);
        assert!(
            out.contains("19 short-lived process gaps (0 seen after start, 19 never seen)"),
            "{out}"
        );
        // Singular stays singular.
        let mut ev = evidence();
        ev.pid_descendant_gaps = 1;
        ev.pid_descendant_gaps_admitted = 1;
        ev.verdict();
        let out = scope_summary("pid", &reports_fixture(), &ev);
        assert!(
            out.contains("1 short-lived process gap (1 seen after start, 0 never seen)"),
            "{out}"
        );
        // A corrupt split clamps: admitted never renders above total.
        let mut ev = evidence();
        ev.pid_descendant_gaps = 2;
        ev.pid_descendant_gaps_admitted = 9;
        ev.verdict();
        let out = scope_summary("pid", &reports_fixture(), &ev);
        assert!(
            out.contains("2 short-lived process gaps (2 seen after start, 0 never seen)"),
            "{out}"
        );
    }

    /// The versioned evidence publishes the new gap keys as u64
    /// counts beside the existing gap counts.
    #[test]
    fn versioned_evidence_publishes_the_new_gap_keys() {
        let mut ev = evidence();
        ev.pid_descendant_gaps = 32;
        ev.pid_descendant_gaps_admitted = 5;
        ev.member_stop_attached = 1;
        ev.member_stop_unattached = 0;
        ev.verdict();
        let document = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let evidence = &document["evidence"];
        assert_eq!(evidence["pid_descendant_gaps_admitted"], 5);
        assert!(evidence["pid_descendant_gaps_admitted"].is_u64());
        assert_eq!(evidence["member_stop_attached"], 1);
        assert!(evidence["member_stop_attached"].is_u64());
        assert_eq!(evidence["member_stop_unattached"], 0);
        assert!(evidence["member_stop_unattached"].is_u64());
    }

    /// CLI text: when names are the only gap, counts are complete and
    /// the names follow the standard table unconfirmed — never
    /// "withheld" above a table that names them.
    #[test]
    fn attribution_only_coverage_names_unconfirmed_standard_names() {
        let mut ev = evidence();
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(
            out.contains(
                "coverage: partial - counts complete; function names follow the standard PKCS#11 table \
                 but their layout was not verified from scan (add --manifest to confirm positions for mechanism decoding)"
            ),
            "{out}"
        );
        assert!(!out.contains("names withheld"), "{out}");
        assert!(!out.contains("counted but not named"), "{out}");
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("coverage: partial - counts complete"), "{out}");
        assert!(out.contains("semantic_unverified_slots"), "{out}");
        assert!(out.contains("68"), "{out}");
        // Beside a concrete gap the group keeps its label, reworded.
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("names unconfirmed"), "{out}");
        assert!(!out.contains("names withheld"), "{out}");
    }

    /// F2: attribution-only text must state the same PARTIAL verdict as
    /// JSON (`evidence.completeness: PARTIAL`, `attribution_only`), in
    /// plain words: partial, with counts complete and names unconfirmed.
    /// Never `coverage: counts complete` without the partial verdict.
    #[test]
    fn attribution_only_coverage_states_partial_with_counts_complete() {
        let mut ev = evidence();
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
            assert!(
                out.contains("coverage: partial"),
                "{verbosity:?} states partial like JSON: {out}"
            );
            assert!(
                out.contains("counts complete"),
                "{verbosity:?} keeps counts complete: {out}"
            );
            assert!(
                !out.contains("coverage: counts complete"),
                "{verbosity:?} never contradicts JSON with a complete verdict: {out}"
            );
        }
    }

    /// CLI text: the frame header states the scope once, and the
    /// privacy mode only under -v.
    #[test]
    fn frame_header_states_scope_once_without_default_privacy() {
        let mut ev = evidence();
        ev.verdict();
        let frame = |verbosity| {
            live_scoped_with_verbosity(
                &[],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "pid",
                &BTreeMap::new(),
                verbosity,
            )
        };
        let out = frame(crate::cli::TextVerbosity::Concise);
        assert!(
            out.contains("p11scope - PID scope - up 00:00:00 - mode profile - /opt/p11.so\n"),
            "{out}"
        );
        assert!(!out.contains("privacy="), "{out}");
        assert!(!out.contains("Scope: PID scope"), "{out}");
        let out = frame(crate::cli::TextVerbosity::Verbose);
        assert!(out.contains("privacy=allowlisted"), "{out}");
        assert!(!out.contains("Scope: PID scope"), "{out}");
        let out = frame(crate::cli::TextVerbosity::Quiet);
        assert!(!out.contains("privacy="), "{out}");
    }

    /// CLI text: an owned run that never paused while its command ran
    /// ahead names the missed load and the `--pause auto` remedy; a
    /// command with no missed load keeps the generic reasons.
    #[test]
    fn owned_run_without_pause_names_the_missed_provider_load() {
        const REMEDY: &str = "the command loaded its provider before probes attached; \
                              rerun with --pause auto";
        let subject = || SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        };
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.slots = 0;
        ev.active_slots = 0;
        ev.child_still_running = Some(false);
        ev.unprotected_live_windows = 1;
        ev.discovery_truncated = 1;
        ev.skipped = vec![subject(), subject()];
        ev.verdict();
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Quiet,
        ] {
            let out = scope_summary_with_verbosity("pid", &[], &ev, verbosity);
            assert!(
                out.contains(&format!("coverage: partial - {REMEDY}")),
                "{verbosity:?}: {out}"
            );
            assert!(
                !out.contains("no provider files found"),
                "{verbosity:?}: {out}"
            );
        }
        let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Verbose);
        assert!(out.contains(REMEDY), "{out}");
        assert!(out.contains("unprotected_live_windows"), "{out}");
        // No missed load: a bare command keeps the generic reasons.
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.slots = 0;
        ev.active_slots = 0;
        ev.child_still_running = Some(false);
        ev.unprotected_live_windows = 1;
        ev.skipped = vec![subject()];
        ev.verdict();
        let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
        assert!(!out.contains(REMEDY), "{out}");
        assert!(out.contains("no provider files found"), "{out}");
        // Pause protection was used: no remedy either.
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.slots = 0;
        ev.active_slots = 0;
        ev.child_still_running = Some(false);
        ev.pause = "sigstop";
        ev.pause_attempts = 1;
        ev.pause_confirmed = 1;
        ev.unprotected_live_windows = 1;
        ev.discovery_truncated = 1;
        ev.verdict();
        let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
        assert!(!out.contains(REMEDY), "{out}");
        // Not an owned run: no remedy.
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.slots = 0;
        ev.active_slots = 0;
        ev.unprotected_live_windows = 1;
        ev.discovery_truncated = 1;
        ev.verdict();
        let out = scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
        assert!(!out.contains(REMEDY), "{out}");
    }

    /// CLI text: one latency legend, and no function table at all
    /// when nothing was called.
    #[test]
    fn empty_capture_omits_table_and_keeps_one_legend() {
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(!out.contains("FUNCTION"), "{out}");
        assert!(!out.contains("CALLS = completed calls"), "{out}");
        assert!(!out.contains("Latency units"), "{out}");
        assert!(!out.contains("log2-bucket approximation"), "{out}");
        let out = live_scoped_with_verbosity(
            &reports_fixture(),
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("FUNCTION"), "{out}");
        assert_eq!(
            out.matches("log2-bucket approximation, lower bound")
                .count(),
            1,
            "{out}"
        );
    }

    /// CLI text: a refused pause prints one plain line saying why, at
    /// every verbosity, and nothing when the pause was not refused.
    #[test]
    fn refused_pause_prints_one_plain_line() {
        use crate::cli::TextVerbosity;
        for (refused, line) in [
            ("interrupted", "pause refused: interrupted by operator stop"),
            (
                "refused",
                "pause refused: protection could not be completed",
            ),
        ] {
            let mut ev = evidence();
            ev.pause = "partial";
            ev.pause_attempts = 1;
            ev.pause_partial = 1;
            ev.pause_refused = Some(refused);
            ev.verdict();
            for verbosity in [
                TextVerbosity::Concise,
                TextVerbosity::Verbose,
                TextVerbosity::Quiet,
            ] {
                let out = live_scoped_with_verbosity(
                    &[],
                    &ev,
                    Duration::ZERO,
                    "/opt/p11.so",
                    "profile",
                    CapturePolicy::Allowlisted,
                    "pid",
                    &BTreeMap::new(),
                    verbosity,
                );
                assert!(out.contains(line), "{out}");
                assert_eq!(
                    out.matches("pause refused:").count(),
                    1,
                    "exactly one refusal line: {out}"
                );
            }
        }
        let mut ev = evidence();
        ev.pause = "partial";
        ev.pause_attempts = 1;
        ev.pause_partial = 1;
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            TextVerbosity::Concise,
        );
        assert!(!out.contains("pause refused:"), "{out}");
    }

    /// A zero-snapshot terminal names the failed read in coverage and in
    /// JSON: PARTIAL with the `snapshot_failure` cause beside the field.
    #[test]
    fn snapshot_failure_names_the_failed_read_in_text_and_json() {
        let degraded = crate::metrics::CaptureSnapshot::degraded_counter(
            "read_rvs",
            crate::metrics::KernelEvidence::default(),
            "counter collection unavailable (read_rvs)".to_string(),
        );
        let mut ev = evidence();
        apply_snapshot_failure(&mut ev, &degraded);
        assert_eq!(ev.snapshot_failure, Some("read_rvs"));
        assert_eq!(ev.completeness, "PARTIAL");
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(
            out.contains("aggregate snapshot unavailable (read_rvs): function counts unknown"),
            "{out}"
        );
        let document = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(document["evidence"]["snapshot_failure"], "read_rvs");
        let causes = document["evidence"]["gap_classes"]["observation"]["causes"]
            .as_array()
            .expect("observation causes");
        assert!(
            causes.iter().any(|cause| cause == "snapshot_failure"),
            "{causes:?}"
        );
    }

    /// CLI text: the function table names each row's provider file, so
    /// identical function names from two providers stay distinct;
    /// shared and unknown rows say so instead of guessing.
    #[test]
    fn function_table_names_each_rows_provider() {
        fn module(id: u32, path: &str) -> DiscoveredModule {
            let mut module = discovered_fixture();
            module.id = crate::plan::ModuleId(id);
            module.path = path.into();
            module
        }
        let mut ev = evidence();
        ev.discovery.modules = vec![module(0, "/opt/a.so"), module(1, "/opt/b.so")];
        ev.verdict();
        let mut first = report("C_Initialize", 188, 0, false);
        first.module = Some(crate::plan::ModuleId(0));
        let mut second = report("C_Initialize", 2, 0, false);
        second.module = Some(crate::plan::ModuleId(1));
        let mut shared = report("C_Sign", 30, 0, false);
        shared.module_ambiguous = true;
        let unknown = report("C_Digest", 4001, 0, false);
        let out = live_scoped_with_verbosity(
            &[first, second, shared, unknown],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "system",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("PROVIDER"), "{out}");
        let line_for = |text: &str| {
            out.lines()
                .find(|line| line.contains(text))
                .unwrap_or_else(|| panic!("missing {text} in:\n{out}"))
                .to_string()
        };
        assert!(line_for("188").contains("a.so"), "{out}");
        assert!(line_for("C_Sign").contains("two providers"), "{out}");
        assert!(line_for("C_Digest").contains("unknown"), "{out}");
        let twins: Vec<String> = out
            .lines()
            .filter(|line| line.contains("C_Initialize"))
            .map(str::to_string)
            .collect();
        assert_eq!(twins.len(), 2, "{out}");
        assert!(twins.iter().any(|line| line.contains("a.so")), "{out}");
        assert!(twins.iter().any(|line| line.contains("b.so")), "{out}");
    }

    /// CLI text: the Initialize marker reports the outcome only; the
    /// provider column beside it names the file.
    #[test]
    fn initialization_suffix_never_claims_a_provider() {
        let mut ok = report("C_Initialize", 2, 0, false);
        ok.rv_counts.insert(pkcs11_types::CkRv::OK.0, 2);
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[ok],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("[init: ok]"), "{out}");
        assert!(!out.contains("potential provider"), "{out}");
    }

    /// v070-ckr-reasons: concise profile text names each function's
    /// failure reasons (`CKR_*` with counts), not just error counts.
    /// Successes are never listed as reasons.
    #[test]
    fn concise_text_names_per_function_ckr_reasons() {
        let mut row = report("C_Login", 5, 0, false);
        row.errors = 4;
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 1);
        row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 3);
        row.rv_counts
            .insert(pkcs11_types::CkRv::USER_NOT_LOGGED_IN.0, 1);
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[row],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("ERROR REASONS:"), "{out}");
        assert!(
            out.contains("C_Login: CKR_PIN_INCORRECT x3, CKR_USER_NOT_LOGGED_IN x1"),
            "{out}"
        );
        assert!(!out.contains("CKR_OK"), "{out}");
    }

    /// v070-ckr-reasons: concise text bounds each function to its top
    /// three reasons plus an `and N more` tail.
    #[test]
    fn concise_text_bounds_reasons_to_top_three_with_and_more() {
        let mut row = report("C_Sign", 15, 0, false);
        row.errors = 15;
        for (rv, count) in [
            (pkcs11_types::CkRv::GENERAL_ERROR.0, 5),
            (pkcs11_types::CkRv::DEVICE_ERROR.0, 4),
            (pkcs11_types::CkRv::KEY_HANDLE_INVALID.0, 3),
            (pkcs11_types::CkRv::SESSION_HANDLE_INVALID.0, 2),
            (pkcs11_types::CkRv::OPERATION_NOT_INITIALIZED.0, 1),
        ] {
            row.rv_counts.insert(rv, count);
        }
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[row],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(
            out.contains(
                "C_Sign: CKR_GENERAL_ERROR x5, CKR_DEVICE_ERROR x4, \
                 CKR_KEY_HANDLE_INVALID x3, and 2 more"
            ),
            "{out}"
        );
        assert!(!out.contains("CKR_SESSION_HANDLE_INVALID"), "{out}");
        assert!(!out.contains("CKR_OPERATION_NOT_INITIALIZED"), "{out}");
    }

    /// v070-ckr-reasons: verbose text lists every distinct failure
    /// reason per function, with no truncation tail.
    #[test]
    fn verbose_text_lists_every_distinct_ckr_reason() {
        let mut row = report("C_Sign", 15, 0, false);
        row.errors = 15;
        for (rv, count) in [
            (pkcs11_types::CkRv::GENERAL_ERROR.0, 5),
            (pkcs11_types::CkRv::DEVICE_ERROR.0, 4),
            (pkcs11_types::CkRv::KEY_HANDLE_INVALID.0, 3),
            (pkcs11_types::CkRv::SESSION_HANDLE_INVALID.0, 2),
            (pkcs11_types::CkRv::OPERATION_NOT_INITIALIZED.0, 1),
        ] {
            row.rv_counts.insert(rv, count);
        }
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[row],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        for name in [
            "CKR_GENERAL_ERROR x5",
            "CKR_DEVICE_ERROR x4",
            "CKR_KEY_HANDLE_INVALID x3",
            "CKR_SESSION_HANDLE_INVALID x2",
            "CKR_OPERATION_NOT_INITIALIZED x1",
        ] {
            assert!(out.contains(name), "{out}");
        }
        assert!(!out.contains("and 2 more"), "{out}");
    }

    /// v070-ckr-reasons: unregistered (vendor) return codes render as
    /// verbatim hex, never as a guessed name.
    #[test]
    fn text_reasons_render_vendor_codes_as_hex() {
        let mut row = report("C_Login", 3, 0, false);
        row.errors = 3;
        row.rv_counts.insert(0x8000_0001, 2);
        row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 1);
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[row],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("0x80000001 x2"), "{out}");
        assert!(!out.contains("CKR_UNKNOWN"), "{out}");
    }

    /// v070-ckr-reasons: a function with errors but no error breakdown
    /// in `rv_counts` (the return-value table read failed) degrades to
    /// a named gap instead of stopping the view.
    #[test]
    fn text_reasons_degrade_when_the_breakdown_is_unavailable() {
        let mut row = report("C_Sign", 3, 0, false);
        row.errors = 3;
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[row],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("FUNCTION"), "{out}");
        assert!(
            out.contains("C_Sign: 3 errors (return-code breakdown unavailable)"),
            "{out}"
        );
    }

    /// v070-ckr-reasons: a clean capture renders no reasons section at
    /// all — the addition is invisible without failures.
    #[test]
    fn clean_capture_text_has_no_error_reasons_section() {
        let mut row = report("C_Sign", 3, 0, false);
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 3);
        let mut ev = evidence();
        ev.verdict();
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let out = live_scoped_with_verbosity(
                &[row.clone()],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "pid",
                &BTreeMap::new(),
                verbosity,
            );
            assert!(!out.contains("ERROR REASONS"), "{verbosity:?}: {out}");
        }
    }

    /// v070-ckr-reasons: profile JSON carries `rv_names` beside the
    /// existing hex-keyed `rv_counts`: every registered code maps to
    /// its `CKR_*` name, unregistered codes stay hex-only.
    #[test]
    fn profile_json_carries_rv_names_next_to_rv_counts() {
        let mut row = report("C_Login", 6, 0, false);
        row.errors = 5;
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 1);
        row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 3);
        row.rv_counts.insert(0x8000_0001, 2);
        let ev = evidence();
        let state = state_fixture();
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::Allowlisted,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let profile = profile_json(&[row], VersionedEvidence::wrap(&ev), &state, &capture);
        let function = &profile["functions"][0];
        assert_eq!(
            function["rv_counts"],
            serde_json::json!({
                "0x0000000000000000": 1,
                "0x00000000000000a0": 3,
                "0x0000000080000001": 2,
            }),
            "{profile}"
        );
        assert_eq!(
            function["rv_names"],
            serde_json::json!({
                "0x0000000000000000": "CKR_OK",
                "0x00000000000000a0": "CKR_PIN_INCORRECT",
            }),
            "{profile}"
        );
    }

    /// v070-ckr-reasons: the metrics lane shares the same renderer, so
    /// its rows carry `rv_names` too.
    #[test]
    fn metrics_json_carries_rv_names_next_to_rv_counts() {
        let mut row = report("C_Login", 4, 0, false);
        row.errors = 3;
        row.rv_counts.insert(pkcs11_types::CkRv::OK.0, 1);
        row.rv_counts.insert(pkcs11_types::CkRv::PIN_INCORRECT.0, 3);
        let ev = evidence();
        let document = json(
            &[row],
            &ev,
            &CaptureMeta {
                started: "t0",
                ended: "t1",
                kernel: "6.8.0",
                policy: CapturePolicy::AggregateOnly,
                scope: "pid",
                caller: None,
                ring_bytes: p11scope_ebpf_common::RING_BYTES,
                drain_interval_ms: 1000,
            },
        );
        assert_eq!(
            document["functions"][0]["rv_names"],
            serde_json::json!({
                "0x0000000000000000": "CKR_OK",
                "0x00000000000000a0": "CKR_PIN_INCORRECT",
            }),
            "{document}"
        );
    }

    /// F2: with lost events, concise and verbose show coverage once —
    /// the `call records lost` fragment — without the duplicate
    /// `Coverage partial: event detail was lost` sentence.
    #[test]
    fn profile_summary_shows_coverage_once_with_event_loss() {
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.verdict();
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
            assert!(out.contains("12 call records lost"), "{verbosity:?}: {out}");
            assert!(
                !out.contains("event detail was lost"),
                "{verbosity:?} duplicates coverage: {out}"
            );
            assert!(
                !out.contains("Aggregate counts use the counter maps"),
                "{verbosity:?} duplicates coverage: {out}"
            );
            // One coverage verdict, not two worded differently.
            let coverage_lines = out
                .lines()
                .filter(|line| line.to_lowercase().starts_with("coverage:"))
                .count();
            assert_eq!(coverage_lines, 1, "{verbosity:?}: {out}");
        }
    }

    /// CLI-1: the verbose profile summary pairs every machine name with
    /// its plain reason and keeps the module-gap section.
    #[test]
    fn verbose_profile_summary_pairs_machine_names_with_plain_reasons() {
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.semantic_unverified_slots = 68;
        ev.discovery.conflicts = 1;
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/x.so".into(),
            reason: "capacity".into(),
        });
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            out.contains("calls may be missing (observation lossy)"),
            "{out}"
        );
        assert!(out.contains("12 call records lost (event_loss)"), "{out}");
        assert!(
            out.contains("names unconfirmed (attribution withheld)"),
            "{out}"
        );
        assert!(
            out.contains(
                "function names follow the standard PKCS#11 table but their layout was not verified \
                 from scan (add --manifest to confirm positions for mechanism decoding) (68 slots; semantic_unverified_slots)"
            ),
            "{out}"
        );
        assert!(out.contains("(discovery_conflicts)"), "{out}");
        assert!(out.contains("Module gaps"), "{out}");
    }

    /// CLI-1: the quiet profile summary is totals and coverage only.
    #[test]
    fn quiet_profile_summary_keeps_totals_and_coverage_only() {
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        let out = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Quiet,
        );
        assert!(out.contains("1 completed call;"), "{out}");
        assert!(out.contains("coverage: partial"), "{out}");
        assert!(!out.contains("Attribution:"), "{out}");
        assert!(!out.contains("Module gaps"), "{out}");
    }

    /// Item 25: the shared totals line singularizes one of each count.
    #[test]
    fn totals_line_singularizes_one() {
        assert_eq!(
            totals_line(1, 1, 1),
            "1 completed call; 1 returned error; 1 entry without an observed return."
        );
        assert_eq!(
            totals_line(2, 1, 0),
            "2 completed calls; 1 returned error; 0 entries without an observed return."
        );
        assert_eq!(
            totals_line(0, 0, 0),
            "0 completed calls; 0 returned errors; 0 entries without an observed return."
        );
    }

    /// CLI-1: a COMPLETE verdict reads `coverage: complete`.
    #[test]
    fn complete_coverage_reads_complete() {
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
            crate::cli::TextVerbosity::Quiet,
        ] {
            let out = scope_summary_with_verbosity("pid", &reports_fixture(), &ev, verbosity);
            assert!(out.contains("coverage: complete"), "{verbosity:?}: {out}");
        }
    }

    /// CLI-1: the concise live frame keeps the tables and the `-v`
    /// hint; the Evidence line is verbose-only.
    #[test]
    fn concise_live_frame_keeps_tables_and_hint_without_evidence() {
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
            [(0x250, mech_stat(8, 1))].into_iter().collect();
        let out = live_scoped_with_verbosity(
            &[report("C_Sign", 10, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("FUNCTION"), "{out}");
        assert!(out.contains("C_Sign"), "{out}");
        assert!(out.contains("MECHANISM"), "{out}");
        assert!(out.contains("CKM_SHA256"), "{out}");
        assert!(out.contains("coverage: partial"), "{out}");
        assert!(!out.contains("Evidence:"), "{out}");
        assert!(out.contains(crate::cli::VERBOSE_HINT), "{out}");
    }

    /// CLI text: the concise metrics frame keeps the `-v` hint last —
    /// the counter-collection block reads before it, so a
    /// `--select-endpoint` report line inserted before the hint lands
    /// after that block instead of orphaned past the hint.
    #[test]
    fn concise_counter_frame_reads_counter_block_before_hint() {
        let mut fixture = crate::metrics::ConsumerFixture::new();
        let snapshot = fixture.fresh(CounterMode::Counts, 1, 5, None).unwrap();
        let mut ev = evidence();
        ev.verdict();
        let frame = live_snapshot_scoped(
            &snapshot,
            &ev,
            Duration::ZERO,
            "owned",
            "metrics",
            CapturePolicy::AggregateOnly,
            "pid",
            &BTreeMap::new(),
            None,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
        );
        let hint = crate::cli::VERBOSE_HINT;
        assert!(frame.contains("Counter collection:"), "{frame}");
        assert!(
            frame.ends_with(&format!("{hint}\n")),
            "hint stays last: {frame}"
        );
        assert!(
            frame.find("Counter collection:").unwrap() < frame.find(hint).unwrap(),
            "counter block reads before the hint: {frame}"
        );
    }

    /// CLI-1: the verbose live frame keeps Evidence and no hint.
    #[test]
    fn verbose_live_frame_keeps_evidence_without_hint() {
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[report("C_Sign", 10, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("Evidence:"), "{out}");
        assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
    }

    /// CLI-1: the quiet live frame is header, totals and coverage only.
    #[test]
    fn quiet_live_frame_keeps_header_totals_coverage_only() {
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[report("C_Sign", 10, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Quiet,
        );
        assert!(out.contains("p11scope - PID scope"), "{out}");
        assert!(out.contains("10 completed calls;"), "{out}");
        assert!(out.contains("coverage: partial"), "{out}");
        assert!(!out.contains("FUNCTION"), "{out}");
        assert!(!out.contains("Evidence:"), "{out}");
        assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
    }

    /// The omission record the planner writes for an admitted provider whose
    /// growth did not fit (`plan::tests` pins the planner to this shape).
    const GROWTH_OMISSION_RECORD: &str = "admitted module needs 2 more; only 512 attach slots \
         are available; 511 are in use - 2 endpoints not attached; kept its 511 attached endpoints";

    /// G-03: an admitted provider whose growth did not fit is partially
    /// covered, not refused. The live view counts it apart from the modules
    /// refused whole, the verdict stays PARTIAL, and the JSON evidence
    /// carries the record verbatim.
    #[test]
    fn live_view_counts_a_partially_covered_module_apart_from_refused_ones() {
        let mut ev = evidence();
        ev.discovery.modules_skipped = vec![
            SkippedOut {
                name: "/opt/new.so".into(),
                reason: "module needs 3 more; only 512 attach slots are available; 511 are in \
                         use - refusing to attach a prefix"
                    .into(),
            },
            SkippedOut {
                name: "/opt/grown.so".into(),
                reason: GROWTH_OMISSION_RECORD.into(),
            },
        ];
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let out = live(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(out.contains("1 provider file not watched"), "{out}");
        assert!(out.contains("1 provider file partially covered"), "{out}");
        assert!(!out.contains("2 provider files not watched"), "{out}");
        let value = versioned_evidence(&ev);
        assert_eq!(value["modules_skipped"][1]["name"], "/opt/grown.so");
        assert_eq!(
            value["modules_skipped"][1]["reason"],
            GROWTH_OMISSION_RECORD
        );
    }

    /// Coverage line (tier-3 review of port3 fix2): one provider file
    /// with both a growth omission and a capacity lowering counts one
    /// partially covered file, not two records; a file with a whole
    /// refusal and a lowering counts once, as not watched. The
    /// module-gaps listing still carries both records verbatim — only
    /// the coverage counts dedupe by file.
    #[test]
    fn one_module_with_omission_and_lowering_counts_one_file() {
        const LOWERING_RECORD: &str = "68 semantic endpoints attached count-only for capacity: \
             no room for fresh semantic cells; 2112 of 2112 attach slots are in use \
             (2044 active, 68 retired)";
        let omission = || SkippedOut {
            name: "/opt/p.so".into(),
            reason: GROWTH_OMISSION_RECORD.into(),
        };
        let lowering = || SkippedOut {
            name: "/opt/p.so".into(),
            reason: LOWERING_RECORD.into(),
        };
        let summary = |skipped: Vec<SkippedOut>| {
            let mut ev = evidence();
            ev.discovery.modules_skipped = skipped;
            ev.verdict();
            scope_summary_with_verbosity(
                "pid",
                &reports_fixture(),
                &ev,
                crate::cli::TextVerbosity::Concise,
            )
        };
        // Omission + lowering: one file partially covered.
        let out = summary(vec![omission(), lowering()]);
        assert!(out.contains("1 provider file partially covered"), "{out}");
        assert!(!out.contains("2 provider files partially covered"), "{out}");
        // Refusal + lowering: the file counts once, as not watched.
        // (The gaps listing below still names the lowering row
        // "partially covered"; only the count fragment dedupes.)
        let out = summary(vec![
            SkippedOut {
                name: "/opt/p.so".into(),
                reason: "module needs 68 more; only 512 attach slots are available; 480 are in \
                     use - refusing to attach a prefix"
                    .into(),
            },
            lowering(),
        ]);
        assert!(out.contains("1 provider file not watched"), "{out}");
        assert!(
            !out.contains("provider file partially covered")
                && !out.contains("provider files partially covered"),
            "{out}"
        );
        // The listing still shows both records; only the counts dedupe.
        let mut ev = evidence();
        ev.discovery.modules_skipped = vec![omission(), lowering()];
        ev.verdict();
        let value = versioned_evidence(&ev);
        assert_eq!(value["modules_skipped"][0]["name"], "/opt/p.so");
        assert_eq!(value["modules_skipped"][1]["name"], "/opt/p.so");
        assert_eq!(value["modules_skipped"][1]["reason"], LOWERING_RECORD);
    }

    /// The terminal summary names a refused module with its reason in plain
    /// words and the way to capture it alone.
    #[test]
    fn scope_summary_names_a_refused_module_with_its_hint() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/p11-kit-trust.so".into(),
            reason: "module needs 68 more; only 512 attach slots are available; 480 are in use \
                 (480 active, 0 retired; held by /opt/other.so 480) - refusing to attach a prefix"
                .into(),
        });
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("1 provider file not watched"), "{text}");
        assert!(text.contains("Module gaps (showing 1 of 1):"), "{text}");
        assert!(
            text.contains("/opt/p11-kit-trust.so: not attached - "),
            "{text}"
        );
        assert!(text.contains("module needs 68 more"), "{text}");
        assert!(
            text.contains("capture it alone with --module /opt/p11-kit-trust.so"),
            "{text}"
        );
    }

    /// The terminal summary explains withheld attribution in plain words:
    /// how many mapped providers have no manifest at all, naming them, so
    /// PARTIAL coverage reads as a cause rather than an alarm. Verbose
    /// repeats the remedy when the observed calls could use one;
    /// concise keeps it once in Coverage.
    #[test]
    fn scope_summary_names_providers_without_manifests() {
        let mut softhsm = discovered_fixture();
        softhsm.path = "/usr/lib64/pkcs11/libsofthsm2.so".into();
        softhsm.sources = vec!["scan", "manifest"];
        let mut nss = discovered_fixture();
        nss.id = ModuleId(1);
        nss.ino = 22;
        nss.path = "/opt/firefox/libsoftokn3.so".into();
        nss.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![softhsm, nss];
        ev.semantic_unverified_slots = 212;
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &[unverified_report("C_SignInit", 1)],
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            text.contains(
                "Attribution: 1 of 2 mapped provider files has no manifest (/opt/firefox/libsoftokn3.so); \
                 counts are exact, names are unconfirmed"
            ),
            "{text}"
        );
        assert!(
            text.contains("rerun with --manifest for provider files with unverified tables"),
            "{text}"
        );
    }

    /// Verbose repeats the remedy only when the observed calls could
    /// gain from a manifest: proven non-carrying calls keep the
    /// factual line but drop "rerun with --manifest".
    #[test]
    fn scope_summary_without_manifest_relevant_calls_omits_the_remedy() {
        let mut nss = discovered_fixture();
        nss.path = "/opt/firefox/libsoftokn3.so".into();
        nss.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![nss];
        ev.semantic_unverified_slots = 136;
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &[report("C_CloseSession", 6, 0, false)],
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            text.contains(
                "Attribution: 1 of 1 mapped provider file has no manifest (/opt/firefox/libsoftokn3.so); \
                 counts are exact, names are unconfirmed"
            ),
            "{text}"
        );
        assert!(!text.contains("rerun with --manifest"), "{text}");
    }

    /// Twin: mechanism-carrying calls on layout-unproven slots keep
    /// the verbose remedy: a manifest could attribute exactly them.
    #[test]
    fn scope_summary_with_unverified_carrying_calls_keeps_the_remedy() {
        let mut nss = discovered_fixture();
        nss.path = "/opt/firefox/libsoftokn3.so".into();
        nss.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![nss];
        ev.semantic_unverified_slots = 136;
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &[unverified_report("C_SignInit", 2)],
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            text.contains("rerun with --manifest for provider files with unverified tables"),
            "{text}"
        );
    }

    /// Plural twin: two unattested providers read as "have", naming both.
    #[test]
    fn scope_summary_names_providers_without_manifests_plural() {
        let mut a = discovered_fixture();
        a.path = "/opt/a.so".into();
        a.sources = vec!["scan"];
        let mut b = discovered_fixture();
        b.id = ModuleId(1);
        b.ino = 22;
        b.path = "/opt/b.so".into();
        b.sources = vec!["scan", "prearm"];
        let mut c = discovered_fixture();
        c.id = ModuleId(2);
        c.ino = 33;
        c.path = "/opt/c.so".into();
        c.sources = vec!["scan", "manifest"];
        let mut ev = evidence();
        ev.discovery.modules = vec![a, b, c];
        ev.semantic_unverified_slots = 9;
        ev.verdict();
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(
            text.contains(
                "Attribution: 2 of 3 mapped provider files have no manifest (/opt/a.so, /opt/b.so); \
                 counts are exact, names are unconfirmed"
            ),
            "{text}"
        );
    }

    /// PID scope covers one process: the aggregate note stays silent,
    /// and the header already named the scope, so no scope line repeats it.
    #[test]
    fn scope_summary_for_pid_scope_omits_the_aggregate_note() {
        let mut ev = evidence();
        ev.verdict();
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(!text.contains("Scope:"), "{text}");
        assert!(!text.contains("not per application"), "{text}");
    }

    /// Wider scopes keep the aggregate note: counts are not per application.
    #[test]
    fn scope_summary_for_wider_scopes_keeps_the_aggregate_note() {
        let mut ev = evidence();
        ev.verdict();
        for scope in ["cgroup", "system", "selected"] {
            let text = scope_summary(scope, &reports_fixture(), &ev);
            assert!(
                text.contains(
                    "Aggregate across the selected scope; counts are not per application."
                ),
                "{scope}: {text}"
            );
        }
    }

    /// A quiet window over mapped providers explains itself: no
    /// PKCS#11 activity happened, providers are often called only at
    /// startup, and a narrower scope names the wider target to try.
    #[test]
    fn scope_summary_with_zero_calls_over_mapped_providers_suggests_startup_attach() {
        let mut ev = evidence();
        ev.discovery.modules = vec![discovered_fixture()];
        ev.verdict();
        for scope in ["pid", "cgroup", "selected"] {
            let text = scope_summary(scope, &[], &ev);
            assert!(
                text.contains("No completed calls observed"),
                "{scope}: {text}"
            );
            assert!(
                text.contains("No PKCS#11 calls were made in this window"),
                "{scope}: {text}"
            );
            assert!(
                text.contains("Attach before the target starts"),
                "{scope}: {text}"
            );
            assert!(text.contains("--system"), "{scope}: {text}");
        }
        let system = scope_summary("system", &[], &ev);
        assert!(
            system.contains("No PKCS#11 calls were made in this window"),
            "{system}"
        );
        assert!(
            system.contains("Attach before the targets start"),
            "{system}"
        );
        assert!(!system.contains("--system"), "{system}");
        // A window with calls, or with nothing mapped, stays silent.
        let busy = scope_summary("pid", &reports_fixture(), &ev);
        assert!(!busy.contains("were made in this window"), "{busy}");
        let mut bare = evidence();
        bare.discovery.modules = Vec::new();
        bare.verdict();
        let empty = scope_summary("pid", &[], &bare);
        assert!(!empty.contains("were made in this window"), "{empty}");
    }

    /// Under PARTIAL coverage the quiet-window startup sentence stays
    /// silent: asserting that no calls were made would overclaim when
    /// calls through unattached tables were explicitly not counted.
    #[test]
    fn scope_summary_with_zero_calls_under_partial_coverage_withholds_the_startup_hint() {
        let mut ev = evidence();
        ev.discovery.modules = vec![discovered_fixture()];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/partial.so".into(),
            reason: "2 of 67 template tables attached; calls through the others are not counted (closure_prefix)".into(),
        });
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let text = scope_summary("pid", &[], &ev);
        assert!(
            text.contains("No completed calls observed; coverage incomplete."),
            "{text}"
        );
        assert!(
            !text.contains("No PKCS#11 calls were made in this window"),
            "a partial window must not assert no calls happened: {text}"
        );
    }

    /// Zero calls with only attribution gaps (counts complete) must use
    /// one consistent coverage statement, not "coverage incomplete"
    /// beside "coverage: partial — counts complete".
    #[test]
    fn scope_summary_with_zero_calls_and_attribution_only_gaps_is_consistent() {
        let mut ev = evidence();
        ev.discovery.modules = vec![discovered_fixture()];
        ev.semantic_unverified_slots = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.verdict_detail, VERDICT_ATTRIBUTION_ONLY);
        let text =
            scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Concise);
        assert!(text.contains("counts complete"), "{text}");
        assert!(
            !text.contains("coverage incomplete"),
            "one consistent coverage statement: {text}"
        );
    }

    /// No unverified slots, or every mapped provider attested (partial
    /// manifest coverage): the machine fragment alone stands, with no
    /// provider-manifest note.
    #[test]
    fn scope_summary_without_unattested_providers_shows_no_attribution_note() {
        let mut attested = discovered_fixture();
        attested.sources = vec!["scan", "manifest"];
        for unverified in [0, 5] {
            let mut ev = evidence();
            ev.discovery.modules = vec![attested.clone()];
            ev.semantic_unverified_slots = unverified;
            ev.verdict();
            let text = scope_summary("pid", &reports_fixture(), &ev);
            assert!(!text.contains("has no manifest"), "{text}");
            assert!(!text.contains("have no manifest"), "{text}");
        }
    }

    /// The terminal summary names a partially covered module: kept endpoints
    /// stay counted, and the omission says what did not fit.
    #[test]
    fn scope_summary_names_a_partially_covered_module() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/grown.so".into(),
            reason: GROWTH_OMISSION_RECORD.into(),
        });
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("1 provider file partially covered"), "{text}");
        assert!(
            text.contains("/opt/grown.so: partially covered - "),
            "{text}"
        );
        assert!(text.contains("kept its 511 attached endpoints"), "{text}");
        assert!(
            text.contains("capture it alone with --module /opt/grown.so"),
            "{text}"
        );
    }

    /// The terminal summary names a refused proxy closure array with its
    /// lookalike reason and where its forwarded calls are counted.
    #[test]
    fn scope_summary_names_a_refused_closure_array_with_its_counted_providers() {
        let mut trust = discovered_fixture();
        trust.id = ModuleId(1);
        trust.ino = 21;
        trust.path = "/opt/p11-kit-trust.so".into();
        let mut row = report("C_FindObjects", 744, 0, false);
        row.module = Some(ModuleId(1));
        let mut ev = evidence();
        ev.discovery.modules.push(trust);
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libp11-kit.so".into(),
            reason: format!(
                "module needs 6530 more; only 512 attach slots are available; 68 are in use \
                 (68 active, 0 retired; held by /opt/p11-kit-trust.so 68) - refusing to attach a \
                 prefix of its 64 lookalike function tables {}",
                crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
            ),
        });
        ev.verdict();
        let text =
            scope_summary_with_verbosity("pid", &[row], &ev, crate::cli::TextVerbosity::Verbose);
        assert!(
            text.contains("/opt/libp11-kit.so: not attached - "),
            "{text}"
        );
        assert!(text.contains("64 lookalike function tables"), "{text}");
        // Planner/render junction: the gap line carries the planner's own
        // note verbatim.
        assert!(
            text.contains(crate::plan::CLOSURE_ARRAY_NOTE_DETAILED),
            "{text}"
        );
        assert!(
            text.contains(
                "any calls it forwards to them are counted in the attached providers' totals \
                 (/opt/p11-kit-trust.so: 744 calls)"
            ),
            "{text}"
        );
        // O5: the unconditional claim ascribed backend counts to layer
        // forwarding without evidence; the conditional must replace it.
        assert!(
            !text.contains("calls it forwards are counted at"),
            "the over-claim is gone: {text}"
        );
        assert!(
            text.contains("Calls the forwarding layer answers itself are not counted"),
            "{text}"
        );
    }

    /// Part 0: a prefix-admitted closure array names its covered templates
    /// as partially covered, with no `--module` hint (the prefix already
    /// counts; narrowing to it alone changes nothing).
    #[test]
    fn scope_summary_names_a_prefix_admitted_closure_array() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/p11-kit-client.so".into(),
            reason: "4 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
                .into(),
        });
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("1 provider file partially covered"), "{text}");
        assert!(
            text.contains("/opt/p11-kit-client.so: partially covered - "),
            "{text}"
        );
        assert!(text.contains("4 of 64 template tables attached"), "{text}");
        assert!(!text.contains("--module"), "{text}");
        assert!(
            text.contains(
                "Calls the forwarding layer answers itself through a template \
                 that was not attached are not counted"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "any calls it forwards to them are counted in the attached providers' totals"
            ),
            "{text}"
        );
    }

    /// A prefix-admitted layer's own stub slots count under its own module
    /// id; the forwarding hint must not name the layer itself among the
    /// providers below it.
    #[test]
    fn prefix_hint_excludes_the_layer_itself() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.ino = 71;
        layer.path = "/opt/libp11-kit.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.ino = 82;
        backend.path = "/opt/p11-kit-trust.so".into();
        let mut self_row = report("C_GetSlotList", 500, 0, false);
        self_row.module = Some(ModuleId(7));
        let mut backend_row = report("C_FindObjects", 744, 0, false);
        backend_row.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libp11-kit.so".into(),
            reason: "3 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
                .into(),
        });
        ev.verdict();
        let text = scope_summary("pid", &[self_row, backend_row], &ev);
        assert!(text.contains("/opt/p11-kit-trust.so: 744 calls"), "{text}");
        assert!(
            !text.contains("/opt/libp11-kit.so: 500 calls"),
            "the layer must not list itself as a provider below it: {text}"
        );
    }

    /// Nested forwarding twin: one logical call observed twice — once at
    /// the forwarding layer's published stub (outer, same thread, containing
    /// the inner call) and once at the watched provider it forwards into.
    /// Every headline total counts the logical call once (provider layer);
    /// the forwarding layer is shown separately per layer, never summed in.
    #[test]
    fn headline_totals_count_nested_forwarding_once_with_per_layer_split() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        // Same function, nested pair: outer at the layer, inner at the
        // provider. The 500 outer calls each contain one inner call; the
        // provider also answered 244 calls directly (not through the layer).
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libforward.so".into(),
            reason: "3 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
                .into(),
        });
        ev.verdict();
        let text = scope_summary("pid", &[outer, inner], &ev);
        assert!(
            text.contains("744 completed calls;"),
            "headline counts logical calls once (provider layer): {text}"
        );
        assert!(
            !text.contains("1244 completed calls;"),
            "headline must not sum both layers: {text}"
        );
        assert!(
            text.contains("/opt/libforward.so")
                && text.contains("500")
                && text.contains("forwarding"),
            "forwarding layer shown separately per layer in plain words: {text}"
        );
    }

    /// JSON twin of the nested-forwarding headline: both layers stay
    /// present and explicitly labelled; logical totals count once.
    #[test]
    fn json_labels_both_nested_layers_and_counts_logical_once() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libforward.so".into(),
            reason: "3 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
                .into(),
        });
        ev.verdict();
        let document = json(&[outer, inner], &ev, &capture_fixture());
        let functions = document["functions"].as_array().unwrap();
        assert_eq!(functions.len(), 2, "both layers stay present");
        let outer_json = functions
            .iter()
            .find(|row| row["calls"] == 500)
            .expect("forwarding row present");
        let inner_json = functions
            .iter()
            .find(|row| row["calls"] == 744)
            .expect("provider row present");
        assert_eq!(
            outer_json["forwarding_layer"], true,
            "outer row labelled as the forwarding layer"
        );
        assert_eq!(
            inner_json["forwarding_layer"], false,
            "inner row labelled as the provider layer"
        );
        assert_eq!(
            document["layer_totals"]["logical"]["calls"], 744,
            "JSON logical totals count once"
        );
        assert_eq!(
            document["layer_totals"]["forwarding"]["calls"], 500,
            "JSON forwarding totals stay explicit"
        );
    }

    /// Unattributed twin: a whole-admitted forwarding layer (counter/broad
    /// policy: no gap at all) whose row ownership was not proven (null
    /// module) still leaves the logical total once — the deciding
    /// admission class marks the layer, and the attach target's file
    /// identity places the row at it.
    #[test]
    fn unresolved_forwarding_rows_leave_logical_totals_once() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.dev = (8, 1);
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("unknown#3", 500, 0, false);
        outer.module = None;
        outer.module_unresolved = true;
        outer.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: None,
        });
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        assert!(ev.discovery.modules_skipped.is_empty());
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
        assert!(
            text.contains("744 completed calls;"),
            "unattributed forwarding rows leave the logical headline once: {text}"
        );
        assert!(
            text.contains("forwarding-layer calls"),
            "unattributed forwarding activity stays visible per layer: {text}"
        );
        let document = json(&[outer, inner], &ev, &capture_fixture());
        let functions = document["functions"].as_array().unwrap();
        let outer_json = functions
            .iter()
            .find(|row| row["calls"] == 500)
            .expect("forwarding row present");
        assert_eq!(outer_json["forwarding_layer"], true);
        assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
        // Negative control: the same unattributed row aimed at another
        // file stays logical — the file-identity match decides.
        let mut elsewhere = report("unknown#3", 500, 0, false);
        elsewhere.module = None;
        elsewhere.module_unresolved = true;
        elsewhere.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 999,
            sha256: None,
        });
        let mut direct = report("C_Sign", 744, 0, false);
        direct.module = Some(ModuleId(8));
        let control = json(&[elsewhere, direct], &ev, &capture_fixture());
        assert_eq!(control["layer_totals"]["logical"]["calls"], 1244);
        assert_eq!(control["layer_totals"]["forwarding"]["calls"], 0);
    }

    /// Live pause/counter shape: a class-marked whole-admitted forwarding
    /// layer with attributed rows and no gap. The halves compose through
    /// `row_is_forwarding`, but the exact live shape deserves one pin.
    #[test]
    fn class_marked_attributed_rows_without_gap_count_logical_once() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        assert!(ev.discovery.modules_skipped.is_empty());
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
        assert!(
            text.contains("744 completed calls;"),
            "class-marked attributed rows count logical once: {text}"
        );
        assert!(
            !text.contains("1244 completed calls;"),
            "headline must not sum both layers: {text}"
        );
        assert!(
            text.contains("/opt/libforward.so")
                && text.contains("500")
                && text.contains("forwarding"),
            "forwarding layer shown separately: {text}"
        );
        let document = json(&[outer, inner], &ev, &capture_fixture());
        let functions = document["functions"].as_array().unwrap();
        let outer_json = functions
            .iter()
            .find(|row| row["calls"] == 500)
            .expect("forwarding row present");
        let inner_json = functions
            .iter()
            .find(|row| row["calls"] == 744)
            .expect("provider row present");
        assert_eq!(outer_json["forwarding_layer"], true);
        assert_eq!(inner_json["forwarding_layer"], false);
        assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
    }

    /// A refused closure array marks forwarding by its refusal reason alone
    /// (no class, no prefix gap): the `is_closure_array_refusal` arm of
    /// `forwarding_module_ids`. Refused modules hold no rows in production,
    /// so this is rebuild-history defense; the pin keeps the arm honest.
    #[test]
    fn refused_closure_array_marks_forwarding_by_reason_alone() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = None;
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libforward.so".into(),
            reason: format!(
                "module needs 5966 more; only 512 attach slots are available - refusing to attach a prefix of its 67 lookalike function tables {}",
                crate::plan::CLOSURE_ARRAY_NOTE_WHOLE
            ),
        });
        ev.verdict();
        let document = json(&[outer, inner], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
        let functions = document["functions"].as_array().unwrap();
        let outer_json = functions
            .iter()
            .find(|row| row["calls"] == 500)
            .expect("forwarding row present");
        assert_eq!(outer_json["forwarding_layer"], true);
    }

    /// The forwarding line states the counting rule honestly: provider
    /// totals, self-answered layer calls kept in the forwarding line,
    /// and per-provider counting of multi-provider layer calls — not an
    /// exactness claim the code does not have.
    #[test]
    fn forwarding_line_states_the_counting_rule() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let text = scope_summary("pid", &[outer, inner], &ev);
        assert!(
            text.contains(
                "The totals above count calls at the attached providers; \
                 calls a layer answered itself or forwarded to a provider that was not attached, \
                 including its errors, appear only here, \
                 and a layer call that reaches several providers counts at each."
            ),
            "honest counting rule stated: {text}"
        );
        assert!(
            !text
                .contains("Each forwarding-layer call is counted at the provider it forwards into"),
            "no exactness claim beyond the code: {text}"
        );
        assert!(
            !text.contains("contains one provider call on the same thread"),
            "no structural nesting claim: {text}"
        );
    }

    /// Remote-client shape: a closure-array forwarding layer is the only
    /// observation point — no watched provider below it. The split needs
    /// an active provider, so the layer's calls stay in the headline
    /// totals everywhere (text, live, metrics and profile JSON) and no
    /// forwarding line prints.
    #[test]
    fn lone_forwarding_layer_keeps_its_calls_in_the_totals() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut row = report("C_Sign", 22, 0, false);
        row.module = Some(ModuleId(7));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libforward.so".into(),
            reason: "3 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
                .into(),
        });
        ev.verdict();
        let text = scope_summary("pid", &[row.clone()], &ev);
        assert!(
            text.contains("22 completed calls;"),
            "a lone layer stays in the headline totals: {text}"
        );
        assert!(
            !text.contains("Forwarding layers counted separately"),
            "no forwarding line without an active provider: {text}"
        );
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[row.clone()],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        assert!(
            !out.contains("(forwarding layer)"),
            "a lone layer carries no live marker: {out}"
        );
        let document = json(&[row.clone()], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 22);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
        let functions = document["functions"].as_array().unwrap();
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0]["forwarding_layer"], false);
        let profile = profile_json(
            &[row],
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(profile["layer_totals"]["logical"]["calls"], 22);
        assert_eq!(profile["layer_totals"]["forwarding"]["calls"], 0);
        let functions = profile["functions"].as_array().unwrap();
        assert_eq!(functions[0]["forwarding_layer"], false);
    }

    /// A provider attached but quiet (no calls, errors or in-flight
    /// rows) beside an active layer: exclusion needs an *active*
    /// provider, so the layer's calls stay logical.
    #[test]
    fn quiet_provider_beside_active_layer_keeps_layer_calls_logical() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 695, 0, false);
        outer.module = Some(ModuleId(7));
        let mut quiet = report("C_Sign", 0, 0, false);
        quiet.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), quiet.clone()], &ev);
        assert!(
            text.contains("695 completed calls;"),
            "a quiet provider keeps the layer logical: {text}"
        );
        assert!(
            !text.contains("Forwarding layers counted separately"),
            "no forwarding line without an active provider: {text}"
        );
        let document = json(&[outer, quiet], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 695);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
    }

    /// A provider row with errors but no completed calls still proves an
    /// active provider below the layer: the split stays on and the
    /// provider errors stay in the logical totals.
    #[test]
    fn provider_errors_alone_keep_the_forwarding_split() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut errored = report("C_Sign", 0, 0, false);
        errored.module = Some(ModuleId(8));
        errored.errors = 3;
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), errored.clone()], &ev);
        assert!(
            text.contains("0 completed calls; 3 returned errors;"),
            "provider errors stay logical while the layer splits out: {text}"
        );
        assert!(
            text.contains("Forwarding layers counted separately"),
            "an erroring provider keeps the split: {text}"
        );
        let document = json(&[outer, errored], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 0);
        assert_eq!(document["layer_totals"]["logical"]["errors"], 3);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
    }

    /// A provider row with in-flight entries but no completed calls or
    /// errors still proves an active provider below the layer: the split
    /// stays on (kills M3, which drops the in-flight arm of the gate).
    #[test]
    fn provider_in_flight_alone_keeps_the_forwarding_split() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut open = report("C_Sign", 0, 2, false);
        open.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), open.clone()], &ev);
        assert!(
            text.contains(
                "0 completed calls; 0 returned errors; 2 entries without an observed return."
            ),
            "provider in-flight stays logical while the layer splits out: {text}"
        );
        assert!(
            text.contains("Forwarding layers counted separately"),
            "an in-flight-only provider keeps the split: {text}"
        );
        let document = json(&[outer, open], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 0);
        assert_eq!(document["layer_totals"]["logical"]["in_flight"], 2);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
    }

    /// P1 shape (controller ruling): a forwarding layer beside a refused
    /// backend and an unrelated active provider. The gate sees the
    /// unrelated 2 calls, but the refused backend keeps the layer logical:
    /// a disclosed overcount (697) beats hiding the app's 695 calls.
    #[test]
    fn refused_backend_keeps_layer_calls_logical() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut unrelated = discovered_fixture();
        unrelated.id = ModuleId(9);
        unrelated.admission_class = Some("corroborated");
        unrelated.ino = 93;
        unrelated.path = "/opt/libunrelated.so".into();
        let mut outer = report("C_Sign", 695, 0, false);
        outer.module = Some(ModuleId(7));
        let mut other = report("C_Initialize", 2, 0, false);
        other.module = Some(ModuleId(9));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, unrelated];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libbackend.so".into(),
            reason: "module needs 100 more; only 512 attach slots are available; 412 are in use \
                 (412 active, 0 retired) - refusing to attach a prefix; to capture one provider, \
                 name it with --module <path>; to free slots, exclude an unneeded module with \
                 --exclude-module <name>"
                .into(),
        });
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let text = scope_summary("pid", &[outer.clone(), other.clone()], &ev);
        assert!(
            text.contains("697 completed calls;"),
            "a refused backend keeps the layer logical (disclosed overcount): {text}"
        );
        assert!(
            !text.contains("Forwarding layers counted separately"),
            "no forwarding line when the backend is refused: {text}"
        );
        assert!(
            text.contains("/opt/libbackend.so: not attached - "),
            "the refused backend is still named as a gap: {text}"
        );
        let document = json(&[outer, other], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 697);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
        let functions = document["functions"].as_array().unwrap();
        assert!(
            functions.iter().all(|row| row["forwarding_layer"] == false),
            "no row splits when the backend is refused: {document}"
        );
    }

    /// P2 shape: an unattributed backend row does not activate the gate —
    /// the layer stays logical and the total double-counts (1000) with the
    /// ownership gap naming the 500. Disclosed, not hidden.
    #[test]
    fn unattributed_backend_rows_keep_the_layer_logical() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.dev = (8, 1);
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.dev = (8, 1);
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut stray = report("unknown#3", 500, 0, false);
        stray.module = None;
        stray.module_unresolved = true;
        stray.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 82,
            sha256: None,
        });
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        assert!(ev.discovery.modules_skipped.is_empty());
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        let text = scope_summary("pid", &[outer.clone(), stray.clone()], &ev);
        assert!(
            text.contains("1000 completed calls;"),
            "an unattributed backend keeps the layer logical (disclosed double count): {text}"
        );
        assert!(
            !text.contains("Forwarding layers counted separately"),
            "no split without an attributed provider row: {text}"
        );
        // Owner-gap lines are verbose-only; concise keeps the headline above.
        let verbose_text = scope_summary_with_verbosity(
            "pid",
            &[outer.clone(), stray.clone()],
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            verbose_text.contains("\n500 completed calls have unresolved module ownership.\n"),
            "the ownership gap names the unattributed share: {verbose_text}"
        );
        let document = json(&[outer, stray], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 1000);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
    }

    /// P3 shape: a lone layer with an attributed row and an unresolved stub
    /// matched by file identity stays fully logical (44/0) — the file match
    /// never splits without an active provider.
    #[test]
    fn lone_layer_attributed_and_identity_matched_rows_stay_logical() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.dev = (8, 1);
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut named = report("C_Sign", 22, 0, false);
        named.module = Some(ModuleId(7));
        let mut stub = report("unknown#3", 22, 0, false);
        stub.module = None;
        stub.module_unresolved = true;
        stub.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: None,
        });
        let mut ev = evidence();
        ev.discovery.modules = vec![layer];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libforward.so".into(),
            reason: "3 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
                .into(),
        });
        ev.verdict();
        let text = scope_summary("pid", &[named.clone(), stub.clone()], &ev);
        assert!(
            text.contains("44 completed calls;"),
            "a lone layer stays fully logical: {text}"
        );
        assert!(
            !text.contains("Forwarding layers counted separately"),
            "no forwarding line without an active provider: {text}"
        );
        let document = json(&[named, stub], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 44);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
        let functions = document["functions"].as_array().unwrap();
        assert!(
            functions.iter().all(|row| row["forwarding_layer"] == false),
            "no row splits without an active provider: {document}"
        );
    }

    /// Declared-forwarding twin: a single-table shim (pkcs11-spy shape —
    /// corroborated, never a closure array) the operator named with
    /// `--forwarding-module` splits exactly like a closure layer. Every
    /// headline total counts the logical call once (provider layer); the
    /// declared layer is shown separately per layer, never summed in.
    #[test]
    fn declared_forwarding_layer_splits_like_closure() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("corroborated");
        layer.ino = 71;
        layer.path = "/opt/libshim.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.discovery.forwarding_declared = vec![ModuleId(7)];
        assert!(ev.discovery.modules_skipped.is_empty());
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
        assert!(
            text.contains("744 completed calls;"),
            "declared layer counts logical once: {text}"
        );
        assert!(
            !text.contains("1244 completed calls;"),
            "headline must not sum both layers: {text}"
        );
        assert!(
            text.contains("/opt/libshim.so") && text.contains("500") && text.contains("forwarding"),
            "declared layer shown separately: {text}"
        );
        let document = json(&[outer, inner], &ev, &capture_fixture());
        let functions = document["functions"].as_array().unwrap();
        let outer_json = functions
            .iter()
            .find(|row| row["calls"] == 500)
            .expect("forwarding row present");
        let inner_json = functions
            .iter()
            .find(|row| row["calls"] == 744)
            .expect("provider row present");
        assert_eq!(outer_json["forwarding_layer"], true);
        assert_eq!(inner_json["forwarding_layer"], false);
        assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
    }

    /// Control twin: the same shim shape WITHOUT the declaration stays
    /// fully logical (1244) — the observer never guesses a forwarding
    /// role. The coincidence hint below is the only undeclared signal.
    #[test]
    fn undeclared_shim_stays_fully_logical() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("corroborated");
        layer.ino = 71;
        layer.path = "/opt/libshim.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        assert!(ev.discovery.forwarding_declared.is_empty());
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
        assert!(
            text.contains("1244 completed calls;"),
            "undeclared layers stay logical: {text}"
        );
        let document = json(&[outer, inner], &ev, &capture_fixture());
        let functions = document["functions"].as_array().unwrap();
        assert!(
            functions.iter().all(|row| row["forwarding_layer"] == false),
            "no row splits without a declaration: {document}"
        );
    }

    /// Declared-gate twin: a declared layer beside a refused backend keeps
    /// its calls logical — a disclosed overcount beats hiding the calls —
    /// exactly like the closure gate.
    #[test]
    fn declared_layer_with_refused_backend_stays_logical() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("corroborated");
        layer.ino = 71;
        layer.path = "/opt/libshim.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.discovery.forwarding_declared = vec![ModuleId(7)];
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libother.so".into(),
            reason: "module needs 100 more; only 512 attach slots are available; 412 are in use \
                 (412 active, 0 retired) - refusing to attach a prefix; to capture one provider, \
                 name it with --module <path>; to free slots, exclude an unneeded module with \
                 --exclude-module <name>"
                .into(),
        });
        ev.verdict();
        let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
        assert!(
            text.contains("1244 completed calls;"),
            "a refused backend keeps the declared layer logical: {text}"
        );
        assert!(
            !text.contains("Forwarding layers counted separately"),
            "no forwarding line when the backend is refused: {text}"
        );
        let document = json(&[outer, inner], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 1244);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
    }

    /// Declared-gate twin: a lone declared layer (no active provider row)
    /// keeps its calls in the totals — the declaration alone never hides
    /// the only observation.
    #[test]
    fn lone_declared_layer_keeps_calls_in_totals() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("corroborated");
        layer.ino = 71;
        layer.path = "/opt/libshim.so".into();
        let mut named = report("C_Sign", 44, 0, false);
        named.module = Some(ModuleId(7));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer];
        ev.discovery.forwarding_declared = vec![ModuleId(7)];
        ev.verdict();
        let text = scope_summary("pid", &[named.clone()], &ev);
        assert!(
            text.contains("44 completed calls;"),
            "a lone declared layer stays fully logical: {text}"
        );
        assert!(
            !text.contains("Forwarding layers counted separately"),
            "no forwarding line without an active provider: {text}"
        );
        let document = json(&[named], &ev, &capture_fixture());
        assert_eq!(document["layer_totals"]["logical"]["calls"], 44);
        assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
    }

    /// Coincidence hint: two attached non-layer modules whose per-function
    /// vectors coincide exactly (the manifest-run spy shape: every shim
    /// call re-observed at the backend) get a text hint naming both
    /// modules and the `--forwarding-module` remedy. Advisory only —
    /// counts never change here.
    #[test]
    fn coincident_vectors_suggest_forwarding_flag() {
        let mut shim = discovered_fixture();
        shim.id = ModuleId(7);
        shim.admission_class = Some("corroborated");
        shim.ino = 71;
        shim.path = "/opt/libshim.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut rows = Vec::new();
        for (name, shim_calls, backend_calls) in [
            ("C_Initialize", 1, 1),
            ("C_GetSlotList", 2, 2),
            ("C_GetTokenInfo", 2, 2),
        ] {
            let mut outer = report(name, shim_calls, 0, false);
            outer.module = Some(ModuleId(7));
            rows.push(outer);
            let mut inner = report(name, backend_calls, 0, false);
            inner.module = Some(ModuleId(8));
            rows.push(inner);
        }
        let mut extra = report("C_GetFunctionList", 1, 0, false);
        extra.module = Some(ModuleId(8));
        rows.push(extra);
        let mut ev = evidence();
        ev.discovery.modules = vec![shim, backend];
        ev.verdict();
        let text = scope_summary("pid", &rows, &ev);
        assert!(
            text.contains("--forwarding-module"),
            "coincident vectors suggest the flag: {text}"
        );
        assert!(
            text.contains("/opt/libshim.so") && text.contains("/opt/libbackend.so"),
            "the hint names both modules: {text}"
        );
        // Advisory only: the headline still sums both layers.
        assert!(
            text.contains("11 completed calls;"),
            "the hint changes no count: {text}"
        );
    }

    /// Hint negative control: unrelated vectors (no containment either
    /// way) suggest nothing.
    #[test]
    fn unrelated_vectors_suggest_nothing() {
        let mut first = discovered_fixture();
        first.id = ModuleId(7);
        first.admission_class = Some("corroborated");
        first.ino = 71;
        first.path = "/opt/libfirst.so".into();
        let mut second = discovered_fixture();
        second.id = ModuleId(8);
        second.admission_class = Some("corroborated");
        second.ino = 82;
        second.path = "/opt/libsecond.so".into();
        let mut sign = report("C_Sign", 9, 0, false);
        sign.module = Some(ModuleId(7));
        let mut verify = report("C_Verify", 9, 0, false);
        verify.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![first, second];
        ev.verdict();
        let text = scope_summary("pid", &[sign, verify], &ev);
        assert!(
            !text.contains("--forwarding-module"),
            "unrelated vectors suggest nothing: {text}"
        );
    }

    /// Hint negative control: a declared (already split) layer suggests
    /// nothing — the operator already answered.
    #[test]
    fn declared_layer_suggests_nothing() {
        let mut shim = discovered_fixture();
        shim.id = ModuleId(7);
        shim.admission_class = Some("corroborated");
        shim.ino = 71;
        shim.path = "/opt/libshim.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut rows = Vec::new();
        for name in ["C_Sign", "C_Verify"] {
            let mut outer = report(name, 5, 0, false);
            outer.module = Some(ModuleId(7));
            rows.push(outer);
            let mut inner = report(name, 5, 0, false);
            inner.module = Some(ModuleId(8));
            rows.push(inner);
        }
        let mut ev = evidence();
        ev.discovery.modules = vec![shim, backend];
        ev.discovery.forwarding_declared = vec![ModuleId(7)];
        ev.verdict();
        let text = scope_summary("pid", &rows, &ev);
        assert!(
            !text.contains("--forwarding-module"),
            "a declared layer suggests nothing: {text}"
        );
    }

    /// A `--forwarding-module` input that matched no mapped file is named
    /// in text — a declaration that matched nothing must never silently
    /// do nothing.
    #[test]
    fn unmatched_forwarding_inputs_are_named() {
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut inner = report("C_Sign", 3, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![backend];
        ev.discovery.unmatched_forwarding = vec!["nope.so".into()];
        ev.verdict();
        let text = scope_summary("pid", &[inner], &ev);
        assert!(
            text.contains("nope.so") && text.contains("forwarding"),
            "unmatched forwarding inputs are named: {text}"
        );
    }

    /// The JSON twin of the unmatched-forwarding text line: a declaration
    /// that matched nothing is machine-readable, omitted when empty.
    #[test]
    fn unmatched_forwarding_inputs_are_serialized() {
        let mut ev = evidence();
        ev.discovery.unmatched_forwarding = vec!["nope.so".into()];
        ev.verdict();
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json["unmatched_forwarding"][0], "nope.so");
        let mut empty = evidence();
        empty.verdict();
        let empty_json = serde_json::to_value(&empty).unwrap();
        assert!(
            empty_json.get("unmatched_forwarding").is_none(),
            "empty unmatched_forwarding is omitted"
        );
    }

    /// A `--module` input that matched no mapped file is named in text —
    /// a typo'd provider path must never print as a silent empty capture.
    #[test]
    fn unmatched_module_inputs_are_named() {
        let mut ev = evidence();
        ev.discovery.modules = Vec::new();
        ev.discovery.unmatched_modules = vec!["/nonexistent/pkcs11.so".into()];
        ev.verdict();
        let text = scope_summary("pid", &[], &ev);
        assert!(
            text.contains("/nonexistent/pkcs11.so") && text.contains("Unmatched --module inputs"),
            "unmatched --module inputs are named: {text}"
        );
    }

    /// The JSON twin of the unmatched-modules text line: an input that
    /// matched nothing is machine-readable, omitted when empty.
    #[test]
    fn unmatched_module_inputs_are_serialized() {
        let mut ev = evidence();
        ev.discovery.unmatched_modules = vec!["/nonexistent/pkcs11.so".into()];
        ev.verdict();
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json["unmatched_modules"][0], "/nonexistent/pkcs11.so");
        let mut empty = evidence();
        empty.verdict();
        let empty_json = serde_json::to_value(&empty).unwrap();
        assert!(
            empty_json.get("unmatched_modules").is_none(),
            "empty unmatched_modules is omitted"
        );
    }

    /// Ownership-gap lines explain headline attribution gaps, so they
    /// count logical rows only: unattributed forwarding rows are already
    /// stated in the forwarding line, never summed here.
    #[test]
    fn ownership_gap_lines_count_logical_rows_only() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.dev = (8, 1);
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.dev = (8, 1);
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("unknown#3", 500, 0, false);
        outer.module = None;
        outer.module_unresolved = true;
        outer.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: None,
        });
        let mut stray = report("unknown#4", 5, 0, false);
        stray.module = None;
        stray.module_unresolved = true;
        stray.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 82,
            sha256: None,
        });
        let mut contested = report("unknown#5", 7, 0, false);
        contested.module = None;
        contested.module_ambiguous = true;
        contested.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: None,
        });
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let text = scope_summary(
            "pid",
            &[
                outer.clone(),
                stray.clone(),
                contested.clone(),
                inner.clone(),
            ],
            &ev,
        );
        assert!(
            text.contains("749 completed calls;"),
            "headline counts logical rows once: {text}"
        );
        // Owner-gap lines are verbose-only; concise keeps the headline above.
        let verbose_text = scope_summary_with_verbosity(
            "pid",
            &[outer, stray, contested, inner],
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            verbose_text.contains("\n5 completed calls have unresolved module ownership.\n"),
            "unresolved line counts the logical stray only: {verbose_text}"
        );
        assert!(
            !verbose_text.contains("505 completed calls"),
            "forwarding rows are not summed into the unresolved line: {verbose_text}"
        );
        assert!(
            !verbose_text.contains("ambiguous module ownership"),
            "a forwarding-only ambiguity prints no ownership line: {verbose_text}"
        );
    }

    /// An unattributed forwarding row matched to its layer by attach-target
    /// file identity is named in the per-layer line, not hidden behind
    /// "an unattributed forwarding target".
    #[test]
    fn unattributed_forwarding_line_names_the_identity_matched_layer() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.dev = (8, 1);
        layer.ino = 71;
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.ino = 82;
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("unknown#3", 500, 0, false);
        outer.module = None;
        outer.module_unresolved = true;
        outer.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: None,
        });
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let text = scope_summary("pid", &[outer, inner], &ev);
        assert!(
            text.contains("/opt/libforward.so recorded 500 completed forwarding-layer calls"),
            "the identity-matched layer is named: {text}"
        );
        assert!(
            !text.contains("an unattributed forwarding target"),
            "no unattributed label for a matched layer: {text}"
        );
    }

    /// JK-22a: a prefix-admitted ordinary provider names its attached
    /// endpoints as partially covered, counted under "modules partially
    /// covered" rather than "modules refused".
    #[test]
    fn scope_summary_names_a_prefix_admitted_provider() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/mixed.so".into(),
            reason: "100 of 150 endpoints attached; calls through the others are not counted (provider_prefix)"
                .into(),
        });
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("1 provider file partially covered"), "{text}");
        assert!(
            text.contains("/opt/mixed.so: partially covered - "),
            "{text}"
        );
        assert!(text.contains("100 of 150 endpoints attached"), "{text}");
    }

    /// A function-level partial-admitted provider reads the same way: its
    /// attached endpoints as partially covered, counted under "modules
    /// partially covered" rather than "modules refused".
    #[test]
    fn scope_summary_names_a_function_partial_provider() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/trust.so".into(),
            reason: "40 of 68 endpoints attached; calls through the others are not counted (provider_partial)"
                .into(),
        });
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("1 provider file partially covered"), "{text}");
        assert!(
            text.contains("/opt/trust.so: partially covered - "),
            "{text}"
        );
        assert!(text.contains("40 of 68 endpoints attached"), "{text}");
    }

    /// A whole refusal whose holder path names `(provider_prefix)` still
    /// renders as refused, never as partially covered.
    #[test]
    fn scope_summary_treats_holder_path_naming_provider_prefix_as_whole_refusal() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/crowded.so".into(),
            reason: "module needs 150 more; only 512 attach slots are available; 400 are in use \
                 (400 active, 0 retired; held by /opt/(provider_prefix)/lib.so 400) - refusing to attach \
                 a prefix; to capture one provider, name it with --module <path>; to free slots, exclude \
                 an unneeded module with --exclude-module <name>"
                .into(),
        });
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("1 provider file not watched"), "{text}");
        assert!(!text.contains("partially covered"), "{text}");
        assert!(text.contains("/opt/crowded.so: not attached - "), "{text}");
        assert!(!text.contains("partially covered"), "{text}");
    }

    /// `--exclude-module` files are listed as "excluded by you" with path,
    /// identity, and process count, plus unmatched inputs; a capture whose
    /// only skips are excluded stays exact.
    #[test]
    fn scope_summary_lists_excluded_modules_and_unmatched_inputs() {
        let mut ev = evidence();
        ev.discovery.excluded_modules.push(ExcludedOut {
            path: "/opt/libp11-kit.so.0.4.8".into(),
            dev: 42,
            ino: 1001,
            processes: 3,
        });
        ev.discovery.unmatched_excludes.push("nope.so".into());
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(text.contains("Excluded by you (1 file):"), "{text}");
        assert!(
            text.contains("/opt/libp11-kit.so.0.4.8: excluded by you (device 42 inode 1001, 3 processes mapped it)"),
            "{text}"
        );
        assert!(
            text.contains("calls into this file were not observed"),
            "{text}"
        );
        assert!(text.contains("Unmatched exclusions (1): nope.so"), "{text}");
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(
            json["excluded_modules"][0]["path"],
            "/opt/libp11-kit.so.0.4.8"
        );
        assert_eq!(json["excluded_modules"][0]["processes"], 3);
        assert_eq!(json["unmatched_excludes"][0], "nope.so");
    }

    /// O7: excluding the only provider must not print "no provider
    /// files found" — the file was found. The coverage fragment names
    /// the exclusion instead.
    #[test]
    fn scope_summary_coverage_names_operator_exclusions_instead_of_none_found() {
        let mut ev = evidence();
        ev.discovery.modules = Vec::new();
        ev.discovery.excluded_modules.push(ExcludedOut {
            path: "/opt/libonly.so".into(),
            dev: 8,
            ino: 99,
            processes: 1,
        });
        ev.verdict();
        let text = scope_summary("pid", &[], &ev);
        assert!(!text.contains("no provider files found"), "{text}");
        assert!(
            text.contains("no provider files attached (1 excluded by you)"),
            "{text}"
        );
    }
    #[test]
    fn slot_sizing_json_reports_the_downsize_or_stays_absent() {
        // The 512 build never downsizes, so it renders a synthetic
        // downsized sizing; wide renders the real one.
        #[cfg(feature = "wide-detailed-2112")]
        let sizing = crate::capacity::size_detailed_slots(256, 2 * 1024 * 1024 * 1024);
        #[cfg(not(feature = "wide-detailed-2112"))]
        let sizing = crate::capacity::SlotSizing {
            requested_slots: 2_112,
            effective_slots: 662,
            possible_cpus: 256,
            mem_total_bytes: 2 * 1024 * 1024 * 1024,
            budget_bytes: 64 * 1024 * 1024,
            stats_bytes: 67_072_000,
        };
        let mut sized = evidence();
        sized.discovery.slot_sizing = Some(sizing);
        let json = serde_json::to_value(&sized).unwrap();
        assert_eq!(json["slot_sizing"]["requested_slots"], 2112);
        assert_eq!(json["slot_sizing"]["effective_slots"], 662);
        assert_eq!(json["slot_sizing"]["possible_cpus"], 256);
        assert_eq!(
            json["slot_sizing"]["mem_total_bytes"],
            2u64 * 1024 * 1024 * 1024
        );
        assert_eq!(json["slot_sizing"]["budget_bytes"], 64 * 1024 * 1024);
        let mut plain = evidence();
        plain.discovery.slot_sizing = None;
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("slot_sizing").is_none());
    }
    #[test]
    fn aggregate_excluded_groups_by_file_and_names_unmatched_inputs() {
        use crate::discovery::scan::ExcludedRecord;
        use std::path::PathBuf;
        let records = vec![
            ExcludedRecord {
                pid: 10,
                path: "/opt/liba.so".into(),
                dev: 7,
                ino: 100,
                via: PathBuf::from("liba.so"),
            },
            ExcludedRecord {
                pid: 11,
                path: "/opt/liba.so".into(),
                dev: 7,
                ino: 100,
                via: PathBuf::from("liba.so"),
            },
            ExcludedRecord {
                pid: 10,
                path: "/snap/liba.so".into(),
                dev: 8,
                ino: 200,
                via: PathBuf::from("liba.so"),
            },
        ];
        let excludes = vec![PathBuf::from("liba.so"), PathBuf::from("nope.so")];
        let (excluded, unmatched) = aggregate_excluded(&records, &excludes);
        assert_eq!(excluded.len(), 2);
        assert_eq!(excluded[0].path, "/opt/liba.so");
        assert_eq!(excluded[0].processes, 2);
        assert_eq!(excluded[1].path, "/snap/liba.so");
        assert_eq!(excluded[1].processes, 1);
        assert_eq!(unmatched, vec!["nope.so".to_string()]);
    }
    #[test]
    fn forwarding_match_path_matches_by_path_and_inode() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("libtarget.so.1");
        std::fs::write(&target, b"fake-a").unwrap();
        let meta = std::fs::metadata(&target).unwrap();
        let modules = vec![(
            ModuleId(3),
            target.display().to_string(),
            (
                u64::from(libc::major(meta.dev())),
                u64::from(libc::minor(meta.dev())),
            ),
            meta.ino(),
        )];
        let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
        assert_eq!(matched, vec![ModuleId(3)]);
        assert!(
            unmatched.is_empty(),
            "identity match leaves none: {unmatched:?}"
        );
        // A different file never matches by path.
        let other = dir.path().join("libother.so.1");
        std::fs::write(&other, b"fake-b").unwrap();
        let (matched, unmatched) = match_forwarding_inputs(&[other], &modules);
        assert!(matched.is_empty());
        assert_eq!(unmatched.len(), 1);
    }
    #[test]
    fn forwarding_match_path_ignores_maps_device_numbers() {
        // Regression: the module side renders a maps/mountinfo device while
        // the input side is an observer fstat, and the two disagree for
        // the same file (btrfs host: st_dev 37 vs mount 0:35), so only
        // the path and the inode corroborate the match, never the device.
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("libshim.so.1");
        std::fs::write(&target, b"fake-shim").unwrap();
        let meta = std::fs::metadata(&target).unwrap();
        let foreign = (
            u64::from(libc::major(meta.dev())),
            u64::from(libc::minor(meta.dev())).wrapping_add(1),
        );
        let modules = vec![(
            ModuleId(3),
            target.display().to_string(),
            foreign,
            meta.ino(),
        )];
        let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
        assert_eq!(matched, vec![ModuleId(3)]);
        assert!(
            unmatched.is_empty(),
            "path+inode match leaves none: {unmatched:?}"
        );
    }
    #[test]
    fn forwarding_match_path_rotation_breaks_the_inode_link() {
        // Same path spelling, but the file on disk rotated after
        // discovery: the inode no longer corroborates, so the declaration
        // stays unmatched (named, never applied to the new file).
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("libshim.so.1");
        std::fs::write(&target, b"fake-shim").unwrap();
        let meta = std::fs::metadata(&target).unwrap();
        let modules = vec![(
            ModuleId(3),
            target.display().to_string(),
            (
                u64::from(libc::major(meta.dev())),
                u64::from(libc::minor(meta.dev())),
            ),
            meta.ino().wrapping_add(1),
        )];
        let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
        assert!(matched.is_empty());
        assert_eq!(unmatched.len(), 1);
    }
    #[test]
    fn forwarding_match_deleted_input_stays_unmatched() {
        // Fail closed: a declared path that no longer resolves at report
        // time matches nothing, even when a mapped module keeps the same
        // spelling and the pre-deletion inode — path spelling alone never
        // corroborates.
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("libshim.so.1");
        std::fs::write(&target, b"fake-shim").unwrap();
        let ino = std::fs::metadata(&target).unwrap().ino();
        let spelling = target.display().to_string();
        std::fs::remove_file(&target).unwrap();
        let modules = vec![(ModuleId(3), spelling.clone(), (8, 1), ino)];
        let (matched, unmatched) = match_forwarding_inputs(&[target], &modules);
        assert!(matched.is_empty(), "deleted input matches nothing");
        assert_eq!(unmatched, vec![spelling]);
    }
    #[test]
    fn forwarding_match_bare_name_matches_every_basename() {
        use std::path::PathBuf;
        let modules = vec![
            (ModuleId(3), "/opt/liba.so".into(), (8, 1), 100),
            (ModuleId(4), "/snap/liba.so".into(), (8, 2), 200),
            (ModuleId(5), "/opt/libb.so".into(), (8, 1), 300),
        ];
        let (matched, unmatched) = match_forwarding_inputs(
            &[PathBuf::from("liba.so"), PathBuf::from("nope.so")],
            &modules,
        );
        assert_eq!(matched, vec![ModuleId(3), ModuleId(4)]);
        assert_eq!(unmatched, vec!["nope.so".to_string()]);
    }
    #[test]
    fn forwarding_match_nothing_declared_matches_nothing() {
        let modules = vec![(ModuleId(3), "/opt/liba.so".into(), (8, 1), 100)];
        let (matched, unmatched) = match_forwarding_inputs(&[], &modules);
        assert!(matched.is_empty());
        assert!(unmatched.is_empty());
    }

    /// Pacing twin: every declaration costs a planning unit — even a
    /// bare name against an empty module table, which otherwise
    /// converts and collects unboundedly without a stop check — and
    /// every stat, comparison and ordered-output visit counts exactly
    /// once through the shared callback.
    #[test]
    fn forwarding_match_counts_every_declaration_stat_and_comparison() {
        use std::path::PathBuf;
        // A bare-name declaration against zero modules still visits
        // the callback once for its own conversion and bookkeeping.
        let declared = vec![PathBuf::from("no-such-layer.so"); 100];
        let modules: Vec<(ModuleId, String, (u64, u64), u64)> = Vec::new();
        let visits = std::cell::Cell::new(0u64);
        let (matched, unmatched) = match_forwarding_inputs_counted(&declared, &modules, || {
            visits.set(visits.get() + 1);
            false
        })
        .expect("a quiet match completes");
        assert!(matched.is_empty());
        assert_eq!(unmatched.len(), 100);
        assert_eq!(
            visits.get(),
            100,
            "each declaration costs one unit with zero modules"
        );
        // Two paths over three modules: one unit per declaration, one
        // per stat, one per comparison, one per ordered-output visit.
        let modules = vec![
            (ModuleId(3), "/opt/liba.so".into(), (8, 1), 100),
            (ModuleId(4), "/snap/liba.so".into(), (8, 2), 200),
            (ModuleId(5), "/opt/libb.so".into(), (8, 1), 300),
        ];
        let declared = vec![PathBuf::from("/opt/liba.so"), PathBuf::from("/opt/libb.so")];
        let visits = std::cell::Cell::new(0u64);
        let (matched, unmatched) = match_forwarding_inputs_counted(&declared, &modules, || {
            visits.set(visits.get() + 1);
            false
        })
        .expect("a quiet match completes");
        assert!(matched.is_empty(), "unresolvable paths match nothing");
        assert_eq!(unmatched.len(), 2);
        assert_eq!(
            visits.get(),
            2 + 2 + 2 * 3 + 3,
            "declarations, stats, comparisons and ordered visits each count once"
        );
    }

    /// The O-Module case: a typo'd `--module` path matches no mapped file
    /// and is reported back verbatim, in operator order.
    #[test]
    fn module_match_typo_reports_the_input() {
        use std::path::PathBuf;
        let dir = tempfile::tempdir().unwrap();
        let unrelated = dir.path().join("libunrelated.so.1");
        std::fs::write(&unrelated, b"fake-other").unwrap();
        use std::os::unix::fs::MetadataExt as _;
        let other_ino = std::fs::metadata(&unrelated).unwrap().ino();
        let modules = vec![(
            7u32,
            "/opt/libreal.so".to_string(),
            (8, 1),
            other_ino.wrapping_add(1),
        )];
        let unmatched = match_module_inputs(
            &[
                PathBuf::from("/nonexistent/pkcs11.so"),
                PathBuf::from("/opt/libreal.so"),
                unrelated.clone(),
            ],
            &modules,
        );
        assert_eq!(
            unmatched,
            vec![
                "/nonexistent/pkcs11.so".to_string(),
                unrelated.display().to_string()
            ]
        );
    }

    /// Unlike forwarding declarations, `--module` hints stay usable for
    /// container targets the observer cannot open: a verbatim target-view
    /// path match counts even when the input resolves to nothing here.
    #[test]
    fn module_match_verbatim_path_matches_without_observer_open() {
        use std::path::PathBuf;
        let spelling = "/proc/123/root/usr/lib/libcontainer-only.so".to_string();
        assert!(
            std::fs::metadata(&spelling).is_err(),
            "the fixture spelling must stay unopenable"
        );
        let modules = vec![(7u32, spelling.clone(), (8, 1), 100u64)];
        let unmatched = match_module_inputs(&[PathBuf::from(&spelling)], &modules);
        assert!(
            unmatched.is_empty(),
            "verbatim path match counts: {unmatched:?}"
        );
    }

    /// A `--module` input naming the discovered file through another
    /// spelling (versioned `.so` link) matches by inode, like the scan's
    /// narrowing.
    #[test]
    fn module_match_inode_alias_matches() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("libalias.so.1");
        std::fs::write(&target, b"fake-provider").unwrap();
        let link = dir.path().join("libalias.so");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let ino = std::fs::metadata(&target).unwrap().ino();
        let modules = vec![(7u32, target.display().to_string(), (8, 1), ino)];
        let unmatched = match_module_inputs(std::slice::from_ref(&link), &modules);
        assert!(unmatched.is_empty(), "inode alias matches: {unmatched:?}");
    }

    /// Verbatim spelling wins over a rotated inode: scan-time narrowing
    /// admits by target-view path equality, so an input that named the
    /// discovered path matched even when the observer's current inode
    /// differs (rotation is an identity concern, not a match concern).
    #[test]
    fn module_match_same_spelling_matches_despite_rotation() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("librotated.so.1");
        std::fs::write(&target, b"fake-new-bytes").unwrap();
        let ino = std::fs::metadata(&target).unwrap().ino();
        let modules = vec![(
            7u32,
            target.display().to_string(),
            (8, 1),
            ino.wrapping_add(1),
        )];
        let unmatched = match_module_inputs(std::slice::from_ref(&target), &modules);
        assert!(
            unmatched.is_empty(),
            "verbatim path match counts: {unmatched:?}"
        );
    }
    #[test]
    fn module_match_nothing_declared_matches_nothing() {
        let modules = vec![(7u32, "/opt/liba.so".to_string(), (8, 1), 100u64)];
        let unmatched = match_module_inputs(&[], &modules);
        assert!(unmatched.is_empty());
    }

    /// A `--module` hint naming a provider the scan published with the
    /// kernel's ` (deleted)` suffix (replaced mid-capture, still-mapped
    /// copy admitted) matches at evidence time: the suffix strips on
    /// the module side, mirroring the scan's narrowing. The replacement
    /// file carries a new inode (the common case), so the stripped
    /// path leg alone must match.
    #[test]
    fn deleted_mapping_module_matches_its_hint() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let hint = dir.path().join("libreplaced.so.1");
        std::fs::write(&hint, b"fake-replacement").unwrap();
        let ino = std::fs::metadata(&hint).unwrap().ino();
        let modules = vec![(
            7u32,
            format!("{} (deleted)", hint.display()),
            (8, 1),
            ino.wrapping_add(1),
        )];
        let unmatched = match_module_inputs(std::slice::from_ref(&hint), &modules);
        assert!(
            unmatched.is_empty(),
            "the scan matched this hint (deleted leg); evidence must agree: {unmatched:?}"
        );
    }

    /// The strip is module-side and exact: a ` (deleted)` published
    /// path for another file never matches this hint.
    #[test]
    fn deleted_mapping_module_rejects_another_files_hint() {
        use std::path::PathBuf;
        let modules = vec![(
            7u32,
            "/opt/libother.so.1 (deleted)".to_string(),
            (8, 1),
            100u64,
        )];
        let unmatched = match_module_inputs(&[PathBuf::from("/opt/liba.so")], &modules);
        assert_eq!(unmatched, vec!["/opt/liba.so".to_string()]);
    }

    /// A refused closure array with nothing captured below it says so: its
    /// calls are not counted anywhere.
    #[test]
    fn scope_summary_names_a_refused_closure_array_with_nothing_below_it() {
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libp11-kit.so".into(),
            reason: format!(
                "module needs 6530 more; only 512 attach slots are available; 0 are in use \
                 (0 active, 0 retired) - refusing to attach a prefix of its 64 lookalike function \
                 tables {}",
                crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
            ),
        });
        ev.verdict();
        let text =
            scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Verbose);
        assert!(
            text.contains("/opt/libp11-kit.so: not attached - "),
            "{text}"
        );
        assert!(text.contains("no provider below it was captured"), "{text}");
        assert!(
            text.contains("Calls the forwarding layer answers itself are not counted"),
            "{text}"
        );
    }

    /// A refused closure array above attached-but-quiet providers says the
    /// providers counted nothing, rather than naming a count.
    #[test]
    fn scope_summary_names_a_refused_closure_array_above_quiet_providers() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/libp11-kit.so".into(),
            reason: format!(
                "module needs 6530 more; only 512 attach slots are available; 68 are in use \
                 (68 active, 0 retired) - refusing to attach a prefix of its 64 lookalike function \
                 tables {}",
                crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
            ),
        });
        ev.verdict();
        let text =
            scope_summary_with_verbosity("pid", &[], &ev, crate::cli::TextVerbosity::Verbose);
        assert!(!ev.discovery.modules.is_empty());
        assert!(
            text.contains(
                "no other attached provider counted calls; the layer's own calls stay in the totals"
            ),
            "{text}"
        );
        assert!(
            text.contains("Calls the forwarding layer answers itself are not counted"),
            "{text}"
        );
    }

    /// The named gap list is bounded: at most five lines plus "and K more".
    #[test]
    fn scope_summary_bounds_the_named_gap_list() {
        let mut ev = evidence();
        for index in 0..7 {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: format!("/opt/refused{index}.so"),
                reason: "module needs 1 more".into(),
            });
        }
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "pid",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("Module gaps (showing 5 of 7):"), "{text}");
        assert!(text.contains("/opt/refused0.so: not attached - "), "{text}");
        assert!(text.contains("/opt/refused4.so: not attached - "), "{text}");
        assert!(!text.contains("/opt/refused5.so"), "{text}");
        assert!(text.contains("and 2 more"), "{text}");
    }

    /// A proxy closure refusal must not push whole-refused providers out
    /// of the concise list: the plan can order proxies first while the
    /// refused files (the ones whose calls are not counted at all) hide
    /// behind "and K more". Concise names the refused providers first.
    #[test]
    fn concise_module_gaps_name_refused_providers_before_proxy_closures() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8".into(),
            reason: format!(
                "a proxy closure array in a detailed capture attaches only its published tables, \
                 and none of its 67 lookalike function tables is published yet, so calls through \
                 it are not counted {}",
                crate::plan::CLOSURE_ARRAY_NOTE_DETAILED,
            ),
        });
        for (name, need) in [
            (
                "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
                "module needs 68 more; only 512 attach slots are available",
            ),
            (
                "/snap/firefox/9057/usr/lib/firefox/libsoftokn3.so",
                "module needs 212 more; only 512 attach slots are available",
            ),
        ] {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: name.into(),
                reason: need.into(),
            });
        }
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "system",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(text.contains("Module gaps (showing 2 of 3):"), "{text}");
        assert!(text.contains("p11-kit-trust.so"), "{text}");
        assert!(
            text.contains("/snap/firefox/9057/usr/lib/firefox/libsoftokn3.so"),
            "{text}"
        );
        assert!(text.contains("and 1 more"), "{text}");
        assert!(
            !text.contains("/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8"),
            "{text}"
        );
    }

    /// The verbose list keeps the same severity order: refused providers
    /// read before proxy closures there too.
    #[test]
    fn verbose_module_gaps_name_refused_providers_before_proxy_closures() {
        let mut ev = evidence();
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/proxy.so".into(),
            reason: format!(
                "a proxy closure array in a detailed capture attaches only its published tables, \
                 and none of its 67 lookalike function tables is published yet, so calls through \
                 it are not counted {}",
                crate::plan::CLOSURE_ARRAY_NOTE_DETAILED,
            ),
        });
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/refused.so".into(),
            reason: "module needs 68 more; only 512 attach slots are available".into(),
        });
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "system",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(text.contains("Module gaps (showing 2 of 2):"), "{text}");
        let refused = text.find("/opt/refused.so").expect("refused row");
        let proxy = text.find("/opt/proxy.so").expect("proxy row");
        assert!(refused < proxy, "{text}");
    }

    /// Two physical files can share one path (two refused rows with
    /// the same name but distinct reasons, so no fold): each row then
    /// names its occurrence so the reader can tell the lines apart.
    /// Identical rows fold instead (see the fold tests above).
    #[test]
    fn concise_module_gaps_number_same_path_files() {
        let mut ev = evidence();
        for tables in [67, 12] {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8".into(),
                reason: format!(
                    "a proxy closure array in a detailed capture attaches only its published \
                     tables, and none of its {tables} lookalike function tables is published yet, so \
                     calls through it are not counted {}",
                    crate::plan::CLOSURE_ARRAY_NOTE_DETAILED,
                ),
            });
        }
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "system",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(text.contains("Module gaps (showing 2 of 2):"), "{text}");
        assert!(
            text.contains("libp11-kit.so.0.4.8 (same-path file 1 of 2):"),
            "{text}"
        );
        assert!(
            text.contains("libp11-kit.so.0.4.8 (same-path file 2 of 2):"),
            "{text}"
        );
    }

    /// Occurrence numbers count against the full list, not the shown
    /// subset: with three same-path rows concise shows "1 of 3" and
    /// "2 of 3" plus "and 1 more".
    #[test]
    fn concise_same_path_numbers_count_every_row() {
        let mut ev = evidence();
        for _ in 0..3 {
            ev.discovery.modules_skipped.push(SkippedOut {
                name: "/opt/dup.so".into(),
                reason: "module needs 68 more; only 512 attach slots are available".into(),
            });
        }
        ev.verdict();
        let text = scope_summary_with_verbosity(
            "system",
            &reports_fixture(),
            &ev,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(text.contains("Module gaps (showing 2 of 3):"), "{text}");
        assert!(
            text.contains("/opt/dup.so (same-path file 1 of 3):"),
            "{text}"
        );
        assert!(
            text.contains("/opt/dup.so (same-path file 2 of 3):"),
            "{text}"
        );
        assert!(text.contains("and 1 more"), "{text}");
    }
    #[test]
    fn provider_change_forces_partial_and_is_shown_live() {
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        ev.provider_changed = true;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let frame = live(
            &[],
            &ev,
            Duration::from_secs(1),
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(
            frame.contains("provider file changed during capture"),
            "{frame}"
        );
        assert_eq!(
            serde_json::to_value(&ev).unwrap()["provider_changed"],
            serde_json::Value::Bool(true)
        );
    }
    #[test]
    fn unproven_terminal_drain_forces_partial_without_fabricating_a_gap() {
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        ev.mark_terminal_drain_unproven();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.in_flight_at_end, 0);
        assert_eq!(ev.event_loss, 0);
        assert_eq!(ev.malformed_records, 0);
        let value = serde_json::to_value(&ev).unwrap();
        assert!(value.get("terminal_drain_unproven").is_none());
    }

    /// Slow-sink drops lose data only when stdout carried the data (trace
    /// without `-o`); a profile/metrics/`-o` stdout carries display frames,
    /// so there the drops are stated but are no observation gap.
    #[test]
    fn sink_drops_force_partial_only_when_stdout_is_the_data_sink() {
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        ev.scheduling.sink_dropped_bytes = 1024;
        ev.scheduling.sink_timeouts = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE", "display-only drops");
        assert_eq!(ev.scheduling.sink_dropped_bytes, 1024);
        assert_eq!(ev.scheduling.sink_timeouts, 1);
        ev.stdout_data_sink = true;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
        assert_eq!(
            ev.gap_classes.observation.causes,
            ["scheduling.sink_dropped_bytes"]
        );
    }

    #[test]
    fn terminal_drain_truncation_forces_partial() {
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        ev.scheduling.terminal_drain_truncated = true;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
    }

    /// F4: frame-budget deferrals are scheduling evidence, never an
    /// observation loss — a document with deferrals and no skips stays
    /// exact, whatever the count.
    #[test]
    fn discovery_deferrals_are_scheduling_evidence_never_a_loss() {
        let mut ev = evidence();
        ev.scheduling.discovery_deferrals = 3;
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        assert!(ev.gap_classes.observation.causes.is_empty());
        let value = serde_json::to_value(&ev).unwrap();
        assert_eq!(value["scheduling"]["discovery_deferrals"], 3);
    }

    #[test]
    fn scheduling_evidence_serializes_with_declared_policy() {
        let value = serde_json::to_value(evidence()).unwrap();
        let scheduling = value
            .get("scheduling")
            .expect("scheduling evidence is serialized");
        assert_eq!(scheduling["sink_policy"], "bounded-wait-drop");
        for key in [
            "drain_repolls",
            "drain_budget_exhaustions",
            "capture_event_loss",
            "detach_event_loss",
            "capture_discovery_loss",
            "detach_discovery_loss",
            "terminal_drain_bound",
            "terminal_drain_truncated",
            "sink_policy",
            "sink_stall_ms",
            "sink_timeouts",
            "sink_dropped_bytes",
            "phase_ms",
            "phase_mono_ns",
            "max_inter_drain_gap_ms",
            "discovery_deferrals",
            "stage_ms",
            "stage_invocations",
            "stage_unknown_clock",
            "longest_op",
            "inter_drain_gap",
            "newcomer_queue",
            "resource",
            "tail_publishes",
            "tail_skips",
        ] {
            assert!(
                scheduling.get(key).is_some(),
                "scheduling evidence lacks {key}"
            );
        }
        for key in ["discovery", "drain", "maps", "render", "detach"] {
            assert!(
                scheduling["phase_ms"].get(key).is_some(),
                "phase timers lack {key}"
            );
        }
    }

    #[test]
    fn phase_mono_ns_serializes_with_nulls_and_closed_reason() {
        let value = serde_json::to_value(evidence()).unwrap();
        let phase = &value["scheduling"]["phase_mono_ns"];
        for key in [
            "attach_mono_ns",
            "loop_start_mono_ns",
            "loop_end_mono_ns",
            "loop_end_reason",
        ] {
            assert!(phase.get(key).is_some(), "phase stamps lack {key}");
        }
        assert!(phase["attach_mono_ns"].is_null());
        assert!(phase["loop_start_mono_ns"].is_null());
        assert!(phase["loop_end_mono_ns"].is_null());
        assert_eq!(phase["loop_end_reason"], LOOP_END_UNSTARTED);
        let stamped = PhaseMonoNs {
            attach_mono_ns: Some(100),
            loop_start_mono_ns: Some(200),
            loop_end_mono_ns: Some(300),
            loop_end_reason: LOOP_END_EXPIRY,
        };
        let value = serde_json::to_value(stamped).unwrap();
        assert_eq!(value["attach_mono_ns"], 100);
        assert_eq!(value["loop_start_mono_ns"], 200);
        assert_eq!(value["loop_end_mono_ns"], 300);
        assert_eq!(value["loop_end_reason"], "expiry");
    }

    #[test]
    fn history_loss_reaches_profile_json_trace_and_stderr_with_zero_pending() {
        let mut state = crate::semantics::State::new(&init_plan());
        state.reject_history(&init_event(0, 1, 0, 0, 0, 0));
        let mut ev = evidence();
        ev.semantic_history_drops = state.semantic_evidence().semantic_history_drops;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(state.pending_at_end(), 0);
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::Allowlisted,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let value = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(value["evidence"]["semantic_history_drops"], 1);
        assert_eq!(value["evidence"]["completeness"], "PARTIAL");
        assert!(
            crate::trace::evidence_line(&ev, CapturePolicy::Allowlisted)
                .contains("\"semantic_history_drops\":1")
        );
        assert!(
            live_scoped_with_verbosity(
                &[],
                &ev,
                Duration::ZERO,
                "/x.so",
                "profile",
                CapturePolicy::Allowlisted,
                "selected",
                &BTreeMap::new(),
                crate::cli::TextVerbosity::Verbose,
            )
            .contains("semantic_history_drops=1")
        );
        let text = value.to_string();
        assert!(!text.contains("task_cookie"));
        assert!(!text.contains("exec_id"));
        ev.semantic_history_drops = u64::MAX;
        let _ = live(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
    }

    #[test]
    fn any_gap_forces_partial() {
        for mutate in [
            (|e: &mut Evidence| e.attach_failures.push("boom".into())) as fn(&mut Evidence),
            // A NULL-pointer skip is not a gap (it cannot be called);
            // any other entry skip is.
            |e: &mut Evidence| {
                e.skipped.push(SkippedOut {
                    name: "C_X".into(),
                    reason: ENTRY_UNAVAILABLE.into(),
                })
            },
            |e: &mut Evidence| e.aliased.push(vec!["C_A".into(), "C_B".into()]),
            |e: &mut Evidence| e.in_flight_at_end = 1,
            |e: &mut Evidence| e.surfaces[0].walk = "known_prefix".into(),
            |e: &mut Evidence| e.surfaces[0].acquisition = "error: boom".into(),
            |e: &mut Evidence| e.vendor_interfaces = 1,
            |e: &mut Evidence| e.interface_list = "error: boom".into(),
            |e: &mut Evidence| e.event_loss = 1,
            |e: &mut Evidence| e.start_insert_failures = 1,
            |e: &mut Evidence| e.unmatched_returns = 1,
            |e: &mut Evidence| e.rv_update_failures = 1,
            |e: &mut Evidence| e.cgroup_scope_failures = 1,
            |e: &mut Evidence| e.abi_refusals = 1,
            |e: &mut Evidence| e.semantic_capture_failures = 1,
            |e: &mut Evidence| e.unregistered_mechanisms = 1,
            |e: &mut Evidence| e.template_tail_failures = 1,
            |e: &mut Evidence| e.process_tracking_failures = 1,
            |e: &mut Evidence| e.process_tracking_evictions = 1,
            |e: &mut Evidence| e.state_reconciliations = 1,
            |e: &mut Evidence| e.session_cancel_ambiguities = 1,
            |e: &mut Evidence| e.session_cancel_unknown_flags = 1,
            |e: &mut Evidence| e.operation_state_imports = 1,
            |e: &mut Evidence| e.auth_state_ambiguities = 1,
            |e: &mut Evidence| e.async_target_failures = 1,
            |e: &mut Evidence| e.async_orphans = 1,
            |e: &mut Evidence| e.async_duplicates = 1,
            |e: &mut Evidence| e.async_evictions = 1,
            |e: &mut Evidence| e.fork_state_ambiguities = 1,
            |e: &mut Evidence| e.semantic_state_drops = 1,
            |e: &mut Evidence| e.semantic_history_drops = 1,
            |e: &mut Evidence| e.pending_at_end = 1,
            |e: &mut Evidence| e.malformed_records = 1,
            |e: &mut Evidence| e.templates_truncated = true,
            |e: &mut Evidence| e.shape_decode_total_failures = 1,
        ] {
            let mut ev = evidence();
            mutate(&mut ev);
            ev.verdict();
            assert_eq!(
                ev.completeness, "PARTIAL",
                "a gap must never read as COMPLETE"
            );
        }
    }

    #[test]
    fn orphan_ops_and_unmatched_closes_do_not_affect_completeness() {
        // Informational evidence fields, not attach/loss gaps: a capture
        // that started mid-operation is still COMPLETE for what it saw.
        let mut ev = evidence();
        ev.orphan_ops = 3;
        ev.unmatched_closes = 2;
        ev.process_tracking_fallbacks = 4;
        ev.shape_decode_failures = 4;
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
    }

    #[test]
    fn live_view_shows_inflight_rows_and_marks_aliases() {
        let mut ev = evidence();
        ev.verdict();
        let out = live(
            &[
                report("C_Sign", 10, 0, false),
                report("C_WaitForSlotEvent", 0, 1, true),
            ],
            &ev,
            Duration::from_secs(65),
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(out.contains("C_Sign"));
        // Zero-call rows still appear when a call is in flight.
        assert!(out.contains("C_WaitForSlotEvent (aliased)"));
        assert!(out.contains("up 00:01:05"));
        assert!(out.contains("mode profile"));
        assert!(out.contains("approximation"));
    }
    fn mech_stat(calls: u64, errors: u64) -> crate::semantics::MechStat {
        crate::semantics::MechStat {
            calls,
            errors,
            ..Default::default()
        }
    }

    /// Demo journey 2: the human `profile` text names the mechanisms the
    /// capture observed, under the function table — the same ids the JSON
    /// `mechanisms[]` carries, with calls/errors and no parameters.
    #[test]
    fn live_view_lists_mechanisms_under_the_function_table() {
        let mut ev = evidence();
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
            [(0x250, mech_stat(8, 1)), (0x9999, mech_stat(2, 0))]
                .into_iter()
                .collect();
        let out = live_scoped_with_verbosity(
            &[report("C_Sign", 10, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("MECHANISM"), "{out}");
        assert!(out.contains("CKM_SHA256"), "{out}");
        assert!(out.contains("0x9999"), "{out}");
        let function = out.find("FUNCTION").expect("function table");
        let mechanism = out.find("MECHANISM").expect("mechanism table");
        let evidence = out.find("Evidence:").expect("evidence line");
        assert!(
            function < mechanism && mechanism < evidence,
            "mechanisms render under the function table: {out}"
        );
    }

    #[test]
    fn live_view_names_listed_vendor_id() {
        let mut ev = evidence();
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
            [(0xCE53_4351, mech_stat(5, 0))].into_iter().collect();
        let out = live_scoped_with_verbosity(
            &[report("C_GenerateKeyPair", 5, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("CKM_NSS_AES_KEY_WRAP"), "{out}");
    }

    #[test]
    fn live_view_shows_unnamed_vendor_id_by_number() {
        let mut ev = evidence();
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
            [(0xCE53_43A9, mech_stat(5, 0))].into_iter().collect();
        let out = live_scoped_with_verbosity(
            &[report("C_GenerateKeyPair", 5, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("vendor-defined 0xce5343a9"), "{out}");
    }

    #[test]
    fn live_view_shows_unknown_standard_id_by_number() {
        let mut ev = evidence();
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
            [(0x0000_FFFF, mech_stat(3, 1))].into_iter().collect();
        let out = live_scoped_with_verbosity(
            &[report("C_SignInit", 3, 1, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("unknown 0xffff"), "{out}");
    }

    #[test]
    fn live_view_notes_mechanism_table_overflow() {
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
            [(0x250, mech_stat(8, 1))].into_iter().collect();
        let render = |overflow: u64| {
            let mut ev = evidence();
            ev.mechanism_id_overflow = overflow;
            ev.verdict();
            live_scoped_with_verbosity(
                &[report("C_Sign", 8, 1, false)],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "pid",
                &mechanisms,
                crate::cli::TextVerbosity::Verbose,
            )
        };
        let out = render(3);
        assert!(
            out.contains("plus 3 further mechanism observations beyond the 256-id table"),
            "{out}"
        );
        let one = render(1);
        assert!(
            one.contains("plus 1 further mechanism observation beyond the 256-id table"),
            "{one}"
        );
        let clean = render(0);
        assert!(!clean.contains("beyond the 256-id table"), "{clean}");
    }

    #[test]
    fn live_view_without_mechanisms_shows_no_table() {
        let mut ev = evidence();
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[report("C_Sign", 10, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        assert!(!out.contains("MECHANISM"), "{out}");
    }

    /// Live rows at a forwarding layer carry the `(forwarding layer)`
    /// marker; provider rows do not. The table holds two `C_Sign` rows,
    /// exactly one marked.
    #[test]
    fn live_table_marks_forwarding_layer_rows() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_Sign", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[outer, inner],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        assert!(out.contains("C_Sign (forwarding layer)"), "{out}");
        assert_eq!(out.matches("C_Sign").count(), 2, "{out}");
        assert_eq!(out.matches("(forwarding layer)").count(), 1, "{out}");
    }

    /// A marked long-name row stays inside the name field: its CALLS
    /// value aligns with the header's CALLS column instead of pushing
    /// the row's columns right.
    #[test]
    fn live_table_forwarding_marker_keeps_column_alignment() {
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.path = "/opt/libforward.so".into();
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.path = "/opt/libbackend.so".into();
        let mut outer = report("C_GetAttributeValue", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![layer, backend];
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[outer, inner],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        let header = out
            .lines()
            .find(|line| line.starts_with("FUNCTION"))
            .expect("function table header");
        let calls_col = header.find("CALLS").expect("CALLS column");
        let marked = out
            .lines()
            .find(|line| line.contains("C_GetAttributeValue (forwarding layer)"))
            .expect("marked long-name row");
        assert_eq!(
            &marked[calls_col..calls_col + 5],
            "  500",
            "marked row CALLS aligns with the header: {out}"
        );
        let plain = out
            .lines()
            .find(|line| line.starts_with("C_Sign "))
            .expect("unmarked row");
        assert_eq!(
            &plain[calls_col..calls_col + 5],
            "  744",
            "unmarked row CALLS aligns with the header: {out}"
        );
    }

    /// The live name field sizes to the longest rendered name (min 28),
    /// not a fixed width: short frames stay compact, long marked rows expand.
    #[test]
    fn live_table_name_field_sizes_to_longest_rendered_name() {
        let mut backend = discovered_fixture();
        backend.id = ModuleId(8);
        backend.admission_class = Some("corroborated");
        backend.path = "/opt/libbackend.so".into();
        let mut row = report("C_Sign", 10, 0, false);
        row.module = Some(ModuleId(8));
        let mut ev = evidence();
        ev.discovery.modules = vec![backend];
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[row],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        let header = out
            .lines()
            .find(|line| line.starts_with("FUNCTION"))
            .expect("function table header");
        let calls_col = header.find("CALLS").expect("CALLS column");
        // Name width + gap + PROVIDER column + gap + CALLS right-offset.
        assert_eq!(
            calls_col,
            28 + 1 + 16 + 1 + 3,
            "a short frame uses the min width 28: {out}"
        );
        let mut layer = discovered_fixture();
        layer.id = ModuleId(7);
        layer.admission_class = Some("closure_array");
        layer.path = "/opt/libforward.so".into();
        let mut backend2 = discovered_fixture();
        backend2.id = ModuleId(8);
        backend2.admission_class = Some("corroborated");
        backend2.path = "/opt/libbackend.so".into();
        let mut outer = report("C_GetAttributeValue", 500, 0, false);
        outer.module = Some(ModuleId(7));
        let mut inner = report("C_Sign", 744, 0, false);
        inner.module = Some(ModuleId(8));
        let mut ev2 = evidence();
        ev2.discovery.modules = vec![layer, backend2];
        ev2.verdict();
        let out2 = live_scoped(
            &[outer, inner],
            &ev2,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        let header2 = out2
            .lines()
            .find(|line| line.starts_with("FUNCTION"))
            .expect("function table header");
        let calls_col2 = header2.find("CALLS").expect("CALLS column");
        // Name width + gap + PROVIDER column + gap + CALLS right-offset.
        assert_eq!(
            calls_col2,
            38 + 1 + 16 + 1 + 3,
            "a long marked row expands the field to its rendered name: {out2}"
        );
    }

    /// Demo journey 2, empty side: with observed mechanism-carrying
    /// calls on layout-unproven slots but no attributed mechanisms, the
    /// human view says so in one plain line naming the count-only gap
    /// and how to get mechanisms, instead of omitting the section. The
    /// line sits under the function table, above Evidence.
    #[test]
    fn live_view_without_mechanisms_names_the_attribution_gap() {
        let mut ev = evidence();
        ev.semantic_unverified_slots = 212;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped_with_verbosity(
            &[unverified_report("C_SignInit", 2)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            out.contains(
                "Mechanisms: none attributed - 212 functions named from the standard table, \
                 unconfirmed; add --manifest for provider files with unverified tables to confirm their layouts (see Coverage)."
            ),
            "{out}"
        );
        let function = out.find("FUNCTION").expect("function table");
        let note = out
            .find("Mechanisms: none attributed")
            .expect("mechanisms note");
        let evidence = out.find("Evidence:").expect("evidence line");
        assert!(
            function < note && note < evidence,
            "mechanisms note renders under the function table: {out}"
        );
    }

    /// Concise keeps one manifest remedy (coverage); verbose keeps every
    /// hint the observed calls could use. Three identical nags in one
    /// concise report bury the result, and nags for calls a manifest
    /// could not attribute bury it in verbose too.
    #[test]
    fn concise_frame_mentions_manifest_once() {
        let mut unattested = discovered_fixture();
        unattested.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![unattested];
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let row = report("C_Sign", 2, 0, false);
        let concise = live_scoped_with_verbosity(
            std::slice::from_ref(&row),
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Concise,
        );
        assert_eq!(
            concise.matches("--manifest").count(),
            1,
            "concise keeps one manifest hint: {concise}"
        );
        // Verbose repeats every hint only for calls a manifest could
        // attribute: mechanism-carrying calls on unproven slots.
        let verbose = live_scoped_with_verbosity(
            &[unverified_report("C_SignInit", 2)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            verbose.matches("--manifest").count() >= 3,
            "verbose keeps every hint: {verbose}"
        );
    }

    /// Unverified slots with every mapped provider attested (partial
    /// manifest coverage, e.g. a manifest/scan conflict): the manifest
    /// remedy would mislead, so the note records the bare fact.
    #[test]
    fn live_view_without_mechanisms_on_partial_coverage_says_none_recorded() {
        let mut attested = discovered_fixture();
        attested.sources = vec!["scan", "manifest"];
        let mut ev = evidence();
        ev.discovery.modules = vec![attested];
        ev.semantic_unverified_slots = 106;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[report("C_SignInit", 6, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        assert!(
            out.contains("Mechanisms: none recorded for the observed calls."),
            "{out}"
        );
        // The note itself offers no manifest remedy; the coverage line
        // above it still names the unconfirmed names.
        let note = out
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {out}");
        assert!(!note.contains("--manifest"), "{out}");
    }

    /// Empty mechanisms with fully attested slots: the observed
    /// mechanism-carrying calls produced no attributed mechanism, so
    /// the note says exactly that and offers no manifest remedy.
    #[test]
    fn live_view_without_mechanisms_on_verified_slots_says_none_recorded() {
        let mut ev = evidence();
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[report("C_SignInit", 1, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        assert!(
            out.contains("Mechanisms: none recorded for the observed calls."),
            "{out}"
        );
        assert!(!out.contains("--manifest"), "{out}");
    }

    /// Owner window (2026-11-13): every observed call is on a proven
    /// slot and none carries a mechanism, while unrelated idle modules
    /// stay unverified. The note says plainly that no
    /// mechanism-carrying call was seen instead of blaming the layout
    /// and prescribing --manifest. Concise and verbose agree.
    #[test]
    fn live_view_without_mechanism_carrying_calls_says_so_plainly() {
        let mut unattested = discovered_fixture();
        unattested.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![unattested];
        ev.semantic_unverified_slots = 136;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let reports = [
            "C_DestroyObject",
            "C_GenerateRandom",
            "C_CloseSession",
            "C_DecryptMessage",
            "C_EncryptMessage",
        ]
        .map(|name| report(name, 6, 0, false));
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let out = live_scoped_with_verbosity(
                &reports,
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "pid",
                &mechanisms,
                verbosity,
            );
            let note = out
                .lines()
                .find(|line| line.starts_with("Mechanisms:"))
                .expect("mechanisms note: {out}");
            assert_eq!(
                note, "Mechanisms: no calls that carry a mechanism were seen.",
                "{out}"
            );
        }
    }

    /// Same plain note with nothing unverified at all: a fully proven
    /// capture whose calls carry no mechanism explains itself the
    /// same way.
    #[test]
    fn live_view_without_mechanism_carrying_calls_says_so_when_verified() {
        let mut ev = evidence();
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[report("C_GetInfo", 1, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        let note = out
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {out}");
        assert_eq!(
            note, "Mechanisms: no calls that carry a mechanism were seen.",
            "{out}"
        );
    }

    /// Mechanism-carrying calls on proven slots but nothing attributed
    /// (every value outside the registry, for example): the note
    /// records the bare fact. Idle unverified modules elsewhere must
    /// not pull a --manifest remedy into this window's note.
    #[test]
    fn live_view_with_carrying_calls_on_verified_slots_says_none_recorded() {
        let mut unattested = discovered_fixture();
        unattested.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![unattested];
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped_with_verbosity(
            &[report("C_SignInit", 2, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        let note = out
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {out}");
        assert_eq!(
            note, "Mechanisms: none recorded for the observed calls.",
            "{out}"
        );
    }

    /// Named but layout-unproven slots (an exports-only proof) whose
    /// observed calls carry no mechanism: --manifest could not
    /// attribute anything for this window, so the note stays plain.
    #[test]
    fn live_view_with_noncarrying_calls_on_unverified_slots_says_so_plainly() {
        let mut unattested = discovered_fixture();
        unattested.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![unattested];
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped_with_verbosity(
            &[unverified_report("C_CloseSession", 3)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        let note = out
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {out}");
        assert_eq!(
            note, "Mechanisms: no calls that carry a mechanism were seen.",
            "{out}"
        );
    }

    /// Failure twin: mechanism-carrying calls on layout-unproven slots
    /// keep the --manifest remedy (verbose) and the Coverage pointer
    /// (concise): a manifest could attribute exactly these calls.
    #[test]
    fn live_view_with_carrying_calls_on_unverified_slots_keeps_manifest_remedy() {
        let mut unattested = discovered_fixture();
        unattested.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![unattested];
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let verbose = live_scoped_with_verbosity(
            &[unverified_report("C_SignInit", 2)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        let note = verbose
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {verbose}");
        assert!(
            note.contains("Mechanisms: none attributed - 68 functions"),
            "{verbose}"
        );
        assert!(note.contains("add --manifest"), "{verbose}");
        let concise = live_scoped_with_verbosity(
            &[unverified_report("C_SignInit", 2)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Concise,
        );
        let note = concise
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {concise}");
        assert!(
            note.contains("Mechanisms: none attributed - 68 functions"),
            "{concise}"
        );
        assert!(note.contains("(see Coverage)"), "{concise}");
        assert!(!note.contains("add --manifest"), "{concise}");
    }

    /// Failure twin: calls on unnamed layout-unproven slots keep the
    /// remedy too: nothing rules out a mechanism argument there, and a
    /// manifest would name the slots as well as decode them.
    #[test]
    fn live_view_with_unknown_calls_on_unverified_slots_keeps_manifest_remedy() {
        let mut unattested = discovered_fixture();
        unattested.sources = vec!["scan"];
        let mut ev = evidence();
        ev.discovery.modules = vec![unattested];
        ev.semantic_unverified_slots = 68;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped_with_verbosity(
            &[unverified_report("unknown", 4)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
            crate::cli::TextVerbosity::Verbose,
        );
        let note = out
            .lines()
            .find(|line| line.starts_with("Mechanisms:"))
            .expect("mechanisms note: {out}");
        assert!(note.contains("Mechanisms: none attributed"), "{out}");
        assert!(note.contains("add --manifest"), "{out}");
    }

    /// No completed or in-flight calls: the scope summary already says no
    /// calls were observed, so no mechanisms note is added.
    #[test]
    fn live_view_without_calls_shows_no_mechanism_note() {
        let mut ev = evidence();
        ev.semantic_unverified_slots = 212;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
        let out = live_scoped(
            &[report("C_Sign", 0, 0, false)],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &mechanisms,
        );
        assert!(!out.contains("Mechanisms:"), "{out}");
    }

    /// U-14: the live evidence line must show the plan's currently-active
    /// endpoint count next to the ever-growing allocation total, not just
    /// the allocation total alone.
    #[test]
    fn live_view_shows_active_slots_next_to_allocated_slots() {
        let mut ev = evidence();
        ev.slots = 10;
        ev.active_slots = 4;
        ev.attached_probes = 8;
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            out.contains("10 slots (4 active)"),
            "must pin the exact format docs/usage.md documents: {out}"
        );
    }

    #[test]
    fn live_view_surfaces_gap_counters_when_nonzero() {
        let mut ev = evidence();
        ev.event_loss = 5;
        ev.malformed_records = 2;
        ev.verdict();
        let out = live(
            &[report("C_Sign", 10, 0, false)],
            &ev,
            Duration::from_secs(10),
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        // Coverage line shows why a PARTIAL verdict was rendered.
        assert!(
            out.contains("5 call records lost"),
            "event_loss must appear in the coverage line"
        );
        assert!(
            out.contains("2 unreadable kernel records"),
            "malformed_records must appear in the coverage line"
        );
        assert!(out.contains("coverage: partial"));
    }

    #[test]
    fn live_view_surfaces_informational_counters_when_nonzero() {
        let mut ev = evidence();
        ev.orphan_ops = 3;
        ev.unmatched_closes = 1;
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[report("C_Sign", 10, 0, false)],
            &ev,
            Duration::from_secs(10),
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        // Informational evidence: capture started mid-operation, still marked COMPLETE for its scope.
        assert!(
            out.contains("3 orphan ops"),
            "orphan_ops must appear in evidence line"
        );
        assert!(
            out.contains("1 unmatched closes"),
            "unmatched_closes must appear in evidence line"
        );
        assert!(out.contains("COMPLETE"));
    }

    #[test]
    fn live_view_gap_fragments_render_in_class_order() {
        // MED: the gap block is table-driven; pin the relative order, not
        // exact bytes.
        let mut ev = evidence();
        ev.discovery.conflicts = 1;
        ev.event_loss = 2;
        ev.malformed_records = 3;
        ev.provider_changed = true;
        ev.verdict();
        let out = live(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        // F-13: fragments group by class — observation, then attribution —
        // each in its gate order.
        let positions = [
            out.find("calls may be missing (").unwrap(),
            out.find("2 call records lost").unwrap(),
            out.find("3 unreadable kernel records").unwrap(),
            out.find("provider file changed during capture").unwrap(),
            out.find("names unconfirmed (").unwrap(),
            out.find("manifest and scan disagree on 1 provider file")
                .unwrap(),
        ];
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "gap fragments out of order: {out}"
        );
    }

    #[test]
    fn live_view_lone_fallback_fragment_is_single_spaced() {
        // MED: the fallbacks fragment unconditionally prefixed a space, so a
        // lone "process trackers" line rendered "·  ℹ" (double space). The
        // table joins fragments uniformly; pin the single space.
        let mut ev = evidence();
        ev.process_tracking_fallbacks = 1;
        ev.verdict();
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(
            out.contains(", info 1 process trackers using /proc"),
            "lone fallback fragment must be single-spaced: {out}"
        );
    }

    #[test]
    fn every_gap_counter_opens_the_evidence_gate_alone() {
        // MED: the gate used to re-list every gap condition by hand, so a new
        // fragment without a gate term rendered nothing. The table derives
        // the gate from the same fragments; each counter alone must surface.
        let gap_cases: [(&str, EvidenceMutation); 23] = [
            ("manifest and scan disagree on 1 provider file", |e| {
                e.discovery.conflicts = 1
            }),
            ("1 provider file not confirmed from a second source", |e| {
                e.discovery.uncorroborated = 1;
            }),
            ("1 function claimed by two provider files", |e| {
                e.discovery.module_ambiguous = 1;
            }),
            ("1 provider file not watched", |e| {
                e.discovery.modules_skipped.push(SkippedOut {
                    name: "/opt/x.so".into(),
                    reason: "capacity".into(),
                });
            }),
            ("1 provider file partially covered", |e| {
                e.discovery.modules_skipped.push(SkippedOut {
                    name: "/opt/grown.so".into(),
                    reason: GROWTH_OMISSION_RECORD.into(),
                });
            }),
            ("1 provider table incompletely read", |e| {
                e.surfaces[0].walk = "known_prefix".into();
            }),
            ("1 vendor-specific interface not decoded", |e| {
                e.vendor_interfaces = 1
            }),
            ("1 call record lost", |e| e.event_loss = 1),
            ("1 call start not recorded", |e| e.start_insert_failures = 1),
            ("1 return without a recorded start", |e| {
                e.unmatched_returns = 1
            }),
            ("1 return value not recorded", |e| e.rv_update_failures = 1),
            ("1 cgroup membership check failed", |e| {
                e.cgroup_scope_failures = 1
            }),
            ("1 mechanism detail not recorded", |e| {
                e.semantic_capture_failures = 1;
            }),
            ("1 unregistered mechanism", |e| {
                e.unregistered_mechanisms = 1;
            }),
            ("1 attribute-list read not recorded", |e| {
                e.template_tail_failures = 1;
            }),
            (
                "coverage: partial - counts complete; function names follow the standard PKCS#11 table",
                |e| {
                    e.semantic_unverified_slots = 1;
                },
            ),
            (
                "coverage: partial - counts complete; function names follow the standard PKCS#11 table",
                |e| {
                    e.semantic_unverified_slots = 2;
                },
            ),
            ("1 unreadable kernel record", |e| e.malformed_records = 1),
            ("attribute lists cut short", |e| {
                e.templates_truncated = true
            }),
            ("1 mechanism never decoded", |e| {
                e.shape_decode_total_failures = 1;
            }),
            ("provider file changed during capture", |e| {
                e.provider_changed = true
            }),
            ("no provider files found", |e| e.discovery.modules.clear()),
            ("memory scan unavailable (ptrace)", |e| {
                e.discovery.scan_unavailable = Some("ptrace".into());
            }),
        ];
        // Every state_gaps summand must feed the aggregate, not just open it.
        let state_cases: [EvidenceMutation; 14] = [
            |e| e.process_tracking_failures = 1,
            |e| e.process_tracking_evictions = 1,
            |e| e.state_reconciliations = 1,
            |e| e.session_cancel_ambiguities = 1,
            |e| e.session_cancel_unknown_flags = 1,
            |e| e.operation_state_imports = 1,
            |e| e.auth_state_ambiguities = 1,
            |e| e.async_target_failures = 1,
            |e| e.async_orphans = 1,
            |e| e.async_duplicates = 1,
            |e| e.async_evictions = 1,
            |e| e.fork_state_ambiguities = 1,
            |e| e.semantic_state_drops = 1,
            |e| e.pending_at_end = 1,
        ];
        let info_cases: [(&str, EvidenceMutation); 4] = [
            ("info 1 orphan ops", |e| e.orphan_ops = 1),
            ("info 1 unmatched closes", |e| e.unmatched_closes = 1),
            ("info 1 shape decode gaps", |e| e.shape_decode_failures = 1),
            ("info 1 process trackers using /proc", |e| {
                e.process_tracking_fallbacks = 1;
            }),
        ];
        for (fragment, mutate) in gap_cases {
            let mut ev = evidence();
            mutate(&mut ev);
            ev.verdict();
            let out = live(
                &[],
                &ev,
                Duration::ZERO,
                "/x.so",
                "profile",
                CapturePolicy::Allowlisted,
            );
            assert!(out.contains(fragment), "missing {fragment:?}: {out}");
        }
        for mutate in state_cases {
            let mut ev = evidence();
            mutate(&mut ev);
            ev.verdict();
            let out = live(
                &[],
                &ev,
                Duration::ZERO,
                "/x.so",
                "profile",
                CapturePolicy::Allowlisted,
            );
            assert!(
                out.contains("1 session-tracking gap"),
                "state summand lost from the aggregate: {out}"
            );
            assert!(
                !out.contains("1 session-tracking gaps"),
                "singular count must use the singular: {out}"
            );
        }
        for (fragment, mutate) in info_cases {
            let mut ev = evidence();
            mutate(&mut ev);
            ev.verdict();
            // The ℹ fragments ride the Evidence line: verbose-only.
            let out = live_scoped_with_verbosity(
                &[],
                &ev,
                Duration::ZERO,
                "/x.so",
                "profile",
                CapturePolicy::Allowlisted,
                "selected",
                &BTreeMap::new(),
                crate::cli::TextVerbosity::Verbose,
            );
            assert!(out.contains(fragment), "missing {fragment:?}: {out}");
        }
    }
    // Owner-approved 2026-09-27: a scanned [3,9] provider yields a
    // `known_prefix` surface — the scan's own `spans_for` label flows
    // into the report — and the verdict is PARTIAL with a disclosed
    // "surface gaps" cause, never the retired version skip. What a
    // `known_prefix` surface means is unchanged; only its source grew.
    #[test]
    fn scanned_future_minor_prefix_is_a_surface_gap_not_a_version_skip() {
        let (_, spans, walk) =
            crate::discovery::scan::spans_for(0x0903).expect("[3,9] is walked by the scan");
        assert_eq!(walk, "known_prefix");
        let mut ev = evidence();
        ev.surfaces = vec![crate::plan::SurfaceSummary {
            source: "interface".into(),
            walk: walk.into(),
            acquisition: "ok".into(),
            functions: spans.iter().map(|span| span.fields().len()).sum(),
        }];
        assert_eq!(ev.surfaces[0].functions, 104);
        assert!(
            ev.skipped.is_empty(),
            "a walked prefix carries no skip: {:?}",
            ev.skipped
        );
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let out = live(
            &[],
            &ev,
            Duration::ZERO,
            "/x.so",
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(out.contains("1 provider table incompletely read"), "{out}");
        assert!(!out.contains("unsupported function-table"), "{out}");
    }
    fn fedora_fixture_maps() -> Vec<p11scope_manifest::maps::MapEntry> {
        p11scope_manifest::maps::parse_maps(
            b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              4000-5000 rw-p 00001000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00002000 08:01 7 /lib/provider.so\n",
        )
        .unwrap()
    }
    fn fedora_shaped_snapshot() -> Vec<u8> {
        let mut snapshot = vec![0u8; 8 + 104 * 8];
        snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
        for slot in 0..69 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
        }
        for slot in 69..104 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
        }
        snapshot
    }
    fn decode_table_with_maps(
        snapshot: &[u8],
        maps: &[p11scope_manifest::maps::MapEntry],
    ) -> crate::discovery::scan::ScannedTable {
        use crate::discovery::scan::{CaptureWorkBudget, decode_exact_table};
        use p11scope_manifest::maps::MapIndex;
        let map_index = MapIndex::new(maps).unwrap();
        decode_exact_table(
            snapshot,
            0x7000,
            pkcs11_module::LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget must admit the table")
        .expect("the fixture table must decode")
    }
    fn decode_fedora_table(snapshot: &[u8]) -> crate::discovery::scan::ScannedTable {
        decode_table_with_maps(snapshot, &fedora_fixture_maps())
    }

    /// The Fedora shape plus the four first-failure kinds: executable
    /// anonymous memory, an executable `(deleted)` mapping, writable
    /// anonymous data, and unmapped space (no range covers `0xdead000`).
    fn structural_failure_maps() -> Vec<p11scope_manifest::maps::MapEntry> {
        p11scope_manifest::maps::parse_maps(
            b"1000-3000 r-xp 00000000 08:01 7 /lib/provider.so\n\
              4000-5000 rw-p 00001000 08:01 7 /lib/provider.so\n\
              7000-9000 r--p 00002000 08:01 7 /lib/provider.so\n\
              a000-b000 r-xp 00000000 00:00 0\n\
              c000-d000 r-xp 00000000 08:01 7 /lib/provider.so (deleted)\n\
              e000-f000 rw-p 00000000 00:00 0\n",
        )
        .unwrap()
    }
    fn shaped_snapshot_with_tail(failure: u64) -> Vec<u8> {
        let mut snapshot = vec![0u8; 8 + 104 * 8];
        snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
        for slot in 0..69 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
        }
        for slot in 69..104 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&failure.to_le_bytes());
        }
        snapshot
    }
    fn observation_for_decoded_table(
        snapshot: &[u8],
        exports: std::sync::Arc<[(String, u64)]>,
        hook_exports: Vec<String>,
        expect_walk: &str,
    ) -> GapClasses {
        let table = decode_fedora_table(snapshot);
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(
            table.walk, "known_prefix",
            "the scan keeps the mislabelling quirk label"
        );
        observation_for_table(table, exports, hook_exports, expect_walk, false, false)
    }
    fn observation_for_table(
        table: crate::discovery::scan::ScannedTable,
        exports: std::sync::Arc<[(String, u64)]>,
        hook_exports: Vec<String>,
        expect_walk: &str,
        getter_present: bool,
        witness_fault: bool,
    ) -> GapClasses {
        use crate::discovery::identity::{PinnedObjectId, ReconciledModule};
        use crate::discovery::scan::ScannedModule;
        use crate::plan::build_from_reconciled_modules;
        use crate::process::{MountNamespaceId, ProcessViewId};
        use p11scope_manifest::elf::ElfAbi;
        let key = table.entries[0].object;
        let object = PinnedObjectId(0);
        let entry_count = table.entries.len();
        let scanned = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            view: ProcessViewId(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            path: "/lib/provider.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: hook_exports,
            tables: vec![table],
            interfaces: vec![],
        };
        let reconciled = ReconciledModule {
            scanned,
            object,
            entry_objects: vec![vec![object; entry_count]],
            forward_verified: vec![vec![false; entry_count]],
            exports,
            getter_present,
            witness_fault,
        };
        let plan = build_from_reconciled_modules(std::slice::from_ref(&reconciled));
        assert_eq!(plan.surfaces.len(), 1);
        assert_eq!(plan.surfaces[0].walk, expect_walk);
        assert_eq!(plan.surfaces[0].acquisition, "ok");
        assert_eq!(plan.surfaces[0].functions, 68);
        let mut ev = evidence();
        ev.surfaces = plan.surfaces.clone();
        ev.gap_classes(true)
    }
    fn fedora_exports_without_interface_getters() -> std::sync::Arc<[(String, u64)]> {
        (0..68)
            .map(|ordinal| {
                (
                    pkcs11_module::function_name(ordinal).unwrap().to_string(),
                    0x500,
                )
            })
            .collect()
    }

    #[test]
    fn fedora_shaped_68_slot_prefix_under_32_label_is_exact() {
        let exports = fedora_exports_without_interface_getters();
        assert!(
            !exports
                .iter()
                .any(|(name, _)| name == "C_GetInterface" || name == "C_GetInterfaceList"),
            "the Fedora shape exports no 3.x interface getter"
        );
        let classes = observation_for_decoded_table(
            &fedora_shaped_snapshot(),
            exports,
            vec!["C_GetFunctionList".into()],
            "full",
        );
        assert_eq!(
            classes.observation.status, "exact",
            "a complete 68-slot prefix with an impossible extension and no \
             interface getters is the full reachable surface: {:?}",
            classes.observation.causes
        );
        assert!(
            classes.observation.causes.is_empty(),
            "no observation gap: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn fedora_shape_with_an_interface_getter_export_stays_lossy() {
        let mut names: Vec<(String, u64)> = fedora_exports_without_interface_getters().to_vec();
        names.push(("C_GetInterface".into(), 0x600));
        let classes = observation_for_decoded_table(
            &fedora_shaped_snapshot(),
            names.into(),
            vec!["C_GetFunctionList".into(), "C_GetInterface".into()],
            "known_prefix",
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "an exported 3.x getter keeps a 3.x route reachable: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn fedora_shape_with_a_truncated_extension_stays_lossy() {
        let mut truncated = fedora_shaped_snapshot();
        truncated.truncate(8 + 68 * 8);
        let classes = observation_for_decoded_table(
            &truncated,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "an unreadable extension cannot prove completeness: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn fedora_shape_with_incomplete_export_evidence_stays_lossy() {
        let mut names: Vec<(String, u64)> = fedora_exports_without_interface_getters().to_vec();
        names.pop();
        assert_eq!(names.len(), 67);
        let classes = observation_for_decoded_table(
            &fedora_shaped_snapshot(),
            names.into(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "export agreement must cover every decoded slot: {:?}",
            classes.observation.causes
        );
    }
    fn extension_failure_at_92_snapshot() -> Vec<u8> {
        let mut snapshot = vec![0u8; 8 + 104 * 8];
        snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
        for slot in 0..92 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
        }
        for slot in 92..104 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
        }
        snapshot
    }
    fn extension_failure_at_68_snapshot() -> Vec<u8> {
        let mut snapshot = vec![0u8; 8 + 104 * 8];
        snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
        for slot in 0..68 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
        }
        for slot in 68..104 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x4500u64.to_le_bytes());
        }
        snapshot
    }

    #[test]
    fn extension_failure_past_the_refutation_range_stays_lossy() {
        // Slots 68..91 are real functions, so the table may be a genuine
        // 92-wide 3.0/3.1 table mislabelled 3.2; the failure at 92 refutes
        // nothing and the 68-slot prefix stays unproven.
        let table = decode_fedora_table(&extension_failure_at_92_snapshot());
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "known_prefix");
        assert!(
            !table.extension_impossible,
            "a failure at 92 is outside 68..92 and proves nothing"
        );
        let classes = observation_for_table(
            table,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
            false,
            false,
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "an unrefuted 92-wide hypothesis keeps surfaces lossy: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn extension_failure_at_the_first_refutation_ordinal_is_exact() {
        // The failure at exactly 68 refutes the 92-wide hypothesis, so the
        // proven prefix reports full: the lower bound of 68..92 is inclusive.
        let table = decode_fedora_table(&extension_failure_at_68_snapshot());
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "known_prefix");
        assert!(
            table.extension_impossible,
            "a failure exactly at 68 is inside 68..92"
        );
        let classes = observation_for_table(
            table,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "full",
            false,
            false,
        );
        assert_eq!(
            classes.observation.status, "exact",
            "a failure at 68 proves the prefix complete: {:?}",
            classes.observation.causes
        );
        assert!(
            classes.observation.causes.is_empty(),
            "no observation gap: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn extension_failure_into_executable_anonymous_memory_stays_lossy() {
        // Executable anonymous memory (JIT, trampolines) may hold a real
        // extension the scanner cannot attach, so the failure refutes
        // nothing and the prefix stays unproven.
        let maps = structural_failure_maps();
        let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xa500), &maps);
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "known_prefix");
        assert!(
            !table.extension_impossible,
            "executable anonymous memory is not a structural refutation"
        );
        let classes = observation_for_table(
            table,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
            false,
            false,
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "an attachable-but-unusable extension keeps surfaces lossy: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn extension_failure_into_an_executable_deleted_mapping_stays_lossy() {
        // An executable `(deleted)` mapping may hold real code reached
        // through a path the scanner cannot use, so the failure refutes
        // nothing and the prefix stays unproven.
        let maps = structural_failure_maps();
        let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xc500), &maps);
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "known_prefix");
        assert!(
            !table.extension_impossible,
            "an executable unusable path is not a structural refutation"
        );
        let classes = observation_for_table(
            table,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
            false,
            false,
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "an attachable-but-unusable extension keeps surfaces lossy: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn extension_failure_into_writable_anonymous_data_is_exact() {
        // Anonymous memory without execute permission cannot hold the
        // extension, so the failure refutes the wider layouts.
        let maps = structural_failure_maps();
        let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xe500), &maps);
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "known_prefix");
        assert!(
            table.extension_impossible,
            "non-executable anonymous memory refutes the wider layouts"
        );
        let classes = observation_for_table(
            table,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "full",
            false,
            false,
        );
        assert_eq!(
            classes.observation.status, "exact",
            "a structural failure proves the prefix complete: {:?}",
            classes.observation.causes
        );
        assert!(
            classes.observation.causes.is_empty(),
            "no observation gap: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn extension_failure_into_unmapped_space_is_exact() {
        // A slot pointing nowhere cannot be a function, so the failure
        // refutes the wider layouts.
        let maps = structural_failure_maps();
        let table = decode_table_with_maps(&shaped_snapshot_with_tail(0xdead000), &maps);
        assert_eq!(table.decoded_slot_count(), 68);
        assert_eq!(table.walk, "known_prefix");
        assert!(
            table.extension_impossible,
            "unmapped space refutes the wider layouts"
        );
        let classes = observation_for_table(
            table,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "full",
            false,
            false,
        );
        assert_eq!(
            classes.observation.status, "exact",
            "a structural failure proves the prefix complete: {:?}",
            classes.observation.causes
        );
        assert!(
            classes.observation.causes.is_empty(),
            "no observation gap: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn fedora_shape_with_an_unpinned_entry_stays_lossy() {
        use crate::discovery::scan::Skipped;
        // A stripped-provider shape: one entry could not be pinned (its
        // target lies in an object reconciliation could not open), so it
        // moved to `unpinned` under its ordinal label while the witness
        // lacks that name. Every pinned entry agrees; only the unpinned
        // record refuses the proof.
        let mut table = decode_fedora_table(&fedora_shaped_snapshot());
        let moved = table.entries.pop().expect("68 decoded entries");
        table.unpinned.push(Skipped {
            subject: moved.name.to_string(),
            reason: "/lib/dep.so could not be reconciled to a comparable pinned object; \
                     entry was not attached"
                .into(),
        });
        assert_eq!(table.decoded_slot_count(), 68);
        let mut names: Vec<(String, u64)> = fedora_exports_without_interface_getters().to_vec();
        names.retain(|(name, _)| *name != moved.name);
        assert_eq!(names.len(), 67);
        let classes = observation_for_table(
            table,
            names.into(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
            false,
            false,
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "an unpinned entry keeps the surface unproven: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn fedora_shape_with_a_fileless_table_stays_lossy() {
        // An anonymous/heap table has no file owner, so export agreement
        // cannot authorize it: a missing file offset refuses the proof.
        let mut table = decode_fedora_table(&fedora_shaped_snapshot());
        table.file_offset = None;
        let classes = observation_for_table(
            table,
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
            false,
            false,
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "a fileless table keeps the surface unproven: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn fedora_shape_with_an_ifunc_interface_getter_stays_lossy() {
        // The witness lists definitions only, so an IFUNC (or absolute)
        // getter is absent from `symbols`; the presence bit records it
        // anyway and refuses the proof: a 3.x route may exist.
        let exports = fedora_exports_without_interface_getters();
        assert!(
            !exports
                .iter()
                .any(|(name, _)| name == "C_GetInterface" || name == "C_GetInterfaceList"),
            "an IFUNC getter leaves no definition in the witness"
        );
        let classes = observation_for_table(
            decode_fedora_table(&fedora_shaped_snapshot()),
            exports,
            vec!["C_GetFunctionList".into()],
            "known_prefix",
            true,
            false,
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "a getter in any symbol type keeps a 3.x route reachable: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn fedora_shape_with_a_faulted_exports_walk_stays_lossy() {
        // The exports walk skipped a symbol it could not read or
        // translate, so the witness may be incomplete: the sticky fault
        // refuses the proof.
        let classes = observation_for_table(
            decode_fedora_table(&fedora_shaped_snapshot()),
            fedora_exports_without_interface_getters(),
            vec!["C_GetFunctionList".into()],
            "known_prefix",
            false,
            true,
        );
        assert_eq!(classes.observation.status, "lossy");
        assert!(
            classes.observation.causes.contains(&"surfaces"),
            "a faulted walk cannot prove getter absence: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn genuine_104_slot_32_table_stays_full() {
        use crate::discovery::identity::{PinnedObjectId, ReconciledModule};
        use crate::discovery::scan::{CaptureWorkBudget, ScannedModule, decode_exact_table};
        use crate::plan::build_from_reconciled_modules;
        use crate::process::{MountNamespaceId, ProcessViewId};
        use p11scope_manifest::elf::ElfAbi;
        use p11scope_manifest::maps::MapIndex;
        let maps = fedora_fixture_maps();
        let map_index = MapIndex::new(&maps).unwrap();
        let mut snapshot = vec![0u8; 8 + 104 * 8];
        snapshot[..8].copy_from_slice(&0x0203u64.to_le_bytes());
        for slot in 0..104 {
            let at = 8 + slot * 8;
            snapshot[at..at + 8].copy_from_slice(&0x1500u64.to_le_bytes());
        }
        let table = decode_exact_table(
            &snapshot,
            0x7000,
            pkcs11_module::LinuxLayout::Lp64,
            &map_index,
            &mut CaptureWorkBudget::default(),
            None,
        )
        .expect("budget")
        .expect("a genuine 104-slot table must decode");
        assert_eq!(table.version, (3, 2));
        assert_eq!(table.walk, "full");
        assert_eq!(table.decoded_slot_count(), 104);
        let key = table.entries[0].object;
        let object = PinnedObjectId(0);
        let exports: std::sync::Arc<[(String, u64)]> = (0..104)
            .map(|ordinal| {
                (
                    pkcs11_module::function_name(ordinal).unwrap().to_string(),
                    0x500,
                )
            })
            .collect();
        let scanned = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            view: ProcessViewId(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            path: "/lib/provider.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![table],
            interfaces: vec![],
        };
        let reconciled = ReconciledModule {
            scanned,
            object,
            entry_objects: vec![vec![object; 104]],
            forward_verified: vec![vec![false; 104]],
            exports,
            getter_present: false,
            witness_fault: false,
        };
        let plan = build_from_reconciled_modules(std::slice::from_ref(&reconciled));
        assert_eq!(plan.surfaces.len(), 1);
        assert_eq!(plan.surfaces[0].walk, "full");
        let mut ev = evidence();
        ev.surfaces = plan.surfaces.clone();
        let classes = ev.gap_classes(true);
        assert_eq!(classes.observation.status, "exact");
        assert!(
            !classes.observation.causes.contains(&"surfaces"),
            "a full walk is unchanged: {:?}",
            classes.observation.causes
        );
    }

    #[test]
    fn json_marks_latency_approximate_and_hex_rvs() {
        let mut ev = evidence();
        ev.verdict();
        let mut r = report("C_Sign", 1, 0, false);
        r.rv_counts.insert(0, 1);
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: crate::attach::CapturePolicy::AggregateOnly,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = json(&[r], &ev, &capture);
        assert_eq!(v["schema"], "p11scope/observed-profile/v3-metrics");
        assert_eq!(v["capture"]["privacy_mode"], "aggregate-only");
        assert_eq!(v["functions"][0]["latency_ns"]["approximate"], true);
        assert_eq!(v["functions"][0]["rv_counts"]["0x0000000000000000"], 1);
        assert_eq!(v["evidence"]["completeness"], "COMPLETE");
    }

    #[test]
    fn policy_output_unregistered_mechanisms_force_partial_and_render_live() {
        let mut ev = evidence();
        ev.unregistered_mechanisms = 2;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            crate::attach::CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("privacy=allowlisted"), "{out}");
        assert!(out.contains("2 unregistered mechanisms"), "{out}");
    }

    #[test]
    fn policy_output_mechanism_id_overflow_forces_partial_and_renders_live() {
        let mut ev = evidence();
        ev.mechanism_id_overflow = 2;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            crate::attach::CapturePolicy::Allowlisted,
            "selected",
            &BTreeMap::new(),
            crate::cli::TextVerbosity::Verbose,
        );
        assert!(out.contains("privacy=allowlisted"), "{out}");
        assert!(
            out.contains("2 mechanism observations beyond the 256-id table"),
            "{out}"
        );
    }

    #[test]
    fn live_view_standard_layout_mechanisms_carry_the_ruling_notes() {
        // Ruling 2026-11-11 clauses 2-3: the MECHANISM table shows by
        // default for standard-layout slots, gated values count
        // without their number, and one plain note names the layout
        // evidence instead of suggesting --manifest.
        let mut ev = evidence();
        ev.standard_layout_slots = 68;
        ev.standard_layout_evidence = vec!["sole complete table".to_string()];
        ev.unregistered_standard_layout_mechanisms = 3;
        ev.verdict();
        let mechanisms: BTreeMap<u64, crate::semantics::MechStat> =
            [(0x40, mech_stat(2, 0))].into_iter().collect();
        let out = live_scoped_with_verbosity(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            crate::attach::CapturePolicy::Allowlisted,
            "selected",
            &mechanisms,
            crate::cli::TextVerbosity::Concise,
        );
        assert!(out.contains("CKM_SHA256_RSA_PKCS"), "{out}");
        assert!(
            out.contains("mechanism value not in the registry (names unconfirmed): 3"),
            "{out}"
        );
        assert!(
            out.contains(
                "mechanism names from the standard table (layout evidence: sole complete table)"
            ),
            "{out}"
        );
        assert!(!out.contains("none attributed"), "{out}");
    }

    #[test]
    fn policy_output_live_headers_use_every_selected_policy_label() {
        for (policy, label) in [
            (CapturePolicy::Allowlisted, "allowlisted"),
            (
                CapturePolicy::UnsafeUnvalidatedMetadata,
                "unsafe-unvalidated-metadata",
            ),
            (CapturePolicy::AggregateOnly, "aggregate-only"),
        ] {
            let out = live_scoped_with_verbosity(
                &[],
                &evidence(),
                Duration::ZERO,
                "/opt/p11.so",
                "test",
                policy,
                "selected",
                &BTreeMap::new(),
                crate::cli::TextVerbosity::Verbose,
            );
            assert!(out.contains(&format!("privacy={label}")), "{out}");
        }
    }
    fn empty_plan() -> crate::plan::AttachPlan {
        crate::plan::AttachPlan::from_slots(vec![])
    }

    #[test]
    fn profile_json_has_every_required_top_level_section() {
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(v["schema"], "p11scope/observed-profile/v3");
        assert_eq!(v["capture"]["privacy_mode"], "allowlisted");
        for section in [
            "capture",
            "evidence",
            "functions",
            "mechanisms",
            "sessions",
            "logins",
            "templates",
            "cgroups",
        ] {
            assert!(
                v.get(section).is_some(),
                "v2 document missing required section {section}"
            );
        }
        assert_eq!(v["templates"]["operations"], serde_json::json!([]));
        assert!(
            v["templates"]["note"]
                .as_str()
                .unwrap()
                .contains("disabled by allowlisted")
        );
        assert_eq!(v["cgroups"], serde_json::json!([]));
        assert_eq!(v["capture"]["mode"], "profile");
        assert_eq!(v["capture"]["modules"][0]["path"], "/opt/p11.so");
        assert_eq!(v["capture"]["modules"][0]["build_id"], "aabb");
    }

    #[test]
    fn profile_json_capture_discloses_ring_bytes_and_drain_interval() {
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: crate::attach::CapturePolicy::Allowlisted,
            scope: "pid",
            caller: None,
            ring_bytes: 4096,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(v["capture"]["ring_bytes"], 4096);
        assert_eq!(v["capture"]["drain_interval_ms"], 1000);
    }

    #[test]
    fn profile_and_metrics_json_disclose_the_scope_kind() {
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        for scope in ["pid", "cgroup", "system"] {
            let capture = CaptureMeta {
                started: "t0",
                ended: "t1",
                kernel: "6.8.0",
                policy: crate::attach::CapturePolicy::Allowlisted,
                scope,
                caller: None,
                ring_bytes: 4096,
                drain_interval_ms: 1000,
            };
            let profile = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
            assert_eq!(profile["capture"]["scope"], scope);
            let metrics = json(&[], &ev, &capture);
            assert_eq!(metrics["capture"]["scope"], scope);
        }
    }

    #[test]
    fn profile_and_metrics_pid_capture_name_the_caller() {
        // A pid-scope capture names its caller — the target exe — or a
        // named unknown reason. Scope-kind alone leaves the caller
        // missing: the target pid and exe appear nowhere.
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let capture = capture_fixture();
        assert_eq!(capture.scope, "pid");
        for document in [
            profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture),
            json(&[], &ev, &capture),
        ] {
            let caller = &document["capture"]["caller"];
            let named = caller
                .get("exe")
                .and_then(|exe| exe.as_str())
                .is_some_and(|exe| !exe.is_empty());
            let unknown = caller
                .get("exe_unknown_reason")
                .and_then(|reason| reason.as_str())
                .is_some_and(|reason| !reason.is_empty());
            assert!(
                named || unknown,
                "pid-scope capture names no caller: {}",
                document["capture"]
            );
        }
    }

    /// Pid-scope profile text names the caller program like JSON
    /// `capture.caller` and the stderr target line do, so the demo
    /// question answers on stdout. Aggregate scopes name none.
    #[test]
    fn pid_profile_text_names_the_caller_program() {
        let mut ev = evidence();
        ev.verdict();
        let caller = CaptureCaller {
            exe: Some("/usr/bin/python3.14".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        };
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            let out = live_scoped_with_caller(
                &[],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "pid",
                &BTreeMap::new(),
                Some(&caller),
                verbosity,
                &crate::semantics::SessionStats::default(),
                &BTreeMap::new(),
            );
            assert!(
                out.contains("caller: /usr/bin/python3.14"),
                "{verbosity:?} names the caller program: {out}"
            );
            assert!(
                !out.contains("pid 4242"),
                "{verbosity:?} carries no PID number: {out}"
            );
        }
        // Unknown exe names its reason, never a PID.
        let unknown = CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("exe_unreadable"),
            exe_id: None,
            exec_to_exe: None,
        };
        let out = live_scoped_with_caller(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            Some(&unknown),
            crate::cli::TextVerbosity::Concise,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
        );
        assert!(
            out.contains("caller unknown: exe_unreadable"),
            "unknown caller names its reason: {out}"
        );
        // No caller (aggregate scopes) renders no caller line.
        let out = live_scoped_with_caller(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "system",
            &BTreeMap::new(),
            None,
            crate::cli::TextVerbosity::Concise,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
        );
        assert!(
            !out.contains("caller:"),
            "aggregate scopes name no caller: {out}"
        );
        assert!(
            !out.contains("caller unknown:"),
            "aggregate scopes name no caller: {out}"
        );
    }

    #[test]
    fn profile_and_metrics_non_pid_capture_name_no_single_caller() {
        // Aggregate scopes name no single caller by design: counts are
        // not per-application there, so no caller key is emitted even
        // when the fixture carries pid-scope caller identity.
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        for scope in ["cgroup", "system"] {
            let capture = CaptureMeta {
                scope,
                ..capture_fixture()
            };
            for document in [
                profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture),
                json(&[], &ev, &capture),
            ] {
                assert!(
                    document["capture"].get("caller").is_none(),
                    "{scope} capture names a single caller: {}",
                    document["capture"]
                );
            }
        }
    }

    #[test]
    fn profile_and_metrics_pid_capture_name_unknown_caller_with_reason() {
        // An unreadable exe is a named unknown, never a silent null or
        // a missing key: exactly one of exe/exe_unknown_reason is set.
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let capture = CaptureMeta {
            caller: Some(CaptureCaller {
                exe: None,
                exe_unknown_reason: Some("target exe link unreadable"),
                exe_id: None,
                exec_to_exe: None,
            }),
            ..capture_fixture()
        };
        for document in [
            profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture),
            json(&[], &ev, &capture),
        ] {
            let caller = &document["capture"]["caller"];
            assert!(caller["exe"].is_null(), "{caller}");
            assert_eq!(caller["exe_unknown_reason"], "target exe link unreadable");
        }
    }

    #[test]
    fn reconcile_caller_exec_keeps_the_unchanged_exe() {
        // No exec: the end-of-capture re-read names the same program, so
        // the caller is unchanged and carries no transition.
        let attach = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, attach.clone());
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn reconcile_caller_exec_keeps_the_attach_exe_and_discloses_the_end_exe() {
        // The target exec'd mid-capture — the file identity changed
        // between the reads — so nothing says which program made which
        // calls: the attach-time exe stays `exe` (calls the first
        // program made are never relabeled) and the end-of-capture exe
        // rides `exec_to_exe` for the transition.
        let attach = CaptureCaller {
            exe: Some("/usr/bin/bash".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 12)),
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/bash"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(
            reconciled.exec_to_exe.as_deref(),
            Some("/usr/bin/pkcs11-tool")
        );
    }

    #[test]
    fn reconcile_caller_exec_keeps_attach_exe_when_the_end_read_is_unknown() {
        // The target exited (or hid its link) before the end-of-capture
        // re-read: the attach-time exe stays — it names the program that
        // made the calls — and no exec is claimed.
        let attach = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("target exited before its exe link was read"),
            exe_id: None,
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn reconcile_caller_exec_upgrades_an_unknown_attach_to_the_end_exe() {
        // The attach-time read failed but the end read names a program: the
        // known exe wins, with no exec claimed (nothing proves one).
        let attach = CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("target exe link unreadable"),
            exe_id: None,
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn reconcile_caller_exec_drops_a_stale_transition_without_a_new_exec() {
        // Defense in depth: a transition rides only the reconcile that
        // proved it from its own two reads. A caller that somehow arrives
        // with a stale `exec_to_exe` and no new exec loses it, while the
        // known exe still wins over the unknown end read.
        let attach = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: Some("/usr/bin/stale".into()),
        };
        let end = CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("target exited before its exe link was read"),
            exe_id: None,
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn reconcile_caller_exec_keeps_the_attach_reason_when_both_reads_are_unknown() {
        let attach = CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("target exe link unreadable"),
            exe_id: None,
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("target exited before its exe link was read"),
            exe_id: None,
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe, None);
        assert_eq!(
            reconciled.exe_unknown_reason,
            Some("target exe link unreadable")
        );
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn pid_profile_text_names_both_programs_after_an_exec() {
        // After a mid-capture exec the stdout caller line names the
        // attach-time program with the end-of-capture one beside it, at
        // every verbosity, without the PID number — matching the JSON
        // caller, which keeps the attach-time exe. The per-verbosity
        // check runs through the real frame builder, not the pure
        // line function, so the loop proves the insertion path.
        let caller = CaptureCaller {
            exe: Some("/usr/bin/bash".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: Some("/usr/bin/pkcs11-tool".into()),
        };
        assert_eq!(
            caller_text_line(Some(&caller)).as_deref(),
            Some("caller: /usr/bin/bash (exec'd to /usr/bin/pkcs11-tool during the capture)")
        );
        let mut ev = evidence();
        ev.verdict();
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
            crate::cli::TextVerbosity::Quiet,
        ] {
            let out = live_scoped_with_caller(
                &[],
                &ev,
                Duration::ZERO,
                "/opt/p11.so",
                "profile",
                CapturePolicy::Allowlisted,
                "pid",
                &BTreeMap::new(),
                Some(&caller),
                verbosity,
                &crate::semantics::SessionStats::default(),
                &BTreeMap::new(),
            );
            assert!(
                out.contains(
                    "caller: /usr/bin/bash (exec'd to /usr/bin/pkcs11-tool during the capture)"
                ),
                "{verbosity:?} names both programs: {out}"
            );
            assert!(
                !out.contains("pid 4242"),
                "{verbosity:?} carries no PID number: {out}"
            );
        }
    }

    #[test]
    fn pid_profile_exec_line_escapes_both_exes_controls() {
        // Both exes are target-controlled: control bytes are rewritten at
        // this terminal boundary, never printed raw.
        let caller = CaptureCaller {
            exe: Some("/tmp/old\x07".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: Some("/tmp/new\x1b[1m".into()),
        };
        let line = caller_text_line(Some(&caller)).expect("a known caller renders a line");
        assert!(!line.contains('\x1b'), "{line}");
        assert!(!line.contains('\x07'), "{line}");
        assert!(line.contains("/tmp/new"), "{line}");
        assert!(line.contains("/tmp/old"), "{line}");
    }

    #[test]
    fn pid_capture_json_keeps_the_attach_time_exe_after_an_exec() {
        // B6: a wrapper (A) that makes calls and then execs another
        // tool (B), which makes calls too. JSON must not relabel A's
        // calls as B's: `exe` keeps the attach-time program and the
        // post-exec program rides a separate field, in both lanes.
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let attach = CaptureCaller {
            exe: Some("/usr/bin/wrapper".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 12)),
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(
            reconciled.exe.as_deref(),
            Some("/usr/bin/wrapper"),
            "the reconciled caller keeps the attach-time program"
        );
        let capture = CaptureMeta {
            caller: Some(reconciled),
            ..capture_fixture()
        };
        assert_eq!(capture.scope, "pid");
        for document in [
            profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture),
            json(&[], &ev, &capture),
        ] {
            let caller = &document["capture"]["caller"];
            assert_eq!(
                caller,
                &serde_json::json!({
                    "exe": "/usr/bin/wrapper",
                    "exe_unknown_reason": null,
                    "exec_to_exe": "/usr/bin/pkcs11-tool",
                }),
                "the caller keeps the attach-time exe and discloses the post-exec one: {caller}"
            );
        }
    }

    #[test]
    fn pid_capture_json_without_exec_keeps_exactly_its_two_keys() {
        // Healthy twin: no exec, so the JSON caller is identical to
        // today — exactly `{exe, exe_unknown_reason}`, no new key.
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let attach = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        };
        let capture = CaptureMeta {
            caller: Some(reconcile_caller_exec(&attach, attach.clone())),
            ..capture_fixture()
        };
        assert_eq!(capture.scope, "pid");
        for document in [
            profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture),
            json(&[], &ev, &capture),
        ] {
            let caller = &document["capture"]["caller"];
            assert_eq!(
                caller,
                &serde_json::json!({
                    "exe": "/usr/bin/pkcs11-tool",
                    "exe_unknown_reason": null,
                }),
                "no exec means the caller shape is unchanged: {caller}"
            );
        }
    }

    #[test]
    fn reconcile_caller_exec_ignores_a_rename_without_an_exec() {
        // F1: renaming the running executable changes the exe link text
        // but keeps the executable file identity — the same program keeps
        // running, so no transition is claimed and the attach-time name
        // stays.
        let attach = CaptureCaller {
            exe: Some("/tmp/rename-A".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/tmp/rename-B".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/tmp/rename-A"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn reconcile_caller_exec_ignores_an_unlink_without_an_exec() {
        // F1: unlinking the running executable appends " (deleted)" to the
        // exe link text, but the file identity is unchanged — no exec
        // happened, so no transition is claimed.
        let attach = CaptureCaller {
            exe: Some("/tmp/rename-A".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/tmp/rename-B (deleted)".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/tmp/rename-A"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn reconcile_caller_exec_claims_no_exec_without_exe_identity() {
        // A pathname change alone is not exec evidence: when either
        // identity read failed, nothing proves a second program ran, so
        // the attach-time name stays and no transition is claimed.
        let attach = CaptureCaller {
            exe: Some("/usr/bin/bash".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/usr/bin/pkcs11-tool".into()),
            exe_unknown_reason: None,
            exe_id: None,
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/bash"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn reconcile_caller_exec_claims_an_exec_when_the_exe_identity_changed() {
        // Healthy twin: two different known programs for one pinned
        // process, with the executable file identity changed between the
        // reads — a proven exec keeps the attach-time exe and discloses
        // the end-of-capture one.
        let attach = CaptureCaller {
            exe: Some("/usr/bin/wrapper".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/usr/bin/gated".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 12)),
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/wrapper"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe.as_deref(), Some("/usr/bin/gated"));
    }

    #[test]
    fn reconcile_caller_exec_keeps_a_same_path_re_exec_invisible() {
        // A re-exec of the same path stays invisible: the name is
        // unchanged, so no transition is claimed even though the file
        // identity changed underneath.
        let attach = CaptureCaller {
            exe: Some("/usr/bin/tool".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/usr/bin/tool".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 12)),
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/tool"));
        assert_eq!(reconciled.exe_unknown_reason, None);
        assert_eq!(reconciled.exec_to_exe, None);
    }

    #[test]
    fn pid_capture_json_rename_without_exec_keeps_exactly_its_two_keys() {
        // F1 in both JSON lanes: a mid-capture rename is not an exec, so
        // the caller keeps exactly `{exe, exe_unknown_reason}` — no
        // `exec_to_exe` key — in profile and metrics alike.
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let attach = CaptureCaller {
            exe: Some("/tmp/rename-A".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/tmp/rename-B".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let capture = CaptureMeta {
            caller: Some(reconcile_caller_exec(&attach, end)),
            ..capture_fixture()
        };
        assert_eq!(capture.scope, "pid");
        for document in [
            profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture),
            json(&[], &ev, &capture),
        ] {
            let caller = &document["capture"]["caller"];
            assert_eq!(
                caller,
                &serde_json::json!({
                    "exe": "/tmp/rename-A",
                    "exe_unknown_reason": null,
                }),
                "a rename is not an exec, so the caller shape is unchanged: {caller}"
            );
        }
    }

    #[test]
    fn pid_profile_text_ignores_a_rename_without_an_exec() {
        // F1 on stdout: after a mid-capture rename the caller line names
        // the attach-time program plainly, with no exec transition — both
        // from the line function and through the frame builder.
        let attach = CaptureCaller {
            exe: Some("/tmp/rename-A".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let end = CaptureCaller {
            exe: Some("/tmp/rename-B".into()),
            exe_unknown_reason: None,
            exe_id: Some((7, 11)),
            exec_to_exe: None,
        };
        let reconciled = reconcile_caller_exec(&attach, end);
        assert_eq!(
            caller_text_line(Some(&reconciled)).as_deref(),
            Some("caller: /tmp/rename-A")
        );
        let mut ev = evidence();
        ev.verdict();
        let out = live_scoped_with_caller(
            &[],
            &ev,
            Duration::ZERO,
            "/opt/p11.so",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            Some(&reconciled),
            crate::cli::TextVerbosity::Concise,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
        );
        assert!(
            out.contains("caller: /tmp/rename-A"),
            "the frame names the attach-time program: {out}"
        );
        assert!(
            !out.contains("exec'd to"),
            "a rename claims no exec transition: {out}"
        );
    }

    #[test]
    fn profile_and_metrics_pid_capture_without_caller_omit_the_key() {
        // A pid scope that resolved nothing emits no caller key —
        // absent, never null — in both lanes.
        let mut ev = evidence();
        ev.verdict();
        let state = crate::semantics::State::with_policy(
            &empty_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let capture = CaptureMeta {
            caller: None,
            ..capture_fixture()
        };
        assert_eq!(capture.scope, "pid");
        for document in [
            profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture),
            json(&[], &ev, &capture),
        ] {
            assert!(
                document["capture"].get("caller").is_none(),
                "{}",
                document["capture"]
            );
        }
    }

    #[test]
    fn cap_skip_forces_partial_in_profile_and_metrics() {
        // A scan-cap skip alone flips a clean evidence to PARTIAL. The
        // public reason names the limit but stays count-free: no pid,
        // path, or digits; the counts ride in
        // `evidence.deep_scan_selection`, never in the reason.
        let mut ev = evidence();
        ev.skipped = vec![capture_skipped_out(&Skipped {
            subject: "system".into(),
            reason: "3 processes in scope; discovery selected 1 for deep scanning by provider rarity (limit 1); unselected processes may contain undiscovered providers".into(),
        })];
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let expected = serde_json::json!({
            "name": "discovery subject",
            "reason": "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers",
        });
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(profile["evidence"]["completeness"], "PARTIAL");
        assert_eq!(profile["evidence"]["skipped"][0], expected);
        assert!(
            !profile["evidence"]["skipped"][0]
                .to_string()
                .contains("processes in scope")
        );
        assert!(
            !profile["evidence"]["skipped"][0]["reason"]
                .as_str()
                .unwrap()
                .bytes()
                .any(|byte| byte.is_ascii_digit()),
            "counts ride separately, never in the reason"
        );
        let metrics = json(&[], &ev, &capture_fixture());
        assert_eq!(metrics["evidence"]["completeness"], "PARTIAL");
        assert_eq!(metrics["evidence"]["skipped"][0], expected);
    }

    #[test]
    fn metrics_json_capture_discloses_ring_bytes_and_drain_interval() {
        let mut ev = evidence();
        ev.verdict();
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: crate::attach::CapturePolicy::AggregateOnly,
            scope: "pid",
            caller: None,
            ring_bytes: 262_144,
            drain_interval_ms: 200,
        };
        let v = json(&[], &ev, &capture);
        assert_eq!(v["capture"]["ring_bytes"], 262_144);
        assert_eq!(v["capture"]["drain_interval_ms"], 200);
    }

    #[test]
    fn policy_output_safe_params_are_disabled_and_maximum_id_renders() {
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let mut event = init_event(0, u64::MAX, shape::NONE, 0, 0, 0);
        event.capture = p11scope_ebpf_common::capture::MECHANISM_VALUE;
        state.observe(&event);
        state.set_mech_shapes(std::collections::BTreeMap::from([(
            u64::MAX,
            shape::RSA_PKCS_PSS,
        )]));
        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        let value = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(value["mechanisms"][0]["mechanism"], u64::MAX);
        assert_eq!(
            value["mechanisms"][0]["mechanism_hex"],
            "0xffffffffffffffff"
        );
        assert_eq!(value["mechanisms"][0]["params"], serde_json::Value::Null);
        // F-21: the null names its cause, so it never reads as "nothing
        // observed".
        assert_eq!(value["mechanisms"][0]["params_omitted"], "policy");
        assert!(
            value["mechanisms"][0]["note"]
                .as_str()
                .unwrap()
                .contains("disabled by allowlisted")
        );
        assert_eq!(value["evidence"]["shape_decode_total_failures"], 0);
        assert_eq!(value["evidence"]["completeness"], "COMPLETE");
    }

    /// Unassigned vendor-block gap (`0xCE53_43A9`), the codebase's
    /// unknown-vendor sentinel: exact registry membership never admits
    /// it, and the display-only vendor table lists no name for it, so
    /// it always publishes by number with a null name.
    const UNREGISTERED_SENTINEL: u64 = 0xCE53_43A9;
    fn profile_mechanisms(state: &crate::semantics::State) -> serde_json::Value {
        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        profile_json(&[], VersionedEvidence::wrap(&ev), state, &capture)["mechanisms"].clone()
    }

    #[test]
    fn profile_json_lists_unregistered_mechanism_id_with_registered_false() {
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let mut first = init_event(0, UNREGISTERED_SENTINEL, shape::NONE, 0, 0, 0);
        first.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        let mut second = first;
        second.duration_ns = 200;
        state.observe(&first);
        state.observe(&second);
        let mechanisms = profile_mechanisms(&state);
        assert_eq!(mechanisms.as_array().unwrap().len(), 1);
        let row = &mechanisms[0];
        assert_eq!(row["mechanism"], UNREGISTERED_SENTINEL);
        assert_eq!(row["mechanism_hex"], "0xce5343a9");
        assert_eq!(row["calls"], 2);
        assert_eq!(row["errors"], 0);
        assert_eq!(row["registered"], false);
    }

    #[test]
    fn profile_json_lists_registered_mechanism_id_with_registered_true() {
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        state.observe(&init_event(0, 0x0D, shape::NONE, 0, 0, 0));
        let mechanisms = profile_mechanisms(&state);
        assert_eq!(mechanisms.as_array().unwrap().len(), 1);
        let row = &mechanisms[0];
        assert_eq!(row["mechanism"], 0x0D);
        assert_eq!(row["calls"], 1);
        assert_eq!(row["registered"], true);
    }

    #[test]
    fn profile_json_carries_numeric_id_and_name_for_every_row() {
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
        let mut vendor = init_event(0, 0xCE53_4351, shape::NONE, 0, 0, 0);
        vendor.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        state.observe(&vendor);
        let mut unknown = init_event(0, 0xFFFF, shape::NONE, 0, 0, 0);
        unknown.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        state.observe(&unknown);
        let mechanisms = profile_mechanisms(&state);
        let rows = mechanisms.as_array().unwrap();
        assert_eq!(rows.len(), 3);
        let by_id = |id: u64| rows.iter().find(|row| row["mechanism"] == id).unwrap();
        assert_eq!(by_id(0x1087)["mechanism"], 0x1087);
        assert_eq!(by_id(0x1087)["name"], "CKM_AES_GCM");
        // `.get`: a missing key must fail, never read as null by indexing.
        assert_eq!(by_id(0xCE53_4351)["name"], "CKM_NSS_AES_KEY_WRAP");
        assert_eq!(by_id(0xFFFF).get("name"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn profile_json_counts_and_ids_survive_name_table_removal() {
        // The vendor table is a display-only layer: the same capture
        // rendered with and without it must carry identical counts and
        // ids, differing only in the displayed name. Counts and ids
        // come from the semantic state, which never consults the table;
        // the table-free lookup resolves no name for the listed vendor
        // ids, so without the table these rows would render `name: null`
        // with the same counts and ids.
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let flagged = |slot: u32, id: u64| {
            let mut ev = init_event(slot, id, shape::NONE, 0, 0, 0);
            ev.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
            ev
        };
        state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
        state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
        state.observe(&flagged(0, 0xCE53_4351));
        state.observe(&flagged(0, 0x8000_0001));
        state.observe(&flagged(0, UNREGISTERED_SENTINEL));
        let mechanisms = profile_mechanisms(&state);
        let rows = mechanisms.as_array().unwrap();
        assert_eq!(rows.len(), 4);
        let by_id = |id: u64| rows.iter().find(|row| row["mechanism"] == id).unwrap();
        // Every row's counts and ids equal the semantic state, with or
        // without names.
        for (id, calls) in [(0x1087u64, 2u64), (0xCE53_4351, 1), (0x8000_0001, 1)] {
            let row = by_id(id);
            let stat = &state.mechanisms()[&id];
            assert_eq!(row["mechanism"], id);
            assert_eq!(row["mechanism_hex"], format!("0x{id:x}"));
            assert_eq!(row["calls"], calls);
            assert_eq!(row["calls"], stat.calls);
            assert_eq!(row["errors"], stat.errors);
        }
        let sentinel_row = by_id(UNREGISTERED_SENTINEL);
        assert_eq!(sentinel_row["calls"], 1);
        // The table-free lookup names none of the vendor ids.
        for id in [0xCE53_4351, 0x8000_0001, UNREGISTERED_SENTINEL] {
            assert_eq!(
                crate::mechanism_names::official_mechanism_name(id),
                None,
                "id 0x{id:x}"
            );
        }
        // With the table, the listed ids carry names and the unlisted
        // gap stays null — counts and ids above are unchanged.
        assert_eq!(by_id(0x1087)["name"], "CKM_AES_GCM");
        assert_eq!(by_id(0xCE53_4351)["name"], "CKM_NSS_AES_KEY_WRAP");
        assert_eq!(
            by_id(0x8000_0001)["name"],
            "CKM_CLOUDHSM_SP800_108_COUNTER_KDF"
        );
        assert_eq!(
            by_id(UNREGISTERED_SENTINEL).get("name"),
            Some(&serde_json::Value::Null)
        );
    }

    /// Two slots on module 0: `C_SignInit` (index 0) binds a mechanism
    /// id, `C_Sign` (index 1) attributes to that binding.
    fn init_sign_plan() -> crate::plan::AttachPlan {
        crate::plan::AttachPlan::from_slots(vec![
            crate::plan::Slot {
                index: 0,
                descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
                object: crate::plan::TEST_PINNED_OBJECT,
                object_path: "/opt/p11.so".into(),
                file_offset: 0x10,
                names: vec!["C_SignInit".into()],
                aliased: false,
                semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
                semantic_authorized: true,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![crate::plan::ModuleId(0)],
            },
            crate::plan::Slot {
                index: 1,
                descriptor_index: crate::kinds::function_id("C_Sign").unwrap() + 1,
                object: crate::plan::TEST_PINNED_OBJECT,
                object_path: "/opt/p11.so".into(),
                file_offset: 0x20,
                names: vec!["C_Sign".into()],
                aliased: false,
                semantics: crate::kinds::descriptor("C_Sign").unwrap(),
                semantic_authorized: true,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![crate::plan::ModuleId(0)],
            },
        ])
    }

    /// An operational `C_Sign` call on slot 1 of [`init_sign_plan`]: no
    /// mechanism of its own, attributed through the session binding.
    fn sign_op_event() -> p11scope_ebpf_common::Event {
        let mut op = init_event(1, p11scope_ebpf_common::MECH_NONE, shape::NONE, 0, 0, 0);
        op.capture = p11scope_ebpf_common::capture::MECHANISM_NONE;
        op
    }

    /// Two providers sharing one process: slots 0/2 (`C_SignInit`/`C_Sign`)
    /// on module 0, slots 1/3 on module 1, each pair on its own pinned
    /// object — the seam per-provider mechanism attribution renders.
    fn two_module_sign_plan() -> crate::plan::AttachPlan {
        let slot = |index: u32, name: &str, module: u32, object: u32, file_offset: u64| {
            crate::plan::Slot {
                index,
                descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
                object: crate::discovery::identity::PinnedObjectId(object),
                object_path: format!("/opt/p{module}.so"),
                file_offset,
                names: vec![name.into()],
                aliased: false,
                semantics: crate::kinds::descriptor(name).unwrap(),
                semantic_authorized: true,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![crate::plan::ModuleId(module)],
            }
        };
        crate::plan::AttachPlan::from_slots(vec![
            slot(0, "C_SignInit", 0, 42, 0x10),
            slot(1, "C_SignInit", 1, 43, 0x10),
            slot(2, "C_Sign", 0, 42, 0x20),
            slot(3, "C_Sign", 1, 43, 0x20),
        ])
    }

    /// An operational `C_Sign` call on an explicit slot of
    /// [`two_module_sign_plan`] with an explicit return code.
    fn sign_op_event_at(slot: u32, rv: u64) -> p11scope_ebpf_common::Event {
        let mut op = init_event(
            slot,
            p11scope_ebpf_common::MECH_NONE,
            p11scope_ebpf_common::shape::NONE,
            0,
            0,
            0,
        );
        op.capture = p11scope_ebpf_common::capture::MECHANISM_NONE;
        op.rv = rv;
        op
    }

    /// Every mechanism row splits its calls/errors by provider module:
    /// one `by_module` entry per sole-owner module, each with the same
    /// `{dev, ino, sha256}` reference `functions[].module` uses. The
    /// entries partition the row: their sums equal the row totals.
    #[test]
    fn profile_json_mechanism_rows_split_calls_and_errors_by_module() {
        let mut state = crate::semantics::State::with_policy(
            &two_module_sign_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let shape_none = p11scope_ebpf_common::shape::NONE;
        // Same session handle on both providers: sessions are
        // module-scoped, so each Init binds its own provider. Every
        // single-part `C_Sign` consumes its binding, so each op gets a
        // fresh Init first.
        state.observe(&init_event(0, 0x1087, shape_none, 0, 0, 0));
        state.observe(&sign_op_event_at(2, 0));
        state.observe(&init_event(0, 0x1087, shape_none, 0, 0, 0));
        state.observe(&sign_op_event_at(2, 0x5));
        state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));
        state.observe(&sign_op_event_at(3, 0));
        state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));
        state.observe(&sign_op_event_at(3, 0));
        state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));
        state.observe(&sign_op_event_at(3, 0));
        let mut mod1 = discovered_fixture();
        mod1.id = crate::plan::ModuleId(1);
        mod1.dev = (8, 2);
        mod1.ino = 22;
        mod1.sha256 = Some("22".repeat(32));
        mod1.path = "/opt/p1.so".into();
        let mut ev = evidence();
        ev.discovery.modules = vec![discovered_fixture(), mod1];
        ev.verdict();
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        assert_eq!(v["mechanisms"].as_array().unwrap().len(), 1);
        let row = &v["mechanisms"][0];
        assert_eq!(row["mechanism"], 0x1087);
        assert_eq!(row["calls"], 10);
        assert_eq!(row["errors"], 1);
        assert_eq!(
            row["by_module"],
            serde_json::json!([
                {
                    "module": {"dev": [8, 1], "ino": 11, "sha256": "11".repeat(32)},
                    "calls": 4,
                    "errors": 1,
                },
                {
                    "module": {"dev": [8, 2], "ino": 22, "sha256": "22".repeat(32)},
                    "calls": 6,
                    "errors": 0,
                },
            ]),
            "per-provider partition of the row: {row}"
        );
    }

    /// A `by_module` entry whose module the document's discovery list
    /// does not name is skipped, never fabricated: the row totals stay
    /// authoritative and the breakdown degrades to the attributed subset.
    #[test]
    fn profile_json_by_module_skips_modules_missing_from_discovery() {
        let mut state = crate::semantics::State::with_policy(
            &two_module_sign_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let shape_none = p11scope_ebpf_common::shape::NONE;
        state.observe(&init_event(0, 0x1087, shape_none, 0, 0, 0));
        state.observe(&init_event(1, 0x1087, shape_none, 0, 0, 0));

        let mut ev = evidence();
        ev.discovery.modules = vec![discovered_fixture()];
        ev.verdict();
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        let row = &v["mechanisms"][0];
        assert_eq!(row["calls"], 2);
        assert_eq!(
            row["by_module"].as_array().map(|rows| rows.len()),
            Some(1),
            "only the discovered module renders: {row}"
        );
        assert_eq!(row["by_module"][0]["module"]["ino"], 11);
        assert_eq!(row["by_module"][0]["calls"], 1);
    }

    #[test]
    fn profile_json_operation_attributed_call_keeps_unregistered_flag() {
        // The Init binds the unregistered id, the operational call
        // attributes to that binding. Both land on one row that stays
        // unregistered.
        let mut state = crate::semantics::State::with_policy(
            &init_sign_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let mut init = init_event(0, UNREGISTERED_SENTINEL, shape::NONE, 0, 0, 0);
        init.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        state.observe(&init);
        state.observe(&sign_op_event());

        let mechanisms = profile_mechanisms(&state);
        assert_eq!(mechanisms.as_array().unwrap().len(), 1);
        assert_eq!(mechanisms[0]["mechanism"], UNREGISTERED_SENTINEL);
        assert_eq!(mechanisms[0]["calls"], 2);
        assert_eq!(mechanisms[0]["registered"], false);
    }

    #[test]
    fn profile_json_binding_recreated_row_stays_unregistered_after_purge() {
        // `purge_modules` clears mechanism rows capture-wide but keeps
        // another module's bindings: the next attributed call recreates
        // the row from the binding, which must carry the flag along.
        let mut state = crate::semantics::State::with_policy(
            &init_sign_plan(),
            crate::attach::CapturePolicy::Allowlisted,
        );
        let mut init = init_event(0, UNREGISTERED_SENTINEL, shape::NONE, 0, 0, 0);
        init.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        state.observe(&init);
        let mut modules = std::collections::BTreeSet::new();
        modules.insert(crate::plan::ModuleId(99));
        state.purge_modules(&modules);
        assert!(state.mechanisms().is_empty());
        state.observe(&sign_op_event());

        let mechanisms = profile_mechanisms(&state);
        assert_eq!(mechanisms.as_array().unwrap().len(), 1);
        assert_eq!(mechanisms[0]["mechanism"], UNREGISTERED_SENTINEL);
        assert_eq!(mechanisms[0]["calls"], 1);
        assert_eq!(mechanisms[0]["registered"], false);
    }

    #[test]
    fn profile_json_mechanisms_carry_verbatim_id_hex_ops_and_null_params() {
        use p11scope_ebpf_common::{Event, USER_TYPE_NONE};

        let plan = crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
            names: vec!["C_SignInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        }]);
        let mut state = crate::semantics::State::new(&plan);
        let vendor_id: u64 = 0x8000_1042;
        state.observe(&Event {
            ts_ns: 0,
            duration_ns: 1_000,
            pid_tgid: (100u64 << 32) | 1,
            cgroup_id: 0,
            session: 7,
            mechanism: vendor_id,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE,
            rv: 0,
            p0: 0,
            p1: 0,
            p2: 0,
            slot: 0,
            user_type: USER_TYPE_NONE,
            shape: 0,
            attr_types: [0; 8],
            attr_count: 0,
            attr_total: 0,
            attr_bools: 0,
            attr_bools_seen: 0,
            ..Event::default()
        });

        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        let mech = &v["mechanisms"][0];
        assert_eq!(mech["mechanism"], vendor_id);
        assert_eq!(mech["mechanism_hex"], "0x80001042");
        assert_eq!(mech["ops"], serde_json::json!(["sign"]));
        assert_eq!(mech["params"], serde_json::Value::Null);
        assert_eq!(mech["calls"], 1);
        // The identity of what was observed now lives in `capture.modules[]`,
        // one entry per discovered module.
        assert_eq!(v["capture"]["modules"][0]["build_id"], "aabb");
        assert_eq!(v["capture"]["modules"][0]["ino"], 11);
    }

    fn init_event(
        slot: u32,
        mechanism: u64,
        shape_code: u32,
        p0: u64,
        p1: u64,
        p2: u64,
    ) -> p11scope_ebpf_common::Event {
        use p11scope_ebpf_common::{Event, USER_TYPE_NONE};
        Event {
            ts_ns: 0,
            duration_ns: 100,
            pid_tgid: (100u64 << 32) | 1,
            cgroup_id: 0,
            session: 7,
            mechanism,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE,
            rv: 0,
            p0,
            p1,
            p2,
            slot,
            user_type: USER_TYPE_NONE,
            shape: shape_code,
            attr_types: [0; 8],
            attr_count: 0,
            attr_total: 0,
            attr_bools: 0,
            attr_bools_seen: 0,
            ..Event::default()
        }
    }

    fn init_plan() -> crate::plan::AttachPlan {
        crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
            names: vec!["C_SignInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        }])
    }

    #[test]
    fn profile_json_renders_pss_params_as_a_shape_tagged_object_with_count() {
        use p11scope_ebpf_common::shape;

        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        // Same mechanism, same combo, twice — must collapse into one
        // entry with count 2, not two entries.
        state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 32));
        state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 32));

        let mut ev = evidence();
        ev.verdict();
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        assert_eq!(v["capture"]["privacy_mode"], "unsafe-unvalidated-metadata");
        let params = &v["mechanisms"][0]["params"];
        assert_eq!(params.as_array().unwrap().len(), 1, "one distinct combo");
        let combo = &params[0];
        assert_eq!(combo["shape"], "rsa_pkcs_pss");
        assert_eq!(combo["hash_alg"], 0x270);
        assert_eq!(combo["hash_alg_hex"], "0x270");
        assert_eq!(combo["mgf"], 1);
        assert_eq!(combo["salt_len"], 32);
        assert_eq!(combo["count"], 2);
        assert!(
            v["mechanisms"][0].get("params_omitted").is_none(),
            "decoded params carry no omission marker: {}",
            v["mechanisms"][0]
        );
    }

    #[test]
    fn profile_json_renders_gcm_params_as_a_shape_tagged_object_with_its_layout() {
        use p11scope_ebpf_common::shape;

        // Both `CK_GCM_PARAMS` layouts can appear in the same capture (a
        // provider using the legacy v2.20 struct, another using the
        // current v2.40 one) — they must render as two distinct combos,
        // each tagged with the layout that produced it, never merged and
        // never mislabeled as the other's fields.
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        state.observe(&init_event(0, 0x1087, shape::GCM_V220, 12, 0, 128));
        state.observe(&init_event(0, 0x1087, shape::GCM_V240, 12, 16, 128));

        let mut ev = evidence();
        ev.verdict();
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        let combos = v["mechanisms"][0]["params"].as_array().unwrap();
        assert_eq!(combos.len(), 2, "two distinct layouts, not merged");

        let v220 = combos
            .iter()
            .find(|c| c["layout"] == "v2.20")
            .expect("v2.20 combo present");
        assert_eq!(v220["shape"], "gcm");
        assert_eq!(v220["iv_len"], 12);
        assert_eq!(v220["aad_len"], 0);
        assert_eq!(v220["tag_bits"], 128);
        assert_eq!(v220["count"], 1);

        let v240 = combos
            .iter()
            .find(|c| c["layout"] == "v2.40")
            .expect("v2.40 combo present");
        assert_eq!(v240["shape"], "gcm");
        assert_eq!(v240["iv_len"], 12);
        assert_eq!(v240["aad_len"], 16);
        assert_eq!(v240["tag_bits"], 128);
        assert_eq!(v240["count"], 1);
    }

    #[test]
    fn profile_json_multiple_distinct_combos_get_separate_entries() {
        use p11scope_ebpf_common::shape;

        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 32));
        state.observe(&init_event(0, 0x0D, shape::RSA_PKCS_PSS, 0x270, 1, 64));

        let mut ev = evidence();
        ev.verdict();
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        assert_eq!(
            v["mechanisms"][0]["params"].as_array().unwrap().len(),
            2,
            "distinct salt lengths must not collapse into one combo"
        );
    }

    #[test]
    fn profile_json_unknown_shape_still_yields_null_params() {
        // shape::NONE — no decode ever applied for this mechanism.
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        state.observe(&init_event(0, 0x0999, 0, 0, 0, 0));

        let mut ev = evidence();
        ev.verdict();
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        assert_eq!(v["mechanisms"][0]["params"], serde_json::Value::Null);
        assert_eq!(v["mechanisms"][0]["params_omitted"], "no_shape");
    }

    #[test]
    fn total_decode_failure_forces_partial_with_an_honest_note() {
        use p11scope_ebpf_common::shape;

        // Mechanism has a published GCM shape, but every observed *Init
        // fails to decode (shape::NONE on both calls).
        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
        state.observe(&init_event(0, 0x1087, shape::NONE, 0, 0, 0));
        state.set_mech_shapes(std::collections::BTreeMap::from([(0x1087, shape::GCM)]));

        let mut ev = evidence();
        ev.shape_decode_failures = state.shape_decode_failures();
        ev.shape_decode_total_failures = state.total_shape_decode_failures();
        ev.verdict();
        assert_eq!(ev.shape_decode_total_failures, 1);
        assert_eq!(
            ev.completeness, "PARTIAL",
            "a total decode failure must force PARTIAL"
        );

        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(v["mechanisms"][0]["params"], serde_json::Value::Null);
        assert_eq!(v["mechanisms"][0]["params_omitted"], "decode_failed");
        let note = v["mechanisms"][0]["note"].as_str().unwrap();
        assert!(
            !note.contains("not attempted here"),
            "a total decode failure must never read as decoding not having been attempted: {note}"
        );
        assert!(note.contains("every decode attempt failed"), "note: {note}");
        assert_eq!(v["evidence"]["shape_decode_total_failures"], 1);
        assert_eq!(v["evidence"]["completeness"], "PARTIAL");
    }

    #[test]
    fn mechanism_with_no_published_shape_keeps_the_not_attempted_note_and_stays_complete() {
        use p11scope_ebpf_common::shape;

        let mut state = crate::semantics::State::with_policy(
            &init_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        state.observe(&init_event(0, 0x0999, shape::NONE, 0, 0, 0));
        // A different mechanism id is published — 0x0999 itself is not.
        state.set_mech_shapes(std::collections::BTreeMap::from([(0x1087, shape::GCM)]));

        let mut ev = evidence();
        ev.shape_decode_failures = state.shape_decode_failures();
        ev.shape_decode_total_failures = state.total_shape_decode_failures();
        ev.verdict();
        assert_eq!(ev.shape_decode_failures, 0);
        assert_eq!(ev.shape_decode_total_failures, 0);
        assert_eq!(
            ev.completeness, "COMPLETE",
            "an ordinary id-only mechanism is not a gap"
        );

        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(v["mechanisms"][0]["params"], serde_json::Value::Null);
        assert_eq!(
            v["mechanisms"][0]["note"],
            "this mechanism has no published diagnostic parameter shape; unvalidated \
             pointer-derived decoding was not attempted, never a partial decode"
        );
        assert_eq!(v["evidence"]["completeness"], "COMPLETE");
    }

    fn template_plan() -> crate::plan::AttachPlan {
        crate::plan::AttachPlan::from_slots(vec![crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_FindObjectsInit").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x20,
            names: vec!["C_FindObjectsInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_FindObjectsInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        }])
    }

    fn template_event(
        attr_types: &[u64],
        attr_total: u32,
        attr_bools: u32,
        attr_bools_seen: u32,
    ) -> p11scope_ebpf_common::Event {
        use p11scope_ebpf_common::{Event, USER_TYPE_NONE};
        let mut types = [0u64; 8];
        for (i, &t) in attr_types.iter().enumerate() {
            types[i] = t;
        }
        Event {
            ts_ns: 0,
            duration_ns: 10,
            pid_tgid: (100u64 << 32) | 1,
            cgroup_id: 0,
            session: 7,
            mechanism: p11scope_ebpf_common::MECH_NONE,
            rv: 0,
            p0: 0,
            p1: 0,
            p2: 0,
            slot: 0,
            user_type: USER_TYPE_NONE,
            shape: 0,
            attr_types: types,
            attr_count: attr_types.len() as u32,
            attr_total,
            attr_bools,
            attr_bools_seen,
            ..Event::default()
        }
    }

    #[test]
    fn profile_json_templates_render_requested_types_and_tristate_booleans() {
        use p11scope_ebpf_common::attr_bool;

        let mut state = crate::semantics::State::with_policy(
            &template_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        // CKA_TOKEN (0x01) true, CKA_PRIVATE (0x02) present-but-false,
        // CKA_SIGN (0x108) never appears.
        state.observe(&template_event(
            &[0x01, 0x02],
            2,
            attr_bool::TOKEN,
            attr_bool::TOKEN | attr_bool::PRIVATE,
        ));

        let mut ev = evidence();
        ev.verdict();
        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        let op = &v["templates"]["operations"][0];
        assert_eq!(op["names"], serde_json::json!(["C_FindObjectsInit"]));
        assert_eq!(
            op["requested"], true,
            "must be an explicit, unambiguous marker"
        );
        assert_eq!(op["truncated"], false);
        let types: Vec<u64> = op["attr_types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["attr_type"].as_u64().unwrap())
            .collect();
        assert_eq!(types, vec![0x01, 0x02]);
        assert_eq!(op["attr_types"][0]["attr_type_hex"], "0x1");

        let true_names: Vec<&str> = op["policy_booleans"]["observed_true"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let false_names: Vec<&str> = op["policy_booleans"]["observed_false"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(true_names, vec!["CKA_TOKEN"]);
        assert_eq!(false_names, vec!["CKA_PRIVATE"]);
        assert!(
            !true_names.contains(&"CKA_SIGN"),
            "never present - not true"
        );
        assert!(
            !false_names.contains(&"CKA_SIGN"),
            "never present - not false either"
        );
    }

    #[test]
    fn profile_json_template_truncation_forces_partial_and_evidence_field() {
        let mut state = crate::semantics::State::with_policy(
            &template_plan(),
            CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        state.observe(&template_event(&[0x01; 8], 10, 0, 0)); // attr_total(10) > attr_count(8)

        let mut ev = evidence();
        ev.templates_truncated = state.templates_truncated();
        ev.verdict();
        assert!(
            ev.templates_truncated,
            "the aggregate accessor must see the truncation"
        );
        assert_eq!(ev.completeness, "PARTIAL");

        let capture = CaptureMeta {
            started: "t0",
            ended: "t1",
            kernel: "6.8.0",
            policy: CapturePolicy::UnsafeUnvalidatedMetadata,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        };
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(v["templates"]["operations"][0]["truncated"], true);
        assert_eq!(v["evidence"]["templates_truncated"], true);
        assert_eq!(v["evidence"]["completeness"], "PARTIAL");
    }

    #[test]
    fn profile_json_cgroups_split_one_attach_into_two_container_entries() {
        // Two containers/pods sharing one node-wide attach (Phase 4's
        // Knative row: one overlay2 inode observed by a single attach) —
        // the whole point of the breakdown is that this splits back out.
        let mut state = crate::semantics::State::new(&init_plan());
        let mut ev_a = init_event(0, 0x0D, 0, 0, 0, 0);
        ev_a.cgroup_id = 111;
        state.observe(&ev_a);
        let mut ev_b = init_event(0, 0x0D, 0, 0, 0, 0);
        ev_b.cgroup_id = 222;
        ev_b.rv = 7;
        state.observe(&ev_b);

        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        let cgroups = v["cgroups"].as_array().unwrap();
        assert_eq!(cgroups.len(), 2, "two distinct cgroup ids, two entries");
        let cg111 = cgroups
            .iter()
            .find(|c| c["cgroup_id"] == 111)
            .expect("cgroup 111 present");
        assert_eq!(cg111["calls"], 1);
        assert_eq!(cg111["errors"], 0);
        assert_eq!(cg111["mechanisms"][0]["mechanism"], 0x0D);
        assert_eq!(cg111["mechanisms"][0]["mechanism_hex"], "0xd");
        assert_eq!(cg111["mechanisms"][0]["calls"], 1);
        assert_eq!(cg111["mechanisms"][0]["errors"], 0);
        // No real /sys/fs/cgroup directory has this synthetic inode —
        // label resolution must degrade to null, never a guess.
        assert_eq!(cg111["label"], serde_json::Value::Null);

        let cg222 = cgroups
            .iter()
            .find(|c| c["cgroup_id"] == 222)
            .expect("cgroup 222 present");
        assert_eq!(cg222["calls"], 1);
        assert_eq!(
            cg222["errors"], 1,
            "the failed call counts as an error at the cgroup level too"
        );
        assert_eq!(
            cg222["mechanisms"],
            serde_json::json!([]),
            "allowlisted capture must not attribute a rejected init as a mechanism request"
        );
    }

    #[test]
    fn profile_json_cgroup_mechanism_rows_carry_name() {
        let mut state = crate::semantics::State::new(&init_plan());
        let mut known = init_event(0, 0x0D, 0, 0, 0, 0);
        known.cgroup_id = 111;
        state.observe(&known);
        let mut vendor = init_event(0, 0xCE53_4351, 0, 0, 0, 0);
        vendor.cgroup_id = 111;
        vendor.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        state.observe(&vendor);

        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        let cg111 = v["cgroups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["cgroup_id"] == 111)
            .expect("cgroup 111 present");
        let rows = cg111["mechanisms"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let by_id = |id: u64| rows.iter().find(|row| row["mechanism"] == id).unwrap();
        assert_eq!(by_id(0x0D)["name"], "CKM_RSA_PKCS_PSS");
        assert_eq!(by_id(0xCE53_4351)["name"], "CKM_NSS_AES_KEY_WRAP");
    }

    #[test]
    fn profile_json_cgroup_mechanism_rows_carry_registered_flag() {
        // The cgroup breakdown names the same registry membership as
        // the top-level rows: system scope is the main surface, and an
        // unregistered id there used to render with no flag at all. A
        // later observation without the bit must not clear it —
        // membership is fixed per capture, so the flag is sticky.
        let mut state = crate::semantics::State::new(&init_plan());
        let mut flagged = init_event(0, UNREGISTERED_SENTINEL, 0, 0, 0, 0);
        flagged.cgroup_id = 111;
        flagged.capture |= p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED;
        state.observe(&flagged);
        let mut plain = init_event(0, UNREGISTERED_SENTINEL, 0, 0, 0, 0);
        plain.cgroup_id = 111;
        state.observe(&plain);
        let mut registered = init_event(0, 0x0D, 0, 0, 0, 0);
        registered.cgroup_id = 111;
        state.observe(&registered);

        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);

        let cgroups = v["cgroups"].as_array().unwrap();
        assert_eq!(cgroups.len(), 1);
        let rows = cgroups[0]["mechanisms"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let unreg = rows
            .iter()
            .find(|row| row["mechanism"] == UNREGISTERED_SENTINEL)
            .expect("unregistered cgroup row present");
        assert_eq!(unreg["mechanism_hex"], "0xce5343a9");
        assert_eq!(unreg["calls"], 2);
        assert_eq!(unreg["registered"], false);
        let reg = rows
            .iter()
            .find(|row| row["mechanism"] == 0x0D)
            .expect("registered cgroup row present");
        assert_eq!(reg["calls"], 1);
        assert_eq!(reg["registered"], true);
    }

    #[test]
    fn profile_json_cgroup_mechanism_rows_carry_attribution_basis() {
        // Per-cgroup rows disclose the same attribution basis as the
        // root rows, from that cgroup's own observations: a consumer
        // splitting by cgroup must not have to borrow the merged
        // root authority. This plan's slot is confirmed, so both
        // levels read "manifest".
        let mut state = crate::semantics::State::new(&init_plan());
        let mut event = init_event(0, 0x0D, 0, 0, 0, 0);
        event.cgroup_id = 111;
        state.observe(&event);

        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        let v = profile_json(&[], VersionedEvidence::wrap(&ev), &state, &capture);
        assert_eq!(v["mechanisms"][0]["attribution_basis"], "manifest");
        let rows = v["cgroups"][0]["mechanisms"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["attribution_basis"], "manifest");
    }

    #[test]
    fn profile_json_cgroup_rows_carry_workload_labels() {
        use std::os::unix::fs::MetadataExt as _;
        // Churn twin at the JSON seam: the pod's cgroup existed at
        // first sighting and was removed before the report; the row
        // still names the pod UID and container ID.
        let uid = "12345678-1234-abcd-9876-1234567890ab";
        let systemd_uid = uid.replace('-', "_");
        let id = "c".repeat(64);
        let root = tempfile::tempdir().unwrap();
        let dir = root
            .path()
            .join("kubepods.slice")
            .join("kubepods-burstable.slice")
            .join(format!("kubepods-burstable-pod{systemd_uid}.slice"))
            .join(format!("cri-containerd-{id}.scope"));
        std::fs::create_dir_all(&dir).unwrap();
        let cgroup = std::fs::metadata(&dir).unwrap().ino();
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        state.set_cgroup_label_root(root.path().to_path_buf());
        let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
        ev.cgroup_id = cgroup;
        state.observe(&ev);
        std::fs::remove_dir_all(root.path().join("kubepods.slice")).unwrap();
        let rows = cgroups_out_with_live_root(&state, root.path());
        assert_eq!(rows.len(), 1);
        let row = serde_json::to_value(&rows[0]).unwrap();
        assert_eq!(row["cgroup_id"], cgroup);
        assert_eq!(row["workload"], format!("pod {uid} / container {id}"));
    }

    #[test]
    fn profile_json_cgroup_rows_carry_unadmitted_counts() {
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        let mut missed = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
        missed.event_type = p11scope_ebpf_common::event_type::CALL;
        missed.cgroup_id = 9911;
        state.reject_unadmitted(&missed);
        let mut found = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
        found.cgroup_id = 9912;
        state.observe(&found);
        let root = tempfile::tempdir().unwrap();
        let rows = cgroups_out_with_live_root(&state, root.path());
        assert_eq!(rows.len(), 2);
        let by_id = |id: u64| {
            serde_json::to_value(rows.iter().find(|row| row.cgroup_id == id).unwrap()).unwrap()
        };
        assert_eq!(by_id(9911)["calls"], 1);
        assert_eq!(by_id(9911)["unadmitted"], 1);
        assert_eq!(by_id(9912)["calls"], 1);
        assert_eq!(by_id(9912)["unadmitted"], 0);
    }

    #[test]
    fn profile_json_cgroup_live_label_wins_over_retained() {
        use std::os::unix::fs::MetadataExt as _;
        // Rename twin: same inode, new path — the live path is
        // current truth, the retained path is fallback only.
        let root = tempfile::tempdir().unwrap();
        let old = root.path().join("system.slice").join("old.service");
        std::fs::create_dir_all(&old).unwrap();
        let cgroup = std::fs::metadata(&old).unwrap().ino();
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        state.set_cgroup_label_root(root.path().to_path_buf());
        let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
        ev.cgroup_id = cgroup;
        state.observe(&ev);
        assert_eq!(
            state.retained_cgroup_path(cgroup).as_deref(),
            Some("system.slice/old.service")
        );
        std::fs::rename(&old, root.path().join("system.slice").join("new.service")).unwrap();
        let rows = cgroups_out_with_live_root(&state, root.path());
        assert_eq!(rows.len(), 1);
        let row = serde_json::to_value(&rows[0]).unwrap();
        assert_eq!(row["label"], "system.slice/new.service");
        assert_eq!(row["workload"], "new.service");
    }

    #[test]
    fn profile_json_cgroup_purge_retires_retained_paths() {
        use std::os::unix::fs::MetadataExt as _;
        // Purge twin: rows are invalidated, the same cgroup is
        // renamed and observed fresh, then removed; the fresh
        // sighting — not the purged one — must name the row.
        let root = tempfile::tempdir().unwrap();
        let slice = root.path().join("system.slice");
        let old = slice.join("old.service");
        std::fs::create_dir_all(&old).unwrap();
        let cgroup = std::fs::metadata(&old).unwrap().ino();
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        state.set_cgroup_label_root(root.path().to_path_buf());
        let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
        ev.cgroup_id = cgroup;
        state.observe(&ev);
        assert_eq!(
            state.retained_cgroup_path(cgroup).as_deref(),
            Some("system.slice/old.service")
        );
        state.purge_modules(&std::collections::BTreeSet::from([crate::plan::ModuleId(
            0,
        )]));
        assert!(state.cgroups().is_empty());
        // The retained map must not outlive the rows it names.
        assert_eq!(state.retained_cgroup_path(cgroup), None);
        // Same cgroup, new path: renamed while unobserved, then a
        // fresh call starts a new row lifetime.
        std::fs::rename(&old, slice.join("new.service")).unwrap();
        state.observe(&ev);
        // The cgroup is removed before the report; only the fresh
        // sighting may serve as fallback.
        std::fs::remove_dir_all(&slice).unwrap();
        let rows = cgroups_out_with_live_root(&state, root.path());
        assert_eq!(rows.len(), 1);
        let row = serde_json::to_value(&rows[0]).unwrap();
        assert_eq!(row["label"], "system.slice/new.service");
        assert_eq!(row["workload"], "new.service");
        assert_eq!(row["calls"], 1);
    }

    #[test]
    fn cgroup_verbose_section_lists_labeled_rows_per_pod() {
        use std::os::unix::fs::MetadataExt as _;
        // -v text names each pod with its counts.
        let uid = "12345678-1234-abcd-9876-1234567890ab";
        let systemd_uid = uid.replace('-', "_");
        let id = "d".repeat(64);
        let root = tempfile::tempdir().unwrap();
        let dir = root
            .path()
            .join("kubepods.slice")
            .join(format!("kubepods-pod{systemd_uid}.slice"))
            .join(format!("crio-{id}.scope"));
        std::fs::create_dir_all(&dir).unwrap();
        let cgroup = std::fs::metadata(&dir).unwrap().ino();
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        state.set_cgroup_label_root(root.path().to_path_buf());
        let mut ev = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
        ev.cgroup_id = cgroup;
        state.observe(&ev);
        let text = cgroup_verbose_section_with_live_root(&state, &evidence(), root.path());
        assert!(
            text.contains(&format!("pod {uid} / container {id}")),
            "{text}"
        );
        assert!(text.contains("1 calls"), "{text}");
    }

    #[test]
    fn cgroup_verbose_section_marks_unknown_paths_and_unadmitted() {
        // Unknown cgroups degrade to their numeric id, never vanish;
        // unadmitted calls show per row; kernel-dropped completions
        // are named as unattributable, never grouped. The empty
        // fixture root keeps the id unknown without touching the
        // host, where that inode might name a live cgroup.
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        let mut missed = init_event(0, 0x0D, p11scope_ebpf_common::shape::NONE, 0, 0, 0);
        missed.event_type = p11scope_ebpf_common::event_type::CALL;
        missed.cgroup_id = 555121;
        state.reject_unadmitted(&missed);
        let mut ev = evidence();
        ev.semantic_capture_failures = 862455;
        let root = tempfile::tempdir().unwrap();
        let text = cgroup_verbose_section_with_live_root(&state, &ev, root.path());
        assert!(text.contains("cgroup 555121"), "{text}");
        assert!(text.contains("unadmitted"), "{text}");
        assert!(text.contains("862455"), "{text}");
    }

    #[test]
    fn cgroup_verbose_section_empty_without_rows() {
        // Twin: no cgroup rows, no section — quiet stays quiet.
        let state = crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        assert_eq!(cgroup_verbose_section(&state, &evidence()), "");
    }

    // ---- Slice 1b-2 public evidence contract (design §5.5–§5.7, §9) -------
    //
    // These freeze the exact published vocabulary. Every key below is named by
    // the approved design; nothing here may be widened, renamed, or derived a
    // second time from another counter.

    /// The fields §9.1 adds to profile, metrics, and the final trace evidence
    /// object. `child_still_running` is deliberately not here: it is the one
    /// run-only field and must be absent from an ordinary capture.
    const LIVE_EVIDENCE_FIELDS: [&str; 11] = [
        "attach_gap_ms",
        "pause",
        "pause_attempts",
        "pause_confirmed",
        "pause_partial",
        "discovery_ring_loss",
        "discovery_state_failures",
        "discovery_read_failures",
        "discovery_truncated",
        "task_uprobe_link_losses",
        "loader_discovery",
    ];

    fn trace_evidence_object(ev: &Evidence) -> serde_json::Value {
        let line = crate::trace::evidence_line(ev, CapturePolicy::Allowlisted);
        serde_json::from_str(line.strip_prefix("EVIDENCE ").expect("EVIDENCE prefix"))
            .expect("the final trace evidence record is one JSON object")
    }

    #[test]
    fn every_capture_document_publishes_the_live_discovery_evidence_fields() {
        let mut ev = evidence();
        ev.verdict();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        for document in [
            &profile["evidence"],
            &metrics["evidence"],
            &trace_evidence_object(&ev),
        ] {
            for field in LIVE_EVIDENCE_FIELDS {
                assert!(document.get(field).is_some(), "{field} is missing");
            }
            // Nothing this observer did not start can be a running child.
            assert!(
                document.get("child_still_running").is_none(),
                "child_still_running is a run-only field"
            );
            // Nothing this observer did not start can hand back a tree.
            assert!(
                document.get("run_tree_handed_back").is_none(),
                "run_tree_handed_back is a run-only field"
            );
            // A gap that was never measured is null, never an invented zero.
            assert!(document["attach_gap_ms"].is_null());
            assert_eq!(document["pause"], "none");
            for counter in ["pause_attempts", "pause_confirmed", "pause_partial"] {
                assert_eq!(document[counter], 0, "{counter}");
            }
        }
        // The run-only fields appear exactly when the observer owned the child.
        ev.child_still_running = Some(true);
        ev.run_tree_handed_back = Some(2);
        let owned = json(&reports_fixture(), &ev, &capture_fixture());
        assert_eq!(owned["evidence"]["child_still_running"], true);
        assert_eq!(owned["evidence"]["run_tree_handed_back"], 2);
    }

    #[test]
    fn refused_pause_annotation_rides_all_three_document_lanes() {
        let mut ev = evidence();
        ev.pause = "partial";
        ev.pause_attempts = 1;
        ev.pause_partial = 1;
        ev.pause_refused = Some("interrupted");
        ev.verdict();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let metrics = json(&reports_fixture(), &ev, &capture_fixture());
        for document in [
            &profile["evidence"],
            &metrics["evidence"],
            &trace_evidence_object(&ev),
        ] {
            assert_eq!(document["pause_refused"], "interrupted");
        }
        let mut clean = evidence();
        clean.verdict();
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&clean),
            &state_fixture(),
            &capture_fixture(),
        );
        let metrics = json(&reports_fixture(), &clean, &capture_fixture());
        for document in [
            &profile["evidence"],
            &metrics["evidence"],
            &trace_evidence_object(&clean),
        ] {
            assert!(
                document.get("pause_refused").is_none(),
                "absent, never null"
            );
        }
    }

    #[test]
    fn every_loader_discovery_key_is_always_present_and_an_unsigned_count() {
        let mut ev = evidence();
        ev.verdict();
        let document = json(&reports_fixture(), &ev, &capture_fixture());
        let aggregate = &document["evidence"]["loader_discovery"];
        for (group, keys) in [
            (
                "strategies",
                vec!["debug_state_every_hit", "dlopen_return", "unavailable"],
            ),
            (
                "dlopen_timing",
                vec![
                    "qualified_pre_constructor",
                    "known_pre_relocation",
                    "unproven",
                    "none",
                    "pause_protected",
                ],
            ),
            (
                "initial_set_timing",
                vec![
                    "qualified_pre_constructor",
                    "known_pre_relocation",
                    "unproven",
                    "none",
                    "pause_protected",
                ],
            ),
            (
                "initial_set_capture",
                vec!["eligible", "none", "pause_protected"],
            ),
        ] {
            let object = aggregate[group]
                .as_object()
                .unwrap_or_else(|| panic!("{group} is missing"));
            // The plan freezes the key *set*; `serde_json` is built without
            // `preserve_order`, so its object is a `BTreeMap` and JSON key
            // order is alphabetical rather than declaration order. Compare
            // sorted: no key may go missing and no key may be added.
            let present: Vec<&str> = object.keys().map(String::as_str).collect();
            let mut wanted = keys.clone();
            wanted.sort_unstable();
            assert_eq!(present, wanted, "{group} key set drifted");
            for key in keys {
                assert!(object[key].is_u64(), "{group}.{key} is not a u64 count");
            }
        }
        for key in ["hits", "benign_hits", "state_read_failures"] {
            assert!(aggregate[key].is_u64(), "{key} is not a u64 count");
        }
        assert_eq!(
            aggregate.as_object().unwrap().len(),
            7,
            "loader_discovery grew a key: {aggregate}"
        );
        // No second public copy of an internal counter, no proof/identity, no
        // per-loader list: the aggregate is the whole public surface.
        let text = serde_json::to_string(&document).unwrap();
        for forbidden in [
            "loader_state_read_failures",
            "proof_id",
            "loader_identity",
            "r_debug",
            "hook_vaddr",
            "context_id",
            "delta",
        ] {
            assert!(
                !text.contains(forbidden),
                "{forbidden} reached public output"
            );
        }
    }

    /// `module`, `module_ambiguous`, and `module_unresolved` are exclusive:
    /// nonnull/false/false, null/true/false, or null/false/true. An unowned
    /// cell is never relabelled as two-module ambiguity.
    #[test]
    fn module_ownership_is_an_exact_exclusive_relation() {
        let owned = {
            let mut r = report("C_Sign", 1, 0, false);
            r.module = Some(crate::plan::ModuleId(0));
            r
        };
        let ambiguous = {
            let mut r = report("C_Sign", 2, 0, false);
            r.module = None;
            r.module_ambiguous = true;
            r
        };
        let unresolved = {
            let mut r = report("C_Sign", 3, 0, false);
            r.module = None;
            r.module_unresolved = true;
            r
        };
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE", "baseline must start clean");

        let out = profile_json(
            &[owned, ambiguous, unresolved],
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let rows = out["functions"].as_array().unwrap();
        assert!(!rows[0]["module"].is_null());
        assert_eq!(rows[0]["module_ambiguous"], false);
        assert_eq!(rows[0]["module_unresolved"], false);
        assert!(rows[1]["module"].is_null());
        assert_eq!(rows[1]["module_ambiguous"], true);
        assert_eq!(rows[1]["module_unresolved"], false);
        assert!(rows[2]["module"].is_null());
        assert_eq!(
            rows[2]["module_ambiguous"], false,
            "an unowned cell is not two-module ambiguity"
        );
        assert_eq!(rows[2]["module_unresolved"], true);
        // The counts are real either way; only the owner is unknown.
        assert_eq!(rows[2]["calls"], 3);
    }

    #[test]
    fn an_unresolved_owner_forces_partial() {
        let mut ev = evidence();
        ev.module_unresolved_slots = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(
            ev.discovery.module_ambiguous, 0,
            "an unresolved owner must not be counted as ambiguity"
        );
    }

    /// OD34: a spent 16,384 image budget on a Detailed capture is a named,
    /// counted gap: identity refusals plus the budget-exhausted flag force
    /// PARTIAL with the `kernel_control` cause, and the JSON keeps the
    /// exact counts. The twin pins that a clean control stays silent.
    #[test]
    fn kernel_control_identity_refusals_force_partial_with_counts() {
        let mut clean = evidence();
        clean.verdict();
        assert!(clean.gap_classes.observation.causes.is_empty());
        let mut ev = evidence();
        ev.kernel_control.identity_unavailable = 7;
        ev.kernel_control.identity_budget_exhausted = true;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.gap_classes.observation.causes, ["kernel_control"]);
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json["kernel_control"]["identity_unavailable"], 7);
        assert_eq!(json["kernel_control"]["identity_budget_exhausted"], true);
    }

    // Identity budget (RED): the concise coverage line names the
    // spent budget with the refusal count in plain words; verbose
    // pairs the machine cause name beside it.
    #[test]
    fn coverage_line_names_spent_identity_budget_with_counts() {
        let mut ev = evidence();
        ev.kernel_control.identity_unavailable = 7;
        ev.kernel_control.identity_budget_exhausted = true;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let line = coverage_line(&ev, false);
        assert!(line.contains("7 process identity refusals"), "{line}");
        assert!(line.contains("262144"), "{line}");
        assert!(!line.contains("other gap"), "{line}");
        let verbose = coverage_line(&ev, true);
        assert!(verbose.contains("kernel_control"), "{verbose}");
        assert!(verbose.contains("262144"), "{verbose}");
    }

    // Semantic key budget (RED): verbose names the spent per-capture
    // key budget beside the refusal count; concise stays quiet.
    #[test]
    fn coverage_line_verbose_names_spent_semantic_key_budget() {
        let mut ev = evidence();
        ev.semantic_state_drops = 3;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let verbose = coverage_line(&ev, true);
        assert!(verbose.contains("3 session-tracking gaps"), "{verbose}");
        assert!(verbose.contains("semantic_state_drops"), "{verbose}");
        assert!(verbose.contains("262144"), "{verbose}");
        let line = coverage_line(&ev, false);
        assert!(line.contains("3 session-tracking gaps"), "{line}");
        assert!(!line.contains("262144"), "{line}");
    }

    // Retry counts: concise names one total, verbose names every
    // nonzero class with its count, and the concise default stays one
    // line with it.
    #[test]
    fn coverage_line_names_retry_total_in_concise_breakdown_in_verbose() {
        let mut ev = evidence();
        ev.skipped = vec![
            SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            },
            SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            },
        ];
        ev.discovery_retry_classes = BTreeMap::from([
            ("process-view".to_string(), 19861),
            ("process-ended".to_string(), 341),
            ("other".to_string(), 300),
        ]);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let verbose = coverage_line(&ev, true);
        assert!(
            verbose.contains("discovery subject (discovery unavailable) x2"),
            "{verbose}"
        );
        // Tier-3 review M2: the breakdown is its own fragment, and the
        // user-facing fragment says "process view", not the internal
        // accumulator label "process-view".
        assert!(
            verbose
                .contains("discovery retries: other x300, process-ended x341, process view x19861"),
            "{verbose}"
        );
        assert!(
            !verbose.contains("process-view"),
            "the breakdown uses user words, not the accumulator label: {verbose}"
        );
        // Structural: the breakdown is its own fragment element, not
        // an item inside the "skipped: ..." list element (fragments
        // within a group join with ", ", so the joined line alone cannot
        // tell the two apart).
        let fragments = cause_fragments(&ev, &["skipped"], true);
        assert!(
            fragments
                .iter()
                .any(|fragment| fragment.starts_with("discovery retries: ")),
            "the breakdown is its own fragment: {fragments:?}"
        );
        assert!(
            fragments
                .iter()
                .filter(|fragment| fragment.starts_with("skipped: "))
                .all(|fragment| !fragment.contains("discovery retries")),
            "the skipped list carries no breakdown item: {fragments:?}"
        );
        let line = coverage_line(&ev, false);
        assert!(line.contains("discovery retries: 20502"), "{line}");
        assert!(!line.contains("other x300"), "{line}");
        assert!(!line.contains('\n'), "{line}");
    }

    // Retry breakdown: classes list alphabetically by label, zero
    // The default coverage line keeps one retry total while -v
    // keeps the per-class breakdown (owner rule: details under -v).
    // The total equals the JSON breakdown sum.
    #[test]
    fn concise_retry_total_matches_json_breakdown_sum() {
        let mut ev = evidence();
        ev.skipped = vec![SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        }];
        ev.discovery_retry_classes = BTreeMap::from([
            ("process-view".to_string(), 72),
            ("other".to_string(), 15),
            ("maps-snapshot".to_string(), 0),
        ]);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let line = coverage_line(&ev, false);
        assert!(line.contains("discovery retries: 87"), "{line}");
        assert!(!line.contains("other x15"), "{line}");
        assert!(!line.contains("process view x72"), "{line}");
        let verbose = coverage_line(&ev, true);
        assert!(
            verbose.contains("discovery retries: other x15, process view x72"),
            "{verbose}"
        );
        let json = serde_json::to_value(&ev).unwrap();
        let sum: u64 = json["discovery_retry_classes"]
            .as_object()
            .unwrap()
            .values()
            .map(|value| value.as_u64().unwrap())
            .sum();
        assert_eq!(sum, 87);
    }

    // counts never render, and an all-zero map renders no fragment
    // in either text.
    #[test]
    fn retry_breakdown_lists_classes_alphabetically_and_skips_zeros() {
        let mut ev = evidence();
        ev.skipped = vec![
            SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            },
            SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            },
        ];
        ev.discovery_retry_classes = BTreeMap::from([
            ("maps-snapshot".to_string(), 0),
            ("process-ended".to_string(), 5),
            ("other".to_string(), 5),
        ]);
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let line = coverage_line(&ev, false);
        assert!(line.contains("discovery retries: 10"), "concise: {line}");
        assert!(!line.contains("other x5"), "concise: {line}");
        assert!(!line.contains("maps-snapshot"), "concise: {line}");
        let line = coverage_line(&ev, true);
        assert!(
            line.contains("discovery retries: other x5, process-ended x5"),
            "verbose: {line}"
        );
        assert!(!line.contains("maps-snapshot"), "verbose: {line}");
        // All six labels list alphabetically with user words.
        ev.discovery_retry_classes = BTreeMap::from([
            ("maps-snapshot".to_string(), 7),
            ("object-missing".to_string(), 7),
            ("other".to_string(), 7),
            ("process-ended".to_string(), 7),
            ("process-view".to_string(), 7),
            ("stale-view".to_string(), 7),
        ]);
        let verbose = coverage_line(&ev, true);
        assert!(
            verbose.contains(
                "discovery retries: maps-snapshot x7, object-missing x7, other x7, \
                 process-ended x7, process view x7, stale-view x7"
            ),
            "{verbose}"
        );
        // An all-zero map renders no breakdown at all.
        ev.discovery_retry_classes =
            BTreeMap::from([("maps-snapshot".to_string(), 0), ("other".to_string(), 0)]);
        for verbosity in [false, true] {
            let line = coverage_line(&ev, verbosity);
            assert!(!line.contains("discovery retries"), "{verbosity}: {line}");
        }
    }

    // The JSON evidence carries the complete per-class retry breakdown,
    // and omits the key — never null — when discovery never retried.
    #[test]
    fn json_reports_the_complete_retry_breakdown_and_omits_it_when_empty() {
        let mut ev = evidence();
        ev.discovery_retry_classes = BTreeMap::from([
            ("process-view".to_string(), 19861),
            ("process-ended".to_string(), 341),
            ("other".to_string(), 300),
        ]);
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json["discovery_retry_classes"]["process-view"], 19861);
        assert_eq!(json["discovery_retry_classes"]["process-ended"], 341);
        assert_eq!(json["discovery_retry_classes"]["other"], 300);
        assert_eq!(
            json["discovery_retry_classes"].as_object().unwrap().len(),
            3
        );
        let clean = evidence();
        let json = serde_json::to_value(&clean).unwrap();
        assert!(
            json.get("discovery_retry_classes").is_none(),
            "an empty breakdown omits the key: {json}"
        );
    }

    // Semantic key budget (RED): the JSON evidence names the enforced
    // per-capture key limit, so a report states its own budget.
    #[test]
    fn versioned_evidence_names_the_semantic_key_budget() {
        let mut ev = evidence();
        ev.semantic_state_drops = 3;
        ev.verdict();
        let json = versioned_evidence(&ev);
        assert_eq!(json["semantic_key_budget"], 262144);
    }

    // Identity budget (RED): refusals without a spent budget name
    // the count and stay silent about the budget.
    #[test]
    fn coverage_line_names_identity_refusals_without_spent_budget() {
        let mut ev = evidence();
        ev.kernel_control.identity_unavailable = 3;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let line = coverage_line(&ev, false);
        assert!(line.contains("3 process identity refusals"), "{line}");
        assert!(!line.contains("262144"), "{line}");
    }

    // Identity budget (RED): a halted kernel and root-affiliation
    // failures surface by name beside the identity fragment.
    #[test]
    fn coverage_line_names_kernel_halt_and_root_failures() {
        let mut ev = evidence();
        ev.kernel_control.capture_halted = true;
        ev.kernel_control.owner_poison = vec!["bad_control"];
        ev.kernel_control.owner_admission_failures = 2;
        ev.kernel_control.root_affiliation_failures = vec!["capacity"];
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let line = coverage_line(&ev, false);
        assert!(line.contains("halted"), "{line}");
        assert!(line.contains("bad_control"), "{line}");
        assert!(line.contains("capacity"), "{line}");
        assert!(line.contains('2'), "{line}");
    }

    // Identity budget (RED twin): a complete kernel control keeps
    // the coverage line silent about identity.
    #[test]
    fn coverage_line_kernel_control_quiet_twin() {
        let mut ev = evidence();
        ev.verdict();
        assert_eq!(coverage_line(&ev, false), "coverage: complete");
        assert!(!coverage_line(&ev, false).contains("identity"));
    }

    // Identity refusals (RED): the counter counts refusal attempts —
    // including repeats for one leader — not distinct processes, so
    // the fragment says refusals in both numbers.
    #[test]
    fn coverage_line_counts_identity_refusal_attempts() {
        let mut ev = evidence();
        ev.kernel_control.identity_unavailable = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let line = coverage_line(&ev, false);
        assert!(line.contains("1 process identity refusal"), "{line}");
        assert!(!line.contains("refusals"), "{line}");
    }

    // Identity budget (RED): the missed-provider-load shortcut keeps
    // its pause remedy but still names active identity refusals at
    // default verbosity instead of hiding the spent budget.
    #[test]
    fn identity_refusals_survive_the_missed_provider_summary() {
        let subject = || SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        };
        let mut ev = evidence();
        ev.discovery.modules.clear();
        ev.slots = 0;
        ev.active_slots = 0;
        ev.child_still_running = Some(false);
        ev.unprotected_live_windows = 1;
        ev.discovery_truncated = 1;
        ev.skipped = vec![subject(), subject()];
        ev.kernel_control.identity_unavailable = 7;
        ev.kernel_control.identity_budget_exhausted = true;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        let line = coverage_line(&ev, false);
        assert!(line.contains("rerun with --pause auto"), "{line}");
        assert!(line.contains("7 process identity refusals"), "{line}");
        assert!(line.contains("262144"), "{line}");
    }

    /// OD34/E1: the 256 process-view limit is named in the user's report.
    /// The exact view-capacity skip projects to a finite named reason (not
    /// the redacted pair), forces PARTIAL with the `skipped` cause, and the
    /// text names the limit with its count. The twin pins that a clean
    /// control stays silent.
    #[test]
    fn view_capacity_skip_names_the_limit_in_text_and_json() {
        use crate::discovery::scan::Skipped;
        let mut clean = evidence();
        clean.verdict();
        assert!(clean.gap_classes.observation.causes.is_empty());
        let internal = Skipped {
            subject: "process view".into(),
            reason: "capture process-view capacity 256 was exhausted; remaining generations were not scanned".into(),
        };
        let mut ev = evidence();
        ev.skipped = vec![capture_skipped_out(&internal)];
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
        for document in [
            profile_json(
                &reports_fixture(),
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture_fixture(),
            ),
            json(&reports_fixture(), &ev, &capture_fixture()),
        ] {
            assert_eq!(document["evidence"]["completeness"], "PARTIAL");
            assert_eq!(
                document["evidence"]["skipped"],
                serde_json::json!([{
                    "name": "discovery subject",
                    "reason": "capture process-view capacity was exhausted; remaining generations were not scanned",
                }])
            );
        }
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(text.contains("1 discovery step unavailable"), "{text}");
        assert!(
            text.contains(
                "capture process-view capacity was exhausted; remaining generations were not scanned: 1"
            ),
            "{text}"
        );
        assert!(
            verdict_reasons(&ev, false).contains(
                "capture process-view capacity was exhausted; remaining generations were not scanned: 1"
            ),
            "{text}"
        );
    }

    /// An owned run's reserve refusal keeps its own finite reason in the
    /// public projection: it is not the total-exhaustion sentence, and it
    /// passes through the closed vocabulary unredacted.
    #[test]
    fn loader_child_reserve_refusal_projects_its_own_reason() {
        let reason = crate::discovery::loader::LOADER_CHILD_RESERVE_REASON;
        let live = format!("{:#}", anyhow::anyhow!(reason));
        assert_eq!(
            limit_skip_reason("live loader arming", &live),
            Some(LOADER_CONTEXT_CHILD_RESERVE)
        );
        assert_eq!(LOADER_CONTEXT_CHILD_RESERVE, reason);
        assert_ne!(
            LOADER_CONTEXT_CHILD_RESERVE,
            LOADER_CONTEXT_CAPACITY_EXHAUSTED
        );
        assert_eq!(limit_skip_reason("some other subject", &live), None);
    }

    /// The fixed loader-limit skips name their limit too: both 256-context
    /// arm paths share the capacity reason, and the two bounded-ledger
    /// losses keep their fixed sentences. Every pair projects to its named
    /// reason; PARTIAL with the count in text and JSON.
    #[test]
    fn loader_limit_skips_name_the_limit_for_every_arm_path() {
        use crate::discovery::scan::Skipped;
        // L1 formats the preflight refusal through `{error:#}` (the live
        // arm path); a single-message error renders verbatim.
        let live_reason = format!(
            "{:#}",
            anyhow::anyhow!("loader context capacity 256 is exhausted")
        );
        let internals: [(&str, &str, &str); 4] = [
            (
                "live loader arming",
                &live_reason,
                "loader context capacity 256 is exhausted",
            ),
            (
                "owned initial-set discovery",
                "loader context capacity 256 is exhausted",
                "loader context capacity 256 is exhausted",
            ),
            (
                "live loader memory discovery",
                "a deferred loader memory scan exceeded the bounded loader-context ledger",
                "a deferred loader memory scan exceeded the bounded loader-context ledger",
            ),
            (
                "post-arm provider discovery",
                "the bounded loader-arm catch-up ledger was full",
                "the bounded loader-arm catch-up ledger was full",
            ),
        ];
        for (subject, reason, public) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(projected.reason, *public, "{subject} {reason}");
        }
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason, _)| {
                capture_skipped_out(&Skipped {
                    subject: (*subject).into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
        let document = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            document["evidence"]["skipped"],
            serde_json::json!([
                {"name": "discovery subject", "reason": "loader context capacity 256 is exhausted"},
                {"name": "discovery subject", "reason": "loader context capacity 256 is exhausted"},
                {"name": "discovery subject", "reason": "a deferred loader memory scan exceeded the bounded loader-context ledger"},
                {"name": "discovery subject", "reason": "the bounded loader-arm catch-up ledger was full"},
            ])
        );
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(text.contains("4 discovery steps unavailable"), "{text}");
        for fragment in [
            "loader context capacity 256 is exhausted: 2",
            "a deferred loader memory scan exceeded the bounded loader-context ledger: 1",
            "the bounded loader-arm catch-up ledger was full: 1",
        ] {
            assert!(text.contains(fragment), "{text}");
        }
    }

    /// The renewing work-ceiling gap names its limit: the exact static
    /// producer pair projects to the finite public work-ceiling reason
    /// (a published schema enum), one named row with PARTIAL and its
    /// text count — never the generic discovery pair. The input pair
    /// is read off the engine's own constants, so an internal reword
    /// fails here instead of drifting public output silently.
    #[test]
    fn work_ceiling_gap_names_the_limit_with_a_single_deduped_row() {
        use crate::discovery::engine::{WORK_INTERVAL_GAP_REASON, WORK_INTERVAL_GAP_SUBJECT};
        use crate::discovery::scan::Skipped;
        let internal = Skipped {
            subject: WORK_INTERVAL_GAP_SUBJECT.into(),
            reason: WORK_INTERVAL_GAP_REASON.into(),
        };
        let projected = capture_skipped_out(&internal);
        assert_eq!(projected.name, "discovery subject");
        assert_eq!(projected.reason, DISCOVERY_WORK_CEILING_DEFERRED);
        assert!(
            !projected.reason.contains('/'),
            "no path can hide in the finite reason: {:?}",
            projected.reason
        );
        let enums = schema_skip_reason_enums();
        assert!(!enums.is_empty(), "the schema names its skip reasons");
        for allowed in &enums {
            assert!(
                allowed.contains(&projected.reason),
                "{:?} is not a schema skip reason",
                projected.reason
            );
        }
        let mut ev = evidence();
        ev.skipped = vec![projected.clone()];
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
        let document = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(
            document["evidence"]["skipped"],
            serde_json::json!([
                {"name": "discovery subject", "reason": DISCOVERY_WORK_CEILING_DEFERRED},
            ])
        );
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(text.contains("1 discovery step unavailable"), "{text}");
        assert!(
            text.contains(&format!("{DISCOVERY_WORK_CEILING_DEFERRED}: 1")),
            "{text}"
        );
    }

    /// Twins: the same work-budget subject with target-derived reasons,
    /// and the ceiling sentence under any other subject, stay redacted
    /// — the allowlist matches the exact static pair only.
    #[test]
    fn work_ceiling_lookalikes_stay_redacted() {
        use crate::discovery::engine::{WORK_INTERVAL_GAP_REASON, WORK_INTERVAL_GAP_SUBJECT};
        use crate::discovery::scan::Skipped;
        let internals = [
            (
                WORK_INTERVAL_GAP_SUBJECT,
                "capture discovery work ceiling reached for /private/PATH_BUDGET: budget spent",
            ),
            (
                WORK_INTERVAL_GAP_SUBJECT,
                "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval (pid /private/X)",
            ),
            ("live discovery drain", WORK_INTERVAL_GAP_REASON),
            ("discovery subject", WORK_INTERVAL_GAP_REASON),
        ];
        for (subject, reason) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "discovery unavailable",
                "{subject} {reason}"
            );
        }
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason)| {
                capture_skipped_out(&Skipped {
                    subject: (*subject).into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        let document = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let rendered = document.to_string();
        assert!(!rendered.contains("PRIVATE_"), "{rendered}");
        assert!(!rendered.contains("/private/"), "{rendered}");
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(!text.contains("PRIVATE_"), "{text}");
        assert!(text.contains("4 discovery steps unavailable"), "{text}");
    }

    /// Twins: the same subjects with target-derived reasons stay redacted —
    /// subject-only matching would leak paths through the allowlisted names,
    /// so the allowlist matches exact (subject, reason) pairs.
    #[test]
    fn path_carrying_skip_reasons_stay_redacted() {
        use crate::discovery::scan::Skipped;
        let internals = [
            (
                "process view",
                "member /private/PATH_VIEW could not be scanned: ESRCH",
            ),
            (
                "live loader arming",
                "arm failed for /private/PATH_ARM: no such process",
            ),
            (
                "live loader memory discovery",
                "scan of /private/PATH_SCAN unresolved: /proc/9999 gone",
            ),
            (
                "owned initial-set discovery",
                "preflight refused: mapping /private/PATH_OWNED changed",
            ),
            (
                "post-arm provider discovery",
                "catch-up for /private/PATH_CATCHUP skipped: budget spent",
            ),
        ];
        for (subject, reason) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "discovery unavailable",
                "{subject} {reason}"
            );
        }
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason)| {
                capture_skipped_out(&Skipped {
                    subject: (*subject).into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        for document in [
            profile_json(
                &reports_fixture(),
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture_fixture(),
            ),
            json(&reports_fixture(), &ev, &capture_fixture()),
        ] {
            let rendered = document.to_string();
            assert!(!rendered.contains("PRIVATE_"), "{rendered}");
            assert!(!rendered.contains("/private/"), "{rendered}");
        }
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(!text.contains("PRIVATE_"), "{text}");
        assert!(text.contains("5 discovery steps unavailable"), "{text}");
    }

    /// Twins: reasons that merely start with an allowlisted sentence but
    /// carry more (a path, a detail suffix, wrong case or spacing) stay
    /// redacted — the allowlist is exact, never prefix or substring. The
    /// normalized view sentence without a value is not an engine form and
    /// stays redacted too.
    #[test]
    fn allowlisted_prefix_plus_detail_stays_redacted() {
        use crate::discovery::scan::Skipped;
        let internals = [
            (
                "process view",
                "capture process-view capacity 256 was exhausted; remaining generations were not scanned; extra /private/PATH_SUFFIX",
            ),
            (
                "process view",
                "capture process-view capacity 256 was exhausted",
            ),
            (
                "process view",
                "capture process-view capacity was exhausted; remaining generations were not scanned",
            ),
            (
                "process view",
                "capture process-view capacity many was exhausted; remaining generations were not scanned",
            ),
            (
                "process view",
                " capture process-view capacity 256 was exhausted; remaining generations were not scanned",
            ),
            (
                "process view",
                "Capture process-view capacity 256 was exhausted; remaining generations were not scanned",
            ),
            (
                "live loader arming",
                "loader context capacity 256 is exhausted: /private/PATH_DETAIL",
            ),
            (
                "live loader arming",
                "loader context capacity 256 is exhausted ",
            ),
            (
                "live loader memory discovery",
                "a deferred loader memory scan exceeded the bounded loader-context ledger (pid /private/X)",
            ),
            (
                "post-arm provider discovery",
                "the bounded loader-arm catch-up ledger was full; see /private/Y",
            ),
        ];
        for (subject, reason) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "discovery unavailable",
                "{subject} {reason}"
            );
        }
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason)| {
                capture_skipped_out(&Skipped {
                    subject: (*subject).into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        let document = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let rendered = document.to_string();
        assert!(!rendered.contains("PRIVATE_"), "{rendered}");
        assert!(!rendered.contains("/private/"), "{rendered}");
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(!text.contains("PRIVATE_"), "{text}");
        assert!(text.contains("10 discovery steps unavailable"), "{text}");
    }

    /// Gap-noise fold: the six mid-flight generation pairs project to
    /// one public reason. Folding renames, never drops: JSON keeps one
    /// row per underlying record, and the text names the folded row
    /// with its count instead of the generic bucket.
    #[test]
    fn mid_flight_generation_pairs_project_to_one_public_reason() {
        use crate::discovery::scan::Skipped;
        let internals = [
            (
                "live discovery generation",
                "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
            ),
            (
                "live inventory generation",
                "an exact retained or newly opened process generation changed during inventory preflight",
            ),
            (
                "live inventory generation",
                "an exact retained or newly opened process generation changed during post-retirement preflight",
            ),
            (
                "live discovery generation",
                "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
            ),
            (
                "live discovery record",
                "a structurally valid private terminal record failed exact live resolution",
            ),
            (
                "process view",
                "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered",
            ),
        ];
        for (subject, reason) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "process exited mid-flight",
                "{subject} {reason}"
            );
        }
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason)| {
                capture_skipped_out(&Skipped {
                    subject: (*subject).into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        // One JSON row per underlying record: folding renames, never drops.
        assert_eq!(ev.skipped.len(), 6);
        let document = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(document["evidence"]["skipped"].as_array().unwrap().len(), 6);
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(text.contains("process exited mid-flight: 6"), "{text}");
        assert!(!text.contains("discovery steps unavailable"), "{text}");
        assert!(!text.contains("discovery step unavailable"), "{text}");
    }

    /// Gap-noise fold: every work-ceiling wording projects to one
    /// public reason, whatever subject filed it — except a function
    /// subject, which keeps its entry row (the fold must never redact
    /// a function name).
    #[test]
    fn work_ceiling_wordings_project_to_scan_budget() {
        use crate::discovery::scan::Skipped;
        const CEILING: &str =
            "capture discovery work ceiling reached; remaining provider bytes were not scanned";
        let wrapped = [
            format!("memory scan refused: initial mapping validation unavailable: {CEILING}"),
            format!("memory scan refused: final mapping validation unavailable: {CEILING}"),
            format!(
                "memory scan refused: process generation changed during acquisition: {CEILING}"
            ),
        ];
        let mut internals: Vec<(String, String)> = Vec::new();
        for subject in [
            "capture discovery",
            "live loader arming",
            "/private/PATH_OBJECT.so",
        ] {
            internals.push((subject.into(), CEILING.into()));
            for reason in &wrapped {
                internals.push((subject.into(), reason.clone()));
            }
        }
        for (subject, reason) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: subject.clone(),
                reason: reason.clone(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "scan budget exhausted",
                "{subject} {reason}"
            );
        }
        // A function subject keeps its entry row even with a ceiling reason.
        let kept = capture_skipped_out(&Skipped {
            subject: "C_Sign".into(),
            reason: CEILING.into(),
        });
        assert_eq!(kept.name, "C_Sign");
        assert_eq!(kept.reason, "function entry unavailable");
        // No path subject survives the fold, in JSON or in text.
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason)| {
                capture_skipped_out(&Skipped {
                    subject: subject.clone(),
                    reason: reason.clone(),
                })
            })
            .collect();
        ev.verdict();
        assert_eq!(ev.skipped.len(), 12);
        let document = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let rendered = document.to_string();
        assert!(!rendered.contains("PRIVATE_"), "{rendered}");
        assert!(!rendered.contains("/private/"), "{rendered}");
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(!text.contains("PRIVATE_"), "{text}");
        assert!(text.contains("scan budget exhausted: 12"), "{text}");
    }

    /// Gap-noise fold: the two no-unique-loader-context pairs project
    /// to their own public reason, distinct from the ceiling row (a
    /// different operator action).
    #[test]
    fn loader_context_pairs_project_to_their_own_reason() {
        use crate::discovery::scan::Skipped;
        let internals = [
            (
                "live export hook",
                "a refreshed provider had no unique attached loader context",
            ),
            (
                "live manifest getter hook",
                "a manifest getter's process had no unique attached loader context",
            ),
        ];
        for (subject, reason) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "no unique attached loader context",
                "{subject} {reason}"
            );
        }
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason)| {
                capture_skipped_out(&Skipped {
                    subject: (*subject).into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        assert_eq!(ev.skipped.len(), 2);
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(
            text.contains("no unique attached loader context: 2"),
            "{text}"
        );
        assert!(!text.contains("discovery steps unavailable"), "{text}");
    }

    /// Gap-noise fold: near misses stay generic. Truncated, reworded,
    /// re-cased, padded or suffixed variants of a folded pair, other
    /// reasons under the same subjects, and the neighboring budget
    /// reasons (deadline, clock) never fold.
    #[test]
    fn fold_near_misses_stay_generic() {
        use crate::discovery::scan::Skipped;
        let internals = [
            (
                "live discovery generation",
                "candidate generation changed before mutation",
            ),
            (
                "live discovery generation",
                "Candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
            ),
            (
                "live discovery generation",
                " candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
            ),
            (
                "live discovery generation",
                "candidate generation changed before mutation; canonical identity, plan, and links were unchanged; pid 42",
            ),
            (
                "process view",
                "a process in scope could not be retained or scanned before it changed",
            ),
            (
                "live export hook",
                "a refreshed provider had no unique attached loader context!",
            ),
            (
                "live export hook",
                "the process generation changed around a dynamic export attachment",
            ),
            (
                "live discovery generation",
                "a process generation changed after link mutation; its targets were retired before context cleanup",
            ),
            (
                "live discovery generation",
                "a retained process generation changed and was scheduled for conservative cleanup",
            ),
            (
                "capture discovery",
                "capture discovery deadline reached; remaining provider bytes were not scanned",
            ),
            (
                "capture discovery",
                "monotonic clock read failed; remaining provider bytes were not scanned",
            ),
            (
                "capture discovery",
                "capture attempted-I/O ceiling reached; remaining provider bytes were not read",
            ),
        ];
        for (subject, reason) in &internals {
            let projected = capture_skipped_out(&Skipped {
                subject: (*subject).into(),
                reason: (*reason).into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "discovery unavailable",
                "{subject} {reason}"
            );
        }
        let mut ev = evidence();
        ev.skipped = internals
            .iter()
            .map(|(subject, reason)| {
                capture_skipped_out(&Skipped {
                    subject: (*subject).into(),
                    reason: (*reason).into(),
                })
            })
            .collect();
        ev.verdict();
        let text = scope_summary("pid", &reports_fixture(), &ev);
        assert!(text.contains("12 discovery steps unavailable"), "{text}");
    }

    /// View-collapse fix1 (RED): the deep-scan selection cap projects to
    /// one finite named reason, not the generic redaction. The three
    /// engine forms (initial, live, deferred) carry only digit counts
    /// plus fixed wording; the public record keeps the finite sentence
    /// and the counts ride in `evidence.deep_scan_selection`.
    #[test]
    fn scan_cap_selection_names_the_limit_with_a_finite_reason() {
        use crate::discovery::scan::Skipped;
        let finite = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";
        for (subject, reason) in [
            (
                "system",
                "358 processes in scope; discovery selected 234 for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers",
            ),
            (
                "system",
                "358 processes in scope; live discovery selected 5 new candidates for deep scanning by provider rarity (limit 256)",
            ),
            (
                "system",
                "358 processes in scope; live discovery selected 1 new candidate for deep scanning by provider rarity (limit 256)",
            ),
            (
                "system",
                "358 processes in scope; live discovery deferred 124 unscanned processes to the periodic reconciliation sweep (limit 256)",
            ),
        ] {
            let projected = capture_skipped_out(&Skipped {
                subject: subject.into(),
                reason: reason.into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(projected.reason, finite, "{subject} {reason}");
        }
        // Anything carrying more (a path, a detail suffix, wrong shape)
        // stays redacted — the allowlist is exact, never prefix.
        for (subject, reason) in [
            (
                "system",
                "358 processes in scope; discovery selected 234 for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers; extra /private/PATH_SUFFIX",
            ),
            (
                "system",
                "358 processes in scope; discovery selected many for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers",
            ),
        ] {
            let projected = capture_skipped_out(&Skipped {
                subject: subject.into(),
                reason: reason.into(),
            });
            assert_eq!(projected.name, "discovery subject", "{subject} {reason}");
            assert_eq!(
                projected.reason, "discovery unavailable",
                "{subject} {reason}"
            );
        }
    }

    /// View-collapse fix1 (RED): over the cap the capture reports a
    /// counted, named gap. JSON carries the four counts (user processes
    /// seen, deep-scanned views, same-shape represented, cap); the
    /// one-line text coverage names them plainly. Kernel threads are
    /// not counted as processes.
    #[test]
    fn deep_scan_selection_reports_counted_gap_in_text_and_json() {
        use crate::discovery::scan::Skipped;
        let finite = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";
        let internal = Skipped {
            subject: "system".into(),
            reason: "358 processes in scope; discovery selected 234 for deep scanning by provider rarity (limit 256); unselected processes may contain undiscovered providers".into(),
        };
        let mut ev = evidence();
        ev.skipped = vec![capture_skipped_out(&internal)];
        ev.discovery.deep_scan_selection = Some(DeepScanSelection {
            processes: 358,
            deep_scanned: 234,
            shape_covered: 124,
            scan_cap: 256,
        });
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.gap_classes.observation.causes, ["skipped"]);
        for document in [
            profile_json(
                &reports_fixture(),
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture_fixture(),
            ),
            json(&reports_fixture(), &ev, &capture_fixture()),
        ] {
            assert_eq!(document["evidence"]["completeness"], "PARTIAL");
            assert_eq!(
                document["evidence"]["skipped"],
                serde_json::json!([{"name": "discovery subject", "reason": finite}])
            );
            assert_eq!(
                document["evidence"]["deep_scan_selection"],
                serde_json::json!({
                    "processes": 358,
                    "deep_scanned": 234,
                    "shape_covered": 124,
                    "scan_cap": 256,
                })
            );
        }
        let text = scope_summary("system", &reports_fixture(), &ev);
        assert!(text.contains("1 discovery step unavailable"), "{text}");
        assert!(text.contains(&format!("{finite}: 1")), "{text}");
        let plain = "discovery: 358 processes, 234 examined in detail (limit 256 total); same-library processes share one examination";
        assert!(text.contains(plain), "{text}");
        let line = coverage_line(&ev, false);
        assert!(line.contains(plain), "{line}");
        let verbose = coverage_line(&ev, true);
        assert!(verbose.contains(plain), "{verbose}");
    }

    /// View-collapse fix1 healthy twin: under the cap nothing changes.
    /// No selection object, no discovery fragment, no new JSON key.
    #[test]
    fn deep_scan_selection_absent_keeps_output_unchanged() {
        let mut ev = evidence();
        assert!(ev.discovery.deep_scan_selection.is_none());
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        assert_eq!(coverage_line(&ev, false), "coverage: complete");
        for document in [
            profile_json(
                &reports_fixture(),
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture_fixture(),
            ),
            json(&reports_fixture(), &ev, &capture_fixture()),
        ] {
            assert!(document["evidence"].get("deep_scan_selection").is_none());
            assert_eq!(document["evidence"]["completeness"], "COMPLETE");
        }
        let text = scope_summary("system", &reports_fixture(), &ev);
        assert!(!text.contains("examined in detail"), "{text}");
        assert!(!text.contains("same-library processes"), "{text}");
    }

    /// With the compiled-in timing catalog empty (D3), debug-state discovery
    /// still runs but proves nothing about timing.
    #[test]
    fn an_empty_timing_catalog_stays_unproven_eligible_zero_and_partial() {
        let mut ev = evidence();
        ev.loader_discovery.strategies.debug_state_every_hit = 1;
        ev.loader_discovery.dlopen_timing.unproven = 1;
        ev.loader_discovery.initial_set_timing.unproven = 1;
        ev.loader_discovery.initial_set_capture.none = 1;
        // A fully protected observed window does not create a timing proof.
        ev.unprotected_live_windows = 0;
        ev.pause = "sigstop";
        ev.pause_attempts = 1;
        ev.pause_confirmed = 1;
        ev.verdict();

        assert_eq!(
            ev.loader_discovery.dlopen_timing.qualified_pre_constructor,
            0
        );
        assert_eq!(ev.loader_discovery.dlopen_timing.known_pre_relocation, 0);
        assert_eq!(
            ev.loader_discovery
                .initial_set_timing
                .qualified_pre_constructor,
            0
        );
        assert_eq!(
            ev.loader_discovery.initial_set_timing.known_pre_relocation,
            0
        );
        assert_eq!(ev.loader_discovery.initial_set_capture.eligible, 0);
        assert_eq!(ev.completeness, "PARTIAL");
    }

    /// A clean `profile --pid` of an already-loaded provider arms the
    /// target's loader, which then never fires: `hits` 0, one bound context
    /// whose dlopen timing is unproven only because the timing catalog is
    /// empty. Every hit of a bound context is counted before any record is
    /// reserved, so zero hits proves no load happened during the capture and
    /// no late provider's first call can have been missed. It was classified
    /// as observation loss anyway, and the verdict read `concrete_gap`.
    /// Once a load does happen, unproven timing stays a gap (a `run` whose
    /// child dlopens its provider).
    #[test]
    fn an_armed_loader_that_never_fired_is_not_an_observation_gap() {
        let mut quiet = evidence();
        quiet.loader_discovery.strategies.debug_state_every_hit = 1;
        quiet.loader_discovery.dlopen_timing.unproven = 1;
        quiet.loader_discovery.hits = 0;
        quiet.verdict();
        assert!(
            !quiet
                .gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery"),
            "{:?}",
            quiet.gap_classes(true)
        );

        let mut loaded = quiet.clone();
        loaded.loader_discovery.hits = 2;
        loaded.verdict();
        assert!(
            loaded
                .gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery")
        );
        assert_eq!(loaded.completeness, "PARTIAL");

        let mut unarmed = quiet.clone();
        unarmed.loader_discovery.strategies.unavailable = 1;
        unarmed.loader_discovery.dlopen_timing.none = 1;
        unarmed.verdict();
        assert!(
            unarmed
                .gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery"),
            "an unarmed loader counts no hits, so zero proves nothing"
        );
    }

    /// A `run` whose loader hook never fired and whose initial set was
    /// never validated either (the 0-hit ghost): zero hits prove nothing
    /// when the initial context itself is unproven, so the report names
    /// the loader gap and stays PARTIAL.
    #[test]
    fn a_never_fired_loader_with_unproven_initial_set_is_an_observation_gap() {
        let mut ghost = evidence();
        ghost.loader_discovery.strategies.debug_state_every_hit = 1;
        ghost.loader_discovery.hits = 0;
        ghost.loader_discovery.initial_set_timing.unproven = 1;
        ghost.loader_discovery.initial_set_capture.none = 1;
        ghost.pause_partial = 1;
        ghost.verdict();
        assert!(
            ghost
                .gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery"),
            "{:?}",
            ghost.gap_classes(true)
        );
        assert_eq!(ghost.completeness, "PARTIAL");
    }

    /// The 0-hit ghost with a single initial-set context never saw its EXEC
    /// acknowledged (a second live context would exist otherwise), so the
    /// kernel delivered no loader or lifecycle records for the run. The
    /// report names that empty tracking instead of generic unproven timing.
    #[test]
    fn a_never_fired_single_context_loader_names_empty_tracking() {
        let mut ghost = evidence();
        ghost.loader_discovery.strategies.debug_state_every_hit = 1;
        ghost.loader_discovery.hits = 0;
        ghost.loader_discovery.initial_set_timing.unproven = 1;
        ghost.loader_discovery.initial_set_capture.none = 1;
        ghost.pause_partial = 1;
        ghost.verdict();
        let reasons = verdict_reasons(&ghost, false);
        assert!(
            reasons.contains("library-load tracking received nothing from the kernel"),
            "ghost names the empty tracking, got: {reasons:?}",
        );
    }

    /// Zero hits with two bound contexts means the EXEC was processed (a
    /// second live context exists via acknowledgment or immediate re-arm)
    /// but the loader tracking itself never fired: a loader-specific miss,
    /// not a silent run. The report names that.
    #[test]
    fn a_never_fired_processed_loader_names_missed_loads() {
        let mut miss = evidence();
        miss.loader_discovery.strategies.debug_state_every_hit = 2;
        miss.loader_discovery.hits = 0;
        miss.loader_discovery.dlopen_timing.unproven = 1;
        miss.loader_discovery.initial_set_timing.unproven = 1;
        miss.loader_discovery.initial_set_capture.none = 1;
        miss.pause_partial = 1;
        miss.verdict();
        assert!(
            miss.gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery"),
            "{:?}",
            miss.gap_classes(true)
        );
        let reasons = verdict_reasons(&miss, false);
        assert!(
            reasons.contains("library-load tracking missed loads it should have seen"),
            "processed 0-hit loader names the missed loads, got: {reasons:?}",
        );
    }

    /// A loader that fired keeps the generic unconfirmed-tracking text:
    /// the empty-tracking and missed-loads arms are 0-hit only.
    #[test]
    fn a_fired_loader_keeps_generic_unproven_timing_text() {
        let mut fired = evidence();
        fired.loader_discovery.strategies.debug_state_every_hit = 2;
        fired.loader_discovery.hits = 2;
        fired.loader_discovery.dlopen_timing.unproven = 1;
        fired.loader_discovery.initial_set_timing.unproven = 1;
        fired.loader_discovery.initial_set_capture.none = 1;
        fired.pause_partial = 1;
        fired.verdict();
        assert!(
            fired
                .gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery"),
            "{:?}",
            fired.gap_classes(true)
        );
        let reasons = verdict_reasons(&fired, false);
        assert!(
            reasons.contains("library-load tracking could not be confirmed"),
            "fired loader keeps generic text, got: {reasons:?}",
        );
        assert!(
            !reasons.contains("received nothing") && !reasons.contains("missed loads"),
            "fired loader names no 0-hit cause, got: {reasons:?}",
        );
    }

    /// An owned run whose pause held every loader hit and table publication
    /// until the probes were attached is not an observation gap for its
    /// loader timing, even with the empty catalog; the same run with one
    /// unpaused hit stays lossy.
    #[test]
    fn a_pause_protected_loader_context_is_not_an_observation_gap() {
        let mut protected = evidence();
        protected.loader_discovery.hits = 5;
        protected.loader_discovery.strategies.debug_state_every_hit = 2;
        protected.loader_discovery.dlopen_timing.pause_protected = 1;
        protected
            .loader_discovery
            .initial_set_timing
            .pause_protected = 1;
        protected
            .loader_discovery
            .initial_set_capture
            .pause_protected = 1;
        protected.verdict();
        assert!(
            !protected
                .gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery"),
            "{:?}",
            protected.gap_classes(true)
        );

        let mut lossy = protected.clone();
        lossy.loader_discovery.dlopen_timing.pause_protected = 0;
        lossy.loader_discovery.dlopen_timing.unproven = 1;
        lossy.verdict();
        assert!(
            lossy
                .gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery")
        );
    }

    /// A loader hit whose record resolved benignly (accepted, scan
    /// complete, no new provider, no suspicious close) loaded nothing the
    /// capture could have missed calls through — not even with unproven
    /// timing. The SoftHSM `rdrand` engine probe (a failed dlopen that
    /// fires one debug-state hit with no mapping change) is the live
    /// shape: exact counts with a lossy observation until this lands.
    #[test]
    fn benign_loader_hits_do_not_gate_exactness() {
        let mut ev = evidence();
        ev.loader_discovery.strategies.debug_state_every_hit = 1;
        ev.loader_discovery.hits = 1;
        ev.loader_discovery.benign_hits = 1;
        ev.loader_discovery.dlopen_timing.unproven = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        assert!(
            !ev.gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery"),
            "a fully benign loader hit must not name loader_discovery: {:?}",
            ev.gap_classes(true).observation.causes
        );
    }

    /// Benign resolution is per-hit: one unresolved hit keeps the
    /// capture lossy.
    #[test]
    fn partially_benign_loader_hits_stay_lossy() {
        let mut ev = evidence();
        ev.loader_discovery.strategies.debug_state_every_hit = 1;
        ev.loader_discovery.hits = 2;
        ev.loader_discovery.benign_hits = 1;
        ev.loader_discovery.dlopen_timing.unproven = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert!(
            ev.gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery")
        );
    }

    /// A benign count above the hit count is inconsistent evidence,
    /// never an exoneration: without pause proof the capture stays
    /// lossy (and the checker refuses the report outright).
    #[test]
    fn benign_hits_above_hits_stays_lossy_without_pause_proof() {
        let mut ev = evidence();
        ev.loader_discovery.strategies.debug_state_every_hit = 1;
        ev.loader_discovery.hits = 1;
        ev.loader_discovery.benign_hits = 2;
        ev.loader_discovery.dlopen_timing.unproven = 1;
        ev.verdict();
        assert_eq!(ev.completeness, "PARTIAL");
        assert!(
            ev.gap_classes(true)
                .observation
                .causes
                .contains(&"loader_discovery")
        );
    }

    /// A protected window removes exactly one gap — its own. It is not a
    /// licence to call the rest of the capture complete.
    #[test]
    fn a_protected_window_removes_only_its_corresponding_live_gap() {
        let proven = |ev: &mut Evidence| {
            ev.loader_discovery.strategies.debug_state_every_hit = 1;
            ev.loader_discovery.dlopen_timing.qualified_pre_constructor = 1;
            ev.loader_discovery
                .initial_set_timing
                .qualified_pre_constructor = 1;
            ev.loader_discovery.initial_set_capture.eligible = 1;
        };

        let mut unprotected = evidence();
        proven(&mut unprotected);
        unprotected.unprotected_live_windows = 1;
        unprotected.verdict();
        assert_eq!(unprotected.completeness, "PARTIAL");

        let mut protected = evidence();
        proven(&mut protected);
        protected.unprotected_live_windows = 0;
        protected.pause = "sigstop";
        protected.pause_attempts = 1;
        protected.pause_confirmed = 1;
        protected.verdict();
        assert_eq!(protected.completeness, "COMPLETE");

        let mut protected_but_lossy = protected.clone();
        protected_but_lossy.event_loss = 1;
        protected_but_lossy.verdict();
        assert_eq!(
            protected_but_lossy.completeness, "PARTIAL",
            "a protected window cannot erase another evidence gap"
        );
    }

    /// One named live-discovery loss, applied to an otherwise clean fixture.
    type NamedLoss = fn(&mut Evidence);

    #[test]
    fn partial_is_sticky_for_every_named_live_discovery_loss() {
        let losses: Vec<(&str, NamedLoss)> = vec![
            ("scan-only semantic authority", |ev| {
                ev.semantic_unverified_slots = 1
            }),
            ("unprotected live window", |ev| {
                ev.unprotected_live_windows = 1
            }),
            ("discovery ring loss", |ev| ev.discovery_ring_loss = 1),
            ("discovery state failure", |ev| {
                ev.discovery_state_failures = 1
            }),
            ("discovery read failure", |ev| {
                ev.discovery_read_failures = 1
            }),
            ("discovery truncation", |ev| ev.discovery_truncated = 1),
            ("task-uprobe link loss", |ev| ev.task_uprobe_link_losses = 1),
            ("loader fallback", |ev| {
                ev.loader_discovery.strategies.dlopen_return = 1
            }),
            ("loader unavailable", |ev| {
                ev.loader_discovery.strategies.unavailable = 1
            }),
            // A dlopen timing class is a gap once a load happened (hits).
            ("unproven timing", |ev| {
                ev.loader_discovery.hits = 1;
                ev.loader_discovery.dlopen_timing.unproven = 1
            }),
            ("no timing", |ev| {
                ev.loader_discovery.hits = 1;
                ev.loader_discovery.dlopen_timing.none = 1
            }),
            // Every LoaderTiming class except qualified_pre_constructor is a gap,
            // for dlopen and initial-set timing alike (audit mutants M-1/M-2).
            ("known pre-relocation timing", |ev| {
                ev.loader_discovery.hits = 1;
                ev.loader_discovery.dlopen_timing.known_pre_relocation = 1
            }),
            ("initial-set unproven timing", |ev| {
                ev.loader_discovery.initial_set_timing.unproven = 1
            }),
            ("initial-set no timing", |ev| {
                ev.loader_discovery.initial_set_timing.none = 1
            }),
            ("initial-set known pre-relocation timing", |ev| {
                ev.loader_discovery.initial_set_timing.known_pre_relocation = 1
            }),
            ("initial-set capture none", |ev| {
                ev.loader_discovery.initial_set_capture.none = 1
            }),
            ("loader state read failure", |ev| {
                ev.loader_discovery.state_read_failures = 1
            }),
            ("pause partial", |ev| {
                ev.pause = "partial";
                ev.pause_attempts = 1;
                ev.pause_partial = 1;
            }),
            ("attach failure", |ev| {
                ev.attach_failures.push("C_Sign: EPERM".into())
            }),
            ("identity ambiguity", |ev| ev.discovery.module_ambiguous = 1),
            ("unresolved owner", |ev| ev.module_unresolved_slots = 1),
            ("selection truncation", |ev| {
                ev.interface_selection.selection_truncated = true
            }),
            ("selection observed uncovered", |ev| {
                ev.interface_selection.providers.push(SelectionProvider {
                    module: 0,
                    coverage: "observed_uncovered",
                })
            }),
            ("selection absent uncovered", |ev| {
                ev.interface_selection.providers.push(SelectionProvider {
                    module: 0,
                    coverage: "absent_uncovered",
                })
            }),
            ("standard export outside module", |ev| {
                ev.interface_selection
                    .standard_exports
                    .push(StandardExport {
                        module: 0,
                        status: "outside_module",
                    })
            }),
            ("standard export unresolved", |ev| {
                ev.interface_selection
                    .standard_exports
                    .push(StandardExport {
                        module: 0,
                        status: "unresolved",
                    })
            }),
            ("selection count-only authority", |ev| {
                ev.interface_selection.tuples.push(selection_tuple(
                    0,
                    true,
                    SelectionAuthority::SelectionCountOnly,
                ))
            }),
            ("unmatched successful selection", |ev| {
                ev.interface_selection.tuples.push(selection_tuple(
                    0,
                    true,
                    SelectionAuthority::None,
                ))
            }),
            ("pid descendant gap", |ev| ev.pid_descendant_gaps = 1),
            ("multi rebuild gap", |ev| ev.multi_rebuild_gaps = 1),
            ("changed provider", |ev| ev.provider_changed = true),
            ("zero modules", |ev| ev.discovery.modules.clear()),
        ];
        for (name, apply) in losses {
            let mut ev = evidence();
            apply(&mut ev);
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL", "{name} did not force PARTIAL");
            // Sticky: a later clean pass cannot promote it back.
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL", "{name} was un-stuck");
        }
    }

    #[test]
    fn every_discovery_loss_serializes_nonzero_and_independently_forces_partial() {
        let losses: [(&str, NamedLoss); 5] = [
            ("discovery_ring_loss", |ev| ev.discovery_ring_loss = 7),
            ("discovery_state_failures", |ev| {
                ev.discovery_state_failures = 7
            }),
            ("discovery_read_failures", |ev| {
                ev.discovery_read_failures = 7
            }),
            ("discovery_truncated", |ev| ev.discovery_truncated = 7),
            ("task_uprobe_link_losses", |ev| {
                ev.task_uprobe_link_losses = 7
            }),
        ];
        let reports = reports_fixture();
        for (field, apply) in losses {
            let mut ev = evidence();
            apply(&mut ev);
            ev.verdict();
            assert_eq!(ev.completeness, "PARTIAL", "{field}");

            let profile = profile_json(
                &reports,
                VersionedEvidence::wrap(&ev),
                &state_fixture(),
                &capture_fixture(),
            );
            let metrics = json(&reports, &ev, &capture_fixture());
            let terminal = trace_evidence_object(&ev);
            for document in [&profile["evidence"], &metrics["evidence"], &terminal] {
                assert_eq!(document[field], 7, "{field}");
                assert_eq!(document["completeness"], "PARTIAL", "{field}");
                for (other, _) in losses {
                    assert_eq!(
                        document[other],
                        if other == field { 7 } else { 0 },
                        "{field} must not alias {other}"
                    );
                }
            }
        }
    }

    #[test]
    fn neutral_selection_states_preserve_baseline_completeness() {
        let neutral: Vec<(&str, NamedLoss)> = vec![
            ("observed", |ev| {
                ev.interface_selection.providers.push(SelectionProvider {
                    module: 0,
                    coverage: "observed",
                })
            }),
            ("absent covered", |ev| {
                ev.interface_selection.providers.push(SelectionProvider {
                    module: 0,
                    coverage: "absent_covered",
                })
            }),
            ("legacy absent", |ev| {
                ev.interface_selection
                    .standard_exports
                    .push(StandardExport {
                        module: 0,
                        status: "legacy_absent",
                    })
            }),
            ("historical required absent", |ev| {
                ev.interface_selection
                    .standard_exports
                    .push(StandardExport {
                        module: 0,
                        status: "required_absent",
                    })
            }),
            ("nonzero rv", |ev| {
                ev.interface_selection.tuples.push(selection_tuple(
                    1,
                    false,
                    SelectionAuthority::None,
                ))
            }),
        ];
        for (name, apply) in neutral {
            let mut ev = evidence();
            apply(&mut ev);
            ev.verdict();
            assert_eq!(ev.completeness, "COMPLETE", "{name}");
        }
    }

    #[test]
    fn descendant_gap_downgrades_only_covered_selection_states() {
        let mut selection = InterfaceSelection {
            providers: [
                "observed",
                "observed_uncovered",
                "absent_covered",
                "absent_uncovered",
            ]
            .into_iter()
            .enumerate()
            .map(|(module, coverage)| SelectionProvider {
                module: module as u32,
                coverage,
            })
            .collect(),
            ..Default::default()
        };

        selection.mark_descendant_gap();

        assert_eq!(
            selection
                .providers
                .iter()
                .map(|provider| provider.coverage)
                .collect::<Vec<_>>(),
            [
                "observed_uncovered",
                "observed_uncovered",
                "absent_uncovered",
                "absent_uncovered",
            ]
        );
    }

    /// The capture ended the ordinary way: the process is gone, its links and
    /// views are released, and everything the capture *did* observe is still
    /// reported. An exited target is not a discovery loss.
    #[test]
    fn an_active_to_empty_lifecycle_keeps_its_history_in_every_renderer() {
        let mut ev = evidence();
        ev.child_still_running = Some(false);
        // U-14: an ordinary exit of a scan-only target retires every key an
        // unpinned object loses, so active_slots reads 0 while `slots` keeps
        // the unchanged capture-lifetime allocation total.
        ev.active_slots = 0;
        ev.verdict();
        let reports = reports_fixture();

        let profile = profile_json(
            &reports,
            VersionedEvidence::wrap(&ev),
            &state_fixture(),
            &capture_fixture(),
        );
        let metrics = json(&reports, &ev, &capture_fixture());
        let trace = trace_evidence_object(&ev);
        for document in [&profile["evidence"], &metrics["evidence"], &trace] {
            // History: the modules, the exact table entries, the surfaces and
            // skips, the allocated slots and the successful endpoints.
            assert_eq!(document["discovery"][0]["path"], "/opt/p11.so");
            assert_eq!(document["discovery"][0]["tables"][0]["entries"], 68);
            assert_eq!(document["surfaces"][0]["walk"], "full");
            assert_eq!(document["table_entries"], 68);
            assert_eq!(document["slots"], 68);
            assert_eq!(document["active_slots"], 0);
            assert_eq!(document["attached_probes"], 136);
            // No exit-generated discovery loss and no false reconciliation.
            for counter in [
                "discovery_ring_loss",
                "discovery_state_failures",
                "discovery_read_failures",
                "discovery_truncated",
                "state_reconciliations",
            ] {
                assert_eq!(document[counter], 0, "{counter} after an ordinary exit");
            }
        }
        // Aggregate calls and the exact function-module reference survive too.
        for document in [&profile, &metrics] {
            assert_eq!(document["functions"][0]["calls"], 1);
            assert_eq!(document["functions"][0]["module"]["ino"], 11);
            assert_eq!(document["capture"]["modules"][0]["path"], "/opt/p11.so");
        }
    }

    /// A slot discovered after the capture started renders exactly like one
    /// from the initial plan, in both metrics and trace evidence — and an
    /// in-flight call at the end still costs completeness.
    #[test]
    fn metrics_and_trace_render_a_slot_that_appeared_mid_capture() {
        let mut late = report("C_Encrypt", 5, 1, false);
        late.module = Some(crate::plan::ModuleId(0));
        let mut ev = evidence();
        ev.in_flight_at_end = 1;
        ev.verdict();

        let metrics = json(&[late.clone()], &ev, &capture_fixture());
        assert_eq!(metrics["functions"][0]["names"][0], "C_Encrypt");
        assert_eq!(metrics["functions"][0]["calls"], 5);
        assert_eq!(metrics["functions"][0]["module"]["ino"], 11);
        assert_eq!(metrics["evidence"]["completeness"], "PARTIAL");
        assert_eq!(trace_evidence_object(&ev)["in_flight_at_end"], 1);
    }

    /// The one live-heading policy (plan Task 8 Step 2): every ordinary
    /// heading is built from capture-lifetime provider facts, so a target that
    /// exited — active topology empty — cannot print "no modules discovered"
    /// beside the calls it is still reporting. Only a capture that never
    /// accepted a provider says that.
    #[test]
    fn the_live_heading_names_capture_facts_never_the_active_topology() {
        let facts = CaptureFacts {
            discovery: DiscoveryEvidence {
                modules: vec![discovered_fixture()],
                ..DiscoveryEvidence::default()
            },
            ..CaptureFacts::default()
        };
        assert_eq!(facts.heading(), "/opt/p11.so");

        let mut ev = evidence();
        ev.child_still_running = Some(false);
        ev.verdict();
        let frame = live(
            &reports_fixture(),
            &ev,
            Duration::from_secs(1),
            &facts.heading(),
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(frame.contains("/opt/p11.so"), "{frame}");
        assert!(!frame.contains("no modules discovered"), "{frame}");
        // Two providers are named as two, never as "the" module.
        let mut second = discovered_fixture();
        second.id = ModuleId(1);
        second.path = "/opt/other.so".into();
        let both = CaptureFacts {
            discovery: DiscoveryEvidence {
                modules: vec![discovered_fixture(), second],
                ..DiscoveryEvidence::default()
            },
            ..CaptureFacts::default()
        };
        assert_eq!(both.heading(), "/opt/p11.so (+1 more)");
        // And the honest empty case still says so.
        assert_eq!(CaptureFacts::default().heading(), "no modules discovered");
    }

    /// The empty heading must not contradict the refused-provider line:
    /// zero accepted modules with refused providers reads as none
    /// attached with the found count, not "no modules discovered".
    #[test]
    fn the_empty_heading_names_refused_providers_instead_of_none_found() {
        let facts = CaptureFacts {
            discovery: DiscoveryEvidence {
                modules_skipped: vec![SkippedOut {
                    name: "/opt/p11.so".into(),
                    reason: "whole refusal: needs 12 slots, 4 free".into(),
                }],
                ..DiscoveryEvidence::default()
            },
            ..CaptureFacts::default()
        };
        assert_eq!(facts.heading(), "none attached (1 found, refused)");
    }

    /// Excluding the only provider contradicts "no modules discovered":
    /// the file was found (the report lists it with its identity), so
    /// the empty heading names the exclusion instead.
    #[test]
    fn the_empty_heading_names_operator_exclusions_instead_of_none_found() {
        let facts = CaptureFacts {
            discovery: DiscoveryEvidence {
                excluded_modules: vec![ExcludedOut {
                    path: "/opt/libonly.so".into(),
                    dev: 8,
                    ino: 99,
                    processes: 1,
                }],
                ..DiscoveryEvidence::default()
            },
            ..CaptureFacts::default()
        };
        assert_eq!(facts.heading(), "none attached (1 excluded by you)");
    }

    /// Refused and excluded providers combine in the empty heading
    /// instead of contradicting either line.
    #[test]
    fn the_empty_heading_combines_refused_and_excluded_providers() {
        let facts = CaptureFacts {
            discovery: DiscoveryEvidence {
                modules_skipped: vec![SkippedOut {
                    name: "/opt/p11.so".into(),
                    reason: "whole refusal: needs 12 slots, 4 free".into(),
                }],
                excluded_modules: vec![ExcludedOut {
                    path: "/opt/libonly.so".into(),
                    dev: 8,
                    ino: 99,
                    processes: 1,
                }],
                ..DiscoveryEvidence::default()
            },
            ..CaptureFacts::default()
        };
        assert_eq!(
            facts.heading(),
            "none attached (1 found, refused; 1 excluded by you)"
        );
    }

    /// A proxy closure still awaiting publication reads like nothing
    /// mapped yet (the start gate's own rule), so the empty heading
    /// says nothing was discovered instead of counting it found.
    #[test]
    fn the_empty_heading_ignores_a_closure_awaiting_publication() {
        let reason = "(a proxy closure array is admitted whole, but no table is published yet)";
        assert!(
            crate::plan::is_closure_awaiting_publication(reason),
            "the fixture must carry the awaiting-publication marker"
        );
        let facts = CaptureFacts {
            discovery: DiscoveryEvidence {
                modules_skipped: vec![SkippedOut {
                    name: "/opt/proxy/libproxy.so".into(),
                    reason: reason.into(),
                }],
                ..DiscoveryEvidence::default()
            },
            ..CaptureFacts::default()
        };
        assert_eq!(facts.heading(), "no modules discovered");
    }

    #[test]
    fn headings_and_live_frames_escape_module_path_controls() {
        let mut facts = CaptureFacts {
            discovery: DiscoveryEvidence {
                modules: vec![discovered_fixture()],
                ..DiscoveryEvidence::default()
            },
            ..CaptureFacts::default()
        };
        facts.discovery.modules[0].path = "/opt/p\u{1b}[2Jevil\r.so".into();

        let heading = facts.heading();
        assert!(
            !heading.contains('\u{1b}') && !heading.contains('\r'),
            "{heading:?}"
        );
        assert!(heading.contains(r"\u{1b}[2Jevil\r"), "{heading:?}");

        let frame = live(
            &reports_fixture(),
            &evidence(),
            Duration::from_secs(1),
            &heading,
            "profile",
            CapturePolicy::Allowlisted,
        );
        assert!(
            !frame.contains("\u{1b}[2J"),
            "raw clear-screen sequence: {frame:?}"
        );
        assert!(frame.contains(r"\u{1b}[2Jevil\r"), "{frame:?}");
    }

    // SYSPLAN residual F-02 (RED): the terminal verdict splits clean-but-
    // unproven from concrete-gap via a machine-readable drain_proven latch
    // plus a verdict_detail enum. Terminal PARTIAL is kept, not deleted.
    // GREEN: the gate works both ways — a proven drain survives the seal.
    #[test]
    fn terminal_seal_gates_complete_on_the_drain_proven_latch() {
        let mut proven = evidence();
        proven.drain_proven = true;
        proven.verdict();
        assert_eq!(proven.completeness, "COMPLETE");
        proven.mark_terminal_drain_unproven();
        assert_eq!(proven.completeness, "COMPLETE");
        let value = versioned_evidence(&proven);
        assert_eq!(value["drain_proven"], true);
        assert_eq!(value["verdict_detail"], "clean_proven");
    }

    fn stop(state: QuiescenceState, post_q_events: bool, post_q_discovery: bool) -> StopQuiescence {
        StopQuiescence {
            state,
            post_q_events,
            post_q_discovery,
        }
    }

    // SG-T7B (owner ruling B, 2026-09-25): a proven Q plus a drain to the
    // Q positions sets the latch, so a clean Detailed x86_64 terminal
    // document is COMPLETE / clean_proven, with the stop-gate outcome
    // published beside it.
    #[test]
    #[cfg(target_arch = "x86_64")] // the drain proof applies on x86_64 only
    fn a_proven_quiescence_seals_a_clean_terminal_document_complete() {
        let mut ev = evidence();
        ev.apply_stop_quiescence(stop(QuiescenceState::Proven, false, false));
        ev.settle_terminal(true);
        // The ordinary suite runs on x86_64, the architecture the proof covers.
        assert!(ev.drain_proven);
        assert_eq!(ev.completeness, "COMPLETE");
        assert_eq!(ev.verdict_detail, VERDICT_CLEAN_PROVEN);
        let value = versioned_evidence(&ev);
        assert_eq!(value["completeness"], "COMPLETE");
        assert_eq!(value["drain_proven"], true);
        assert_eq!(value["gap_classes"]["settlement"], "proven");
        assert_eq!(
            value["stop_quiescence"],
            serde_json::json!({
                "state": "proven",
                "post_q_events": false,
                "post_q_discovery": false,
            })
        );
        assert_eq!(verdict_reasons(&ev, false), "");
    }

    // Ruling B's conditions: either post-Q flag, an unproven Q, or no
    // terminal Q forces the latch false before the seal, so a clean run
    // stays PARTIAL / clean_but_unproven and says why in the document.
    #[test]
    fn post_q_flags_and_unproven_quiescence_keep_a_clean_terminal_partial() {
        for (name, cell) in [
            ("post-Q EVENTS", stop(QuiescenceState::Proven, true, false)),
            (
                "post-Q DISCOVERY",
                stop(QuiescenceState::Proven, false, true),
            ),
            ("both post-Q", stop(QuiescenceState::Proven, true, true)),
            ("unproven Q", stop(QuiescenceState::Unproven, false, false)),
            ("no Q", stop(QuiescenceState::NotReached, false, false)),
        ] {
            let mut ev = evidence();
            ev.drain_proven = true; // a stale latch must not survive
            ev.apply_stop_quiescence(cell);
            ev.settle_terminal(true);
            assert!(!ev.drain_proven, "{name}");
            assert_eq!(ev.completeness, "PARTIAL", "{name}");
            assert_eq!(ev.verdict_detail, VERDICT_CLEAN_BUT_UNPROVEN, "{name}");
            let value = versioned_evidence(&ev);
            assert_eq!(value["gap_classes"]["settlement"], "unproven", "{name}");
            assert_eq!(
                value["stop_quiescence"]["post_q_events"], cell.post_q_events,
                "{name}"
            );
            assert_eq!(
                value["stop_quiescence"]["post_q_discovery"], cell.post_q_discovery,
                "{name}"
            );
        }
    }

    // A proven drain never hides a concrete gap: loss stays PARTIAL with
    // its own detail.
    #[test]
    fn a_proven_quiescence_keeps_a_lossy_terminal_partial() {
        let mut ev = evidence();
        ev.event_loss = 1;
        ev.apply_stop_quiescence(stop(QuiescenceState::Proven, false, false));
        ev.settle_terminal(true);
        assert_eq!(ev.drain_proven, DRAIN_PROOF_ARCH);
        assert_eq!(ev.completeness, "PARTIAL");
        assert_eq!(ev.verdict_detail, VERDICT_CONCRETE_GAP);
    }

    // arm64 keeps the unconditional PARTIAL: the architecture without the
    // barrier argument never proves the drain, whatever the gate saw.
    #[test]
    fn the_drain_proof_is_scoped_to_the_x86_64_architecture() {
        let clean = stop(QuiescenceState::Proven, false, false);
        assert!(clean.proves_drain_on(true));
        assert!(!clean.proves_drain_on(false), "arm64 keeps PARTIAL");
        assert_eq!(clean.proves_drain(), cfg!(target_arch = "x86_64"));
    }

    #[test]
    fn terminal_verdict_splits_clean_unproven_from_concrete_gap() {
        let mut clean = evidence();
        clean.verdict();
        assert_eq!(clean.completeness, "COMPLETE", "fixture must start clean");
        clean.mark_terminal_drain_unproven();
        let clean_value = versioned_evidence(&clean);
        assert_eq!(clean_value["completeness"], "PARTIAL");
        assert_eq!(clean_value["drain_proven"], false);
        assert_eq!(clean_value["verdict_detail"], "clean_but_unproven");

        let mut gappy = evidence();
        gappy.event_loss = 1;
        gappy.verdict();
        assert_eq!(gappy.completeness, "PARTIAL");
        gappy.mark_terminal_drain_unproven();
        let gappy_value = versioned_evidence(&gappy);
        assert_eq!(gappy_value["completeness"], "PARTIAL");
        assert_eq!(gappy_value["drain_proven"], false);
        assert_eq!(gappy_value["verdict_detail"], "concrete_gap");
    }

    // SYSPLAN residual F-01-partial (RED): the uretprobe/hazard override
    // flag + reason is durable report evidence, not just a stderr warning.
    #[test]
    fn durable_evidence_records_uretprobe_override() {
        let value = versioned_evidence(&evidence());
        assert!(
            value.get("uretprobe_override").is_some(),
            "missing uretprobe_override in durable evidence: {value}"
        );
    }

    // SYSPLAN residual F-01 (GREEN): the override serializes as the exact
    // flag plus the hazard reason, and the verdict ignores it (an accepted
    // risk is disclosed, not a gap).
    #[test]
    fn uretprobe_override_serializes_flag_and_reason_without_forcing_partial() {
        let mut ev = evidence();
        ev.uretprobe_override = Some(UretprobeOverride {
            flag: "--allow-uretprobe-on-confined-target",
            reason: "unproven kernel with an unreadable target".into(),
        });
        ev.verdict();
        assert_eq!(ev.completeness, "COMPLETE");
        let value = versioned_evidence(&ev);
        assert_eq!(
            value["uretprobe_override"]["flag"],
            "--allow-uretprobe-on-confined-target"
        );
        assert_eq!(
            value["uretprobe_override"]["reason"],
            "unproven kernel with an unreadable target"
        );
    }

    // SYSPLAN residual F-08 (GREEN): `profile_json` only accepts the
    // newtype, and the newtype carries exactly `versioned_evidence`.
    #[test]
    fn versioned_evidence_newtype_carries_the_versioned_shape() {
        let ev = evidence();
        let versioned = VersionedEvidence::wrap(&ev);
        assert_eq!(versioned.value(), &versioned_evidence(&ev));
        assert!(versioned.value().get("interface_selection").is_some());
        assert!(std::ptr::eq(versioned.evidence(), &ev));
    }

    // SYSPLAN residual F-26 (GREEN): the env snapshot records every known
    // switch with its active value, without touching the process env.
    #[test]
    fn env_snapshot_records_active_values_through_an_injected_getter() {
        let snap = snapshot_env(|name| match name {
            "P11SCOPE_BROAD_ADMIT" => Some("1".into()),
            _ => None,
        });
        assert_eq!(snap.len(), P11SCOPE_ENV_VARS.len());
        assert_eq!(snap[0].name, "P11SCOPE_BROAD_ADMIT");
        assert_eq!(snap[0].value.as_deref(), Some("1"));
        assert!(snap[0].effect.contains("broad provider admission"));
        assert_eq!(snap[1].name, "P11SCOPE_LOADER_ENV_SANITIZED");
        assert_eq!(snap[1].value, None);
    }

    // SYSPLAN residual F-15 (RED): the handed-back orphan PID is named in
    // machine-readable evidence, not dropped.
    #[test]
    fn durable_evidence_names_handoff_child_pid() {
        let value = versioned_evidence(&evidence());
        assert!(
            value.get("handoff_child_pid").is_some(),
            "missing handoff_child_pid in durable evidence: {value}"
        );
    }

    // SYSPLAN residual F-12 (RED): profile and metrics documents carry a
    // machine-readable lane discriminator.
    #[test]
    fn profile_and_metrics_documents_carry_lane_discriminator() {
        let profile = profile_json(
            &reports_fixture(),
            VersionedEvidence::wrap(&evidence()),
            &state_fixture(),
            &capture_fixture(),
        );
        assert_eq!(profile["lane"], "profile");
        let metrics = json(&reports_fixture(), &evidence(), &capture_fixture());
        assert_eq!(metrics["lane"], "metrics");
    }

    /// Human stdout/stderr text is plain ASCII: help, the concise and
    /// verbose inventory/profile/trace views, coverage, and error
    /// lines. Target-controlled data (paths, names) may legitimately
    /// be non-ASCII; every fixture here is ASCII, so any non-ASCII
    /// byte is p11scope's own vocabulary and fails.
    #[test]
    fn human_output_is_ascii_only() {
        fn assert_ascii(label: &str, text: &str) {
            if let Some((index, byte)) = text.bytes().enumerate().find(|(_, byte)| *byte > 127) {
                panic!("non-ASCII byte {byte:#x} at offset {index} in {label}: {text:?}");
            }
        }
        // Help: every topic plus the shared hint.
        for topic in [
            crate::cli::HelpTopic::Global,
            crate::cli::HelpTopic::Profile,
            crate::cli::HelpTopic::Trace,
            crate::cli::HelpTopic::Run,
            crate::cli::HelpTopic::Inspect,
            crate::cli::HelpTopic::Doctor,
            crate::cli::HelpTopic::Inventory,
            crate::cli::HelpTopic::InventoryDiff,
            crate::cli::HelpTopic::InventoryCbom,
        ] {
            assert_ascii("help", &topic.text());
        }
        assert_ascii("verbose hint", crate::cli::VERBOSE_HINT);
        // Inventory concise + verbose, with gap lines that exercise
        // the count marker, the tail truncation, and the coverage line.
        let mut harness = crate::discovery::inventory_workload::Harness::new(
            crate::discovery::caller_registry::RegistryLimits::default_limits(),
        )
        .unwrap();
        harness.stage_scale(&crate::discovery::inventory_workload::ScaleSpec {
            name: "ascii-scan",
            callers: 3,
            modules: 2,
            edges_per_caller: 2,
            endpoints_per_module: 4,
            first_pid: 70_000,
        });
        harness.commit();
        harness.advance(10);
        let mut presentation = crate::inventory_present::Presentation::capture(
            harness.coordinator(),
            "workload",
            1,
            2,
            1,
        );
        for (pid, subject) in [
            (
                11u32,
                "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so (deleted)",
            ),
            (12u32, "kernel threads"),
        ] {
            presentation.gaps.push(crate::inventory_present::GapView {
                caller: None,
                module: None,
                pid: Some(pid),
                subject: subject.into(),
                reason: "replaced on disk while running; not examined, calls not counted".into(),
                budget: None,
                repeats: 1,
            });
        }
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            assert_ascii(
                "inventory snapshot",
                &crate::inventory_present::render_snapshot_with_verbosity(&presentation, verbosity),
            );
        }
        assert_ascii(
            "truncation mark",
            crate::inventory_dashboard::TRUNCATION_MARK,
        );
        // Profile summaries + live frames, concise through quiet,
        // over PARTIAL evidence with module gaps.
        let reports = reports_fixture();
        let mut ev = evidence();
        ev.event_loss = 12;
        ev.semantic_unverified_slots = 68;
        ev.discovery.conflicts = 1;
        ev.discovery.modules_skipped.push(SkippedOut {
            name: "/opt/x.so".into(),
            reason: "capacity".into(),
        });
        ev.verdict();
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
            crate::cli::TextVerbosity::Quiet,
        ] {
            assert_ascii(
                "scope summary",
                &scope_summary_with_verbosity("system", &reports, &ev, verbosity),
            );
        }
        for verbosity in [
            crate::cli::TextVerbosity::Concise,
            crate::cli::TextVerbosity::Verbose,
        ] {
            assert_ascii(
                "live frame",
                &live_scoped_with_verbosity(
                    &reports,
                    &ev,
                    Duration::ZERO,
                    "/opt/p11.so (+1 more)",
                    "profile",
                    CapturePolicy::Allowlisted,
                    "system",
                    &BTreeMap::new(),
                    verbosity,
                ),
            );
        }
        // Trace header, one event line, and the tail lines.
        assert_ascii("trace header", crate::trace::identity_note());
        let event = p11scope_ebpf_common::Event {
            ts_ns: 1_000,
            duration_ns: 3_000,
            pid_tgid: (100u64 << 32) | 1,
            rv: 0,
            ..p11scope_ebpf_common::Event::default()
        };
        assert_ascii(
            "trace line",
            &crate::trace::format_line(&event, 0, "C_GetInfo", Some(7)),
        );
        assert_ascii(
            "trace lost",
            &crate::trace::lost_line(3).unwrap_or_default(),
        );
        assert_ascii("trace truncated", &crate::trace::truncated_line(100, true));
        assert_ascii(
            "trace capture",
            &crate::trace::capture_line(CapturePolicy::Allowlisted),
        );
        // Error lines.
        assert_ascii(
            "capacity error",
            &crate::capacity::inventory_endpoint_budget(Some(999_999)).unwrap_err(),
        );
        assert_ascii(
            "duration error",
            &crate::cli::parse_duration("bogus").unwrap_err(),
        );
    }

    fn large_reports(count: usize) -> Vec<SlotReport> {
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut row = report(&format!("C_Sign{i:05}"), 100 + i as u64, 0, false);
            row.total_ns = 1_000 + i as u64;
            row.max_ns = 100;
            row.rv_counts.insert(0, 90 + i as u64);
            row.rv_counts.insert(5, 10);
            out.push(row);
        }
        out
    }

    fn large_state(mechanisms: u64) -> crate::semantics::State {
        let mut state =
            crate::semantics::State::with_policy(&init_plan(), CapturePolicy::Allowlisted);
        for id in 0..mechanisms {
            let event = init_event(0, 0x1000 + id, shape::NONE, 0, 0, 0);
            state.observe(&event);
        }
        state
    }

    fn large_evidence(skipped: usize) -> Evidence {
        let mut ev = evidence();
        ev.skipped = (0..skipped)
            .map(|i| SkippedOut {
                name: format!("skipped-{i:05}"),
                reason: format!("reason-{i:05}"),
            })
            .collect();
        ev.aliased = (0..100)
            .map(|i| vec![format!("alias-{i}"), format!("target-{i}")])
            .collect();
        ev.surfaces = vec![ok_surface(); 50];
        ev.verdict();
        ev
    }

    fn large_evidence_many_modules(skipped: usize, modules: usize) -> Evidence {
        let mut ev = large_evidence(skipped);
        ev.discovery.modules = (0..modules)
            .map(|i| {
                let mut module = discovered_fixture();
                module.id = ModuleId(i as u32);
                module.ino = 10_000 + i as u64;
                module.path = format!("/opt/peak-mod-{i:05}.so");
                module
            })
            .collect();
        ev.verdict();
        ev
    }

    /// B2 step 1: the production streamer serializes the same bytes its
    /// materialized value does, at both seal sites, both snapshot arms at
    /// the early site, on small and large fixtures, healthy and rescue.
    /// `to_value` collects through a sorted map, so a key-order or
    /// delivery-position bug in `Serialize` shows as a byte mismatch.
    /// RED before the streaming writer exists.
    #[test]
    fn streamed_report_is_byte_identical() {
        use crate::metrics::ConsumerFixture;
        use crate::metrics::selected_detail_driver::SelectionLedger;
        let mut fixture = ConsumerFixture::new();
        let snapshot_with_collection = fixture
            .fresh(CounterMode::Counts, 1, 5, None)
            .expect("counter fixture yields a snapshot");
        assert!(
            snapshot_with_collection.counter_collection().is_some(),
            "the Some arm must actually run the counter transform"
        );
        assert!(
            snapshot_with_collection.legacy_collection().is_none(),
            "counter snapshots carry no legacy gaps; the legacy arm below covers that transform"
        );
        // A legacy snapshot with non-clean gaps, so `with_legacy_snapshot`
        // is not a no-op in every arm (counter snapshots never carry
        // legacy gaps, including the BankGaps fault).
        let legacy_snapshot = crate::metrics::CaptureSnapshot::degraded_legacy(
            "legacy_slots",
            "twin legacy gaps".to_string(),
        );
        assert!(
            legacy_snapshot.legacy_collection().is_some(),
            "the legacy arm must actually run the legacy transform"
        );
        let ledger = SelectionLedger::new();
        let small_reports = reports_fixture();
        let small_state = state_fixture();
        let small_ev = {
            let mut ev = evidence();
            ev.verdict();
            ev
        };
        let large_reports = large_reports(500);
        let large_state = large_state(200);
        let large_ev = large_evidence(500);
        let capture = capture_fixture();
        for (label, reports, state, ev) in [
            ("profile-small", &small_reports, &small_state, &small_ev),
            ("profile-large", &large_reports, &large_state, &large_ev),
        ] {
            for (arm, snapshot_opt, ledger_opt) in [
                ("early-none", None, None),
                ("early-some", Some(&snapshot_with_collection), None),
                (
                    "main-ledger",
                    Some(&snapshot_with_collection),
                    Some(&ledger),
                ),
                ("legacy-gaps", Some(&legacy_snapshot), None),
            ] {
                let base = VersionedEvidence::wrap(ev).into_value();
                let envelope = super::evidence_envelope(base, snapshot_opt, ledger_opt);
                let streamed = super::StreamedProfileReport::new(
                    reports, ev, &envelope, state, &capture, None, false,
                );
                let materialized =
                    serde_json::to_value(&streamed).expect("the profile streamer materializes");
                if arm == "legacy-gaps" {
                    assert!(
                        materialized["evidence"].get("legacy_collection").is_some(),
                        "{label}/{arm}: the legacy transform must run"
                    );
                    assert!(
                        materialized["evidence"].get("counter_collection").is_none(),
                        "{label}/{arm}: a legacy snapshot carries no counter collection"
                    );
                }
                if snapshot_opt.is_some_and(|snapshot| snapshot.counter_collection().is_some()) {
                    assert!(
                        materialized["evidence"].get("counter_collection").is_some(),
                        "{label}/{arm}: the counter transform must run"
                    );
                }
                if ledger_opt.is_some() {
                    assert!(
                        materialized["evidence"].get("selected_detail").is_some(),
                        "{label}/{arm}: the ledger transform must run"
                    );
                }
                let mut materialized_bytes = Vec::new();
                serde_json::to_writer_pretty(&mut materialized_bytes, &materialized).unwrap();
                let mut streamed_bytes = Vec::new();
                serde_json::to_writer_pretty(&mut streamed_bytes, &streamed).unwrap();
                assert_eq!(
                    streamed_bytes, materialized_bytes,
                    "{label}/{arm}: streamed bytes must equal materialized bytes"
                );
            }
        }
        for (label, reports, ev) in [
            ("metrics-small", &small_reports, &small_ev),
            ("metrics-large", &large_reports, &large_ev),
        ] {
            for (arm, snapshot_opt, ledger_opt) in [
                ("early-none", None, None),
                ("early-some", Some(&snapshot_with_collection), None),
                (
                    "main-ledger",
                    Some(&snapshot_with_collection),
                    Some(&ledger),
                ),
                ("legacy-gaps", Some(&legacy_snapshot), None),
            ] {
                let envelope = super::evidence_envelope(
                    super::metrics_evidence_base_value(ev),
                    snapshot_opt,
                    ledger_opt,
                );
                let streamed = super::StreamedMetricsReport::new(
                    reports, ev, &envelope, &capture, None, false,
                );
                let materialized =
                    serde_json::to_value(&streamed).expect("the metrics streamer materializes");
                if arm == "legacy-gaps" {
                    assert!(
                        materialized["evidence"].get("legacy_collection").is_some(),
                        "{label}/{arm}: the legacy transform must run"
                    );
                }
                let mut materialized_bytes = Vec::new();
                serde_json::to_writer_pretty(&mut materialized_bytes, &materialized).unwrap();
                let mut streamed_bytes = Vec::new();
                serde_json::to_writer_pretty(&mut streamed_bytes, &streamed).unwrap();
                assert_eq!(
                    streamed_bytes, materialized_bytes,
                    "{label}/{arm}: streamed bytes must equal materialized bytes"
                );
            }
        }
        // Rescue (compact + delivery): the fallback streamer carries the
        // mark in sorted position. One large case per lane, with and
        // without the ledger (the main seal without `--select-endpoint`
        // passes `None` there).
        let delivery = serde_json::json!({
            "rescued_after_output_failure": "/tmp/observed.json",
            "output_error": "simulated disk-full on -o write",
        });
        for (label, ledger_opt) in [
            ("profile-large rescue", Some(&ledger)),
            ("profile-large rescue without ledger", None),
        ] {
            let base = VersionedEvidence::wrap(&large_ev).into_value();
            let envelope =
                super::evidence_envelope(base, Some(&snapshot_with_collection), ledger_opt);
            let streamed = super::StreamedProfileReport::new(
                &large_reports,
                &large_ev,
                &envelope,
                &large_state,
                &capture,
                Some(delivery.clone()),
                false,
            );
            let materialized =
                serde_json::to_value(&streamed).expect("the profile rescue materializes");
            assert!(
                materialized.get("delivery").is_some(),
                "{label}: the rescue must carry delivery"
            );
            assert!(
                materialized["evidence"].get("counter_collection").is_some(),
                "{label}: the rescue must run the counter transform"
            );
            assert_eq!(
                materialized["evidence"].get("selected_detail").is_some(),
                ledger_opt.is_some(),
                "{label}: selected_detail follows the ledger option"
            );
            let mut materialized_bytes = Vec::new();
            serde_json::to_writer(&mut materialized_bytes, &materialized).unwrap();
            let mut streamed_bytes = Vec::new();
            serde_json::to_writer(&mut streamed_bytes, &streamed).unwrap();
            assert_eq!(
                streamed_bytes, materialized_bytes,
                "{label}: streamed bytes must equal materialized bytes"
            );
            // Delivery sorts third, between `cgroups` and `evidence`.
            let text = String::from_utf8(streamed_bytes).expect("rescue bytes are UTF-8");
            let cgroups = text.find("\"cgroups\"").expect("rescue carries cgroups");
            let marked = text.find("\"delivery\"").expect("rescue carries delivery");
            let evidence = text.find("\"evidence\"").expect("rescue carries evidence");
            assert!(
                cgroups < marked && marked < evidence,
                "{label}: delivery must sort between cgroups and evidence"
            );
        }
        for (label, ledger_opt) in [
            ("metrics-large rescue", Some(&ledger)),
            ("metrics-large rescue without ledger", None),
        ] {
            let envelope = super::evidence_envelope(
                super::metrics_evidence_base_value(&large_ev),
                Some(&snapshot_with_collection),
                ledger_opt,
            );
            let streamed = super::StreamedMetricsReport::new(
                &large_reports,
                &large_ev,
                &envelope,
                &capture,
                Some(delivery.clone()),
                false,
            );
            let materialized =
                serde_json::to_value(&streamed).expect("the metrics rescue materializes");
            assert!(
                materialized.get("delivery").is_some(),
                "{label}: the rescue must carry delivery"
            );
            assert!(
                materialized["evidence"].get("counter_collection").is_some(),
                "{label}: the rescue must run the counter transform"
            );
            assert_eq!(
                materialized["evidence"].get("selected_detail").is_some(),
                ledger_opt.is_some(),
                "{label}: selected_detail follows the ledger option"
            );
            let mut materialized_bytes = Vec::new();
            serde_json::to_writer(&mut materialized_bytes, &materialized).unwrap();
            let mut streamed_bytes = Vec::new();
            serde_json::to_writer(&mut streamed_bytes, &streamed).unwrap();
            assert_eq!(
                streamed_bytes, materialized_bytes,
                "{label}: streamed bytes must equal materialized bytes"
            );
            // Delivery sorts second, between `capture` and `evidence`.
            let text = String::from_utf8(streamed_bytes).expect("rescue bytes are UTF-8");
            let capture_pos = text.find("\"capture\"").expect("rescue carries capture");
            let marked = text.find("\"delivery\"").expect("rescue carries delivery");
            let evidence = text.find("\"evidence\"").expect("rescue carries evidence");
            assert!(
                capture_pos < marked && marked < evidence,
                "{label}: delivery must sort between capture and evidence"
            );
        }
    }

    /// The section key tables are byte-sorted and match the report key
    /// sets exactly (11 profile, 6 metrics). The twin above would catch a
    /// misorder as a byte mismatch; this names the table directly.
    #[test]
    fn section_key_tables_are_sorted() {
        let profile: Vec<&str> = super::PROFILE_KEYS_SORTED
            .iter()
            .map(|key| key.as_str())
            .collect();
        assert_eq!(
            profile,
            [
                "capture",
                "cgroups",
                "evidence",
                "functions",
                "lane",
                "layer_totals",
                "logins",
                "mechanisms",
                "schema",
                "sessions",
                "templates",
            ]
        );
        let mut sorted = profile.clone();
        sorted.sort_unstable();
        assert_eq!(profile, sorted, "the profile key table must be sorted");
        let metrics: Vec<&str> = super::METRICS_KEYS_SORTED
            .iter()
            .map(|key| key.as_str())
            .collect();
        assert_eq!(
            metrics,
            [
                "capture",
                "evidence",
                "functions",
                "lane",
                "layer_totals",
                "schema",
            ]
        );
        let mut sorted = metrics.clone();
        sorted.sort_unstable();
        assert_eq!(metrics, sorted, "the metrics key table must be sorted");
    }

    /// The R5 section walk runs only when the streamer is built to
    /// measure: with `measure: false` the default path pays no tree
    /// walk and `largest_section_bytes` stays zero after serializing,
    /// while `measure: true` records a largest section in both lanes
    /// (non-vacuous: every value costs at least one node).
    #[test]
    fn streamers_skip_the_section_walk_unless_measuring() {
        let reports = reports_fixture();
        let state = state_fixture();
        let mut ev = evidence();
        ev.verdict();
        let capture = capture_fixture();
        for measure in [false, true] {
            let envelope =
                super::evidence_envelope(VersionedEvidence::wrap(&ev).into_value(), None, None);
            let streamed = super::StreamedProfileReport::new(
                &reports, &ev, &envelope, &state, &capture, None, measure,
            );
            let bytes = serde_json::to_vec(&streamed).expect("the profile streamer serializes");
            assert!(!bytes.is_empty(), "measure={measure}: must serialize");
            if measure {
                assert!(
                    streamed.largest_section_bytes() > 0,
                    "measure=true must record a largest profile section"
                );
            } else {
                assert_eq!(
                    streamed.largest_section_bytes(),
                    0,
                    "measure=false must skip the profile section walk"
                );
            }
        }
        for measure in [false, true] {
            let envelope =
                super::evidence_envelope(super::metrics_evidence_base_value(&ev), None, None);
            let streamed = super::StreamedMetricsReport::new(
                &reports, &ev, &envelope, &capture, None, measure,
            );
            let bytes = serde_json::to_vec(&streamed).expect("the metrics streamer serializes");
            assert!(!bytes.is_empty(), "measure={measure}: must serialize");
            if measure {
                assert!(
                    streamed.largest_section_bytes() > 0,
                    "measure=true must record a largest metrics section"
                );
            } else {
                assert_eq!(
                    streamed.largest_section_bytes(),
                    0,
                    "measure=false must skip the metrics section walk"
                );
            }
        }
    }

    /// B2 step 3: render adds at most one large section plus the evidence
    /// envelope over resident. Interim bound: the envelope carries the
    /// skipped/surfaces/aliased lists and is bounded only after B3. Two
    /// halves: a tight allocator-peak bound on a moderate fixture for both
    /// lanes (the envelope build peaks at its live bytes plus a small
    /// constant, so no hidden copy; the streamed peak is envelope live
    /// plus the largest section peak plus a small constant; the tree peak
    /// must violate that bound for non-vacuity), and an R5 definition pin
    /// on the large fixture for both lanes (the recorded envelope plus
    /// largest section wins over the tree by a pinned margin; not an
    /// allocator peak — the large shape exceeds the tracker's block
    /// limit, and its live spike is measured in B4).
    #[test]
    fn report_render_peak_stays_section_bounded() {
        use crate::metrics::ConsumerFixture;
        use crate::metrics::selected_detail_driver::SelectionLedger;
        use std::io::Write;
        struct CountingWriter {
            bytes: u64,
        }
        impl Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.bytes += buf.len() as u64;
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // Tight allocator-peak bound (no fixed slack): every part is
        // measured with the same allocator probe. The envelope build must
        // not hide a copy (its peak is its live bytes plus a small
        // constant), and streaming must hold at most the envelope plus one
        // section (its peak is envelope live plus the largest section peak
        // plus a small constant). The small constant covers map nodes,
        // formatter temps and the forwarding set — never a hidden evidence
        // copy, which would add the whole envelope again.
        const SMALL: u64 = 16 * 1024;
        let mut fixture = ConsumerFixture::new();
        let snapshot = fixture
            .fresh(CounterMode::Counts, 1, 5, None)
            .expect("counter fixture yields a snapshot");
        let ledger = SelectionLedger::new();
        // Allocator-peak half (both lanes, moderate fixture): sized to stay
        // under the peak tracker's 8192-block limit. Larger fixtures go
        // incomplete here; their win rides the estimate half below, which
        // has no block limit.
        let reports = large_reports(50);
        let state = large_state(25);
        let ev = large_evidence(50);
        let capture = capture_fixture();
        // Profile lane.
        {
            // Envelope build: the versioned value is built inside the
            // probe, so a hidden clone shows as peak far above live.
            let (envelope, envelope_peak) = crate::test_alloc::requested_peak_during(|| {
                super::evidence_envelope(
                    VersionedEvidence::wrap(&ev).into_value(),
                    Some(&snapshot),
                    Some(&ledger),
                )
            });
            assert!(
                !envelope_peak.incomplete,
                "profile envelope peak report must be complete"
            );
            let envelope_live = envelope_peak.live_bytes as u64;
            assert!(
                envelope_live > 0,
                "profile envelope must hold live bytes (non-vacuous)"
            );
            drop(envelope);
            assert!(
                envelope_peak.peak_bytes as u64 <= envelope_live.saturating_add(SMALL),
                "profile envelope build must not hide a copy: peak={} live={} small={}",
                envelope_peak.peak_bytes,
                envelope_live,
                SMALL,
            );
            // Largest section peak: build and serialize each non-evidence
            // section on its own.
            let forwarding = super::forwarding_module_ids(&ev, &reports);
            let mut largest_section_peak = 0u64;
            for key in super::PROFILE_KEYS_SORTED {
                let super::ProfileKey::Section(section) = key else {
                    continue;
                };
                let (_, section_peak) = crate::test_alloc::requested_peak_during(|| {
                    let value = super::profile_section_value(
                        *section,
                        &reports,
                        &ev,
                        &state,
                        &capture,
                        &forwarding,
                    );
                    let mut writer = CountingWriter { bytes: 0 };
                    serde_json::to_writer(&mut writer, &value).unwrap();
                    writer.bytes
                });
                assert!(
                    !section_peak.incomplete,
                    "profile section {} peak report must be complete",
                    section.as_str(),
                );
                assert_eq!(
                    (section_peak.live_bytes, section_peak.live_blocks),
                    (0, 0),
                    "profile section {} probe must not leak",
                    section.as_str(),
                );
                largest_section_peak = largest_section_peak.max(section_peak.peak_bytes as u64);
            }
            assert!(
                largest_section_peak > 0,
                "profile must have a non-empty largest section (non-vacuous)"
            );
            let section_bound = envelope_live
                .saturating_add(largest_section_peak)
                .saturating_add(SMALL);
            let (tree_bytes, tree_peak) = crate::test_alloc::requested_peak_during(|| {
                let mut tree =
                    profile_json(&reports, VersionedEvidence::wrap(&ev), &state, &capture);
                tree = with_counter_snapshot(tree, &snapshot);
                tree = with_legacy_snapshot(tree, &snapshot);
                tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
                let mut writer = CountingWriter { bytes: 0 };
                serde_json::to_writer_pretty(&mut writer, &tree).unwrap();
                writer.bytes
            });
            assert!(tree_bytes > 0, "profile tree serialization must run");
            assert!(
                !tree_peak.incomplete,
                "profile tree peak report must be complete"
            );
            assert_eq!(
                (tree_peak.live_bytes, tree_peak.live_blocks),
                (0, 0),
                "profile tree probe must not leak"
            );
            assert!(
                tree_peak.peak_bytes as u64 > section_bound,
                "profile tree must violate the section bound (non-vacuous): tree_peak={} bound={} envelope_live={} largest_section={} small={}",
                tree_peak.peak_bytes,
                section_bound,
                envelope_live,
                largest_section_peak,
                SMALL,
            );
            let (streamed_bytes, streamed_peak) = crate::test_alloc::requested_peak_during(|| {
                let envelope = super::evidence_envelope(
                    VersionedEvidence::wrap(&ev).into_value(),
                    Some(&snapshot),
                    Some(&ledger),
                );
                let streamed = super::StreamedProfileReport::new(
                    &reports, &ev, &envelope, &state, &capture, None, false,
                );
                let mut writer = CountingWriter { bytes: 0 };
                serde_json::to_writer_pretty(&mut writer, &streamed).unwrap();
                writer.bytes
            });
            assert!(
                streamed_bytes > 0,
                "profile streamed serialization must run"
            );
            assert_eq!(
                streamed_bytes, tree_bytes,
                "profile streamed must emit the same byte count as the tree"
            );
            assert!(
                !streamed_peak.incomplete,
                "profile streamed peak report must be complete"
            );
            assert_eq!(
                (streamed_peak.live_bytes, streamed_peak.live_blocks),
                (0, 0),
                "profile streamed probe must not leak"
            );
            assert!(
                streamed_peak.peak_bytes as u64 <= section_bound,
                "profile streamed must stay section-bounded: streamed_peak={} bound={} envelope_live={} largest_section={} small={} tree_peak={}",
                streamed_peak.peak_bytes,
                section_bound,
                envelope_live,
                largest_section_peak,
                SMALL,
                tree_peak.peak_bytes,
            );
        }
        // Metrics lane: the same tight bound on its envelope and stream.
        {
            let (envelope, envelope_peak) = crate::test_alloc::requested_peak_during(|| {
                super::evidence_envelope(
                    super::metrics_evidence_base_value(&ev),
                    Some(&snapshot),
                    Some(&ledger),
                )
            });
            assert!(
                !envelope_peak.incomplete,
                "metrics envelope peak report must be complete"
            );
            let envelope_live = envelope_peak.live_bytes as u64;
            assert!(
                envelope_live > 0,
                "metrics envelope must hold live bytes (non-vacuous)"
            );
            drop(envelope);
            assert!(
                envelope_peak.peak_bytes as u64 <= envelope_live.saturating_add(SMALL),
                "metrics envelope build must not hide a copy: peak={} live={} small={}",
                envelope_peak.peak_bytes,
                envelope_live,
                SMALL,
            );
            let forwarding = super::forwarding_module_ids(&ev, &reports);
            let mut largest_section_peak = 0u64;
            for key in super::METRICS_KEYS_SORTED {
                let super::MetricsKey::Section(section) = key else {
                    continue;
                };
                let (_, section_peak) = crate::test_alloc::requested_peak_during(|| {
                    let value = super::metrics_section_value(
                        *section,
                        &reports,
                        &ev,
                        &capture,
                        &forwarding,
                    );
                    let mut writer = CountingWriter { bytes: 0 };
                    serde_json::to_writer(&mut writer, &value).unwrap();
                    writer.bytes
                });
                assert!(
                    !section_peak.incomplete,
                    "metrics section {} peak report must be complete",
                    section.as_str(),
                );
                assert_eq!(
                    (section_peak.live_bytes, section_peak.live_blocks),
                    (0, 0),
                    "metrics section {} probe must not leak",
                    section.as_str(),
                );
                largest_section_peak = largest_section_peak.max(section_peak.peak_bytes as u64);
            }
            assert!(
                largest_section_peak > 0,
                "metrics must have a non-empty largest section (non-vacuous)"
            );
            let section_bound = envelope_live
                .saturating_add(largest_section_peak)
                .saturating_add(SMALL);
            let (tree_bytes, tree_peak) = crate::test_alloc::requested_peak_during(|| {
                let mut tree = json(&reports, &ev, &capture);
                tree = with_counter_snapshot(tree, &snapshot);
                tree = with_legacy_snapshot(tree, &snapshot);
                tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
                let mut writer = CountingWriter { bytes: 0 };
                serde_json::to_writer_pretty(&mut writer, &tree).unwrap();
                writer.bytes
            });
            assert!(tree_bytes > 0, "metrics tree serialization must run");
            assert!(
                !tree_peak.incomplete,
                "metrics tree peak report must be complete"
            );
            assert_eq!(
                (tree_peak.live_bytes, tree_peak.live_blocks),
                (0, 0),
                "metrics tree probe must not leak"
            );
            assert!(
                tree_peak.peak_bytes as u64 > section_bound,
                "metrics tree must violate the section bound (non-vacuous): tree_peak={} bound={} envelope_live={} largest_section={} small={}",
                tree_peak.peak_bytes,
                section_bound,
                envelope_live,
                largest_section_peak,
                SMALL,
            );
            let (streamed_bytes, streamed_peak) = crate::test_alloc::requested_peak_during(|| {
                let envelope = super::evidence_envelope(
                    super::metrics_evidence_base_value(&ev),
                    Some(&snapshot),
                    Some(&ledger),
                );
                let streamed = super::StreamedMetricsReport::new(
                    &reports, &ev, &envelope, &capture, None, false,
                );
                let mut writer = CountingWriter { bytes: 0 };
                serde_json::to_writer_pretty(&mut writer, &streamed).unwrap();
                writer.bytes
            });
            assert!(
                streamed_bytes > 0,
                "metrics streamed serialization must run"
            );
            assert_eq!(
                streamed_bytes, tree_bytes,
                "metrics streamed must emit the same byte count as the tree"
            );
            assert!(
                !streamed_peak.incomplete,
                "metrics streamed peak report must be complete"
            );
            assert_eq!(
                (streamed_peak.live_bytes, streamed_peak.live_blocks),
                (0, 0),
                "metrics streamed probe must not leak"
            );
            assert!(
                streamed_peak.peak_bytes as u64 <= section_bound,
                "metrics streamed must stay section-bounded: streamed_peak={} bound={} envelope_live={} largest_section={} small={} tree_peak={}",
                streamed_peak.peak_bytes,
                section_bound,
                envelope_live,
                largest_section_peak,
                SMALL,
                tree_peak.peak_bytes,
            );
        }
        // R5 definition pin (both lanes, large fixture, no peak
        // tracker): this half pins how R5 is defined — the envelope plus
        // the largest section, both in `json_value_bytes` units, with the
        // largest section taken from the production streamer's own
        // recording during serialization — not an allocator peak (the
        // large shape exceeds the peak tracker's block limit; its live
        // spike is measured in B4). The fixture stays at 500/200/500 like
        // the byte-diff twin, with many discovery modules so the capture
        // section joins functions and mechanisms as a third large. The win
        // is the tree estimate minus the recorded R5; thresholds sit far
        // below the measured win (see failure text for actuals).
        {
            let big_reports = large_reports(500);
            let big_state = large_state(200);
            let big_ev = large_evidence_many_modules(500, 200);
            let mut tree = profile_json(
                &big_reports,
                VersionedEvidence::wrap(&big_ev),
                &big_state,
                &capture,
            );
            tree = with_counter_snapshot(tree, &snapshot);
            tree = with_legacy_snapshot(tree, &snapshot);
            tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
            let tree_estimate = crate::memory_counters::json_value_bytes(&tree);
            let envelope = super::evidence_envelope(
                VersionedEvidence::wrap(&big_ev).into_value(),
                Some(&snapshot),
                Some(&ledger),
            );
            let streamer = super::StreamedProfileReport::new(
                &big_reports,
                &big_ev,
                &envelope,
                &big_state,
                &capture,
                None,
                true,
            );
            let mut writer = CountingWriter { bytes: 0 };
            serde_json::to_writer_pretty(&mut writer, &streamer).unwrap();
            assert!(writer.bytes > 0, "profile R5 pin must serialize");
            let largest = streamer.largest_section_bytes();
            assert!(
                largest > 0,
                "profile R5 pin must record a largest section (non-vacuous)"
            );
            let r5 = crate::memory_counters::json_value_bytes(&envelope).saturating_add(largest);
            assert!(
                tree_estimate > r5.saturating_add(100 * 1024),
                "profile R5 win must exceed 100 KiB: tree={} r5={}",
                tree_estimate,
                r5,
            );
        }
        {
            let big_reports = large_reports(500);
            let big_ev = large_evidence_many_modules(500, 200);
            let mut tree = json(&big_reports, &big_ev, &capture);
            tree = with_counter_snapshot(tree, &snapshot);
            tree = with_legacy_snapshot(tree, &snapshot);
            tree = crate::metrics::selected_detail_driver::with_selected_detail(tree, &ledger);
            let tree_estimate = crate::memory_counters::json_value_bytes(&tree);
            let envelope = super::evidence_envelope(
                super::metrics_evidence_base_value(&big_ev),
                Some(&snapshot),
                Some(&ledger),
            );
            let streamer = super::StreamedMetricsReport::new(
                &big_reports,
                &big_ev,
                &envelope,
                &capture,
                None,
                true,
            );
            let mut writer = CountingWriter { bytes: 0 };
            serde_json::to_writer_pretty(&mut writer, &streamer).unwrap();
            assert!(writer.bytes > 0, "metrics R5 pin must serialize");
            let largest = streamer.largest_section_bytes();
            assert!(
                largest > 0,
                "metrics R5 pin must record a largest section (non-vacuous)"
            );
            let r5 = crate::memory_counters::json_value_bytes(&envelope).saturating_add(largest);
            assert!(
                tree_estimate > r5.saturating_add(20 * 1024),
                "metrics R5 win must exceed 20 KiB: tree={} r5={}",
                tree_estimate,
                r5,
            );
        }
    }
    fn nullable_check_pair(name: &str, value: &serde_json::Value) {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/nullable-pairs");
        let path = dir.join(format!("{name}.json"));
        let text = serde_json::to_string_pretty(value).expect("pair serializes") + "\n";
        if std::env::var("BLESS").is_ok() {
            std::fs::create_dir_all(&dir).expect("fixture dir");
            std::fs::write(&path, &text).expect("write fixture");
        } else {
            let committed = std::fs::read_to_string(&path)
                .expect("committed fixture exists; BLESS=1 to create");
            assert_eq!(
                committed, text,
                "fixture drift for {name}; re-bless with BLESS=1"
            );
        }
    }

    fn nullable_evidence_none() -> Evidence {
        use p11scope_manifest::manifest::{
            SelectionNameClass as Name, SelectionVersionClass as Version,
        };
        let mut ev = evidence();
        // evidence() carries unit-test placeholders here; use production
        // values (verdict "PARTIAL", the fixed 64 KiB terminal bound).
        ev.completeness = "PARTIAL";
        ev.scheduling.terminal_drain_bound = 65536;
        // Unknown ring accounts: both subsections omit their keys.
        ev.ring_accounting = super::RingAccountingEvidence::unknown();
        ev.p11scope_env = snapshot_env(|_| None);
        ev.interface_selection.tuples = vec![SelectionTuple {
            module: 0,
            request: SelectionRequest {
                name: Name::ExactStandard,
                version: Version::V3_0,
                flags: 0,
            },
            rv: 1,
            result: None,
            table_match: false,
            inventory_matches: vec![],
            authority: SelectionAuthority::None,
            count: 1,
        }];
        ev.scheduling.resource.start = Default::default();
        ev.scheduling.resource.readiness = Default::default();
        ev.scheduling.resource.end = Default::default();
        ev.scheduling.resource.last_periodic = Default::default();
        ev.scheduling.resource.max_rss_kb = None;
        ev
    }

    fn nullable_evidence_some() -> Evidence {
        use p11scope_manifest::manifest::{
            SelectionNameClass as Name, SelectionVersionClass as Version,
        };
        let mut ev = evidence();
        ev.completeness = "COMPLETE";
        ev.scheduling.terminal_drain_bound = 65536;
        ev.p11scope_env = snapshot_env(|_| Some("1".to_string()));
        let exact = SelectionRequest {
            name: Name::ExactStandard,
            version: Version::V3_0,
            flags: 0,
        };
        ev.interface_selection.tuples = vec![SelectionTuple {
            module: 0,
            request: exact,
            rv: 0,
            result: Some(exact),
            table_match: true,
            inventory_matches: vec![SelectionMatch {
                surface: 0,
                name_agrees: true,
                version_agrees: true,
            }],
            authority: SelectionAuthority::Inventory,
            count: 1,
        }];
        for sample in [
            &mut ev.scheduling.resource.start,
            &mut ev.scheduling.resource.readiness,
            &mut ev.scheduling.resource.end,
            &mut ev.scheduling.resource.last_periodic,
        ] {
            sample.utime_ms = Some(11);
            sample.stime_ms = Some(7);
            sample.rss_kb = Some(1024);
            sample.read_bytes = Some(4096);
            sample.write_bytes = Some(2048);
        }
        ev.scheduling.resource.max_rss_kb = Some(2048);
        ev.attach_gap_ms = Some(3);
        ev.handoff_child_pid = Some(4242);
        ev
    }

    fn nullable_caller_none() -> CaptureCaller {
        CaptureCaller {
            exe: None,
            exe_unknown_reason: Some("fixture: exe unreadable"),
            exe_id: None,
            exec_to_exe: None,
        }
    }

    fn nullable_caller_some(exec_to_exe: Option<String>) -> CaptureCaller {
        CaptureCaller {
            exe: Some("/opt/target/harness".to_string()),
            exe_unknown_reason: None,
            exe_id: Some((8, 42)),
            exec_to_exe,
        }
    }

    // Nullable-pairs snapshot/ledger arms, rendered through the
    // production streamer + envelope path exactly as the seal sites
    // build documents: evidence_envelope(base, snapshot, ledger)
    // under StreamedProfileReport / StreamedMetricsReport,
    // materialized with to_value. profile_json/json() are this path
    // with (None, None); every arm shares these helpers so the none
    // arms cannot drift from the snapshot arms.
    fn nullable_streamed_profile(
        reports: &[crate::metrics::SlotReport],
        ev: &Evidence,
        state: &crate::semantics::State,
        capture: &CaptureMeta,
        snapshot_opt: Option<&crate::metrics::CaptureSnapshot>,
        ledger_opt: Option<&crate::metrics::selected_detail_driver::SelectionLedger>,
    ) -> serde_json::Value {
        let versioned = VersionedEvidence::wrap(ev);
        let base = versioned.evidence();
        let envelope = super::evidence_envelope(versioned.into_value(), snapshot_opt, ledger_opt);
        let streamer = super::StreamedProfileReport::new(
            reports, base, &envelope, state, capture, None, false,
        );
        serde_json::to_value(&streamer).expect("the profile streamer serializes to a value")
    }

    fn nullable_streamed_metrics(
        reports: &[crate::metrics::SlotReport],
        ev: &Evidence,
        capture: &CaptureMeta,
        snapshot_opt: Option<&crate::metrics::CaptureSnapshot>,
        ledger_opt: Option<&crate::metrics::selected_detail_driver::SelectionLedger>,
    ) -> serde_json::Value {
        let envelope = super::evidence_envelope(
            super::metrics_evidence_base_value(ev),
            snapshot_opt,
            ledger_opt,
        );
        let streamer =
            super::StreamedMetricsReport::new(reports, ev, &envelope, capture, None, false);
        serde_json::to_value(&streamer).expect("the metrics streamer serializes to a value")
    }

    // The snapshot mode matches the rows' mode: the counter mode is
    // capture-wide, so a snapshot arm with mixed modes is a document
    // the producer can never emit (the schema's latency conditionals
    // pin every row's latency shape to the collection mode).
    fn nullable_fresh_snapshot(mode: CounterMode) -> crate::metrics::CaptureSnapshot {
        let mut fixture = crate::metrics::ConsumerFixture::new();
        fixture
            .fresh(mode, 1, 5, None)
            .expect("counter fixture yields a snapshot")
    }

    fn nullable_stale_snapshot() -> crate::metrics::CaptureSnapshot {
        // A faulted re-read at the same generation: the last read went
        // stale, so health renders null, and the partial read carries
        // named bank gaps (see
        // counter_bank_gaps_publish_partial_with_named_counts).
        let mut fixture = crate::metrics::ConsumerFixture::new();
        fixture
            .fresh(CounterMode::Counts, 1, 5, None)
            .expect("counter fixture yields a snapshot");
        fixture
            .fresh(
                CounterMode::Counts,
                1,
                9,
                Some(crate::metrics::ConsumerFault::BankGaps),
            )
            .expect("faulted re-read yields a stale snapshot")
    }

    fn nullable_legacy_snapshot() -> crate::metrics::CaptureSnapshot {
        crate::metrics::CaptureSnapshot::degraded_legacy(
            "legacy_slots",
            "fixture legacy gaps".to_string(),
        )
    }

    // Selected-detail ledgers come from the shared K0 fixture
    // builders (the same healthy/refused windows the K0 tests
    // construct): selection plus aggregate/detail on a clean close,
    // a bare refused selection otherwise. Production K0 records no
    // window events and joins no lineage.
    fn nullable_k0_ledger(
        mode: CounterMode,
    ) -> crate::metrics::selected_detail_driver::SelectionLedger {
        crate::metrics::selected_detail_driver::k0_fixtures::k0_healthy_ledger(mode)
    }

    fn nullable_k0_refused_ledger() -> crate::metrics::selected_detail_driver::SelectionLedger {
        crate::metrics::selected_detail_driver::k0_fixtures::k0_refused_ledger()
    }

    fn nullable_k0_selection(document: &serde_json::Value) -> &serde_json::Value {
        document["evidence"]["selected_detail"]
            .get("selection")
            .expect("a passed ledger always records its selection attempt")
    }

    #[test]
    fn profile_none_pair() {
        // Profile rows come from legacy reads, which are always
        // latency-mode; null latency lives in the metrics counter
        // arms instead.
        let mut rows = reports_fixture();
        rows[0].module = None;
        let mut second = report("C_Verify", 1, 0, false);
        second.target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: None,
        });
        rows.push(second);
        for row in &mut rows {
            row.mode = CounterMode::Latency;
        }
        let mut capture = capture_fixture();
        capture.caller = Some(nullable_caller_none());
        let ev = nullable_evidence_none();
        let document =
            nullable_streamed_profile(&rows, &ev, &state_fixture(), &capture, None, None);
        assert!(
            document["functions"][0]["latency_ns"].is_object(),
            "legacy profile rows render latency objects"
        );
        assert!(
            document["capture"]["caller"]["exe"].is_null(),
            "unreadable exe renders null"
        );
        assert!(
            document["evidence"].get("counter_collection").is_none(),
            "the profile lane never carries counter snapshots"
        );
        assert!(
            document["evidence"].get("selected_detail").is_none(),
            "the profile lane never passes a ledger"
        );
        nullable_check_pair("profile-none", &document);
    }

    #[test]
    fn profile_some_pair() {
        let mut rows = reports_fixture();
        rows[0].mode = p11scope_ebpf_common::CounterMode::Latency;
        rows[0].module = Some(crate::plan::ModuleId(8));
        rows[0].target_object = Some(crate::plan::TargetObject {
            dev: (8, 1),
            ino: 71,
            sha256: Some("3".repeat(64)),
        });
        rows[0].total_ns = 50;
        rows[0].max_ns = 9;
        rows[0].buckets[10] = 5;
        rows[0].rv_counts.insert(0, 3);
        let mut init_ok = report("C_Initialize", 2, 0, false);
        init_ok.mode = p11scope_ebpf_common::CounterMode::Counts;
        init_ok.rv_counts.insert(0, 2);
        rows.push(init_ok);
        let mut init_err = report("C_Initialize", 1, 0, false);
        init_err.mode = p11scope_ebpf_common::CounterMode::Counts;
        init_err.rv_counts.insert(0xDEAD, 1);
        rows.push(init_err);
        let mut capture = capture_fixture();
        capture.caller = Some(nullable_caller_some(Some("/opt/target/execed".to_string())));
        // Uniform latency capture: profile rows always come from
        // legacy reads. No counter snapshot and no ledger ever reach
        // the profile lane.
        for row in &mut rows {
            row.mode = CounterMode::Latency;
        }
        let ev = nullable_evidence_some();
        let document =
            nullable_streamed_profile(&rows, &ev, &state_fixture(), &capture, None, None);
        assert!(
            document["functions"][0]["latency_ns"].is_object(),
            "latency mode renders a latency object"
        );
        assert!(
            document["evidence"].get("counter_collection").is_none(),
            "the profile lane never carries counter snapshots"
        );
        assert!(
            document["evidence"].get("selected_detail").is_none(),
            "the profile lane never passes a ledger"
        );
        nullable_check_pair("profile-some", &document);
    }

    #[test]
    fn profile_legacy_pair() {
        // A failed legacy read seals a degraded snapshot with no
        // rows; the gaps render as legacy_collection.
        let rows: Vec<crate::metrics::SlotReport> = Vec::new();
        let mut capture = capture_fixture();
        capture.caller = Some(nullable_caller_none());
        let ev = nullable_evidence_none();
        let snapshot = nullable_legacy_snapshot();
        let document = nullable_streamed_profile(
            &rows,
            &ev,
            &state_fixture(),
            &capture,
            Some(&snapshot),
            None,
        );
        assert!(
            document["functions"]
                .as_array()
                .expect("functions")
                .is_empty(),
            "a degraded snapshot carries no rows"
        );
        assert!(
            document["evidence"]["legacy_collection"].is_object(),
            "a legacy snapshot carries legacy_collection"
        );
        assert!(
            document["evidence"].get("counter_collection").is_none(),
            "a legacy snapshot carries no counter_collection"
        );
        nullable_check_pair("profile-legacy", &document);
    }

    #[test]
    fn metrics_none_pair() {
        // A counts run whose terminal read failed: no snapshot, no
        // ledger, aggregate-only privacy. The null-latency baseline.
        let mut rows = reports_fixture();
        rows[0].mode = p11scope_ebpf_common::CounterMode::Counts;
        rows[0].module = None;
        let mut capture = capture_fixture();
        capture.caller = None;
        capture.policy = CapturePolicy::Counter(CounterMode::Counts);
        let ev = nullable_evidence_none();
        let document = nullable_streamed_metrics(&rows, &ev, &capture, None, None);
        assert!(
            document["capture"].get("caller").is_none(),
            "missing caller omits the key"
        );
        assert!(
            document["evidence"].get("counter_collection").is_none(),
            "no snapshot means no counter_collection"
        );
        assert_eq!(
            document["capture"]["privacy_mode"], "aggregate-only",
            "a counter run renders aggregate-only privacy"
        );
        nullable_check_pair("metrics-none", &document);
    }

    #[test]
    fn metrics_some_pair() {
        let mut rows = reports_fixture();
        rows[0].mode = p11scope_ebpf_common::CounterMode::Timestamps;
        rows[0].module = Some(crate::plan::ModuleId(8));
        let mut capture = capture_fixture();
        capture.caller = Some(nullable_caller_some(None));
        capture.policy = CapturePolicy::Counter(CounterMode::Timestamps);
        // Uniform timestamps capture: every row shares the snapshot mode.
        for row in &mut rows {
            row.mode = CounterMode::Timestamps;
        }
        let ev = nullable_evidence_some();
        let snapshot = nullable_fresh_snapshot(CounterMode::Timestamps);
        let ledger = nullable_k0_ledger(CounterMode::Timestamps);
        let document =
            nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
        assert!(
            document["functions"][0]["latency_ns"]["p50"].is_null(),
            "timestamps mode renders null percentiles"
        );
        assert_eq!(
            document["evidence"]["counter_collection"]["mode"], "timestamps",
            "the snapshot mode matches the rows"
        );
        assert!(
            document["evidence"]["counter_collection"].is_object(),
            "a fresh snapshot carries counter_collection"
        );
        assert!(
            nullable_k0_selection(&document).is_object(),
            "a clean K0 close records its selection"
        );
        assert!(
            document["evidence"]["selected_detail"]["aggregate"].is_object(),
            "a clean K0 close renders aggregate"
        );
        assert_eq!(
            document["evidence"]["selected_detail"]["detail"]["mode"], "timestamps",
            "the K0 detail carries the capture mode"
        );
        assert_eq!(
            document["evidence"]["selected_detail"]["aggregate"]["mode"], "timestamps",
            "the K0 aggregate carries the capture mode"
        );
        assert!(
            document["evidence"]["selected_detail"]["events"]
                .as_array()
                .expect("K0 renders an events array")
                .is_empty(),
            "production K0 records no window events"
        );
        nullable_check_pair("metrics-some", &document);
    }

    #[test]
    fn metrics_stale_pair() {
        let mut rows = reports_fixture();
        rows[0].mode = p11scope_ebpf_common::CounterMode::Counts;
        rows[0].module = None;
        let mut capture = capture_fixture();
        capture.caller = None;
        capture.policy = CapturePolicy::Counter(CounterMode::Counts);
        let ev = nullable_evidence_none();
        let snapshot = nullable_stale_snapshot();
        let ledger = nullable_k0_ledger(CounterMode::Counts);
        let document =
            nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
        assert!(
            document["evidence"]["counter_collection"]["health"].is_null(),
            "a stale read renders null health"
        );
        assert!(
            document["evidence"]["counter_collection"]["bank_gaps"].is_object(),
            "the partial stale read names its bank gaps"
        );
        assert!(
            nullable_k0_selection(&document).is_object(),
            "a clean K0 close records its selection"
        );
        assert_eq!(
            document["evidence"]["selected_detail"]["detail"]["mode"], "counts",
            "the K0 detail carries the capture mode"
        );
        assert_eq!(
            document["evidence"]["selected_detail"]["aggregate"]["mode"], "counts",
            "the K0 aggregate carries the capture mode"
        );
        nullable_check_pair("metrics-stale", &document);
    }

    #[test]
    fn metrics_k0_latency_pair() {
        let mut rows = reports_fixture();
        rows[0].mode = p11scope_ebpf_common::CounterMode::Latency;
        rows[0].module = Some(crate::plan::ModuleId(8));
        let mut capture = capture_fixture();
        capture.caller = Some(nullable_caller_some(None));
        capture.policy = CapturePolicy::Counter(CounterMode::Latency);
        for row in &mut rows {
            row.mode = CounterMode::Latency;
        }
        let ev = nullable_evidence_some();
        let snapshot = nullable_fresh_snapshot(CounterMode::Latency);
        let ledger = nullable_k0_ledger(CounterMode::Latency);
        let document =
            nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
        assert!(
            document["functions"][0]["latency_ns"].is_object(),
            "latency mode renders a latency object"
        );
        assert_eq!(
            document["evidence"]["selected_detail"]["detail"]["mode"], "latency",
            "the K0 detail carries the capture mode"
        );
        assert_eq!(
            document["evidence"]["selected_detail"]["aggregate"]["mode"], "latency",
            "the K0 aggregate carries the capture mode"
        );
        assert!(
            nullable_k0_selection(&document).is_object(),
            "a clean K0 close records its selection"
        );
        nullable_check_pair("metrics-k0-latency", &document);
    }

    #[test]
    fn metrics_k0_refused_pair() {
        // The name resolves nowhere: the selection records with a
        // named refusal, no window opens, no aggregate/detail render.
        let mut rows = reports_fixture();
        rows[0].mode = p11scope_ebpf_common::CounterMode::Counts;
        rows[0].module = None;
        let mut capture = capture_fixture();
        capture.caller = None;
        capture.policy = CapturePolicy::Counter(CounterMode::Counts);
        let ev = nullable_evidence_none();
        let snapshot = nullable_fresh_snapshot(CounterMode::Counts);
        let ledger = nullable_k0_refused_ledger();
        let document =
            nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
        assert!(
            nullable_k0_selection(&document)["refusal"].is_string(),
            "a refused selection names its refusal"
        );
        assert!(
            document["evidence"]["selected_detail"]
                .get("aggregate")
                .is_none(),
            "no window means no aggregate"
        );
        assert!(
            document["evidence"]["selected_detail"]
                .get("detail")
                .is_none(),
            "no window means no detail"
        );
        nullable_check_pair("metrics-k0-refused", &document);
    }

    #[test]
    fn metrics_legacy_pair() {
        // An aggregate-only run whose legacy read failed: a degraded
        // snapshot with no rows; the gaps render as legacy_collection.
        let rows: Vec<crate::metrics::SlotReport> = Vec::new();
        let mut capture = capture_fixture();
        capture.caller = None;
        capture.policy = CapturePolicy::AggregateOnly;
        let ev = nullable_evidence_none();
        let snapshot = nullable_legacy_snapshot();
        let document = nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), None);
        assert!(
            document["functions"]
                .as_array()
                .expect("functions")
                .is_empty(),
            "a degraded snapshot carries no rows"
        );
        assert!(
            document["evidence"]["legacy_collection"].is_object(),
            "a legacy snapshot carries legacy_collection"
        );
        assert!(
            document["evidence"].get("counter_collection").is_none(),
            "a legacy snapshot carries no counter_collection"
        );
        nullable_check_pair("metrics-legacy", &document);
    }
    mod controls;
}

#[cfg(test)]
#[path = "render_lossless_tests.rs"]
mod render_lossless_tests;
