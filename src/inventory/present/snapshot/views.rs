//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/snapshot.rs

use super::*;
use crate::discovery::engine::inventory_coordinator::HookCounts;

/// Trailing window for the dashboard display's "recently observed":
/// an entry whose last-seen falls inside this window (of the frame's
/// `now_ns`) reads as recent on screen. The recorded activity signal
/// is per-pass instead ("rose since previous pass"), window-free.
pub(crate) const DASHBOARD_ACTIVITY_WINDOW_NS: u64 = 5_000_000_000;

/// Presence of one caller/module association: the plan's exact labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence {
    Mapped,
    Unloaded,
    ProcessExited,
    Unknown,
}

impl Presence {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Unloaded => "unloaded",
            Self::ProcessExited => "process exited",
            Self::Unknown => "unknown",
        }
    }

    /// Presence from endpoint lifecycles plus the edge's mapping proof:
    /// an exited caller reads as exited even though its edges ended;
    /// an unloaded module reads as unloaded; a live mapping on both
    /// live endpoints reads as mapped; anything uncertain
    /// (`exec_retired`, `uncertain` mapping, unknown lifecycles) reads
    /// as unknown, never as a confident label.
    pub(crate) fn for_edge(
        caller: &CallerRecord,
        module: &ModuleRecord,
        mapping: MappingState,
    ) -> Self {
        if caller.lifecycle == CallerLifecycle::Exited {
            Self::ProcessExited
        } else if module.lifecycle == ModuleLifecycle::Unloaded {
            Self::Unloaded
        } else if caller.lifecycle == CallerLifecycle::Mapped
            && module.lifecycle == ModuleLifecycle::Mapped
            && mapping == MappingState::Mapped
        {
            Self::Mapped
        } else {
            Self::Unknown
        }
    }
}

/// Capture state of one association: what the observer could do about
/// it. Refusal is admission/budget (the observer was not allowed to
/// capture); retirement is a proven end (caller retired, edge ended);
/// coverage loss is missing evidence (unresolved admission, uncertain
/// mapping, unknown lifecycles, or usage coverage that was lost or never
/// reached the edge — attach failure, not attached, health loss,
/// capacity; the edge's `entries.coverage` names the reason); scan only
/// is a live mapping no usage producer instruments; armed is a live edge
/// whose usage is actually covered (counted, witnessed, or watched);
/// watch ended is a watch frozen at capture stop or at a scope custody
/// loss before it (`WatchedNoUse{until: Some}`): a fact about a past
/// interval, never armed (C5.2 M-2; its activity reads unknown and its
/// dashboard count `?`, the interval stays in the coverage label).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Capture {
    Armed,
    ScanOnly,
    Refused,
    Retired,
    CoverageLost,
    WatchEnded,
}

impl Capture {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Armed => "armed",
            Self::ScanOnly => "scan only",
            Self::Refused => "refused",
            Self::Retired => "retired",
            Self::CoverageLost => "coverage lost",
            Self::WatchEnded => "watch ended",
        }
    }

    pub(crate) fn for_edge(
        caller: &CallerRecord,
        module: &ModuleRecord,
        mapping: MappingState,
        coverage: &UseCoverage,
    ) -> Self {
        if module.admission == AdmissionState::Refused {
            Self::Refused
        } else if caller.retired || mapping == MappingState::Ended {
            Self::Retired
        } else if module.admission == AdmissionState::Unresolved
            || mapping == MappingState::Uncertain
            || caller.lifecycle == CallerLifecycle::Unknown
            || module.lifecycle == ModuleLifecycle::Unknown
        {
            Self::CoverageLost
        } else {
            match coverage {
                UseCoverage::WatchedNoUse {
                    until_ns: Some(_), ..
                } => Self::WatchEnded,
                UseCoverage::Counted { .. }
                | UseCoverage::Witnessed { .. }
                | UseCoverage::WatchedNoUse { .. } => Self::Armed,
                UseCoverage::Unknown(UnknownReason::ScanOnly) => Self::ScanOnly,
                UseCoverage::Unknown(_) => Self::CoverageLost,
            }
        }
    }
}

/// Activity of one association: recency of observed entries, never a
/// sticky bit. In-flight wins — a call inside the API now OR a live
/// operation machine (S1 genuine operation state, not recency alone);
/// then recent last-seen inside the window (counted coverage is the only
/// recency source); then used (witnessed use with no count or recency —
/// never quiet, whatever the mapping); anything without a live mapping
/// reads as unknown, as does a watch that ended (a fact about its
/// interval only), and as does a watched edge whose caller's first use
/// is read but undecided (a pending row: the use may already have
/// happened, so quiet would lie); then, for a live mapping, quiet only
/// where the quiet is a fact — a loss-free counting feed or an ongoing
/// watch with no recent entry; a lossy feed reads unknown (lossy); and
/// an edge no
/// usage producer covers (scan only, refused, not attached, lost) reads
/// not covered — never idle. Quiet is not unloaded: unloaded
/// edges are never mapped, so they never read as quiet.
/// The three "right now" inputs (recent call, initialized operation,
/// in-flight API call) stay distinct facts in the JSON; this label is
/// their precedence rendering in plan vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activity {
    RecentlyObserved,
    InFlight,
    Used,
    Quiet,
    Lossy,
    Uncovered,
    Unknown,
}

impl Activity {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::RecentlyObserved => "recently observed",
            Self::InFlight => "operation initialized / in flight",
            Self::Used => "used (recency unknown)",
            Self::Quiet => "quiet",
            Self::Lossy => "unknown (lossy)",
            Self::Uncovered => "not covered",
            Self::Unknown => "unknown",
        }
    }

    /// `active` is the pass rise (the recorded per-pass signal) or
    /// window recency (the dashboard display only); this maps states,
    /// never recomputes either. `op_active` is genuine S1 operation
    /// state (a live machine), never activity. `coverage` is the
    /// edge's usage coverage: it decides whether a silent live edge is
    /// quiet (a fact) or uncovered.
    pub(crate) fn for_edge(
        mapping: MappingState,
        active: bool,
        op_active: bool,
        coverage: &UseCoverage,
    ) -> Self {
        if op_active {
            return Self::InFlight;
        }
        if active {
            return Self::RecentlyObserved;
        }
        if coverage.is_witnessed() {
            return Self::Used;
        }
        if mapping != MappingState::Mapped {
            return Self::Unknown;
        }
        match coverage {
            // A frozen watch is a fact about `since..until` only (the
            // coverage label keeps it): nothing says the edge is quiet now.
            UseCoverage::WatchedNoUse {
                until_ns: Some(_), ..
            } => Self::Unknown,
            // A first use is read but undecided: the edge is watched, so
            // "not covered" would lie — its activity is unknown.
            UseCoverage::Unknown(UnknownReason::PendingFirstUse) => Self::Unknown,
            UseCoverage::Counted { lossy: false, .. } | UseCoverage::WatchedNoUse { .. } => {
                Self::Quiet
            }
            UseCoverage::Counted { lossy: true, .. } => Self::Lossy,
            UseCoverage::Witnessed { .. } | UseCoverage::Unknown(_) => Self::Uncovered,
        }
    }
}

/// One caller incarnation, owned for rendering.
#[derive(Debug, Clone)]
pub(crate) struct CallerView {
    pub id: CallerId,
    pub pid: u32,
    pub start_time: Option<u64>,
    pub incarnation: u32,
    pub exe: Option<ExeIdentity>,
    pub app_hint: Option<crate::app_hint::AppHint>,
    pub launched_by: Vec<LauncherAncestor>,
    pub launcher_gap: Option<LauncherGap>,
    pub launched_by_origin: LauncherOrigin,
    pub launched_by_unit: Option<String>,
    pub exec_observed: bool,
    pub authority: ImageAuthority,
    pub lifecycle: CallerLifecycle,
    pub lifecycle_reason: Option<String>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub retired: bool,
}

/// One module instance, owned for rendering.
#[derive(Debug, Clone)]
pub(crate) struct ModuleView {
    pub id: ModuleId,
    pub paths: Vec<String>,
    /// The file for display suffixes and the exclude tiebreak; `None`
    /// for an unidentified module, which renders zeros as before.
    pub identity: Option<crate::discovery::identity::KernelFileIdentity>,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub identity_source: Option<String>,
    pub admission: AdmissionState,
    pub admission_class: Option<String>,
    pub admission_endpoints: Option<usize>,
    pub admission_reasons: Vec<String>,
    pub admission_history: Vec<AdmissionChange>,
    /// How far the capture came with the hooks, once it has ended.
    pub hooks: Option<HookCounts>,
    pub lifecycle: ModuleLifecycle,
    pub unloaded_observed: bool,
    /// Natively witnessed use no caller edge carries (Task 6 C4).
    pub unbound_use: Option<crate::discovery::caller_registry::UnboundUse>,
    /// Exact aggregate of this module's folded departed callers (their
    /// edges and instances left the snapshot; every count, breakdown
    /// and named identity survives here).
    pub departed_use: Option<crate::discovery::caller_registry::DepartedUse>,
    /// Observed `C_Initialize` returns since the semantic lane
    /// sealed, with the judged verdict.
    pub init: ModuleInitView,
    /// Task 7 provider facts from completed `C_GetInfo` calls, if any
    /// completed for this module (rides `modules[].provider_info`).
    pub provider_info: Option<crate::inventory_provider_info::ProviderInfo>,
}

/// One module's `C_Initialize` evidence (S1-adjacent), owned for
/// rendering: exact observed counts, the returns-shaped last error,
/// and the judged status with its detail line.
#[derive(Debug, Clone)]
pub(crate) struct ModuleInitView {
    pub calls: u64,
    pub ok: u64,
    pub already_initialized: u64,
    pub last_error_rv: Option<InitErrorView>,
    pub status: &'static str,
    pub detail: String,
}

/// The last observed init error, shaped like a `returns` row: the
/// verbatim rv, its hex, and the registered `CKR_*` name (or `None`
/// for unregistered codes — never guessed).
#[derive(Debug, Clone)]
pub(crate) struct InitErrorView {
    pub rv: u64,
    pub rv_hex: String,
    pub name: Option<String>,
}

impl ModuleInitView {
    pub(in crate::inventory_present) fn capture(
        registry: &CallerRegistry,
        module: ModuleId,
    ) -> Self {
        let rollup = registry.module_init_rollup(module);
        let judged = module_init::verdict(
            &rollup,
            registry.semantic_sealed(),
            registry.semantic_events_lossy(),
        );
        Self {
            calls: rollup.calls,
            ok: rollup.ok,
            already_initialized: rollup.already_initialized,
            last_error_rv: rollup.last_error_rv.map(|rv| InitErrorView {
                rv,
                rv_hex: format!("0x{rv:x}"),
                name: crate::semantics_edge::rv_name(rv),
            }),
            status: judged.status.label(),
            detail: judged.detail,
        }
    }
}

/// One mechanism id's published facts (S1), owned for rendering.
/// The id stays verbatim; the name is `Some` iff registered.
#[derive(Debug, Clone)]
pub(crate) struct MechanismView {
    pub id: u64,
    pub name: Option<&'static str>,
    pub operations: Vec<&'static str>,
    pub calls: u64,
    pub errors: u64,
    pub last_seen_ns: u64,
    pub functions: Vec<String>,
    pub returns: Vec<u64>,
    pub truncated: bool,
}

/// Live machines aggregated by (category, state), owned.
#[derive(Debug, Clone)]
pub(crate) struct ActiveOpView {
    pub category: String,
    pub state: &'static str,
    pub count: u64,
}

/// One edge's operation aggregates (S1), owned for rendering.
#[derive(Debug, Clone)]
pub(crate) struct OperationsView {
    pub calls: u64,
    pub started: u64,
    pub completed: u64,
    pub cancelled: u64,
    pub failed: u64,
    pub unknown: u64,
    pub orphans: u64,
    pub dropped: u64,
    pub last_seen_ns: u64,
    pub active: Vec<ActiveOpView>,
    pub evidence: EdgeEvidence,
}

/// One edge's semantic column (S1), owned for rendering: the summary
/// label plus, when the edge holds claims, the mechanism rows and the
/// operation aggregates. `None` operations ⟺ an `unknown` label.
#[derive(Debug, Clone)]
pub(crate) struct EdgeSemanticsView {
    pub label: &'static str,
    pub mechanisms: Vec<MechanismView>,
    pub operations: Option<OperationsView>,
}

/// One caller/module edge with its presentation states, owned.
#[derive(Debug, Clone)]
pub(crate) struct EdgeView {
    pub caller: CallerId,
    pub module: ModuleId,
    pub mapping: MappingState,
    pub mapping_reason: Option<String>,
    pub mapping_evidence: crate::discovery::caller_registry::MappingEvidence,
    pub mapping_first_seen_ns: u64,
    pub mapping_last_seen_ns: u64,
    pub mapping_interruptions: u64,
    pub entry_count: u64,
    pub entry_saturated: bool,
    pub entry_first_seen_ns: Option<u64>,
    pub entry_last_seen_ns: Option<u64>,
    pub entry_observation: &'static str,
    pub coverage: UseCoverage,
    /// What is known of its calls before the watch started.
    pub earlier_calls: Option<EarlierCalls>,
    /// Through when a counted row is complete, once the counting has ended.
    pub counted_until_ns: Option<u64>,
    pub presence: Presence,
    pub capture: Capture,
    pub activity: Activity,
    pub semantics: EdgeSemanticsView,
}

/// A public capture-local instance reference; private routing identity stays
/// in the registry. All renderer references resolve in this snapshot.
#[derive(Debug, Clone)]
pub(crate) struct InstanceView {
    pub id: RegistryInstanceId,
    pub caller: CallerId,
    pub module: ModuleId,
    pub state: InstanceLifecycle,
    pub reason: Option<&'static str>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

/// Return evidence and S1 aggregates for one instance. Inventory entry counts
/// remain on the physical edge and are never apportioned to this child.
#[derive(Debug, Clone)]
pub(crate) struct InstanceSemanticView {
    pub instance: RegistryInstanceId,
    pub caller: CallerId,
    pub module: ModuleId,
    pub api_returns: Option<u64>,
    pub saturated: bool,
    pub historical_only_returns: u64,
    pub semantics: EdgeSemanticsView,
    pub lossy: bool,
    pub reasons: Vec<&'static str>,
}

/// One typed non-loss row, owned for rendering: never counted toward
/// PARTIAL (see [`crate::discovery::caller_registry::NoteKind`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoteView {
    pub kind: crate::discovery::caller_registry::NoteKind,
    pub caller: Option<CallerId>,
    pub module: Option<ModuleId>,
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    /// How many times this identical row was recorded this run (>= 1).
    pub repeats: u64,
}

/// Calls of the run whose mechanism number is not shown, as `notes` count
/// them.
pub(crate) fn hidden_mechanism_calls(notes: &[NoteView]) -> u64 {
    notes
        .iter()
        .filter(|note| note.kind == crate::discovery::caller_registry::NoteKind::MechanismNotShown)
        .fold(0, |calls, note| calls.saturating_add(note.repeats))
}

/// One coverage gap, owned for rendering.
#[derive(Debug, Clone)]
pub(crate) struct GapView {
    pub caller: Option<CallerId>,
    pub module: Option<ModuleId>,
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    pub budget: Option<BudgetRefusal>,
    /// How many times this identical gap was recorded this run (>= 1).
    pub repeats: u64,
}

/// Folded public reason for repeated scan work-ceiling stops: one
/// pass's allowance tripped mid-scan (bare or wrapped in a scan
/// refusal). Finite, caller-free, and true per event — unlike the
/// internal "were not scanned" wording, which goes stale once a
/// resumed pass completes the work.
pub(crate) const SCAN_BUDGET_EXHAUSTED_REASON: &str = crate::report_reasons::SCAN_BUDGET_REASON;

/// Fold one internal gap reason to its finite public row, if it
/// names a scan work-ceiling stop: the exact bare ceiling sentence
/// or the exact producer-owned scan-refusal wrappings, whatever
/// subject filed it. Near misses (deadline, clock and I/O ceilings,
/// bare prefixes, unrelated reasons) never fold — and neither does
/// producer-unrelated text that merely contains the sentence, such
/// as a module pathname inside a diagnosis.
pub(crate) fn fold_scan_ceiling_reason(reason: &str) -> Option<&'static str> {
    crate::discovery::scan::is_work_ceiling_stop(reason).then_some(SCAN_BUDGET_EXHAUSTED_REASON)
}

/// Aggregate just the scan-budget ceiling family by subject with the
/// summed repeats at the first row's position; every other gap passes
/// through untouched in encounter order. Both snapshot text renderers
/// format this folded list; JSON and the dashboard keep every record.
/// Budget rows never fold.
pub(in crate::inventory_present) fn fold_ceiling_for_text(gaps: &[GapView]) -> Vec<GapView> {
    let mut index: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut rows: Vec<GapView> = Vec::with_capacity(gaps.len());
    for gap in gaps {
        if gap.budget.is_none() && gap.reason == SCAN_BUDGET_EXHAUSTED_REASON {
            let key = (gap.subject.as_str(), gap.reason.as_str());
            match index.get(&key) {
                Some(&fold_at) => {
                    rows[fold_at].repeats = rows[fold_at].repeats.saturating_add(gap.repeats);
                }
                None => {
                    index.insert(key, rows.len());
                    rows.push(gap.clone());
                }
            }
        } else {
            rows.push(gap.clone());
        }
    }
    rows
}
