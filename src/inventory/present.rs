//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! U0 presentation model: ONE owned snapshot reused for JSON and terminal
//! rendering (identities, lifecycle/presence states, totals, gaps).
//!
//! The JSON document (`p11scope/inventory/v1`) stays the versioned
//! contract; the pager snapshot and the dashboard render the SAME
//! [`Presentation`], never a divergent computation. Capture reads the
//! live coordinator once per pass into an immutable [`Presentation`];
//! every renderer below that point is a pure function of the snapshot.
//!
//! Dashboard vocabulary is the plan's exact wording (no synonyms):
//! presence `mapped | unloaded | process exited | unknown`; capture
//! `armed | scan only | refused | retired | coverage lost | watch ended`; activity
//! `recently observed | operation initialized / in flight | used
//! (recency unknown) | quiet | unknown (lossy) | not covered |
//! unknown`. Quiet is not unloaded; capture refusal is not application
//! inactivity; witnessed use is never quiet; an edge whose usage nothing
//! covers is neither quiet nor armed (Task 6 C2 review I3).
//! The mapping from registry state is documented on each enum and
//! pinned by tests. Per-edge usage coverage ([`UseCoverage`]) renders
//! through [`coverage_label`] in snapshots and dashboard frames and as
//! `entries.coverage` in JSON.

use crate::discovery::caller_registry::instance_input::{InstanceLifecycle, RegistryInstanceId};
use crate::discovery::caller_registry::{
    AdmissionChange, AdmissionState, BudgetRefusal, CallerId, CallerLifecycle, CallerRecord,
    CallerRegistry, ExeIdentity, ExeResolution, ImageAuthority, JointPublicationPending,
    LauncherAncestor, LauncherGap, LauncherOrigin, MappingState, ModuleId, ModuleLifecycle,
    ModuleRecord, NO_MAPPING_EDGE, ProcessSource, SEMANTIC_UNKNOWN, UnboundExe, UnboundExeGroup,
    UnboundExeGroupKey, UnboundPid, UnknownReason, UseCoverage, collapse_launcher_chain,
    module_init,
};
use crate::discovery::engine::inventory_coordinator::semantics::InventoryReloadDisclosure;
use crate::discovery::engine::inventory_coordinator::{InventoryCoordinator, PrearmReportRow};
use crate::render::escape_controls;
use crate::semantics_edge::resources::SemanticResourceSnapshot;
use crate::semantics_edge::{EdgeEvidence, EdgeSemantics, S1Occupancy};
use std::collections::BTreeMap;

#[path = "present/render_index.rs"]
mod render_index;
pub(crate) use render_index::{PresentationRenderIndex, SemanticChildren};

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
        in_flight: bool,
        active: bool,
        op_active: bool,
        coverage: &UseCoverage,
    ) -> Self {
        if in_flight || op_active {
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
    pub device_major: u64,
    pub device_minor: u64,
    pub inode: u64,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub identity_source: Option<String>,
    pub admission: AdmissionState,
    pub admission_class: Option<String>,
    pub admission_endpoints: Option<usize>,
    pub admission_reasons: Vec<String>,
    pub admission_history: Vec<AdmissionChange>,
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
    /// The operator declared this module a forwarding layer with
    /// `--forwarding-module`: its edges split out exactly like a closure
    /// array under the same per-caller gates.
    pub operator_forwarding: bool,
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
    fn capture(registry: &CallerRegistry, module: ModuleId) -> Self {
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
    pub entry_in_flight: bool,
    pub entry_observation: &'static str,
    pub coverage: UseCoverage,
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
pub(crate) const SCAN_BUDGET_EXHAUSTED_REASON: &str = "scan budget exhausted";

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
fn fold_ceiling_for_text(gaps: &[GapView]) -> Vec<GapView> {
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

/// Shared allocation charges and actual owned-state counts at publication.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SemanticResourceView {
    pub charges: SemanticResourceSnapshot,
    pub occupancy: S1Occupancy,
}

impl Default for SemanticResourceView {
    fn default() -> Self {
        Self {
            charges: crate::semantics_edge::resources::SemanticResourcePool::default().snapshot(),
            occupancy: S1Occupancy::default(),
        }
    }
}

/// Every budgeted resource with limit, occupancy, and loss counter.
#[derive(Debug, Clone, Default)]
pub(crate) struct BudgetView {
    pub callers_limit: usize,
    pub callers_occupied: usize,
    pub callers_refused: u64,
    /// Proven-exited caller rows retired after they were rendered into
    /// the counted aggregate (their `callers[]` row no longer appears).
    pub callers_retired: u64,
    /// Of those, rows that folded attributed calls (edges with entries
    /// or claims), counted once per caller. The remainder exited
    /// without attributed calls.
    pub callers_retired_with_calls: u64,
    /// Late mapping notes refused for a retired caller incarnation
    /// (counted; they never invent a fresh caller row).
    pub callers_late_refused: u64,
    pub modules_limit: usize,
    pub modules_occupied: usize,
    pub modules_refused: u64,
    pub edges_limit: usize,
    pub edges_occupied: usize,
    pub edges_refused: u64,
    /// Edge rows folded into the departed aggregate with their entries
    /// (each counted once, when it leaves the map).
    pub edges_folded: u64,
    pub edges_folded_entries: u64,
    /// Folded mechanisms past the per-module and run-wide row bounds
    /// (calls and errors still folded; only named rows lost).
    pub departed_mech_overflow: u64,
    /// Folded caller identities past the per-module and run-wide sets
    /// (counted; the calls still folded).
    pub departed_identities_dropped: u64,
    pub endpoints_limit: usize,
    pub endpoints_occupied: usize,
    pub endpoints_refused: u64,
    /// The run's Inventory attach set: its capture-lifetime endpoint
    /// budget and the endpoints it holds (IDs are never reused, so
    /// occupancy only grows).
    pub inventory_endpoints_limit: usize,
    pub inventory_endpoints_occupied: usize,
    /// Per-pass module refusals on the attach set's endpoint budget.
    pub inventory_endpoints_refused: u64,
    /// The attach set's module records (capped at its endpoint budget).
    pub inventory_modules_limit: usize,
    pub inventory_modules_occupied: usize,
    /// Per-pass module refusals on the module-record cap.
    pub inventory_modules_refused: u64,
    pub counters_observed: usize,
    pub counters_saturated: usize,
    pub semantic_limit: usize,
    pub semantic_occupied: usize,
    pub semantic_unknown_edges: usize,
    pub semantic_refused: u64,
    /// Some folded edge or instance held semantic claims: the feed ran
    /// even when no live edge holds state anymore.
    pub semantic_folded_claims: bool,
    pub instances_limit: usize,
    pub instances_occupied: usize,
    pub instances_refused: u64,
    /// Instance rows folded into the departed aggregate (each counted
    /// once, when it leaves the map).
    pub instances_folded: u64,
    pub instance_semantic_occupied: usize,
    pub instance_semantic_unknown_edges: usize,
    pub instance_semantic_refused: u64,
    pub instance_negative_limit: usize,
    pub instance_negative_occupied: usize,
    pub instance_negative_refused: u64,
    pub instance_negative_exhausted: bool,
    pub instance_semantic_resources: SemanticResourceView,
    pub retained_limit: usize,
    pub retained: usize,
    pub retained_suppressed: u64,
    /// The native lane's pre-admission stash (R-C51-5): unbound use rows
    /// held per (pid, module) until their caller's admission; `None` in
    /// the scan lane.
    pub preadmission: Option<crate::discovery::engine::inventory_coordinator::PreadmissionCounters>,
    /// Departed native retention accounting (additive within v1):
    /// exact pruned dropped-pair rows and their absolute bases, the
    /// rows folded past the exact tombstone bound, and the pruned
    /// EXEC stashes discarded past their bound. Every fold is counted
    /// once; a base is never forgotten silently.
    pub native_pair_dropped_rows: u64,
    pub native_pair_dropped_base: u64,
    pub native_pair_prune_overflow: u64,
    pub native_pair_fold_memory_overflow: u64,
    pub native_exec_prune_overflow: u64,
}

impl BudgetView {
    /// Budget refusals across the four refusing resources: the coverage
    /// line's refusal count.
    pub(crate) fn refusals(&self) -> u64 {
        self.callers_refused
            .saturating_add(self.modules_refused)
            .saturating_add(self.edges_refused)
            .saturating_add(self.endpoints_refused)
    }
}

/// Compact charges first, followed by counts without private identifiers.
pub(crate) fn semantic_resource_line(view: &SemanticResourceView) -> String {
    let charge = view.charges;
    let usage = view.occupancy;
    format!(
        "semantic {}/{}B peak={} refused={} | open={} active={} pending={} detached={} mechanisms={} categories={} functions={} function_bytes={} function_capacity={} returns={} async_bytes={} async_capacity={} origins={} origin_elements={} origin_capacity={}",
        charge.charged_bytes,
        charge.limit_bytes,
        charge.peak_charged_bytes,
        charge.refused,
        usage.open_bindings,
        usage.active_machines,
        usage.pending_calls,
        usage.detached_calls,
        usage.mechanisms,
        usage.operation_categories,
        usage.provenance_functions,
        usage.provenance_function_bytes,
        usage.provenance_function_capacity_bytes,
        usage.provenance_returns,
        usage.async_function_bytes,
        usage.async_function_capacity_bytes,
        usage.origin_vectors,
        usage.origin_elements,
        usage.origin_capacity_elements,
    )
}

/// The ONE presentation snapshot: immutable, owned, sorted. Built once
/// per pass from the live coordinator; JSON, pager snapshots, the
/// dashboard, and the event stream all render from this.
#[derive(Debug, Clone)]
pub(crate) struct Presentation {
    pub scope_label: String,
    pub started_ns: u64,
    pub ended_ns: u64,
    pub passes: u64,
    /// Derived summary only: some edge holds non-unknown coverage.
    pub usage_feed: bool,
    /// The native binder's census: witness rows bound to a caller
    /// incarnation, unbound per reason, waiting, and failing validation
    /// (the DR-05 unbound-witness measurement).
    pub native_witnesses: crate::discovery::native_binding::BindingCensus,
    /// Where the decided witness rows went (edge, module-level, ambiguous
    /// shared endpoint, unresolved); sums to `bound + unbound`.
    pub witness_placement: crate::discovery::caller_registry::WitnessPlacement,
    /// Run-wide distinct unidentified caller images (slice 1): the
    /// concise M and `native_witnesses.unbound_images` — a lower bound
    /// while [`Self::unbound_images_saturated`].
    pub unbound_images: u64,
    /// The run-wide image set hit its bound. Sticky.
    pub unbound_images_saturated: bool,
    /// COOKIE_CTL identity refusals latched from witness health
    /// (slice 1, issue 9): caller images that never got an identity,
    /// which the unidentified-caller count misses.
    pub identity_unavailable_refused: u64,
    /// Whether the identity ticket budget spent itself.
    pub identity_budget_exhausted: bool,
    /// Merged run-wide exe groups, busiest first: every collected
    /// image in exactly one group (Part C), with exact image and call
    /// totals plus the oldest-pid sample per group. Bounded by the
    /// registry's group bound — the live view retains this plus exact
    /// totals, never one entry per churn fork. Pids are historical
    /// host/init-namespace numbers, never re-read through `/proc`.
    pub unbound_exe_groups: Vec<crate::discovery::caller_registry::UnboundExeGroup>,
    /// Global oldest run-wide images (oldest first, at most five):
    /// the concise callers line names these — the true oldest even
    /// past the group bound, where the kept groups' union would
    /// miss older pids drained with quiet groups.
    pub unbound_oldest_pids: Vec<crate::discovery::caller_registry::UnboundPid>,
    /// Folded images past the group bound: counted, never named.
    pub unbound_fold_overflow_images: u64,
    /// Their folded call lower bound, plus refresh calls on
    /// already-counted images (a re-witnessed folded image past
    /// the re-witness window adds calls with no new image):
    /// counted with the images, or alone.
    pub unbound_fold_overflow_calls: u64,
    /// Distinct images (with their host pids) the run-wide bound
    /// turned away, saturating.
    pub unbound_pids_dropped: u64,
    /// Display-only opt-in metadata shared by every consumer of this frame.
    pub caller_metadata: crate::caller_metadata::runtime::MetadataFrame,
    pub callers: Vec<CallerView>,
    pub modules: Vec<ModuleView>,
    pub edges: Vec<EdgeView>,
    pub instances: Vec<InstanceView>,
    pub semantic_edges: Vec<InstanceSemanticView>,
    /// The staged reload disclosure, if the capture produced one: exact
    /// router counts plus the affected modules with their registered
    /// instances. Renders as the top-level
    /// `instance_reload_not_excluded` object; absent when `None`.
    pub instance_reload_not_excluded: Option<InventoryReloadDisclosure>,
    /// Offsets into these immutable rows. A test fixture replacing rows must
    /// rebuild this cache or reset it to the lossless linear default.
    pub(crate) render_index: PresentationRenderIndex,
    pub gaps: Vec<GapView>,
    pub gaps_suppressed: u64,
    /// Typed pending-aggregate loss count: accumulator entries
    /// awaiting settle disclosure (shed loss keys, unrouted keys,
    /// the exhaustion condition, demoted keys, the INFO lane).
    /// Coverage reads this instead of waiting for rows, so a
    /// mid-run view with known-but-undisclosed loss reports partial
    /// without publishing a mutable gap identity. Always zero once
    /// the settle disclosure ran.
    pub pending_aggregate_loss: u64,
    /// Typed non-loss rows (additive within v1): never counted toward
    /// PARTIAL. Empty on most runs.
    pub notes: Vec<NoteView>,
    /// Distinct notes dropped past the gap bound (no loss).
    pub notes_suppressed: u64,
    /// Files skipped by `--exclude-module` (a declared operator choice,
    /// never a loss), plus the inputs that matched nothing. Empty unless
    /// the operator passed `--exclude-module`.
    pub excluded_modules: Vec<crate::render::ExcludedOut>,
    pub unmatched_excludes: Vec<String>,
    /// `--forwarding-module` inputs that matched no mapped file. Like
    /// `unmatched_excludes`: a declaration that matched nothing must
    /// never silently do nothing.
    pub unmatched_forwarding: Vec<String>,
    /// `--module` inputs that matched no mapped file. Like
    /// `unmatched_forwarding`: a narrowing input that matched nothing
    /// must never print as a silent empty capture.
    pub unmatched_modules: Vec<String>,
    pub budgets: BudgetView,
    /// The sanitized Detailed-lane summary (`observation.
    /// semantic_capture`): counts only, set by the run loop from the
    /// lane after capture; `disabled` without a lane. The summary
    /// grants no semantic permission.
    pub semantic_capture: crate::inventory_semantics::SemanticCaptureSummary,
    /// The H9 operation/key projection (additive, versioned): the ONE
    /// immutable observation JSON, JSONL and the dashboard share.
    /// Unavailable until Joint evidence exists; S1 never waits for it.
    pub object_observations: crate::key_operation_projection::ObjectObservations,
    /// One assembled row per `--prearm-module` input, in flag order;
    /// empty without the flag. Pass views show live watches, the final
    /// view terminal ones — no special-casing.
    pub prearm: Vec<PrearmReportRow>,
    /// Whether `--key-operations` was requested for this run (text
    /// only: distinguishes "requested but unavailable" from "off";
    /// JSON keeps the observations and gaps).
    pub key_operations_requested: bool,
    /// Whether `--provider-info` was requested for this run (text
    /// only: distinguishes "requested but none observed" from "off";
    /// JSON keeps the observations and gaps).
    pub provider_info_requested: bool,
    /// Whether `--key-sizes` was requested for this run (text only:
    /// without it `-v` prints the one-line size hint; JSON keeps the
    /// observations). Sizes render from row states, never this flag.
    pub key_sizes_requested: bool,
    /// Whether the run carries manifests (text only: without one no
    /// semantic start is attempted, so no refusal gap exists).
    pub manifests_present: bool,
    /// Audit-subject telemetry (additive): staging marks, audits and
    /// refusals split by the first running re-arm. Renders as the
    /// top-level `joint_audit_subjects` object; absent when the run
    /// observed nothing. Counts only, never authority.
    pub joint_audit_subjects:
        Option<crate::discovery::engine::inventory_coordinator::JointAuditSubjectDiagnosis>,
    /// Task 7 provider/token/mechanism projection (additive,
    /// section version 8): `Some` exactly when Task 7 content is
    /// present. Renders as the top-level `provider_observations`
    /// section; absent when `None`.
    pub provider_observations: Option<crate::inventory_provider_info::ProviderObservations>,
}

/// What an edge's activity label answers (Choice 3).
#[derive(Debug, Clone, Copy)]
enum ActivityBasis {
    /// Per-pass ("rose since previous pass"): the recorded activity
    /// signal (JSON, JSONL, pager). Window-free.
    PerPass,
    /// Recency within `window_ns` of `now_ns`: the dashboard display's
    /// trailing "recently observed" only.
    Recency { now_ns: u64, window_ns: u64 },
}

impl Presentation {
    /// Capture the coordinator's published state into an immutable
    /// snapshot, with the per-pass activity signal ("rose since
    /// previous pass"). JSON, the event stream, and the pager read this.
    pub(crate) fn capture<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
    ) -> Self {
        Self::try_capture(coordinator, scope_label, started_ns, ended_ns, passes)
            .expect("capture requires a completed registry publication")
    }

    pub(crate) fn try_capture<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
    ) -> Result<Self, JointPublicationPending> {
        Self::capture_inner(
            coordinator,
            scope_label,
            started_ns,
            ended_ns,
            passes,
            ActivityBasis::PerPass,
        )
    }

    /// Capture for the dashboard display: as [`Self::capture`], but the
    /// activity label answers window recency (last-seen within
    /// `window_ns` of the frame's `now_ns`) instead of the pass rise.
    /// Production passes [`DASHBOARD_ACTIVITY_WINDOW_NS`].
    pub(crate) fn capture_dashboard<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
        now_ns: u64,
        window_ns: u64,
    ) -> Self {
        Self::try_capture_dashboard(
            coordinator,
            scope_label,
            started_ns,
            ended_ns,
            passes,
            now_ns,
            window_ns,
        )
        .expect("dashboard capture requires a completed registry publication")
    }

    pub(crate) fn try_capture_dashboard<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
        now_ns: u64,
        window_ns: u64,
    ) -> Result<Self, JointPublicationPending> {
        Self::capture_inner(
            coordinator,
            scope_label,
            started_ns,
            ended_ns,
            passes,
            ActivityBasis::Recency { now_ns, window_ns },
        )
    }

    fn capture_inner<Source: ProcessSource>(
        coordinator: &InventoryCoordinator<Source>,
        scope_label: &str,
        started_ns: u64,
        ended_ns: u64,
        passes: u64,
        basis: ActivityBasis,
    ) -> Result<Self, JointPublicationPending> {
        if coordinator.publication_pending() {
            return Err(JointPublicationPending);
        }
        let registry = coordinator.registry();
        let mut caller_ids: Vec<CallerId> = coordinator
            .adapter()
            .records()
            .map(|record| record.id)
            .collect();
        caller_ids.sort();
        let mut callers = Vec::with_capacity(caller_ids.len());
        for id in &caller_ids {
            let record = coordinator
                .adapter()
                .record(*id)
                .expect("captured callers are adapter records");
            callers.push(CallerView {
                id: *id,
                pid: record.pid,
                start_time: record.start_time,
                incarnation: record.incarnation,
                exe: record.exe.clone(),
                app_hint: record.app_hint.clone(),
                launched_by: record.launched_by.clone(),
                launcher_gap: record.launcher_gap.clone(),
                launched_by_origin: record.launched_by_origin,
                launched_by_unit: record.launched_by_unit.clone(),
                exec_observed: record.exec_observed,
                authority: record.authority,
                lifecycle: record.lifecycle,
                lifecycle_reason: record.lifecycle_reason.clone(),
                first_seen_ns: record.first_seen_ns,
                last_seen_ns: record.last_seen_ns,
                retired: record.retired,
            });
        }
        let mut module_ids: Vec<ModuleId> = registry.modules().map(|module| module.id).collect();
        module_ids.sort();
        // Keymeta Task 7 (spec §17.5): the INFO drain's join
        // projection — per-module provider facts plus the run-wide
        // token/mechanism rows and gaps.
        let (provider_infos, provider_observations) = coordinator.provider_info_snapshot();
        let mut modules = Vec::with_capacity(module_ids.len());
        for id in &module_ids {
            let record = registry
                .module(*id)
                .expect("captured modules are registry records");
            let (device_major, device_minor, inode, sha256) = match &record.key {
                crate::discovery::caller_registry::ModuleKey::Physical {
                    dev_major,
                    dev_minor,
                    ino,
                    sha256,
                } => (*dev_major, *dev_minor, *ino, sha256.clone()),
                crate::discovery::caller_registry::ModuleKey::Unidentified { .. } => {
                    (0, 0, 0, None)
                }
            };
            modules.push(ModuleView {
                id: *id,
                paths: record.paths.iter().cloned().collect(),
                device_major,
                device_minor,
                inode,
                sha256,
                build_id: record.build_id.clone(),
                identity_source: record.identity_source.clone(),
                admission: record.admission,
                admission_class: record.admission_class.clone(),
                admission_endpoints: record.admission_endpoints,
                admission_reasons: record.admission_reasons.clone(),
                admission_history: record.admission_history.clone(),
                lifecycle: record.lifecycle,
                unloaded_observed: record.unloaded_observed,
                unbound_use: record.unbound_use.clone(),
                departed_use: record.departed_use.clone(),
                init: ModuleInitView::capture(registry, *id),
                operator_forwarding: false,
                provider_info: provider_infos.get(id).cloned(),
            });
        }
        let mut edge_keys: Vec<(CallerId, ModuleId)> = registry
            .edges()
            .map(|edge| (edge.caller, edge.module))
            .collect();
        edge_keys.sort();
        // Edges whose per-edge feed never materialized but whose instance
        // children hold mechanism/operation claims: their label must not
        // deny the observed feed (see semantics_view).
        let claimed_children: std::collections::BTreeSet<(CallerId, ModuleId)> = registry
            .instance_semantic_edges()
            .filter(|row| {
                row.semantics
                    .as_ref()
                    .is_some_and(EdgeSemantics::has_claims)
            })
            .map(|row| (row.caller, row.module))
            .collect();
        let mut edges = Vec::with_capacity(edge_keys.len());
        for (caller_id, module_id) in &edge_keys {
            let edge = registry
                .edge(*caller_id, *module_id)
                .expect("captured edges are registry records");
            let caller_record = coordinator
                .adapter()
                .record(*caller_id)
                .expect("every captured edge caller resolves in the adapter");
            let module_record = registry
                .module(*module_id)
                .expect("every captured edge module resolves in the registry");
            // The presented coverage overlays a pending first-use row as
            // unknown; every consumer reads through it.
            let coverage = coordinator.presented_coverage(edge);
            // Activity comes only from counted coverage: the pass rise
            // (the signal), or window recency (the dashboard display).
            let counted = matches!(coverage, UseCoverage::Counted { .. });
            let active = counted
                && match basis {
                    ActivityBasis::PerPass => edge.entry_rose_since_previous_pass,
                    ActivityBasis::Recency { now_ns, window_ns } => {
                        registry.entry_recent_within(edge, now_ns, window_ns)
                    }
                };
            let semantics = semantics_view(
                edge.semantics.as_ref(),
                claimed_children.contains(&(*caller_id, *module_id)),
            );
            let op_active = edge
                .semantics
                .as_ref()
                .is_some_and(EdgeSemantics::has_live_operations);
            edges.push(EdgeView {
                caller: *caller_id,
                module: *module_id,
                mapping: edge.mapping,
                mapping_reason: edge.mapping_reason.clone(),
                mapping_evidence: edge.mapping_evidence,
                mapping_first_seen_ns: edge.mapping_first_seen_ns,
                mapping_last_seen_ns: edge.mapping_last_seen_ns,
                mapping_interruptions: edge.mapping_interruptions,
                entry_count: edge.entry_count,
                entry_saturated: edge.entry_saturated,
                entry_first_seen_ns: edge.entry_first_seen_ns,
                entry_last_seen_ns: edge.entry_last_seen_ns,
                entry_in_flight: edge.entry_in_flight,
                entry_observation: registry.entry_observation_for(edge, &coverage).label(),
                presence: Presence::for_edge(caller_record, module_record, edge.mapping),
                capture: Capture::for_edge(caller_record, module_record, edge.mapping, &coverage),
                activity: Activity::for_edge(
                    edge.mapping,
                    edge.entry_in_flight,
                    active,
                    op_active,
                    &coverage,
                ),
                coverage,
                semantics,
            });
        }
        let instances: Vec<InstanceView> = registry
            .instances()
            .map(|r| InstanceView {
                id: r.id,
                caller: r.caller,
                module: r.module,
                state: r.state,
                reason: r.reason.map(|reason| reason.label()),
                first_seen_ns: r.first_seen_ns,
                last_seen_ns: r.last_seen_ns,
            })
            .collect();
        let semantic_edges: Vec<InstanceSemanticView> = registry
            .instance_semantic_edges()
            .map(|r| {
                let mut semantics = semantics_view(r.semantics.as_ref(), false);
                if r.semantics.is_none() {
                    semantics.label = crate::discovery::caller_registry::instance_semantic_label(
                        None,
                        r.api_returns,
                    );
                }
                let mut reasons: Vec<_> = r.reasons.iter().map(|reason| reason.label()).collect();
                reasons.sort_unstable();
                reasons.dedup();
                InstanceSemanticView {
                    instance: r.id,
                    caller: r.caller,
                    module: r.module,
                    api_returns: r.api_returns,
                    saturated: r.saturated,
                    historical_only_returns: r.historical_only_returns,
                    semantics,
                    lossy: r.lossy,
                    reasons,
                }
            })
            .collect();
        let mut gaps: Vec<GapView> = Vec::new();
        let mut notes: Vec<NoteView> = Vec::new();
        for ((gap, &repeats), &class) in registry
            .gaps()
            .iter()
            .zip(registry.gap_repeats())
            .zip(registry.gap_classes())
        {
            match class {
                crate::discovery::caller_registry::GapClass::Loss => {
                    // Repeated-noise families project to their finite
                    // public reason here, so text, JSON and the dashboard
                    // agree; every record keeps its row, attribution and
                    // repeats — folding renames rows, never drops them.
                    let reason = fold_scan_ceiling_reason(&gap.reason)
                        .map(str::to_string)
                        .unwrap_or_else(|| gap.reason.clone());
                    gaps.push(GapView {
                        caller: gap.caller,
                        module: gap.module,
                        pid: gap.pid,
                        subject: gap.subject.clone(),
                        reason,
                        budget: gap.budget,
                        repeats,
                    });
                }
                crate::discovery::caller_registry::GapClass::Note(kind) => {
                    notes.push(NoteView {
                        kind,
                        caller: gap.caller,
                        module: gap.module,
                        pid: gap.pid,
                        subject: gap.subject.clone(),
                        reason: gap.reason.clone(),
                        repeats,
                    });
                }
                crate::discovery::caller_registry::GapClass::Cleared => {}
            }
        }
        let object_observations = coordinator.registry().joint_observations(passes);
        if let Some(gap) = silent_bootstrap_gap(&object_observations, semantic_edges.len(), &gaps) {
            gaps.push(gap);
        }
        // A run stopped before its scans converged names the live
        // in-progress state; per-pass in-progress gaps never accumulate,
        // so this is the only terminal in-progress row, and a converged
        // run shows none.
        if let Some(gap) = coordinator.live_scan_progress_gap() {
            gaps.push(gap);
        }
        // Unfinished work the snapshot resume history could not admit
        // is named with its count (run-wide, protected in concise text).
        if let Some(gap) = coordinator.live_scan_history_gap() {
            gaps.push(gap);
        }
        // Membership walks cut short while decode cursors resumed record
        // no per-pass row; the run counts them until a complete walk.
        if let Some(gap) = coordinator.live_walk_incomplete_gap() {
            gaps.push(gap);
        }
        let limits = registry.limits();
        let (observed_edges, saturated_edges) = registry.counter_census();
        let dropped_pairs = coordinator.pruned_pair_totals();
        let unbound_summary = registry.unidentified_exe_summary();
        let departed = registry.departed_totals();
        let render_index = PresentationRenderIndex::build(&instances, &semantic_edges);
        let (excluded_modules, unmatched_excludes) = coordinator.excluded_snapshot();
        let module_keys: Vec<(ModuleId, String, (u64, u64), u64)> = modules
            .iter()
            .flat_map(|module| {
                let device = (module.device_major, module.device_minor);
                let paths: Vec<&str> = if module.paths.is_empty() {
                    vec![""]
                } else {
                    module.paths.iter().map(String::as_str).collect()
                };
                paths
                    .into_iter()
                    .map(move |path| (module.id, path.to_string(), device, module.inode))
            })
            .collect();
        let (forwarding_declared, unmatched_forwarding) =
            crate::render::match_forwarding_inputs(coordinator.forwarding_inputs(), &module_keys);
        let unmatched_modules =
            crate::render::match_module_inputs(coordinator.module_inputs(), &module_keys);
        let declared: std::collections::BTreeSet<ModuleId> =
            forwarding_declared.into_iter().collect();
        for module in &mut modules {
            module.operator_forwarding = declared.contains(&module.id);
        }
        Ok(Self {
            scope_label: scope_label.to_string(),
            started_ns,
            ended_ns,
            passes,
            usage_feed: registry.usage_feed(),
            native_witnesses: registry.witness_census().clone(),
            witness_placement: registry.witness_placement(),
            unbound_images: registry.unidentified_images(),
            unbound_images_saturated: registry.unidentified_images_saturated(),
            identity_unavailable_refused: coordinator.identity_unavailable_refused(),
            identity_budget_exhausted: coordinator.identity_budget_exhausted(),
            unbound_exe_groups: unbound_summary.groups,
            unbound_oldest_pids: unbound_summary.oldest,
            unbound_fold_overflow_images: unbound_summary.overflow_images,
            unbound_fold_overflow_calls: unbound_summary.overflow_calls,
            unbound_pids_dropped: registry.unidentified_pids_dropped(),
            caller_metadata: coordinator.metadata_frame(),
            callers,
            modules,
            edges,
            instances,
            semantic_edges,
            instance_reload_not_excluded: coordinator.reload_disclosure_for_inventory(),
            render_index,
            gaps,
            gaps_suppressed: registry.gaps_suppressed(),
            pending_aggregate_loss: registry.pending_aggregate_loss(),
            notes,
            notes_suppressed: registry.notes_suppressed(),
            excluded_modules,
            unmatched_excludes,
            unmatched_forwarding,
            unmatched_modules,
            semantic_capture: crate::inventory_semantics::SemanticCaptureSummary::default(),
            // No Joint evidence reaches the live registry today
            // (live-loop carry): the projection is honestly
            // unavailable at this pass revision, S1 unaffected.
            // Guarded H9 section (N1): retained Joint evidence
            // commits; without it this stays unavailable, exactly as
            // before (production holds no receipts, seals or
            // projections).
            object_observations,
            prearm: coordinator.prearm_rows(),
            budgets: BudgetView {
                callers_limit: limits.max_callers,
                callers_occupied: coordinator.adapter().len(),
                callers_refused: coordinator
                    .adapter()
                    .admit_refused()
                    .saturating_add(registry.callers_refused()),
                callers_retired: coordinator.retired_callers(),
                callers_retired_with_calls: coordinator.retired_with_calls(),
                callers_late_refused: registry.retired_mapping_refusals(),
                modules_limit: limits.max_modules,
                modules_occupied: registry.module_count(),
                modules_refused: registry.modules_refused(),
                edges_limit: limits.max_edges,
                edges_occupied: registry.edge_count(),
                edges_refused: registry.edges_refused(),
                edges_folded: departed.edges,
                edges_folded_entries: departed.entries,
                departed_mech_overflow: departed.mech_overflow,
                departed_identities_dropped: departed.identities_dropped,
                endpoints_limit: limits.max_endpoints,
                endpoints_occupied: registry.endpoints_total(),
                endpoints_refused: registry.endpoints_refused(),
                inventory_endpoints_limit: usize::try_from(
                    coordinator.attach_set().budget().endpoint_limit(),
                )
                .unwrap_or(usize::MAX),
                inventory_endpoints_occupied: coordinator.attach_set().len(),
                inventory_endpoints_refused: coordinator.attach_set().endpoint_refusals(),
                inventory_modules_limit: usize::try_from(
                    coordinator.attach_set().budget().endpoint_limit(),
                )
                .unwrap_or(usize::MAX),
                inventory_modules_occupied: coordinator.attach_set().module_records(),
                inventory_modules_refused: coordinator.attach_set().module_record_refusals(),
                counters_observed: observed_edges,
                counters_saturated: saturated_edges,
                semantic_limit: limits.max_semantic_states,
                semantic_occupied: registry.semantic_occupied(),
                semantic_unknown_edges: registry.semantic_unknown_edges(),
                semantic_refused: registry.semantic_refused(),
                semantic_folded_claims: departed.has_claims,
                instances_limit: registry.instance_limit(),
                instances_occupied: registry.instances().count(),
                instances_refused: registry.instance_refused(),
                instances_folded: departed.instances_folded,
                instance_semantic_occupied: registry.instance_semantic_occupied(),
                instance_semantic_unknown_edges: registry.instance_semantic_unknown_edges(),
                instance_semantic_refused: registry.instance_semantic_refused(),
                instance_negative_limit: registry.instance_negative_limit(),
                instance_negative_occupied: registry.instance_negative_occupied(),
                instance_negative_refused: registry.instance_negative_refused(),
                instance_negative_exhausted: registry.instance_negative_exhausted(),
                instance_semantic_resources: SemanticResourceView {
                    charges: registry.semantic_resource_snapshot(),
                    occupancy: registry.semantic_resource_occupancy(),
                },
                retained_limit: limits.max_gaps,
                retained: registry.gaps().len(),
                retained_suppressed: registry.gaps_suppressed(),
                preadmission: coordinator.preadmission_counters(),
                native_pair_dropped_rows: dropped_pairs.0,
                native_pair_dropped_base: dropped_pairs.1,
                native_pair_prune_overflow: coordinator.pair_prune_overflow(),
                native_pair_fold_memory_overflow: coordinator.pair_fold_memory_overflow(),
                native_exec_prune_overflow: coordinator.exec_prune_overflow(),
            },
            key_operations_requested: coordinator.key_operations_requested(),
            key_sizes_requested: coordinator.key_sizes_requested(),
            provider_info_requested: coordinator.provider_info_requested(),
            manifests_present: coordinator.has_manifests(),
            joint_audit_subjects: {
                let diagnosis = coordinator.joint_audit_subject_diagnosis();
                (!diagnosis.is_empty()).then_some(diagnosis)
            },
            provider_observations: (!provider_observations.is_empty())
                .then_some(provider_observations),
        })
    }

    pub(crate) fn semantic_children(
        &self,
        caller: CallerId,
        module: ModuleId,
    ) -> SemanticChildren<'_> {
        self.render_index
            .children(&self.instances, &self.semantic_edges, caller, module)
    }
}

/// What an edge's semantic column reads while its per-edge feed stays
/// withheld but its instance children hold claims: the per-edge summary
/// is unknown, never the observed feed. Wording only; the S1 shape and
/// the childless withheld rendering are unchanged.
const SEMANTIC_WITHHELD_WITH_CLAIMED_CHILDREN: &str =
    "unknown (per-edge summary withheld; see semantic children)";

/// One edge's semantic label: the reducer's own label when state is
/// materialized, else the withheld rendering (naming claimed instance
/// children when the edge has any). Shared by the view builder and
/// the departed fold so folded labels read exactly like live rows.
pub(crate) fn edge_semantic_label(
    state: Option<&EdgeSemantics>,
    claimed_children: bool,
) -> &'static str {
    match state {
        None => {
            if claimed_children {
                SEMANTIC_WITHHELD_WITH_CLAIMED_CHILDREN
            } else {
                SEMANTIC_UNKNOWN
            }
        }
        Some(state) => state.label(),
    }
}

/// Project one edge's semantic state into its owned view: the label
/// always, the mechanism rows and operation aggregates iff the edge
/// holds claims. Withheld edges keep the exact U0 unknown rendering,
/// except an edge with claimed instance children, which names them.
fn semantics_view(state: Option<&EdgeSemantics>, claimed_children: bool) -> EdgeSemanticsView {
    let Some(state) = state else {
        return EdgeSemanticsView {
            label: edge_semantic_label(None, claimed_children),
            mechanisms: Vec::new(),
            operations: None,
        };
    };
    let label = edge_semantic_label(Some(state), claimed_children);
    if !state.has_claims() {
        return EdgeSemanticsView {
            label,
            mechanisms: Vec::new(),
            operations: None,
        };
    }
    let mechanisms = state
        .mechanisms()
        .iter()
        .map(|(id, stat)| MechanismView {
            id: *id,
            name: crate::mechanism_names::mechanism_name(*id),
            operations: stat.ops.iter().copied().collect(),
            calls: stat.calls,
            errors: stat.errors,
            last_seen_ns: stat.last_seen_ns,
            functions: stat.functions.iter().cloned().collect(),
            returns: stat.returns.iter().copied().collect(),
            truncated: stat.truncated,
        })
        .collect();
    let operations = OperationsView {
        calls: state.calls(),
        started: state.started(),
        completed: state.completed(),
        cancelled: state.cancelled(),
        failed: state.failed(),
        unknown: state.unknown(),
        orphans: state.orphans(),
        dropped: state.dropped(),
        last_seen_ns: state.last_seen_ns(),
        active: state
            .active_summary()
            .into_iter()
            .map(|(category, op_state, count)| ActiveOpView {
                category,
                state: op_state.label(),
                count,
            })
            .collect(),
        evidence: state.evidence(),
    };
    EdgeSemanticsView {
        label,
        mechanisms,
        operations: Some(operations),
    }
}

/// One edge's semantic snapshot segment: the label, plus — when the
/// edge holds claims — every mechanism row (verbatim id, name,
/// categories, counts, recency, provenance) and the operation
/// aggregates. Unknown edges render the bare label, exactly as U0.
fn snapshot_semantics_at(edge: &EdgeView, now_ns: u64) -> String {
    snapshot_semantics_view_at(&edge.semantics, now_ns)
}

fn snapshot_semantics_view_at(semantics: &EdgeSemanticsView, now_ns: u64) -> String {
    let Some(operations) = semantics.operations.as_ref() else {
        return semantics.label.to_string();
    };
    let ago = |then_ns: u64| crate::render::fmt_ns(Some(now_ns.saturating_sub(then_ns)));
    let mut mechs = Vec::with_capacity(semantics.mechanisms.len());
    for mech in &semantics.mechanisms {
        let id = match mech.name {
            Some(name) => format!("{name}/0x{:x}", mech.id),
            None => format!("0x{:x}", mech.id),
        };
        let by = escape_controls(&mech.functions.join(",")).into_owned();
        let rv = mech
            .returns
            .iter()
            .map(|rv| format!("0x{rv:x}"))
            .collect::<Vec<_>>()
            .join(",");
        mechs.push(format!(
            "[{id} {} calls={} errors={} last={} ago by=[{by}] rv=[{rv}]{}]",
            mech.operations.join(","),
            mech.calls,
            mech.errors,
            ago(mech.last_seen_ns),
            if mech.truncated { " truncated" } else { "" },
        ));
    }
    let active = operations
        .active
        .iter()
        .map(|op| format!("{}:{}x{}", op.category, op.state, op.count))
        .collect::<Vec<_>>()
        .join(",");
    let evidence = operations.evidence;
    format!(
        "{} mechs {} ops [calls={} started={} completed={} cancelled={} failed={} unknown={} orphans={} dropped={} last={} ago] active [{active}] evidence [state_reconciliations={} session_cancel_ambiguities={} session_cancel_unknown_flags={} operation_state_imports={} auth_state_ambiguities={} semantic_capture_failures={} async_duplicates={} async_evictions={} unmatched_closes={}]",
        semantics.label,
        mechs.join(" "),
        operations.calls,
        operations.started,
        operations.completed,
        operations.cancelled,
        operations.failed,
        operations.unknown,
        operations.orphans,
        operations.dropped,
        ago(operations.last_seen_ns),
        evidence.state_reconciliations,
        evidence.session_cancel_ambiguities,
        evidence.session_cancel_unknown_flags,
        evidence.operation_state_imports,
        evidence.auth_state_ambiguities,
        evidence.semantic_capture_failures,
        evidence.async_duplicates,
        evidence.async_evictions,
        evidence.unmatched_closes,
    )
}

/// One edge's coverage in words: ONE wording shared by pager snapshots
/// and dashboard frames (JSON carries the structured
/// `entries.coverage`). Never says "observed" for a zero it cannot
/// prove: witnessed use is "used", an unknown names its reason.
/// Instants render relative to `now_ns` with units — raw monotonic
/// nanoseconds never reach text (JSON keeps `*_ns` with its unit).
pub(crate) fn coverage_label_at(coverage: &UseCoverage, now_ns: u64) -> String {
    let ago = |then_ns: u64| crate::render::fmt_ns(Some(now_ns.saturating_sub(then_ns)));
    match coverage {
        UseCoverage::Counted {
            since_ns,
            lossy: false,
            ..
        } => format!("counted exactly for the last {}", ago(*since_ns)),
        UseCoverage::Counted {
            lossy: true,
            pid_exit: true,
            ..
        } => "counted until the PID target exited (lower bound)".to_string(),
        UseCoverage::Counted {
            since_ns,
            lossy: true,
            ..
        } => format!(
            "counted for the last {} (lossy: some records dropped)",
            ago(*since_ns)
        ),
        UseCoverage::Witnessed { first_ns } => {
            format!("used, count unavailable (first use {} ago)", ago(*first_ns))
        }
        UseCoverage::WatchedNoUse {
            since_ns,
            until_ns: None,
        } => format!("no use for the last {}", ago(*since_ns)),
        UseCoverage::WatchedNoUse {
            since_ns,
            until_ns: Some(until_ns),
        } => format!(
            "no use for {} (watch ended {} ago)",
            crate::render::fmt_ns(Some(until_ns.saturating_sub(*since_ns))),
            ago(*until_ns)
        ),
        UseCoverage::Unknown(reason) => format!("unknown ({})", reason.text()),
    }
}

/// One edge's coverage with its pre-watch window: when a watched
/// edge's mapping predates its watch, the covered-interval "no use"
/// keeps its scope but names the missed window beside it, so the
/// coverage never reads as a bare "no use" while calls before the
/// watch were missed. Other coverages delegate to
/// [`coverage_label_at`].
pub(crate) fn coverage_label_for_edge_at(edge: &EdgeView, now_ns: u64) -> String {
    let base = coverage_label_at(&edge.coverage, now_ns);
    let UseCoverage::WatchedNoUse { since_ns, .. } = &edge.coverage else {
        return base;
    };
    if edge.mapping_first_seen_ns == 0 || edge.mapping_first_seen_ns >= *since_ns {
        return base;
    }
    let before = crate::render::fmt_ns(Some(since_ns.saturating_sub(edge.mapping_first_seen_ns)));
    format!(
        "{base}; mapped at least {before} before the watch started, earlier calls are not counted"
    )
}

/// The dashboard's compact entry count: the number only where it is a
/// fact (a counted or ongoing watched edge, or a positive count — `+`
/// marks a lossy lower bound), `?` where the count is unavailable
/// (unknown coverage, witnessed use without a count, or a frozen watch,
/// whose zero holds only for its interval). A zero never reads as a
/// fact the coverage cannot back.
pub(crate) fn entries_display(edge: &EdgeView) -> String {
    match &edge.coverage {
        UseCoverage::Counted { lossy: true, .. } if edge.entry_count > 0 => {
            format!("{}+", edge.entry_count)
        }
        UseCoverage::Counted { lossy: false, .. }
        | UseCoverage::WatchedNoUse { until_ns: None, .. } => edge.entry_count.to_string(),
        _ if edge.entry_count > 0 => edge.entry_count.to_string(),
        _ => "?".to_string(),
    }
}

/// One module's admission history in words
/// (`refused->admitted@32.10s ago`), empty when the first verdict still
/// stands. `now_ns` anchors the relative wording; raw monotonic
/// nanoseconds never reach text.
pub(crate) fn admission_history_label_at(history: &[AdmissionChange], now_ns: u64) -> String {
    history
        .iter()
        .map(|change| {
            format!(
                "{}->{}@{} ago",
                change.from.label(),
                change.to.label(),
                crate::render::fmt_ns(Some(now_ns.saturating_sub(change.at_ns)))
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Semantic budget status: `withheld` while no edge holds semantic
/// state and none ever folded claims, `observed` once any does. ONE
/// computation shared by the JSON document, pager snapshots, and
/// dashboard headers.
pub(crate) fn semantic_status(budgets: &BudgetView) -> &'static str {
    if budgets.semantic_occupied > 0 || budgets.semantic_folded_claims {
        "observed"
    } else {
        "withheld"
    }
}

/// Resolve a retained caller incarnation, never the current image of its PID.
fn retained_caller(presentation: &Presentation, caller: CallerId) -> Option<&CallerView> {
    presentation
        .callers
        .binary_search_by_key(&caller, |view| view.id)
        .ok()
        .map(|index| &presentation.callers[index])
}

/// Last nonempty Linux path component, preserving only the retained deletion
/// marker. Escaping happens before a label reaches any terminal layout.
fn retained_path_label(path: Option<&str>, unknown: &str) -> String {
    let Some(path) = path else {
        return unknown.into();
    };
    let (path, deleted) = path
        .strip_suffix(" (deleted)")
        .map_or((path, ""), |path| (path, " (deleted)"));
    let Some(basename) = path.rsplit('/').find(|part| !part.is_empty()) else {
        return unknown.into();
    };
    escape_controls(&format!("{basename}{deleted}")).into_owned()
}

/// Executable name from the retained caller ID; labels are not identity keys.
/// A retained app hint appends in brackets (`python3 [tool]`); the hint is
/// display-only and never changes counts, joins, or identity.
pub(crate) fn application_label(presentation: &Presentation, caller: CallerId) -> String {
    let base = retained_path_label(
        retained_caller(presentation, caller)
            .and_then(|caller| caller.exe.as_ref())
            .and_then(|exe| exe.path.as_deref()),
        "Unknown executable",
    );
    let hint = retained_caller(presentation, caller).and_then(|caller| caller.app_hint.as_ref());
    match hint {
        Some(hint) => format!("{base} [{}]", escape_controls(&hint.value)),
        None => base,
    }
}

/// Full retained path, preserving only the trailing deletion marker.
/// Provider lines name the whole path so two same-named files stay
/// distinguishable; escaping happens before a label reaches any layout.
fn retained_full_path_label(path: Option<&str>, unknown: &str) -> String {
    let Some(path) = path else {
        return unknown.into();
    };
    let (path, deleted) = path
        .strip_suffix(" (deleted)")
        .map_or((path, ""), |path| (path, " (deleted)"));
    if path.is_empty() {
        return unknown.into();
    }
    escape_controls(&format!("{path}{deleted}")).into_owned()
}

/// Module path from its first retained path, keeping physical IDs separate.
pub(crate) fn module_label(presentation: &Presentation, module: ModuleId) -> String {
    let path = presentation
        .modules
        .binary_search_by_key(&module, |view| view.id)
        .ok()
        .and_then(|index| presentation.modules[index].paths.first())
        .map(String::as_str);
    retained_full_path_label(path, "Unknown module")
}

/// Full origin identity behind one provider head: the canonical pod
/// UID, container ID and parsed runtime. Freshness is not identity: a
/// sampled row and its aged twin describe one origin. Display prefixes
/// are not identity either: two containers can share a 12-hex prefix.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct ModuleOriginKey {
    pod: Option<String>,
    container: Option<String>,
    runtime: Option<&'static str>,
}

/// Bracketed origin for a provider head from its mapping callers' opt-in
/// container metadata: `[container <12hex> (<runtime>, cgroup hint)]` when
/// every labeled caller agrees on one [`ModuleOriginKey`],
/// `[multiple origins]` when labeled callers carry two or more, and none
/// when no caller carries a label (host-only callers or the
/// `--caller-metadata` frame off). Agreement compares full canonical IDs,
/// never truncated display prefixes, and never freshness: a stale twin
/// of a sampled row is the same origin. The single-origin head reuses
/// the caller scope label (the sampled row's when one is sampled, else
/// the first), so the head and the per-caller scope lines cannot drift.
/// Display-only: the per-caller scope lines keep each row's own
/// freshness marker and JSON carries the full IDs. Never reads new
/// process data.
fn module_origin_suffix(presentation: &Presentation, module: ModuleId) -> Option<String> {
    use crate::caller_metadata::presentation::{
        MetadataStatus, concise_scope_label, runtime_label,
    };
    use std::collections::BTreeMap;
    let mut origins: BTreeMap<ModuleOriginKey, Vec<(MetadataStatus, String)>> = BTreeMap::new();
    for edge in &presentation.edges {
        if edge.module != module {
            continue;
        }
        let metadata = presentation.caller_metadata.metadata(edge.caller);
        if let Some(metadata) = metadata
            && let Some(label) = concise_scope_label(&metadata, false)
        {
            origins
                .entry(ModuleOriginKey {
                    pod: metadata.pod.uid.map(|uid| uid.as_str().to_string()),
                    container: metadata.container.id.map(|id| id.as_str().to_string()),
                    runtime: metadata.container.runtime.map(runtime_label),
                })
                .or_default()
                .push((metadata.status, label));
        }
    }
    match origins.len() {
        0 => None,
        1 => {
            let (_, rows) = origins.into_iter().next().expect("one origin counted");
            let (_, label) = rows
                .iter()
                .find(|(status, _)| *status == MetadataStatus::Sampled)
                .or(rows.first())
                .expect("one row counted");
            Some(format!(" [{label}]"))
        }
        _ => Some(" [multiple origins]".to_string()),
    }
}

/// Structured provider head for width-bounded cells: the retained
/// path plus the optional `[dev major:minor ino inode]` identity and
/// bracketed container-origin suffixes as one separate part (empty when
/// neither applies). Width-bounded cells truncate only the path and keep
/// the suffix part only when it fits alongside; the `[mN]` id keeps rows
/// distinct and unbounded snapshots/JSON keep the full label via
/// [`module_display_name`]. Returned parts are already escaped; callers
/// must not re-split the flat label on ` [` since a path can contain it.
pub(crate) fn module_display_parts(
    presentation: &Presentation,
    module: ModuleId,
) -> (String, String) {
    use std::collections::BTreeMap;
    let mut heads: BTreeMap<String, usize> = BTreeMap::new();
    for candidate in &presentation.modules {
        let head = format!(
            "{}{}",
            module_label(presentation, candidate.id),
            module_origin_suffix(presentation, candidate.id).unwrap_or_default()
        );
        *heads.entry(head).or_default() += 1;
    }
    let base = module_label(presentation, module);
    if base == "Unknown module" {
        return (base, String::new());
    }
    let origin = module_origin_suffix(presentation, module).unwrap_or_default();
    let duplicate = heads
        .get(&format!("{base}{origin}"))
        .is_some_and(|count| *count > 1);
    if !duplicate {
        return (base, origin);
    }
    let identity = presentation
        .modules
        .binary_search_by_key(&module, |view| view.id)
        .ok()
        .map(|index| {
            let view = &presentation.modules[index];
            format!(
                " [dev {}:{} ino {}]",
                view.device_major, view.device_minor, view.inode
            )
        })
        .unwrap_or_default();
    (base, format!("{identity}{origin}"))
}

/// One provider head for every inventory text view: the full retained
/// path, a `[dev major:minor ino inode]` identity suffix when two
/// modules would otherwise read identically (same path string, e.g. one
/// file seen through two mounts), and the bracketed container origin
/// when its callers carry one. Unique host paths print bare.
pub(crate) fn module_display_name(presentation: &Presentation, module: ModuleId) -> String {
    let (base, extra) = module_display_parts(presentation, module);
    format!("{base}{extra}")
}

/// Human explanation of existing evidence, with positive history first.
/// `now_ns` anchors the relative coverage wording; see [`coverage_label_at`].
pub(crate) fn observation_label_at(edge: &EdgeView, now_ns: u64) -> String {
    if edge.entry_count > 0 {
        let mut label = format!("At least {} entries observed", edge.entry_count);
        if edge.entry_saturated {
            label.push_str(" (counter saturated)");
        }
        if matches!(edge.coverage, UseCoverage::Counted { lossy: true, .. }) {
            label.push_str(" (capture incomplete)");
        }
        return label;
    }
    match &edge.coverage {
        UseCoverage::Witnessed { .. } => "Use observed; count unavailable".into(),
        UseCoverage::WatchedNoUse { since_ns, .. } => {
            // A mapping first seen before the watch started leaves a
            // pre-watch window whose calls are not counted: name it. A
            // zero (unknown) or post-watch first sighting keeps the
            // plain covered-interval line.
            if edge.mapping_first_seen_ns > 0 && edge.mapping_first_seen_ns < *since_ns {
                let before = crate::render::fmt_ns(Some(
                    since_ns.saturating_sub(edge.mapping_first_seen_ns),
                ));
                return format!(
                    "No entries observed during the covered interval; mapped at least {before} \
                     before the watch started, earlier calls are not counted"
                );
            }
            "No entries observed during the covered interval".into()
        }
        UseCoverage::Counted { lossy: false, .. } => {
            "No entries observed in counted interval".into()
        }
        UseCoverage::Counted { lossy: true, .. } => "Activity unknown; capture incomplete".into(),
        UseCoverage::Unknown(UnknownReason::PendingFirstUse) => "Observation pending".into(),
        UseCoverage::Unknown(UnknownReason::ScanOnly) if edge.mapping == MappingState::Mapped => {
            "Module mapped; activity not captured".into()
        }
        UseCoverage::Unknown(UnknownReason::ScanOnly) => "Activity not captured".into(),
        UseCoverage::Unknown(_) => {
            format!(
                "Activity unknown; {}",
                escape_controls(&coverage_label_at(&edge.coverage, now_ns))
            )
        }
    }
}

/// Lifecycle explanation of this retained incarnation, secondary to its name.
pub(crate) fn caller_lifecycle_label(caller: &CallerView) -> Option<&'static str> {
    match caller.lifecycle {
        CallerLifecycle::Mapped => None,
        CallerLifecycle::ExecRetired => Some("Application executed a new image"),
        CallerLifecycle::Exited => Some("Process exited"),
        CallerLifecycle::Unknown => Some("Process state unknown"),
    }
}

/// Display name of one launcher-chain link: the app-identity label when
/// a future lane fills it, else the exe basename, else `pid N`.
fn launcher_link_name(ancestor: &LauncherAncestor) -> String {
    ancestor
        .label
        .as_deref()
        .or(ancestor.exe.as_deref())
        .map(|name| escape_controls(name).into_owned())
        .unwrap_or_else(|| format!("pid {}", ancestor.pid))
}

/// The `-v` launcher chain for one caller (`app <- parent <- ...`,
/// repeated identical wrappers collapsed as `sh (x2)`), or `None` when
/// no ancestors were captured and no unit applies. A partial chain
/// keeps the ancestors read plus the named gap; an init-only parent
/// with a unit renders `app (from unit)`; gap-only detail stays in JSON.
pub(crate) fn launcher_chain_text(presentation: &Presentation, caller: CallerId) -> Option<String> {
    let record = retained_caller(presentation, caller)?;
    if record.launched_by.is_empty() {
        if record.launched_by_origin == LauncherOrigin::InitParent
            && let Some(unit) = record.launched_by_unit.as_deref()
        {
            return Some(format!(
                "{} (from {})",
                application_label(presentation, caller),
                escape_controls(unit)
            ));
        }
        return None;
    }
    let mut parts = vec![application_label(presentation, caller)];
    for (ancestor, folded) in collapse_launcher_chain(&record.launched_by) {
        let mut link = launcher_link_name(&ancestor);
        if folded > 0 {
            link.push_str(&format!(" (x{})", folded + 1));
        }
        parts.push(link);
    }
    let mut text = parts.join(" <- ");
    if let Some(gap) = record.launcher_gap.as_ref() {
        text.push_str(&format!(" <- ? ({})", escape_controls(&gap.reason)));
    }
    Some(text)
}

/// The concise one-hop suffix (` (from cron)`, or ` (from unit)` for an
/// init-only parent with a `.service` systemd unit), or `None` when the
/// caller has no named parent and no service unit. Concise shows named
/// links and `.service` units only: a nameless first link (`pid N` in
/// `-v`) and scopes/transient units print no suffix here and stay in
/// `-v` and JSON. Capture already filters init, the user manager and
/// container inits, so any recorded first link is meaningful. One
/// helper so the app-identity lane merges its label here.
pub(crate) fn caller_origin_suffix(
    presentation: &Presentation,
    caller: CallerId,
) -> Option<String> {
    let record = retained_caller(presentation, caller)?;
    if let Some(parent) = record.launched_by.first() {
        let name = parent.label.as_deref().or(parent.exe.as_deref())?;
        return Some(format!(" (from {})", escape_controls(name)));
    }
    if record.launched_by_origin == LauncherOrigin::InitParent
        && let Some(unit) = record.launched_by_unit.as_deref()
        && unit.ends_with(".service")
    {
        return Some(format!(" (from {})", escape_controls(unit)));
    }
    None
}

/// One operation category's terminal counts across the proved and
/// unknown buckets: completed, failed and active with the category's
/// unit. Counts only — never object identity.
pub(crate) struct KeyOpTally {
    pub category: &'static str,
    pub completed: u64,
    pub failed: u64,
    pub active: u64,
    pub unit: &'static str,
}

/// F16 (7.05 PQC): the concise display name for a PQC
/// `metadata_at_use` label, or `None` for every non-PQC label. The
/// single display authority behind the snapshot's PQC spotlight; the
/// contract test pins coverage against all eighteen labels.
pub(crate) fn pqc_display_label(metadata_at_use: &str) -> Option<&'static str> {
    match metadata_at_use {
        "ml_dsa_44" => Some("ML-DSA-44"),
        "ml_dsa_65" => Some("ML-DSA-65"),
        "ml_dsa_87" => Some("ML-DSA-87"),
        "ml_kem_512" => Some("ML-KEM-512"),
        "ml_kem_768" => Some("ML-KEM-768"),
        "ml_kem_1024" => Some("ML-KEM-1024"),
        "slh_dsa_sha2_128s" => Some("SLH-DSA-SHA2-128S"),
        "slh_dsa_shake_128s" => Some("SLH-DSA-SHAKE-128S"),
        "slh_dsa_sha2_128f" => Some("SLH-DSA-SHA2-128F"),
        "slh_dsa_shake_128f" => Some("SLH-DSA-SHAKE-128F"),
        "slh_dsa_sha2_192s" => Some("SLH-DSA-SHA2-192S"),
        "slh_dsa_shake_192s" => Some("SLH-DSA-SHAKE-192S"),
        "slh_dsa_sha2_192f" => Some("SLH-DSA-SHA2-192F"),
        "slh_dsa_shake_192f" => Some("SLH-DSA-SHAKE-192F"),
        "slh_dsa_sha2_256s" => Some("SLH-DSA-SHA2-256S"),
        "slh_dsa_shake_256s" => Some("SLH-DSA-SHAKE-256S"),
        "slh_dsa_sha2_256f" => Some("SLH-DSA-SHA2-256F"),
        "slh_dsa_shake_256f" => Some("SLH-DSA-SHAKE-256F"),
        _ => None,
    }
}

/// F16 (7.05 PQC): the v5 vocabulary rank of a PQC
/// `metadata_at_use` label (0..18 in contract §5 table order), or
/// `None` for every non-PQC label. The spotlight's sort authority;
/// the rank test pins this order against `METADATA_LABELS_V5`.
fn pqc_label_rank(metadata_at_use: &str) -> Option<u8> {
    match metadata_at_use {
        "ml_dsa_44" => Some(0),
        "ml_dsa_65" => Some(1),
        "ml_dsa_87" => Some(2),
        "ml_kem_512" => Some(3),
        "ml_kem_768" => Some(4),
        "ml_kem_1024" => Some(5),
        "slh_dsa_sha2_128s" => Some(6),
        "slh_dsa_shake_128s" => Some(7),
        "slh_dsa_sha2_128f" => Some(8),
        "slh_dsa_shake_128f" => Some(9),
        "slh_dsa_sha2_192s" => Some(10),
        "slh_dsa_shake_192s" => Some(11),
        "slh_dsa_sha2_192f" => Some(12),
        "slh_dsa_shake_192f" => Some(13),
        "slh_dsa_sha2_256s" => Some(14),
        "slh_dsa_shake_256s" => Some(15),
        "slh_dsa_sha2_256f" => Some(16),
        "slh_dsa_shake_256f" => Some(17),
        _ => None,
    }
}

/// F16 (7.05 PQC): one proved (label, category) aggregate for the
/// snapshot's PQC spotlight. Counts only — never object identity.
pub(crate) struct PqcKeySegment {
    pub display: &'static str,
    pub category: &'static str,
    pub completed: u64,
    pub failed: u64,
    pub active: u64,
}

/// F16 (7.05 PQC): proved completions per (PQC label, category)
/// across primary-role rows only (secondary rows stand beside,
/// never double-counted — the H9 §82 rule the tallies follow).
/// Unknown summaries carry no key, so they contribute nothing.
/// Segments sort by (v5 vocabulary rank of the label, category)
/// — label bytes and display bytes both sort `ML-KEM-1024` before
/// `ML-KEM-512`, so the rank carries the table order — and name
/// proved completions only; empty when no PQC-labelled proved
/// completion exists, in which case the snapshot shows no suffix.
pub(crate) fn pqc_key_breakdown(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<PqcKeySegment> {
    use std::collections::BTreeMap;
    let secondary = crate::key_operation_projection::SECONDARY_ROLE;
    let mut by_label: BTreeMap<(u8, &str), (&str, u64, u64, u64)> = BTreeMap::new();
    for row in &observations.key_operations {
        if row.role == secondary {
            continue;
        }
        let Some(display) = pqc_display_label(row.metadata_at_use) else {
            continue;
        };
        let Some(rank) = pqc_label_rank(row.metadata_at_use) else {
            continue;
        };
        let entry = by_label
            .entry((rank, row.category))
            .or_insert((display, 0, 0, 0));
        entry.1 = entry.1.saturating_add(row.completed);
        entry.2 = entry.2.saturating_add(row.failed);
        entry.3 = entry.3.saturating_add(row.active);
    }
    by_label
        .into_iter()
        .filter(|(_, (_, completed, _, _))| *completed > 0)
        .map(
            |((_, category), (display, completed, failed, active))| PqcKeySegment {
                display,
                category,
                completed,
                failed,
                active,
            },
        )
        .collect()
}

/// Per-category terminals across proved and unknown buckets; the
/// unit comes from the rows (one unit per category, by contract).
/// Each operation counts ONCE (H9 §82): the primary association's
/// row carries the tally while secondary association rows stand
/// beside it, never double-counted. Unknown summaries already
/// partition once per primary. Tallies sort by category. Shared by
/// the text snapshot and the dashboard projection line.
pub(crate) fn key_operation_tallies(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<KeyOpTally> {
    use std::collections::BTreeMap;
    let secondary = crate::key_operation_projection::SECONDARY_ROLE;
    let mut categories: BTreeMap<&str, (u64, u64, u64, &str)> = BTreeMap::new();
    for row in &observations.key_operations {
        if row.role == secondary {
            continue;
        }
        let slot = categories
            .entry(row.category)
            .or_insert((0, 0, 0, row.unit));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
    }
    for row in &observations.unknown_key_operations {
        let slot = categories
            .entry(row.category)
            .or_insert((0, 0, 0, row.unit));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
    }
    categories
        .into_iter()
        .map(|(category, (completed, failed, active, unit))| KeyOpTally {
            category,
            completed,
            failed,
            active,
            unit,
        })
        .collect()
}

/// One provider's proved-key tallies for the readable key-operations
/// block: per-category terminals over the group's non-secondary rows
/// (H9 §82, like [`key_operation_tallies`]), with the provider's
/// display name and the group's sorted instance labels (verbose
/// only). Rows whose instance resolves to no snapshot module share
/// the one unidentified group, never the raw label in concise text.
struct KeyProviderGroup {
    name: String,
    unidentified: bool,
    instances: Vec<String>,
    tallies: Vec<KeyOpTally>,
    /// Per-category inferred-key parentheticals (§10.3): present only
    /// where inference adds information (unknown-metadata rows with
    /// valued or conflicting inference).
    notes: std::collections::BTreeMap<&'static str, String>,
}

/// One (group, category) inference partition: valued completions by
/// combined label, conflicting completions, and the unknown residual.
#[derive(Default)]
struct InferredPartition {
    valued: std::collections::BTreeMap<String, u64>,
    conflicting: u64,
    unknown: u64,
}

/// Proved rows grouped by resolved provider module: instances on one
/// module merge into its group; unresolvable labels share the
/// unidentified group. Groups form from non-secondary rows only, so
/// the header's provider count matches the lines below it. Sorted by
/// display name with the unidentified group last.
fn key_provider_groups(
    presentation: &Presentation,
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<KeyProviderGroup> {
    use std::collections::{BTreeMap, BTreeSet};
    let secondary = crate::key_operation_projection::SECONDARY_ROLE;
    let mut modules: BTreeMap<String, ModuleId> = BTreeMap::new();
    for instance in &presentation.instances {
        modules
            .entry(instance.id.label())
            .or_insert(instance.module);
    }
    // Folded instances keep their provider through the departed
    // aggregate: live rows win (labels are never reused, so the two
    // maps never truly collide).
    for module in &presentation.modules {
        let Some(departed) = module.departed_use.as_ref() else {
            continue;
        };
        for instance in departed.folded_instances.keys() {
            modules.entry(instance.label()).or_insert(module.id);
        }
    }
    // (tallies by category, instance labels, inference partitions)
    // per resolved module, plus the unidentified residual under `None`.
    type TalliesByCategory<'a> = BTreeMap<&'a str, (u64, u64, u64, &'a str)>;
    type NotesByCategory<'a> = BTreeMap<&'a str, InferredPartition>;
    let mut groups: BTreeMap<
        Option<ModuleId>,
        (TalliesByCategory<'_>, BTreeSet<String>, NotesByCategory<'_>),
    > = BTreeMap::new();
    for row in &observations.key_operations {
        if row.role == secondary {
            continue;
        }
        let module = modules.get(&row.instance).copied();
        let (tallies, instances, notes) = groups.entry(module).or_default();
        instances.insert(row.instance.clone());
        let slot = tallies.entry(row.category).or_insert((0, 0, 0, row.unit));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
        // Inferred facts surface only where they add information:
        // unknown-metadata rows (established rows already name
        // their key).
        if !has_established_combined(row) {
            partition_inferred(notes.entry(row.category).or_default(), row);
        }
    }
    let mut out: Vec<KeyProviderGroup> = groups
        .into_iter()
        .map(|(module, (tallies, instances, notes))| {
            let (name, unidentified) = match module {
                Some(module) => (module_display_name(presentation, module), false),
                None => ("unidentified provider".to_string(), true),
            };
            let tallies = tallies
                .into_iter()
                .map(|(category, (completed, failed, active, unit))| KeyOpTally {
                    category,
                    completed,
                    failed,
                    active,
                    unit,
                })
                .collect();
            let notes = notes
                .into_iter()
                .filter_map(|(category, partition)| {
                    render_parenthetical(&partition).map(|note| (category, note))
                })
                .collect();
            KeyProviderGroup {
                name,
                unidentified,
                instances: instances.into_iter().collect(),
                tallies,
                notes,
            }
        })
        .collect();
    out.sort_by(|left, right| {
        left.unidentified
            .cmp(&right.unidentified)
            .then_with(|| left.name.cmp(&right.name))
    });
    out
}

/// Capture-wide unknown-key rows grouped by category with their sorted
/// machine reasons (verbose only), never merged into a provider's
/// tallies. Sorted by category.
fn unknown_keys_tallies(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<(KeyOpTally, Vec<&'static str>)> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut categories: BTreeMap<&str, (u64, u64, u64, &str, BTreeSet<&str>)> = BTreeMap::new();
    for row in &observations.unknown_key_operations {
        let slot = categories
            .entry(row.category)
            .or_insert((0, 0, 0, row.unit, BTreeSet::new()));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
        slot.4.insert(row.reason);
    }
    categories
        .into_iter()
        .map(|(category, (completed, failed, active, unit, reasons))| {
            (
                KeyOpTally {
                    category,
                    completed,
                    failed,
                    active,
                    unit,
                },
                reasons.into_iter().collect(),
            )
        })
        .collect()
}

/// The operation-key noun a wrap/derive-family tally segment names,
/// or `None` outside those families. The inferred family on a
/// wrap/unwrap row types the wrapping or unwrapping key — from the
/// wrapping mechanism — and on a derive row the base key, never the
/// wrapped or derived key, so the segment says the operation was
/// done WITH that key (`probably with DES3 wrapping key: 23`, never
/// a bare `probably DES3`, which reads as if DES3 keys were wrapped).
/// Every other category's family types the key the operation acted
/// on, so those segments keep the bare label.
fn operation_key_noun(category: &str) -> Option<&'static str> {
    match category {
        "wrap" | "wrap_authenticated" => Some("wrapping key"),
        "unwrap" | "unwrap_authenticated" => Some("unwrapping key"),
        "derive" => Some("base key"),
        _ => None,
    }
}

/// Whether one inferred size is about the wrapped key material
/// rather than the operation key: parked AES-KW evidence the row's
/// object carried from its unwrap birth.
fn is_wrapped_material(detail: &crate::keymeta::SizeDetail) -> bool {
    matches!(detail, crate::keymeta::SizeDetail::WrappedMaterial { .. })
}

/// One per-category tally segment: what happened to the call, not an
/// observer failure (JSON keeps `failed`).
/// Partition one unknown-metadata row's completions by combined
/// inference state: valued rows by their combined label, conflicting
/// rows together, everything else into the unknown residual.
fn partition_inferred(
    partition: &mut InferredPartition,
    row: &crate::key_operation_projection::KeyAggRow,
) {
    use crate::keymeta::{concise_label, family_display, size_concise};
    use crate::semantics_key_use::InferredStatus;
    // Zero-completion rows (in flight at capture end) contribute
    // nothing to any segment — not even a valued zero count.
    if row.completed == 0 {
        return;
    }
    let Some(inferred) = row.inferred.as_ref() else {
        partition.unknown = partition.unknown.saturating_add(row.completed);
        return;
    };
    if inferred.family.status == InferredStatus::Conflicting
        || inferred.size.status == InferredStatus::Conflicting
    {
        partition.conflicting = partition.conflicting.saturating_add(row.completed);
        return;
    }
    let family = (inferred.family.status == InferredStatus::Inferred)
        .then_some(inferred.family.value)
        .flatten();
    let size = (inferred.size.status == InferredStatus::Inferred)
        .then_some(inferred.size.detail.as_ref().map(|(detail, _)| detail))
        .flatten();
    let noun = operation_key_noun(row.category);
    // A wrapped-material size already says what it is about, so it
    // keeps its label: beside a wrap-family it joins after a comma
    // (`with AES wrapping key, wrapped material 24 bytes`), alone it
    // stands (`wrapped material 24 bytes`).
    match (family, size) {
        (Some(family), Some(detail)) => {
            let label = match noun {
                Some(noun) if is_wrapped_material(detail) => format!(
                    "with {} {noun}, {}",
                    family_display(family),
                    size_concise(detail)
                ),
                Some(noun) => format!("with {} {noun}", concise_label(family, detail)),
                None => concise_label(family, detail),
            };
            *partition.valued.entry(label).or_default() += row.completed;
        }
        (Some(family), None) => {
            let label = match noun {
                Some(noun) => format!("with {} {noun}", family_display(family)),
                None => family_display(family).to_string(),
            };
            *partition.valued.entry(label).or_default() += row.completed;
        }
        (None, Some(detail)) => {
            let label = match noun {
                Some(noun) if !is_wrapped_material(detail) => {
                    format!("with {} {noun}", size_concise(detail))
                }
                _ => size_concise(detail),
            };
            *partition.valued.entry(label).or_default() += row.completed;
        }
        (None, None) => {
            partition.unknown = partition.unknown.saturating_add(row.completed);
        }
    }
}

/// Render one partition as a tally parenthetical, or nothing when no
/// valued or conflicting segment exists (all-unknown adds no
/// information). Valued segments sort by count then label, with the
/// conflicting segment next and the unknown residual last.
fn render_parenthetical(partition: &InferredPartition) -> Option<String> {
    if partition.valued.is_empty() && partition.conflicting == 0 {
        return None;
    }
    let mut valued: Vec<(&str, u64)> = partition
        .valued
        .iter()
        .map(|(label, count)| (label.as_str(), *count))
        .collect();
    valued.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    let mut segments: Vec<String> = valued
        .into_iter()
        .map(|(label, count)| format!("probably {label}: {count}"))
        .collect();
    if partition.conflicting > 0 {
        segments.push(format!("conflicting: {}", partition.conflicting));
    }
    if partition.unknown > 0 {
        segments.push(format!("unknown: {}", partition.unknown));
    }
    Some(format!(" ({})", segments.join("; ")))
}

/// Whether a proved row's combined label was established at use (H9
/// §72): any label other than `unknown`. The one source of truth for
/// the established split, shared by the inference partition, the
/// per-row detail and the footer counts.
fn has_established_combined(row: &crate::key_operation_projection::KeyAggRow) -> bool {
    row.metadata_at_use != crate::key_operation_projection::METADATA_UNKNOWN
}

/// Whether a proved row's key type was established at use: an
/// established combined label implies its type, else the bucket's
/// frozen type-at-use evidence (never later object metadata).
fn has_established_type(row: &crate::key_operation_projection::KeyAggRow) -> bool {
    has_established_combined(row) || row.type_established
}

/// One `-v` per-row inference line, or nothing for fully blank rows.
/// Fragments follow §10.3 exactly; a blank half omits its fragment.
fn inferred_row_detail(row: &crate::key_operation_projection::KeyAggRow) -> Option<String> {
    use crate::keymeta::{family_display, reason_display, size_verbose};
    use crate::semantics_key_use::InferredStatus;
    let inferred = row.inferred.as_ref()?;
    let mut fragments = Vec::new();
    match inferred.family.status {
        InferredStatus::Inferred => {
            if let Some(family) = inferred.family.value {
                fragments.push(format!(
                    "probably {} (from mechanism)",
                    family_display(family)
                ));
            }
        }
        InferredStatus::Conflicting => {
            fragments.push(family_conflict_fragment(&inferred.family));
        }
        InferredStatus::Unknown => {
            if let Some(reason) = inferred.family.reason {
                fragments.push(format!("family unknown ({})", reason_display(reason)));
            }
        }
        InferredStatus::Unsupported => {}
    }
    match inferred.size.status {
        InferredStatus::Inferred => {
            if let Some((detail, tag)) = inferred.size.detail.as_ref() {
                fragments.push(size_verbose(detail, *tag));
            }
        }
        InferredStatus::Conflicting => {
            if let Some((detail, tag)) = inferred.size.detail.as_ref() {
                // An established mismatch pins no second side: the
                // conflict still says so, naming the inferred value
                // against the established label on the row. A
                // type-only row carries no combined label, so its
                // established conflict went through the key-type
                // gate: the fragment names the type conflict instead
                // of an `unknown` label. A genuinely typeless row
                // names no established side at all.
                let rest =
                    u64::from(inferred.size.conflict_detail.is_some()) + inferred.size.further;
                if rest == 0 {
                    if has_established_combined(row) {
                        fragments.push(format!(
                            "size conflicting ({} vs established {})",
                            size_verbose(detail, *tag),
                            row.metadata_at_use
                        ));
                    } else if has_established_type(row) {
                        fragments.push(format!(
                            "size conflicting ({} vs established key type)",
                            size_verbose(detail, *tag)
                        ));
                    } else {
                        // Genuinely typeless with no second inferred
                        // side: unreachable through the reducer (with
                        // no established side the size would infer,
                        // not conflict), so the conflict names no
                        // established side rather than a false one.
                        fragments
                            .push(format!("size conflicting ({})", size_verbose(detail, *tag)));
                    }
                } else {
                    fragments.push(format!(
                        "{}, +{rest} more conflicting size",
                        size_verbose(detail, *tag)
                    ));
                }
            }
        }
        InferredStatus::Unknown => {
            if let Some(reason) = inferred.size.reason {
                fragments.push(format!("size unknown ({})", reason_display(reason)));
            }
        }
        InferredStatus::Unsupported => {
            if let Some(reason) = inferred.size.reason {
                fragments.push(format!("size unsupported ({})", reason_display(reason)));
            }
        }
    }
    if fragments.is_empty() {
        return None;
    }
    Some(format!(
        "  key row {} object {} {} {} ({}): {}",
        row.instance,
        row.object,
        row.category,
        row.role,
        row.metadata_at_use,
        fragments.join("; ")
    ))
}

/// One `-v` per-row unknown-mechanism line, or nothing for rows
/// without mechanism detail. Entries render by number with their
/// display name when the id is a known standard or listed vendor
/// mechanism, never guessed.
fn unknown_row_detail(row: &crate::key_operation_projection::UnknownAggRow) -> Option<String> {
    if row.mechanisms.is_empty() {
        return None;
    }
    let entries: Vec<String> = row
        .mechanisms
        .iter()
        .map(|entry| {
            format!(
                "{} terminals={}",
                crate::mechanism_names::mechanism_label(entry.mechanism),
                entry.terminals
            )
        })
        .collect();
    Some(format!(
        "  unknown key row {}/{}: {}",
        row.category,
        row.reason,
        entries.join(", ")
    ))
}

/// The `-v` family-conflict fragment: both pinned values with counts
/// plus further values, or the single inferred value for an
/// established mismatch (the established label stands on the row).
fn family_conflict_fragment(family: &crate::semantics_key_use::FamilyState) -> String {
    use crate::keymeta::family_display;
    let Some(value) = family.value else {
        return "family conflicting".to_string();
    };
    let mut inner = format!("{}: {}", family_display(value), family.value_completions);
    if let Some(conflict) = family.conflict_value {
        inner.push_str(&format!(
            ", {}: {}",
            family_display(conflict),
            family.conflict_completions
        ));
    }
    if family.further > 0 {
        inner.push_str(&format!(", +{} more", family.further));
    }
    format!("family conflicting ({inner})")
}

fn key_tally_segment(tally: &KeyOpTally) -> String {
    let failed_noun = if tally.failed == 1 {
        "returned an error"
    } else {
        "returned errors"
    };
    format!(
        "{} {} completed, {} {}, {} active {}",
        tally.category, tally.completed, tally.failed, failed_noun, tally.active, tally.unit
    )
}

/// One indented key-operations detail line: `  {name}: {segment}{suffix}`.
/// A provider file name shrinks first so the tally stays exact; when
/// the line still overflows, the verbose parenthesized suffix
/// (instance labels) shrinks next, marked with `...`. When a long name
/// meets a long suffix, neither stage fits alone, so the suffix stage
/// retries with the name shrunk against the minimal suffix (`" (...)"`).
/// Fixed labels never shrink (they are short — only a pathological
/// tally beside one may exceed the cap, since counts are never
/// truncated).
fn key_detail_line(name: &str, segment: &str, suffix: &str, shrink_name: bool) -> String {
    let rest = format!(": {segment}{suffix}");
    let fixed = 2 + rest.chars().count();
    if name.chars().count() + fixed <= SUMMARY_LINE_MAX_CHARS {
        return format!("  {name}{rest}");
    }
    let budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(fixed);
    let shown_name = if shrink_name && budget >= 4 {
        let kept: String = name.chars().take(budget - 3).collect();
        format!("{kept}...")
    } else {
        name.to_string()
    };
    let line = format!("  {shown_name}{rest}");
    if line.chars().count() <= SUMMARY_LINE_MAX_CHARS {
        return line;
    }
    // The tally stays exact, so only the verbose suffix can still
    // shrink: a parenthesized list truncates its inner content with
    // `...`, keeping the closing paren.
    let Some(inner) = suffix
        .strip_prefix(" (")
        .and_then(|tail| tail.strip_suffix(')'))
    else {
        return line;
    };
    let head = format!("  {shown_name}: {segment}");
    let suffix_budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(head.chars().count());
    if suffix_budget >= 6 {
        let shrunk = ellipsize_to(inner, suffix_budget - 3);
        return format!("{head} ({shrunk})");
    }
    // Both stages gave up: the name stage kept a long provider name
    // because the full suffix already blew the budget, so the head
    // alone overflows. Shrink the name against the minimal suffix
    // (`" (...)"`) and retry the suffix stage; fixed labels keep the
    // over-long line instead (their tally stays exact).
    if !shrink_name {
        return line;
    }
    // 2 indent + ": " + segment + " (...)".
    let name_budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(2 + 2 + segment.chars().count() + 6);
    if name_budget < 4 {
        return line;
    }
    let shown_name = ellipsize_to(name, name_budget);
    let head = format!("  {shown_name}: {segment}");
    let suffix_budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(head.chars().count());
    if suffix_budget < 6 {
        return line;
    }
    let shrunk = ellipsize_to(inner, suffix_budget - 3);
    format!("{head} ({shrunk})")
}

/// The subject every Joint birth refusal discloses under
/// (`disclose_s1_birth_refusal`).
pub(crate) const JOINT_BIRTH_UNAVAILABLE_SUBJECT: &str = "Joint birth unavailable; retained S1";

/// The subject every Joint ending and retained-S1 claim gap discloses
/// under: per-call losses name their caller, capture-wide voids do not.
pub(crate) const JOINT_RETAINED_S1_SUBJECT: &str = "Joint key operations unavailable; retained S1";

/// The subject one Joint re-entry discloses under when a voided feed
/// reseeds onto a fresh birth: per-key tracking resumes for the
/// process while the voided window stays counted beside it.
pub(crate) const JOINT_REENTRY_SUBJECT: &str = "Joint key operations recovered after void";

/// The reason a Joint re-entry discloses: one counted row per feed
/// that reseeds onto a fresh birth after a void.
pub(crate) const JOINT_REENTRY_COMPLETED_REASON: &str = "joint_reentry_completed";

/// The reason only the presentation-synthesized bootstrap row carries
/// ([`silent_bootstrap_gap`]): no retained registry recording uses it.
/// Shared with [`is_synthetic_bootstrap_gap`] so the producer and the
/// stream filter recognize the same row.
pub(crate) const JOINT_BIRTH_UNOFFERED_REASON: &str = "joint_birth_unoffered";

/// Whether a presented gap row is the presentation-synthesized bootstrap
/// row rather than a retained registry recording. The stream filter uses
/// this: a synthesized row can vanish between passes (once a real
/// Joint-birth refusal lands), which would break the gap emitter's
/// append-only index space. Matches exactly what the producer emits —
/// bare identities only — so a retained row can never be mistaken for one.
pub(crate) fn is_synthetic_bootstrap_gap(gap: &GapView) -> bool {
    gap.caller.is_none()
        && gap.module.is_none()
        && gap.pid.is_none()
        && gap.budget.is_none()
        && gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT
        && gap.reason == JOINT_BIRTH_UNOFFERED_REASON
}

/// The subject a transiently refused Joint birth discloses
/// under while its bounded re-offer is pending
/// (`disclose_s1_birth_deferred`): a counted delay, not a
/// permanent refusal.
pub(crate) const JOINT_BIRTH_DEFERRED_SUBJECT: &str =
    "Joint birth deferred; retained S1 until re-offer";

/// A linked lane with registered instances that neither published a
/// Joint feed nor disclosed why reads `bootstrap_unavailable` with no
/// cause anywhere in the document. Name that once, at presentation:
/// `joint_birth_unoffered` (no birth was ever offered for the
/// registered instances, whether or not any call reduced yet). Any
/// recorded birth refusal already names the cause.
pub(crate) fn silent_bootstrap_gap(
    observations: &crate::key_operation_projection::ObjectObservations,
    semantic_edges: usize,
    gaps: &[GapView],
) -> Option<GapView> {
    (observations.reason == "bootstrap_unavailable"
        && semantic_edges > 0
        && !gaps.iter().any(|gap| {
            gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT
                || gap.subject == JOINT_BIRTH_DEFERRED_SUBJECT
        }))
    .then(|| GapView {
        caller: None,
        module: None,
        pid: None,
        subject: JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
        reason: JOINT_BIRTH_UNOFFERED_REASON.into(),
        budget: None,
        repeats: 1,
    })
}

/// Run-scoped `--quiet` switch for the pager snapshot, mirroring the
/// scan-progress toggle: set once at run entry, restored on exit, so the
/// deep run wrappers need no new display parameter.
static SNAPSHOT_SUMMARY_ONLY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Turns summary-only snapshots on or off; returns the previous setting.
pub(crate) fn set_snapshot_summary_only(on: bool) -> bool {
    SNAPSHOT_SUMMARY_ONLY.swap(on, std::sync::atomic::Ordering::SeqCst)
}

/// Whether the run renders summary-only snapshots (`--quiet`).
pub(crate) fn snapshot_summary_only() -> bool {
    SNAPSHOT_SUMMARY_ONLY.load(std::sync::atomic::Ordering::SeqCst)
}

/// Pager-friendly snapshot: a deterministic, stable text rendering of a
/// whole inventory (fit for `| less`, diffing, and test goldens).
/// Sorted, total-first, with the same identities, states, totals, and
/// gaps the JSON carries — pin equivalence with tests, not eyeballing.
/// Target-controlled strings are control-escaped; JSON is unaffected.
/// Renders at the run-scoped verbosity; see [`render_snapshot_with_verbosity`].
pub(crate) fn render_snapshot(presentation: &Presentation) -> String {
    let verbosity = if snapshot_summary_only() {
        crate::cli::TextVerbosity::Quiet
    } else {
        crate::cli::text_verbosity()
    };
    render_snapshot_with_verbosity(presentation, verbosity)
}

/// [`render_snapshot`] at an explicit verbosity: the tests' race-free
/// handle. Concise keeps the summary head, the limits line and the
/// `-v` hint; verbose is the full snapshot with the `Details:` tail;
/// quiet keeps the summary head only.
pub(crate) fn render_snapshot_with_verbosity(
    presentation: &Presentation,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    let summary_only = verbosity == crate::cli::TextVerbosity::Quiet;
    render_snapshot_inner(presentation, summary_only, verbosity)
}

/// The `--quiet` summary head: header, coverage, key operations, and every
/// application edge (or the absence line), without the `Details:` tail.
/// `--json`, `-o`, and the event log are unaffected. Production reaches
/// the same shape through [`render_snapshot`] under the run-scoped
/// switch; this direct entry is the tests' race-free handle.
#[cfg(test)]
pub(crate) fn render_snapshot_summary(presentation: &Presentation) -> String {
    render_snapshot_inner(presentation, true, crate::cli::TextVerbosity::Quiet)
}

/// Forwarding-layer module ids: closure arrays by admission class (plus its
/// hyphenated test spelling) and operator-declared `--forwarding-module`
/// shims by marker. The split set; whether an edge at one splits out is
/// per caller ([`provider_active_callers`], minus
/// [`refused_backend_callers`]). A declared single-table shim splits
/// exactly like a closure array, and never without the declaration.
fn forwarding_module_ids(presentation: &Presentation) -> std::collections::BTreeSet<ModuleId> {
    presentation
        .modules
        .iter()
        .filter(|module| {
            module.operator_forwarding
                || matches!(
                    module.admission_class.as_deref(),
                    Some("closure_array" | "closure-array")
                )
        })
        .map(|module| module.id)
        .collect()
}

/// Callers with entries at a watched provider: an edge with
/// `entry_count > 0` at a non-closure module. A closure edge splits to
/// forwarding only for these callers; a caller with no entries at any
/// non-closure module stays logical, since nothing below the layer
/// observed them.
fn provider_active_callers(
    presentation: &Presentation,
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> std::collections::BTreeSet<CallerId> {
    presentation
        .edges
        .iter()
        .filter(|edge| !forwarding.contains(&edge.module) && edge.entry_count > 0)
        .map(|edge| edge.caller)
        .collect()
}

/// Callers with a refused (non-closure) backend: an edge at a non-closure
/// module whose admission is refused. A refused backend keeps the caller's
/// layer edges logical — a disclosed overcount beats hiding the caller's
/// calls — even when the caller also entered an unrelated active provider.
fn refused_backend_callers(
    presentation: &Presentation,
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> std::collections::BTreeSet<CallerId> {
    use std::collections::{BTreeMap, BTreeSet};
    let admission: BTreeMap<ModuleId, AdmissionState> = presentation
        .modules
        .iter()
        .map(|module| (module.id, module.admission))
        .collect();
    presentation
        .edges
        .iter()
        .filter(|edge| {
            !forwarding.contains(&edge.module)
                && admission.get(&edge.module) == Some(&AdmissionState::Refused)
        })
        .map(|edge| edge.caller)
        .collect::<BTreeSet<CallerId>>()
}

/// True when an edge's entries are forwarding-layer observations: the
/// edge sits at a closure-array module, its caller also entered a watched
/// provider (whose edge is the logical count), and the caller has no
/// refused backend (which keeps the layer logical). Shared by the layer
/// totals and the departed fold so a folded edge keeps the class the
/// live row showed; the fold classifies from the frozen exited state.
pub(crate) fn edge_layer_is_forwarding(
    module: ModuleId,
    caller: CallerId,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    active: &std::collections::BTreeSet<CallerId>,
    refused: &std::collections::BTreeSet<CallerId>,
) -> bool {
    forwarding.contains(&module) && active.contains(&caller) && !refused.contains(&caller)
}

/// True when an edge's entries are forwarding-layer observations: the
/// edge sits at a closure-array module, its caller also entered a watched
/// provider (whose edge is the logical count), and the caller has no
/// refused backend (which keeps the layer logical).
fn edge_is_forwarding(
    edge: &EdgeView,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    active: &std::collections::BTreeSet<CallerId>,
    refused: &std::collections::BTreeSet<CallerId>,
) -> bool {
    edge_layer_is_forwarding(edge.module, edge.caller, forwarding, active, refused)
}

/// Forwarding-layer (closure-array admission) modules with entries on
/// their edges, each with its entry total. Provider edges, plus the layer
/// edges of callers with no entries at any non-closure module, are the
/// logical totals and these stay separate, never summed in. Only edges of
/// provider-active callers without a refused backend count here (see
/// [`provider_active_callers`] and [`refused_backend_callers`]).
pub(crate) fn forwarding_entry_layers(presentation: &Presentation) -> Vec<(String, u64)> {
    let forwarding = forwarding_module_ids(presentation);
    let active = provider_active_callers(presentation, &forwarding);
    let refused = refused_backend_callers(presentation, &forwarding);
    let mut layers: Vec<(String, u64)> = presentation
        .modules
        .iter()
        .filter(|module| forwarding.contains(&module.id))
        .map(|module| {
            let entries = presentation
                .edges
                .iter()
                .filter(|edge| {
                    edge.module == module.id
                        && edge_is_forwarding(edge, &forwarding, &active, &refused)
                })
                .map(|edge| edge.entry_count)
                .fold(0u64, u64::saturating_add)
                .saturating_add(
                    module
                        .departed_use
                        .as_ref()
                        .map_or(0, |departed| departed.forwarding_entries),
                );
            let path = module
                .paths
                .first()
                .cloned()
                .unwrap_or_else(|| module.id.label());
            (path, entries)
        })
        .filter(|(_, entries)| *entries > 0)
        .collect();
    layers.sort();
    layers
}

/// Advisory hint when one caller entered two attached non-layer modules
/// exactly equally (the undeclared-shim shape — every shim entry
/// re-observed at the backend). Edges carry no per-function breakdown,
/// so inventory cannot check containment and requires exact equality of
/// at least three entries instead. The observer never splits on
/// coincidence; it names both modules and the `--forwarding-module`
/// remedy instead. Text-only and count-neutral, like the render-lane
/// hint. Declared and closure layers never suggest.
fn forwarding_suggestion(presentation: &Presentation) -> Option<String> {
    use std::collections::{BTreeMap, BTreeSet};
    let forwarding = forwarding_module_ids(presentation);
    let admitted: BTreeSet<ModuleId> = presentation
        .modules
        .iter()
        .filter(|module| {
            !forwarding.contains(&module.id) && module.admission != AdmissionState::Refused
        })
        .map(|module| module.id)
        .collect();
    // Per-caller entry totals at admitted non-layer modules.
    let mut per_caller: BTreeMap<CallerId, BTreeMap<ModuleId, u64>> = BTreeMap::new();
    for edge in &presentation.edges {
        if !admitted.contains(&edge.module) || edge.entry_count == 0 {
            continue;
        }
        *per_caller
            .entry(edge.caller)
            .or_default()
            .entry(edge.module)
            .or_default() += edge.entry_count;
    }
    let mut pairs: Vec<(ModuleId, ModuleId)> = Vec::new();
    for totals in per_caller.values() {
        let ids: Vec<ModuleId> = totals.keys().copied().collect();
        for (i, left) in ids.iter().enumerate() {
            for right in &ids[i + 1..] {
                if totals[left] >= 3 && totals[left] == totals[right] {
                    pairs.push((*left, *right));
                }
            }
        }
    }
    pairs.sort();
    pairs.dedup();
    let (first, second) = *pairs.first()?;
    let path = |id: ModuleId| {
        presentation
            .modules
            .iter()
            .find(|module| module.id == id)
            .and_then(|module| module.paths.first().cloned())
            .unwrap_or_else(|| id.label())
    };
    let mut hint = format!(
        "Possible forwarding: entries at {} coincide with entries at {}; if one forwards to the other, declare it with --forwarding-module <path-or-name> so entry totals count each application call once.",
        escape_controls(&path(first)),
        escape_controls(&path(second))
    );
    if pairs.len() > 1 {
        hint.push_str(&format!(
            " ({} more module pair{} coincide)",
            pairs.len() - 1,
            if pairs.len() == 2 { "" } else { "s" }
        ));
    }
    Some(hint)
}

/// Logical vs forwarding-layer entry totals over every edge. Provider
/// edges, plus the layer edges of callers with no entries at any
/// non-closure module or with a refused backend, are logical;
/// closure-array edges of provider-active callers without a refused
/// backend are forwarding observations of those same calls.
pub(crate) fn layer_entry_totals(presentation: &Presentation) -> (u64, u64) {
    let forwarding = forwarding_module_ids(presentation);
    let active = provider_active_callers(presentation, &forwarding);
    let refused = refused_backend_callers(presentation, &forwarding);
    let mut logical = 0u64;
    let mut forwarding_entries = 0u64;
    for edge in &presentation.edges {
        if edge_is_forwarding(edge, &forwarding, &active, &refused) {
            forwarding_entries = forwarding_entries.saturating_add(edge.entry_count);
        } else {
            logical = logical.saturating_add(edge.entry_count);
        }
    }
    // Folded edges keep the class the fold classified from their frozen
    // exited state, so the totals stay exact across the fold.
    for module in &presentation.modules {
        if let Some(departed) = module.departed_use.as_ref() {
            logical = logical.saturating_add(departed.logical_entries);
            forwarding_entries = forwarding_entries.saturating_add(departed.forwarding_entries);
        }
    }
    (logical, forwarding_entries)
}
/// The key-operations summary when `--key-operations` was requested
/// but the semantic subset refused. The scan path (unverifiable
/// scan-derived tables; export-name agreement alone never grants
/// argument-read authority) reruns with `--manifest`; the manifest
/// path (supplied inputs still refused) checks them. Visible only
/// beside the `key operations unavailable` subset gap the seal path
/// notes; without that gap the tracking-off line stands. One module
/// names its provider by file name; zero or several modules stay
/// generic, since no single provider is nameable.
fn key_operations_manifest_line(presentation: &Presentation) -> Option<String> {
    let refused_reason = presentation.gaps.iter().find_map(|gap| {
        (gap.subject == "key operations unavailable" && gap.reason.starts_with("subset refused ("))
            .then_some(gap.reason.as_str())
    })?;
    // The seal path's remedy decides the summary: a check-the-manifest
    // gap (manifests supplied) checks, every other subset refusal
    // reruns. Both arms stay generic over providers.
    let manifest_path = refused_reason.contains("check the manifest");
    if let [single] = presentation.modules.as_slice()
        && let Some(path) = single.paths.first().filter(|path| !path.is_empty())
    {
        let path = escape_controls(path);
        if manifest_path {
            return Some(format!(
                "key operations: the function table of {path} cannot be verified \
                 from the supplied --manifest inputs; check the manifest"
            ));
        }
        return Some(format!(
            "key operations: the function table of {path} cannot be verified \
             without --manifest; rerun with --manifest"
        ));
    }
    if manifest_path {
        return Some(
            "key operations: provider function tables cannot be verified \
             from the supplied --manifest inputs; check the manifest"
                .to_string(),
        );
    }
    Some(
        "key operations: provider function tables cannot be verified \
         without --manifest; rerun with --manifest"
            .to_string(),
    )
}

/// The readable summary blocks (key operations, gaps) keep every line
/// at most this many chars: one item per line, with unbounded names
/// (provider files, gap subjects) truncated and marked. Tallies and
/// counts are never truncated — exact digits win over the cap.
const SUMMARY_LINE_MAX_CHARS: usize = 100;

/// Char-safe truncation to `max_chars` chars, marked with `...`. Fits
/// already return unchanged.
fn ellipsize_to(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let kept: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{kept}...")
}

/// Char-safe truncation to `max_chars` chars on a word boundary, marked
/// with `...`. Cuts at the last space within the budget so titles read
/// whole; a text without spaces in range falls back to a char cut so
/// long machine names still fit. Fits already return unchanged.
fn ellipsize_words_to(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars < 4 {
        return ellipsize_to(text, max_chars);
    }
    let kept: String = text.chars().take(max_chars - 3).collect();
    if let Some(last_space) = kept.rfind(' ') {
        let trimmed = kept[..last_space].trim_end();
        if !trimmed.is_empty() {
            return format!("{trimmed}...");
        }
    }
    ellipsize_to(text, max_chars)
}

/// One concise gap group line: `  {count} x {subject} - {reason}`.
/// Short subjects stay whole (cutting a machine name to `nati...`
/// loses it while saving little); the reason gives way instead.
/// Long paths keep their tail at a `/` boundary (`.../libc.so.6`) so
/// distinct files stay distinct; other long subjects keep their head
/// on a word boundary, never mid-word. Only a reason overflowing on
/// its own truncates the whole line, likewise on a word boundary.
fn gap_group_line(count: usize, subject: &str, reason: &str) -> String {
    gap_line_with_head(&format!("  {count} x "), subject, reason)
}

/// One bare concise singleton line: `  {subject} - {reason}`, without
/// any count marker. Same truncation policy as [`gap_group_line`].
fn gap_single_line(subject: &str, reason: &str) -> String {
    gap_line_with_head("  ", subject, reason)
}

/// One concise line with a caller-supplied head: the shared
/// subject/reason truncation behind [`gap_group_line`] and
/// [`gap_single_line`].
fn gap_line_with_head(head: &str, subject: &str, reason: &str) -> String {
    let tail = format!(" - {reason}");
    let fixed = head.chars().count() + tail.chars().count();
    if subject.chars().count() + fixed <= SUMMARY_LINE_MAX_CHARS {
        return format!("{head}{subject}{tail}");
    }
    let budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(fixed);
    /// Subjects at most this long are never cut: the whole-line
    /// fallback below trims the reason instead.
    const SHORT_SUBJECT_KEEP: usize = 32;
    if subject.chars().count() <= SHORT_SUBJECT_KEEP || budget < 4 {
        return ellipsize_words_to(&format!("{head}{subject}{tail}"), SUMMARY_LINE_MAX_CHARS);
    }
    if subject.starts_with('/') {
        let chars: Vec<char> = subject.chars().collect();
        let tail_start = chars.len().saturating_sub(budget - 3);
        let mut cut = tail_start;
        while cut < chars.len() && chars[cut] != '/' {
            cut += 1;
        }
        let shown: String = if cut < chars.len() {
            chars[cut..].iter().collect()
        } else {
            chars[tail_start..].iter().collect()
        };
        if shown.chars().count() >= 2 {
            return format!("{head}...{shown}{tail}");
        }
    }
    let kept_full: String = subject.chars().take(budget - 3).collect();
    // Cut prose on a word boundary so titles read whole; a subject
    // without spaces still fits via the char cut.
    if let Some(last_space) = kept_full.rfind(' ') {
        let trimmed = kept_full[..last_space].trim_end();
        if !trimmed.is_empty() {
            return format!("{head}{trimmed}...{tail}");
        }
    }
    format!("{head}{kept_full}...{tail}")
}

/// The neutral successor spelling of
/// [`crate::discovery::scan::REPLACED_PROVIDER_REASON`] (the wording
/// lane owns the constant): `present` matches it verbatim so the text
/// disclosure below works on either side of the constant change.
const REPLACED_FILE_REASON_NEXT: &str =
    "replaced on disk while running; not examined, calls not counted";

/// True for a gap naming a running copy whose file was replaced on
/// disk while it runs: the live replaced-provider reason or its
/// neutral successor. The pre-wording spelling has no producer once
/// the constant change lands, so no test pins it; then both arms
/// coincide and the second may fold into the first.
fn is_replaced_file_gap(reason: &str) -> bool {
    reason == crate::discovery::scan::REPLACED_PROVIDER_REASON
        || reason == REPLACED_FILE_REASON_NEXT
}

/// Not-counted notices listed before the block folds: one per
/// distinct (program, replaced file) pair on an empty view; `--json`
/// carries every gap.
const REPLACED_NOTICES_SHOWN: usize = 20;

/// One distinct replaced-file program and the file it runs: the
/// caller label with its pid when the gap names a caller, else the
/// pid, else an unknown program. Sorted and deduplicated.
fn replaced_file_notices(presentation: &Presentation) -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    for gap in &presentation.gaps {
        if !is_replaced_file_gap(&gap.reason) {
            continue;
        }
        let program = match (gap.caller, gap.pid) {
            (Some(caller), pid) => {
                let pid =
                    pid.or_else(|| retained_caller(presentation, caller).map(|view| view.pid));
                match pid {
                    Some(pid) => format!("{} (PID {pid})", application_label(presentation, caller)),
                    None => application_label(presentation, caller),
                }
            }
            (None, Some(pid)) => format!("PID {pid}"),
            (None, None) => "an unknown program".to_string(),
        };
        seen.insert((program, gap.subject.clone()));
    }
    seen.into_iter().collect()
}

/// Gaps that count toward PARTIAL: every retained row, including a
/// replaced provider file (owner rule 2026-11-09, data-always).
fn loss_gap_count(gaps: &[GapView]) -> usize {
    gaps.len()
}

/// Provider-info gaps that count toward PARTIAL: the JSON
/// `provider_observations.gaps` total. One helper for the concise
/// line and the live dashboard headers, so the two can never disagree
/// about the count.
pub(crate) fn provider_gap_total(presentation: &Presentation) -> u64 {
    presentation
        .provider_observations
        .as_ref()
        .map(|observations| observations.gaps.total())
        .unwrap_or(0)
}

/// True for a foreign-root open failure: the retained-root prefix plus
/// the target-root suffix the scan appends. Only these fold by reason;
/// precondition refusals never match.
fn is_foreign_root_reason(reason: &str) -> bool {
    reason.starts_with("opening object within retained target root:")
        && reason.contains("(target root ")
}

/// True for an ESRCH retained-root open under a foreign root: the
/// target process ended mid-scan or its foreign root became
/// unusable (a sandbox jail dangling through a dead pid reads
/// exactly this way on alive processes) — the observer cannot tell
/// which, so concise folds every such row into one counted family
/// line instead of one machine-token line per root. Same-root ESRCH
/// keeps the pinned exit-race words; foreign ENOENT keeps its
/// per-root fold; a host-root fallback attempt names a live process
/// instead, so those never match.
fn is_unreachable_process_reason(reason: &str) -> bool {
    reason.starts_with("opening object within retained target root: No such process")
        && reason.contains("(target root ")
        && !reason.contains("(host-root fallback:")
}

/// Distinct replaced files at which the concise block folds the
/// family into one counted line. At or below it each running copy
/// keeps its named per-file line; above it (a busy host after a
/// package upgrade leaves dozens) one line carries the exact row
/// and file counts and `--json` lists each.
const REPLACED_FAMILY_FOLD_FILES: usize = 2;

/// File names of modules that are or were admitted as providers:
/// a replaced-file row matching one keeps its own named concise row
/// instead of folding into the family's count, so a replaced
/// provider never hides in "N files replaced". Matching is by file
/// name only: the running copy's directory may differ from the
/// admitted path (an update relocates `libsoftokn3.so`), and a
/// same-name collision names an extra row — more disclosure, never
/// less.
fn admitted_provider_file_names(modules: &[ModuleView]) -> std::collections::BTreeSet<String> {
    modules
        .iter()
        .filter(|module| {
            module.admission == AdmissionState::Admitted
                || module.admission_history.iter().any(|change| {
                    change.from == AdmissionState::Admitted || change.to == AdmissionState::Admitted
                })
        })
        .flat_map(|module| module.paths.iter())
        .filter_map(|path| path.rsplit('/').next())
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// The file name a replaced-file gap subject names: the final path
/// component without the maps ` (deleted)` suffix a replaced running
/// copy carries. A subject with no path (a device/inode reading)
/// yields itself and never matches a provider name.
fn replaced_subject_file_name(subject: &str) -> &str {
    let base = subject.rsplit('/').next().unwrap_or(subject);
    base.strip_suffix(" (deleted)").unwrap_or(base)
}

/// One replaced-files family's concise display: exact distinct-file
/// count; rows (the counted prefix) and processes stay in JSON.
fn replaced_fold_display(group: &[&GapView]) -> (String, String) {
    let files: std::collections::BTreeSet<&str> =
        group.iter().map(|gap| gap.subject.as_str()).collect();
    let files = files.len();
    let plural = if files == 1 { "" } else { "s" };
    (
        "replaced files not examined".to_string(),
        format!("{files} file{plural} replaced while running (--json lists each)"),
    )
}

/// The shared-object count one maps-attribution reason names, when
/// it parses as the producer's `maps N shared object…` shape. Any
/// other maps-attribution reason stays out of the family.
fn maps_attribution_object_count(subject: &str, reason: &str) -> Option<u64> {
    if subject != "maps attribution" {
        return None;
    }
    let rest = reason.strip_prefix("maps ")?;
    let (count, _) = rest.split_once(" shared object")?;
    count.parse().ok()
}

/// One maps-attribution family's concise display: the exact
/// distinct-process count and the per-process-per-pass mapping counts
/// summed over passes. Never a distinct-object count: the same
/// objects recur across passes and are shared across processes, so
/// the sum is stated as summed mappings. Rows without a pid drop
/// the process count rather than counting zero.
fn maps_fold_display(group: &[&GapView]) -> (String, String) {
    let mut processes = std::collections::BTreeSet::new();
    let mut unnamed = 0usize;
    let mut mappings = 0u64;
    for gap in group {
        match gap.pid {
            Some(pid) => {
                processes.insert(pid);
            }
            None => unnamed += 1,
        }
        mappings += maps_attribution_object_count(&gap.subject, &gap.reason).unwrap_or(0);
    }
    let mapping_plural = if mappings == 1 { "" } else { "s" };
    let reason = if unnamed == 0 {
        let processes = processes.len();
        let plural = if processes == 1 { "" } else { "es" };
        format!(
            "{processes} process{plural}; {mappings} mapping{mapping_plural} summed over passes (--json lists each)"
        )
    } else {
        format!("{mappings} mapping{mapping_plural} summed over passes (--json lists each)")
    };
    ("maps attribution".to_string(), reason)
}

/// One unreachable-process family's concise display: a single counted
/// line naming the outcome with exact object and process counts.
/// Rows without a pid read as unreachable objects rather than
/// counting zero processes.
fn unreachable_fold_display(group: &[&GapView]) -> (String, String) {
    let mut processes = std::collections::BTreeSet::new();
    let mut unnamed = 0usize;
    for gap in group {
        match gap.pid {
            Some(pid) => {
                processes.insert(pid);
            }
            None => {
                unnamed += 1;
            }
        }
    }
    let objects = group.len();
    let reason = if unnamed == 0 {
        let processes = processes.len();
        let plural = if processes == 1 { "" } else { "es" };
        format!("in {processes} process{plural} ended or unreachable (--json lists each)")
    } else {
        let plural = if objects == 1 { "" } else { "s" };
        format!("{objects} mapped object{plural} unreachable (--json lists each)")
    };
    ("mapped objects not examined".to_string(), reason)
}

/// One foreign-root group's concise display: the cause with its target
/// root, a single keeping its object subject, a group folding to one
/// counted `mapped objects` line that points at JSON for each object.
/// A malformed stored reason falls back to the verbatim text rather
/// than a wrong fold.
fn foreign_fold_display(stored: &str, group: &[&GapView]) -> (String, String) {
    let Some((cause, root)) = foreign_fold_parts(stored) else {
        let subject = group
            .first()
            .map(|gap| gap_plain_subject(&gap.subject, stored).to_string())
            .unwrap_or_else(|| "mapped objects".to_string());
        return (subject, stored.to_string());
    };
    // The `in root` wording keeps the counted line within the summary
    // width so the `--json` pointer survives; verbose and JSON carry the
    // full `target root … differs from the observer root` suffix.
    if group.len() == 1 {
        let subject = gap_plain_subject(&group[0].subject, stored).to_string();
        let reason = format!("{cause} in root {root}");
        (subject, reason)
    } else {
        let reason = format!("{cause} in root {root} (--json lists each)");
        ("mapped objects".to_string(), reason)
    }
}

/// The concise cause and target root behind a foreign-root stored
/// reason. Without a fallback attempt the cause is the target open's
/// own error; with one it is that fallback's outcome (the last
/// attempt; JSON and verbose keep every half). A pin fallback
/// appends its ` (map_files fallback: …)` after the foreign-root
/// suffix, so that trailing outcome is peeled first. `None` when the
/// stored text does not parse.
fn foreign_fold_parts(stored: &str) -> Option<(String, String)> {
    const MAP_FILES_MARKER: &str = " (map_files fallback: ";
    let (core, map_files_detail) = match stored.rfind(MAP_FILES_MARKER) {
        Some(at) if stored.ends_with(')') => (
            &stored[..at],
            Some(&stored[at + MAP_FILES_MARKER.len()..stored.len() - 1]),
        ),
        _ => (stored, None),
    };
    let (before, after) = core.split_once(" (target root ")?;
    let root = after.strip_suffix(" differs from the observer root)")?;
    if root.is_empty() {
        return None;
    }
    if let Some(detail) = map_files_detail {
        if detail.is_empty() || !before.starts_with("opening object within retained target root:") {
            return None;
        }
        return Some((format!("map_files fallback {detail}"), root.to_string()));
    }
    if let Some((target, fallback)) = before.split_once(" (host-root fallback: ") {
        if !target.starts_with("opening object within retained target root:") {
            return None;
        }
        let outcome = fallback.strip_suffix(")")?;
        Some((format!("host-root fallback {outcome}"), root.to_string()))
    } else {
        let cause = before.strip_prefix("opening object within retained target root: ")?;
        if cause.is_empty() {
            return None;
        }
        Some((cause.to_string(), root.to_string()))
    }
}

/// True for the unlinked-journal gap the concise key-operations line
/// already states as "per-key tracking is off" (OD33/R-50): concise
/// shows it once, on that line — never again as a gap group. The
/// header still counts the row like the coverage line; verbose and
/// JSON keep it.
fn is_concise_redundant_per_key_off_gap(gap: &GapView) -> bool {
    gap.subject == "per-key tracking is off; this capture keeps S1 mechanisms and API results"
        && gap.reason == "joint_journal_unavailable"
}

/// The kernel-thread absence note's plural tail, mirroring the
/// `inspect_system` producer template (`{n} processes examined are
/// kernel threads with no user memory to scan`).
const KTHREAD_ABSENCE_PLURAL_TAIL: &str =
    "processes examined are kernel threads with no user memory to scan";

/// The singular producer template's tail (`1 process examined is a
/// kernel thread with no user memory to scan`).
const KTHREAD_ABSENCE_SINGULAR_TAIL: &str =
    "process examined is a kernel thread with no user memory to scan";

/// The leading examination count of a kernel-thread absence reason,
/// when it matches the producer's singular or plural template
/// exactly. `None` for anything else, so an unknown wording never
/// folds into the summed line.
fn kernel_thread_absence_count(reason: &str) -> Option<u64> {
    let (head, tail) = reason.split_once(' ')?;
    let count = head.parse::<u64>().ok()?;
    (tail == KTHREAD_ABSENCE_PLURAL_TAIL || tail == KTHREAD_ABSENCE_SINGULAR_TAIL).then_some(count)
}

/// One folded kernel-thread absence reason carrying the summed
/// examination total across the folded rows. A single window keeps
/// the producer's own per-window wording (those processes were
/// examined once); a multi-window sum counts repeat examinations
/// across passes, never distinct processes.
fn kernel_thread_fold_reason(total: u64, single_window: bool) -> String {
    if single_window {
        if total == 1 {
            return format!("1 {KTHREAD_ABSENCE_SINGULAR_TAIL}");
        }
        return format!("{total} {KTHREAD_ABSENCE_PLURAL_TAIL}");
    }
    if total == 1 {
        "1 process examination found a kernel thread with no user memory to scan".to_string()
    } else {
        format!("{total} process examinations found kernel threads with no user memory to scan")
    }
}

/// Concise gap groups listed before the block folds: per-PID
/// subjects (one group per unreadable `/proc/{pid}/mem`) could
/// otherwise print hundreds of lines on a `--system` scan. The
/// header count stays exact; `--json` carries every item.
const GAP_GROUPS_SHOWN: usize = 20;

/// Verbose per-row key-inference lines listed before the block
/// folds: rows could otherwise print tens of thousands of lines.
/// The overflow line counts the hidden rows; the per-row reasons
/// ride text only, so the line never claims `--json` has them.
const KEY_DETAIL_ROWS_SHOWN: usize = 32;

/// Fixed rank of the gap subjects that explain missing counts: they
/// read before every other group (scope or per-object), in this
/// order, so the run-wide reason never folds out under pid-less
/// per-object groups. `None` for every other subject.
fn count_explaining_rank(subject: &str) -> Option<u8> {
    const NATIVE_FEED_UNAVAILABLE: &str = "native usage feed unavailable";
    const CAPTURE_FAILED: &str = "inventory capture failed";
    if subject == crate::inventory_capture::STOPPED_BEFORE_ATTACH_SUBJECT {
        Some(0)
    } else if subject == crate::inventory_capture::ZERO_PASS_GAP_SUBJECT {
        Some(1)
    } else if subject == NATIVE_FEED_UNAVAILABLE {
        Some(2)
    } else if subject == CAPTURE_FAILED {
        Some(3)
    } else {
        None
    }
}

/// Scope key for the deferred-attach render fold: the (caller,
/// module, pid) a per-receipt row shares with its summary.
type DeferralFoldScope = (Option<CallerId>, Option<ModuleId>, Option<u32>);

/// One ranked ordinary gap group: (count, scope-only, first folded
/// index).
type OrdinaryGapGroup = (usize, bool, usize);

/// First folded index over indexed rows (`usize::MAX` when empty; no
/// emitted group is ever empty, so this only types the fold).
fn first_folded_index(rows: &[(usize, &GapView)]) -> usize {
    rows.iter()
        .map(|(index, _)| *index)
        .min()
        .unwrap_or(usize::MAX)
}

/// One folded ceiling row's concise line: bare for a lone trip, counted
/// with the exact summed repeats otherwise.
fn ceiling_fold_line(row: &GapView) -> String {
    let subject = escape_controls(gap_plain_subject(&row.subject, &row.reason)).into_owned();
    let reason = escape_controls(gap_plain_reason(&row.subject, &row.reason)).into_owned();
    if row.repeats == 1 {
        gap_single_line(&subject, &reason)
    } else {
        gap_group_line(
            usize::try_from(row.repeats).unwrap_or(usize::MAX),
            &subject,
            &reason,
        )
    }
}

/// One ranked ordinary group: its (subject, reason) key and tally.
type RankedGapGroup = ((String, String), OrdinaryGapGroup);

/// One concise line unit: a folded ceiling row or a ranked ordinary
/// group.
enum ConciseUnit<'a> {
    Ceiling(&'a GapView),
    Group(&'a RankedGapGroup),
}

/// Whether a concise group is protected from the shared cap: the
/// run-wide count-explaining subjects (the capture failure among them)
/// and the terminal scan rows (the live in-progress row and the resume
/// history capacity refusal). One owner for the protected set.
fn is_protected_concise_subject(subject: &str) -> bool {
    count_explaining_rank(subject).is_some()
        || subject == crate::discovery::scan_pass::SCAN_IN_PROGRESS_SUBJECT
        || subject == crate::discovery::scan_pass::SCAN_RESUME_HISTORY_FULL_SUBJECT
}

/// The single concise ordering owner. Protected groups (see
/// [`is_protected_concise_subject`]) read first, in rank order: the
/// first tier, so a run-wide or terminal reason never falls under the
/// cap. Then the folded ceiling rows, in first-encounter order, are
/// interval boundaries for every other group: each belongs to the
/// interval holding its first folded row (so a group with rows on both
/// sides of a ceiling reads once, where it first appeared) and keeps the
/// existing rank only within that interval. The merged sequence is the
/// protected tier, interval 0's groups, ceiling 0, interval 1's groups,
/// ceiling 1, …; the caller caps it as one list (never below the
/// protected tier). `ranked` is already in rank order and every sort
/// here is stable.
fn concise_interval_order<'a>(
    ceiling: &[(usize, &'a GapView)],
    ranked: &'a [RankedGapGroup],
) -> (usize, Vec<ConciseUnit<'a>>) {
    let interval = |first: usize| ceiling.partition_point(|(index, _)| *index < first);
    let (protected, ordinary): (Vec<&'a RankedGapGroup>, Vec<&'a RankedGapGroup>) = ranked
        .iter()
        .partition(|group| is_protected_concise_subject(&group.0.0));
    let mut groups: Vec<(usize, &'a RankedGapGroup)> = ordinary
        .into_iter()
        .map(|group| (interval(group.1.2), group))
        .collect();
    groups.sort_by_key(|(interval, _)| *interval);
    let reserved = protected.len();
    let mut merged = Vec::with_capacity(
        reserved
            .saturating_add(ceiling.len())
            .saturating_add(groups.len()),
    );
    merged.extend(protected.into_iter().map(ConciseUnit::Group));
    let mut groups = groups.into_iter().peekable();
    for (boundary, (_, row)) in ceiling.iter().enumerate() {
        while let Some((_, group)) = groups.next_if(|(interval, _)| *interval <= boundary) {
            merged.push(ConciseUnit::Group(group));
        }
        merged.push(ConciseUnit::Ceiling(row));
    }
    merged.extend(groups.map(|(_, group)| ConciseUnit::Group(group)));
    (reserved, merged)
}

/// The concise gap summary (F1): a `gaps: N` header plus one indented
/// line per plain subject/reason group, up to [`GAP_GROUPS_SHOWN`]
/// groups; beyond that one fold line names the remainder. Plain words
/// only (reusing `gap_plain_*`); per-gap `gap [` lines stay
/// verbose-only. Counts distinct loss rows like the coverage line, not
/// `repeats` (JSON carries `repeats`). Empty when no loss gaps are
/// retained;
/// suppressed-but-unretained gaps stay in the coverage line.
/// Per-pass kernel-thread absence notes fold into one counted line
/// carrying the summed examination total (each row's count times its
/// repeats) — a sum, never a max; only exact producer wordings on
/// scope rows fold, and the deferred-attach subject folds with its
/// own lane, never here. The unlinked-journal per-key-off row reads
/// on the key-operations line instead of here, so concise states it
/// once. The header still counts every retained row either way.
/// Count-explaining subjects read first, in fixed order; then scope
/// groups (no caller, module or pid) read before per-object groups,
/// so a single scope row is never buried under frequent object rows;
/// within each tier the most frequent group still reads first.
/// Deferred-attach per-receipt rows covered by a stop-time summary
/// group under it, so concise shows one line per module while JSON
/// keeps every row.
/// ESRCH opens under a foreign root fold across roots into one
/// unreachable-process family line (exact object and process
/// counts); replaced-file floods and maps-attribution rows fold
/// the same way (exact row counts with file/process counts; maps
/// mappings are summed over passes, never distinct objects).
/// A replaced row naming an admitted (or was-admitted) provider file
/// never folds: it keeps its own named row. Verbose and JSON keep
/// every row.
/// Scan-budget ceiling trips fold before grouping: one line per
/// subject with the exact summed repeats, each anchored at its first
/// encounter; ordinary groups rank within the interval between two
/// anchors (see [`concise_interval_order`]); a lone trip renders bare.
fn concise_gap_summary_block(gaps: &[GapView], modules: &[ModuleView]) -> Vec<String> {
    // The scan-budget ceiling family folds before grouping: one line per
    // subject with the summed repeats. Ordinary rows group and rank
    // under the existing policy; `concise_interval_order` then places
    // each group in the interval of its first folded row between the
    // ceiling anchors, under the same shared cap. Everything below
    // groups the ordinary rows only, keeping each group's first folded
    // index for the placement.
    let folded = fold_ceiling_for_text(gaps);
    let mut ceiling: Vec<(usize, &GapView)> = Vec::new();
    let mut ordinary: Vec<(usize, &GapView)> = Vec::new();
    for (index, gap) in folded.iter().enumerate() {
        if gap.budget.is_none() && gap.reason == SCAN_BUDGET_EXHAUSTED_REASON {
            ceiling.push((index, gap));
        } else {
            ordinary.push((index, gap));
        }
    }
    // Each ordinary group keeps its count, scope flag and first
    // folded index for the ceiling insertion.
    let mut groups: std::collections::BTreeMap<(String, String), OrdinaryGapGroup> =
        std::collections::BTreeMap::new();
    // Deferred-attach fold: the stop-time summaries append while the
    // per-receipt rows stay, so concise groups each covered
    // per-receipt row under its scope's summary reason — one line per
    // module. A per-receipt row with no covering summary (mid-run, or
    // the summary suppressed) still reads on its own, never hidden.
    let folded_by_scope: std::collections::BTreeMap<DeferralFoldScope, &str> = {
        let mut map = std::collections::BTreeMap::new();
        for (_, gap) in ordinary.iter().copied() {
            if gap.subject
                == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
                && crate::discovery::engine::inventory_coordinator::is_deferral_folded_reason(
                    &gap.reason,
                )
            {
                map.entry((gap.caller, gap.module, gap.pid))
                    .or_insert(gap.reason.as_str());
            }
        }
        map
    };
    // Foreign-root ESRCH opens (an ended process or an unusable
    // foreign root — see `is_unreachable_process_reason`) fold across
    // roots into one counted family line below, while other
    // foreign-root open failures (retained-root prefix plus the
    // target-root suffix) fold by stored reason — one counted line per
    // distinct reason naming its root — and size-cap and precondition
    // refusals keep their per-object subject/reason rows below.
    let mut unreachable: Vec<(usize, &GapView)> = Vec::new();
    let mut foreign: std::collections::BTreeMap<&str, Vec<(usize, &GapView)>> =
        std::collections::BTreeMap::new();
    // Same-kind scope folds: per-pass kernel-thread absence notes
    // (one row per pass, each carrying its pass examination count)
    // fold into one counted line with the summed total below. Only
    // exact producer wordings fold; anything else groups verbatim.
    let mut kthreads: Vec<(usize, &GapView)> = Vec::new();
    let mut replaced: Vec<(usize, &GapView)> = Vec::new();
    let mut maps: Vec<(usize, &GapView)> = Vec::new();
    let mut rest: Vec<(usize, &GapView)> = Vec::new();
    for (index, gap) in ordinary.iter().copied() {
        if is_concise_redundant_per_key_off_gap(gap) {
            continue;
        }
        if gap.caller.is_none()
            && gap.module.is_none()
            && gap.pid.is_none()
            && gap_plain_subject(&gap.subject, &gap.reason) == "kernel threads"
            && kernel_thread_absence_count(gap_plain_reason(&gap.subject, &gap.reason)).is_some()
        {
            kthreads.push((index, gap));
        } else if is_unreachable_process_reason(&gap.reason) {
            unreachable.push((index, gap));
        } else if is_foreign_root_reason(&gap.reason) {
            foreign
                .entry(gap.reason.as_str())
                .or_default()
                .push((index, gap));
        } else if is_replaced_file_gap(&gap.reason) {
            replaced.push((index, gap));
        } else if maps_attribution_object_count(&gap.subject, &gap.reason).is_some() {
            maps.push((index, gap));
        } else {
            rest.push((index, gap));
        }
    }
    // A replaced provider file never folds into the family's count:
    // rows matching an admitted (or was-admitted) provider file name
    // keep their named rows however large the flood; the rest fold
    // past the threshold as before. Small families keep their named
    // rows: the replaced fold serves floods (more distinct files
    // than the threshold), and a lone maps row keeps its own reason.
    let providers = admitted_provider_file_names(modules);
    let mut folded: Vec<(usize, &GapView)> = Vec::with_capacity(replaced.len());
    for (index, gap) in replaced {
        if providers.contains(replaced_subject_file_name(gap.subject.as_str())) {
            rest.push((index, gap));
        } else {
            folded.push((index, gap));
        }
    }
    let mut replaced = folded;
    let replaced_files: std::collections::BTreeSet<&str> = replaced
        .iter()
        .map(|(_, gap)| gap.subject.as_str())
        .collect();
    if replaced_files.len() <= REPLACED_FAMILY_FOLD_FILES {
        rest.append(&mut replaced);
    }
    if maps.len() <= 1 {
        rest.append(&mut maps);
    }
    for (index, gap) in rest {
        let mut reason_text = gap.reason.as_str();
        if gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
            && crate::discovery::engine::inventory_coordinator::is_deferral_receipt_reason(
                &gap.reason,
            )
            && let Some(folded) = folded_by_scope.get(&(gap.caller, gap.module, gap.pid))
        {
            reason_text = folded;
        }
        let subject = escape_controls(gap_plain_subject(&gap.subject, reason_text)).into_owned();
        let reason = escape_controls(gap_plain_reason(&gap.subject, reason_text)).into_owned();
        let scope = gap.caller.is_none() && gap.module.is_none() && gap.pid.is_none();
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, true, usize::MAX));
        entry.0 += 1;
        entry.1 = entry.1 && scope;
        entry.2 = entry.2.min(index);
    }
    for (stored, group) in &foreign {
        let rows: Vec<&GapView> = group.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = foreign_fold_display(stored, &rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Foreign-root rows always name an object, so the group is never
        // a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += group.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(group));
    }
    if !kthreads.is_empty() {
        // The examination total sums every folded row's count times
        // its repeats (an identical row recorded twice examined
        // twice its count). The group count is the folded row
        // count, like every other group; all members are scope
        // rows, so a fresh key reads as a scope group.
        let mut total = 0u64;
        for (_, gap) in &kthreads {
            if let Some(count) =
                kernel_thread_absence_count(gap_plain_reason(&gap.subject, &gap.reason))
            {
                total = total.saturating_add(count.saturating_mul(gap.repeats));
            }
        }
        let single_window = kthreads.len() == 1 && kthreads[0].1.repeats == 1;
        let subject = escape_controls("kernel threads").into_owned();
        let reason = escape_controls(&kernel_thread_fold_reason(total, single_window)).into_owned();
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, true, usize::MAX));
        entry.0 += kthreads.len();
        entry.2 = entry.2.min(first_folded_index(&kthreads));
    }
    if !unreachable.is_empty() {
        let rows: Vec<&GapView> = unreachable.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = unreachable_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Unreachable-process rows always name an object, so the family
        // is never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += unreachable.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&unreachable));
    }
    if !replaced.is_empty() {
        let rows: Vec<&GapView> = replaced.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = replaced_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Replaced-file rows always name an object, so the family is
        // never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += replaced.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&replaced));
    }
    if !maps.is_empty() {
        let rows: Vec<&GapView> = maps.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = maps_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Maps-attribution rows always name a process, so the family
        // is never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += maps.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&maps));
    }
    if groups.is_empty() && ceiling.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<((String, String), OrdinaryGapGroup)> = groups.into_iter().collect();
    ranked.sort_by(|left, right| {
        // `Option` orders `None` below every `Some`, so a missing
        // rank maps to last place explicitly.
        count_explaining_rank(&left.0.0)
            .unwrap_or(u8::MAX)
            .cmp(&count_explaining_rank(&right.0.0).unwrap_or(u8::MAX))
            .then_with(|| right.1.1.cmp(&left.1.1))
            .then_with(|| right.1.0.cmp(&left.1.0))
            .then_with(|| left.0.cmp(&right.0))
    });
    let mut lines = vec![format!("gaps: {}", loss_gap_count(gaps))];
    let (reserved, merged) = concise_interval_order(&ceiling, &ranked);
    let units = merged.len();
    let shown = units.min(GAP_GROUPS_SHOWN.max(reserved));
    for unit in &merged[..shown] {
        lines.push(match unit {
            ConciseUnit::Ceiling(row) => ceiling_fold_line(row),
            ConciseUnit::Group(((subject, reason), (count, _, _))) => {
                gap_group_line(*count, subject, reason)
            }
        });
    }
    let rest = units.saturating_sub(shown);
    if rest == 1 {
        lines.push("  and 1 more group (--json has every item)".to_string());
    } else if rest > 1 {
        lines.push(format!("  and {rest} more groups (--json has every item)"));
    }
    lines
}

/// Concise pointer for missed short-lived processes: the gap group may
/// fold beyond [`GAP_GROUPS_SHOWN`], but a one-shot workload's owner
/// still needs the why and the right mode at first sight. The count
/// parses from the pinned reason's leading number; an unparsable
/// reason still names the mode. Verbose and JSON keep the full gap.
fn concise_short_lived_pointer(gaps: &[GapView]) -> Option<String> {
    let gap = gaps.iter().find(|gap| {
        gap.subject
            == crate::discovery::engine::inventory_coordinator::SHORT_LIVED_NEVER_SCANNED_SUBJECT
    })?;
    let tail = "one-shot commands are best observed with `p11scope run`";
    let count = gap
        .reason
        .split_whitespace()
        .next()
        .and_then(|head| head.parse::<u64>().ok());
    match count {
        Some(n) => Some(format!(
            "note: {n} short-lived process(es) exited before any scan; {tail}."
        )),
        None => Some(format!(
            "note: short-lived processes exited before any scan; {tail}."
        )),
    }
}

/// Concise pointer for endpoints still deferred at stop: the `limits:`
/// line can read "(0 refused)" while thousands of endpoints never
/// attached, so the stop-summary total reads here in one plain line
/// with the lower-bounds caveat. Sums the `{still} still deferred at
/// stop` count of every deferred-attach stop summary — one row per
/// module, so the sum is exact across modules; per-receipt rows and
/// finished-late modules contribute nothing. Still-deferred is a
/// stop-time level, not an event count, so `repeats` never multiplies
/// it. `None` when nothing was still deferred.
fn concise_deferred_pointer(gaps: &[GapView]) -> Option<String> {
    const STILL_DEFERRED: &str = " still deferred at stop";
    let mut total = 0u64;
    let mut unparsable = false;
    for gap in gaps.iter().filter(|gap| {
        gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
    }) {
        let Some((head, _)) = gap.reason.split_once(STILL_DEFERRED) else {
            continue;
        };
        // The count reads "({still} still ..." or "; {still} still ...":
        // the token keeps a leading paren in the first shape.
        match head
            .split_whitespace()
            .next_back()
            .map(|count| count.trim_start_matches('('))
            .and_then(|count| count.parse::<u64>().ok())
        {
            Some(still) => total = total.saturating_add(still),
            None => unparsable = true,
        }
    }
    if total > 0 {
        let noun = if total == 1 { "endpoint" } else { "endpoints" };
        Some(format!(
            "note: {total} {noun} still deferred at stop; counted uses are lower bounds."
        ))
    } else if unparsable {
        Some("note: endpoints were still deferred at stop; counted uses are lower bounds.".into())
    } else {
        None
    }
}

/// The concise limits line (INV-1): the headline budgets in words.
/// The full budget dump stays verbose-only; `--json` carries `budgets`.
/// Watched functions count against the real inventory endpoint budget
/// (the attach set's `--max-endpoints` limit), never the registry's
/// internal endpoint ceiling. A scan-only inventory (kept first pass,
/// scan fallback) records endpoints without attaching any: only when
/// every edge is unknown for a scan reason does the line say recorded
/// with 0 attached, never watched. Any other coverage — a watch, a
/// count, a witness, or an unknown with a non-scan reason — means a
/// producer ran, so "watched" stays.
fn render_limits_line(out: &mut String, budgets: &BudgetView, edges: &[EdgeView]) {
    use std::fmt::Write as _;
    let plural = |count: usize| if count == 1 { "" } else { "s" };
    let scan_only = budgets.inventory_endpoints_occupied > 0
        && edges.iter().all(|edge| {
            matches!(
                edge.coverage,
                UseCoverage::Unknown(UnknownReason::ScanOnly | UnknownReason::NotAttached)
            )
        });
    let _ = writeln!(
        out,
        "limits: {} caller{}, {} provider file{}, {} edge{} ({} refused); {} function{} {} of {} ({} refused). Full budget detail: -v or --json.",
        budgets.callers_occupied,
        plural(budgets.callers_occupied),
        budgets.modules_occupied,
        plural(budgets.modules_occupied),
        budgets.edges_occupied,
        plural(budgets.edges_occupied),
        budgets.refusals(),
        budgets.inventory_endpoints_occupied,
        plural(budgets.inventory_endpoints_occupied),
        if scan_only {
            "recorded, 0 attached"
        } else {
            "watched"
        },
        budgets.inventory_endpoints_limit,
        budgets.inventory_endpoints_refused,
    );
}

/// The refused journal-start cause behind a `journal_unavailable`
/// observation, when `--key-operations` was requested: the first clause
/// of the "key operations unavailable" scope gap's reason (the rest is
/// the shared "broad inventory continues" tail). `None` when no such
/// gap exists, so an unrequested run still reads "tracking is off".
fn key_operations_refusal_cause(presentation: &Presentation) -> Option<String> {
    presentation
        .gaps
        .iter()
        .find(|gap| gap.subject == "key operations unavailable")
        .map(|gap| {
            gap.reason
                .split_once(';')
                .map_or(gap.reason.as_str(), |(first, _)| first)
                .trim()
                .to_string()
        })
        .map(|cause| escape_controls(&cause).into_owned())
}

/// One key-observation machine reason in plain words (text only; JSON
/// keeps the frozen reason). Unknown reasons pass through verbatim so
/// a new reason always surfaces.
fn key_observation_plain_reason(reason: &str) -> &str {
    match reason {
        "bootstrap_unavailable" => "per-key tracking never started, so no key can be named yet",
        "live_joint_feed_absent" => "live per-key tracking unavailable; retained rows continue",
        "proof_refused_fallback" => "key proof refused; plain counts only",
        "authority_lost" => "per-key tracking stopped; plain counts are unaffected",
        "row_budget_exhausted" => "per-key rows hit their budget; plain counts are unaffected",
        "publication_budget_exhausted" => {
            "key publication hit its budget; plain counts are unaffected"
        }
        "serialization_refused" => "key rows could not be encoded; plain counts are unaffected",
        "sink_failed" => "key rows could not be written; plain counts are unaffected",
        other => other,
    }
}

/// One gap subject in plain words (text only; JSON keeps the stored
/// subject). The Joint subjects map — the disclosed refusal, the
/// silent-bootstrap one, and the unlinked-journal disclosure;
/// everything else passes through verbatim. The void and deferral
/// rows share the Joint-unavailable stored subject with per-process
/// seal gaps, so the reason disambiguates them: scope-wide void rows
/// never claim a per-process non-start, and deferral rows read
/// paused, never unstarted.
fn gap_plain_subject<'a>(subject: &'a str, reason: &'a str) -> &'a str {
    if subject == JOINT_RETAINED_S1_SUBJECT {
        if reason.ends_with("_claim_history_loss") {
            return "Per-key tracking lost history for this process; function counts above are unaffected";
        }
        if reason.strip_prefix("joint_void_").is_some() {
            return "Per-key tracking lost history for tracked processes; function counts above are unaffected";
        }
        if reason == "joint_resume_deferred_below_fence" {
            return "Per-key tracking paused for this process; function counts above are unaffected";
        }
    }
    match subject {
        JOINT_RETAINED_S1_SUBJECT | JOINT_BIRTH_UNAVAILABLE_SUBJECT => {
            "Per-key tracking did not start for this process; function counts above are unaffected"
        }
        JOINT_BIRTH_DEFERRED_SUBJECT => {
            "Per-key tracking started late for this process; earlier calls keep plain counts"
        }
        "per-key tracking is off; this capture keeps S1 mechanisms and API results" => {
            "per-key tracking is off; function and mechanism counts are unaffected"
        }
        "exact image authority unavailable" => {
            "process identity checked from /proc (PID and start time), not by the kernel"
        }
        other => other,
    }
}

/// One gap reason in plain words (text only; JSON keeps the stored
/// reason). Unknown reasons pass through verbatim so a new gap lane
/// always surfaces. The subject disambiguates causes a bare reason
/// cannot name (a replaced file's unlinked path is never an exit).
fn gap_plain_reason<'a>(subject: &str, reason: &'a str) -> &'a str {
    // A replaced file's open failure names its unlinked path: the file
    // is gone because it was replaced on disk, never an exit race and
    // never a foreign root, whatever the open half reads. Name the
    // replaced cause with the uncounted consequence; verbose keeps the
    // machine error beside the plain words, JSON verbatim. Only a full
    // ` (deleted)` subject with the retained-root prefix matches.
    if subject.ends_with(" (deleted)")
        && reason.starts_with("opening object within retained target root:")
    {
        return "replaced file unavailable for pinning; calls not counted";
    }
    if let Some(_suffix) = reason.strip_prefix("joint_seal_") {
        return "per-key tracking ended early";
    }
    if let Some(_suffix) = reason.strip_prefix("joint_fallback_") {
        return "per-key tracking fell back to plain counts";
    }
    // Scope-wide void gaps (every sub-cause), the one-call retained-S1
    // claim gaps (exact void, cause-neutral unretained, and unclaimable),
    // and the per-feed below-fence deferral: history loss with retained
    // counts, and the wait to restart past it.
    if reason.strip_prefix("joint_void_").is_some()
        || reason.strip_prefix("joint_unretained_").is_some()
        || reason.strip_prefix("joint_unclaimable_").is_some()
    {
        return "per-key tracking lost part of its history";
    }
    if reason == "joint_resume_deferred_below_fence" {
        return "per-key tracking waits to restart after lost history";
    }
    if reason == JOINT_REENTRY_COMPLETED_REASON {
        return "per-key tracking restarted after lost history";
    }
    // The deferred-admission note (a non-loss retry) names its retry;
    // every other semantic-unavailable site is plain unavailability.
    // Verbose keeps the machine token beside the words, JSON verbatim.
    if reason == "semantic_unavailable:no_receipt" {
        return "will retry on the next scan; no calls lost";
    }
    if reason == "semantic_unavailable" || reason.starts_with("semantic_unavailable:") {
        return "per-key tracking unavailable";
    }
    // Joint birth refusals: capacity names its limit, registration and
    // install name their stage, native observation names its refusal,
    // and every claim variant keeps the first-call wording. A generic
    // joint-birth fallback catches future variants so no token leaks
    // to concise; verbose keeps each token beside the words.
    if reason == "joint_birth_registration_Capacity"
        || reason == "joint_birth_install_Capacity"
        || reason == "semantic_resource_capacity"
    {
        return "per-key tracking hit its capacity";
    }
    if reason.strip_prefix("joint_birth_registration_").is_some() {
        return "per-key tracking registration refused";
    }
    if reason.strip_prefix("joint_birth_install_").is_some() {
        return "per-key tracking install refused";
    }
    if reason.strip_prefix("joint_birth_native_").is_some() {
        return "per-key tracking observation refused";
    }
    if reason.strip_prefix("joint_birth_claim_").is_some() {
        return "process was not tracked from its first call";
    }
    // Existing specific birth refusals keep their wording ahead of the
    // generic fallback below.
    if reason == "joint_birth_unoffered" {
        return "no key session was offered to track";
    }
    if reason == "joint_birth_no_admission" {
        return "process was not admitted for tracking";
    }
    if reason == "joint_birth_unbound" {
        return "caller not bound for tracking";
    }
    if reason == "joint_birth_admission_mismatch" {
        return "tracking admission mismatched";
    }
    if reason == "joint_birth_candidate_missing" {
        return "tracking candidate missing";
    }
    if reason == "joint_birth_original_mismatch" {
        return "tracking origin mismatched";
    }
    // A deferred birth is a counted delay (capacity), never a refusal:
    // the re-offered birth still installs. Name the deferral ahead of
    // the generic refusal fallback below; verbose keeps each token
    // beside the words.
    if reason.strip_prefix("joint_birth_deferred_").is_some() {
        return "per-key tracking for this process was deferred (capacity)";
    }
    if reason.strip_prefix("joint_birth_").is_some() {
        return "per-key tracking refused this process";
    }
    // A chrooted-target failure that attempted the gated host-root
    // fallback names a live process whose object missed (or was refused)
    // under both roots — never an exit race, even when the target half
    // reads ENOENT. Name the fallback; verbose keeps the machine error
    // beside the plain words, JSON verbatim. The retained-root prefix is
    // required: marker text in an unrelated reason stays verbatim.
    if reason.starts_with("opening object within retained target root:")
        && reason.contains("(host-root fallback:")
    {
        return "object unavailable from the process's root or the host-root fallback";
    }
    // A sandboxed-target failure that attempted the `map_files` fallback
    // names a live process whose object missed under its unreachable root
    // and through the VMA link — never an exit race, even when the
    // target half reads ESRCH. Name the fallback, exactly like the
    // host-root one above; verbose keeps the machine error beside the
    // plain words, JSON verbatim. The retained-root prefix is required:
    // marker text in an unrelated reason stays verbatim.
    if reason.starts_with("opening object within retained target root:")
        && reason.contains("(map_files fallback:")
    {
        return "object unavailable from the process's root or the map_files fallback";
    }
    // A foreign-root open failure names its target root (the chroot or
    // container it missed under) — never an exit race, even when the
    // target half reads ENOENT. Concise folds these per distinct reason
    // with the root; verbose keeps the machine error beside the words,
    // JSON verbatim. Only a full foreign-root reason matches, as in
    // `is_foreign_root_reason`; marker text elsewhere stays verbatim.
    if is_foreign_root_reason(reason) {
        return "object unavailable in foreign target root";
    }
    // Exited-process races surface as file errors on present system
    // files; word them as the race, not a missing library. Verbose
    // keeps the machine error beside the plain words, JSON verbatim.
    if reason.starts_with("opening object within retained target root: No such file or directory")
        || reason.starts_with("opening object within retained target root: No such process")
    {
        return "process exited during scan (file gone before it could be read)";
    }
    // The stopped-before-attach family (the production reason and its
    // stem): the stored reason carries the stop cause and elapsed
    // time, which the 100-char cap would cut before "counts not
    // attached". Concise folds it to one short clause keeping all
    // three facts (never attached, rows shown, counts missing);
    // verbose keeps the stored reason beside it, JSON keeps it verbatim.
    if reason.contains("the completed collection applied scan-only") {
        return "probes never attached; modules and callers shown, counts not attached";
    }
    // The overlay-witness unavailable family (canonical plus every
    // enriched `: <stage>` suffix) folds to one plain clause; verbose
    // keeps the machine token beside it, JSON keeps it verbatim.
    if reason
        .strip_prefix("original_file_unproven: kernel witness unavailable")
        .is_some()
    {
        return "kernel proof unavailable";
    }
    if let Some(captured) = reason.strip_prefix("live capture refused (") {
        // The PID auto-fallback gap carries the full host summary
        // (JSON and verbose keep it); concise folds it to one short
        // clause. Only a Denied refusal with capabilities actually
        // missing carries the grant tail, so its presence is the
        // privilege signal.
        if captured.ends_with(
            "; grant the minimal capability set for full capture (see 'p11scope doctor')",
        ) {
            return "live capture refused (missing capabilities); run 'p11scope doctor'";
        }
        return "live capture refused (see 'p11scope doctor')";
    }
    if reason
        .strip_prefix("call counts unavailable on this host:")
        .is_some()
    {
        // The old-kernel auto-fallback gap carries the full host
        // summary (JSON and verbose keep it); concise folds it to one
        // short clause naming what is missing.
        return "call counts unavailable on this host (see 'p11scope doctor')";
    }
    // A typed unproven site (`provider_instance_unproven:<site>`) keeps
    // the bare code's plain words; JSON and verbose keep the site.
    if reason
        .strip_prefix("provider_instance_unproven:")
        .is_some_and(|site| {
            !site.is_empty()
                && site
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
    {
        return "provider instance not proven";
    }
    match reason {
        "joint_image_refused" => "process was not tracked from its first call",
        "joint_journal_unavailable" => "per-key tracking is off in this run",
        "before_semantic_boundary" => "earlier calls not counted",
        "no_calls" => "no calls to track",
        "instance_unproven" => "instance not proven",
        "provider_instance_unproven" => "provider instance not proven",
        "caller_unbound" => "caller not bound",
        "unauthorized" => "not authorized",
        "ambiguous_descriptor" => "ambiguous descriptor",
        "count_only" => "counts only, no details",
        "semantic_loss" => "semantic data lost",
        "out_of_order_return" => "out-of-order return",
        "instance_retired" => "instance retired",
        "image_retired" => "image retired",
        "task_retired" => "task retired",
        "capture_stopped" => "capture stopped",
        "instance_capacity" => "instance capacity reached",
        "semantic_state_capacity" => "tracking state full",
        "authority_exhausted" => "tracking authority exhausted",
        "negative_state_capacity" => "tracking state full",
        "foreign_or_unproven_caller" => "caller not confirmed",
        "no BPF image identity; scan-lane incarnations by pidfd/start-time with exe-identity exec detection" => {
            "some processes were identified from /proc only"
        }
        "original_file_unproven: the kernel witness proved another file" => {
            "mapping is another file, not the held file"
        }
        "original_file_unproven: witness query budget exhausted" => "kernel proof budget exhausted",
        "original_file_unproven: witness anchor binding failed" => "kernel proof anchor failed",
        other => other,
    }
}

/// One module's concise outcome across its grouped edges: refused modules
/// were never watched (a proxy forwards to real providers); otherwise the
/// observed entry total, or the shared zero-use wording when nothing was
/// counted. Plain words only; per-edge coverage stays verbose-only.
fn concise_module_status(
    presentation: &Presentation,
    module: ModuleId,
    edges: &[&EdgeView],
) -> String {
    if let Ok(index) = presentation
        .modules
        .binary_search_by_key(&module, |view| view.id)
    {
        let view = &presentation.modules[index];
        if view.admission == AdmissionState::Refused {
            let proxy = view
                .admission_class
                .as_deref()
                .is_some_and(|class| class.contains("closure"))
                || view
                    .admission_reasons
                    .iter()
                    .any(|reason| crate::plan::is_closure_awaiting_publication(reason));
            if proxy {
                return "not watched (proxy)".to_string();
            }
            return "not watched".to_string();
        }
    }
    let total: u64 = edges.iter().map(|edge| edge.entry_count).sum();
    if total > 0 {
        let noun = if total == 1 { "entry" } else { "entries" };
        return format!("{total} {noun} observed");
    }
    if edges
        .iter()
        .all(|edge| matches!(edge.coverage, UseCoverage::WatchedNoUse { .. }))
        && !edges.is_empty()
    {
        // A pre-watch mapping names its missed window beside the
        // covered-interval "no use", so concise never reads as a bare
        // "no use" while calls before the watch were missed. A single
        // edge names its exact window; several name their count with
        // the exact windows in -v and JSON.
        let windows: Vec<u64> = edges
            .iter()
            .filter_map(|edge| match &edge.coverage {
                UseCoverage::WatchedNoUse { since_ns, .. }
                    if edge.mapping_first_seen_ns > 0 && edge.mapping_first_seen_ns < *since_ns =>
                {
                    Some(since_ns.saturating_sub(edge.mapping_first_seen_ns))
                }
                _ => None,
            })
            .collect();
        if windows.is_empty() {
            return "no use in the covered interval".to_string();
        }
        if windows.len() == 1 && edges.len() == 1 {
            let before = crate::render::fmt_ns(Some(windows[0]));
            return format!(
                "no use in the covered interval; mapped at least {before} before the watch \
                 started, earlier calls are not counted"
            );
        }
        return format!(
            "no use in the covered interval; {} of {} mappings predate the watch, earlier calls \
             are not counted",
            windows.len(),
            edges.len()
        );
    }
    if edges
        .iter()
        .all(|edge| matches!(edge.coverage, UseCoverage::Unknown(UnknownReason::ScanOnly)))
    {
        return "activity not captured".to_string();
    }
    "activity unknown".to_string()
}

/// One verbose edge line with internal caller/module ids, lifecycle and
/// coverage: the full per-edge detail `-v` promises. Concise groups by
/// provider instead (see `render_concise_edges`).
fn render_verbose_edge(out: &mut String, presentation: &Presentation, edge: &EdgeView) {
    use std::fmt::Write as _;
    let caller = retained_caller(presentation, edge.caller);
    let identity = caller.map_or_else(
        || edge.caller.label(),
        |caller| {
            format!(
                "{} pid {} incarnation {}",
                caller.id.label(),
                caller.pid,
                caller.incarnation
            )
        },
    );
    let _ = write!(
        out,
        "application {} [{identity}] -> module {} [{}]: {}",
        application_label(presentation, edge.caller),
        module_display_name(presentation, edge.module),
        edge.module.label(),
        observation_label_at(edge, presentation.ended_ns),
    );
    if let Some(lifecycle) = caller.and_then(caller_lifecycle_label) {
        let _ = write!(out, "; {lifecycle}");
    }
    // Other unknown reasons already accompany the zero-count explanation;
    // positive history still keeps its unknown coverage reason alongside it.
    let show_coverage = match edge.coverage {
        UseCoverage::Counted { .. } => edge.entry_count == 0,
        UseCoverage::WatchedNoUse { .. }
        | UseCoverage::Unknown(UnknownReason::PendingFirstUse | UnknownReason::ScanOnly) => true,
        UseCoverage::Unknown(_) => edge.entry_count > 0,
        UseCoverage::Witnessed { .. } => false,
    };
    if show_coverage {
        // The base label: the observation above already names the
        // pre-watch window, so the edge-qualified label would repeat it.
        // (The edge dump and dashboard coverage items, which show no
        // observation, keep the qualified label.)
        let _ = write!(
            out,
            "; coverage {}",
            escape_controls(&coverage_label_at(&edge.coverage, presentation.ended_ns))
        );
    }
    out.push('\n');
}

/// Concise application edges grouped per provider: one line per module
/// naming the mapped application count and the outcome, without internal
/// caller/module ids (those stay verbose-only). JSON keeps every edge.
/// Reason label for an unidentified image without a path. The
/// EXEC-joined kernel word reads decoded (`dev major:minor`), like the
/// published JSON pair — never the raw word.
fn unknown_exe_label(exe: &crate::discovery::caller_registry::UnboundExe) -> String {
    match exe.resolution {
        ExeResolution::PathUnknown => {
            let device = p11scope_manifest::maps::Device::from_kdev(exe.dev);
            format!(
                "unknown executable (dev {}:{}, ino {})",
                device.major, device.minor, exe.ino
            )
        }
        ExeResolution::ExecRecordLost => "executable unknown (exec record lost)".to_string(),
        ExeResolution::NoExecRecord => "executable unknown (no exec record)".to_string(),
        ExeResolution::ExeUnavailable => {
            "executable unknown (exe identity unavailable)".to_string()
        }
        // Unreachable: a resolved image carries a path. Read unknown
        // rather than panic: the path is absent, whatever the label.
        ExeResolution::ProcAlive | ExeResolution::ScanLearned | ExeResolution::SystemIndex => {
            "executable unknown (unresolved)".to_string()
        }
    }
}

/// Where one unidentified executable came from (verbose detail).
fn exe_source_label(resolution: ExeResolution) -> &'static str {
    match resolution {
        ExeResolution::ProcAlive => "via live process",
        ExeResolution::ScanLearned => "via scan record",
        ExeResolution::SystemIndex => "via system index",
        ExeResolution::PathUnknown => {
            "no path matched (deleted file, container overlay, or non-system binary)"
        }
        ExeResolution::ExeUnavailable => "the kernel exe read failed",
        ExeResolution::NoExecRecord => "no exec record joined",
        ExeResolution::ExecRecordLost => "lifecycle evidence lost",
    }
}

/// One exe group ready to render: the shared shape behind the
/// pid-slice line and the merged-summary line.
struct RankedExeGroup<'a> {
    /// Resolved path when the group keys by path (basename
    /// collision needs it); `None` for unknown groups.
    path: Option<&'a str>,
    /// Representative executable (unknown-group label source).
    exe: &'a UnboundExe,
    calls: u64,
    first_ns: u64,
    /// Exact image count (the member-list length on the pid-slice
    /// path, the folded total on the merged path).
    images: u64,
    /// Oldest-first pid sample (every member on the pid-slice path,
    /// the five oldest on the merged path).
    sample: Vec<&'a UnboundPid>,
    /// Richest identity-candidate list, if any member is ambiguous.
    ambiguous: Option<&'a [String]>,
}

/// The concise executable line from ranked groups: busiest five with
/// call counts and oldest pids, the rest counted. `overflow` names
/// the folded past-the-bound counts (merged path only): images
/// with their call bound, or — when refreshes of folded images
/// added calls with no new image — the calls alone; `dropped`
/// counts saturation-dropped images. `None` when there is nothing
/// to name.
fn render_ranked_exe_groups(
    mut groups: Vec<RankedExeGroup<'_>>,
    dropped: u64,
    overflow: Option<(u64, u64)>,
) -> Option<String> {
    if groups.is_empty() {
        return None;
    }
    groups.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.first_ns.cmp(&b.first_ns)));
    // Basenames shared by two groups on this line read by full path.
    let mut basenames: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for group in &groups {
        if let Some(path) = group.path {
            let basename = path
                .rsplit('/')
                .find(|part| !part.is_empty())
                .unwrap_or(path);
            *basenames.entry(basename).or_default() += 1;
        }
    }
    let mut parts = Vec::new();
    for group in groups.iter().take(5) {
        let name = match group.path {
            Some(path) => {
                let basename = path
                    .rsplit('/')
                    .find(|part| !part.is_empty())
                    .unwrap_or(path);
                let display = if basenames.get(basename).is_some_and(|count| *count > 1) {
                    path
                } else {
                    basename
                };
                escape_controls(display).into_owned()
            }
            None => unknown_exe_label(group.exe),
        };
        // An ambiguous image keeps its name first; the marker lists
        // the candidates' full paths beside it -- the richest list in
        // the group when members disagree, the first two with the
        // rest counted. Counts never change.
        let name = match group.ambiguous {
            Some(candidates) => {
                let shown: Vec<String> = candidates
                    .iter()
                    .take(2)
                    .map(|candidate| escape_controls(candidate).into_owned())
                    .collect();
                let more = candidates.len().saturating_sub(shown.len());
                if more > 0 {
                    format!("{name} (ambiguous: {} (+{more} more))", shown.join(", "))
                } else {
                    format!("{name} (ambiguous: {})", shown.join(", "))
                }
            }
            None => name,
        };
        let mut members = group.sample.clone();
        members.sort_by(|a, b| {
            a.first_call_ns
                .cmp(&b.first_call_ns)
                .then(a.pid_host.cmp(&b.pid_host))
        });
        let shown: Vec<String> = members
            .iter()
            .take(5)
            .map(|pid| pid.pid_host.to_string())
            .collect();
        let pids_more = group.images.saturating_sub(shown.len() as u64);
        let pids_text = if group.images == 1 {
            format!("host pid {}", shown.join(", "))
        } else if pids_more > 0 {
            format!("host pids {} (+{pids_more} more)", shown.join(", "))
        } else {
            format!("host pids {}", shown.join(", "))
        };
        parts.push(format!(
            "{name} ({} call{}, {pids_text})",
            group.calls,
            if group.calls == 1 { "" } else { "s" },
        ));
    }
    match overflow {
        Some((images, calls)) if images > 0 => {
            parts.push(format!(
                "{images} more image{} past the exe-group bound ({calls} call{})",
                if images == 1 { "" } else { "s" },
                if calls == 1 { "" } else { "s" },
            ));
        }
        // A calls-only overflow: re-witnessed folded images past
        // the re-witness window add calls with no new image. Their
        // calls stay counted with the overflow; name them, never
        // drop them.
        Some((0, calls)) if calls > 0 => {
            parts.push(format!(
                "{calls} more call{} past the exe-group bound (refresh{} of folded images)",
                if calls == 1 { "" } else { "s" },
                if calls == 1 { "" } else { "es" },
            ));
        }
        _ => {}
    }
    let hidden = groups
        .iter()
        .skip(5)
        .fold(0u64, |hidden, group| hidden.saturating_add(group.images));
    let more = hidden.saturating_add(dropped);
    let mut line = format!("unidentified executables: {}", parts.join("; "));
    if more > 0 {
        line.push_str(&format!(" (+{more} more)"));
    }
    Some(line)
}

/// The concise executable line (pid-slice path): unidentified caller
/// images grouped by executable with call counts and pids, busiest
/// group first. Resolved groups read by basename (full path when
/// basenames collide on the line); unknown groups read their reason.
/// Up to five groups and five pids per group; the rest counts.
/// Test-facing (the grouping twins pin it); production renders
/// merged summaries through [`render_merged_exe_groups`].
#[cfg_attr(not(test), allow(dead_code))]
fn render_unidentified_executables(pids: &[UnboundPid], dropped: u64) -> Option<String> {
    if pids.is_empty() {
        return None;
    }
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum GroupKey<'a> {
        Path(&'a str),
        Unknown(ExeResolution, u64, u64),
    }
    let mut members: std::collections::HashMap<GroupKey<'_>, Vec<&UnboundPid>> =
        std::collections::HashMap::new();
    for pid in pids {
        let key = match (&pid.exe.path, pid.exe.resolution) {
            (Some(path), resolution) if resolution.is_resolved() => GroupKey::Path(path),
            _ => GroupKey::Unknown(pid.exe.resolution, pid.exe.dev, pid.exe.ino),
        };
        members.entry(key).or_default().push(pid);
    }
    let groups: Vec<RankedExeGroup<'_>> = members
        .into_iter()
        .map(|(key, members)| {
            let calls = members
                .iter()
                .fold(0u64, |calls, pid| calls.saturating_add(pid.calls_at_least));
            let first_ns = members
                .iter()
                .map(|pid| pid.first_call_ns)
                .min()
                .unwrap_or(u64::MAX);
            let richest = members
                .iter()
                .copied()
                .filter(|pid| pid.exe.identity_candidates.len() > 1)
                .max_by_key(|pid| pid.exe.identity_candidates.len());
            let (path, exe) = match key {
                GroupKey::Path(path) => (Some(path), &members[0].exe),
                GroupKey::Unknown(..) => (None, &members[0].exe),
            };
            RankedExeGroup {
                path,
                exe,
                calls,
                first_ns,
                images: u64::try_from(members.len()).unwrap_or(u64::MAX),
                sample: members.to_vec(),
                ambiguous: richest.map(|pid| pid.exe.identity_candidates.as_slice()),
            }
        })
        .collect();
    render_ranked_exe_groups(groups, dropped, None)
}

/// The concise executable line (merged-summary path): folded and
/// retained images grouped alike, with the counted overflow past the
/// group bound trailing the busiest groups.
fn render_merged_exe_groups(
    groups: &[UnboundExeGroup],
    overflow_images: u64,
    overflow_calls: u64,
    dropped: u64,
) -> Option<String> {
    if groups.is_empty() {
        return None;
    }
    let ranked: Vec<RankedExeGroup<'_>> = groups
        .iter()
        .map(|group| {
            let path = match &group.key {
                UnboundExeGroupKey::Path(path) => Some(path.as_str()),
                UnboundExeGroupKey::Unknown(..) => None,
            };
            RankedExeGroup {
                path,
                exe: &group.exe,
                calls: group.calls,
                first_ns: group.first_ns,
                images: group.images,
                sample: group.sample.iter().collect(),
                ambiguous: group.ambiguous.as_deref(),
            }
        })
        .collect();
    render_ranked_exe_groups(ranked, dropped, Some((overflow_images, overflow_calls)))
}

fn render_concise_edges(out: &mut String, presentation: &Presentation) {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    let mut by_module: BTreeMap<ModuleId, Vec<&EdgeView>> = BTreeMap::new();
    for edge in &presentation.edges {
        by_module.entry(edge.module).or_default().push(edge);
    }
    let mut groups: Vec<(ModuleId, Vec<&EdgeView>)> = by_module.into_iter().collect();
    groups.sort_by_key(|(module, _)| module_display_name(presentation, *module));
    for (module, edges) in groups {
        let mut callers: BTreeSet<CallerId> = BTreeSet::new();
        let mut names: BTreeSet<String> = BTreeSet::new();
        for edge in &edges {
            callers.insert(edge.caller);
            let mut name = application_label(presentation, edge.caller);
            if let Some(suffix) = caller_origin_suffix(presentation, edge.caller) {
                name.push_str(&suffix);
            }
            names.insert(name);
        }
        let count = callers.len();
        let noun = if count == 1 {
            "application"
        } else {
            "applications"
        };
        let all_names: Vec<String> = names.into_iter().collect();
        let mut shown: Vec<String> = all_names.iter().take(3).cloned().collect();
        if all_names.len() > 3 {
            shown.push("...".to_string());
        }
        let status = concise_module_status(presentation, module, &edges);
        let _ = writeln!(
            out,
            "{}: mapped by {count} {noun} ({}); {status}",
            module_display_name(presentation, module),
            shown.join(", "),
        );
    }
}

/// One concise line per module with folded departed callers: the
/// module name, the exact folded counts, up to three folded caller
/// paths, and any past-the-bound tails. Concise and quiet only;
/// verbose names the same aggregate on its module detail lines.
fn render_concise_departed(out: &mut String, presentation: &Presentation) {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    let mut modules: Vec<&ModuleView> = presentation
        .modules
        .iter()
        .filter(|module| module.departed_use.is_some())
        .collect();
    modules.sort_by_key(|module| module_display_name(presentation, module.id));
    for module in modules {
        let departed = module.departed_use.as_ref().expect("filtered above");
        let mut names: BTreeSet<String> = BTreeSet::new();
        for identity in departed.identities.values() {
            names.insert(retained_path_label(
                identity.exe.as_ref().and_then(|exe| exe.path.as_deref()),
                "Unknown executable",
            ));
        }
        let all_names: Vec<String> = names.into_iter().collect();
        let mut shown: Vec<String> = all_names.iter().take(3).cloned().collect();
        if all_names.len() > 3 {
            shown.push("...".to_string());
        }
        let paths = if shown.is_empty() {
            String::new()
        } else {
            format!(" ({})", shown.join(", "))
        };
        let mut tail = String::new();
        if departed.identities_dropped > 0 {
            tail.push_str(&format!(
                " (+{} identities past the bound)",
                departed.identities_dropped
            ));
        }
        if departed.mechs_overflow > 0 {
            tail.push_str(&format!(
                " (+{} mechanisms past the row bound)",
                departed.mechs_overflow
            ));
        }
        let _ = writeln!(
            out,
            "{}: {} departed caller{} folded with {} entr{} in {} edge{}{paths}{tail}",
            module_display_name(presentation, module.id),
            departed.callers,
            if departed.callers == 1 { "" } else { "s" },
            departed.entries,
            if departed.entries == 1 { "y" } else { "ies" },
            departed.edges,
            if departed.edges == 1 { "" } else { "s" },
        );
    }
}

/// One concise per-caller scope line (F10): the per-caller entry total
/// plus the container/pod label. Only callers with a label get a line —
/// host callers stay covered by the provider lines above, and missing or
/// unavailable metadata yields `None` (no line, never a wrong ID).
fn concise_caller_scope_line(
    app: &str,
    pid: u32,
    entries: u64,
    metadata: Option<crate::caller_metadata::presentation::CallerMetadata>,
) -> Option<String> {
    let label =
        crate::caller_metadata::presentation::concise_scope_label(metadata.as_ref()?, false)?;
    let noun = if entries == 1 { "entry" } else { "entries" };
    Some(format!(
        "caller {app} pid {pid}: {entries} {noun} observed, {label}"
    ))
}

/// Concise per-caller scope lines shown before the overflow summary.
const CONCISE_SCOPE_LINES_SHOWN: usize = 8;

/// Concise per-caller scope lines, in caller order, only when the
/// `--caller-metadata cgroup` opt-in frame is on. Totals are logical:
/// forwarding-layer observations stay in the forwarding split above and
/// never inflate the caller's own count. At most eight lines print, then
/// an overflow line; a caller-context count line (nonzero parts only)
/// names labeled, unknown and pending callers with edges, so missing
/// observations never vanish silently. Callers without an edge print
/// nothing; the view degrades to the provider lines alone.
fn render_concise_caller_scope_lines(out: &mut String, presentation: &Presentation) {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    if !presentation.caller_metadata.summary.enabled {
        return;
    }
    let forwarding = forwarding_module_ids(presentation);
    let active = provider_active_callers(presentation, &forwarding);
    let refused = refused_backend_callers(presentation, &forwarding);
    let mut totals: BTreeMap<CallerId, u64> = BTreeMap::new();
    for edge in &presentation.edges {
        let total = totals.entry(edge.caller).or_default();
        if !edge_is_forwarding(edge, &forwarding, &active, &refused) {
            *total = total.saturating_add(edge.entry_count);
        }
    }
    let mut labeled = 0usize;
    let mut unknown = 0usize;
    let mut pending = 0usize;
    let mut lines: Vec<String> = Vec::new();
    for caller in &presentation.callers {
        let Some(total) = totals.get(&caller.id) else {
            continue;
        };
        let metadata = presentation.caller_metadata.metadata(caller.id);
        if let Some(line) = concise_caller_scope_line(
            &application_label(presentation, caller.id),
            caller.pid,
            *total,
            metadata,
        ) {
            labeled += 1;
            lines.push(line);
        } else if let Some(metadata) = metadata {
            match metadata.status {
                crate::caller_metadata::presentation::MetadataStatus::Pending => pending += 1,
                crate::caller_metadata::presentation::MetadataStatus::Sampled => {}
                crate::caller_metadata::presentation::MetadataStatus::Stale
                | crate::caller_metadata::presentation::MetadataStatus::Historical
                    if metadata.validity.is_some() => {}
                crate::caller_metadata::presentation::MetadataStatus::Unknown
                | crate::caller_metadata::presentation::MetadataStatus::Stale
                | crate::caller_metadata::presentation::MetadataStatus::Historical => unknown += 1,
            }
        } else {
            unknown += 1;
        }
    }
    let shown = lines.len().min(CONCISE_SCOPE_LINES_SHOWN);
    for line in lines.iter().take(shown) {
        let _ = writeln!(out, "{line}");
    }
    let more = lines.len().saturating_sub(shown);
    if more > 0 {
        let noun = if more == 1 { "caller" } else { "callers" };
        let _ = writeln!(out, "and {more} more labeled {noun} (-v or --json)");
    }
    if labeled + unknown + pending > 0 {
        let mut parts: Vec<String> = Vec::new();
        if labeled > 0 {
            parts.push(format!("{labeled} labeled"));
        }
        if unknown > 0 {
            parts.push(format!("{unknown} unknown"));
        }
        if pending > 0 {
            parts.push(format!("{pending} pending"));
        }
        let _ = writeln!(out, "caller context: {} (-v for details)", parts.join(", "));
    }
}

/// Why requested provider info went unobserved: the auto-to-scan
/// fallback leaves the named scope gap (the scan lane has no info
/// feed); otherwise no module finished `C_GetInfo`.
fn provider_info_absence_cause(presentation: &Presentation) -> &'static str {
    let fell_back_to_scan = presentation
        .gaps
        .iter()
        .any(|gap| gap.subject == "native usage feed unavailable");
    if fell_back_to_scan {
        "auto capture fell back to scan"
    } else {
        "no provider completed C_GetInfo"
    }
}

/// Row contract: `docs/schema/inventory-v1.md` provider-observations Text bullet.
fn render_provider_info_lines(out: &mut String, presentation: &Presentation, verbose: bool) {
    use std::fmt::Write as _;
    let observations = presentation.provider_observations.as_ref();
    // Group rows by module once so every per-module render below is
    // linear in its own rows.
    let mut tokens_by_module: BTreeMap<ModuleId, Vec<&crate::inventory_provider_info::TokenRow>> =
        BTreeMap::new();
    let mut mechanisms_by_module: BTreeMap<
        ModuleId,
        Vec<&crate::inventory_provider_info::MechanismRow>,
    > = BTreeMap::new();
    if let Some(observations) = observations {
        for row in &observations.tokens {
            tokens_by_module.entry(row.module).or_default().push(row);
        }
        for row in &observations.mechanisms {
            mechanisms_by_module
                .entry(row.module)
                .or_default()
                .push(row);
        }
    }
    for module in &presentation.modules {
        let tokens: &[&crate::inventory_provider_info::TokenRow] = tokens_by_module
            .get(&module.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mechanisms: &[&crate::inventory_provider_info::MechanismRow] = mechanisms_by_module
            .get(&module.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let rows_for_module = !tokens.is_empty() || !mechanisms.is_empty();
        let Some(info) = &module.provider_info else {
            if verbose && rows_for_module {
                render_provider_info_rows(out, tokens, mechanisms);
            }
            continue;
        };
        let _ = writeln!(
            out,
            "provider: {} {}.{} (cryptoki {}.{}, {})",
            info.description
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
            info.library_major,
            info.library_minor,
            info.cryptoki_major,
            info.cryptoki_minor,
            info.manufacturer
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
        );
        if verbose {
            render_provider_info_rows(out, tokens, mechanisms);
        }
    }
    // Requested but nothing observed — no completed C_GetInfo, no
    // token or mechanism rows (gaps alone are not observations):
    // name the request and the cause, as the key-operations text
    // does. The gaps block below carries the detail.
    let any_observed = presentation
        .modules
        .iter()
        .any(|module| module.provider_info.is_some())
        || observations.is_some_and(|observations| {
            !observations.tokens.is_empty() || !observations.mechanisms.is_empty()
        });
    if presentation.provider_info_requested && !any_observed {
        let _ = writeln!(
            out,
            "provider info: requested, but none observed ({})",
            provider_info_absence_cause(presentation),
        );
    }
    if verbose && let Some(observations) = observations {
        let gaps = &observations.gaps;
        let mut parts = Vec::new();
        for (reason, count) in gaps.ordered() {
            if count > 0 {
                parts.push(format!("{reason}={count}"));
            }
        }
        if !parts.is_empty() {
            let _ = writeln!(out, "  provider info gaps: {}", parts.join(", "));
        }
    }
}

/// Row contract: `docs/schema/inventory-v1.md` provider-observations Text bullet.
fn render_provider_info_rows(
    out: &mut String,
    tokens: &[&crate::inventory_provider_info::TokenRow],
    mechanisms: &[&crate::inventory_provider_info::MechanismRow],
) {
    use std::fmt::Write as _;
    let mut tokens: Vec<_> = tokens.to_vec();
    tokens.sort_by_key(|row| (row.slot, row.caller));
    let mut slot_counts: BTreeMap<u64, usize> = BTreeMap::new();
    for row in &tokens {
        *slot_counts.entry(row.slot).or_default() += 1;
    }
    for row in &tokens {
        let shared_slot = slot_counts.get(&row.slot).copied().unwrap_or(0) > 1;
        let caller = if shared_slot {
            format!(" (caller {})", row.caller.label())
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  token slot {}: {} {} fw {}.{} hw {}.{} pin {}-{}{caller}",
            row.slot,
            row.manufacturer
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
            row.model
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
            row.firmware_major,
            row.firmware_minor,
            row.hardware_major,
            row.hardware_minor,
            row.pin_min_len,
            row.pin_max_len,
        );
    }
    let mut mechanisms: Vec<_> = mechanisms.to_vec();
    mechanisms.sort_by_key(|row| (row.slot, row.mechanism, row.caller));
    let mut limit_counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for row in &mechanisms {
        *limit_counts.entry((row.slot, row.mechanism)).or_default() += 1;
    }
    for row in &mechanisms {
        let shared = limit_counts
            .get(&(row.slot, row.mechanism))
            .copied()
            .unwrap_or(0)
            > 1;
        let caller = if shared {
            format!(" (caller {})", row.caller.label())
        } else {
            String::new()
        };
        let name = crate::mechanism_names::mechanism_name(row.mechanism)
            .map(|name| format!(" ({name})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  mechanism 0x{:x}{name} slot {}: limits {}-{}, flags 0x{:x}{caller}",
            row.mechanism, row.slot, row.min_key_size, row.max_key_size, row.flags,
        );
    }
}

fn render_snapshot_inner(
    presentation: &Presentation,
    summary_only: bool,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    use std::fmt::Write as _;
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    let mut out = String::new();
    let budgets = &presentation.budgets;
    let _ = writeln!(
        out,
        "inventory {} ({} pass{}, {} caller{}, {} provider file{}, {} edge{})",
        presentation.scope_label,
        presentation.passes,
        if presentation.passes == 1 { "" } else { "es" },
        presentation.callers.len(),
        if presentation.callers.len() == 1 {
            ""
        } else {
            "s"
        },
        presentation.modules.len(),
        if presentation.modules.len() == 1 {
            ""
        } else {
            "s"
        },
        presentation.edges.len(),
        if presentation.edges.len() == 1 {
            ""
        } else {
            "s"
        },
    );
    // Proven-exited rows retired after they were rendered no longer
    // appear in callers[]; name them so the headline is not read as the
    // capture's lifetime caller count. Rows that carried attributed
    // calls folded into the departed aggregate with their counts; the
    // rest exited without attributed calls.
    let without_calls = budgets
        .callers_retired
        .saturating_sub(budgets.callers_retired_with_calls);
    if without_calls > 0 {
        let _ = writeln!(out, "{without_calls} exited without attributed calls");
    }
    if budgets.callers_retired_with_calls > 0 {
        let _ = writeln!(
            out,
            "{} departed callers folded with {} calls",
            budgets.callers_retired_with_calls, budgets.edges_folded_entries,
        );
    }
    // One coverage format everywhere (profile, inspect, inventory):
    // `coverage: complete`, or `coverage: partial` with the nonzero
    // segments — loss gaps, refusals, provider-info gaps,
    // pending aggregates, suppressed-but-unretained. Zero counts
    // stay out; the gaps block below names the reasons. Never
    // `complete` while the JSON `provider_observations.gaps` hold
    // counts, and never while settled aggregates await disclosure:
    // known-but-undisclosed loss is partial without publishing a
    // mutable gap identity.
    let gaps = loss_gap_count(&presentation.gaps);
    let provider_gaps = provider_gap_total(presentation);
    let pending = presentation.pending_aggregate_loss;
    if gaps == 0
        && budgets.refusals() == 0
        && presentation.gaps_suppressed == 0
        && provider_gaps == 0
        && pending == 0
    {
        let _ = writeln!(out, "coverage: complete");
    } else {
        let mut segments = Vec::new();
        if gaps > 0 {
            segments.push(format!("{gaps} gap{}", if gaps == 1 { "" } else { "s" }));
        }
        if budgets.refusals() > 0 {
            segments.push(format!("{} refused", budgets.refusals()));
        }
        if provider_gaps > 0 {
            segments.push(format!("provider info: {provider_gaps} refused"));
        }
        if pending > 0 {
            segments.push(format!(
                "{pending} pending aggregate{}",
                if pending == 1 { "" } else { "s" }
            ));
        }
        if presentation.gaps_suppressed > 0 {
            segments.push(format!("{} more not shown", presentation.gaps_suppressed));
        }
        let _ = writeln!(out, "coverage: partial - {}", segments.join(", "));
    }
    // The edge list below never carries module-level use no caller could
    // claim: short-lived callers exit before their witness rows bind, so
    // their folded entries would hide behind an innocent edge count. The
    // summary names the unattributed totals in plain words, reusing the
    // module line's gate (unidentified rows with a positive lower bound);
    // rows bound to an identified caller are attributed, never counted
    // here. JSON keeps the per-module record either way.
    {
        let mut rows: u64 = 0;
        let mut entries: u64 = 0;
        for module in &presentation.modules {
            if let Some(unbound) = &module.unbound_use {
                let unidentified = unbound.reasons.keys().any(|code| *code != NO_MAPPING_EDGE);
                if unidentified {
                    rows = rows.saturating_add(unbound.rows);
                    entries = entries.saturating_add(unbound.entries);
                }
            }
        }
        if entries > 0 {
            // When distinct caller images are known, name them with the
            // same numbers and nouns as the unidentified-callers line
            // below (calls, caller processes); otherwise name the
            // witness rows (no second line to match, JSON keeps both).
            if presentation.unbound_images > 0 {
                let images = presentation.unbound_images;
                let _ = writeln!(
                    out,
                    "unattributed use: at least {} call{} from {} caller process{} never bound to a caller",
                    entries,
                    if entries == 1 { "" } else { "s" },
                    images,
                    if images == 1 { "" } else { "es" }
                );
            } else {
                let _ = writeln!(
                    out,
                    "unattributed use: at least {} call{} in {} witness row{} never bound to a caller",
                    entries,
                    if entries == 1 { "" } else { "s" },
                    rows,
                    if rows == 1 { "" } else { "s" }
                );
            }
        }
        // Slice 1: distinct unidentified caller images, run-wide. M
        // is informative even when N is 0 (callers touched the
        // provider but no call volume folded), so the gate is M
        // alone. Exactly the folded lower bound: nothing else sums
        // into N.
        if presentation.unbound_images > 0 {
            // Part C: up to five historical host pids after the
            // clause, always with the historical qualifier; the rest
            // (unshown collected plus saturation-dropped) count as
            // more. The registry carries the global oldest five
            // (taken before the group-bound drain), so this names
            // the true oldest even past the bound — the kept
            // groups' union alone would miss drained older pids.
            let oldest: &[UnboundPid] = &presentation.unbound_oldest_pids;
            let pids = if oldest.is_empty() {
                String::new()
            } else {
                let shown: Vec<String> = oldest
                    .iter()
                    .take(5)
                    .map(|pid| pid.pid_host.to_string())
                    .collect();
                let more = presentation
                    .unbound_images
                    .saturating_sub(shown.len() as u64)
                    .saturating_add(presentation.unbound_pids_dropped);
                if more > 0 {
                    format!(
                        "; host pids {} (+{more} more; not running now or never scanned)",
                        shown.join(", ")
                    )
                } else {
                    format!(
                        "; host pids {} (not running now or never scanned)",
                        shown.join(", ")
                    )
                }
            };
            let _ = writeln!(
                out,
                "unidentified callers: at least {} call{} from {} caller process{} not fully identified (exited or never scanned){}{}",
                entries,
                if entries == 1 { "" } else { "s" },
                presentation.unbound_images,
                if presentation.unbound_images == 1 {
                    ""
                } else {
                    "es"
                },
                pids,
                if presentation.unbound_images_saturated {
                    "; image bound reached, more callers possible"
                } else {
                    ""
                }
            );
            // The same images grouped by executable with call counts.
            if let Some(line) = render_merged_exe_groups(
                &presentation.unbound_exe_groups,
                presentation.unbound_fold_overflow_images,
                presentation.unbound_fold_overflow_calls,
                presentation.unbound_pids_dropped,
            ) {
                let _ = writeln!(out, "{line}");
            }
        }
        // Slice 1, issue 9: caller images that never got an identity
        // are missing from M above; name the strain beside it.
        if presentation.identity_unavailable_refused > 0 {
            let _ = writeln!(
                out,
                "identity unavailable: no caller identity for {} process image{}{}",
                presentation.identity_unavailable_refused,
                if presentation.identity_unavailable_refused == 1 {
                    ""
                } else {
                    "s"
                },
                if presentation.identity_budget_exhausted {
                    " (ticket budget spent)"
                } else {
                    ""
                }
            );
        }
    }
    // Key-operation summary: revision, status, row counts and
    // per-category terminal counts from the shared projection.
    // Counts and the fixed category/unit/status vocabulary only —
    // never object handles, labels, metadata or instances.
    {
        use crate::key_operation_projection::ObsStatus;
        let observations = &presentation.object_observations;
        if observations.status == ObsStatus::Unavailable {
            // No journal producer is linked (the default without
            // --key-operations, or a build without the journal object):
            // say plainly that per-key tracking is off (OD33/R-50).
            // Other reasons name the cause in plain words, with the
            // machine reason beside it in verbose text (JSON keeps it).
            if observations.reason == "journal_unavailable" {
                // A refused semantic subset names its rerun remedy first;
                // a refused journal start leaves a "key operations
                // unavailable" scope gap: --key-operations was requested
                // but per-key tracking never started. Name the request and
                // the cause; a request without --manifest never attempts
                // a start (no gap exists), so it names the missing flag
                // instead of reading "off"; without that gap tracking is
                // simply off.
                if let Some(line) = key_operations_manifest_line(presentation) {
                    let _ = writeln!(out, "{line}");
                } else if let Some(cause) = key_operations_refusal_cause(presentation) {
                    let _ = writeln!(
                        out,
                        "key operations: requested, but per-key tracking did not start ({cause})"
                    );
                } else if presentation.key_operations_requested && !presentation.manifests_present {
                    let _ = writeln!(
                        out,
                        "key operations: requested, but per-key tracking needs --manifest"
                    );
                } else if verbose {
                    let _ = writeln!(
                        out,
                        "key operations: not reported (per-key tracking is off; \
                         reason: journal_unavailable)"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "key operations: not reported (per-key tracking is off)"
                    );
                }
            } else {
                let plain = key_observation_plain_reason(observations.reason);
                if verbose && plain != observations.reason {
                    let _ = writeln!(
                        out,
                        "key operations: not available - {plain} (reason: {})",
                        observations.reason
                    );
                } else {
                    let _ = writeln!(out, "key operations: not available - {plain}");
                }
            }
        } else {
            // Readable block: one header line plus one indented line per
            // provider and category, then the unknown, unattributed and
            // unknown-type lines. Same counts and vocabulary as the old
            // one-line enumeration, only laid out; JSON is unchanged.
            let groups = key_provider_groups(presentation, observations);
            let unknown = unknown_keys_tallies(observations);
            let sessions = observations.sessions.len();
            let keys = observations.objects.len();
            let providers = groups.len();
            let _ = writeln!(
                out,
                "key operations: {keys} key{} on {providers} provider{}; rev {} {}; {sessions} session{}",
                if keys == 1 { "" } else { "s" },
                if providers == 1 { "" } else { "s" },
                observations.revision,
                observations.status.label(),
                if sessions == 1 { "" } else { "s" },
            );
            // A non-`none` reason reads on its own line so the header
            // stays short, with the machine reason beside it in verbose
            // text (JSON keeps it).
            if observations.reason != "none" {
                // v0.7.0 issue 2: the reason must match the rows. A
                // partial `authority_lost` section whose rows continue
                // never reads "stopped" — it names the loss while the
                // exact rows beside it continue. With no rows at all
                // (counts only) the stopped wording stays accurate.
                let rows_continue = !observations.key_operations.is_empty()
                    || !observations.unknown_key_operations.is_empty();
                let plain = if observations.reason == "authority_lost" && rows_continue {
                    "per-key tracking lost some calls; exact rows continue"
                } else if observations.reason == "live_joint_feed_absent" && !rows_continue {
                    // Retained counts without key rows: no rows to
                    // continue, so the note names plain counts.
                    "live per-key tracking unavailable; plain counts only"
                } else {
                    key_observation_plain_reason(observations.reason)
                };
                if verbose && plain != observations.reason {
                    let _ = writeln!(out, "  {plain} (reason: {})", observations.reason);
                } else {
                    let _ = writeln!(out, "  {plain}");
                }
            }
            // Without --key-sizes, -v names the missing sizes once
            // per run (families, creation and token-reported sizes
            // still show).
            if verbose
                && !presentation.key_sizes_requested
                && (!observations.key_operations.is_empty()
                    || !observations.unknown_key_operations.is_empty())
            {
                let _ = writeln!(
                    out,
                    "  sizes from operation lengths need --key-sizes (families, creation and token-reported sizes still shown)"
                );
            }
            let any_tallies =
                groups.iter().any(|group| !group.tallies.is_empty()) || !unknown.is_empty();
            if !any_tallies {
                let _ = writeln!(out, "  no key operations observed");
            }
            for group in &groups {
                // The group's sorted instance labels stay verbose-only;
                // concise names the provider, never internal ids.
                // Instance labels are projection strings: escaped like
                // every other snapshot field.
                let suffix = if verbose {
                    let labels: Vec<String> = group
                        .instances
                        .iter()
                        .map(|label| escape_controls(label).into_owned())
                        .collect();
                    format!(" ({})", labels.join(", "))
                } else {
                    String::new()
                };
                for tally in &group.tallies {
                    let segment = match group.notes.get(tally.category) {
                        Some(note) => format!("{}{}", key_tally_segment(tally), note),
                        None => key_tally_segment(tally),
                    };
                    let _ = writeln!(
                        out,
                        "{}",
                        key_detail_line(&group.name, &segment, &suffix, !group.unidentified)
                    );
                }
            }
            for (tally, reasons) in &unknown {
                let suffix = if verbose {
                    format!(" ({})", reasons.join(", "))
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "{}",
                    key_detail_line("unknown keys", &key_tally_segment(tally), &suffix, false)
                );
            }
            // Verbose per-row inference detail (non-blank rows,
            // primary and secondary alike), bounded with a counted
            // overflow line.
            if verbose {
                let mut shown = 0usize;
                let mut hidden = 0usize;
                for row in &observations.key_operations {
                    let Some(line) = inferred_row_detail(row) else {
                        continue;
                    };
                    if shown < KEY_DETAIL_ROWS_SHOWN {
                        let _ = writeln!(out, "{line}");
                        shown += 1;
                    } else {
                        hidden += 1;
                    }
                }
                if hidden == 1 {
                    let _ = writeln!(out, "  and 1 more key row (not shown)");
                } else if hidden > 1 {
                    let _ = writeln!(out, "  and {hidden} more key rows (not shown)");
                }
                // Verbose per-row unknown-mechanism detail (rows
                // carrying by-number counts), bounded with a counted
                // overflow line.
                let mut unknown_shown = 0usize;
                let mut unknown_hidden = 0usize;
                for row in &observations.unknown_key_operations {
                    let Some(line) = unknown_row_detail(row) else {
                        continue;
                    };
                    if unknown_shown < KEY_DETAIL_ROWS_SHOWN {
                        let _ = writeln!(out, "{line}");
                        unknown_shown += 1;
                    } else {
                        unknown_hidden += 1;
                    }
                }
                if unknown_hidden == 1 {
                    let _ = writeln!(out, "  and 1 more unknown key row (not shown)");
                } else if unknown_hidden > 1 {
                    let _ = writeln!(
                        out,
                        "  and {unknown_hidden} more unknown key rows (not shown)"
                    );
                }
            }
            // F16 (7.05 PQC): the PQC spotlight names proved uses per
            // parameter set on its own line; concise shows completions,
            // `-v` adds failed/active. Absent without PQC rows, so
            // older snapshots (and their pins) never see it. It precedes
            // the not-attributed and unknown-type lines.
            let pqc = pqc_key_breakdown(observations);
            if !pqc.is_empty() {
                let segments: Vec<String> = pqc
                    .iter()
                    .map(|segment| {
                        if verbose {
                            let failed_noun = if segment.failed == 1 {
                                "returned an error"
                            } else {
                                "returned errors"
                            };
                            format!(
                                "{} {}: {} completed, {} {}, {} active",
                                segment.display,
                                segment.category,
                                segment.completed,
                                segment.failed,
                                failed_noun,
                                segment.active
                            )
                        } else {
                            format!(
                                "{} {}: {}",
                                segment.display, segment.category, segment.completed
                            )
                        }
                    })
                    .collect();
                let _ = writeln!(out, "  pqc keys: {}", segments.join(", "));
            }
            // Not-attributed counters sit beside the exact rows, one
            // line per finite reason: counts only, never a guessed key.
            for row in &observations.unattributed {
                let _ = writeln!(out, "  not attributed: {} {}", row.reason, row.count);
            }
            // First-observed keys with unestablished type keep their
            // rows under the `unknown` metadata label (DEMO-4): say
            // so beside the tallies, counts only, never a guessed
            // label. Rows whose frozen evidence established a key
            // type without a combined label count separately as
            // size-unestablished: the same established-type truth the
            // per-row detail uses, never a merged never-established
            // count.
            let unknown_type_rows = observations
                .key_operations
                .iter()
                .filter(|row| !has_established_type(row))
                .count();
            if unknown_type_rows > 0 {
                let _ = writeln!(
                    out,
                    "  type unknown (not established while observed) ({unknown_type_rows} key row{})",
                    if unknown_type_rows == 1 { "" } else { "s" }
                );
            }
            let type_only_rows = observations
                .key_operations
                .iter()
                .filter(|row| !has_established_combined(row) && has_established_type(row))
                .count();
            if type_only_rows > 0 {
                let _ = writeln!(
                    out,
                    "  size unknown (key type established while observed) ({type_only_rows} key row{})",
                    if type_only_rows == 1 { "" } else { "s" }
                );
            }
            // Controller KEYMETA-T1 rulings 2026-11-16, ruling 2:
            // objects created from templates beyond eight slots name
            // the truncation here (verbose only; concise stays quiet)
            // with the same reason string the unseen fields carry in
            // JSON. Counts only — never object detail in text.
            let truncated_objects = observations
                .objects
                .iter()
                .filter(|row| row.creation_truncated)
                .count();
            if verbose && truncated_objects > 0 {
                let _ = writeln!(
                    out,
                    "  {} ({} object{})",
                    crate::key_operation_projection::TRUNCATED_TEMPLATE_REASON,
                    truncated_objects,
                    if truncated_objects == 1 { "" } else { "s" },
                );
            }
            // Fix round 3, ruling 1: Edwards/Montgomery objects whose
            // curve is mismatched or unestablished name the curve
            // reason here (verbose only) with the same string the
            // curve field carries in JSON. Counts only.
            let unusable_curve_objects = observations
                .objects
                .iter()
                .filter(|row| {
                    row.established.ec_params.reason
                        == Some(crate::key_operation_projection::CURVE_UNUSABLE_REASON)
                })
                .count();
            if verbose && unusable_curve_objects > 0 {
                let _ = writeln!(
                    out,
                    "  {} ({} object{})",
                    crate::key_operation_projection::CURVE_UNUSABLE_REASON,
                    unusable_curve_objects,
                    if unusable_curve_objects == 1 { "" } else { "s" },
                );
            }
            // Fix round 4: objects with a partly-read creation
            // template name the partly-read reason here (verbose
            // only) with the same string the unseen fields carry in
            // JSON. Counts only.
            let partly_read_objects = observations
                .objects
                .iter()
                .filter(|row| {
                    [&row.requested, &row.established].iter().any(|block| {
                        [
                            &block.class,
                            &block.key_type,
                            &block.token,
                            &block.value_len,
                            &block.modulus_bits,
                            &block.ec_params,
                            &block.parameter_set,
                        ]
                        .iter()
                        .any(|field| {
                            field.reason
                                == Some(
                                    crate::key_operation_projection::PARTLY_READ_TEMPLATE_REASON,
                                )
                        })
                    })
                })
                .count();
            if verbose && partly_read_objects > 0 {
                let _ = writeln!(
                    out,
                    "  {} ({} object{})",
                    crate::key_operation_projection::PARTLY_READ_TEMPLATE_REASON,
                    partly_read_objects,
                    if partly_read_objects == 1 { "" } else { "s" },
                );
            }
        }
    }
    // Task 7 (§17.5): one concise provider line per module with
    // completed `C_GetInfo` facts, verbose-only per-slot token and
    // per-mechanism limit lines — or one `requested, but none
    // observed` line when the run asked but saw nothing. Absent
    // without Task 7 content or a request, and never in the quiet
    // head.
    if !summary_only {
        render_provider_info_lines(&mut out, presentation, verbose);
    }
    {
        let layers = forwarding_entry_layers(presentation);
        if !layers.is_empty() {
            let parts: Vec<String> = layers
                .iter()
                .map(|(path, entries)| {
                    format!(
                        "{} recorded {} forwarding-layer {}",
                        escape_controls(path),
                        entries,
                        if *entries == 1 { "entry" } else { "entries" }
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "Forwarding-layer entries counted separately (not independent calls): {}. \
                 Provider edges, plus the layer edges of callers that entered no watched provider, are the logical totals; \
                 entries a layer answered itself appear only here, \
                 and a layer entry that reaches several providers counts at each.",
                parts.join("; ")
            );
        }
    }
    if let Some(hint) = forwarding_suggestion(presentation) {
        let _ = writeln!(out, "{hint}");
    }
    // Verbose keeps one line per edge with internal ids; concise and
    // quiet group per provider (see `render_concise_edges`) with one
    // folded line per departed module beside the live groups. Concise
    // adds one scope line per labeled caller when the cgroup metadata
    // opt-in is on; quiet stays a bare summary.
    if verbose {
        for edge in &presentation.edges {
            render_verbose_edge(&mut out, presentation, edge);
        }
    } else {
        render_concise_edges(&mut out, presentation);
        render_concise_departed(&mut out, presentation);
        if verbosity == crate::cli::TextVerbosity::Concise {
            render_concise_caller_scope_lines(&mut out, presentation);
        }
    }
    // The absence block speaks only for a truly empty view: folded
    // modules above already name their associations, and replaced
    // files keep their named gaps in the gaps block below (the same
    // split the live-edges view uses).
    let any_departed = presentation
        .modules
        .iter()
        .any(|module| module.departed_use.is_some());
    if presentation.edges.is_empty() && !any_departed {
        // An empty view with replaced files names the loss instead of
        // the bare absence line: one not-counted notice per distinct
        // (program, file) pair with restart advice. Text only; JSON
        // keeps the gap rows verbatim.
        let replaced = replaced_file_notices(presentation);
        if replaced.is_empty() {
            let _ = writeln!(
                out,
                "No application/module associations observed; this does not prove that no PKCS#11 activity occurred."
            );
        } else {
            let programs: std::collections::BTreeSet<&str> = replaced
                .iter()
                .map(|(program, _)| program.as_str())
                .collect();
            let count = programs.len();
            let _ = writeln!(
                out,
                "No counted associations; {count} {} {} files replaced on disk (below).",
                if count == 1 { "program" } else { "programs" },
                if count == 1 { "runs" } else { "run" }
            );
            for (program, file) in replaced.iter().take(REPLACED_NOTICES_SHOWN) {
                let _ = writeln!(
                    out,
                    "not counted: {program} runs {}, a file replaced on disk while it runs; restart it to count its calls",
                    escape_controls(file)
                );
            }
            let rest = replaced.len().saturating_sub(REPLACED_NOTICES_SHOWN);
            if rest == 1 {
                let _ = writeln!(out, "  and 1 more replaced file (--json has every item)");
            } else if rest > 1 {
                let _ = writeln!(
                    out,
                    "  and {rest} more replaced files (--json has every item)"
                );
            }
        }
    }
    render_excluded_lines(
        &mut out,
        &presentation.excluded_modules,
        &presentation.unmatched_excludes,
        &presentation.unmatched_forwarding,
        &presentation.unmatched_modules,
    );
    if summary_only {
        return out;
    }
    if verbosity == crate::cli::TextVerbosity::Concise {
        render_limits_line(&mut out, budgets, &presentation.edges);
        for line in concise_gap_summary_block(&presentation.gaps, &presentation.modules) {
            let _ = writeln!(out, "{line}");
        }
        if let Some(line) = concise_short_lived_pointer(&presentation.gaps) {
            let _ = writeln!(out, "{line}");
        }
        if let Some(line) = concise_deferred_pointer(&presentation.gaps) {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(out, "{}", crate::cli::VERBOSE_HINT);
        return out;
    }
    let _ = writeln!(
        out,
        "Details: retained paths, identities, states and coverage follow."
    );
    let _ = writeln!(
        out,
        "budgets: callers {}/{} refused {} retired {} with_calls {} late {} | modules {}/{} refused {} | edges {}/{} refused {} folded {} entries {} | endpoints {}/{} refused {} | counters observed {} saturated {} | semantic_state {} held {}/{} unknown {} refused {} | retained_history {}/{} suppressed {} | inventory_endpoints {}/{} refused {} | inventory_attach_modules {}/{} refused {} | native_departed pair_rows {} pair_base {} pair_overflow {} exec_overflow {} | departed_use mech_overflow {} identities_dropped {} | {}",
        budgets.callers_occupied,
        budgets.callers_limit,
        budgets.callers_refused,
        budgets.callers_retired,
        budgets.callers_retired_with_calls,
        budgets.callers_late_refused,
        budgets.modules_occupied,
        budgets.modules_limit,
        budgets.modules_refused,
        budgets.edges_occupied,
        budgets.edges_limit,
        budgets.edges_refused,
        budgets.edges_folded,
        budgets.edges_folded_entries,
        budgets.endpoints_occupied,
        budgets.endpoints_limit,
        budgets.endpoints_refused,
        budgets.counters_observed,
        budgets.counters_saturated,
        semantic_status(budgets),
        budgets.semantic_occupied,
        budgets.semantic_limit,
        budgets.semantic_unknown_edges,
        budgets.semantic_refused,
        budgets.retained,
        budgets.retained_limit,
        budgets.retained_suppressed,
        budgets.inventory_endpoints_occupied,
        budgets.inventory_endpoints_limit,
        budgets.inventory_endpoints_refused,
        budgets.inventory_modules_occupied,
        budgets.inventory_modules_limit,
        budgets.inventory_modules_refused,
        budgets.native_pair_dropped_rows,
        budgets.native_pair_dropped_base,
        budgets.native_pair_prune_overflow,
        budgets.native_exec_prune_overflow,
        budgets.departed_mech_overflow,
        budgets.departed_identities_dropped,
        semantic_resource_line(&budgets.instance_semantic_resources),
    );
    if presentation.caller_metadata.summary.enabled {
        let summary = presentation.caller_metadata.summary;
        let _ = writeln!(
            out,
            "caller context: {} sampled / {} pending / {} unknown / {} stale / {} historical",
            summary.sampled, summary.pending, summary.unknown, summary.stale, summary.historical
        );
    }
    for caller in &presentation.callers {
        let exe = caller
            .exe
            .as_ref()
            .and_then(|exe| exe.path.as_deref())
            .unwrap_or("?");
        let metadata = presentation.caller_metadata.metadata(caller.id);
        let mut caller_line = format!(
            "caller {} pid {} incarnation {} {} ({})",
            caller.id.label(),
            caller.pid,
            caller.incarnation,
            caller.lifecycle.label(),
            escape_controls(exe)
        );
        if let Some(label) = metadata
            .as_ref()
            .and_then(|m| crate::caller_metadata::presentation::concise_scope_label(m, true))
        {
            caller_line.push_str(", ");
            caller_line.push_str(&label);
        }
        // This detail block is verbose-only by position (concise and
        // quiet return above), so the source rides `-v` text only.
        if let Some(hint) = caller.app_hint.as_ref() {
            caller_line.push_str(&format!(
                ", app hint \"{}\" via {}",
                escape_controls(&hint.value),
                hint.source.label()
            ));
        }
        let _ = writeln!(out, "{caller_line}");
        if let Some(chain) = launcher_chain_text(presentation, caller.id) {
            let _ = writeln!(out, "  {chain}");
        }
        if let Some(metadata) = metadata {
            let _ = writeln!(
                out,
                "  {}",
                crate::caller_metadata::consumer::detail(metadata, presentation.ended_ns)
            );
        }
    }
    for module in &presentation.modules {
        let path = module.paths.first().map(String::as_str).unwrap_or("?");
        let history = if module.admission_history.is_empty() {
            String::new()
        } else {
            format!(
                " admission history {}",
                admission_history_label_at(&module.admission_history, presentation.ended_ns)
            )
        };
        let _ = writeln!(
            out,
            "module {} {} {} ({}){history}",
            module.id.label(),
            escape_controls(path),
            module.lifecycle.label(),
            module.admission.label()
        );
        // A refused module names its admission reason in plain words, on its
        // own detail line. Admitted modules carry no such line; unresolved
        // admission is pending evidence, not a refusal.
        if module.admission == AdmissionState::Refused && !module.admission_reasons.is_empty() {
            let _ = writeln!(
                out,
                "  admission: {}",
                escape_controls(&module.admission_reasons[0])
            );
            let more = module.admission_reasons.len() - 1;
            if more > 0 {
                let _ = writeln!(out, "  (+{more} more admission reasons)");
            }
        }
        // A module with unidentified use names its folded lower bound in
        // plain words, on its own detail line: every decided-unbound row
        // counts once with the entries it held at drop. Rows bound to an
        // identified caller (`no_mapping_edge`) are not unidentified use,
        // and a zero lower bound carries no information, so neither prints
        // the line; JSON keeps the full record either way.
        if let Some(unbound) = &module.unbound_use {
            let unidentified = unbound.reasons.keys().any(|code| *code != NO_MAPPING_EDGE);
            if unidentified && unbound.entries > 0 {
                let _ = writeln!(
                    out,
                    "  unidentified use: at least {} entries observed ({} caller image{})",
                    unbound.entries,
                    unbound.rows,
                    if unbound.rows == 1 { "" } else { "s" }
                );
                // Part C: every collected host pid with its first-call
                // time, oldest first. Historical host numbers, never
                // re-read through `/proc`, hence always qualified.
                let pids = unbound.pids_sorted();
                if !pids.is_empty() {
                    let list = pids
                        .iter()
                        .map(|pid| {
                            format!(
                                "{} (first call {} ago)",
                                pid.pid_host,
                                crate::render::fmt_ns(Some(
                                    presentation.ended_ns.saturating_sub(pid.first_call_ns)
                                ))
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    if unbound.pids_dropped > 0 {
                        let _ = writeln!(
                            out,
                            "    host pids: {list} (+{} more; not running now or never scanned)",
                            unbound.pids_dropped
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "    host pids: {list} (not running now or never scanned)"
                        );
                    }
                    // Every collected executable with its pid,
                    // dev:ino, resolution source, and first-call
                    // time, oldest first.
                    let exes = pids
                        .iter()
                        .map(|pid| {
                            let name = match &pid.exe.path {
                                Some(path) => escape_controls(path).into_owned(),
                                None => unknown_exe_label(&pid.exe),
                            };
                            let device = p11scope_manifest::maps::Device::from_kdev(pid.exe.dev);
                            // Verbose lists every candidate: the shown
                            // path plus each other spelling that
                            // verified to the same pair.
                            let ambiguity = if pid.exe.identity_ambiguous() {
                                let shown = pid.exe.path.as_deref().unwrap_or_default();
                                let others: Vec<String> = pid
                                    .exe
                                    .identity_candidates
                                    .iter()
                                    .filter(|candidate| candidate.as_str() != shown)
                                    .map(|candidate| escape_controls(candidate).into_owned())
                                    .collect();
                                format!(
                                    "; ambiguous: same identity as {} other file{}: {}",
                                    others.len(),
                                    if others.len() == 1 { "" } else { "s" },
                                    others.join(", "),
                                )
                            } else {
                                String::new()
                            };
                            format!(
                                "{} host pid {} (first call {} ago; dev {}:{} ino {}; {}{})",
                                name,
                                pid.pid_host,
                                crate::render::fmt_ns(Some(
                                    presentation.ended_ns.saturating_sub(pid.first_call_ns)
                                )),
                                device.major,
                                device.minor,
                                pid.exe.ino,
                                exe_source_label(pid.exe.resolution),
                                ambiguity,
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    if unbound.pids_dropped > 0 {
                        let _ = writeln!(
                            out,
                            "    unidentified executables: {exes} (+{} more)",
                            unbound.pids_dropped
                        );
                    } else {
                        let _ = writeln!(out, "    unidentified executables: {exes}");
                    }
                }
            }
        }
        // A module with folded departed callers names the aggregate
        // in plain words: every folded edge and entry counts once.
        // Identities past the bound stay counted, never named; JSON
        // keeps the full record either way.
        if let Some(departed) = &module.departed_use {
            let mut tail = String::new();
            if departed.identities_dropped > 0 {
                tail.push_str(&format!(
                    " (+{} identities past the bound)",
                    departed.identities_dropped
                ));
            }
            if departed.folded_instances_dropped > 0 {
                tail.push_str(&format!(
                    " (+{} instances past the bound)",
                    departed.folded_instances_dropped
                ));
            }
            if departed.mechs_overflow > 0 {
                tail.push_str(&format!(
                    " (+{} mechanisms past the row bound)",
                    departed.mechs_overflow
                ));
            }
            let _ = writeln!(
                out,
                "  departed use: {} caller{} folded with {} entr{} ({} edge{}){tail}",
                departed.callers,
                if departed.callers == 1 { "" } else { "s" },
                departed.entries,
                if departed.entries == 1 { "y" } else { "ies" },
                departed.edges,
                if departed.edges == 1 { "" } else { "s" },
            );
        }
        // A module with observed `C_Initialize` evidence names its
        // init verdict on its own detail line. Quiet modules print
        // nothing here; JSON keeps the per-module record either way.
        if module.init.calls > 0 {
            let _ = writeln!(
                out,
                "  init: {} ({} call{})",
                module.init.detail,
                module.init.calls,
                if module.init.calls == 1 { "" } else { "s" }
            );
        }
    }
    for edge in &presentation.edges {
        // "Active now" keeps the historical observation-window meaning:
        // snapshots capture with (ended_ns, ended_ns - started_ns), so
        // recent-or-in-flight activity IS the historical active flag.
        // The dashboard's trailing window is a different view over the
        // same model, not a second computation.
        let active = matches!(
            edge.activity,
            Activity::RecentlyObserved | Activity::InFlight
        );
        let _ = writeln!(
            out,
            "edge {} -> {} mapping {} entries {} ({}{}) presence {} capture {} activity {} semantics {} coverage {}",
            edge.caller.label(),
            edge.module.label(),
            edge.mapping.label(),
            edge.entry_count,
            edge.entry_observation,
            if active { ", active" } else { "" },
            edge.presence.label(),
            edge.capture.label(),
            edge.activity.label(),
            snapshot_semantics_at(edge, presentation.ended_ns),
            escape_controls(&coverage_label_for_edge_at(edge, presentation.ended_ns)),
        );
        for child in presentation.semantic_children(edge.caller, edge.module) {
            let instance = child.instance;
            let child = child.semantic;
            let _ = writeln!(
                out,
                "  instance {} {} api_returns={}{} historical_only_returns={} semantics {} coverage lossy={} reasons=[{}]",
                child.instance.label(),
                instance.state.label(),
                child
                    .api_returns
                    .map_or_else(|| "unknown".into(), |n| n.to_string()),
                if child.saturated { " (saturated)" } else { "" },
                child.historical_only_returns,
                snapshot_semantics_view_at(&child.semantics, presentation.ended_ns),
                child.lossy,
                child.reasons.join(","),
            );
        }
    }
    // Folded noise families render as one named counted line per
    // subject with the summed repeats: a slow host files one ceiling
    // trip per pass per caller, and the operator needs the total, not
    // ninety lines. The shared fold lands each line where its first
    // row stood, so order is preserved; JSON keeps every record.
    // (Budget rows never fold.)
    let folded = fold_ceiling_for_text(&presentation.gaps);
    // Every row renders on its own line below; no size wording
    // remains to fold.
    for gap in &folded {
        // Subjects and reasons carry target-controlled strings (paths,
        // error text): escaped like every other snapshot field (DR-11).
        // Known machine subjects/reasons render in plain words with the
        // machine token beside them (JSON keeps the stored strings).
        let plain_subject = gap_plain_subject(&gap.subject, &gap.reason);
        let plain_reason = gap_plain_reason(&gap.subject, &gap.reason);
        let mut subject = escape_controls(plain_subject).into_owned();
        if plain_subject != gap.subject {
            subject = format!("{subject} ({})", escape_controls(&gap.subject));
        }
        let mut reason = escape_controls(plain_reason).into_owned();
        if plain_reason != gap.reason {
            reason = format!("{reason} ({})", escape_controls(&gap.reason));
        }
        // The re-arm gap merges every continuation into one row: show
        // its count in text, so a long run cannot hide hundreds of
        // interruptions behind one line. The retained-S1 claim gaps
        // merge per caller and cause, so their repeats stand for lost
        // calls; capture-wide void rows repeat for that many voids. (JSON
        // carries `repeats` for every row.)
        let merged_rearms =
            gap.subject == crate::inventory_semantics::RUNNING_REARM_SUBJECT && gap.repeats > 1;
        let merged_retained_s1 = gap.subject == JOINT_RETAINED_S1_SUBJECT
            && (gap.reason.strip_prefix("joint_void_").is_some()
                || gap.reason.strip_prefix("joint_unretained_").is_some()
                || gap.reason.strip_prefix("joint_unclaimable_").is_some())
            && gap.repeats > 1;
        // A folded noise row counts its whole family once, at its
        // first row; a lone folded row renders bare, like any other
        // single row. The shared fold above already summed each
        // family, so every row here renders exactly once.
        let folded_family = gap.budget.is_none() && gap.reason == SCAN_BUDGET_EXHAUSTED_REASON;
        let repeats = gap.repeats;
        let merged_folded = folded_family && repeats > 1;
        match gap.budget {
            Some(refusal) => {
                let _ = writeln!(
                    out,
                    "gap [{subject}] {reason} (budget {}: limit {}, requested {})",
                    refusal.resource, refusal.limit, refusal.requested,
                );
            }
            None if merged_rearms || merged_retained_s1 || merged_folded => {
                let _ = writeln!(out, "gap [{subject}] {reason} ({} times)", repeats);
            }
            None => {
                let _ = writeln!(out, "gap [{subject}] {reason}");
            }
        }
    }
    if presentation.gaps_suppressed > 0 {
        let _ = writeln!(out, "more gaps not shown: {}", presentation.gaps_suppressed);
    }
    // Typed non-loss rows: listed for the record, never counted in the
    // coverage line.
    for note in &presentation.notes {
        let _ = writeln!(
            out,
            "note [{}] {} (no data lost)",
            escape_controls(&note.subject),
            escape_controls(&note.reason),
        );
    }
    if presentation.notes_suppressed > 0 {
        let _ = writeln!(
            out,
            "more notes not shown: {}",
            presentation.notes_suppressed
        );
    }
    out
}

/// The operator's own exclusions, echoed at every verbosity: an
/// exclusion changes what the coverage above means, so it is never
/// silent — not even under `--quiet`.
fn render_excluded_lines(
    out: &mut String,
    excluded_modules: &[crate::render::ExcludedOut],
    unmatched_excludes: &[String],
    unmatched_forwarding: &[String],
    unmatched_modules: &[String],
) {
    use std::fmt::Write as _;
    if !excluded_modules.is_empty() {
        if excluded_modules.len() == 1 {
            let _ = writeln!(out, "Excluded by you (1 file):");
        } else {
            let _ = writeln!(out, "Excluded by you ({} files):", excluded_modules.len());
        }
        for excluded in excluded_modules {
            let processes = if excluded.processes == 1 {
                "1 process mapped it".to_string()
            } else {
                format!("{} processes mapped it", excluded.processes)
            };
            let _ = writeln!(
                out,
                "  {}: excluded by you (device {} inode {}, {processes}); calls into this file were not observed",
                escape_controls(&excluded.path),
                excluded.dev,
                excluded.ino,
            );
        }
    }
    if !unmatched_excludes.is_empty() {
        let _ = writeln!(
            out,
            "Unmatched exclusions ({}): {}",
            unmatched_excludes.len(),
            unmatched_excludes
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !unmatched_forwarding.is_empty() {
        let _ = writeln!(
            out,
            "Unmatched forwarding declarations ({}): {}",
            unmatched_forwarding.len(),
            unmatched_forwarding
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !unmatched_modules.is_empty() {
        let _ = writeln!(
            out,
            "Unmatched --module inputs ({}): {}",
            unmatched_modules.len(),
            unmatched_modules
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

#[cfg(test)]
#[path = "present_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "present_key_ops_tests.rs"]
mod inventory_present_key_ops_tests;

#[cfg(test)]
#[path = "present/reload_disclosure_privileged_tests.rs"]
mod reload_disclosure_privileged_tests;

#[path = "present/reload_disclosure.rs"]
pub(crate) mod reload_disclosure;
