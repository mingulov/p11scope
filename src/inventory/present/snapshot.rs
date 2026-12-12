//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present.rs

use super::*;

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
    pub(super) fn capture(registry: &CallerRegistry, module: ModuleId) -> Self {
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
pub(super) fn fold_ceiling_for_text(gaps: &[GapView]) -> Vec<GapView> {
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
pub(super) enum ActivityBasis {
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

    pub(super) fn capture_inner<Source: ProcessSource>(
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
                    ActivityBasis::PerPass => registry.entry_rose_this_pass(edge),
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
pub(super) const SEMANTIC_WITHHELD_WITH_CLAIMED_CHILDREN: &str =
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
pub(super) fn semantics_view(
    state: Option<&EdgeSemantics>,
    claimed_children: bool,
) -> EdgeSemanticsView {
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
pub(super) fn snapshot_semantics_at(edge: &EdgeView, now_ns: u64) -> String {
    snapshot_semantics_view_at(&edge.semantics, now_ns)
}

pub(super) fn snapshot_semantics_view_at(semantics: &EdgeSemanticsView, now_ns: u64) -> String {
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

/// The subject one Joint taint-quarantine expiry discloses under:
/// the taint lifted after its bounded pass quarantine, its tainted
/// era's unconsumed claims pruned (named count), and fresh proof
/// binds again (resume).
pub(crate) const JOINT_TAINT_EXPIRED_SUBJECT: &str = "Joint taint quarantine expired; retained S1";

/// The reason prefix one Joint taint-quarantine expiry discloses
/// (the full reason appends `cause={label} pruned={n} pass={p}`;
/// the pass keeps every expiry a fresh row, never coalesced).
/// Contains `Tainted` so the loss vocabulary recognizes it.
pub(crate) const JOINT_TAINT_EXPIRED_REASON: &str = "joint_taint_expired_Tainted";

/// The subject one Joint uses-quorum mint discloses under: a
/// successorless uses-only binding minted a fresh live incarnation
/// after repeated futile re-offers, so attribution resumes.
pub(crate) const JOINT_USES_QUORUM_SUBJECT: &str = "Joint key operations recovered on uses quorum";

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

/// The reason the Births tail's unarmed-retry disclosure carries
/// under [`JOINT_BIRTH_DEFERRED_SUBJECT`]: a sighted key's birth
/// retry stayed unarmed because the router's retry table was full
/// of live retries (the key offers its birth after a later arm).
/// One caller-less row; its repeats count every unarmed arm.
pub(crate) const JOINT_BIRTH_RETRY_FULL_REASON: &str = "joint_birth_deferred_retry_table_full";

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
pub(super) static SNAPSHOT_SUMMARY_ONLY: std::sync::atomic::AtomicBool =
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
pub(super) fn render_limits_line(out: &mut String, budgets: &BudgetView, edges: &[EdgeView]) {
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

/// The operator's own exclusions, echoed at every verbosity: an
/// exclusion changes what the coverage above means, so it is never
/// silent — not even under `--quiet`.
pub(super) fn render_excluded_lines(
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
