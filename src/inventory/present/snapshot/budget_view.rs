//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/snapshot.rs

use super::*;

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
    /// When the counting ended: before the probes were all removed.
    pub counting_ended_ns: Option<u64>,
    /// Up to when the capture counted, known once the counting ended.
    pub counted_until_ns: Option<u64>,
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
    /// Hooks that were set.
    pub hooks_set: usize,
    /// Hooks that waited when the capture ended and belong to no library.
    pub unclaimed_hooks_waiting: usize,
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
    /// `--module` inputs that matched no mapped file: a narrowing input
    /// that matched nothing
    /// must never print as a silent empty capture.
    pub unmatched_modules: Vec<String>,
    /// Children of the `--pid` process, which the scope leaves out.
    pub child_programs_not_included: Option<Option<u64>>,
    /// `(input, line)` for the inputs no process was seen to use: the text
    /// summary begins with the lines.
    pub unused_module_notes: Vec<(String, String)>,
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
