//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/diff/input.rs

use super::*;

#[derive(Debug)]
pub(in crate::inventory_diff) struct LoadedSnapshot {
    pub snapshot: Snapshot,
    pub source: File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Snapshot {
    pub scope: String,
    pub clock: Clock,
    pub observation: Observation,
    pub budgets: Budgets,
    pub pid_namespace: Option<PidNamespace>,
    pub callers: Vec<Caller>,
    pub modules: Vec<Module>,
    pub edges: Vec<Edge>,
    pub gaps: Vec<Gap>,
    pub gaps_suppressed: u64,
    /// Dangling gap caller links dropped to null (a current-era gap
    /// naming a folded-away caller label): the loss is counted here,
    /// never silent. Pre-fold files and module links stay strict, so
    /// they never add to this count.
    pub gap_links_dropped: usize,
    pub limitations: Vec<String>,
    /// True when the file predates the departed-caller fold (v0.7.1 or
    /// older): exited callers are live rows here, folded aggregates in
    /// current files. Key presence, never content: a current file with
    /// nothing folded still carries the markers.
    pub pre_fold_input: bool,
}

/// Unknown enum labels remain available for diagnostics without becoming an
/// admission, coverage or activity assertion. Serialization preserves the label.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::inventory_diff) struct Label {
    pub raw: String,
    pub known: bool,
}
impl Serialize for Label {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Clock {
    pub basis: String,
    pub unit: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct PidNamespace {
    pub observer: Label,
    pub kernel_pids: Label,
    pub proc_pids: Label,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Observation {
    pub started_ns: u64,
    pub ended_ns: u64,
    pub passes: u64,
    pub usage_feed: bool,
    pub lane: Option<Label>,
    pub settlement: Option<Label>,
    pub retirement: Option<Label>,
    pub attach: Option<Attach>,
    pub lifecycle: Option<Lifecycle>,
    pub native_witnesses: Option<NativeWitnesses>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Attach {
    pub selection: Label,
    pub mechanism: Label,
    pub fallback: Option<String>,
    pub scope_filter: Option<Label>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Lifecycle {
    pub records: u64,
    pub ring_loss: u64,
    pub malformed: u64,
    pub failed_quanta: u64,
    pub recovery_rescans: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct NativeWitnesses {
    pub rows: u64,
    pub bound: u64,
    pub unbound: u64,
    pub pending: u64,
    pub integrity: u64,
    pub unbound_reasons: BTreeMap<String, u64>,
    pub placement: Placement,
    pub unbound_images: u64,
    pub unbound_images_saturated: bool,
    pub identity_unavailable: u64,
    pub identity_budget_exhausted: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Placement {
    pub edge: u64,
    pub module: u64,
    pub ambiguous: u64,
    pub unresolved: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Budget {
    pub limit: u64,
    pub occupied: u64,
    pub refused: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct InventoryEndpoints {
    pub limit: u64,
    pub occupied: u64,
    pub refused: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Counters {
    pub cap: u64,
    pub observed_edges: u64,
    pub saturated_edges: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct SemanticBudget {
    pub limit: u64,
    pub occupied: u64,
    pub status: Label,
    pub unknown_edges: u64,
    pub refused: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct RetainedHistory {
    pub limit: u64,
    pub retained: u64,
    pub suppressed: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Preadmission {
    pub limit: u64,
    pub occupied: u64,
    pub refused: u64,
    pub pruned: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Budgets {
    pub callers: Budget,
    pub modules: Budget,
    pub edges: Budget,
    pub endpoints: Budget,
    pub inventory_endpoints: Option<InventoryEndpoints>,
    pub inventory_attach_modules: Option<Budget>,
    pub counters: Counters,
    pub semantic_state: SemanticBudget,
    pub retained_history: RetainedHistory,
    pub native_preadmission: Option<Preadmission>,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(in crate::inventory_diff) struct Exe {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub path: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Image {
    pub authority: Label,
    pub task_cookie: Option<u64>,
    pub exec_id: Option<u64>,
    pub exe: Option<Exe>,
    pub exec_observed: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Caller {
    pub pid: u32,
    pub start_time: Option<u64>,
    pub start_time_unit: String,
    pub incarnation: u64,
    pub image: Image,
    pub lifecycle: Label,
    pub lifecycle_reason: Option<String>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub retired: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Admission {
    pub state: Label,
    pub class: Option<String>,
    pub endpoints: Option<u64>,
    pub reasons: Vec<String>,
    pub note: String,
    pub history: Option<Vec<AdmissionChange>>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct AdmissionChange {
    pub from: Label,
    pub to: Label,
    pub at_ns: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct UnboundUse {
    pub first_ns: u64,
    pub rows: u64,
    pub reasons: BTreeMap<String, u64>,
    pub entries: u64,
    pub images: u64,
    pub images_saturated: bool,
    pub pids: Vec<UnboundPid>,
    pub pids_dropped: u64,
    pub executables: Vec<UnboundExe>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct UnboundPid {
    pub pid_host: u32,
    pub first_call_ns: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct UnboundExe {
    pub exe: Option<String>,
    pub dev: u64,
    pub ino: u64,
    pub resolution: String,
    pub pid_host: u32,
    pub first_call_ns: u64,
    pub calls_at_least: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedEntries {
    pub count: u64,
    pub saturated: u64,
    pub in_flight: u64,
    pub logical: u64,
    pub forwarding: u64,
    pub observation: BTreeMap<String, u64>,
    pub counted: u64,
    pub witnessed: u64,
    pub watched_no_use: u64,
    pub lossy: u64,
    pub pid_exit: u64,
    pub unknown: BTreeMap<String, u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedMapping {
    pub mapped: u64,
    pub ended: u64,
    pub uncertain: u64,
    pub deep_scan: u64,
    pub maps_match: u64,
    pub interruptions: u64,
    pub reasons: BTreeMap<String, u64>,
    pub reasons_overflow: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedMech {
    pub mechanism: u64,
    pub name: Option<String>,
    pub operations: Vec<String>,
    pub calls: u64,
    pub errors: u64,
    pub functions: Vec<String>,
    pub returns: Vec<u64>,
    pub truncated: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedOperations {
    pub calls: u64,
    pub started: u64,
    pub completed: u64,
    pub cancelled: u64,
    pub failed: u64,
    pub unknown: u64,
    pub orphans: u64,
    pub dropped: u64,
    pub evidence: BTreeMap<String, u64>,
    pub settled_machines: u64,
    pub settled_pending: u64,
    pub settled_detached: u64,
    pub settled_open: u64,
    pub settled_active: Vec<DepartedSettled>,
    pub settled_active_overflow: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedSettled {
    pub category: String,
    pub state: String,
    pub count: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedInstances {
    pub folded: u64,
    pub observed: u64,
    pub uncertain: u64,
    pub retired: u64,
    pub settled_live: u64,
    pub reasons: BTreeMap<String, u64>,
    pub null_reasons: u64,
    pub api_returns: u64,
    pub api_returns_saturated_rows: u64,
    pub historical_only_returns: u64,
    pub lossy_rows: u64,
    pub loss_reasons: BTreeMap<String, u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedIdentity {
    pub caller: String,
    pub pid: u32,
    pub start_time: Option<u64>,
    pub incarnation: u64,
    pub exe_dev: Option<u64>,
    pub exe_ino: Option<u64>,
    pub exe_path: Option<String>,
    pub authority: String,
    pub lifecycle: String,
    pub lifecycle_reason: Option<String>,
    pub exec_observed: bool,
    pub metadata_status: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct DepartedUse {
    pub callers: u64,
    pub edges: u64,
    pub entries: DepartedEntries,
    pub mapping: DepartedMapping,
    pub semantic_labels: BTreeMap<String, u64>,
    pub mechanisms: Vec<DepartedMech>,
    pub mechs_overflow: u64,
    pub mechs_overflow_calls: u64,
    pub mechs_overflow_errors: u64,
    pub operations: Option<DepartedOperations>,
    pub instances: DepartedInstances,
    pub identities: Vec<DepartedIdentity>,
    pub identities_saturated: bool,
    pub identities_dropped: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Module {
    pub paths: Vec<String>,
    pub device_major: u32,
    pub device_minor: u32,
    pub inode: u64,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub identity_source: Option<String>,
    pub admission: Admission,
    pub lifecycle: Label,
    pub unloaded_observed: bool,
    pub unbound_use: Option<UnboundUse>,
    pub departed_use: Option<DepartedUse>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Mapping {
    pub state: Label,
    pub evidence: Option<Label>,
    pub reason: Option<String>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub interruptions: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Coverage {
    pub state: Label,
    pub since_ns: Option<u64>,
    pub until_ns: Option<u64>,
    pub first_ns: Option<u64>,
    pub lossy: Option<bool>,
    pub reason: Option<Label>,
    pub detail: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Entries {
    pub count: u64,
    pub saturated: bool,
    pub cap: u64,
    pub first_seen_ns: Option<u64>,
    pub last_seen_ns: Option<u64>,
    pub in_flight: bool,
    pub observation: Label,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Edge {
    pub caller: usize,
    pub module: usize,
    pub mapping: Mapping,
    pub entries: Entries,
    pub coverage: Option<Coverage>,
    pub semantics: Label,
    pub mechanisms: Option<Vec<Mechanism>>,
    pub operations: Option<Operations>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Mechanism {
    pub mechanism: u64,
    pub mechanism_hex: String,
    pub name: Option<String>,
    pub operations: Vec<String>,
    pub calls: u64,
    pub errors: u64,
    pub last_seen_ns: u64,
    pub evidence: MechanismEvidence,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct MechanismEvidence {
    pub functions: Vec<String>,
    pub returns: Vec<Return>,
    pub truncated: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Return {
    pub rv: u64,
    pub rv_hex: String,
    pub name: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Operations {
    pub calls: u64,
    pub started: u64,
    pub completed: u64,
    pub cancelled: u64,
    pub failed: u64,
    pub unknown: u64,
    pub orphans: u64,
    pub dropped: u64,
    pub last_seen_ns: u64,
    pub active: Vec<ActiveOperation>,
    pub evidence: OperationEvidence,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct ActiveOperation {
    pub category: String,
    pub state: Label,
    pub count: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct OperationEvidence {
    pub state_reconciliations: u64,
    pub session_cancel_ambiguities: u64,
    pub session_cancel_unknown_flags: u64,
    pub operation_state_imports: u64,
    pub auth_state_ambiguities: u64,
    pub semantic_capture_failures: u64,
    pub async_duplicates: u64,
    pub async_evictions: u64,
    pub unmatched_closes: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Refusal {
    pub resource: String,
    pub limit: u64,
    pub requested: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory_diff) struct Gap {
    pub caller: Option<usize>,
    pub module: Option<usize>,
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    pub budget: Option<Refusal>,
    pub repeats: u64,
}
