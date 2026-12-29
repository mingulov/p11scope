//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The typed rows of a saved inventory. The diff report serializes several
//! of them, so their field names and order are part of its output.

use serde::{Serialize, Serializer};
use std::{collections::BTreeMap, fs::File};

#[derive(Debug)]
pub(in crate::inventory) struct LoadedSnapshot {
    pub snapshot: Snapshot,
    pub source: File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Snapshot {
    pub scope: String,
    pub clock: Clock,
    pub observation: Observation,
    pub budgets: Budgets,
    pub pid_namespace: PidNamespace,
    pub callers: Vec<Caller>,
    pub modules: Vec<Module>,
    pub edges: Vec<Edge>,
    pub gaps: Vec<Gap>,
    pub gaps_suppressed: u64,
    pub limitations: Vec<String>,
}

/// Unknown enum labels remain available for diagnostics without becoming an
/// admission, coverage or activity assertion. Serialization preserves the label.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::inventory) struct Label {
    pub raw: String,
    pub known: bool,
}
impl Serialize for Label {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Clock {
    pub basis: String,
    pub unit: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct PidNamespace {
    pub observer: Label,
    pub kernel_pids: Label,
    pub proc_pids: Label,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Observation {
    pub started_ns: u64,
    pub ended_ns: u64,
    pub passes: u64,
    pub usage_feed: bool,
    pub lane: Option<Label>,
    pub settlement: Option<Label>,
    pub retirement: Option<Label>,
    pub attach: Option<Attach>,
    pub lifecycle: Option<Lifecycle>,
    pub native_witnesses: NativeWitnesses,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Attach {
    pub selection: Label,
    pub mechanism: Label,
    pub fallback: Option<String>,
    pub scope_filter: Option<Label>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Lifecycle {
    pub records: u64,
    pub ring_loss: u64,
    pub malformed: u64,
    pub failed_quanta: u64,
    pub recovery_rescans: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct NativeWitnesses {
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
pub(in crate::inventory) struct Placement {
    pub edge: u64,
    pub module: u64,
    pub ambiguous: u64,
    pub unresolved: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Budget {
    pub limit: u64,
    pub occupied: u64,
    pub refused: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Counters {
    pub cap: u64,
    pub observed_edges: u64,
    pub saturated_edges: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct SemanticBudget {
    pub limit: u64,
    pub occupied: u64,
    pub status: Label,
    pub unknown_edges: u64,
    pub refused: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct RetainedHistory {
    pub limit: u64,
    pub retained: u64,
    pub suppressed: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Preadmission {
    pub limit: u64,
    pub occupied: u64,
    pub refused: u64,
    pub pruned: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Budgets {
    pub callers: Budget,
    pub modules: Budget,
    pub edges: Budget,
    pub endpoints: Budget,
    pub inventory_endpoints: Budget,
    pub inventory_attach_modules: Budget,
    pub counters: Counters,
    pub semantic_state: SemanticBudget,
    pub retained_history: RetainedHistory,
    pub native_preadmission: Option<Preadmission>,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(in crate::inventory) struct Exe {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub path: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Image {
    pub authority: Label,
    pub task_cookie: Option<u64>,
    pub exec_id: Option<u64>,
    pub exe: Option<Exe>,
    pub exec_observed: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Caller {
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
pub(in crate::inventory) struct Admission {
    pub state: Label,
    pub class: Option<String>,
    pub endpoints: Option<u64>,
    pub reasons: Vec<String>,
    pub note: String,
    pub history: Vec<AdmissionChange>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct AdmissionChange {
    pub from: Label,
    pub to: Label,
    pub at_ns: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct UnboundUse {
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
pub(in crate::inventory) struct UnboundPid {
    pub pid_host: u32,
    pub first_call_ns: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct UnboundExe {
    pub exe: Option<String>,
    pub dev: u64,
    pub ino: u64,
    pub resolution: String,
    pub pid_host: u32,
    pub first_call_ns: u64,
    pub calls_at_least: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct DepartedEntries {
    pub count: u64,
    pub saturated: u64,
    pub logical: u64,
    pub observation: BTreeMap<String, u64>,
    pub counted: u64,
    pub witnessed: u64,
    pub watched_no_use: u64,
    pub lossy: u64,
    pub pid_exit: u64,
    pub unknown: BTreeMap<String, u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct DepartedMapping {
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
pub(in crate::inventory) struct DepartedMech {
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
pub(in crate::inventory) struct DepartedOperations {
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
pub(in crate::inventory) struct DepartedSettled {
    pub category: String,
    pub state: String,
    pub count: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct DepartedInstances {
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
pub(in crate::inventory) struct DepartedIdentity {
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
pub(in crate::inventory) struct DepartedUse {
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
pub(in crate::inventory) struct Module {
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
pub(in crate::inventory) struct Mapping {
    pub state: Label,
    pub evidence: Label,
    pub reason: Option<String>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub interruptions: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Coverage {
    pub state: Label,
    pub since_ns: Option<u64>,
    pub until_ns: Option<u64>,
    pub first_ns: Option<u64>,
    pub lossy: Option<bool>,
    pub reason: Option<Label>,
    pub detail: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Entries {
    pub count: u64,
    pub saturated: bool,
    pub cap: u64,
    pub first_seen_ns: Option<u64>,
    pub last_seen_ns: Option<u64>,
    pub observation: Label,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Edge {
    pub caller: usize,
    pub module: usize,
    pub mapping: Mapping,
    pub entries: Entries,
    pub coverage: Coverage,
    pub semantics: Label,
    pub mechanisms: Option<Vec<Mechanism>>,
    pub operations: Option<Operations>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Mechanism {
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
pub(in crate::inventory) struct MechanismEvidence {
    pub functions: Vec<String>,
    pub returns: Vec<Return>,
    pub truncated: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Return {
    pub rv: u64,
    pub rv_hex: String,
    pub name: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Operations {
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
pub(in crate::inventory) struct ActiveOperation {
    pub category: String,
    pub state: Label,
    pub count: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct OperationEvidence {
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
pub(in crate::inventory) struct Refusal {
    pub resource: String,
    pub limit: u64,
    pub requested: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(in crate::inventory) struct Gap {
    pub caller: Option<usize>,
    pub module: Option<usize>,
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    pub budget: Option<Refusal>,
    pub repeats: u64,
}

/// A saved inventory: the rows two inventories are compared by, and beside
/// them what only the CBOM needs.
#[derive(Debug)]
pub(in crate::inventory) struct SavedInventory {
    pub snapshot: Snapshot,
    pub crypto: CryptoFacts,
}
#[derive(Debug)]
pub(in crate::inventory) struct CryptoFacts {
    /// The ids of the file, in the order of `Snapshot::callers`.
    pub caller_ids: Vec<String>,
    /// In the order of `Snapshot::modules`, like the two lists below.
    pub module_ids: Vec<String>,
    pub provider_info: Vec<Option<ProviderInfo>>,
    pub departed: Vec<Option<DepartedSources>>,
    pub semantic_edges: Vec<SemanticEdge>,
    pub instances: Vec<Instance>,
    /// `None` when the file has no `object_observations`.
    pub objects: Option<ObjectSection>,
    pub provider_rows: Option<ProviderRows>,
}
#[derive(Debug)]
pub(in crate::inventory) struct ProviderInfo {
    pub manufacturer: Option<String>,
    pub library_major: u64,
    pub library_minor: u64,
}
/// What a module's departed aggregate holds beyond what `diff` compares.
#[derive(Debug)]
pub(in crate::inventory) struct DepartedSources {
    /// The folded mechanism rows, whole.
    pub mechanisms: Vec<Mechanism>,
    /// (instance, caller) labels of callers that are no rows any more.
    pub folded_instances: Vec<(String, String)>,
    pub folded_saturated: bool,
    pub folded_dropped: u64,
}
#[derive(Debug)]
pub(in crate::inventory) struct SemanticEdge {
    pub caller: usize,
    pub module: usize,
    pub mechanisms: Option<Vec<Mechanism>>,
}
#[derive(Debug)]
pub(in crate::inventory) struct Instance {
    pub id: String,
    pub caller: usize,
    pub module: usize,
}
#[derive(Debug)]
pub(in crate::inventory) struct ObjectSection {
    pub status: String,
    pub reason: Option<String>,
    /// (object, instance) of every proved key use.
    pub key_operations: Vec<(u64, String)>,
    pub objects: Vec<KeyObjectRow>,
}
/// The recorded source of one established value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::inventory) enum EstablishedSource {
    Query,
    CreationSuccess,
}
/// One established slot that has a value; other statuses read as no value.
#[derive(Debug, Clone)]
pub(in crate::inventory) struct Established<T> {
    pub value: T,
    pub source: EstablishedSource,
}
#[derive(Debug)]
pub(in crate::inventory) struct KeyObjectRow {
    pub object: u64,
    pub label: Option<String>,
    pub creation: Option<String>,
    pub successful_key_references: u64,
    pub class: Option<Established<u64>>,
    pub key_type: Option<Established<u64>>,
    pub modulus_bits: Option<Established<u64>>,
    pub value_len: Option<Established<u64>>,
    pub ec_params: Option<Established<String>>,
    pub token: Option<Established<u64>>,
}
#[derive(Debug)]
pub(in crate::inventory) struct ProviderRows {
    pub tokens: Vec<TokenRow>,
    pub mechanisms: Vec<MechanismLimitRow>,
}
#[derive(Debug)]
pub(in crate::inventory) struct TokenRow {
    pub module: usize,
    pub slot: u64,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub hardware: (u64, u64),
    pub firmware: (u64, u64),
    pub flags: u64,
    pub pin_min_len: u64,
    pub pin_max_len: u64,
}
#[derive(Debug)]
pub(in crate::inventory) struct MechanismLimitRow {
    pub module: usize,
    pub caller: usize,
    pub slot: u64,
    pub mechanism: u64,
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
}

/// A saved profile (`observed-profile/v3`): what the CBOM takes from it.
#[derive(Debug)]
pub(in crate::inventory) struct SavedProfile {
    /// `capture.scope`, only when it is one of the three values p11scope
    /// writes.
    pub scope: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub modules: Vec<ProfileModule>,
    pub completeness: Option<String>,
    pub mechanisms: Vec<ProfileMechanism>,
}
#[derive(Debug)]
pub(in crate::inventory) struct ProfileModule {
    pub path: Option<String>,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub dev: Option<(u64, u64)>,
    pub ino: Option<u64>,
}
#[derive(Debug)]
pub(in crate::inventory) struct ProfileMechanism {
    pub mechanism: u64,
    pub name: Option<String>,
    pub calls: u64,
    pub errors: u64,
    pub ops: Vec<String>,
    /// (provider, calls) rows of `by_module`; the provider is its JSON text.
    pub by_module: Vec<(Option<String>, u64)>,
}

/// Either kind of report the CBOM export takes.
#[derive(Debug)]
pub(in crate::inventory) enum SavedReport {
    Inventory(Box<SavedInventory>),
    Profile(SavedProfile),
}
