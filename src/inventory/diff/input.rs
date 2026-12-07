//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, exact-v1 input. Local references are resolved inside each snapshot.

use anyhow::{Context, Result, ensure};
use serde::{
    Serialize, Serializer,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[derive(Debug)]
pub(super) struct LoadedSnapshot {
    pub snapshot: Snapshot,
    pub source: File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Snapshot {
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
pub(super) struct Label {
    pub raw: String,
    pub known: bool,
}
impl Serialize for Label {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Clock {
    pub basis: String,
    pub unit: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct PidNamespace {
    pub observer: Label,
    pub kernel_pids: Label,
    pub proc_pids: Label,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Observation {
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
pub(super) struct Attach {
    pub selection: Label,
    pub mechanism: Label,
    pub fallback: Option<String>,
    pub scope_filter: Option<Label>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Lifecycle {
    pub records: u64,
    pub ring_loss: u64,
    pub malformed: u64,
    pub failed_quanta: u64,
    pub recovery_rescans: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct NativeWitnesses {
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
pub(super) struct Placement {
    pub edge: u64,
    pub module: u64,
    pub ambiguous: u64,
    pub unresolved: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Budget {
    pub limit: u64,
    pub occupied: u64,
    pub refused: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct InventoryEndpoints {
    pub limit: u64,
    pub occupied: u64,
    pub refused: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Counters {
    pub cap: u64,
    pub observed_edges: u64,
    pub saturated_edges: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct SemanticBudget {
    pub limit: u64,
    pub occupied: u64,
    pub status: Label,
    pub unknown_edges: u64,
    pub refused: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct RetainedHistory {
    pub limit: u64,
    pub retained: u64,
    pub suppressed: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Preadmission {
    pub limit: u64,
    pub occupied: u64,
    pub refused: u64,
    pub pruned: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Budgets {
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
pub(super) struct Exe {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub path: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Image {
    pub authority: Label,
    pub task_cookie: Option<u64>,
    pub exec_id: Option<u64>,
    pub exe: Option<Exe>,
    pub exec_observed: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Caller {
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
pub(super) struct Admission {
    pub state: Label,
    pub class: Option<String>,
    pub endpoints: Option<u64>,
    pub reasons: Vec<String>,
    pub note: String,
    pub history: Option<Vec<AdmissionChange>>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct AdmissionChange {
    pub from: Label,
    pub to: Label,
    pub at_ns: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct UnboundUse {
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
pub(super) struct UnboundPid {
    pub pid_host: u32,
    pub first_call_ns: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct UnboundExe {
    pub exe: Option<String>,
    pub dev: u64,
    pub ino: u64,
    pub resolution: String,
    pub pid_host: u32,
    pub first_call_ns: u64,
    pub calls_at_least: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct DepartedEntries {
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
pub(super) struct DepartedMapping {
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
pub(super) struct DepartedMech {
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
pub(super) struct DepartedOperations {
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
pub(super) struct DepartedSettled {
    pub category: String,
    pub state: String,
    pub count: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct DepartedInstances {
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
pub(super) struct DepartedIdentity {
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
pub(super) struct DepartedUse {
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
pub(super) struct Module {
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
pub(super) struct Mapping {
    pub state: Label,
    pub evidence: Option<Label>,
    pub reason: Option<String>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub interruptions: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Coverage {
    pub state: Label,
    pub since_ns: Option<u64>,
    pub until_ns: Option<u64>,
    pub first_ns: Option<u64>,
    pub lossy: Option<bool>,
    pub reason: Option<Label>,
    pub detail: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Entries {
    pub count: u64,
    pub saturated: bool,
    pub cap: u64,
    pub first_seen_ns: Option<u64>,
    pub last_seen_ns: Option<u64>,
    pub in_flight: bool,
    pub observation: Label,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Edge {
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
pub(super) struct Mechanism {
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
pub(super) struct MechanismEvidence {
    pub functions: Vec<String>,
    pub returns: Vec<Return>,
    pub truncated: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Return {
    pub rv: u64,
    pub rv_hex: String,
    pub name: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Operations {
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
pub(super) struct ActiveOperation {
    pub category: String,
    pub state: Label,
    pub count: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct OperationEvidence {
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
pub(super) struct Refusal {
    pub resource: String,
    pub limit: u64,
    pub requested: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Gap {
    pub caller: Option<usize>,
    pub module: Option<usize>,
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    pub budget: Option<Refusal>,
    pub repeats: u64,
}

/// Default per-input bounds, also published in the diff help text: the
/// help line is built from these constants, never a hard-coded copy.
pub(crate) const DEFAULT_INPUT_BYTES: usize = 67_108_864;
pub(crate) const DEFAULT_INPUT_ROWS: usize = 250_000;
pub(crate) const DEFAULT_INPUT_STRING_BYTES: usize = 16_384;
pub(crate) const DEFAULT_INPUT_DEPTH: usize = 64;
pub(crate) const DEFAULT_INPUT_NODES: usize = 2_000_000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct InputLimits {
    pub bytes: usize,
    pub rows: usize,
    pub string_bytes: usize,
    pub depth: usize,
    pub nodes: usize,
}
impl Default for InputLimits {
    fn default() -> Self {
        Self {
            bytes: DEFAULT_INPUT_BYTES,
            rows: DEFAULT_INPUT_ROWS,
            string_bytes: DEFAULT_INPUT_STRING_BYTES,
            depth: DEFAULT_INPUT_DEPTH,
            nodes: DEFAULT_INPUT_NODES,
        }
    }
}

pub(super) fn read_snapshot(path: &Path) -> Result<LoadedSnapshot> {
    read_with_limits(path, InputLimits::default())
}
pub(super) fn read_with_limits(path: &Path, limits: InputLimits) -> Result<LoadedSnapshot> {
    let (value, source) = read_bounded_value(path, limits)?;
    let context = || {
        format!(
            "inventory input {}",
            crate::render::escape_controls(&path.to_string_lossy())
        )
    };
    let snapshot =
        convert_snapshot(&value, limits).map_err(|e| anyhow::anyhow!("{}: {e:#}", context()))?;
    Ok(LoadedSnapshot { snapshot, source })
}
/// Bounded read shared by the offline readers: a regular file only,
/// opened nonblocking before a FIFO could hang, parsed under `limits`.
/// The caller converts the returned temporary JSON tree and releases it.
pub(crate) fn read_bounded_value(path: &Path, limits: InputLimits) -> Result<(Value, File)> {
    let context = || {
        format!(
            "inventory input {}",
            crate::render::escape_controls(&path.to_string_lossy())
        )
    };
    // O_NONBLOCK is set before opening, not after a FIFO could already hang.
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(context)?;
    ensure!(
        source
            .metadata()
            .with_context(context)?
            .file_type()
            .is_file(),
        "{}: expected regular file",
        context()
    );
    let bytes = read_bounded(&mut source, limits.bytes)
        .map_err(|e| anyhow::anyhow!("{}: {e:#}", context()))?;
    let value =
        parse_bounded_value(&bytes, limits).map_err(|e| anyhow::anyhow!("{}: {e:#}", context()))?;
    Ok((value, source))
}
pub(super) fn read_bounded(source: impl Read, limit: usize) -> Result<Vec<u8>> {
    let maximum = u64::try_from(limit)?
        .checked_add(1)
        .context("byte limit overflow")?;
    let mut bytes = Vec::new();
    source
        .take(maximum)
        .read_to_end(&mut bytes)
        .context("reading inventory bytes")?;
    ensure!(
        bytes.len() <= limit,
        "inventory byte limit exceeded ({limit})"
    );
    Ok(bytes)
}
pub(super) fn parse_snapshot(bytes: &[u8]) -> Result<Snapshot> {
    parse_with_limits(bytes, InputLimits::default())
}
pub(super) fn parse_with_limits(bytes: &[u8], limits: InputLimits) -> Result<Snapshot> {
    let value = parse_bounded_value(bytes, limits)?;
    // The bounded temporary JSON tree is released once conversion returns.
    convert_snapshot(&value, limits)
}
/// Bounded JSON parse shared by the offline readers: byte, depth,
/// string and node limits apply together, with no trailing input.
pub(crate) fn parse_bounded_value(bytes: &[u8], limits: InputLimits) -> Result<Value> {
    ensure!(
        bytes.len() <= limits.bytes,
        "inventory byte limit exceeded ({})",
        limits.bytes
    );
    let mut budget = ParseBudget { limits, nodes: 0 };
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = JsonSeed {
        budget: &mut budget,
        depth: 1,
    }
    .deserialize(&mut deserializer)
    .map_err(|e| anyhow::anyhow!("inventory JSON: {e}"))?;
    deserializer
        .end()
        .map_err(|e| anyhow::anyhow!("inventory JSON trailing input: {e}"))?;
    Ok(value)
}

/// RUSTSEC-2026-0650 probe: nested `$serde_json::private::RawValue`
/// wrappers shaped like the advisory's proof of concept (about
/// 1.7 MiB at 400 layers). The advisory's stack overflow needs
/// serde_json's `raw_value` feature — the marker arm re-parses the
/// string content with a fresh depth budget — and this workspace
/// does not enable it, so here the marker is an inert object key
/// and the payload parses as an ordinary object on the raw-`Value`
/// readers. Every offline reader must still refuse it with a typed
/// error instead of crashing: the bounded readers via their own
/// limits, the manifest readers via the schema gate.
#[cfg(test)]
pub(crate) fn rustsec_2026_0650_probe(layers: usize) -> String {
    let mut nested = String::from("1");
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

struct ParseBudget {
    limits: InputLimits,
    nodes: usize,
}
impl ParseBudget {
    fn node<E: de::Error>(&mut self) -> std::result::Result<(), E> {
        if self.nodes >= self.limits.nodes {
            return Err(E::custom("inventory node limit exceeded"));
        }
        self.nodes += 1;
        Ok(())
    }
    fn string<E: de::Error>(&self, value: &str) -> std::result::Result<(), E> {
        if value.len() > self.limits.string_bytes {
            return Err(E::custom("inventory string limit exceeded"));
        }
        Ok(())
    }
}
struct JsonSeed<'a> {
    budget: &'a mut ParseBudget,
    depth: usize,
}
impl<'de> DeserializeSeed<'de> for JsonSeed<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.depth > self.budget.limits.depth {
            return Err(de::Error::custom("inventory depth limit exceeded"));
        }
        self.budget.node()?;
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for JsonSeed<'_> {
    type Value = Value;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded JSON value")
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid JSON number"))
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        self.budget.string(value)?;
        Ok(Value::String(value.to_owned()))
    }
    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<Value, E> {
        self.budget.string(&value)?;
        Ok(Value::String(value))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(JsonSeed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> std::result::Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = object.next_key_seed(KeySeed {
            budget: self.budget,
        })? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("inventory duplicate key"));
            }
            let value = object.next_value_seed(JsonSeed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}
struct KeySeed<'a> {
    budget: &'a mut ParseBudget,
}
impl<'de> DeserializeSeed<'de> for KeySeed<'_> {
    type Value = String;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<String, D::Error> {
        self.budget.node()?;
        deserializer.deserialize_str(self)
    }
}
impl<'de> Visitor<'de> for KeySeed<'_> {
    type Value = String;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded JSON key")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<String, E> {
        self.budget.string(value)?;
        Ok(value.to_owned())
    }
    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<String, E> {
        self.budget.string(&value)?;
        Ok(value)
    }
}

/// Typed conversion deliberately names fields in errors and never includes
/// untrusted field contents. Unknown bounded fields are discarded here.
struct Object<'a> {
    fields: &'a Map<String, Value>,
    path: String,
}
impl<'a> Object<'a> {
    fn new(value: &'a Value, path: impl Into<String>) -> Result<Self> {
        let path = path.into();
        let fields = value
            .as_object()
            .with_context(|| format!("{path}: expected object"))?;
        Ok(Self { fields, path })
    }
    fn field(&self, key: &str) -> String {
        format!("{}.{key}", self.path)
    }
    fn value(&self, key: &str) -> Result<&'a Value> {
        self.fields
            .get(key)
            .with_context(|| format!("{}: missing required field", self.field(key)))
    }
    fn object(&self, key: &str) -> Result<Object<'a>> {
        Object::new(self.value(key)?, self.field(key))
    }
    fn optional_object(&self, key: &str, nullable: bool) -> Result<Option<Object<'a>>> {
        match self.fields.get(key) {
            None => Ok(None),
            Some(Value::Null) if nullable => Ok(None),
            Some(v) => Object::new(v, self.field(key)).map(Some),
        }
    }
    fn text(&self, key: &str) -> Result<String> {
        self.value(key)?
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("{}: expected string", self.field(key)))
    }
    fn text_null(&self, key: &str) -> Result<Option<String>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.text(key).map(Some)
        }
    }
    fn uint(&self, key: &str) -> Result<u64> {
        self.value(key)?
            .as_u64()
            .with_context(|| format!("{}: expected u64", self.field(key)))
    }
    fn uint32(&self, key: &str) -> Result<u32> {
        u32::try_from(self.uint(key)?).with_context(|| format!("{}: u32 overflow", self.field(key)))
    }
    fn int(&self, key: &str) -> Result<i64> {
        self.value(key)?
            .as_i64()
            .with_context(|| format!("{}: expected i64", self.field(key)))
    }
    fn uint_null(&self, key: &str) -> Result<Option<u64>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.uint(key).map(Some)
        }
    }
    fn boolean(&self, key: &str) -> Result<bool> {
        self.value(key)?
            .as_bool()
            .with_context(|| format!("{}: expected boolean", self.field(key)))
    }
    fn bool_null(&self, key: &str) -> Result<Option<bool>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.boolean(key).map(Some)
        }
    }
    fn array(&self, key: &str) -> Result<&'a Vec<Value>> {
        self.value(key)?
            .as_array()
            .with_context(|| format!("{}: expected array", self.field(key)))
    }
    fn strings(&self, key: &str) -> Result<Vec<String>> {
        self.array(key)?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str()
                    .map(str::to_owned)
                    .with_context(|| format!("{}[{i}]: expected string", self.field(key)))
            })
            .collect()
    }
    fn label(&self, key: &str, known: &[&str]) -> Result<Label> {
        let raw = self.text(key)?;
        Ok(Label {
            known: known.contains(&raw.as_str()),
            raw,
        })
    }
    fn label_null(&self, key: &str, known: &[&str]) -> Result<Option<Label>> {
        if self.value(key)?.is_null() {
            Ok(None)
        } else {
            self.label(key, known).map(Some)
        }
    }
    fn optional_label(&self, key: &str, known: &[&str]) -> Result<Option<Label>> {
        if self.fields.contains_key(key) {
            self.label(key, known).map(Some)
        } else {
            Ok(None)
        }
    }
    fn u64_map(&self, key: &str) -> Result<BTreeMap<String, u64>> {
        let o = self.object(key)?;
        o.u64_map_fields()
    }
    fn u64_map_fields(&self) -> Result<BTreeMap<String, u64>> {
        self.fields
            .iter()
            .map(|(k, v)| {
                v.as_u64()
                    .map(|n| (k.clone(), n))
                    .with_context(|| format!("{}: expected u64 values", self.path))
            })
            .collect()
    }
}

const ADMISSION: &[&str] = &["admitted", "refused", "unresolved"];
const UNKNOWN_REASONS: &[&str] = &[
    "scan_only",
    "not_admitted",
    "not_attached",
    "attach_failed",
    "identity_unavailable",
    "capacity_limited",
    "loss",
    "retired_before_coverage",
    "use_before_admission",
    "caller_exited_before_match",
    "pending_first_use",
    "uncounted",
    "scope_membership_unproven",
];
const SEMANTICS: &[&str] = &[
    "observed",
    "unknown (semantic capture withheld)",
    "unknown (unauthoritative module)",
    "unknown (ambiguous descriptor)",
    "unknown (count-only slot)",
    "unknown (no operation evidence)",
    "unknown (same-file double-load)",
];

fn convert_snapshot(value: &Value, limits: InputLimits) -> Result<Snapshot> {
    let root = Object::new(value, "root")?;
    let schema = root.text("schema")?;
    ensure!(
        schema == "p11scope/inventory/v1",
        "root.schema: unsupported schema {}; {}",
        crate::render::render_found_schema(&schema),
        diff_schema_remedy(&schema),
    );
    let mut rows = 0usize;
    for key in ["callers", "modules", "edges", "gaps"] {
        rows = rows
            .checked_add(root.array(key)?.len())
            .context("inventory row limit overflow")?;
    }
    ensure!(
        rows <= limits.rows,
        "inventory row limit exceeded ({})",
        limits.rows
    );
    let mut caller_ids = BTreeMap::new();
    let mut callers = Vec::new();
    for (i, v) in root.array("callers")?.iter().enumerate() {
        let o = Object::new(v, format!("callers[{i}]"))?;
        ensure!(
            caller_ids.insert(o.text("id")?, i).is_none(),
            "callers[{i}]: duplicate caller id"
        );
        callers.push(parse_caller(&o)?);
    }
    let mut module_ids = BTreeMap::new();
    let mut modules = Vec::new();
    for (i, v) in root.array("modules")?.iter().enumerate() {
        let o = Object::new(v, format!("modules[{i}]"))?;
        ensure!(
            module_ids.insert(o.text("id")?, i).is_none(),
            "modules[{i}]: duplicate module id"
        );
        modules.push(parse_module(&o)?);
    }
    let mut pairs = BTreeSet::new();
    let mut edges = Vec::new();
    for (i, v) in root.array("edges")?.iter().enumerate() {
        let o = Object::new(v, format!("edges[{i}]"))?;
        let caller = resolve(&o, "caller", &caller_ids)?;
        let module = resolve(&o, "module", &module_ids)?;
        ensure!(
            pairs.insert((caller, module)),
            "edges[{i}]: duplicate edge pair"
        );
        edges.push(parse_edge(&o, caller, module)?);
    }
    let budgets_object = root.object("budgets")?;
    // Era before links: a pre-fold file never folded, so a dangling
    // label-shaped link there is corruption and stays strict below.
    // Both markers live outside the gaps array, so this needs no gap
    // state.
    let pre_fold = is_pre_fold_input(&root, &budgets_object)?;
    let mut gap_links_dropped = 0usize;
    let mut gaps = Vec::new();
    for (i, v) in root.array("gaps")?.iter().enumerate() {
        let o = Object::new(v, format!("gaps[{i}]"))?;
        let repeats = if o.fields.contains_key("repeats") {
            o.uint("repeats")?
        } else {
            1
        };
        ensure!(repeats >= 1, "gaps[{i}].repeats: expected positive count");
        let budget = if o.value("budget")?.is_null() {
            None
        } else {
            let b = o.object("budget")?;
            Some(Refusal {
                resource: b.text("resource")?,
                limit: b.uint("limit")?,
                requested: b.uint("requested")?,
            })
        };
        let pid = o
            .uint_null("pid")?
            .map(u32::try_from)
            .transpose()
            .with_context(|| format!("gaps[{i}].pid: u32 overflow"))?;
        let (caller, caller_dropped) = resolve_gap_link(&o, "caller", &caller_ids, pre_fold, true)?;
        let (module, module_dropped) =
            resolve_gap_link(&o, "module", &module_ids, pre_fold, false)?;
        gap_links_dropped += usize::from(caller_dropped) + usize::from(module_dropped);
        gaps.push(Gap {
            caller,
            module,
            pid,
            subject: o.text("subject")?,
            reason: o.text("reason")?,
            budget,
            repeats,
        });
    }
    let c = root.object("clock")?;
    let clock = Clock {
        basis: c.text("basis")?,
        unit: c.text("unit")?,
    };
    let mut limitations = Vec::new();
    if clock.basis != "CLOCK_MONOTONIC" {
        limitations.push("unknown_clock_basis".to_owned());
    }
    if clock.unit != "ns" {
        limitations.push("unknown_clock_unit".to_owned());
    }
    if callers
        .iter()
        .any(|c| c.start_time_unit != "clock_ticks_since_boot")
    {
        limitations.push("unknown_start_time_unit".to_owned());
    }
    let pid_namespace = root
        .optional_object("pid_namespace", false)?
        .map(|p| {
            Ok::<_, anyhow::Error>(PidNamespace {
                observer: p.label("observer", &["initial", "nested", "unknown"])?,
                kernel_pids: p.label("kernel_pids", &["initial"])?,
                proc_pids: p.label("proc_pids", &["observer", "foreign"])?,
            })
        })
        .transpose()?;
    Ok(Snapshot {
        scope: root.text("scope")?,
        clock,
        observation: parse_observation(&root.object("observation")?)?,
        budgets: parse_budgets(&budgets_object)?,
        pid_namespace,
        callers,
        modules,
        edges,
        gaps,
        gaps_suppressed: root.uint("gaps_suppressed")?,
        gap_links_dropped,
        limitations,
        pre_fold_input: pre_fold,
    })
}

/// The right next step for a refused input: profiles convert through
/// `inventory cbom`, while metrics output has no inventory rows at all
/// and needs fresh inventory captures for both sides.
fn diff_schema_remedy(schema: &str) -> &'static str {
    if schema == "p11scope/observed-profile/v3-metrics" {
        "metrics output has no inventory rows; capture an inventory for each side instead"
    } else {
        "inventory diff compares inventories; use `inventory cbom` for profiles"
    }
}

/// A pre-fold inventory predates the departed-caller fold: no module
/// carries the `departed_use` key (a current writer always emits it,
/// null when nothing folded) and `budgets.callers` carries no
/// `retired_with_calls` counter. Both markers must be absent together:
/// an empty module list alone never makes a current file pre-fold.
fn is_pre_fold_input(root: &Object<'_>, budgets: &Object<'_>) -> Result<bool> {
    let folded = root
        .array("modules")?
        .iter()
        .filter_map(|module| module.as_object())
        .any(|module| module.contains_key("departed_use"));
    let retired = budgets
        .object("callers")?
        .fields
        .contains_key("retired_with_calls");
    Ok(!folded && !retired)
}
fn resolve(o: &Object<'_>, key: &str, ids: &BTreeMap<String, usize>) -> Result<usize> {
    ids.get(&o.text(key)?)
        .copied()
        .with_context(|| format!("{}: dangling reference", o.field(key)))
}
/// Gap subject links are best-effort across the fold, and strict
/// everywhere else. The contract keeps gaps naming a folded caller by
/// label after its live row is gone, so in a current-era file a
/// dangling caller id in `c`-label shape drops its link instead of
/// refusing the file (the gap keeps its pid, subject and reason; the
/// drop counts in [`Snapshot::gap_links_dropped`]). Module rows never
/// fold, so module links always resolve strictly, as does every link
/// in a pre-fold file — which by definition never folded — and every
/// edge link (edges define the compared groups). Returns the resolved
/// link and whether it dropped.
fn resolve_gap_link(
    o: &Object<'_>,
    key: &str,
    ids: &BTreeMap<String, usize>,
    pre_fold_input: bool,
    caller_link: bool,
) -> Result<(Option<usize>, bool)> {
    if o.value(key)?.is_null() {
        return Ok((None, false));
    }
    let id = o.text(key)?;
    let lenient = caller_link
        && !pre_fold_input
        && id.len() > 1
        && id.as_bytes()[0] == b'c'
        && id.as_bytes()[1..].iter().all(u8::is_ascii_digit);
    if lenient {
        let link = ids.get(&id).copied();
        let dropped = link.is_none();
        Ok((link, dropped))
    } else {
        resolve(o, key, ids).map(|link| (Some(link), false))
    }
}
fn parse_caller(o: &Object<'_>) -> Result<Caller> {
    let image = o.object("image")?;
    let exe = if image.value("exe")?.is_null() {
        None
    } else {
        let e = image.object("exe")?;
        Some(Exe {
            dev: e.uint("dev")?,
            ino: e.uint("ino")?,
            mtime_secs: e.int("mtime_secs")?,
            mtime_nanos: e.int("mtime_nanos")?,
            path: e.text_null("path")?,
        })
    };
    Ok(Caller {
        pid: o.uint32("pid")?,
        start_time: o.uint_null("start_time")?,
        start_time_unit: o.text("start_time_unit")?,
        incarnation: o.uint("incarnation")?,
        image: Image {
            authority: image.label("authority", &["native_exact", "scan_pinned"])?,
            task_cookie: image.uint_null("task_cookie")?,
            exec_id: image.uint_null("exec_id")?,
            exe,
            exec_observed: image.boolean("exec_observed")?,
        },
        lifecycle: o.label(
            "lifecycle",
            &["mapped", "exited", "exec_retired", "unknown"],
        )?,
        lifecycle_reason: o.text_null("lifecycle_reason")?,
        first_seen_ns: o.uint("first_seen_ns")?,
        last_seen_ns: o.uint("last_seen_ns")?,
        retired: o.boolean("retired")?,
    })
}
fn parse_module(o: &Object<'_>) -> Result<Module> {
    let identity = o.object("identity")?;
    let device = identity.object("device")?;
    let sha256 = identity
        .text_null("sha256")?
        .map(|digest| {
            ensure!(
                digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
                "{}.sha256: expected 64 ASCII hex digits",
                identity.path
            );
            Ok(digest.to_ascii_lowercase())
        })
        .transpose()?;
    let a = o.object("admission")?;
    let history = if a.fields.contains_key("history") {
        Some(
            a.array("history")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let h = Object::new(v, format!("{}.history[{i}]", a.path))?;
                    Ok(AdmissionChange {
                        from: h.label("from", ADMISSION)?,
                        to: h.label("to", ADMISSION)?,
                        at_ns: h.uint("at_ns")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        )
    } else {
        None
    };
    let admission_details = Admission {
        state: a.label("state", ADMISSION)?,
        class: a.text_null("class")?,
        endpoints: a.uint_null("endpoints")?,
        reasons: a.strings("reasons")?,
        note: a.text("note")?,
        history,
    };
    let unbound_use = o
        .optional_object("unbound_use", true)?
        .map(|u| {
            // Captures that predate folded entry counts carry no
            // `entries` key; they read as zero, never as a refusal.
            let entries = if u.fields.contains_key("entries") {
                u.uint("entries")?
            } else {
                0
            };
            // Slice-1 keys, absent in old captures.
            let images = if u.fields.contains_key("images") {
                u.uint("images")?
            } else {
                0
            };
            let images_saturated = if u.fields.contains_key("images_saturated") {
                u.boolean("images_saturated")?
            } else {
                false
            };
            // Part-C keys, absent in old captures.
            let pids = if u.fields.contains_key("pids") {
                u.array("pids")?
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let p = Object::new(v, format!("{}.pids[{i}]", u.path))?;
                        Ok::<_, anyhow::Error>(UnboundPid {
                            pid_host: p.uint32("pid_host")?,
                            first_call_ns: p.uint("first_call_ns")?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            let pids_dropped = if u.fields.contains_key("pids_dropped") {
                u.uint("pids_dropped")?
            } else {
                0
            };
            // Executable names, absent in old captures.
            let executables = if u.fields.contains_key("executables") {
                u.array("executables")?
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let e = Object::new(v, format!("{}.executables[{i}]", u.path))?;
                        // The published `{major, minor}` pair, re-encoded
                        // to the kernel word through the one shared encode
                        // so diff comparisons stay on the join key.
                        let dev = e.object("dev")?;
                        let device = p11scope_manifest::maps::Device {
                            major: u64::from(dev.uint32("major")?),
                            minor: u64::from(dev.uint32("minor")?),
                        };
                        Ok::<_, anyhow::Error>(UnboundExe {
                            exe: e.text_null("exe")?,
                            dev: device.to_kdev(),
                            ino: e.uint("ino")?,
                            resolution: e.text("resolution")?,
                            pid_host: e.uint32("pid_host")?,
                            first_call_ns: e.uint("first_call_ns")?,
                            calls_at_least: e.uint("calls_at_least")?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            Ok::<_, anyhow::Error>(UnboundUse {
                first_ns: u.uint("first_ns")?,
                rows: u.uint("rows")?,
                reasons: u.u64_map("reasons")?,
                entries,
                images,
                images_saturated,
                pids,
                pids_dropped,
                executables,
            })
        })
        .transpose()?;
    Ok(Module {
        paths: o.strings("paths")?,
        device_major: device.uint32("major")?,
        device_minor: device.uint32("minor")?,
        inode: identity.uint("inode")?,
        sha256,
        build_id: identity.text_null("build_id")?,
        identity_source: identity.text_null("source")?,
        admission: admission_details,
        lifecycle: o.label("lifecycle", &["mapped", "unloaded", "unknown"])?,
        unloaded_observed: o.boolean("unloaded_observed")?,
        unbound_use,
        departed_use: parse_departed_use(o)?,
    })
}

/// The per-module departed aggregate (additive within v1): absent or
/// null in captures without a fold. Instants are not compared (times
/// are not identity); every count, distribution, breakdown row and
/// named identity is.
fn parse_departed_use(o: &Object<'_>) -> Result<Option<DepartedUse>> {
    let Some(d) = o.optional_object("departed_use", true)? else {
        return Ok(None);
    };
    let entries = d.object("entries")?;
    let coverage = entries.object("coverage")?;
    let mapping = d.object("mapping")?;
    let mapping_state = mapping.object("state")?;
    let mapping_evidence = mapping.object("evidence")?;
    let semantics = d.object("semantics")?;
    let mechanisms = match d.fields.get("mechanisms") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(_) => d
            .array("mechanisms")?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let m = Object::new(v, format!("{}.mechanisms[{i}]", d.path))?;
                let evidence = m.object("evidence")?;
                Ok::<_, anyhow::Error>(DepartedMech {
                    mechanism: m.uint("mechanism")?,
                    name: m.text_null("name")?,
                    operations: m.strings("operations")?,
                    calls: m.uint("calls")?,
                    errors: m.uint("errors")?,
                    functions: evidence.strings("functions")?,
                    returns: evidence
                        .array("returns")?
                        .iter()
                        .enumerate()
                        .map(|(j, rv)| {
                            Object::new(rv, format!("{}.returns[{j}]", d.path))?.uint("rv")
                        })
                        .collect::<Result<Vec<_>>>()?,
                    truncated: evidence.boolean("truncated")?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let overflow = d.object("mechanisms_overflow")?;
    let operations = d
        .optional_object("operations", true)?
        .map(|o| {
            let evidence = o.object("evidence")?;
            let mut settled_active = o
                .array("settled_active")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let s = Object::new(v, format!("{}.settled_active[{i}]", d.path))?;
                    Ok::<_, anyhow::Error>(DepartedSettled {
                        category: s.text("category")?,
                        state: s.text("state")?,
                        count: s.uint("count")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            settled_active.sort_by(|a, b| (&a.category, &a.state).cmp(&(&b.category, &b.state)));
            Ok::<_, anyhow::Error>(DepartedOperations {
                calls: o.uint("calls")?,
                started: o.uint("started")?,
                completed: o.uint("completed")?,
                cancelled: o.uint("cancelled")?,
                failed: o.uint("failed")?,
                unknown: o.uint("unknown")?,
                orphans: o.uint("orphans")?,
                dropped: o.uint("dropped")?,
                evidence: evidence.u64_map_fields()?,
                settled_machines: o.uint("settled_machines")?,
                settled_pending: o.uint("settled_pending")?,
                settled_detached: o.uint("settled_detached")?,
                settled_open: o.uint("settled_open")?,
                settled_active,
                settled_active_overflow: o.uint("settled_active_overflow")?,
            })
        })
        .transpose()?;
    let instances = d.object("instances")?;
    let identities = d
        .array("identities")?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let p = Object::new(v, format!("{}.identities[{i}]", d.path))?;
            let (exe_dev, exe_ino, exe_path) = match p.optional_object("exe", true)? {
                None => (None, None, None),
                Some(exe) => (
                    Some(exe.uint("dev")?),
                    Some(exe.uint("ino")?),
                    exe.text_null("path")?,
                ),
            };
            Ok::<_, anyhow::Error>(DepartedIdentity {
                caller: p.text("caller")?,
                pid: p.uint32("pid")?,
                start_time: p.uint_null("start_time")?,
                incarnation: p.uint("incarnation")?,
                exe_dev,
                exe_ino,
                exe_path,
                authority: p.text("authority")?,
                lifecycle: p.text("lifecycle")?,
                lifecycle_reason: p.text_null("lifecycle_reason")?,
                exec_observed: p.boolean("exec_observed")?,
                metadata_status: p.text_null("metadata_status")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(DepartedUse {
        callers: d.uint("callers")?,
        edges: d.uint("edges")?,
        entries: DepartedEntries {
            count: entries.uint("count")?,
            saturated: entries.uint("saturated")?,
            in_flight: entries.uint("in_flight")?,
            logical: entries.uint("logical")?,
            forwarding: entries.uint("forwarding")?,
            observation: entries.u64_map("observation")?,
            counted: coverage.uint("counted")?,
            witnessed: coverage.uint("witnessed")?,
            watched_no_use: coverage.uint("watched_no_use")?,
            lossy: coverage.uint("lossy")?,
            pid_exit: coverage.uint("pid_exit")?,
            unknown: coverage.u64_map("unknown")?,
        },
        mapping: DepartedMapping {
            mapped: mapping_state.uint("mapped")?,
            ended: mapping_state.uint("ended")?,
            uncertain: mapping_state.uint("uncertain")?,
            deep_scan: mapping_evidence.uint("deep_scan")?,
            maps_match: mapping_evidence.uint("maps_match")?,
            interruptions: mapping.uint("interruptions")?,
            reasons: mapping.u64_map("reasons")?,
            reasons_overflow: mapping.uint("reasons_overflow")?,
        },
        semantic_labels: semantics.u64_map("labels")?,
        mechanisms,
        mechs_overflow: overflow.uint("mechs")?,
        mechs_overflow_calls: overflow.uint("calls")?,
        mechs_overflow_errors: overflow.uint("errors")?,
        operations,
        instances: DepartedInstances {
            folded: instances.uint("folded")?,
            observed: instances.uint("observed")?,
            uncertain: instances.uint("uncertain")?,
            retired: instances.uint("retired")?,
            settled_live: instances.uint("settled_live")?,
            reasons: instances.u64_map("reasons")?,
            null_reasons: instances.uint("null_reasons")?,
            api_returns: instances.uint("api_returns")?,
            api_returns_saturated_rows: instances.uint("api_returns_saturated_rows")?,
            historical_only_returns: instances.uint("historical_only_returns")?,
            lossy_rows: instances.uint("lossy_rows")?,
            loss_reasons: instances.u64_map("loss_reasons")?,
        },
        identities,
        identities_saturated: d.boolean("identities_saturated")?,
        identities_dropped: d.uint("identities_dropped")?,
    }))
}
fn parse_edge(o: &Object<'_>, caller: usize, module: usize) -> Result<Edge> {
    let m = o.object("mapping")?;
    let e = o.object("entries")?;
    let coverage_details = e
        .optional_object("coverage", false)?
        .map(|c| {
            Ok::<_, anyhow::Error>(Coverage {
                state: c.label(
                    "state",
                    &["counted", "witnessed", "watched_no_use", "unknown"],
                )?,
                since_ns: c.uint_null("since_ns")?,
                until_ns: c.uint_null("until_ns")?,
                first_ns: c.uint_null("first_ns")?,
                lossy: c.bool_null("lossy")?,
                reason: c.label_null("reason", UNKNOWN_REASONS)?,
                detail: c.text_null("detail")?,
            })
        })
        .transpose()?;
    let mechanisms = match o.fields.get("mechanisms") {
        None | Some(Value::Null) => None,
        Some(_) => Some(
            o.array("mechanisms")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    parse_mechanism(&Object::new(v, format!("{}.mechanisms[{i}]", o.path))?)
                })
                .collect::<Result<Vec<_>>>()?,
        ),
    };
    let operations = o
        .optional_object("operations", true)?
        .map(|p| parse_operations(&p))
        .transpose()?;
    Ok(Edge {
        caller,
        module,
        mapping: Mapping {
            state: m.label("state", &["mapped", "ended", "uncertain"])?,
            evidence: m.optional_label("evidence", &["deep_scan", "maps_match"])?,
            reason: m.text_null("reason")?,
            first_seen_ns: m.uint("first_seen_ns")?,
            last_seen_ns: m.uint("last_seen_ns")?,
            interruptions: m.uint("interruptions")?,
        },
        entries: Entries {
            count: e.uint("count")?,
            saturated: e.boolean("saturated")?,
            cap: e.uint("cap")?,
            first_seen_ns: e.uint_null("first_seen_ns")?,
            last_seen_ns: e.uint_null("last_seen_ns")?,
            in_flight: e.boolean("in_flight")?,
            observation: e.label(
                "observation",
                &[
                    "observed",
                    "unknown (not admitted)",
                    "unknown (usage observation unavailable)",
                    "unknown (count unavailable; use witnessed)",
                    "unknown (usage observation lossy)",
                ],
            )?,
        },
        coverage: coverage_details,
        semantics: o.label("semantics", SEMANTICS)?,
        mechanisms,
        operations,
    })
}
fn parse_observation(o: &Object<'_>) -> Result<Observation> {
    let attach = o
        .optional_object("attach", false)?
        .map(|a| {
            Ok::<_, anyhow::Error>(Attach {
                selection: a.label("selection", &["auto", "multi", "singles"])?,
                mechanism: a.label("mechanism", &["uprobe-multi", "per-offset"])?,
                fallback: a.text_null("fallback")?,
                scope_filter: a.label_null(
                    "scope_filter",
                    &["kernel-pid+bpf", "perf-task+bpf", "bpf-cgroup"],
                )?,
            })
        })
        .transpose()?;
    let lifecycle = o
        .optional_object("lifecycle", false)?
        .map(|l| {
            Ok::<_, anyhow::Error>(Lifecycle {
                records: l.uint("records")?,
                ring_loss: l.uint("ring_loss")?,
                malformed: l.uint("malformed")?,
                failed_quanta: l.uint("failed_quanta")?,
                recovery_rescans: l.uint("recovery_rescans")?,
            })
        })
        .transpose()?;
    let native_witnesses = o
        .optional_object("native_witnesses", false)?
        .map(|n| {
            let p = n.object("placement")?;
            // Slice-1 keys, absent in old captures.
            let unbound_images = if n.fields.contains_key("unbound_images") {
                n.uint("unbound_images")?
            } else {
                0
            };
            let unbound_images_saturated = if n.fields.contains_key("unbound_images_saturated") {
                n.boolean("unbound_images_saturated")?
            } else {
                false
            };
            let identity_unavailable = if n.fields.contains_key("identity_unavailable") {
                n.uint("identity_unavailable")?
            } else {
                0
            };
            let identity_budget_exhausted = if n.fields.contains_key("identity_budget_exhausted") {
                n.boolean("identity_budget_exhausted")?
            } else {
                false
            };
            Ok::<_, anyhow::Error>(NativeWitnesses {
                rows: n.uint("rows")?,
                bound: n.uint("bound")?,
                unbound: n.uint("unbound")?,
                pending: n.uint("pending")?,
                integrity: n.uint("integrity")?,
                unbound_reasons: n.u64_map("unbound_reasons")?,
                placement: Placement {
                    edge: p.uint("edge")?,
                    module: p.uint("module")?,
                    ambiguous: p.uint("ambiguous")?,
                    unresolved: p.uint("unresolved")?,
                },
                unbound_images,
                unbound_images_saturated,
                identity_unavailable,
                identity_budget_exhausted,
            })
        })
        .transpose()?;
    Ok(Observation {
        started_ns: o.uint("started_ns")?,
        ended_ns: o.uint("ended_ns")?,
        passes: o.uint("passes")?,
        usage_feed: o.boolean("usage_feed")?,
        lane: o.optional_label("lane", &["native"])?,
        settlement: o.optional_label("settlement", &["unsettled"])?,
        retirement: o.optional_label("retirement", &["closed", "unsettled"])?,
        attach,
        lifecycle,
        native_witnesses,
    })
}
fn parse_budget(o: &Object<'_>) -> Result<Budget> {
    Ok(Budget {
        limit: o.uint("limit")?,
        occupied: o.uint("occupied")?,
        refused: o.uint("refused")?,
    })
}
fn parse_budgets(o: &Object<'_>) -> Result<Budgets> {
    let c = o.object("counters")?;
    let s = o.object("semantic_state")?;
    let r = o.object("retained_history")?;
    let inventory_endpoints = o
        .optional_object("inventory_endpoints", false)?
        .map(|b| {
            Ok::<_, anyhow::Error>(InventoryEndpoints {
                limit: b.uint("limit")?,
                occupied: b.uint("occupied")?,
                refused: if b.fields.contains_key("refused") {
                    Some(b.uint("refused")?)
                } else {
                    None
                },
            })
        })
        .transpose()?;
    let inventory_attach_modules = o
        .optional_object("inventory_attach_modules", false)?
        .map(|b| parse_budget(&b))
        .transpose()?;
    let native_preadmission = o
        .optional_object("native_preadmission", true)?
        .map(|b| {
            Ok::<_, anyhow::Error>(Preadmission {
                limit: b.uint("limit")?,
                occupied: b.uint("occupied")?,
                refused: b.uint("refused")?,
                pruned: b.uint("pruned")?,
            })
        })
        .transpose()?;
    Ok(Budgets {
        callers: parse_budget(&o.object("callers")?)?,
        modules: parse_budget(&o.object("modules")?)?,
        edges: parse_budget(&o.object("edges")?)?,
        endpoints: parse_budget(&o.object("endpoints")?)?,
        inventory_endpoints,
        inventory_attach_modules,
        counters: Counters {
            cap: c.uint("cap")?,
            observed_edges: c.uint("observed_edges")?,
            saturated_edges: c.uint("saturated_edges")?,
        },
        semantic_state: SemanticBudget {
            limit: s.uint("limit")?,
            occupied: s.uint("occupied")?,
            status: s.label("status", &["withheld", "observed"])?,
            unknown_edges: s.uint("unknown_edges")?,
            refused: s.uint("refused")?,
        },
        retained_history: RetainedHistory {
            limit: r.uint("limit")?,
            retained: r.uint("retained")?,
            suppressed: r.uint("suppressed")?,
        },
        native_preadmission,
    })
}
fn parse_mechanism(o: &Object<'_>) -> Result<Mechanism> {
    let e = o.object("evidence")?;
    let returns = e
        .array("returns")?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let r = Object::new(v, format!("{}.returns[{i}]", e.path))?;
            Ok(Return {
                rv: r.uint("rv")?,
                rv_hex: r.text("rv_hex")?,
                name: r.text_null("name")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Mechanism {
        mechanism: o.uint("mechanism")?,
        mechanism_hex: o.text("mechanism_hex")?,
        name: o.text_null("name")?,
        operations: o.strings("operations")?,
        calls: o.uint("calls")?,
        errors: o.uint("errors")?,
        last_seen_ns: o.uint("last_seen_ns")?,
        evidence: MechanismEvidence {
            functions: e.strings("functions")?,
            returns,
            truncated: e.boolean("truncated")?,
        },
    })
}
fn parse_operations(o: &Object<'_>) -> Result<Operations> {
    let e = o.object("evidence")?;
    let active = o
        .array("active")?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let a = Object::new(v, format!("{}.active[{i}]", o.path))?;
            Ok(ActiveOperation {
                category: a.text("category")?,
                state: a.label("state", &["initialized", "in_progress"])?,
                count: a.uint("count")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Operations {
        calls: o.uint("calls")?,
        started: o.uint("started")?,
        completed: o.uint("completed")?,
        cancelled: o.uint("cancelled")?,
        failed: o.uint("failed")?,
        unknown: o.uint("unknown")?,
        orphans: o.uint("orphans")?,
        dropped: o.uint("dropped")?,
        last_seen_ns: o.uint("last_seen_ns")?,
        active,
        evidence: OperationEvidence {
            state_reconciliations: e.uint("state_reconciliations")?,
            session_cancel_ambiguities: e.uint("session_cancel_ambiguities")?,
            session_cancel_unknown_flags: e.uint("session_cancel_unknown_flags")?,
            operation_state_imports: e.uint("operation_state_imports")?,
            auth_state_ambiguities: e.uint("auth_state_ambiguities")?,
            semantic_capture_failures: e.uint("semantic_capture_failures")?,
            async_duplicates: e.uint("async_duplicates")?,
            async_evictions: e.uint("async_evictions")?,
            unmatched_closes: e.uint("unmatched_closes")?,
        },
    })
}
