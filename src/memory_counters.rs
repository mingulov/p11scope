//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-structure memory counters (v0.8.0 Phase A0, measure only).
//!
//! Every growing structure reports `len` x approx bytes on the `-v`
//! stderr channel as `p11scope: memory {json}`: one line every 60 s
//! plus one at end of capture. Production behavior, caps, and reports
//! are unchanged; rows a command does not own read `null` (N/A).

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Stderr channel: `-v` only (or `P11SCOPE_CAPTURE_DIAGNOSTICS=1`),
/// one line every [`MEMORY_EMIT_INTERVAL_SECS`] plus one at end of
/// capture. Reports stay byte-identical: nothing here reaches stdout
/// or the `-o` document.
pub(crate) const MEMORY_LINE_PREFIX: &str = "p11scope: memory ";
/// Periodic emit cadence in seconds (Opus residual F1: once per drain
/// would be thousands of lines; the soak sampler is 60 s too).
pub(crate) const MEMORY_EMIT_INTERVAL_SECS: u64 = 60;
const MEMORY_EMIT_INTERVAL: Duration = Duration::from_secs(MEMORY_EMIT_INTERVAL_SECS);

// Per-entry heap factors: preliminary A0 pins from the design's
// round-1 probe notes. The A1 soak cross-checks
// sum(structure bytes) + floor against smaps_rollup Private_Dirty and
// recalibrates these; the residual row reopens the inventory rather
// than absorbing a miss.
//
// `HEAP_MAP_ENTRY` is the amortized B-tree node share for entries
// whose key and value own no heap; entries with `String`/`Vec`/nested
// maps carry their own factor below.
pub(crate) const HEAP_MAP_ENTRY: usize = 64;
/// Admitted caller record: exe identity, launcher chain, app hint.
pub(crate) const HEAP_CALLER_RECORD: usize = 1536;
/// Registry edge record through the production mapping + semantic
/// feed, with a materialized reducer and one observed session:
/// 3561 heap bytes/edge measured over 256 edges (round 4, exceeding
/// the round-1 2304 estimate from a test-only edge without a reducer).
/// Pinned at 3584; the A1 smaps cross-check recalibrates.
pub(crate) const HEAP_EDGE_RECORD: usize = 3584;
/// Registry module record: paths, digests, linkage summaries.
pub(crate) const HEAP_MODULE_RECORD: usize = 1024;
/// Mechanism row shells: op-name set plus combo-map nodes (combos
/// themselves are counted in R7).
pub(crate) const HEAP_MECH_ROW: usize = 320;
/// Template row shells: name list plus attribute-type set nodes.
pub(crate) const HEAP_TEMPLATE_ROW: usize = 160;
/// Discovery history values: module summaries, skip/loss records.
pub(crate) const HEAP_HISTORY_VALUE: usize = 256;
/// Object-model records: views, pending calls, deferred origins.
pub(crate) const HEAP_MODEL_RECORD: usize = 192;
/// Registry key/index strings: module-key paths/digests, gap
/// subject/reason strings.
pub(crate) const HEAP_MODULE_KEY: usize = 192;
/// Deferred-origin records: frozen inputs and pruned-domain memory.
pub(crate) const HEAP_DEFERRED_RECORD: usize = 128;
/// R11 caller key: exe path string plus the inner row-map shell.
pub(crate) const HEAP_R11_CALLER: usize = 192;
/// R11 (function, rv) row: function-name string.
pub(crate) const HEAP_R11_ROW: usize = 96;
/// Folded unidentified-image group: exe path/candidates plus the
/// oldest-pid sample (five pids with their exe strings).
pub(crate) const HEAP_UNBOUND_FOLD: usize = 2048;
/// Re-witness ring entry: the fold-key group path string (cloned
/// from the folded image's exe) plus map/queue shells.
pub(crate) const HEAP_UNBOUND_FOLD_RING: usize = 256;

/// One counter row: entry count and estimated bytes. Serializes as a
/// compact `[len, bytes]` pair: at budget caps the object form needs
/// ~4.5 KB per line, past the 4096-byte atomic pipe-write limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterRow {
    pub len: u64,
    pub bytes: u64,
}

impl Serialize for CounterRow {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&self.len)?;
        tuple.serialize_element(&self.bytes)?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for CounterRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (len, bytes) = <(u64, u64)>::deserialize(deserializer)?;
        Ok(CounterRow { len, bytes })
    }
}

/// `len * (entry + heap)`, saturating. `entry_bytes` is the owner's
/// `size_of::<(Key, Value)>()` (or `size_of::<Value>()` for sets);
/// `heap_bytes_per_entry` is one of the `HEAP_*` factors above.
pub(crate) fn counter_row(
    len: usize,
    entry_bytes: usize,
    heap_bytes_per_entry: usize,
) -> CounterRow {
    CounterRow {
        len: len as u64,
        bytes: (len as u64).saturating_mul(entry_bytes.saturating_add(heap_bytes_per_entry) as u64),
    }
}

/// R1 lens: the adapter's caller and incarnation tables, plus the
/// live-pid index (spec §3.1 siblings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterLens {
    pub callers: CounterRow,
    pub incarnations: CounterRow,
    pub live_by_pid: CounterRow,
}

/// R1 native-retention lens: the coordinator's per-ever native maps
/// after the pass prune. Each is bounded (exec stash and both tombstone
/// sets by their caps, pair targets and counts by the grace window,
/// aggregates by key class), so the soak can attribute the native lane
/// separately from the RSS rollup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NativeRetentionLens {
    pub exec_exe: CounterRow,
    pub exec_pruned: CounterRow,
    pub exec_loss_domains: CounterRow,
    pub pair_targets: CounterRow,
    pub pair_counts: CounterRow,
    pub pair_tombstones: CounterRow,
    pub pair_totals: CounterRow,
    pub pair_folded: CounterRow,
    pub pair_fold_lost: CounterRow,
    pub pair_fold_lost_overflow: CounterRow,
    pub pair_fold_lost_poisoned: CounterRow,
    pub preadmission: CounterRow,
    pub pending_ids: CounterRow,
    pub placement_generations: CounterRow,
    pub recoveries: CounterRow,
    pub rendered_callers: CounterRow,
    pub ever_enumerated: CounterRow,
    pub scan_freshness: CounterRow,
    pub proven_images: CounterRow,
    pub exe_probe_cache: CounterRow,
    pub binder: CounterRow,
}

/// R3 lens: per-edge session/operation/mechanism maps, summed over
/// the registry's materialized edges (O(edges), emit path only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EdgeLens {
    pub open: CounterRow,
    pub active: CounterRow,
    pub mechs: CounterRow,
    pub pending: CounterRow,
    pub detached: CounterRow,
}

/// R2 lens: registry caller/module/edge tables plus R3, the key/gap
/// sibling indexes, and the shared semantic-pool charge against the
/// 160 MiB pool. Minor 2: this is the WHOLE pool (custody pins, joint
/// grants, instance input, and mechanism cells all charge it), not
/// mechanism cells alone — the name stays for wire stability, the
/// meaning is documented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegistryLens {
    pub callers: CounterRow,
    pub retired: CounterRow,
    pub modules: CounterRow,
    pub edges: CounterRow,
    pub modules_by_key: CounterRow,
    pub gap_index: CounterRow,
    pub unbound_images: CounterRow,
    pub unbound_module_images: CounterRow,
    pub unbound_folded: CounterRow,
    pub unbound_fold_ring: CounterRow,
    pub departed_identities: CounterRow,
    pub departed_mechs: CounterRow,
    pub edge: EdgeLens,
    pub mech_pool_used_bytes: u64,
}

/// R4 lens: the object model's session/object/pending tables, the
/// domain/instance maps, the deferred-origin tables, the
/// pruned-domain memory, and the gap counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModelLens {
    pub sessions: CounterRow,
    pub objects: CounterRow,
    pub pending: CounterRow,
    pub pruned_sessions: u64,
    pub pruned_objects: u64,
    pub domains: CounterRow,
    pub instances: CounterRow,
    pub deferred_pending: CounterRow,
    pub deferred_detached: CounterRow,
    pub deferred_releases: CounterRow,
    pub recently_pruned: CounterRow,
    pub gaps: CounterRow,
}

/// R6 rows: every `CaptureHistory` per-ever set. No set is skipped:
/// an omitted set would hide growth the soak must attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HistoryRows {
    pub modules: CounterRow,
    pub decoded: CounterRow,
    pub surfaces: CounterRow,
    pub tables: CounterRow,
    pub skips: CounterRow,
    pub losses: CounterRow,
    pub refusals: CounterRow,
    pub lowerings: CounterRow,
    pub fallbacks: CounterRow,
    pub recorroborated: CounterRow,
    pub conflicted: CounterRow,
    pub scan_gap_tombstones: CounterRow,
    pub corroboration_tombstones: CounterRow,
    pub fallback_tombstones: CounterRow,
    pub selection_inventory: CounterRow,
    pub selection_surfaces: CounterRow,
    pub manifest_selection_ordinals: CounterRow,
    pub selections: CounterRow,
    pub standard_exports: CounterRow,
}

/// R6 lens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HistoryLens {
    pub rows: HistoryRows,
}

/// R7/R8/R10/R12 lens over `semantics::State`. The tail totals
/// (`param_combos`, `attr_types`) sum per-row lens: O(rows) on the
/// emit path, never on the hot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StateLens {
    pub param_combos: CounterRow,
    pub attr_types: CounterRow,
    pub by_module: CounterRow,
    pub cgroup_mechanisms: CounterRow,
    pub cgroup_retained_paths: CounterRow,
    pub mechanisms: CounterRow,
    pub templates: CounterRow,
    pub logins: CounterRow,
    pub cgroups: CounterRow,
    pub mech_shapes: CounterRow,
    pub reduced: CounterRow,
    pub open: CounterRow,
    pub active_ops: CounterRow,
    pub next_pseudonym: CounterRow,
    pub find_active: CounterRow,
    pub pending: CounterRow,
    pub detached: CounterRow,
    pub inherited_ambiguous: CounterRow,
    pub retired_sessions: CounterRow,
}

/// Dead-owned ROW counts per R10/R12 map (Blocker 2): rows whose
/// owning process is gone but whose state is retained — the number
/// B1 exit routing would free. Bytes reuse the same entry + heap
/// factors as the totals above. Built from one live-pid set per
/// 60 s pass (see `semantics::State::memory_sample`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StateDeadLens {
    pub reduced_dead: CounterRow,
    pub open_dead: CounterRow,
    pub active_ops_dead: CounterRow,
    pub next_pseudonym_dead: CounterRow,
    pub find_active_dead: CounterRow,
    pub pending_dead: CounterRow,
    pub detached_dead: CounterRow,
    pub inherited_ambiguous_dead: CounterRow,
    pub retired_sessions_dead: CounterRow,
}

/// R11 lens: the trace `CallerReasons` sizes, read only through the
/// size accessors B0 adds (`trace.rs`: `caller_entries`, `row_entries`,
/// `overflowed`, `folded_lines`, `folded_rows`). Entry shapes mirror
/// B0's private aliases (`CallerKey = (u32, Option<String>)`,
/// `FunctionRv = (String, u64)`); A0 never touches `trace.rs`
/// internals (spec §3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TracerLens {
    pub outer: CounterRow,
    pub rows: CounterRow,
    pub overflowed: bool,
    pub folded_lines: u64,
    pub folded_rows: u64,
}

impl TracerLens {
    pub(crate) fn from_sizes(
        outer: usize,
        rows: usize,
        overflowed: bool,
        folded_lines: u64,
        folded_rows: usize,
    ) -> Self {
        // Minor 5: entry sizes include the map VALUES, not just the
        // keys — the outer value is the inner row-map shell (BTreeMap,
        // 24 B) and each row value is its u64 count (8 B).
        Self {
            outer: counter_row(
                outer,
                std::mem::size_of::<(u32, Option<String>)>()
                    .saturating_add(std::mem::size_of::<BTreeMap<(String, u64), u64>>()),
                HEAP_R11_CALLER,
            ),
            rows: counter_row(
                rows,
                std::mem::size_of::<((String, u64), u64)>(),
                HEAP_R11_ROW,
            ),
            overflowed,
            folded_lines,
            folded_rows: folded_rows as u64,
        }
    }
}

/// Exit-retire gap counters, stderr sampler only (never the report):
/// how often exits tied, dropped unmatched, reopened or arrived late;
/// engine tap overflow and both tap-queue depths; retired-session
/// tombstone evictions. One object key so the soak sees overflow and
/// unmatched rates without spending the pipe-atomic budget per counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ExitGapCounts {
    pub tie: u64,
    pub unmatched: u64,
    pub reopened: u64,
    pub late: u64,
    pub overflow: u64,
    pub tracker_pending: u64,
    pub engine_pending: u64,
    pub retired_evictions: u64,
}

/// Profile/trace capture lens: engine history, semantic state
/// totals, the dead-owned ROW split from one live-pid set, the
/// live/dead process counts over R10+R12 owners, the sample cost,
/// the pre-sample RSS/HWM, history tasks, exit gaps, and the
/// capture-start RSS baseline for the floor row. The RSS is read
/// BEFORE the sample is built (Important 3), so the sample's own
/// allocations never skew the line it reports on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileLens {
    pub history: HistoryLens,
    pub state: StateLens,
    pub dead: StateDeadLens,
    pub live_processes: u64,
    pub dead_processes: u64,
    pub sample_us: u64,
    pub self_rss_kb: Option<u64>,
    pub self_hwm_kb: Option<u64>,
    pub tasks: CounterRow,
    pub exit_gaps: ExitGapCounts,
    pub baseline_rss_kb: Option<u64>,
}

/// Inventory capture lens: adapter, registry (+R3), history, object
/// model, the metadata frame row count if the lane is active, and the
/// capture-start RSS baseline for the floor row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InventoryLens {
    pub adapter: AdapterLens,
    pub native: NativeRetentionLens,
    pub registry: RegistryLens,
    pub history: HistoryLens,
    pub model: ModelLens,
    pub ownership: CounterRow,
    pub metadata_rows: Option<CounterRow>,
    pub metadata_table: Option<CounterRow>,
    pub baseline_rss_kb: Option<u64>,
}

/// One capture's memory snapshot. `None` rows are N/A: the command
/// owns no such structure. Field order is the JSON key order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MemorySnapshot {
    command: String,
    elapsed_secs: u64,
    r1_adapter_callers: Option<CounterRow>,
    r1_adapter_incarnations: Option<CounterRow>,
    r1_adapter_live_by_pid: Option<CounterRow>,
    r1_native_exec_exe: Option<CounterRow>,
    r1_native_exec_pruned: Option<CounterRow>,
    r1_native_exec_loss_domains: Option<CounterRow>,
    r1_native_pair_targets: Option<CounterRow>,
    r1_native_pair_counts: Option<CounterRow>,
    r1_native_pair_tombstones: Option<CounterRow>,
    r1_native_pair_totals: Option<CounterRow>,
    r1_native_pair_folded: Option<CounterRow>,
    r1_native_pair_fold_lost: Option<CounterRow>,
    r1_native_pair_fold_lost_overflow: Option<CounterRow>,
    r1_native_pair_fold_lost_poisoned: Option<CounterRow>,
    r1_native_preadmission: Option<CounterRow>,
    r1_native_pending_ids: Option<CounterRow>,
    r1_native_placement_generations: Option<CounterRow>,
    r1_native_recoveries: Option<CounterRow>,
    r1_native_rendered_callers: Option<CounterRow>,
    r1_native_ever_enumerated: Option<CounterRow>,
    r1_native_scan_freshness: Option<CounterRow>,
    r1_native_proven_images: Option<CounterRow>,
    r1_native_exe_probe_cache: Option<CounterRow>,
    r1_native_binder: Option<CounterRow>,
    r1_ownership: Option<CounterRow>,
    r2_registry_callers: Option<CounterRow>,
    r2_registry_retired: Option<CounterRow>,
    r2_registry_modules: Option<CounterRow>,
    r2_registry_edges: Option<CounterRow>,
    r2_modules_by_key: Option<CounterRow>,
    r2_gap_index: Option<CounterRow>,
    r2_registry_unbound_images: Option<CounterRow>,
    r2_registry_unbound_module_images: Option<CounterRow>,
    r2_registry_unbound_folded: Option<CounterRow>,
    r2_registry_unbound_fold_ring: Option<CounterRow>,
    r2_registry_departed_identities: Option<CounterRow>,
    r2_registry_departed_mechs: Option<CounterRow>,
    r3_edge_open: Option<CounterRow>,
    r3_edge_active: Option<CounterRow>,
    r3_edge_mechs: Option<CounterRow>,
    r3_edge_pending: Option<CounterRow>,
    r3_edge_detached: Option<CounterRow>,
    r3_mech_pool_bytes: Option<u64>,
    r3_mech_pool_used_bytes: Option<u64>,
    r4_model_sessions: Option<CounterRow>,
    r4_model_objects: Option<CounterRow>,
    r4_model_pending: Option<CounterRow>,
    r4_pruned_sessions: Option<u64>,
    r4_pruned_objects: Option<u64>,
    r4_domains: Option<CounterRow>,
    r4_instances: Option<CounterRow>,
    r4_deferred_pending: Option<CounterRow>,
    r4_deferred_detached: Option<CounterRow>,
    r4_deferred_releases: Option<CounterRow>,
    r4_recently_pruned: Option<CounterRow>,
    r4_gaps: Option<CounterRow>,
    r5_seal_value_bytes: Option<u64>,
    r6: Option<HistoryRows>,
    r7_param_combos: Option<CounterRow>,
    r7_attr_types: Option<CounterRow>,
    r7_by_module: Option<CounterRow>,
    r7_cgroup_mechanisms: Option<CounterRow>,
    r7_cgroup_retained_paths: Option<CounterRow>,
    r8_mechanisms: Option<CounterRow>,
    r8_templates: Option<CounterRow>,
    r8_logins: Option<CounterRow>,
    r8_cgroups: Option<CounterRow>,
    r8_mech_shapes: Option<CounterRow>,
    r9_tasks: Option<CounterRow>,
    exit_gaps: Option<ExitGapCounts>,
    r10_reduced: Option<CounterRow>,
    r11_caller_reasons_outer: Option<CounterRow>,
    r11_caller_reasons_rows: Option<CounterRow>,
    r11_overflowed: bool,
    r11_folded_lines: u64,
    r11_folded_rows: u64,
    r12_open: Option<CounterRow>,
    r12_active_ops: Option<CounterRow>,
    r12_next_pseudonym: Option<CounterRow>,
    r12_find_active: Option<CounterRow>,
    r12_pending: Option<CounterRow>,
    r12_detached: Option<CounterRow>,
    r12_inherited_ambiguous: Option<CounterRow>,
    r12_retired_sessions: Option<CounterRow>,
    r10_r12_live_processes: Option<u64>,
    r10_r12_dead_processes: Option<u64>,
    r10_reduced_dead: Option<CounterRow>,
    r12_open_dead: Option<CounterRow>,
    r12_active_ops_dead: Option<CounterRow>,
    r12_next_pseudonym_dead: Option<CounterRow>,
    r12_find_active_dead: Option<CounterRow>,
    r12_pending_dead: Option<CounterRow>,
    r12_detached_dead: Option<CounterRow>,
    r12_inherited_ambiguous_dead: Option<CounterRow>,
    r12_retired_sessions_dead: Option<CounterRow>,
    sample_us: Option<u64>,
    caller_metadata_rows: Option<CounterRow>,
    caller_metadata_table: Option<CounterRow>,
    floor_discovery_baseline_kb: Option<u64>,
    floor_staging_bytes: u64,
    floor_ring_bytes: u64,
    self_rss_kb: Option<u64>,
    self_hwm_kb: Option<u64>,
    /// The observer's own Private_Dirty (inventory path only): the
    /// soak ground truth beside the counters. Other paths read N/A.
    self_private_dirty_kb: Option<u64>,
}

impl MemorySnapshot {
    /// The stderr line: prefix plus compact JSON, no trailing newline
    /// (the sink adds it).
    pub(crate) fn format_line(&self) -> String {
        format!(
            "{MEMORY_LINE_PREFIX}{}",
            serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
        )
    }

    /// The A0 step-4 parser twin: parses exactly what [`format_line`]
    /// emits, and nothing else. Test-only: production formats lines,
    /// the soak sampler parses them externally.
    #[cfg(test)]
    pub(crate) fn parse_line(line: &str) -> Option<Self> {
        let json = line.strip_prefix(MEMORY_LINE_PREFIX)?;
        if json.is_empty() {
            return None;
        }
        serde_json::from_str(json).ok()
    }

    fn floor_staging_ring(ring_bytes: u32) -> (u64, u64) {
        (crate::events::EVENTS_STAGE_BYTES as u64, ring_bytes as u64)
    }

    /// Profile snapshot: R5 (seal only), R6-R10, R12, floor.
    /// R1-R4, R11 and metadata are N/A on this path. The lens carries
    /// the pre-sample RSS and the one-pass live/dead + dead-row split
    /// (see `capture_memory_lens`); the snapshot copies, never probes.
    pub(crate) fn for_profile(
        elapsed_secs: u64,
        lens: ProfileLens,
        ring_bytes: u32,
        seal_value_bytes: Option<u64>,
    ) -> Self {
        Self::for_event_capture(
            "profile",
            elapsed_secs,
            lens,
            ring_bytes,
            seal_value_bytes,
            None,
        )
    }

    /// Trace snapshot: like profile, but R5 is always N/A (the trace
    /// path streams lines; it seals no `Value` tree) and R11 rides the
    /// B0 accessors through `tracer` (trace only).
    pub(crate) fn for_trace(
        elapsed_secs: u64,
        lens: ProfileLens,
        ring_bytes: u32,
        seal_value_bytes: Option<u64>,
        tracer: &TracerLens,
    ) -> Self {
        Self::for_event_capture(
            "trace",
            elapsed_secs,
            lens,
            ring_bytes,
            seal_value_bytes,
            Some(tracer),
        )
    }

    fn for_event_capture(
        command: &str,
        elapsed_secs: u64,
        lens: ProfileLens,
        ring_bytes: u32,
        seal_value_bytes: Option<u64>,
        r11: Option<&TracerLens>,
    ) -> Self {
        let (staging, ring) = Self::floor_staging_ring(ring_bytes);
        let state = lens.state;
        let dead = lens.dead;
        Self {
            command: command.to_string(),
            elapsed_secs,
            r1_adapter_callers: None,
            r1_adapter_incarnations: None,
            r1_adapter_live_by_pid: None,
            r1_native_exec_exe: None,
            r1_native_exec_pruned: None,
            r1_native_exec_loss_domains: None,
            r1_native_pair_targets: None,
            r1_native_pair_counts: None,
            r1_native_pair_tombstones: None,
            r1_native_pair_totals: None,
            r1_native_pair_folded: None,
            r1_native_pair_fold_lost: None,
            r1_native_pair_fold_lost_overflow: None,
            r1_native_pair_fold_lost_poisoned: None,
            r1_native_preadmission: None,
            r1_native_pending_ids: None,
            r1_native_placement_generations: None,
            r1_native_recoveries: None,
            r1_native_rendered_callers: None,
            r1_native_ever_enumerated: None,
            r1_native_scan_freshness: None,
            r1_native_proven_images: None,
            r1_native_exe_probe_cache: None,
            r1_native_binder: None,
            r1_ownership: None,
            r2_registry_callers: None,
            r2_registry_retired: None,
            r2_registry_modules: None,
            r2_registry_edges: None,
            r2_modules_by_key: None,
            r2_gap_index: None,
            r2_registry_unbound_images: None,
            r2_registry_unbound_module_images: None,
            r2_registry_unbound_folded: None,
            r2_registry_unbound_fold_ring: None,
            r2_registry_departed_identities: None,
            r2_registry_departed_mechs: None,
            r3_edge_open: None,
            r3_edge_active: None,
            r3_edge_mechs: None,
            r3_edge_pending: None,
            r3_edge_detached: None,
            r3_mech_pool_bytes: None,
            r3_mech_pool_used_bytes: None,
            r4_model_sessions: None,
            r4_model_objects: None,
            r4_model_pending: None,
            r4_pruned_sessions: None,
            r4_pruned_objects: None,
            r4_domains: None,
            r4_instances: None,
            r4_deferred_pending: None,
            r4_deferred_detached: None,
            r4_deferred_releases: None,
            r4_recently_pruned: None,
            r4_gaps: None,
            r5_seal_value_bytes: seal_value_bytes,
            r6: Some(lens.history.rows),
            r7_param_combos: Some(state.param_combos),
            r7_attr_types: Some(state.attr_types),
            r7_by_module: Some(state.by_module),
            r7_cgroup_mechanisms: Some(state.cgroup_mechanisms),
            r7_cgroup_retained_paths: Some(state.cgroup_retained_paths),
            r8_mechanisms: Some(state.mechanisms),
            r8_templates: Some(state.templates),
            r8_logins: Some(state.logins),
            r8_cgroups: Some(state.cgroups),
            r8_mech_shapes: Some(state.mech_shapes),
            r9_tasks: Some(lens.tasks),
            exit_gaps: Some(lens.exit_gaps),
            r10_reduced: Some(state.reduced),
            r11_caller_reasons_outer: r11.map(|t| t.outer),
            r11_caller_reasons_rows: r11.map(|t| t.rows),
            r11_overflowed: r11.is_some_and(|t| t.overflowed),
            r11_folded_lines: r11.map_or(0, |t| t.folded_lines),
            r11_folded_rows: r11.map_or(0, |t| t.folded_rows),
            r12_open: Some(state.open),
            r12_active_ops: Some(state.active_ops),
            r12_next_pseudonym: Some(state.next_pseudonym),
            r12_find_active: Some(state.find_active),
            r12_pending: Some(state.pending),
            r12_detached: Some(state.detached),
            r12_inherited_ambiguous: Some(state.inherited_ambiguous),
            r12_retired_sessions: Some(state.retired_sessions),
            r10_r12_live_processes: Some(lens.live_processes),
            r10_r12_dead_processes: Some(lens.dead_processes),
            r10_reduced_dead: Some(dead.reduced_dead),
            r12_open_dead: Some(dead.open_dead),
            r12_active_ops_dead: Some(dead.active_ops_dead),
            r12_next_pseudonym_dead: Some(dead.next_pseudonym_dead),
            r12_find_active_dead: Some(dead.find_active_dead),
            r12_pending_dead: Some(dead.pending_dead),
            r12_detached_dead: Some(dead.detached_dead),
            r12_inherited_ambiguous_dead: Some(dead.inherited_ambiguous_dead),
            r12_retired_sessions_dead: Some(dead.retired_sessions_dead),
            sample_us: Some(lens.sample_us),
            caller_metadata_rows: None,
            caller_metadata_table: None,
            floor_discovery_baseline_kb: lens.baseline_rss_kb,
            floor_staging_bytes: staging,
            floor_ring_bytes: ring,
            self_rss_kb: lens.self_rss_kb,
            self_hwm_kb: lens.self_hwm_kb,
            self_private_dirty_kb: None,
        }
    }

    /// Inventory snapshot: R1-R4, R6, metadata, floor.
    /// R5, R7-R12 are N/A on this path.
    pub(crate) fn for_inventory(elapsed_secs: u64, lens: InventoryLens, ring_bytes: u32) -> Self {
        let (staging, ring) = Self::floor_staging_ring(ring_bytes);
        let (rss, hwm) = self_rss_hwm_kb().unzip();
        let private_dirty = self_private_dirty_kb();
        Self {
            command: "inventory".to_string(),
            elapsed_secs,
            r1_adapter_callers: Some(lens.adapter.callers),
            r1_adapter_incarnations: Some(lens.adapter.incarnations),
            r1_adapter_live_by_pid: Some(lens.adapter.live_by_pid),
            r1_native_exec_exe: Some(lens.native.exec_exe),
            r1_native_exec_pruned: Some(lens.native.exec_pruned),
            r1_native_exec_loss_domains: Some(lens.native.exec_loss_domains),
            r1_native_pair_targets: Some(lens.native.pair_targets),
            r1_native_pair_counts: Some(lens.native.pair_counts),
            r1_native_pair_tombstones: Some(lens.native.pair_tombstones),
            r1_native_pair_totals: Some(lens.native.pair_totals),
            r1_native_pair_folded: Some(lens.native.pair_folded),
            r1_native_pair_fold_lost: Some(lens.native.pair_fold_lost),
            r1_native_pair_fold_lost_overflow: Some(lens.native.pair_fold_lost_overflow),
            r1_native_pair_fold_lost_poisoned: Some(lens.native.pair_fold_lost_poisoned),
            r1_native_preadmission: Some(lens.native.preadmission),
            r1_native_pending_ids: Some(lens.native.pending_ids),
            r1_native_placement_generations: Some(lens.native.placement_generations),
            r1_native_recoveries: Some(lens.native.recoveries),
            r1_native_rendered_callers: Some(lens.native.rendered_callers),
            r1_native_ever_enumerated: Some(lens.native.ever_enumerated),
            r1_native_scan_freshness: Some(lens.native.scan_freshness),
            r1_native_proven_images: Some(lens.native.proven_images),
            r1_native_exe_probe_cache: Some(lens.native.exe_probe_cache),
            r1_native_binder: Some(lens.native.binder),
            r1_ownership: Some(lens.ownership),
            r2_registry_callers: Some(lens.registry.callers),
            r2_registry_retired: Some(lens.registry.retired),
            r2_registry_modules: Some(lens.registry.modules),
            r2_registry_edges: Some(lens.registry.edges),
            r2_modules_by_key: Some(lens.registry.modules_by_key),
            r2_gap_index: Some(lens.registry.gap_index),
            r2_registry_unbound_images: Some(lens.registry.unbound_images),
            r2_registry_unbound_module_images: Some(lens.registry.unbound_module_images),
            r2_registry_unbound_folded: Some(lens.registry.unbound_folded),
            r2_registry_unbound_fold_ring: Some(lens.registry.unbound_fold_ring),
            r2_registry_departed_identities: Some(lens.registry.departed_identities),
            r2_registry_departed_mechs: Some(lens.registry.departed_mechs),
            r3_edge_open: Some(lens.registry.edge.open),
            r3_edge_active: Some(lens.registry.edge.active),
            r3_edge_mechs: Some(lens.registry.edge.mechs),
            r3_edge_pending: Some(lens.registry.edge.pending),
            r3_edge_detached: Some(lens.registry.edge.detached),
            r3_mech_pool_bytes: Some(
                crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT as u64,
            ),
            r3_mech_pool_used_bytes: Some(lens.registry.mech_pool_used_bytes),
            r4_model_sessions: Some(lens.model.sessions),
            r4_model_objects: Some(lens.model.objects),
            r4_model_pending: Some(lens.model.pending),
            r4_pruned_sessions: Some(lens.model.pruned_sessions),
            r4_pruned_objects: Some(lens.model.pruned_objects),
            r4_domains: Some(lens.model.domains),
            r4_instances: Some(lens.model.instances),
            r4_deferred_pending: Some(lens.model.deferred_pending),
            r4_deferred_detached: Some(lens.model.deferred_detached),
            r4_deferred_releases: Some(lens.model.deferred_releases),
            r4_recently_pruned: Some(lens.model.recently_pruned),
            r4_gaps: Some(lens.model.gaps),
            r5_seal_value_bytes: None,
            r6: Some(lens.history.rows),
            r7_param_combos: None,
            r7_attr_types: None,
            r7_by_module: None,
            r7_cgroup_mechanisms: None,
            r7_cgroup_retained_paths: None,
            r8_mechanisms: None,
            r8_templates: None,
            r8_logins: None,
            r8_cgroups: None,
            r8_mech_shapes: None,
            r9_tasks: None,
            exit_gaps: None,
            r10_reduced: None,
            r11_caller_reasons_outer: None,
            r11_caller_reasons_rows: None,
            r11_overflowed: false,
            r11_folded_lines: 0,
            r11_folded_rows: 0,
            r12_open: None,
            r12_active_ops: None,
            r12_next_pseudonym: None,
            r12_find_active: None,
            r12_pending: None,
            r12_detached: None,
            r12_inherited_ambiguous: None,
            r12_retired_sessions: None,
            r10_r12_live_processes: None,
            r10_r12_dead_processes: None,
            r10_reduced_dead: None,
            r12_open_dead: None,
            r12_active_ops_dead: None,
            r12_next_pseudonym_dead: None,
            r12_find_active_dead: None,
            r12_pending_dead: None,
            r12_detached_dead: None,
            r12_inherited_ambiguous_dead: None,
            r12_retired_sessions_dead: None,
            sample_us: None,
            caller_metadata_rows: lens.metadata_rows,
            caller_metadata_table: lens.metadata_table,
            floor_discovery_baseline_kb: lens.baseline_rss_kb,
            floor_staging_bytes: staging,
            floor_ring_bytes: ring,
            self_rss_kb: rss,
            self_hwm_kb: hwm,
            self_private_dirty_kb: private_dirty,
        }
    }
}

/// Emit cadence: first line at 60 s, then every 60 s; the end line is
/// emitted unconditionally by the caller. O(1); the snapshot it gates
/// does the O(structures)/sampled work.
#[derive(Debug)]
pub(crate) struct MemoryCadence {
    start: Instant,
    last_emit: Option<Instant>,
    interval: Duration,
}

impl MemoryCadence {
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            last_emit: None,
            interval: MEMORY_EMIT_INTERVAL,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_interval_for_test(start: Instant, interval: Duration) -> Self {
        Self {
            start,
            last_emit: None,
            interval,
        }
    }

    pub(crate) fn due(&self, now: Instant) -> bool {
        now.duration_since(self.start) >= self.interval
            && self
                .last_emit
                .is_none_or(|last| now.duration_since(last) >= self.interval)
    }

    pub(crate) fn mark(&mut self, now: Instant) {
        self.last_emit = Some(now);
    }

    pub(crate) fn elapsed_secs(&self, now: Instant) -> u64 {
        now.duration_since(self.start).as_secs()
    }
}

/// Split distinct pids into live vs dead by the probe. The caller
/// collects pids straight into a `BTreeSet<u32>` (no intermediate
/// `Vec<ProcessKey>`); several R10/R12 rows (or generations) may name
/// one pid. PID reuse undercounts dead processes (a recycled pid
/// reads live); the B1 exit routing replaces this sample with an
/// incremental split and keeps it as the cross-check. Test-only: the
/// production sample (`semantics::State::memory_sample`) builds its
/// live set inline to reuse it for the dead-row counts.
#[cfg(test)]
pub(crate) fn split_live_dead(pids: &BTreeSet<u32>, probe: &dyn Fn(u32) -> bool) -> (u64, u64) {
    let mut live = 0u64;
    let mut dead = 0u64;
    for pid in pids {
        if probe(*pid) {
            live += 1;
        } else {
            dead += 1;
        }
    }
    (live, dead)
}

/// Best-effort /proc presence probe for the R12 sample.
pub(crate) fn proc_pid_live(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// The capture-start RSS baseline for the floor row, read only when
/// diagnostics are on (Minor 1): the off path pays no
/// `/proc/self/status` read. Bool-gated (like
/// `seal_value_bytes_if_diagnostics`), never env-toggled in tests.
pub(crate) fn baseline_rss_if_diagnostics(on: bool) -> Option<u64> {
    if on {
        self_rss_hwm_kb().map(|(rss, _)| rss)
    } else {
        None
    }
}

/// The observer's own smaps_rollup Private_Dirty in KiB: the soak
/// attribution's ground-truth total, read by the observer itself so
/// no privileged sampler is needed. `None` when
/// `/proc/self/smaps_rollup` is unreadable (never fatal: the
/// counters stand alone).
pub(crate) fn self_private_dirty_kb() -> Option<u64> {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").ok()?;
    for line in rollup.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if key != "Private_Dirty" {
            continue;
        }
        return rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok());
    }
    None
}

/// The observer's own VmRSS/VmHWM in KiB, for the attribution table's
/// floor/residual cross-check. `None` when `/proc/self/status` is
/// unreadable (never fatal: the counters stand alone).
pub(crate) fn self_rss_hwm_kb() -> Option<(u64, u64)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    scopekit_procfs::status::status_rss_hwm_kb(&status)
}

/// R5 estimate: heap bytes of one report section `Value` (envelope or
/// largest section). One node counts `size_of::<Value>()`, strings
/// count their bytes, and map entries carry a node-share allowance. A
/// documented approximation, pinned by the twin below; the seal reports
/// envelope + largest section, never the whole tree. The stdout rescue
/// holds one full compact buffer on top (see
/// `fallback_streamed_report_to_stdout`); R5 pins the healthy bound.
pub(crate) fn json_value_bytes(value: &serde_json::Value) -> u64 {
    const NODE: u64 = 32;
    debug_assert_eq!(NODE as usize, std::mem::size_of::<serde_json::Value>());
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => NODE,
        serde_json::Value::String(s) => NODE + s.len() as u64,
        serde_json::Value::Array(items) => {
            NODE + items.iter().map(|v| 32 + json_value_bytes(v)).sum::<u64>()
        }
        serde_json::Value::Object(map) => {
            NODE + map
                .iter()
                .map(|(k, v)| 64 + k.len() as u64 + json_value_bytes(v))
                .sum::<u64>()
        }
    }
}

/// Emit one snapshot line on stderr (best-effort, like every capture
/// diagnostic: a closed stderr never fails the capture).
pub(crate) fn emit_line(snapshot: &MemorySnapshot) {
    let _ = crate::sink::try_stderr_line(&snapshot.format_line());
}

#[cfg(test)]
mod tests;
