//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/cbom/input.rs

use super::*;

#[derive(Debug, Default)]
pub(in crate::inventory_cbom) struct Unknowns {
    pub callers_unknown_exe: u64,
    pub callers_skipped: u64,
    pub modules_skipped: u64,
    pub modules_invalid_digest: u64,
    pub dangling_edge_refs: u64,
    pub edges_without_mechanisms: u64,
    pub mechanisms_unnamed: u64,
    pub mechanisms_unknown_primitive: u64,
    /// Observed-use mechanism rows dropped for a missing or
    /// non-numeric mechanism id, summed over live, folded and
    /// profile rows.
    pub mechanisms_skipped_invalid_id: u64,
    /// Token rows skipped as malformed (missing module/caller or
    /// missing slot/identity attributes).
    pub tokens_skipped: u64,
    /// Mechanism-limit rows with a valid id skipped as malformed
    /// (missing module/caller or missing bounds/slot). Rows with a
    /// bad id count as invalid-id skips instead.
    pub mechanism_limits_skipped: u64,
    /// Live and folded instance rows skipped for missing keys.
    pub instances_skipped: u64,
    /// Key-operation rows skipped for missing object/instance keys.
    pub key_operations_skipped: u64,
    /// Object rows skipped for a missing or non-numeric object id.
    pub objects_skipped_invalid_id: u64,
    pub keys_unknown_size: u64,
    pub keys_unknown_type: u64,
    pub keys_unjoinable: u64,
    pub objects_skipped_non_key: u64,
    /// Folded identities past the per-module/run-wide bounds, summed.
    pub departed_identities_dropped: u64,
    /// Modules whose folded identity list saturated, counted.
    pub departed_identities_saturated: u64,
    /// Folded instance join keys past the per-module/run-wide bounds,
    /// summed.
    pub departed_folded_instances_dropped: u64,
    /// Modules whose folded-instance list saturated, counted.
    pub departed_folded_instances_saturated: u64,
    /// Folded mechanism rows past the bounds, with their calls/errors.
    pub departed_mechs_overflow: u64,
    pub departed_mechs_overflow_calls: u64,
    pub departed_mechs_overflow_errors: u64,
    /// Modules whose folded app-to-mechanism pairs stay unlinked: the
    /// fold keeps per-module totals, not caller x mechanism pairs.
    pub departed_links_withheld: u64,
}

#[derive(Debug)]
pub(in crate::inventory_cbom) struct Application {
    pub path: String,
    pub incarnations: u64,
    /// Incarnations rejoined from `departed_use` aggregates (0 for
    /// live-only applications); part of `incarnations`.
    pub departed_incarnations: u64,
    pub lifecycles: Vec<String>,
    pub bom_ref: String,
}

#[derive(Debug)]
pub(in crate::inventory_cbom) struct Provider {
    pub name: String,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
    pub admission: Option<String>,
    pub lifecycle: Option<String>,
    pub device: Option<String>,
    pub inode: Option<u64>,
    pub endpoints: Option<u64>,
    /// Task 7 `CK_INFO.manufacturerID`: `None` without a completed
    /// `C_GetInfo` or when the field was refused (non-UTF8).
    pub supplier: Option<String>,
    /// Task 7 `<library major>.<library minor>`, when published.
    pub library_version: Option<String>,
    pub bom_ref: String,
}

/// Volatile PIN-state bits in `CK_TOKEN_INFO.flags`: one wrong PIN
/// flips `CKF_USER_PIN_COUNT_LOW`, a lock flips its lock bit. Masked
/// out of the device dedup key only — the full flags still publish
/// on the component — so the same physical token never projects two
/// devices across PIN attempts.
pub(super) const TOKEN_PIN_STATE_MASK: u64 = 0x00ff_0000;

/// Dedup key for Task 7 token devices: one device per (module,
/// slot, token identity).
pub(super) type TokenIdentityKey = (
    String,
    u64,
    Option<String>,
    Option<String>,
    String,
    String,
    u64,
    u64,
    u64,
);

/// One Task 7 per-(module, caller, slot) token row: manufacturer,
/// model, versions, flags and PIN lengths. Serials, labels, session
/// counts, memory sizes and clock readings never reach this struct
/// (no such key exists in the section contract).
#[derive(Debug)]
pub(in crate::inventory_cbom) struct TokenDevice {
    pub name: String,
    pub hardware: String,
    pub firmware: String,
    pub flags: u64,
    pub pin_min_len: u64,
    pub pin_max_len: u64,
    pub slot: u64,
    pub bom_ref: String,
}

/// One Task 7 per-(module, caller, slot) mechanism-limit reporter.
#[derive(Debug, Clone)]
pub(in crate::inventory_cbom) struct MechanismLimit {
    pub module: String,
    pub caller: String,
    pub slot: u64,
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
}

#[derive(Debug)]
pub(in crate::inventory_cbom) struct Mechanism {
    pub id: u64,
    pub name: Option<String>,
    pub calls: u64,
    pub errors: u64,
    pub operations: Vec<String>,
    pub functions: Vec<String>,
    pub returns: Vec<String>,
    pub rows: u64,
    /// Task 7 per-reporter limits for this mechanism id.
    pub limits: Vec<MechanismLimit>,
    /// True when no edge/profile row claimed this id: the component
    /// is minted from provider-reported limits alone.
    pub limit_only: bool,
    pub bom_ref: String,
}

#[derive(Debug)]
pub(in crate::inventory_cbom) struct KeyObject {
    pub object: u64,
    pub label: Option<String>,
    pub key_type: Option<u64>,
    pub class: Option<u64>,
    pub size_bits: Option<u64>,
    pub curve: Option<String>,
    pub token: Option<u64>,
    pub creation: Option<String>,
    pub references: u64,
    pub bom_ref: String,
}

/// Per-slot sources of qualified established facts (K4
/// provenance): query answers, creation-success promotions, and
/// unrecorded (null/absent — pre-v6 inputs by construction).
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::inventory_cbom) struct ProvenanceTallies {
    pub(in crate::inventory_cbom) query: u64,
    pub(in crate::inventory_cbom) creation_success: u64,
    pub(in crate::inventory_cbom) unrecorded: u64,
}

impl ProvenanceTallies {
    pub(super) fn tally(&mut self, source: EstablishedSource) {
        match source {
            EstablishedSource::Query => self.query += 1,
            EstablishedSource::CreationSuccess => self.creation_success += 1,
            EstablishedSource::Unrecorded => self.unrecorded += 1,
        }
    }
}

/// One qualified slot's recorded source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EstablishedSource {
    Query,
    CreationSuccess,
    Unrecorded,
}

/// The recorded source of one qualified (`status == "value"`)
/// established slot, or `None` when the slot does not qualify.
/// Qualification ignores the source (K4: creation-success facts
/// qualify exactly like queries); the source only feeds tallies.
pub(super) fn qualified_source(block: Option<&Value>, slot: &str) -> Option<EstablishedSource> {
    let field = block?.get(slot)?;
    if field.get("status").and_then(str_of) != Some("value") {
        return None;
    }
    Some(match field.get("source").and_then(str_of) {
        Some("query") => EstablishedSource::Query,
        Some("creation_success") => EstablishedSource::CreationSuccess,
        _ => EstablishedSource::Unrecorded,
    })
}

#[derive(Debug, Default)]
pub(in crate::inventory_cbom) struct Projection {
    pub source_schema: String,
    pub scope_note: Option<String>,
    pub window_note: Option<String>,
    pub passes: Option<u64>,
    pub gap_count: u64,
    pub gaps_suppressed: u64,
    pub gap_subjects: Vec<String>,
    pub object_observations: String,
    pub profile_note: Option<String>,
    pub completeness: Option<String>,
    /// Set when mechanism calls came from more than one provider: the
    /// per-mechanism call counts are sums over all of them.
    pub calls_note: Option<&'static str>,
    pub applications: Vec<Application>,
    pub providers: Vec<Provider>,
    pub mechanisms: Vec<Mechanism>,
    pub keys: Vec<KeyObject>,
    /// Task 7 token devices, in input row order.
    pub tokens: Vec<TokenDevice>,
    /// Proven joins only: (from `bom_ref`, to `bom_ref`).
    pub dependencies: Vec<(String, String)>,
    pub unknowns: Unknowns,
    pub provenance: ProvenanceTallies,
}
