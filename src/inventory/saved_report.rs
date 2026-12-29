//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Reading back the reports p11scope saved: the one reader of `inventory diff`
//! and `inventory cbom`.
//!
//! A report is read whole under fixed limits or refused: there is one current
//! version of each document and section, every reference resolves, a field
//! that is read has its type, and nothing is skipped. Fields p11scope does not
//! read are bounded and ignored.
//!
//! What it takes from the rest of the application: the schema names and the
//! quoting of a foreign one (`render`), the two section version numbers, the
//! label lists (`semantics_edge`, `caller_registry`) and the reason codes of
//! the model crate. What it offers: [`read_inventory`], [`read_report`] and
//! the limits for the help text.

use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::fs::File;
use std::path::Path;

use crate::render::{
    SCHEMA_INVENTORY_V1, SCHEMA_PROFILE_V3, SCHEMA_PROFILE_V3_METRICS, escape_controls,
    render_found_schema,
};

#[path = "saved_report/bounded.rs"]
mod bounded;
#[path = "saved_report/inventory.rs"]
mod inventory;
#[path = "saved_report/object.rs"]
mod object;
#[path = "saved_report/profile.rs"]
mod profile;
#[path = "saved_report/sections.rs"]
mod sections;
#[path = "saved_report/types.rs"]
mod types;

#[cfg(test)]
pub(crate) use bounded::rustsec_2026_0650_probe;
pub(crate) use bounded::{
    DEFAULT_INPUT_BYTES, DEFAULT_INPUT_DEPTH, DEFAULT_INPUT_NODES, DEFAULT_INPUT_ROWS,
    DEFAULT_INPUT_STRING_BYTES, InputLimits,
};
// The rows it hands out.
pub(crate) use types::{
    ActiveOperation, Admission, AdmissionChange, Attach, Budget, Budgets, Caller, Clock, Counters,
    Coverage, CryptoFacts, DepartedEntries, DepartedIdentity, DepartedInstances, DepartedMapping,
    DepartedMech, DepartedOperations, DepartedSettled, DepartedSources, DepartedUse, Edge, Entries,
    Established, EstablishedSource, Exe, Gap, Image, Instance, KeyObjectRow, Label, Lifecycle,
    LoadedSnapshot, Mapping, Mechanism, MechanismEvidence, MechanismLimitRow, Module,
    NativeWitnesses, ObjectSection, Observation, OperationEvidence, Operations, PidNamespace,
    Placement, Preadmission, ProfileMechanism, ProfileModule, ProviderInfo, ProviderRows, Refusal,
    RetainedHistory, Return, SavedInventory, SavedProfile, SavedReport, SemanticBudget,
    SemanticEdge, Snapshot, TokenRow, UnboundExe, UnboundPid, UnboundUse,
};

#[derive(Debug)]
pub(crate) struct Loaded<T> {
    pub content: T,
    /// The open file that was read, held so that no output replaces it.
    pub source: File,
}

/// One saved inventory; any other document is refused.
pub(crate) fn read_inventory(path: &Path) -> Result<Loaded<Snapshot>> {
    read_inventory_with_limits(path, InputLimits::default())
}

fn read_inventory_with_limits(path: &Path, limits: InputLimits) -> Result<Loaded<Snapshot>> {
    let (value, source) = bounded::read_bounded_value(path, limits)?;
    let content = inventory_from(&value, limits).map_err(|e| named(path, e))?;
    Ok(Loaded {
        content: content.snapshot,
        source,
    })
}

/// A saved inventory or profile.
pub(crate) fn read_report(path: &Path) -> Result<Loaded<SavedReport>> {
    let limits = InputLimits::default();
    let (value, source) = bounded::read_bounded_value(path, limits)?;
    let content = report_from(&value, limits).map_err(|e| match e {
        Refusal::Schema(error) => error,
        Refusal::Content(error) => named(path, error),
    })?;
    Ok(Loaded { content, source })
}

fn named(path: &Path, error: anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "inventory input {}: {error:#}",
        escape_controls(&path.to_string_lossy())
    )
}

fn inventory_from(value: &Value, limits: InputLimits) -> Result<SavedInventory> {
    ensure!(value.is_object(), "root: expected object");
    let schema = value
        .get("schema")
        .context("root.schema: missing required field")?
        .as_str()
        .context("root.schema: expected string")?;
    ensure!(
        schema == SCHEMA_INVENTORY_V1,
        "root.schema: unsupported schema {}; {}",
        render_found_schema(schema),
        // Profiles convert through `inventory cbom`; metrics output has no
        // inventory rows at all.
        if schema == SCHEMA_PROFILE_V3_METRICS {
            "metrics output has no inventory rows; capture an inventory for each side instead"
        } else {
            "inventory diff compares inventories; use `inventory cbom` for profiles"
        },
    );
    bounded::count_rows(value, limits)?;
    inventory::convert(value)
}

/// A wrong kind of document is not the file's damage: it is told without the
/// reader's prefix.
enum Refusal {
    Schema(anyhow::Error),
    Content(anyhow::Error),
}

fn report_from(value: &Value, limits: InputLimits) -> Result<SavedReport, Refusal> {
    let schema = value
        .get("schema")
        .and_then(Value::as_str)
        .context("CBOM input has no schema string")
        .map_err(Refusal::Schema)?;
    match schema {
        SCHEMA_INVENTORY_V1 => bounded::count_rows(value, limits)
            .and_then(|()| inventory::convert(value))
            .map(|saved| SavedReport::Inventory(Box::new(saved)))
            .map_err(Refusal::Content),
        SCHEMA_PROFILE_V3 => bounded::count_rows(value, limits)
            .and_then(|()| profile::convert(value))
            .map(SavedReport::Profile)
            .map_err(Refusal::Content),
        SCHEMA_PROFILE_V3_METRICS => Err(Refusal::Schema(anyhow::anyhow!(
            "unsupported CBOM input schema: {SCHEMA_PROFILE_V3_METRICS}: metrics output has no mechanism rows; capture without `--mode metrics`"
        ))),
        other => Err(Refusal::Schema(anyhow::anyhow!(
            "unsupported CBOM input schema: {}",
            render_found_schema(other)
        ))),
    }
}

// Entry points for tests: the same reader over bytes, or under small limits.

#[cfg(test)]
pub(crate) fn read_with_limits(path: &Path, limits: InputLimits) -> Result<Loaded<Snapshot>> {
    read_inventory_with_limits(path, limits)
}
#[cfg(test)]
pub(crate) fn parse_snapshot(bytes: &[u8]) -> Result<Snapshot> {
    parse_with_limits(bytes, InputLimits::default())
}
#[cfg(test)]
pub(crate) fn parse_with_limits(bytes: &[u8], limits: InputLimits) -> Result<Snapshot> {
    let value = bounded::parse_bounded_value(bytes, limits)?;
    inventory_from(&value, limits).map(|saved| saved.snapshot)
}
#[cfg(test)]
pub(crate) fn parse_report_with_limits(bytes: &[u8], limits: InputLimits) -> Result<SavedReport> {
    let value = bounded::parse_bounded_value(bytes, limits)?;
    report_from(&value, limits).map_err(|e| match e {
        Refusal::Schema(error) | Refusal::Content(error) => error,
    })
}
#[cfg(test)]
pub(crate) use bounded::read_bounded;
