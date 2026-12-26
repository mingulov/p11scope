//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/cbom/input.rs

use super::*;

pub(super) fn str_of(value: &Value) -> Option<&str> {
    value.as_str()
}

pub(super) fn u64_of(value: &Value) -> Option<u64> {
    value.as_u64()
}

/// `<major>.<minor>` dotted version from two numeric keys.
pub(super) fn dotted_version(row: &Value, major: &str, minor: &str) -> Option<String> {
    let major = row.get(major).and_then(u64_of)?;
    let minor = row.get(minor).and_then(u64_of)?;
    Some(format!("{major}.{minor}"))
}

/// Combined converted-row count, under the shared per-input row bound.
/// Top-level row arrays plus nested mechanism and key rows; unknown
/// additive subtrees are bounded by the parse, never converted.
pub(super) fn count_rows(value: &Value, limits: InputLimits) -> Result<()> {
    let mut rows = 0usize;
    let mut add = |count: usize| -> Result<()> {
        rows = rows
            .checked_add(count)
            .context("inventory row limit overflow")?;
        Ok(())
    };
    for key in [
        "callers",
        "modules",
        "edges",
        "semantic_edges",
        "instances",
        "mechanisms",
        "gaps",
        "functions",
    ] {
        add(value
            .get(key)
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0))?;
    }
    for edge in arr_of(value, "edges")
        .into_iter()
        .chain(arr_of(value, "semantic_edges"))
    {
        add(edge
            .get("mechanisms")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0))?;
    }
    // Folded rows convert like live rows, so they count the same way.
    for module in arr_of(value, "modules") {
        let Some(departed) = module.get("departed_use") else {
            continue;
        };
        for key in ["identities", "mechanisms", "folded_instances"] {
            add(departed
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0))?;
        }
    }
    if let Some(section) = value.get("object_observations") {
        for key in [
            "sessions",
            "objects",
            "key_operations",
            "unknown_key_operations",
        ] {
            add(section
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0))?;
        }
    }
    if let Some(section) = value.get("provider_observations") {
        for key in ["tokens", "mechanisms"] {
            add(section
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0))?;
        }
    }
    ensure!(
        rows <= limits.rows,
        "inventory row limit exceeded ({})",
        limits.rows
    );
    Ok(())
}

pub(super) fn arr_of<'a>(value: &'a Value, key: &str) -> Vec<&'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| items.iter().collect())
        .unwrap_or_default()
}

pub(super) fn accumulate_departed_overflow(
    unknowns: &mut Unknowns,
    departed: &serde_json::Map<String, Value>,
) {
    if let Some(overflow) = departed
        .get("mechanisms_overflow")
        .and_then(Value::as_object)
    {
        unknowns.departed_mechs_overflow = unknowns
            .departed_mechs_overflow
            .saturating_add(overflow.get("mechs").and_then(u64_of).unwrap_or(0));
        unknowns.departed_mechs_overflow_calls = unknowns
            .departed_mechs_overflow_calls
            .saturating_add(overflow.get("calls").and_then(u64_of).unwrap_or(0));
        unknowns.departed_mechs_overflow_errors = unknowns
            .departed_mechs_overflow_errors
            .saturating_add(overflow.get("errors").and_then(u64_of).unwrap_or(0));
    }
}

pub(in crate::inventory_cbom) fn join_bounded(items: &BTreeSet<String>, limit: usize) -> String {
    let mut parts: Vec<String> = items.iter().take(limit).cloned().collect();
    if items.len() > limit {
        parts.push(format!("+{} more", items.len() - limit));
    }
    parts.join(",")
}

pub(super) fn convert_value(value: &Value, limits: InputLimits) -> Result<Projection> {
    let schema = value
        .get("schema")
        .and_then(str_of)
        .context("CBOM input has no schema string")?;
    match schema {
        SCHEMA_INVENTORY_V1 => {
            crate::inventory_diff::input::count_inventory_rows(value, limits)?;
            convert_inventory(value)
        }
        SCHEMA_PROFILE_V3 | SCHEMA_PROFILE_V2 => {
            count_rows(value, limits)?;
            convert_profile(value, schema)
        }
        SCHEMA_PROFILE_V3_METRICS => anyhow::bail!(
            "unsupported CBOM input schema: {SCHEMA_PROFILE_V3_METRICS}: metrics output has no mechanism rows; capture without `--mode metrics`"
        ),
        other => anyhow::bail!(
            "unsupported CBOM input schema: {}",
            crate::render::render_found_schema(other)
        ),
    }
}
