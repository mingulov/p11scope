//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/provider_info.rs

use super::*;

pub(super) fn refused_string_json(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    value: &Option<String>,
    reason: &Option<&'static str>,
) {
    map.insert(
        key.to_string(),
        value
            .clone()
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null),
    );
    if let Some(reason) = reason {
        map.insert(
            format!("{key}_reason"),
            serde_json::Value::String((*reason).to_string()),
        );
    }
}

/// `modules[].provider_info` JSON (section version 8).
pub(crate) fn provider_info_json(info: &ProviderInfo) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "cryptoki_major".to_string(),
        serde_json::Value::from(info.cryptoki_major),
    );
    map.insert(
        "cryptoki_minor".to_string(),
        serde_json::Value::from(info.cryptoki_minor),
    );
    refused_string_json(
        &mut map,
        "manufacturer",
        &info.manufacturer,
        &info.manufacturer_reason,
    );
    refused_string_json(
        &mut map,
        "description",
        &info.description,
        &info.description_reason,
    );
    map.insert("flags".to_string(), serde_json::Value::from(info.flags));
    map.insert(
        "library_major".to_string(),
        serde_json::Value::from(info.library_major),
    );
    map.insert(
        "library_minor".to_string(),
        serde_json::Value::from(info.library_minor),
    );
    serde_json::Value::Object(map)
}

pub(super) fn token_row_json(row: &TokenRow) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "module".to_string(),
        serde_json::Value::from(row.module.label()),
    );
    map.insert(
        "caller".to_string(),
        serde_json::Value::from(row.caller.label()),
    );
    map.insert("slot".to_string(), serde_json::Value::from(row.slot));
    refused_string_json(
        &mut map,
        "manufacturer",
        &row.manufacturer,
        &row.manufacturer_reason,
    );
    refused_string_json(&mut map, "model", &row.model, &row.model_reason);
    map.insert(
        "hardware_major".to_string(),
        serde_json::Value::from(row.hardware_major),
    );
    map.insert(
        "hardware_minor".to_string(),
        serde_json::Value::from(row.hardware_minor),
    );
    map.insert(
        "firmware_major".to_string(),
        serde_json::Value::from(row.firmware_major),
    );
    map.insert(
        "firmware_minor".to_string(),
        serde_json::Value::from(row.firmware_minor),
    );
    map.insert("flags".to_string(), serde_json::Value::from(row.flags));
    map.insert(
        "pin_min_len".to_string(),
        serde_json::Value::from(row.pin_min_len),
    );
    map.insert(
        "pin_max_len".to_string(),
        serde_json::Value::from(row.pin_max_len),
    );
    map.insert(
        "completions".to_string(),
        serde_json::Value::from(row.completions),
    );
    map.insert("changes".to_string(), serde_json::Value::from(row.changes));
    if let Some(instance) = row.instance {
        map.insert(
            "instance".to_string(),
            serde_json::Value::from(instance.label()),
        );
    }
    serde_json::Value::Object(map)
}

pub(super) fn mechanism_row_json(row: &MechanismRow) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "module".to_string(),
        serde_json::Value::from(row.module.label()),
    );
    map.insert(
        "caller".to_string(),
        serde_json::Value::from(row.caller.label()),
    );
    map.insert("slot".to_string(), serde_json::Value::from(row.slot));
    map.insert(
        "mechanism".to_string(),
        serde_json::Value::from(row.mechanism),
    );
    map.insert(
        "min_key_size".to_string(),
        serde_json::Value::from(row.min_key_size),
    );
    map.insert(
        "max_key_size".to_string(),
        serde_json::Value::from(row.max_key_size),
    );
    map.insert("flags".to_string(), serde_json::Value::from(row.flags));
    map.insert(
        "completions".to_string(),
        serde_json::Value::from(row.completions),
    );
    map.insert("changes".to_string(), serde_json::Value::from(row.changes));
    if let Some(instance) = row.instance {
        map.insert(
            "instance".to_string(),
            serde_json::Value::from(instance.label()),
        );
    }
    serde_json::Value::Object(map)
}

/// Top-level `provider_observations` JSON (section version 8).
pub(crate) fn provider_observations_json(observations: &ProviderObservations) -> serde_json::Value {
    let mut gaps = Vec::new();
    for (reason, count) in observations.gaps.ordered() {
        if count > 0 {
            gaps.push(serde_json::json!({"reason": reason, "count": count}));
        }
    }
    serde_json::json!({
        "version": PROVIDER_OBSERVATIONS_VERSION,
        "tokens": observations.tokens.iter().map(token_row_json).collect::<Vec<_>>(),
        "mechanisms": observations.mechanisms.iter().map(mechanism_row_json).collect::<Vec<_>>(),
        "gaps": gaps,
    })
}
