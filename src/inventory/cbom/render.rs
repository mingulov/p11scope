//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CycloneDX 1.6 document and text views for a CBOM projection.
//!
//! The JSON document is complete; text views cap their named lists and
//! degrade unknown details to named notes instead of stopping.

use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::classify::classify;
use super::input::{JOIN_LIMIT, MechanismLimit, Projection, TEXT_LIST_LIMIT, join_bounded};
use crate::render::escape_controls;

#[path = "render/text.rs"]
mod text;
pub(in crate::inventory_cbom) use text::*;

/// Task 7 per-reporter limit properties, capped at 16 reporters per
/// mechanism id (spec §17.5).
const LIMIT_REPORTERS: usize = 16;

pub(super) fn render_json(projection: &Projection) -> Value {
    let mut document = Map::new();
    document.insert(
        "bomFormat".to_string(),
        Value::String("CycloneDX".to_string()),
    );
    document.insert("specVersion".to_string(), Value::String("1.6".to_string()));
    document.insert("metadata".to_string(), render_metadata(projection));
    document.insert(
        "components".to_string(),
        Value::Array(render_components(projection)),
    );
    document.insert(
        "dependencies".to_string(),
        Value::Array(render_dependencies(projection)),
    );
    Value::Object(document)
}

fn prop(name: &str, value: String) -> Value {
    Value::Object(Map::from_iter([
        ("name".to_string(), Value::String(name.to_string())),
        ("value".to_string(), Value::String(value)),
    ]))
}

/// Task 7 per-reporter limit properties for one mechanism id: plain
/// names for exactly one reporter, `p11scope:slot-<slot>:` suffixed
/// names beyond that. Reporters past the 16 cap and reporters
/// colliding on a slot suffix report nothing; both set
/// `p11scope:slot-limits-truncated` instead of merging.
fn limit_properties(reporters: &[MechanismLimit]) -> Vec<Value> {
    if reporters.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<&MechanismLimit> = reporters.iter().collect();
    ordered.sort_by(|left, right| {
        (&left.module, left.slot, &left.caller).cmp(&(&right.module, right.slot, &right.caller))
    });
    if ordered.len() == 1 {
        let reporter = ordered[0];
        return vec![
            prop("p11scope:min-key-size", reporter.min_key_size.to_string()),
            prop("p11scope:max-key-size", reporter.max_key_size.to_string()),
            prop("p11scope:mechanism-flags", reporter.flags.to_string()),
            prop("p11scope:mechanism-hw", hw_label(reporter.flags)),
        ];
    }
    let mut properties = Vec::new();
    let mut seen_slots = BTreeSet::new();
    let mut truncated = ordered.len() > LIMIT_REPORTERS;
    for reporter in ordered.into_iter().take(LIMIT_REPORTERS) {
        if !seen_slots.insert(reporter.slot) {
            truncated = true;
            continue;
        }
        let prefix = format!("p11scope:slot-{}:", reporter.slot);
        properties.push(prop(
            &format!("{prefix}min-key-size"),
            reporter.min_key_size.to_string(),
        ));
        properties.push(prop(
            &format!("{prefix}max-key-size"),
            reporter.max_key_size.to_string(),
        ));
        properties.push(prop(
            &format!("{prefix}mechanism-flags"),
            reporter.flags.to_string(),
        ));
        properties.push(prop(
            &format!("{prefix}mechanism-hw"),
            hw_label(reporter.flags),
        ));
    }
    if truncated {
        properties.push(prop("p11scope:slot-limits-truncated", "true".to_string()));
    }
    properties
}

/// `CKF_HW` (bit 0) of a `CK_MECHANISM_INFO` flags word.
fn hw_label(flags: u64) -> String {
    if flags & 1 == 1 {
        "true".to_string()
    } else {
        "false".to_string()
    }
}

fn render_metadata(projection: &Projection) -> Value {
    let tool = Value::Object(Map::from_iter([
        ("type".to_string(), Value::String("application".to_string())),
        ("name".to_string(), Value::String("p11scope".to_string())),
        (
            "version".to_string(),
            Value::String(env!("CARGO_PKG_VERSION").to_string()),
        ),
    ]));
    let mut properties = vec![prop(
        "p11scope:source_schema",
        projection.source_schema.clone(),
    )];
    if let Some(scope) = &projection.scope_note {
        properties.push(prop("p11scope:scope", scope.clone()));
    }
    if let Some(window) = &projection.window_note {
        properties.push(prop("p11scope:window", window.clone()));
    }
    if let Some(passes) = projection.passes {
        properties.push(prop("p11scope:passes", passes.to_string()));
    }
    if let Some(completeness) = &projection.completeness {
        properties.push(prop("p11scope:completeness", completeness.clone()));
    }
    properties.push(prop(
        "p11scope:source_gaps",
        projection.gap_count.to_string(),
    ));
    properties.push(prop(
        "p11scope:established_source_query",
        projection.provenance.query.to_string(),
    ));
    properties.push(prop(
        "p11scope:established_source_creation_success",
        projection.provenance.creation_success.to_string(),
    ));
    properties.push(prop(
        "p11scope:established_source_unrecorded",
        projection.provenance.unrecorded.to_string(),
    ));
    if projection.gaps_suppressed > 0 {
        properties.push(prop(
            "p11scope:gaps_suppressed",
            projection.gaps_suppressed.to_string(),
        ));
    }
    if !projection.gap_subjects.is_empty() {
        let subjects: BTreeSet<String> = projection.gap_subjects.iter().cloned().collect();
        properties.push(prop(
            "p11scope:gap_subjects",
            join_bounded(&subjects, JOIN_LIMIT),
        ));
    }
    properties.push(prop(
        "p11scope:object_observations",
        projection.object_observations.clone(),
    ));
    if let Some(note) = &projection.profile_note {
        properties.push(prop("p11scope:profile_note", note.clone()));
    }
    if let Some(note) = projection.calls_note {
        properties.push(prop("p11scope:calls_note", note.to_string()));
    }
    let unknowns = &projection.unknowns;
    for (name, count) in [
        (
            "p11scope:applications",
            projection.applications.len() as u64,
        ),
        ("p11scope:providers", projection.providers.len() as u64),
        ("p11scope:algorithms", projection.mechanisms.len() as u64),
        ("p11scope:keys", projection.keys.len() as u64),
        ("p11scope:callers_unknown_exe", unknowns.callers_unknown_exe),
        ("p11scope:mechanisms_unnamed", unknowns.mechanisms_unnamed),
        (
            "p11scope:mechanisms_unknown_primitive",
            unknowns.mechanisms_unknown_primitive,
        ),
        ("p11scope:keys_unknown_size", unknowns.keys_unknown_size),
        ("p11scope:keys_unknown_type", unknowns.keys_unknown_type),
    ] {
        properties.push(prop(name, count.to_string()));
    }
    // Departed-fold bounds ride only when nonzero, so inputs without
    // a fold render byte-identically to before.
    for (name, count) in [
        (
            "p11scope:departed_identities_dropped",
            unknowns.departed_identities_dropped,
        ),
        (
            "p11scope:departed_identities_saturated",
            unknowns.departed_identities_saturated,
        ),
        (
            "p11scope:departed_folded_instances_dropped",
            unknowns.departed_folded_instances_dropped,
        ),
        (
            "p11scope:departed_folded_instances_saturated",
            unknowns.departed_folded_instances_saturated,
        ),
        (
            "p11scope:departed_mech_overflow",
            unknowns.departed_mechs_overflow,
        ),
        (
            "p11scope:departed_mech_overflow_calls",
            unknowns.departed_mechs_overflow_calls,
        ),
        (
            "p11scope:departed_mech_overflow_errors",
            unknowns.departed_mechs_overflow_errors,
        ),
        (
            "p11scope:departed_links_withheld",
            unknowns.departed_links_withheld,
        ),
        (
            "p11scope:mechanisms_skipped_invalid_id",
            unknowns.mechanisms_skipped_invalid_id,
        ),
        ("p11scope:tokens_skipped", unknowns.tokens_skipped),
        (
            "p11scope:mechanism_limits_skipped",
            unknowns.mechanism_limits_skipped,
        ),
        ("p11scope:instances_skipped", unknowns.instances_skipped),
        (
            "p11scope:key_operations_skipped",
            unknowns.key_operations_skipped,
        ),
        (
            "p11scope:objects_skipped_invalid_id",
            unknowns.objects_skipped_invalid_id,
        ),
    ] {
        if count > 0 {
            properties.push(prop(name, count.to_string()));
        }
    }
    Value::Object(Map::from_iter([
        (
            "tools".to_string(),
            Value::Object(Map::from_iter([(
                "components".to_string(),
                Value::Array(vec![tool]),
            )])),
        ),
        ("properties".to_string(), Value::Array(properties)),
    ]))
}

fn render_components(projection: &Projection) -> Vec<Value> {
    let mut components = Vec::new();
    for app in &projection.applications {
        let mut properties = vec![prop("p11scope:incarnations", app.incarnations.to_string())];
        if app.departed_incarnations > 0 {
            properties.push(prop(
                "p11scope:departed_incarnations",
                app.departed_incarnations.to_string(),
            ));
        }
        if !app.lifecycles.is_empty() {
            properties.push(prop("p11scope:lifecycle", app.lifecycles.join(",")));
        }
        components.push(Value::Object(Map::from_iter([
            ("bom-ref".to_string(), Value::String(app.bom_ref.clone())),
            ("type".to_string(), Value::String("application".to_string())),
            ("name".to_string(), Value::String(app.path.clone())),
            (
                "description".to_string(),
                Value::String(
                    "Application observed with provider mappings in this capture; one component per distinct executable path."
                        .to_string(),
                ),
            ),
            ("properties".to_string(), Value::Array(properties)),
        ])));
    }
    for provider in &projection.providers {
        let mut properties = Vec::new();
        if let Some(admission) = &provider.admission {
            properties.push(prop("p11scope:admission", admission.clone()));
        }
        if let Some(lifecycle) = &provider.lifecycle {
            properties.push(prop("p11scope:lifecycle", lifecycle.clone()));
        }
        if let Some(device) = &provider.device {
            properties.push(prop("p11scope:device", device.clone()));
        }
        if let Some(inode) = provider.inode {
            properties.push(prop("p11scope:inode", inode.to_string()));
        }
        if let Some(endpoints) = provider.endpoints {
            properties.push(prop("p11scope:endpoints", endpoints.to_string()));
        }
        if let Some(build_id) = &provider.build_id {
            properties.push(prop("p11scope:build_id", build_id.clone()));
        }
        let mut component = Map::from_iter([
            (
                "bom-ref".to_string(),
                Value::String(provider.bom_ref.clone()),
            ),
            ("type".to_string(), Value::String("library".to_string())),
            ("name".to_string(), Value::String(provider.name.clone())),
            (
                "description".to_string(),
                Value::String(
                    "Provider module file observed mapped in this capture; mapping is not evidence of calls."
                        .to_string(),
                ),
            ),
            ("properties".to_string(), Value::Array(properties)),
        ]);
        if let Some(sha256) = &provider.sha256 {
            component.insert(
                "hashes".to_string(),
                Value::Array(vec![Value::Object(Map::from_iter([
                    ("alg".to_string(), Value::String("SHA-256".to_string())),
                    ("content".to_string(), Value::String(sha256.clone())),
                ]))]),
            );
        }
        // Task 7: the library keeps its name and gains the
        // OrganizationalEntity supplier object plus the version.
        if let Some(supplier) = &provider.supplier {
            component.insert(
                "supplier".to_string(),
                Value::Object(Map::from_iter([(
                    "name".to_string(),
                    Value::String(supplier.clone()),
                )])),
            );
        }
        if let Some(version) = &provider.library_version {
            component.insert("version".to_string(), Value::String(version.clone()));
        }
        components.push(Value::Object(component));
    }
    for token in &projection.tokens {
        components.push(Value::Object(Map::from_iter([
            ("bom-ref".to_string(), Value::String(token.bom_ref.clone())),
            ("type".to_string(), Value::String("device".to_string())),
            ("name".to_string(), Value::String(token.name.clone())),
            (
                "description".to_string(),
                Value::String(
                    "Token observed in application calls; only manufacturer, model, versions, flags and PIN lengths are published."
                        .to_string(),
                ),
            ),
            (
                "properties".to_string(),
                Value::Array(vec![
                    prop("p11scope:slot", token.slot.to_string()),
                    prop("p11scope:hardware-version", token.hardware.clone()),
                    prop("p11scope:firmware-version", token.firmware.clone()),
                    prop("p11scope:token-flags", token.flags.to_string()),
                    prop("p11scope:pin-min-len", token.pin_min_len.to_string()),
                    prop("p11scope:pin-max-len", token.pin_max_len.to_string()),
                ]),
            ),
        ])));
    }
    for mechanism in &projection.mechanisms {
        let classified = classify(
            mechanism.name.as_deref().unwrap_or(""),
            &mechanism.operations,
        );
        let mut algorithm = Map::new();
        if let Some(primitive) = classified.primitive {
            algorithm.insert(
                "primitive".to_string(),
                Value::String(primitive.to_string()),
            );
        }
        if let Some(mode) = classified.mode {
            algorithm.insert("mode".to_string(), Value::String(mode.to_string()));
        }
        if let Some(padding) = classified.padding {
            algorithm.insert("padding".to_string(), Value::String(padding.to_string()));
        }
        if !classified.functions.is_empty() {
            algorithm.insert(
                "cryptoFunctions".to_string(),
                Value::Array(
                    classified
                        .functions
                        .iter()
                        .map(|function| Value::String((*function).to_string()))
                        .collect(),
                ),
            );
        }
        let operations: BTreeSet<String> = mechanism.operations.iter().cloned().collect();
        let functions: BTreeSet<String> = mechanism.functions.iter().cloned().collect();
        let returns: BTreeSet<String> = mechanism.returns.iter().cloned().collect();
        let mut properties = vec![
            prop("p11scope:mechanism_id", mechanism.id.to_string()),
            prop("p11scope:mechanism_hex", format!("0x{:x}", mechanism.id)),
            prop("p11scope:calls", mechanism.calls.to_string()),
            prop("p11scope:errors", mechanism.errors.to_string()),
            prop("p11scope:operations", join_bounded(&operations, JOIN_LIMIT)),
            prop("p11scope:functions", join_bounded(&functions, JOIN_LIMIT)),
            prop("p11scope:returns", join_bounded(&returns, JOIN_LIMIT)),
            prop("p11scope:rows", mechanism.rows.to_string()),
        ];
        properties.extend(limit_properties(&mechanism.limits));
        if mechanism.limit_only {
            properties.push(prop("p11scope:limit_only", "true".to_string()));
        }
        let description = if mechanism.limit_only {
            "Mechanism reported by the provider (C_GetMechanismInfo); no use observed.".to_string()
        } else if mechanism.limits.is_empty() {
            "Mechanism observed initializing operations; carries no key size, curve or parameters."
                .to_string()
        } else {
            "Mechanism observed initializing operations; carries no key size, curve or parameters; provider key-size limits in properties."
                .to_string()
        };
        let name = mechanism
            .name
            .clone()
            .unwrap_or_else(|| format!("PKCS#11 mechanism 0x{:x}", mechanism.id));
        components.push(Value::Object(Map::from_iter([
            (
                "bom-ref".to_string(),
                Value::String(mechanism.bom_ref.clone()),
            ),
            (
                "type".to_string(),
                Value::String("cryptographic-asset".to_string()),
            ),
            ("name".to_string(), Value::String(name)),
            ("description".to_string(), Value::String(description)),
            (
                "cryptoProperties".to_string(),
                Value::Object(Map::from_iter([
                    (
                        "assetType".to_string(),
                        Value::String("algorithm".to_string()),
                    ),
                    ("algorithmProperties".to_string(), Value::Object(algorithm)),
                ])),
            ),
            ("properties".to_string(), Value::Array(properties)),
        ])));
    }
    for key in &projection.keys {
        let material = match key.class {
            Some(2) => "public-key",
            Some(3) => "private-key",
            Some(4) => "secret-key",
            _ => "unknown",
        };
        let mut related =
            Map::from_iter([("type".to_string(), Value::String(material.to_string()))]);
        if let Some(size) = key.size_bits {
            related.insert(
                "size".to_string(),
                Value::Number(serde_json::Number::from(size)),
            );
        }
        let mut properties = vec![
            prop("p11scope:object", key.object.to_string()),
            prop("p11scope:references", key.references.to_string()),
        ];
        if let Some(label) = &key.label {
            properties.push(prop("p11scope:label", label.clone()));
        }
        properties.push(prop(
            "p11scope:class",
            match key.class {
                Some(code) => format!("{code} ({})", class_name(code)),
                None => "unknown".to_string(),
            },
        ));
        properties.push(prop(
            "p11scope:key_type",
            match key.key_type {
                Some(code) => format!("{code} ({})", key_type_name(code)),
                None => "unknown".to_string(),
            },
        ));
        if let Some(curve) = &key.curve {
            properties.push(prop("p11scope:curve", curve.clone()));
        }
        if let Some(token) = key.token {
            properties.push(prop("p11scope:token", token.to_string()));
        }
        if let Some(creation) = &key.creation {
            properties.push(prop("p11scope:creation", creation.clone()));
        }
        let name = key
            .label
            .clone()
            .unwrap_or_else(|| format!("key object {}", key.object));
        components.push(Value::Object(Map::from_iter([
            ("bom-ref".to_string(), Value::String(key.bom_ref.clone())),
            (
                "type".to_string(),
                Value::String("cryptographic-asset".to_string()),
            ),
            ("name".to_string(), Value::String(name)),
            (
                "description".to_string(),
                Value::String(
                    "Key object observed in application calls; values, CKA labels/IDs and PINs are never captured."
                        .to_string(),
                ),
            ),
            (
                "cryptoProperties".to_string(),
                Value::Object(Map::from_iter([
                    (
                        "assetType".to_string(),
                        Value::String("related-crypto-material".to_string()),
                    ),
                    (
                        "relatedCryptoMaterialProperties".to_string(),
                        Value::Object(related),
                    ),
                ])),
            ),
            ("properties".to_string(), Value::Array(properties)),
        ])));
    }
    components
}
