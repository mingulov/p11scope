//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/cbom/input.rs

use super::*;

/// Established metadata slot: `status == "value"` with a numeric code.
/// Requested, conflicting and invalidated slots never qualify.
pub(super) fn established_value(block: Option<&Value>, slot: &str) -> Option<u64> {
    let slot = block?.get(slot)?;
    if slot.get("status").and_then(str_of) != Some("value") {
        return None;
    }
    slot.get("value").and_then(u64_of)
}

pub(super) fn add_dependency(dependencies: &mut Vec<(String, String)>, from: &str, to: &str) {
    if from != to {
        dependencies.push((from.to_string(), to.to_string()));
    }
}

/// The profile's declared capture scope, when the input proves
/// it: exactly schema v3 with `capture.scope` exactly one of the
/// enum values. v2, absent, empty, wrong-case, non-string and
/// foreign values are unknown, never copied through as provenance.
/// Mirrors `declared_profile_scope` in
/// `scripts/upgrade_artifact_validation.py`: one truth table on
/// both sides, pinned by `cbom_tests` and the checker scope tests.
pub(super) fn declared_profile_scope(schema: &str, capture: Option<&Value>) -> Option<String> {
    if schema != SCHEMA_PROFILE_V3 {
        return None;
    }
    let scope = capture?.get("scope").and_then(str_of)?;
    match scope {
        "pid" | "cgroup" | "system" => Some(scope.to_string()),
        _ => None,
    }
}

pub(super) fn convert_profile(value: &Value, schema: &str) -> Result<Projection> {
    let mut out = Projection {
        source_schema: schema.to_string(),
        ..Projection::default()
    };
    out.profile_note = Some(
        "profile input: mechanisms are capture-global, without caller, usage-edge or key linkage"
            .to_string(),
    );
    out.object_observations = "absent".to_string();
    out.scope_note = declared_profile_scope(schema, value.get("capture"));
    let capture = value.get("capture");
    if let Some(capture) = capture {
        let start = capture.get("start").and_then(str_of);
        let end = capture.get("end").and_then(str_of);
        if let (Some(start), Some(end)) = (start, end) {
            out.window_note = Some(format!("{start}..{end} (capture wall clock)"));
        }
        for (index, module) in arr_of(capture, "modules").iter().enumerate() {
            let name = module
                .get("path")
                .and_then(str_of)
                .map(str::to_string)
                .unwrap_or_else(|| format!("module {index}"));
            let sha256 = module
                .get("sha256")
                .and_then(str_of)
                .map(str::to_string)
                .filter(|digest| {
                    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                });
            if module.get("sha256").and_then(str_of).is_some() && sha256.is_none() {
                out.unknowns.modules_invalid_digest += 1;
            }
            let build_id = module.get("build_id").and_then(str_of).map(str::to_string);
            let device = module.get("dev").and_then(Value::as_array).and_then(|dev| {
                let major = dev.first().and_then(u64_of)?;
                let minor = dev.get(1).and_then(u64_of)?;
                Some(format!("{major}:{minor}"))
            });
            let inode = module.get("ino").and_then(u64_of);
            out.providers.push(Provider {
                name,
                sha256,
                build_id,
                admission: None,
                lifecycle: None,
                device,
                inode,
                endpoints: None,
                supplier: None,
                library_version: None,
                bom_ref: format!("p11scope:module:{index}"),
            });
        }
    }
    if let Some(evidence) = value.get("evidence") {
        out.completeness = evidence
            .get("completeness")
            .and_then(str_of)
            .map(str::to_string);
    }
    // Profile mechanism rows carry their display name beside the
    // numeric id; the fold keeps the row's name exactly like the
    // edge fold, first name wins. Names are v3-only additive input:
    // a v2 row carrying a foreign `name` keeps it out.
    let allow_mechanism_names = schema == SCHEMA_PROFILE_V3;
    #[derive(Default)]
    struct ProfileMechAccum {
        name: Option<String>,
        calls: u64,
        errors: u64,
        operations: BTreeSet<String>,
        rows: u64,
    }
    let mut mechs: BTreeMap<u64, ProfileMechAccum> = BTreeMap::new();
    // Which providers the mechanism calls came from.
    let mut calling = crate::provider_sum::ProviderSum::<String>::default();
    for row in arr_of(value, "mechanisms") {
        let Some(id) = row.get("mechanism").and_then(u64_of) else {
            out.unknowns.mechanisms_skipped_invalid_id += 1;
            continue;
        };
        let entry = mechs.entry(id).or_default();
        if allow_mechanism_names && entry.name.is_none() {
            entry.name = row.get("name").and_then(str_of).map(str::to_string);
        }
        entry.calls = entry
            .calls
            .saturating_add(row.get("calls").and_then(u64_of).unwrap_or(0));
        entry.errors = entry
            .errors
            .saturating_add(row.get("errors").and_then(u64_of).unwrap_or(0));
        for op in arr_of(row, "ops") {
            if let Some(op) = str_of(op) {
                entry.operations.insert(op.to_string());
            }
        }
        entry.rows += 1;
        for share in arr_of(row, "by_module") {
            let provider = share.get("module").map(Value::to_string);
            let calls = share.get("calls").and_then(u64_of).unwrap_or(0);
            calling.add(provider, calls, 0, 0);
        }
    }
    out.calls_note = calling.calls_sentence();
    for (id, accum) in &mechs {
        if accum.name.is_none() {
            out.unknowns.mechanisms_unnamed += 1;
        }
        let operations: Vec<String> = accum.operations.iter().cloned().collect();
        let classified =
            super::super::classify::classify(accum.name.as_deref().unwrap_or(""), &operations);
        if classified
            .primitive
            .is_none_or(|primitive| primitive == "unknown")
        {
            out.unknowns.mechanisms_unknown_primitive += 1;
        }
        out.mechanisms.push(Mechanism {
            id: *id,
            name: accum.name.clone(),
            calls: accum.calls,
            errors: accum.errors,
            operations,
            functions: Vec::new(),
            returns: Vec::new(),
            rows: accum.rows,
            limits: Vec::new(),
            limit_only: false,
            bom_ref: format!("p11scope:mechanism:0x{id:x}"),
        });
    }
    Ok(out)
}
