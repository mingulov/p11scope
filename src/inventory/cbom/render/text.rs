//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/cbom/render.rs

use super::*;
use crate::keymeta::{KeyFamily, family_value};

/// Presentation names from the object-observations contract; unknown
/// codes stay numeric, never guessed.
pub(super) fn class_name(code: u64) -> &'static str {
    match code {
        0 => "data",
        1 => "certificate",
        2 => "public_key",
        3 => "private_key",
        4 => "secret_key",
        _ => "unknown",
    }
}

pub(super) fn key_type_name(code: u64) -> &'static str {
    let family = match code {
        0 => KeyFamily::Rsa,
        1 => KeyFamily::Dsa,
        2 => KeyFamily::Dh,
        3 => KeyFamily::Ec,
        16 => KeyFamily::GenericSecret,
        31 => KeyFamily::Aes,
        66 => KeyFamily::Hkdf,
        73 => KeyFamily::MlKem,
        74 => KeyFamily::MlDsa,
        75 => KeyFamily::SlhDsa,
        // Key types with no mechanism family of their own.
        4 => return "x9_42_dh",
        64 => return "ec_edwards",
        65 => return "ec_montgomery",
        _ => return "unknown",
    };
    family_value(family)
}

pub(super) fn render_dependencies(projection: &Projection) -> Vec<Value> {
    let mut grouped: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (from, to) in &projection.dependencies {
        grouped.insert((from.as_str(), to.as_str()));
    }
    let mut refs: BTreeSet<&str> = BTreeSet::new();
    for (from, _) in &grouped {
        refs.insert(from);
    }
    refs.iter()
        .map(|from| {
            let depends: Vec<Value> = grouped
                .iter()
                .filter(|(candidate, _)| candidate == from)
                .map(|(_, to)| Value::String((*to).to_string()))
                .collect();
            Value::Object(Map::from_iter([
                ("ref".to_string(), Value::String((*from).to_string())),
                ("dependsOn".to_string(), Value::Array(depends)),
            ]))
        })
        .collect()
}

pub(super) fn plural<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

pub(super) fn counted(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

pub(super) fn head_line(projection: &Projection) -> String {
    let scope = projection.scope_note.as_deref().unwrap_or("unknown");
    let mut head = format!(
        "CBOM from {} (scope {scope}): {}, {}, {}, {}",
        escape_controls(&projection.source_schema),
        counted(projection.applications.len(), "application", "applications"),
        counted(projection.providers.len(), "provider", "providers"),
        counted(
            projection.mechanisms.len(),
            "cryptographic algorithm",
            "cryptographic algorithms"
        ),
        counted(projection.keys.len(), "key object", "key objects"),
    );
    if !projection.tokens.is_empty() {
        head.push_str(&format!(
            ", {}",
            counted(projection.tokens.len(), "token", "tokens")
        ));
    }
    head
}

pub(super) fn capped_list(items: &[String], limit: usize) -> String {
    let mut parts: Vec<String> = items
        .iter()
        .take(limit)
        .map(|item| escape_controls(item).into_owned())
        .collect();
    if items.len() > limit {
        parts.push(format!("+{} more", items.len() - limit));
    }
    parts.join(", ")
}

pub(super) fn unknown_parts(projection: &Projection) -> Vec<String> {
    let unknowns = &projection.unknowns;
    let mut parts = Vec::new();
    if unknowns.mechanisms_unnamed > 0 {
        parts.push(counted(
            unknowns.mechanisms_unnamed as usize,
            "unnamed mechanism id",
            "unnamed mechanism ids",
        ));
    }
    let named_unknown = unknowns
        .mechanisms_unknown_primitive
        .saturating_sub(unknowns.mechanisms_unnamed);
    if named_unknown > 0 {
        parts.push(counted(
            named_unknown as usize,
            "named mechanism with unknown primitive",
            "named mechanisms with unknown primitive",
        ));
    }
    if unknowns.keys_unknown_size > 0 {
        parts.push(counted(
            unknowns.keys_unknown_size as usize,
            "key without established size",
            "keys without established size",
        ));
    }
    if unknowns.keys_unknown_type > 0 {
        parts.push(counted(
            unknowns.keys_unknown_type as usize,
            "key of unknown type",
            "keys of unknown type",
        ));
    }
    if unknowns.callers_unknown_exe > 0 {
        parts.push(counted(
            unknowns.callers_unknown_exe as usize,
            "caller without an executable path",
            "callers without an executable path",
        ));
    }
    parts
}

pub(super) fn coverage_parts(projection: &Projection) -> Vec<String> {
    let unknowns = &projection.unknowns;
    let mut parts = vec![format!(
        "source {}",
        counted(projection.gap_count as usize, "gap", "gaps")
    )];
    if !projection.gap_subjects.is_empty() {
        parts.push(format!(
            "subjects: {}",
            capped_list(&projection.gap_subjects, TEXT_LIST_LIMIT)
        ));
    }
    if projection.gaps_suppressed > 0 {
        parts.push(format!(
            "{} suppressed",
            counted(projection.gaps_suppressed as usize, "gap", "gaps")
        ));
    }
    parts.push(format!(
        "object observations {}",
        escape_controls(&projection.object_observations)
    ));
    if let Some(completeness) = &projection.completeness {
        parts.push(format!("completeness {}", escape_controls(completeness)));
    }
    if unknowns.edges_without_mechanisms > 0 {
        parts.push(counted(
            unknowns.edges_without_mechanisms as usize,
            "edge without mechanism claims",
            "edges without mechanism claims",
        ));
    }
    if unknowns.keys_unjoinable > 0 {
        parts.push(counted(
            unknowns.keys_unjoinable as usize,
            "key without provider linkage",
            "keys without provider linkage",
        ));
    }
    if unknowns.objects_skipped_non_key > 0 {
        parts.push(counted(
            unknowns.objects_skipped_non_key as usize,
            "non-key object skipped",
            "non-key objects skipped",
        ));
    }
    if unknowns.modules_invalid_digest > 0 {
        parts.push(counted(
            unknowns.modules_invalid_digest as usize,
            "invalid digest omitted",
            "invalid digests omitted",
        ));
    }
    if unknowns.dangling_edge_refs > 0 {
        parts.push(counted(
            unknowns.dangling_edge_refs as usize,
            "dangling edge reference",
            "dangling edge references",
        ));
    }
    if unknowns.callers_skipped + unknowns.modules_skipped > 0 {
        parts.push(counted(
            (unknowns.callers_skipped + unknowns.modules_skipped) as usize,
            "malformed caller/module row skipped",
            "malformed caller/module rows skipped",
        ));
    }
    if unknowns.mechanisms_skipped_invalid_id > 0 {
        parts.push(counted(
            unknowns.mechanisms_skipped_invalid_id as usize,
            "mechanism row with invalid id skipped",
            "mechanism rows with invalid ids skipped",
        ));
    }
    if unknowns.tokens_skipped > 0 {
        parts.push(counted(
            unknowns.tokens_skipped as usize,
            "malformed token row skipped",
            "malformed token rows skipped",
        ));
    }
    if unknowns.mechanism_limits_skipped > 0 {
        parts.push(counted(
            unknowns.mechanism_limits_skipped as usize,
            "malformed mechanism limit row skipped",
            "malformed mechanism limit rows skipped",
        ));
    }
    if unknowns.instances_skipped > 0 {
        parts.push(counted(
            unknowns.instances_skipped as usize,
            "malformed instance row skipped",
            "malformed instance rows skipped",
        ));
    }
    if unknowns.key_operations_skipped > 0 {
        parts.push(counted(
            unknowns.key_operations_skipped as usize,
            "malformed key-operation row skipped",
            "malformed key-operation rows skipped",
        ));
    }
    if unknowns.objects_skipped_invalid_id > 0 {
        parts.push(counted(
            unknowns.objects_skipped_invalid_id as usize,
            "object row with invalid id skipped",
            "object rows with invalid ids skipped",
        ));
    }
    if unknowns.departed_identities_dropped > 0 {
        parts.push(counted(
            unknowns.departed_identities_dropped as usize,
            "departed identity dropped",
            "departed identities dropped",
        ));
    }
    if unknowns.departed_identities_saturated > 0 {
        parts.push(counted(
            unknowns.departed_identities_saturated as usize,
            "module with saturated departed identities",
            "modules with saturated departed identities",
        ));
    }
    if unknowns.departed_folded_instances_dropped > 0 {
        parts.push(counted(
            unknowns.departed_folded_instances_dropped as usize,
            "departed folded instance dropped",
            "departed folded instances dropped",
        ));
    }
    if unknowns.departed_folded_instances_saturated > 0 {
        parts.push(counted(
            unknowns.departed_folded_instances_saturated as usize,
            "module with saturated departed folded instances",
            "modules with saturated departed folded instances",
        ));
    }
    if unknowns.departed_mechs_overflow > 0
        || unknowns.departed_mechs_overflow_calls > 0
        || unknowns.departed_mechs_overflow_errors > 0
    {
        parts.push(format!(
            "{} past bounds ({} calls, {} errors)",
            counted(
                unknowns.departed_mechs_overflow as usize,
                "departed mechanism",
                "departed mechanisms",
            ),
            unknowns.departed_mechs_overflow_calls,
            unknowns.departed_mechs_overflow_errors,
        ));
    }
    if unknowns.departed_links_withheld > 0 {
        parts.push(counted(
            unknowns.departed_links_withheld as usize,
            "module with withheld departed mechanism linkage",
            "modules with withheld departed mechanism linkage",
        ));
    }
    if let Some(note) = &projection.profile_note {
        parts.push(escape_controls(note).into_owned());
    }
    parts
}

pub(super) fn quiet() -> bool {
    crate::cli::text_verbosity() == crate::cli::TextVerbosity::Quiet
}

pub(in crate::inventory_cbom) fn render_concise(
    projection: &Projection,
    out: &mut Vec<u8>,
) -> std::io::Result<()> {
    let mut text = String::new();
    let _ = writeln!(text, "{}", head_line(projection));
    let apps: Vec<String> = projection
        .applications
        .iter()
        .map(|app| app.path.clone())
        .collect();
    let providers: Vec<String> = projection
        .providers
        .iter()
        .map(|provider| provider.name.clone())
        .collect();
    let _ = writeln!(
        text,
        "applications: {}",
        capped_list(&apps, TEXT_LIST_LIMIT)
    );
    let _ = writeln!(
        text,
        "providers: {}",
        capped_list(&providers, TEXT_LIST_LIMIT)
    );
    let unknowns = unknown_parts(projection);
    if unknowns.is_empty() {
        let _ = writeln!(text, "unknowns: none");
    } else {
        let _ = writeln!(text, "unknowns: {}", unknowns.join(", "));
    }
    let _ = writeln!(text, "coverage: {}", coverage_parts(projection).join("; "));
    if !quiet() {
        let _ = writeln!(text, "{}", crate::cli::VERBOSE_HINT);
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub(in crate::inventory_cbom) fn render_verbose(
    projection: &Projection,
    out: &mut Vec<u8>,
) -> std::io::Result<()> {
    let mut text = String::new();
    let _ = writeln!(text, "{}", head_line(projection));
    let _ = writeln!(
        text,
        "{} ({}):",
        plural(projection.applications.len(), "application", "applications"),
        projection.applications.len()
    );
    for app in &projection.applications {
        let incarnations = if app.departed_incarnations > 0 {
            format!(
                "{}, {} departed",
                counted(app.incarnations as usize, "incarnation", "incarnations"),
                app.departed_incarnations
            )
        } else {
            counted(app.incarnations as usize, "incarnation", "incarnations")
        };
        let _ = writeln!(
            text,
            "  {} ({}, {})",
            escape_controls(&app.path),
            incarnations,
            if app.lifecycles.is_empty() {
                "lifecycle unknown".to_string()
            } else {
                app.lifecycles.join(",")
            },
        );
    }
    let _ = writeln!(
        text,
        "{} ({}):",
        plural(projection.providers.len(), "provider", "providers"),
        projection.providers.len()
    );
    for provider in &projection.providers {
        let mut detail = Vec::new();
        if let Some(sha256) = &provider.sha256 {
            detail.push(format!("sha256 {}...", &sha256[..8.min(sha256.len())]));
        }
        if let Some(admission) = &provider.admission {
            detail.push(escape_controls(admission).into_owned());
        }
        if let Some(lifecycle) = &provider.lifecycle {
            detail.push(escape_controls(lifecycle).into_owned());
        }
        let _ = writeln!(
            text,
            "  {} ({})",
            escape_controls(&provider.name),
            if detail.is_empty() {
                "no details".to_string()
            } else {
                detail.join(", ")
            },
        );
    }
    let _ = writeln!(
        text,
        "{} ({}):",
        plural(projection.mechanisms.len(), "algorithm", "algorithms"),
        projection.mechanisms.len()
    );
    for mechanism in &projection.mechanisms {
        let classified = classify(
            mechanism.name.as_deref().unwrap_or(""),
            &mechanism.operations,
        );
        let name = mechanism
            .name
            .clone()
            .unwrap_or_else(|| format!("PKCS#11 mechanism 0x{:x}", mechanism.id));
        let mut detail = classified.primitive.unwrap_or("unknown").to_string();
        if let Some(mode) = classified.mode {
            let _ = write!(detail, "/{mode}");
        }
        if let Some(padding) = classified.padding {
            let _ = write!(detail, "+{padding}");
        }
        if !classified.functions.is_empty() {
            let _ = write!(detail, ", {}", classified.functions.join("+"));
        }
        // Limit-only rows carry the provider-reported support
        // distinction JSON draws with its description and marker: a
        // zero call count alone never says why the row exists.
        let support = if mechanism.limit_only {
            " (provider-reported support; no use observed)"
        } else {
            ""
        };
        let _ = writeln!(
            text,
            "  {} (0x{:x}): {}, {}, {}{}",
            escape_controls(&name),
            mechanism.id,
            detail,
            counted(mechanism.calls as usize, "call", "calls"),
            counted(mechanism.errors as usize, "error", "errors"),
            support,
        );
    }
    let _ = writeln!(
        text,
        "{} ({}):",
        plural(projection.keys.len(), "key", "keys"),
        projection.keys.len()
    );
    if !projection.tokens.is_empty() {
        let _ = writeln!(
            text,
            "{} ({}):",
            plural(projection.tokens.len(), "token", "tokens"),
            projection.tokens.len()
        );
        for token in &projection.tokens {
            let _ = writeln!(
                text,
                "  {} (slot {})",
                escape_controls(&token.name),
                token.slot,
            );
        }
    }
    for key in &projection.keys {
        let kind = match key.class {
            Some(2) => "public-key",
            Some(3) => "private-key",
            Some(4) => "secret-key",
            _ => "unknown type",
        };
        let size = key
            .size_bits
            .map(|size| format!("{size} bits"))
            .unwrap_or_else(|| "unknown size".to_string());
        let name = key
            .label
            .clone()
            .unwrap_or_else(|| format!("key object {}", key.object));
        let _ = writeln!(
            text,
            "  {}: {}, {}, {}",
            escape_controls(&name),
            kind,
            size,
            counted(key.references as usize, "reference", "references"),
        );
    }
    let unknowns = unknown_parts(projection);
    if unknowns.is_empty() {
        let _ = writeln!(text, "unknowns: none");
    } else {
        let _ = writeln!(text, "unknowns: {}", unknowns.join(", "));
    }
    let _ = writeln!(text, "coverage: {}", coverage_parts(projection).join("; "));
    out.extend_from_slice(text.as_bytes());
    Ok(())
}
