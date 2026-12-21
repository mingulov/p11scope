//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/key_operation_projection.rs

use super::*;

/// Measured JSON encoding bytes of one section: a real measurement
/// for the byte check, never an RSS estimate. The count lives inside
/// the measured document, so digits feed back into the total;
/// iterating to the fixed point (digit flips settle immediately)
/// keeps the published count self-consistent.
pub(super) fn measure(observations: &ObjectObservations) -> usize {
    let mut probe = observations.clone();
    probe.budgets.encoded_bytes = 0;
    for _ in 0..8 {
        let len =
            serde_json::to_vec(&object_observations_json(&probe)).map_or(0, |bytes| bytes.len());
        if len == probe.budgets.encoded_bytes {
            return len;
        }
        probe.budgets.encoded_bytes = len;
    }
    debug_assert!(false, "byte-count fixed point settles immediately");
    probe.budgets.encoded_bytes
}

/// Render one metadata field: frozen status plus the scalar or the
/// curve name (never key material). The `source` and `reason` keys
/// render only at v6+: v1–v5 sections keep the two frozen keys
/// byte-stable.
pub(crate) fn metadata_field_json(
    field: &MetadataField,
    curve: bool,
    version: u8,
) -> serde_json::Value {
    let value = if curve {
        field
            .curve
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null)
    } else {
        field
            .scalar
            .map(serde_json::Value::from)
            .unwrap_or(serde_json::Value::Null)
    };
    let mut out = serde_json::json!({
        "status": field.status,
        "value": value,
    });
    if version >= OBSERVATIONS_VERSION_V6
        && let Some(map) = out.as_object_mut()
    {
        map.insert(
            "source".to_string(),
            field
                .source
                .map(serde_json::Value::from)
                .unwrap_or(serde_json::Value::Null),
        );
        map.insert(
            "reason".to_string(),
            field
                .reason
                .map(serde_json::Value::from)
                .unwrap_or(serde_json::Value::Null),
        );
    }
    out
}

/// Render one seven-slot metadata block (requested or established).
/// The `parameter_set` key renders only at v5+: v1–v4 sections keep
/// the six frozen keys byte-stable. Every field carries `source`
/// and `reason` only at v6+.
pub(crate) fn metadata_block_json(block: &MetadataBlock, version: u8) -> serde_json::Value {
    let mut out = serde_json::json!({
        "class": metadata_field_json(&block.class, false, version),
        "key_type": metadata_field_json(&block.key_type, false, version),
        "token": metadata_field_json(&block.token, false, version),
        "value_len": metadata_field_json(&block.value_len, false, version),
        "modulus_bits": metadata_field_json(&block.modulus_bits, false, version),
        "ec_params": metadata_field_json(&block.ec_params, true, version),
    });
    if version >= OBSERVATIONS_VERSION_V5
        && let Some(map) = out.as_object_mut()
    {
        map.insert(
            "parameter_set".to_string(),
            metadata_field_json(&block.parameter_set, false, version),
        );
    }
    out
}

/// Render one per-field query-outcome block. The `parameter_set`
/// outcome renders only at v5+.
pub(crate) fn queries_block_json(block: &QueriesBlock, version: u8) -> serde_json::Value {
    let mut out = serde_json::json!({
        "class": block.class,
        "key_type": block.key_type,
        "token": block.token,
        "value_len": block.value_len,
        "modulus_bits": block.modulus_bits,
        "ec_params": block.ec_params,
    });
    if version >= OBSERVATIONS_VERSION_V5
        && let Some(map) = out.as_object_mut()
    {
        map.insert(
            "parameter_set".to_string(),
            serde_json::Value::from(block.parameter_set),
        );
    }
    out
}

/// Render one session row: the exact frozen keys.
pub(crate) fn session_row_json(row: &SessionRow) -> serde_json::Value {
    serde_json::json!({
        "session": row.session,
        "origin": row.origin,
        "status": row.status,
    })
}

/// Render one object row: the exact frozen keys. Callers pass the
/// section version from [`observations_version`]; the metadata
/// blocks carry `parameter_set` only at v5+.
pub(crate) fn object_row_json(row: &ObjectRow, version: u8) -> serde_json::Value {
    serde_json::json!({
        "object": row.object,
        "session": row.session,
        "origin": row.origin,
        "creation": row.creation,
        "birth": row.birth.map(|(start_ns, end_ns)| serde_json::json!({
            "start_ns": start_ns,
            "end_ns": end_ns,
        })).unwrap_or(serde_json::Value::Null),
        "lifetime": row.lifetime,
        "lifetime_reason": row.lifetime_reason,
        "attribution": row.attribution,
        "attribution_reason": row.attribution_reason,
        "requested": metadata_block_json(&row.requested, version),
        "established": metadata_block_json(&row.established, version),
        "queries": queries_block_json(&row.queries, version),
        "label": row.label,
        "successful_references": row.successful_references,
        "successful_key_references": row.successful_key_references,
        "accessing_sessions": row.accessing_sessions,
    })
}

/// Render one proved-key aggregate row: the exact frozen keys,
/// plus the v7 inferred keys exactly when the row carries them.
pub(crate) fn key_row_json(row: &KeyAggRow) -> serde_json::Value {
    let mut rendered = serde_json::json!({
        "instance": row.instance,
        "object": row.object,
        "category": row.category,
        "role": row.role,
        "metadata_at_use": row.metadata_at_use,
        "unit": row.unit,
        "started": row.started,
        "completed": row.completed,
        "failed": row.failed,
        "cancelled": row.cancelled,
        "unknown": row.unknown,
        "active": row.active,
        "key_join_lost": row.key_join_lost,
    });
    if let Some(inferred) = row.inferred.as_ref() {
        let object = rendered.as_object_mut().expect("row object");
        object.insert(
            "inferred_family".to_string(),
            inferred_family_json(&inferred.family),
        );
        object.insert(
            "inferred_size".to_string(),
            inferred_size_json(&inferred.size),
        );
    }
    rendered
}

/// Render one inferred family (§10.2 closed shape): status, the
/// first value or null, supporting completions, and the pinned
/// conflict pair plus further count when present.
pub(crate) fn inferred_family_json(
    family: &crate::semantics_key_use::FamilyState,
) -> serde_json::Value {
    use crate::semantics_key_use::InferredStatus;
    let mut rendered = serde_json::json!({
        "status": match family.status {
            InferredStatus::Inferred => "inferred",
            InferredStatus::Unknown => "unknown",
            InferredStatus::Conflicting => "conflicting",
            InferredStatus::Unsupported => "unsupported",
        },
        "value": family.value.map(crate::keymeta::family_value),
        "completions": family.completions,
    });
    let object = rendered.as_object_mut().expect("family object");
    if let Some(conflict) = family.conflict_value {
        object.insert(
            "conflict_value".to_string(),
            serde_json::Value::String(crate::keymeta::family_value(conflict).to_string()),
        );
        object.insert(
            "conflict_completions".to_string(),
            serde_json::json!(family.conflict_completions),
        );
    }
    if family.further > 0 {
        object.insert(
            "further_conflicts".to_string(),
            serde_json::json!(family.further),
        );
    }
    rendered
}

/// Render one inferred size (§10.2 closed shape).
pub(crate) fn inferred_size_json(size: &crate::semantics_key_use::SizeState) -> serde_json::Value {
    use crate::semantics_key_use::InferredStatus;
    let mut rendered = serde_json::json!({
        "status": match size.status {
            InferredStatus::Inferred => "inferred",
            InferredStatus::Unknown => "unknown",
            InferredStatus::Conflicting => "conflicting",
            InferredStatus::Unsupported => "unsupported",
        },
        "detail": size
            .detail
            .as_ref()
            .map(|(detail, tag)| size_detail_json(detail, *tag)),
        "completions": size.completions,
    });
    let object = rendered.as_object_mut().expect("size object");
    if let Some((detail, tag)) = size.conflict_detail.as_ref() {
        object.insert(
            "conflict_detail".to_string(),
            size_detail_json(detail, *tag),
        );
    }
    if size.further > 0 {
        object.insert(
            "further_conflicts".to_string(),
            serde_json::json!(size.further),
        );
    }
    rendered
}

/// Render one size detail (§10.2 `detail` shapes): the kind tag, the
/// size params, and the first evidence tag.
pub(super) fn size_detail_json(
    detail: &crate::keymeta::SizeDetail,
    tag: crate::keymeta::EvidenceTag,
) -> serde_json::Value {
    use crate::keymeta::{SizeDetail, evidence_value};
    let evidence = evidence_value(tag);
    match detail {
        SizeDetail::Rsa {
            size_class,
            modulus_bytes,
        } => {
            if size_class.is_some() {
                serde_json::json!({
                    "kind": "rsa",
                    "size_class": size_class,
                    "modulus_bytes": modulus_bytes,
                    "evidence": evidence,
                })
            } else {
                serde_json::json!({
                    "kind": "rsa_nonstandard",
                    "modulus_bytes": modulus_bytes,
                    "evidence": evidence,
                })
            }
        }
        SizeDetail::Ec {
            curve: Some(curve),
            octets,
        } => serde_json::json!({
            "kind": "ec",
            "curve": curve,
            "octets": octets,
            "evidence": evidence,
        }),
        SizeDetail::Ec {
            curve: None,
            octets,
        } => serde_json::json!({
            "kind": "ec_class",
            "octets": octets,
            "evidence": evidence,
        }),
        SizeDetail::Eddsa { curve, octets } => serde_json::json!({
            "kind": "eddsa",
            "curve": curve,
            "octets": octets,
            "evidence": evidence,
        }),
        SizeDetail::DsaClass { label, octets } => serde_json::json!({
            "kind": "dsa_class",
            "label": label,
            "octets": octets,
            "evidence": evidence,
        }),
        SizeDetail::PqcSet {
            parameter_set,
            octets,
        } => serde_json::json!({
            "kind": "pqc_set",
            "parameter_set": parameter_set,
            "octets": octets,
            "evidence": evidence,
        }),
        SizeDetail::WrappedMaterial {
            material_octets,
            octets,
        } => serde_json::json!({
            "kind": "wrapped_material",
            "material_octets": material_octets,
            "octets": octets,
            "evidence": evidence,
            "about": "wrapped",
        }),
    }
}

/// Render one unknown-key summary row: the exact frozen keys (no
/// `started` — starts are never fabricated into the unknown bucket).
/// The `mechanisms` key renders only at v9+: v1–v7 rows keep the
/// frozen 8 keys byte-stable.
pub(crate) fn unknown_row_json(row: &UnknownAggRow, version: u8) -> serde_json::Value {
    let mut out = serde_json::json!({
        "category": row.category,
        "reason": row.reason,
        "unit": row.unit,
        "completed": row.completed,
        "failed": row.failed,
        "cancelled": row.cancelled,
        "unknown": row.unknown,
        "active": row.active,
    });
    if version >= OBSERVATIONS_VERSION_V9
        && let Some(map) = out.as_object_mut()
    {
        map.insert(
            "mechanisms".to_string(),
            row.mechanisms
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "mechanism": entry.mechanism,
                        "terminals": entry.terminals,
                    })
                })
                .collect(),
        );
    }
    out
}

/// Render one gap row: the exact frozen keys.
pub(crate) fn gap_row_json(row: &GapRow) -> serde_json::Value {
    serde_json::json!({
        "subject": row.subject,
        "reason": row.reason,
        "repeats": row.repeats,
    })
}

/// Render the budgets block: row counters plus the measured encoding
/// size. Pool fields stay false/none until a reviewed pool ships.
pub(crate) fn budgets_json(budgets: &ObsBudgets) -> serde_json::Value {
    serde_json::json!({
        "key_rows": {
            "limit": budgets.key_limit,
            "occupied": budgets.key_occupied,
            "refused": budgets.key_refused,
        },
        "object_rows": {
            "limit": budgets.object_limit,
            "occupied": budgets.object_occupied,
            "refused": budgets.object_refused,
        },
        "unknown_rows": {
            "occupied": budgets.unknown_occupied,
        },
        "encoded_bytes": budgets.encoded_bytes,
        "allocation_refused": false,
        "refusal_reason": "none",
    })
}

/// The H9 section version for these observations: v6 iff R2
/// new-site content is present, else v5 iff PQC content is present
/// (a PQC label, a PQC key-type scalar, or a non-blank
/// parameter-set field/query), else v4 iff a key row carries the
/// `unknown` metadata label, else v3 iff a not-attributed count is
/// present, else v2 iff a KEM creation or role label is present,
/// otherwise v1. The single version authority behind the JSON
/// section, the JSONL row payloads and the pass marker.
pub(super) fn has_pqc_content(observations: &ObjectObservations) -> bool {
    const PQC_KEY_TYPES: [u16; 3] = [0x49, 0x4a, 0x4b];
    if observations
        .key_operations
        .iter()
        .any(|row| is_pqc_metadata_label(row.metadata_at_use))
    {
        return true;
    }
    observations.objects.iter().any(|row| {
        row.label.is_some_and(is_pqc_metadata_label)
            || [row.requested, row.established].iter().any(|block| {
                block
                    .key_type
                    .scalar
                    .is_some_and(|scalar| PQC_KEY_TYPES.contains(&scalar))
                    || block.parameter_set.scalar.is_some()
                    || block.parameter_set.curve.is_some()
            })
            || row.queries.parameter_set != "not_queried"
    })
}

/// R2 new-site content: a new label, the HKDF key-type scalar, a
/// 12/48 value length, or a new curve name in any row or block —
/// or, keymeta §6/K5, any established field with a non-`query`
/// source (a view carrying `creation_success` emits v6, never v7) —
/// or, controller KEYMETA-T1 rulings 2026-11-16 ruling 2, a rendered
/// truncation reason on a truncated view (so its truncation reasons
/// are never silently dropped below v6) — or any unsupported-value,
/// unusable-curve (fix round 3) or partly-read (fix round 4) reason
/// (so those reasons are never silently dropped on complete or
/// partly-read templates). The version follows visible content: the
/// bare truncation flag alone never selects v6.
pub(super) fn has_newsite_content(observations: &ObjectObservations) -> bool {
    if observations
        .key_operations
        .iter()
        .any(|row| is_newsite_metadata_label(row.metadata_at_use))
    {
        return true;
    }
    observations.objects.iter().any(|row| {
        row.label.is_some_and(is_newsite_metadata_label)
            || row_truncation_is_visible(row)
            || [row.requested, row.established].iter().any(|block| {
                block.key_type.scalar.is_some_and(|scalar| scalar == 0x42)
                    || block
                        .value_len
                        .scalar
                        .is_some_and(|scalar| scalar == 12 || scalar == 48)
                    || block.ec_params.curve.is_some_and(is_newsite_curve_name)
                    || block_has_named_reason(block)
            })
            || block_has_creation_source(&row.established)
    })
}

/// Whether a truncated row renders its truncation: the truncation
/// flag selects v6 only while a truncation reason is actually
/// rendered in the row. A truncated creation whose every field kept
/// a state (valued, conflicting or invalidated) renders no reason
/// anywhere and selects no v6 from the hidden flag alone.
pub(super) fn row_truncation_is_visible(row: &ObjectRow) -> bool {
    row.creation_truncated
        && (block_has_truncation_reason(&row.requested)
            || block_has_truncation_reason(&row.established))
}

/// Whether any field of one block carries the truncation reason:
/// the visible v6 content a truncated template leaves behind.
pub(super) fn block_has_truncation_reason(block: &MetadataBlock) -> bool {
    [
        block.class,
        block.key_type,
        block.token,
        block.value_len,
        block.modulus_bits,
        block.ec_params,
        block.parameter_set,
    ]
    .iter()
    .any(|field| {
        field
            .reason
            .is_some_and(|reason| reason == TRUNCATED_TEMPLATE_REASON)
    })
}

/// Whether any field of one block carries an unsupported-value,
/// unusable-curve or partly-read reason: v6 content on its own, so
/// the reason never silently drops below v6.
pub(super) fn block_has_named_reason(block: &MetadataBlock) -> bool {
    [
        block.class,
        block.key_type,
        block.token,
        block.value_len,
        block.modulus_bits,
        block.ec_params,
        block.parameter_set,
    ]
    .iter()
    .any(|field| {
        field.reason.is_some_and(|reason| {
            reason == UNSUPPORTED_TEMPLATE_VALUE_REASON
                || reason == CURVE_UNUSABLE_REASON
                || reason == PARTLY_READ_TEMPLATE_REASON
        })
    })
}

/// Whether any field of one established block was proven by a
/// successful creation return rather than a query.
pub(super) fn block_has_creation_source(block: &MetadataBlock) -> bool {
    const CREATION_SUCCESS: &str = "creation_success";
    [
        block.class,
        block.key_type,
        block.token,
        block.value_len,
        block.modulus_bits,
        block.ec_params,
        block.parameter_set,
    ]
    .iter()
    .any(|field| {
        field
            .source
            .is_some_and(|source| source == CREATION_SUCCESS)
    })
}

/// Keymeta v7 content: any proved row carrying non-blank inferred
/// keys (§10.1 — family alone emits v7; the off-mode size hint never
/// triggers a version on its own).
pub(super) fn has_inferred_content(observations: &ObjectObservations) -> bool {
    observations.key_operations.iter().any(|row| {
        row.inferred
            .as_ref()
            .is_some_and(|keys| keys.is_v7_content())
    })
}

/// v7-only gap content: a refusal or residual that v1–v6 never carry.
/// A rowless park refusal still promotes its section to v7, so the
/// named gap never rides a version whose vocabulary forbids it.
pub(super) fn has_v7_gap_content(observations: &ObjectObservations) -> bool {
    observations.gaps.iter().any(|gap| {
        gap.subject == "key_operation"
            && matches!(
                gap.reason,
                "corroboration_mismatch" | "wrapped_park_refused"
            )
    })
}

/// v9 content: an unknown row carrying mechanism detail, or the
/// v9-only refusal gap (a rowless refusal still promotes its section
/// to v9, so the named gap never rides a version whose vocabulary
/// forbids it).
pub(super) fn has_v9_content(observations: &ObjectObservations) -> bool {
    if observations
        .unknown_key_operations
        .iter()
        .any(|row| !row.mechanisms.is_empty())
    {
        return true;
    }
    observations
        .gaps
        .iter()
        .any(|gap| gap.subject == "key_operation" && gap.reason == "unknown_mechanism_rows_refused")
}

/// v9-only unknown content: a same-thread nested re-entry row that
/// v1–v7 vocabularies forbid.
pub(super) fn has_v9_unknown_content(observations: &ObjectObservations) -> bool {
    observations
        .unknown_key_operations
        .iter()
        .any(|row| row.reason == crate::semantics_key_use::SAME_THREAD_NESTED_REASON)
}

/// v9-only gap content: a same-thread nested re-entry gap that v1–v7
/// vocabularies forbid. A rowless nested gap (a nested call with
/// no key-operation terminal) still promotes its section to v9, so
/// the named gap never rides a version whose vocabulary forbids it.
pub(super) fn has_v9_gap_content(observations: &ObjectObservations) -> bool {
    observations.gaps.iter().any(|gap| {
        gap.subject == "model" && gap.reason == crate::semantics_key_use::SAME_THREAD_NESTED_REASON
    })
}

pub(crate) fn observations_version(observations: &ObjectObservations) -> u8 {
    if has_v9_content(observations)
        || has_v9_unknown_content(observations)
        || has_v9_gap_content(observations)
    {
        return OBSERVATIONS_VERSION_V9;
    }
    if has_inferred_content(observations) || has_v7_gap_content(observations) {
        return OBSERVATIONS_VERSION_V7;
    }
    if has_newsite_content(observations) {
        return OBSERVATIONS_VERSION_V6;
    }
    if has_pqc_content(observations) {
        return OBSERVATIONS_VERSION_V5;
    }
    if observations
        .key_operations
        .iter()
        .any(|row| row.metadata_at_use == METADATA_UNKNOWN)
    {
        return OBSERVATIONS_VERSION_V4;
    }
    if !observations.unattributed.is_empty() {
        return OBSERVATIONS_VERSION_V3;
    }
    let kem = observations
        .objects
        .iter()
        .any(|row| matches!(row.creation, Some("encapsulate" | "decapsulate")))
        || observations
            .key_operations
            .iter()
            .any(|row| matches!(row.role, "encapsulation_key" | "decapsulation_key"));
    if kem {
        OBSERVATIONS_VERSION_V2
    } else {
        OBSERVATIONS_VERSION
    }
}

/// Render one not-attributed counter row: reason name and count only.
pub(crate) fn unattributed_row_json(row: &UnattributedRow) -> serde_json::Value {
    serde_json::json!({
        "reason": row.reason,
        "count": row.count,
    })
}

/// Render the whole section: the exact frozen keys. The single
/// renderer behind JSON, JSONL row payloads and byte measurement —
/// every consumer reads these shapes. The version follows the
/// content (see [`observations_version`]): v2 iff a KEM creation
/// or role label is present, otherwise byte-stable v1.
pub(crate) fn object_observations_json(observations: &ObjectObservations) -> serde_json::Value {
    let version = observations_version(observations);
    let mut section = serde_json::json!({
        "version": version,
        "revision": observations.revision,
        "status": observations.status.label(),
        "reason": observations.reason,
        "sessions": observations.sessions.iter().map(session_row_json).collect::<Vec<_>>(),
        "objects": observations.objects.iter().map(|row| object_row_json(row, version)).collect::<Vec<_>>(),
        "key_operations": observations.key_operations.iter().map(key_row_json).collect::<Vec<_>>(),
        "unknown_key_operations": observations.unknown_key_operations.iter().map(|row| unknown_row_json(row, version)).collect::<Vec<_>>(),
        "gaps": {
            "rows": observations.gaps.iter().map(gap_row_json).collect::<Vec<_>>(),
            "suppressed": observations.gaps_suppressed,
        },
        "budgets": budgets_json(&observations.budgets),
    });
    if version >= OBSERVATIONS_VERSION_V3
        && let Some(map) = section.as_object_mut()
    {
        map.insert(
            "unattributed".to_string(),
            serde_json::Value::Array(
                observations
                    .unattributed
                    .iter()
                    .map(unattributed_row_json)
                    .collect(),
            ),
        );
        // Keep the frozen key order: `unattributed` sits beside the
        // row buckets, before `gaps`/`budgets`.
        let mut ordered = serde_json::Map::new();
        for key in [
            "version",
            "revision",
            "status",
            "reason",
            "sessions",
            "objects",
            "key_operations",
            "unknown_key_operations",
            "unattributed",
            "gaps",
            "budgets",
        ] {
            if let Some(value) = map.remove(key) {
                ordered.insert(key.to_string(), value);
            }
        }
        *map = ordered;
    }
    section
}
