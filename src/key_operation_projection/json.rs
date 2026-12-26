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

/// Render one metadata field: frozen status, the scalar or the
/// curve name (never key material), and the field's source and
/// reason.
pub(crate) fn metadata_field_json(field: &MetadataField, curve: bool) -> serde_json::Value {
    let value = if curve {
        serde_json::json!(field.curve)
    } else {
        serde_json::json!(field.scalar)
    };
    serde_json::json!({
        "status": field.status,
        "value": value,
        "source": field.source,
        "reason": field.reason,
    })
}

/// Render one seven-slot metadata block (requested or established).
pub(crate) fn metadata_block_json(block: &MetadataBlock) -> serde_json::Value {
    serde_json::json!({
        "class": metadata_field_json(&block.class, false),
        "key_type": metadata_field_json(&block.key_type, false),
        "token": metadata_field_json(&block.token, false),
        "value_len": metadata_field_json(&block.value_len, false),
        "modulus_bits": metadata_field_json(&block.modulus_bits, false),
        "ec_params": metadata_field_json(&block.ec_params, true),
        "parameter_set": metadata_field_json(&block.parameter_set, false),
    })
}

/// Render one per-field query-outcome block.
pub(crate) fn queries_block_json(block: &QueriesBlock) -> serde_json::Value {
    serde_json::json!({
        "class": block.class,
        "key_type": block.key_type,
        "token": block.token,
        "value_len": block.value_len,
        "modulus_bits": block.modulus_bits,
        "ec_params": block.ec_params,
        "parameter_set": block.parameter_set,
    })
}

/// Render one session row: the exact frozen keys.
pub(crate) fn session_row_json(row: &SessionRow) -> serde_json::Value {
    serde_json::json!({
        "session": row.session,
        "origin": row.origin,
        "status": row.status,
    })
}

/// Render one object row: the exact frozen keys.
pub(crate) fn object_row_json(row: &ObjectRow) -> serde_json::Value {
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
        "requested": metadata_block_json(&row.requested),
        "established": metadata_block_json(&row.established),
        "queries": queries_block_json(&row.queries),
        "label": row.label,
        "successful_references": row.successful_references,
        "successful_key_references": row.successful_key_references,
        "accessing_sessions": row.accessing_sessions,
    })
}

/// Render one proved-key aggregate row: the exact frozen keys.
pub(crate) fn key_row_json(row: &KeyAggRow) -> serde_json::Value {
    serde_json::json!({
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
        "inferred_family": inferred_family_json(&row.inferred.family),
        "inferred_size": inferred_size_json(&row.inferred.size),
    })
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
pub(crate) fn unknown_row_json(row: &UnknownAggRow) -> serde_json::Value {
    let mechanisms: Vec<_> = row
        .mechanisms
        .iter()
        .map(|entry| {
            serde_json::json!({
                "mechanism": entry.mechanism,
                "terminals": entry.terminals,
            })
        })
        .collect();
    serde_json::json!({
        "category": row.category,
        "reason": row.reason,
        "unit": row.unit,
        "completed": row.completed,
        "failed": row.failed,
        "cancelled": row.cancelled,
        "unknown": row.unknown,
        "active": row.active,
        "mechanisms": mechanisms,
    })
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

/// Render one not-attributed counter row: reason name and count only.
pub(crate) fn unattributed_row_json(row: &UnattributedRow) -> serde_json::Value {
    serde_json::json!({
        "reason": row.reason,
        "count": row.count,
    })
}

/// Render the whole section: the exact frozen keys. The single
/// renderer behind JSON, JSONL row payloads and byte measurement —
/// every consumer reads these shapes.
pub(crate) fn object_observations_json(observations: &ObjectObservations) -> serde_json::Value {
    serde_json::json!({
        "version": OBSERVATIONS_VERSION,
        "revision": observations.revision,
        "status": observations.status.label(),
        "reason": observations.reason,
        "sessions": observations.sessions.iter().map(session_row_json).collect::<Vec<_>>(),
        "objects": observations.objects.iter().map(object_row_json).collect::<Vec<_>>(),
        "key_operations": observations.key_operations.iter().map(key_row_json).collect::<Vec<_>>(),
        "unknown_key_operations": observations.unknown_key_operations.iter().map(unknown_row_json).collect::<Vec<_>>(),
        "unattributed": observations.unattributed.iter().map(unattributed_row_json).collect::<Vec<_>>(),
        "gaps": {
            "rows": observations.gaps.iter().map(gap_row_json).collect::<Vec<_>>(),
            "suppressed": observations.gaps_suppressed,
        },
        "budgets": budgets_json(&observations.budgets),
    })
}
