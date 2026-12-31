//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/render/json.rs

use super::*;

/// B2: the profile `mechanisms` rows. Extracted verbatim from
/// `profile_json` so the tree and the streamer share it.
pub(in crate::render) fn profile_mechanisms_out(
    state: &crate::semantics::State,
    ev: &Evidence,
    policy: crate::attach::CapturePolicy,
) -> Vec<MechanismOut> {
    state
        .mechanisms()
        .iter()
        .map(|(id, m)| {
            let combos: Vec<serde_json::Value> = m
                .param_combos
                .iter()
                .filter_map(|(&(sh, p0, p1, p2), &count)| param_combo_json(sh, p0, p1, p2, count))
                .collect();
            let (params, params_omitted, note) = if !policy.uses_unsafe_decoders() {
                (
                    serde_json::Value::Null,
                    Some("policy"),
                    "parameter decoding was disabled by allowlisted capture policy",
                )
            } else if combos.is_empty() {
                if state.mech_shapes().contains_key(id) {
                    (
                        serde_json::Value::Null,
                        Some("decode_failed"),
                        "this mechanism has a diagnostic parameter shape, but every decode \
                         attempt failed in this capture (see \
                         evidence.shape_decode_total_failures and \
                         evidence.shape_decode_failures); any successfully decoded values would \
                         be unvalidated pointer-derived metadata — never a partial decode",
                    )
                } else {
                    (
                        serde_json::Value::Null,
                        Some("no_shape"),
                        "this mechanism has no published diagnostic parameter shape; \
                         unvalidated pointer-derived decoding was not attempted, never a \
                         partial decode",
                    )
                }
            } else {
                (
                    serde_json::Value::Array(combos),
                    None,
                    "unvalidated pointer-derived metadata (RSA-PSS hash/MGF/salt, GCM \
                     IV/AAD/tag length); requested values as passed to the operation, never a \
                     partial decode",
                )
            };
            #[expect(clippy::disallowed_fields, reason = "the numbers are for the output")]
            let by_module: Vec<ByModuleOut> = m
                .by_module
                .iter()
                .filter_map(|(id, cell)| {
                    ev.discovery
                        .modules
                        .iter()
                        .find(|module| module.id == *id)
                        .map(|found| ByModuleOut {
                            module: ModuleRef {
                                dev: found.dev,
                                ino: found.ino,
                                sha256: found.sha256.clone(),
                                layer: found.layer,
                            },
                            calls: cell.calls,
                            errors: cell.errors,
                        })
                })
                .collect();
            MechanismOut {
                mechanism: *id,
                mechanism_hex: format!("0x{id:x}"),
                name: mechanism_name(*id),
                registered: !m.unregistered,
                attribution_basis: attribution_basis(
                    m.attributed_standard_layout,
                    m.attributed_confirmed,
                ),
                ops: m.ops.iter().cloned().collect(),
                calls: m.calls,
                errors: m.errors,
                latency_ns: latency_out(&m.buckets, m.total_ns, m.max_ns),
                params,
                params_omitted,
                note,
                by_module,
            }
        })
        .collect()
}

/// What a mechanism's rows were attributed through: a layout that only looks
/// standard, unless a confirmed slot saw it too.
pub(in crate::render) fn attribution_basis(standard_layout: bool, confirmed: bool) -> &'static str {
    if standard_layout && !confirmed {
        "standard_layout"
    } else {
        "manifest"
    }
}

/// B2: the profile `sessions` section. Shared by tree and streamer.
pub(in crate::render) fn profile_sessions_out(state: &crate::semantics::State) -> SessionsOut {
    let sessions = state.sessions();
    SessionsOut {
        opened: sessions.opened,
        inherited: sessions.inherited,
        closed: sessions.closed,
        async_opened: sessions.async_opened,
        peak_concurrent: sessions.peak_concurrent,
        balance: sessions
            .opened
            .saturating_add(sessions.inherited)
            .saturating_sub(sessions.closed),
    }
}

/// B2: the profile `logins` section. Shared by tree and streamer.
pub(in crate::render) fn profile_logins_out(
    state: &crate::semantics::State,
) -> std::collections::BTreeMap<String, u64> {
    state
        .logins()
        .iter()
        .map(|(user_type, n)| (user_type.to_string(), *n))
        .collect()
}

/// B2: the profile `templates` section as a value. Shared by tree and
/// streamer.
pub(in crate::render) fn profile_templates_value(
    state: &crate::semantics::State,
    policy: crate::attach::CapturePolicy,
) -> serde_json::Value {
    let operations = if policy.uses_unsafe_decoders() {
        serde_json::to_value(templates_out(state)).expect("templates serialize")
    } else {
        serde_json::Value::Array(Vec::new())
    };
    let note = if policy.uses_unsafe_decoders() {
        "unvalidated pointer-derived metadata: every field here is what the application \
         asked for via a CK_ATTRIBUTE template — never asserted as the key's effective \
         policy; the provider may reject, ignore, or override any of it (see the \
         `requested` marker on each operation)"
    } else {
        "template capture was disabled by allowlisted capture policy; an empty operation \
         list is not evidence that no template was used"
    };
    serde_json::json!({"note": note, "operations": operations})
}

/// B2: the sealed evidence envelope with this seal site's transforms
/// applied in today's order (counter, legacy, then selected detail).
/// The early site passes its snapshot option with no ledger; the main
/// site passes its snapshot with its ledger option. One owner for both
/// lanes: the caller moves its base value in (profile: the versioned
/// value via `into_value`; metrics: `metrics_evidence_base_value`), so
/// no clone and no `json!` re-serialization ever doubles it. Reuses the
/// existing document transforms on a minimal document so the envelope
/// can never drift from them.
pub(crate) fn evidence_envelope(
    base: serde_json::Value,
    snapshot_opt: Option<&crate::metrics::CaptureSnapshot>,
    ledger_opt: Option<&crate::metrics::selected_detail_driver::SelectionLedger>,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("evidence".to_string(), base);
    let mut document = serde_json::Value::Object(map);
    if let Some(snapshot) = snapshot_opt {
        document = with_counter_snapshot(document, snapshot);
        document = with_legacy_snapshot(document, snapshot);
    }
    if let Some(ledger) = ledger_opt {
        document = crate::metrics::selected_detail_driver::with_selected_detail(document, ledger);
    }
    // Move (not clone) the envelope out so its peak never doubles it.
    document
        .get_mut("evidence")
        .map(std::mem::take)
        .expect("envelope builder emits an evidence object")
}
