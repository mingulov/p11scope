//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/events.rs

use super::*;

/// The `started` payload: scope, clock, and enforced limits.
pub(crate) fn started_payload(
    scope_label: &str,
    started_ns: u64,
    presentation: &Presentation,
) -> serde_json::Value {
    serde_json::json!({
        "scope": scope_label,
        "clock": {
            "basis": crate::discovery::caller_registry::CLOCK_BASIS,
            "unit": crate::discovery::caller_registry::CLOCK_UNIT,
        },
        "started_ns": started_ns,
        "caller_metadata": presentation.caller_metadata.summary.json(),
        "limits": {
            "callers": presentation.budgets.callers_limit,
            "modules": presentation.budgets.modules_limit,
            "edges": presentation.budgets.edges_limit,
            "endpoints": presentation.budgets.endpoints_limit,
            "inventory_endpoints": presentation.budgets.inventory_endpoints_limit,
            "inventory_attach_modules": presentation.budgets.inventory_modules_limit,
            "semantic_state": presentation.budgets.semantic_limit,
            "instance_semantic_resources": presentation.budgets.instance_semantic_resources.charges.limit_bytes,
            "retained_history": presentation.budgets.retained_limit,
        },
    })
}

/// One [`CallerEvent`] as a stream payload: admissions, retirements,
/// and failures with the same budget shape snapshot gaps carry.
pub(crate) fn caller_event_payload(
    event: &CallerEvent,
    identities: &IdentityIndex<'_>,
) -> serde_json::Value {
    let mut payload = match event {
        CallerEvent::Admitted { id } => serde_json::json!({
            "event": "admitted",
            "caller": id.label(),
        }),
        CallerEvent::Exited { id, reason } => serde_json::json!({
            "event": "exited",
            "caller": id.label(),
            "reason": reason,
        }),
        CallerEvent::Retired { id, reason } => serde_json::json!({
            "event": "retired",
            "caller": id.label(),
            "reason": reason,
        }),
        CallerEvent::ExecRetired { old, new } => serde_json::json!({
            "event": "exec_retired",
            "old": old.label(),
            "new": new.label(),
        }),
        CallerEvent::Reused { old, new } => serde_json::json!({
            "event": "reused",
            "old": old.label(),
            "new": new.label(),
        }),
        CallerEvent::AdmitFailed {
            pid,
            reason,
            budget,
        } => serde_json::json!({
            "event": "admit_failed",
            "pid": pid,
            "reason": reason,
            "budget": budget.map(|refusal| serde_json::json!({
                "resource": refusal.resource,
                "limit": refusal.limit,
                "requested": refusal.requested,
            })).unwrap_or(serde_json::Value::Null),
        }),
    };
    let context = match event {
        CallerEvent::Admitted { id }
        | CallerEvent::Exited { id, .. }
        | CallerEvent::Retired { id, .. } => serde_json::json!({
            "version": 1,
            "caller": identities.caller_context(*id),
        }),
        CallerEvent::ExecRetired { old, new } | CallerEvent::Reused { old, new } => {
            serde_json::json!({
                "version": 1,
                "old": identities.caller_context(*old),
                "new": identities.caller_context(*new),
            })
        }
        CallerEvent::AdmitFailed { .. } => return payload,
    };
    payload["identity_context"] = bounded_context(context, || match event {
        CallerEvent::Admitted { id }
        | CallerEvent::Exited { id, .. }
        | CallerEvent::Retired { id, .. } => serde_json::json!({
            "version": 1,
            "caller": context_budget_caller(*id),
        }),
        CallerEvent::ExecRetired { old, new } | CallerEvent::Reused { old, new } => {
            serde_json::json!({
                "version": 1,
                "old": context_budget_caller(*old),
                "new": context_budget_caller(*new),
            })
        }
        CallerEvent::AdmitFailed { .. } => {
            unreachable!("admission failure has no identity context")
        }
    });
    payload
}

/// Emit one full presentation as snapshot-equivalent events: every
/// caller, module, edge (with its presentation states), and gap, in
/// document order. Gap events carry the IDENTICAL subject/reason/
/// budget the snapshot gaps carry — a refused capture produces stream
/// gaps identical in meaning to snapshot gaps. Test-gated: production
/// emits incrementally per pass; tests replay whole snapshots through
/// here for equivalence and rotation accounting. Edges and gaps go
/// through the production emitters ([`EdgeEmitter`], [`GapEmitter`]).
#[cfg(test)]
pub(crate) fn emit_snapshot_as_events(
    writer: &mut EventWriter,
    presentation: &Presentation,
    at_ns: u64,
) -> Result<(), String> {
    // One bounded stdout wait for the whole replay (a no-op for files).
    writer.begin_batch();
    let document = render_json_from_presentation(presentation);
    for caller in document["callers"].as_array().expect("callers array") {
        writer.append("caller_observed", caller.clone(), at_ns)?;
    }
    for module in document["modules"].as_array().expect("modules array") {
        writer.append("module_observed", module.clone(), at_ns)?;
    }
    // H2 snapshot equivalence only. H3 owns bounded incremental delivery and
    // the retention-aware final sweep before ended.
    for instance in &presentation.instances {
        writer.append(
            "instance_observed",
            crate::inventory::instance_json(instance),
            at_ns,
        )?;
    }
    for edge in &presentation.semantic_edges {
        writer.append(
            "semantic_edge_observed",
            crate::inventory::instance_semantic_json(edge),
            at_ns,
        )?;
    }
    // H9 snapshot equivalence: every projection row as its cumulative
    // event, straight from the shared presentation (no digest state —
    // whole-snapshot replay is exact by construction).
    for (_, kind, payload) in projection_row_events(&presentation.object_observations) {
        writer.append(kind, payload, at_ns)?;
    }
    EdgeEmitter::new().sweep(
        writer,
        &presentation.edges,
        &IdentityIndex::new(presentation),
        presentation.budgets.edges_limit,
        at_ns,
        0,
    )?;
    GapEmitter::new().emit(writer, &presentation.gaps, true, at_ns)?;
    writer.append(
        "snapshot",
        serde_json::json!({
            "scope": presentation.scope_label,
            "passes": presentation.passes,
            "budgets": document["budgets"].clone(),
            "gaps_suppressed": presentation.gaps_suppressed,
            "object_observations": document["object_observations"].clone(),
        }),
        at_ns,
    )
}

/// One edge as an `edge_observed` payload: the snapshot `edges[]` entry
/// verbatim plus the three derived presentation states the
/// dashboard renders from the same view (`presence`, `capture`,
/// `activity`) and reviewed compact identity context — never new capture.
pub(crate) fn edge_payload(edge: &EdgeView, identities: &IdentityIndex<'_>) -> serde_json::Value {
    let mut payload = edge_json(edge);
    payload["presence"] = serde_json::Value::from(edge.presence.label());
    payload["capture"] = serde_json::Value::from(edge.capture.label());
    payload["activity"] = serde_json::Value::from(edge.activity.label());
    payload["identity_context"] = identities.edge_context(edge);
    payload
}
