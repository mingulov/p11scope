//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Report parts in the shape of today's writer, for the diff tests to change.
//! The reader requires every part the schema requires, so a part that a test
//! adds comes from the writer itself and the test sets only what it is about.

use crate::discovery::caller_registry::instance_input::{InstanceLifecycle, RegistryInstanceId};
use crate::discovery::caller_registry::{CallerId, DepartedUse, ModuleId};
use crate::inventory::{departed_use_json, instance_json, instance_semantic_json};
use crate::inventory_present::{
    EdgeSemanticsView, InstanceSemanticView, InstanceView, OperationsView,
};
use serde_json::{Value, json};

/// Objects are merged key by key; every other value of `changes` replaces.
fn changed(mut part: Value, changes: Value) -> Value {
    match (&mut part, changes) {
        (Value::Object(part), Value::Object(changes)) => {
            for (key, value) in changes {
                let old = part.remove(&key).unwrap_or(Value::Null);
                part.insert(key, changed(old, value));
            }
        }
        (_, changes) => return changes,
    }
    part
}

/// `modules[].departed_use`.
pub(super) fn departed_use(changes: Value) -> Value {
    // A folded row with claims, so that `operations` is there to change.
    let with_claims = DepartedUse {
        has_claims: true,
        ..DepartedUse::default()
    };
    changed(departed_use_json(&with_claims), changes)
}

/// The row `i0` of `instances[]`, of caller `c0` and library `m0`.
pub(super) fn instance(changes: Value) -> Value {
    let row = instance_json(&InstanceView {
        id: RegistryInstanceId::from_raw(0),
        caller: CallerId(0),
        module: ModuleId(0),
        state: InstanceLifecycle::Observed,
        reason: None,
        first_seen_ns: 1,
        last_seen_ns: 2,
    });
    changed(row, changes)
}

/// The row of `semantic_edges[]` that belongs to [`instance`].
pub(super) fn semantic_edge(changes: Value) -> Value {
    let row = instance_semantic_json(&InstanceSemanticView {
        instance: RegistryInstanceId::from_raw(0),
        caller: CallerId(0),
        module: ModuleId(0),
        api_returns: Some(7),
        saturated: false,
        historical_only_returns: 0,
        semantics: EdgeSemanticsView {
            label: "observed",
            mechanisms: Vec::new(),
            operations: Some(OperationsView {
                calls: 0,
                started: 0,
                completed: 0,
                cancelled: 0,
                failed: 0,
                unknown: 0,
                orphans: 0,
                dropped: 0,
                last_seen_ns: 0,
                active: Vec::new(),
                evidence: Default::default(),
            }),
        },
        lossy: false,
        reasons: Vec::new(),
    });
    changed(row, changes)
}

/// `budgets.instance_semantic_resources`; the writer builds it inside the
/// whole budget block, so it is spelled out here.
pub(super) fn semantic_resources(changes: Value) -> Value {
    let block = json!({
        "limit_bytes": 67108864, "charged_bytes": 1074691,
        "peak_charged_bytes": 1074691, "refused": 0,
        "occupancy": {
            "open_bindings": 1, "active_machines": 1, "pending_calls": 0, "detached_calls": 1,
            "mechanisms": 1, "operation_categories": 1, "provenance_functions": 2,
            "provenance_function_bytes": 16, "provenance_function_capacity_bytes": 16,
            "provenance_returns": 1, "async_function_bytes": 19, "async_function_capacity_bytes": 19,
            "origin_vectors": 1, "origin_elements": 2, "origin_capacity_elements": 4,
        }
    });
    changed(block, changes)
}
