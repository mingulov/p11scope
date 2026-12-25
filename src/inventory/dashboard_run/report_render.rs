//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard_run.rs

use super::*;

/// The JSON document from an already-captured presentation: the same
/// bytes `render_json` emits, callable wherever a snapshot is already
/// in hand (dashboard agreement checks, event emission).
pub(crate) fn render_json_from_presentation(presentation: &Presentation) -> serde_json::Value {
    debug_assert!(
        presentation.edges.iter().all(|edge| presentation
            .callers
            .iter()
            .any(|caller| caller.id == edge.caller)),
        "every rendered edge caller resolves in the presentation"
    );
    // A row's `caller` names a `callers[]` row or is null: a caller
    // folded out of the inventory (departed fold) keeps its pid and its
    // row, never a dangling caller id (v0.7.2 C1).
    let listed: std::collections::BTreeSet<_> = presentation
        .callers
        .iter()
        .map(|caller| caller.id)
        .collect();
    let listed_label = |caller: Option<crate::discovery::caller_registry::CallerId>| {
        caller
            .filter(|id| listed.contains(id))
            .map(|caller| caller.label())
    };
    let gaps: Vec<serde_json::Value> = presentation
        .gaps
        .iter()
        .map(|gap| {
            serde_json::json!({
                "caller": listed_label(gap.caller),
                "module": gap.module.map(|module| module.label()),
                "pid": gap.pid,
                "subject": gap.subject,
                "reason": gap.reason,
                "budget": gap.budget.map(|refusal| serde_json::json!({
                    "resource": refusal.resource,
                    "limit": refusal.limit,
                    "requested": refusal.requested,
                })).unwrap_or(serde_json::Value::Null),
                "repeats": gap.repeats,
            })
        })
        .collect();
    let mut document = serde_json::json!({
        "schema": DOC_ID,
        "caller_metadata": presentation.caller_metadata.summary.json(),
        "scope": presentation.scope_label,
        "clock": {
            "basis": crate::discovery::caller_registry::CLOCK_BASIS,
            "unit": crate::discovery::caller_registry::CLOCK_UNIT,
        },
        "observation": {
            "started_ns": presentation.started_ns,
            "ended_ns": presentation.ended_ns,
            "passes": presentation.passes,
            "usage_feed": presentation.usage_feed,
            "native_witnesses": native_witnesses_json(presentation),
            "semantic_capture": presentation.semantic_capture.json(),
        },
        "budgets": budgets_json(&presentation.budgets),
        "callers": presentation.callers.iter().map(|caller| caller_json(caller, &presentation.caller_metadata)).collect::<Vec<_>>(),
        "modules": presentation.modules.iter().map(module_json).collect::<Vec<_>>(),
        "prearm": presentation.prearm.iter().map(prearm_json).collect::<Vec<_>>(),
        "edges": presentation.edges.iter().map(edge_json).collect::<Vec<_>>(),
        "instances": presentation.instances.iter().map(instance_json).collect::<Vec<_>>(),
        "semantic_edges": presentation.semantic_edges.iter().map(instance_semantic_json).collect::<Vec<_>>(),
        "object_observations": crate::key_operation_projection::object_observations_json(&presentation.object_observations),
        "gaps": gaps,
        "gaps_suppressed": presentation.gaps_suppressed,
        // Additive (v1, DR-K8S-2): caller PIDs are this observer's /proc
        // numbering; the kernel's are the initial namespace's.
        "pid_namespace": crate::pidns::PidNamespaceEvidence::of(crate::pidns::numbering()),
    });
    // Additive (v1, Task 7 section version 8): the joined
    // provider/token/mechanism projection. Emitted exactly when Task 7
    // content is present.
    if let Some(observations) = &presentation.provider_observations
        && !observations.is_empty()
    {
        document["provider_observations"] =
            crate::inventory_provider_info::provider_observations_json(observations);
    }
    // Additive (v1, v0.7.2): typed non-loss rows (a recovered activation
    // delay, a scheduling demotion, an oversized fold kept unfolded).
    // They never count toward PARTIAL; `gaps` keeps every loss row.
    // Omitted when there are none.
    if !presentation.notes.is_empty() || presentation.notes_suppressed > 0 {
        document["notes"] = presentation
            .notes
            .iter()
            .map(|note| {
                serde_json::json!({
                    "kind": note.kind.label(),
                    "caller": listed_label(note.caller),
                    "module": note.module.map(|module| module.label()),
                    "pid": note.pid,
                    "subject": note.subject,
                    "reason": note.reason,
                    "repeats": note.repeats,
                })
            })
            .collect::<serde_json::Value>();
        document["notes_suppressed"] = presentation.notes_suppressed.into();
    }
    // Additive (v0.6.0): files skipped by `--exclude-module`, a declared
    // operator choice, never a loss. Omitted when empty.
    if !presentation.excluded_modules.is_empty() {
        document["excluded_modules"] =
            serde_json::to_value(&presentation.excluded_modules).unwrap_or_default();
    }
    // Additive: when the counting ended. Removing the probes comes after it,
    // so `ended_ns` can be seconds later. Omitted without a native capture.
    if let Some(at_ns) = presentation.counting_ended_ns {
        document["observation"]["counting_ended_ns"] = at_ns.into();
    }
    // Additive: up to when the counts go, the start of the last complete
    // reading of the counters.
    if let Some(at_ns) = presentation.counted_until_ns {
        document["observation"]["counted_until_ns"] = at_ns.into();
    }
    if !presentation.unmatched_excludes.is_empty() {
        document["unmatched_excludes"] =
            serde_json::to_value(&presentation.unmatched_excludes).unwrap_or_default();
    }
    // Additive: `--module` inputs that matched no mapped file, in
    // operator order. Omitted when empty.
    if !presentation.unmatched_modules.is_empty() {
        document["unmatched_modules"] =
            serde_json::to_value(&presentation.unmatched_modules).unwrap_or_default();
    }
    // Additive: audit-subject telemetry (staging marks, audits and
    // refusals split by the first running re-arm). Omitted when the
    // run observed nothing. Counts only, never authority.
    if let Some(subjects) = &presentation.joint_audit_subjects {
        document["joint_audit_subjects"] = serde_json::json!({
            "marks": subjects.marks,
            "audits": subjects.audits,
            "refusals_before_first_rearm": subjects.refusals_before_first_rearm,
            "refusals_after_first_rearm": subjects.refusals_after_first_rearm,
        });
    }
    // Additive (B17 leg 2): the staged reload disclosure, absent without
    // a producer. One call site; the helper owns the shape.
    crate::inventory_present::reload_disclosure::insert_reload_disclosure_json(
        &mut document,
        presentation,
    );
    // Additive (v1): entry totals. `logical_entries` is every entry at
    // every provider. Who made a call is not recorded, so nothing is set
    // aside and `forwarding_entries` stays zero.
    document["layer_totals"] = serde_json::json!({
        "logical_entries": crate::inventory_present::entry_sum(presentation).calls,
        "forwarding_entries": 0,
        "made_by_recorded": false,
    });
    debug_check_entry_total(&document);
    document
}

/// The native binder census (Task 6 C4): every witness row once, bound to a
/// caller incarnation or unbound with its reason, plus rows still waiting
/// for their lifecycle horizon and rows that failed validation. All zero in
/// the scan lane. The unbound ratio is `unbound / rows`.
pub(in crate::inventory) fn native_witnesses_json(
    presentation: &crate::inventory_present::Presentation,
) -> serde_json::Value {
    let census = &presentation.native_witnesses;
    let placement = presentation.witness_placement;
    serde_json::json!({
        "placement": {
            "edge": placement.edge,
            "module": placement.module,
            "ambiguous": placement.ambiguous,
            "unresolved": placement.unresolved,
        },
        "rows": census.rows,
        "bound": census.bound,
        "unbound": census.unbound_total(),
        "pending": census.pending,
        "integrity": census.integrity,
        "unbound_reasons": census
            .unbound
            .iter()
            .map(|(reason, count)| (reason.code().to_string(), serde_json::json!(count)))
            .collect::<serde_json::Map<_, _>>(),
        "unbound_images": presentation.unbound_images,
        "unbound_images_saturated": presentation.unbound_images_saturated,
        "identity_unavailable": presentation.identity_unavailable_refused,
        "identity_budget_exhausted": presentation.identity_budget_exhausted,
    })
}

/// Every budgeted resource with its own limit, occupancy source, and
/// loss counter. Semantic state renders its real occupancy: zero with
/// `withheld` status while the scan lane runs alone, held states with
/// `observed` status once the semantic feed materializes any.
pub(in crate::inventory) fn budgets_json(
    budgets: &crate::inventory_present::BudgetView,
) -> serde_json::Value {
    let resources = &budgets.instance_semantic_resources;
    let charges = resources.charges;
    let usage = resources.occupancy;
    serde_json::json!({
        "callers": {
            "limit": budgets.callers_limit,
            "occupied": budgets.callers_occupied,
            "refused": budgets.callers_refused,
            // Additive (v1, v0.8.0): proven-exited caller rows retired
            // after a presentation rendered them. Their counts are in
            // the aggregate, not silently lost; the rows no longer
            // appear in `callers[]`.
            "retired": budgets.callers_retired,
            // Additive (v1, v0.8.0): of those, rows that folded
            // attributed calls, counted once per caller. The
            // remainder exited without attributed calls.
            "retired_with_calls": budgets.callers_retired_with_calls,
            // Additive (v1, v0.8.0): late mapping notes refused for a
            // retired caller incarnation. Counted, never silently
            // merged into a fresh caller row.
            "late_refused": budgets.callers_late_refused,
        },
        "modules": {
            "limit": budgets.modules_limit,
            "occupied": budgets.modules_occupied,
            "refused": budgets.modules_refused,
        },
        "edges": {
            "limit": budgets.edges_limit,
            "occupied": budgets.edges_occupied,
            "refused": budgets.edges_refused,
            // Additive (v1, v0.8.0): edge rows folded into the
            // per-module departed aggregate with their entries.
            "folded": budgets.edges_folded,
            "folded_entries": budgets.edges_folded_entries,
        },
        "endpoints": {
            "limit": budgets.endpoints_limit,
            "occupied": budgets.endpoints_occupied,
            "refused": budgets.endpoints_refused,
        },
        // Additive (v1): the run's Inventory attach set — the
        // capture-lifetime endpoint budget its admission verdicts are
        // judged against, and the endpoints it holds.
        "inventory_endpoints": {
            "limit": budgets.inventory_endpoints_limit,
            "occupied": budgets.inventory_endpoints_occupied,
            "refused": budgets.inventory_endpoints_refused,
        },
        "inventory_attach_modules": {
            "limit": budgets.inventory_modules_limit,
            "occupied": budgets.inventory_modules_occupied,
            "refused": budgets.inventory_modules_refused,
        },
        "counters": {
            "cap": crate::discovery::caller_registry::MAX_EDGE_ENTRY_COUNT,
            "observed_edges": budgets.counters_observed,
            "saturated_edges": budgets.counters_saturated,
        },
        "semantic_state": {
            "limit": budgets.semantic_limit,
            "occupied": budgets.semantic_occupied,
            "status": crate::inventory_present::semantic_status(budgets),
            "unknown_edges": budgets.semantic_unknown_edges,
            "refused": budgets.semantic_refused,
        },
        "instances": {
            "limit": budgets.instances_limit, "occupied": budgets.instances_occupied,
            "refused": budgets.instances_refused,
            // Additive (v1, v0.8.0): instance rows folded into the
            // per-module departed aggregate.
            "folded": budgets.instances_folded,
        },
        "instance_semantic_state": {
            "limit": budgets.semantic_limit.min(budgets.instances_limit),
            "occupied": budgets.instance_semantic_occupied,
            "unknown_edges": budgets.instance_semantic_unknown_edges,
            "refused": budgets.instance_semantic_refused,
            "shared_limit": budgets.semantic_limit,
            "shared_occupied": budgets.semantic_occupied + budgets.instance_semantic_occupied,
        },
        "instance_negative_state": {
            "limit": budgets.instance_negative_limit, "occupied": budgets.instance_negative_occupied,
            "refused": budgets.instance_negative_refused, "exhausted": budgets.instance_negative_exhausted,
        },
        "instance_semantic_resources": {
            "limit_bytes": charges.limit_bytes,
            "charged_bytes": charges.charged_bytes,
            "peak_charged_bytes": charges.peak_charged_bytes,
            "refused": charges.refused,
            "occupancy": {
                "open_bindings": usage.open_bindings,
                "active_machines": usage.active_machines,
                "pending_calls": usage.pending_calls,
                "detached_calls": usage.detached_calls,
                "mechanisms": usage.mechanisms,
                "operation_categories": usage.operation_categories,
                "provenance_functions": usage.provenance_functions,
                "provenance_function_bytes": usage.provenance_function_bytes,
                "provenance_function_capacity_bytes": usage.provenance_function_capacity_bytes,
                "provenance_returns": usage.provenance_returns,
                "async_function_bytes": usage.async_function_bytes,
                "async_function_capacity_bytes": usage.async_function_capacity_bytes,
                "origin_vectors": usage.origin_vectors,
                "origin_elements": usage.origin_elements,
                "origin_capacity_elements": usage.origin_capacity_elements,
            },
        },
        "retained_history": {
            "limit": budgets.retained_limit,
            "retained": budgets.retained,
            "suppressed": budgets.retained_suppressed,
        },
        // Additive (v1, R-C51-5): the native lane's pre-admission stash;
        // absent in the scan lane.
        "native_preadmission": budgets.preadmission.map(|stash| serde_json::json!({
            "limit": stash.limit,
            "occupied": stash.held,
            "refused": stash.refused,
            "pruned": stash.pruned,
        })),
        // Additive (v1, v0.8.0): departed native retention accounting.
        // `pair_dropped_*` is the exact aggregate of pruned dropped-pair
        // rows (bases folded per key class, never forgotten silently);
        // `pair_prune_overflow` counts the rows folded past the exact
        // per-pair tombstone bound or past its keep window, which the
        // class aggregate still holds exactly once. A revival past a
        // remembered fold files a disclosed gap and rebases past the
        // current absolute instead of re-crediting; `pair_fold_memory_overflow`
        // counts remembered folds dropped past their own bound (a
        // revival past one of those re-credits, disclosed by this
        // count). `exec_prune_overflow` counts pruned EXEC stashes
        // discarded past their bound (the domain latches
        // `exec_record_lost`). Every overflow row is counted once, when
        // it leaves the map.
        "native_departed": {
            "pair_dropped_rows": budgets.native_pair_dropped_rows,
            "pair_dropped_base": budgets.native_pair_dropped_base,
            "pair_prune_overflow": budgets.native_pair_prune_overflow,
            "pair_fold_memory_overflow": budgets.native_pair_fold_memory_overflow,
            "exec_prune_overflow": budgets.native_exec_prune_overflow,
        },
        // Additive (v1, v0.8.0): run-wide departed-fold overflow
        // totals (the per-module rows carry the detail): mechanism
        // rows past the row bounds and identities past the sets.
        "departed_use": {
            "mech_overflow": budgets.departed_mech_overflow,
            "identities_dropped": budgets.departed_identities_dropped,
        },
    })
}

/// Every report the tests make is checked: the entry total is the sum of
/// the live edges, the folded ones and the unbound use.
fn debug_check_entry_total(document: &serde_json::Value) {
    if cfg!(debug_assertions) {
        let rows = |key: &str| document[key].as_array().into_iter().flatten();
        let live = rows("edges").map(|edge| &edge["entries"]["count"]);
        let folded = rows("modules").map(|module| &module["departed_use"]["entries"]["count"]);
        let unbound = rows("modules").map(|module| &module["unbound_use"]["entries"]);
        let sum = live
            .chain(folded)
            .chain(unbound)
            .fold(0u64, |total, count| {
                total.saturating_add(count.as_u64().unwrap_or(0))
            });
        debug_assert_eq!(
            document["layer_totals"]["logical_entries"].as_u64(),
            Some(sum),
            "layer_totals.logical_entries is not the sum of the entries"
        );
    }
}
