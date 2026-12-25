//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard_run.rs

use super::*;

pub(in crate::inventory) fn caller_json(
    caller: &crate::inventory_present::CallerView,
    metadata: &crate::caller_metadata::runtime::MetadataFrame,
) -> serde_json::Value {
    let record = caller;
    // Private native image values never render: the schema requires a new
    // allowlist row for non-null values, so both authority variants emit
    // null snapshot keys.
    let (task_cookie, exec_id) = match record.authority {
        ImageAuthority::NativeExact { .. } | ImageAuthority::ScanPinned => {
            (serde_json::Value::Null, serde_json::Value::Null)
        }
    };
    let exe = record.exe.as_ref().map(|exe| {
        serde_json::json!({
            "dev": exe.dev,
            "ino": exe.ino,
            "mtime_secs": exe.mtime_secs,
            "mtime_nanos": exe.mtime_nanos,
            "path": exe.path,
        })
    });
    let launched_by: Vec<serde_json::Value> = collapse_launcher_chain(&record.launched_by)
        .iter()
        .map(|(ancestor, folded)| {
            let mut item = serde_json::json!({
                "pid": ancestor.pid,
                "start_time": ancestor.start_time,
                "exe": ancestor.exe,
            });
            if let Some(label) = ancestor.label.as_deref() {
                item["label"] = serde_json::Value::from(label);
            }
            if let Some(reason) = ancestor.exe_gap {
                item["exe_gap"] = serde_json::Value::from(reason);
            }
            if *folded > 0 {
                item["folded"] = serde_json::Value::from(*folded);
            }
            item
        })
        .collect();
    let launched_by_gap = record.launcher_gap.as_ref().map(|gap| {
        serde_json::json!({
            "subject": gap.subject,
            "reason": gap.reason,
        })
    });
    let mut value = serde_json::json!({
        "id": record.id.label(),
        "pid": record.pid,
        "start_time": record.start_time,
        "start_time_unit": "clock_ticks_since_boot",
        "incarnation": record.incarnation,
        "launched_by": launched_by,
        "launched_by_gap": launched_by_gap,
        "launched_by_origin": record.launched_by_origin.label(),
        "launched_by_unit": record.launched_by_unit,
        "image": {
            "authority": record.authority.label(),
            "task_cookie": task_cookie,
            "exec_id": exec_id,
            "exe": exe,
            "exec_observed": record.exec_observed,
        },
        "lifecycle": record.lifecycle.label(),
        "lifecycle_reason": record.lifecycle_reason,
        "first_seen_ns": record.first_seen_ns,
        "last_seen_ns": record.last_seen_ns,
        "retired": record.retired,
    });
    if let Some(metadata) = metadata.metadata(record.id) {
        value["metadata"] = serde_json::to_value(metadata).expect("finite metadata");
    }
    if let Some(hint) = record.app_hint.as_ref() {
        value["app_hint"] = serde_json::json!({
            "value": hint.value,
            "source": hint.source.label(),
        });
    }
    value
}

/// One `--prearm-module` input's report row (additive within v1):
/// the operator spelling, the pinned file's identity, whether any
/// scope member maps it, and the 6.13 interval keys merged from this
/// lane's own attach stamps. The watch value reuses the frozen
/// `PrearmWatch` shape (`since_ns` always present, `until_ns` /
/// `ended_by` / `changed` omitted when unset); `sha256` and
/// `attached_at_ns` render null when unknown; `unobserved_windows` is
/// absent when undisclosed (never-mapped pre-arm, unattached modules)
/// — an explicitly empty list would read as exact, which no producer
/// in this packet claims.
pub(in crate::inventory) fn prearm_json(
    row: &crate::discovery::engine::inventory_coordinator::PrearmReportRow,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "path": row.path,
        "identity": {
            "device": {"major": row.dev.0, "minor": row.dev.1},
            "inode": row.ino,
            "sha256": row.sha256,
        },
        "mapped": row.mapped,
        "watch": row.watch.as_ref().map(|watch| {
            serde_json::to_value(watch).expect("a pre-arm watch interval serializes")
        }),
        "attached_at_ns": row.attached_at_ns,
    });
    if let Some(windows) = row.unobserved_windows.as_ref() {
        value["unobserved_windows"] =
            serde_json::to_value(windows).expect("unobserved windows serialize");
    }
    value
}

pub(in crate::inventory) fn module_json(
    module: &crate::inventory_present::ModuleView,
) -> serde_json::Value {
    let record = module;
    let sha256 = record
        .sha256
        .clone()
        .map(serde_json::Value::from)
        .unwrap_or(serde_json::Value::Null);
    let mut value = serde_json::json!({
        "id": record.id.label(),
        "paths": record.paths.iter().collect::<Vec<_>>(),
        "identity": {
            "device": {"major": record.device_major, "minor": record.device_minor},
            "inode": record.inode,
            "sha256": sha256,
            "build_id": record.build_id,
            "source": record.identity_source,
        },
        "admission": {
            "state": record.admission.label(),
            "class": record.admission_class,
            "endpoints": record.admission_endpoints,
            "reasons": record.admission_reasons,
            "note": if record.admission_class.as_deref() == Some("operator") {
                crate::inspect_system::COUNT_MANIFEST_NOTE
            } else {
                crate::inspect_system::SCAN_ONLY_NOTE
            },
            // Additive (v1): admission-state changes after the first
            // verdict, in order; `[]` while the first verdict stands.
            "history": record.admission_history.iter().map(|change| serde_json::json!({
                "from": change.from.label(),
                "to": change.to.label(),
                "at_ns": change.at_ns,
            })).collect::<Vec<_>>(),
        },
        "lifecycle": record.lifecycle.label(),
        "unloaded_observed": record.unloaded_observed,
        "unbound_use": record.unbound_use.as_ref().map(|unbound| {
            let pids = unbound.pids_sorted();
            serde_json::json!({
                "first_ns": unbound.first_ns,
                "rows": unbound.rows,
                "reasons": unbound.reasons,
                "entries": unbound.entries,
                "images": unbound.images(),
                "images_saturated": unbound.images_saturated,
                "pids": pids.iter().map(|pid| serde_json::json!({
                    "pid_host": pid.pid_host,
                    "first_call_ns": pid.first_call_ns,
                })).collect::<Vec<_>>(),
                "pids_dropped": unbound.pids_dropped,
                "executables": pids.iter().map(|pid| {
                    // The EXEC-joined kernel word, published decoded like
                    // `modules[].identity.device` — never the raw word and
                    // never the stat-domain `callers[].image.exe.dev`.
                    let device = pid.exe.id.device();
                    serde_json::json!({
                        "exe": pid.exe.path,
                        "dev": {"major": device.major, "minor": device.minor},
                        "ino": pid.exe.id.ino(),
                        "resolution": pid.exe.resolution.json_label(),
                        "identity_ambiguous": pid.exe.identity_ambiguous(),
                        "identity_candidates": pid.exe.identity_candidates,
                        "pid_host": pid.pid_host,
                        "first_call_ns": pid.first_call_ns,
                        "calls_at_least": pid.calls_at_least,
                    })
                }).collect::<Vec<_>>(),
            })
        }),
        // Additive (v1): observed `C_Initialize` returns since the
        // semantic lane sealed, with the judged verdict.
        "initialize": {
            "calls": record.init.calls,
            "ok": record.init.ok,
            "already_initialized": record.init.already_initialized,
            "last_error_rv": record.init.last_error_rv.as_ref().map(|error| serde_json::json!({
                "rv": error.rv,
                "rv_hex": error.rv_hex,
                "name": error.name,
            })),
            "status": record.init.status,
            "detail": record.init.detail,
        },
        // Additive (v1, v0.8.0): this module's folded departed
        // callers (their edges and instances left the snapshot).
        // `null` until the first fold.
        "departed_use": record.departed_use.as_ref().map(departed_use_json),
    });
    // Additive (v1, Task 7 section version 8): completed `C_GetInfo`
    // facts for this module. Absent without a completed call.
    if let Some(info) = &record.provider_info {
        value["provider_info"] = crate::inventory_provider_info::provider_info_json(info);
    }
    value
}

/// One module's departed aggregate: per-module truth (one caller's
/// edges at several modules fold into each, so caller counts may
/// name one caller twice; budgets count each caller once). Counts
/// sum, distributions count per variant, mechanism rows keep the
/// edge-row shape with unioned provenance, operations keep the edge
/// keys with the settlement accounted, identities name the folded
/// callers up to the shared bounds.
pub(in crate::inventory) fn departed_use_json(
    departed: &crate::discovery::caller_registry::DepartedUse,
) -> serde_json::Value {
    let mechanisms = if departed.mechs.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(
            departed
                .mechs
                .iter()
                .map(|(id, row)| {
                    serde_json::json!({
                        "mechanism": id,
                        "mechanism_hex": format!("0x{id:x}"),
                        "name": crate::mechanism_names::mechanism_name(*id),
                        "operations": row.ops.iter().copied().collect::<Vec<_>>(),
                        "calls": row.calls,
                        "errors": row.errors,
                        "last_seen_ns": row.last_seen_ns,
                        "evidence": {
                            "functions": row.functions.iter().cloned().collect::<Vec<_>>(),
                            "returns": row.returns.iter().map(|rv| serde_json::json!({
                                "rv": rv,
                                "rv_hex": format!("0x{rv:x}"),
                                "name": crate::semantics_edge::rv_name(*rv),
                            })).collect::<Vec<_>>(),
                            "truncated": row.truncated,
                        },
                    })
                })
                .collect(),
        )
    };
    let operations = if departed.has_claims {
        let ops = &departed.operations;
        serde_json::json!({
            "calls": ops.calls,
            "started": ops.started,
            "completed": ops.completed,
            "cancelled": ops.cancelled,
            "failed": ops.failed,
            "unknown": ops.unknown,
            "orphans": ops.orphans,
            "dropped": ops.dropped,
            "last_seen_ns": ops.last_seen_ns,
            "active": [],
            "evidence": {
                "state_reconciliations": ops.evidence.state_reconciliations,
                "session_cancel_ambiguities": ops.evidence.session_cancel_ambiguities,
                "session_cancel_unknown_flags": ops.evidence.session_cancel_unknown_flags,
                "operation_state_imports": ops.evidence.operation_state_imports,
                "auth_state_ambiguities": ops.evidence.auth_state_ambiguities,
                "semantic_capture_failures": ops.evidence.semantic_capture_failures,
                "async_duplicates": ops.evidence.async_duplicates,
                "async_evictions": ops.evidence.async_evictions,
                "unmatched_closes": ops.evidence.unmatched_closes,
            },
            "settled_machines": ops.settled_machines,
            "settled_pending": ops.settled_pending,
            "settled_detached": ops.settled_detached,
            "settled_open": ops.settled_open,
            "settled_active": ops.settled_active.iter().map(|((category, state), count)| {
                serde_json::json!({
                    "category": category,
                    "state": state,
                    "count": count,
                })
            }).collect::<Vec<_>>(),
            "settled_active_overflow": ops.settled_active_overflow,
        })
    } else {
        serde_json::Value::Null
    };
    serde_json::json!({
        "first_ns": departed.first_ns,
        "callers": departed.callers,
        "edges": departed.edges,
        "entries": {
            "count": departed.entries,
            "saturated": departed.entries_saturated,
            "first_min_ns": departed.entries_first_min_ns,
            "last_max_ns": departed.entries_last_max_ns,
            "in_flight": departed.entries_in_flight,
            "logical": departed.entries,
            "forwarding": 0,
            "observation": departed.entry_observation.iter().map(|(label, count)| (label.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "coverage": {
                "counted": departed.coverage_counted,
                "witnessed": departed.coverage_witnessed,
                "watched_no_use": departed.coverage_watched_no_use,
                "lossy": departed.coverage_lossy,
                "pid_exit": departed.coverage_pid_exit,
                "unknown": departed.coverage_unknown.iter().map(|(code, count)| (code.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
                "since_min_ns": departed.coverage_since_min_ns,
                "until_min_ns": departed.coverage_until_min_ns,
                "until_max_ns": departed.coverage_until_max_ns,
                "first_min_ns": departed.coverage_first_min_ns,
                "mapped_before_watch": departed.coverage_early,
                "uncounted_before_max_ns": departed.coverage_uncounted_before_max_ns,
                "maybe_mapped_before_watch": departed.coverage_maybe_early,
                "maybe_uncounted_before_max_ns": departed.coverage_maybe_uncounted_before_max_ns,
            },
        },
        "mapping": {
            "state": {
                "mapped": departed.mapping_mapped,
                "ended": departed.mapping_ended,
                "uncertain": departed.mapping_uncertain,
            },
            "evidence": {
                "deep_scan": departed.mapping_deep_scan,
                "maps_match": departed.mapping_maps_match,
            },
            "interruptions": departed.mapping_interruptions,
            "first_min_ns": departed.mapping_first_min_ns,
            "last_max_ns": departed.mapping_last_max_ns,
            "reasons": departed.mapping_reasons.iter().map(|(reason, count)| (reason.clone(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "reasons_overflow": departed.mapping_reasons_overflow,
        },
        "semantics": {
            "labels": departed.semantic_labels.iter().map(|(label, count)| (label.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
        },
        "mechanisms": mechanisms,
        "mechanisms_overflow": {
            "mechs": departed.mechs_overflow,
            "calls": departed.mechs_overflow_calls,
            "errors": departed.mechs_overflow_errors,
        },
        "operations": operations,
        "instances": {
            "folded": departed.instances_folded,
            "observed": departed.instances_observed,
            "uncertain": departed.instances_uncertain,
            "retired": departed.instances_retired,
            "settled_live": departed.instances_settled_live,
            "reasons": departed.instance_reasons.iter().map(|(reason, count)| (reason.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
            "null_reasons": departed.instance_null_reasons,
            "first_min_ns": departed.instance_first_min_ns,
            "last_max_ns": departed.instance_last_max_ns,
            "api_returns": departed.instance_api_returns,
            "api_returns_saturated_rows": departed.instance_api_returns_saturated_rows,
            "historical_only_returns": departed.instance_historical_only_returns,
            "lossy_rows": departed.instance_lossy_rows,
            "loss_reasons": departed.instance_loss_reasons.iter().map(|(reason, count)| (reason.to_string(), serde_json::Value::from(*count))).collect::<serde_json::Map<_, _>>(),
        },
        "identities": departed.identities.values().map(|identity| {
            let exe = identity.exe.as_ref().map(|exe| {
                serde_json::json!({
                    "dev": exe.dev,
                    "ino": exe.ino,
                    "mtime_secs": exe.mtime_secs,
                    "mtime_nanos": exe.mtime_nanos,
                    "path": exe.path,
                })
            });
            serde_json::json!({
                "caller": identity.caller.label(),
                "pid": identity.pid,
                "start_time": identity.start_time,
                "incarnation": identity.incarnation,
                "exe": exe,
                "authority": identity.authority.label(),
                "lifecycle": identity.lifecycle.label(),
                "lifecycle_reason": identity.lifecycle_reason,
                "first_seen_ns": identity.first_seen_ns,
                "last_seen_ns": identity.last_seen_ns,
                "exec_observed": identity.exec_observed,
                "metadata_status": identity.metadata_status.map(|status| status.label()),
            })
        }).collect::<Vec<_>>(),
        "identities_saturated": departed.identities_saturated,
        "identities_dropped": departed.identities_dropped,
        "folded_instances": departed.folded_instances.iter().map(|(instance, caller)| {
            serde_json::json!({
                "id": instance.label(),
                "caller": caller.label(),
            })
        }).collect::<Vec<_>>(),
        "folded_instances_saturated": departed.folded_instances_saturated,
        "folded_instances_dropped": departed.folded_instances_dropped,
    })
}

pub(crate) fn edge_json(edge: &crate::inventory_present::EdgeView) -> serde_json::Value {
    serde_json::json!({
        "caller": edge.caller.label(),
        "module": edge.module.label(),
        "mapping": {
            "state": edge.mapping.label(),
            "evidence": edge.mapping_evidence.label(),
            "reason": edge.mapping_reason,
            "first_seen_ns": edge.mapping_first_seen_ns,
            "last_seen_ns": edge.mapping_last_seen_ns,
            "interruptions": edge.mapping_interruptions,
        },
        "entries": {
            "count": edge.entry_count,
            "saturated": edge.entry_saturated,
            "cap": crate::discovery::caller_registry::MAX_EDGE_ENTRY_COUNT,
            "first_seen_ns": edge.entry_first_seen_ns,
            "last_seen_ns": edge.entry_last_seen_ns,
            "in_flight": edge.entry_in_flight,
            "observation": edge.entry_observation,
            "coverage": edge_coverage_json(edge),
        },
        // S1: the summary label (`observed`, or the `unknown` reason),
        // plus — only when the edge holds claims — the mechanism rows
        // and operation aggregates. Unknown edges keep the exact U0
        // label with null details, never an invented state.
        "semantics": edge.semantics.label,
        "mechanisms": mechanisms_json(&edge.semantics.mechanisms),
        "operations": operations_json(edge.semantics.operations.as_ref()),
    })
}

/// A row's coverage, with the instants from and through which its count is
/// complete.
fn edge_coverage_json(edge: &crate::inventory_present::EdgeView) -> serde_json::Value {
    let mut coverage = coverage_json(&edge.coverage);
    if let Some(until_ns) = edge.counted_until_ns {
        coverage["until_ns"] = until_ns.into();
    }
    let earlier = edge.earlier_calls();
    coverage["uncounted_before_ns"] = earlier
        .and_then(crate::discovery::caller_registry::EarlierCalls::missing_before_ns)
        .into();
    coverage["maybe_uncounted_before_ns"] = earlier
        .and_then(crate::discovery::caller_registry::EarlierCalls::may_be_missing_before_ns)
        .into();
    coverage
}

pub(crate) fn instance_json(
    instance: &crate::inventory_present::InstanceView,
) -> serde_json::Value {
    serde_json::json!({
        "id": instance.id.label(), "caller": instance.caller.label(),
        "module": instance.module.label(), "state": instance.state.label(),
        "reason": instance.reason, "first_seen_ns": instance.first_seen_ns,
        "last_seen_ns": instance.last_seen_ns,
    })
}

pub(crate) fn instance_semantic_json(
    edge: &crate::inventory_present::InstanceSemanticView,
) -> serde_json::Value {
    serde_json::json!({
        "caller": edge.caller.label(), "module": edge.module.label(),
        "instance": edge.instance.label(),
        "entries": { "unit": "api_entries", "count": null, "observation": "unavailable" },
        "api_returns": { "unit": "api_returns", "count": edge.api_returns,
            "saturated": edge.saturated, "historical_only_returns": edge.historical_only_returns },
        "semantics": edge.semantics.label,
        "mechanisms": mechanisms_json(&edge.semantics.mechanisms),
        "operations": operations_json(edge.semantics.operations.as_ref()),
        "coverage": { "lossy": edge.lossy, "reasons": edge.reasons },
    })
}

/// Additive (v1) per-edge usage coverage: the state, its instants
/// (`since_ns` for counted and watched, `until_ns` for a watch that
/// ended — the last proven-clean instant — and `first_ns` for
/// witnessed), the lossy flag (counted only; `null` otherwise), and —
/// for unknown — the reason code plus its detail. Every key is always
/// present (`null` when it does not apply), so consumers see one shape.
pub(in crate::inventory) fn coverage_json(coverage: &UseCoverage) -> serde_json::Value {
    let (since_ns, until_ns, first_ns, lossy, reason, detail) = match coverage {
        UseCoverage::Counted {
            since_ns,
            lossy,
            pid_exit,
        } => (
            Some(*since_ns),
            None,
            None,
            Some(*lossy),
            None,
            pid_exit.then_some("the PID target exited"),
        ),
        UseCoverage::Witnessed { first_ns } => (None, None, Some(*first_ns), None, None, None),
        UseCoverage::WatchedNoUse { since_ns, until_ns } => {
            (Some(*since_ns), *until_ns, None, None, None, None)
        }
        UseCoverage::Unknown(reason) => {
            (None, None, None, None, Some(reason.code()), reason.detail())
        }
    };
    serde_json::json!({
        "state": coverage.state(),
        "since_ns": since_ns,
        "until_ns": until_ns,
        "first_ns": first_ns,
        "lossy": lossy,
        "reason": reason,
        "detail": detail,
    })
}

/// S1 mechanism rows: verbatim ids (+ hex), registered names (null
/// for vendor/unregistered ids), operation categories, counts,
/// recency, and provenance. `null` when no mechanism was attributed
/// (unknown edges, or operation-only evidence) — never `[]`-as-fact.
pub(in crate::inventory) fn mechanisms_json(
    mechanisms: &[crate::inventory_present::MechanismView],
) -> serde_json::Value {
    if mechanisms.is_empty() {
        return serde_json::Value::Null;
    }
    serde_json::Value::Array(
        mechanisms
            .iter()
            .map(|mech| {
                serde_json::json!({
                    "mechanism": mech.id,
                    "mechanism_hex": format!("0x{:x}", mech.id),
                    "name": mech.name,
                    "operations": mech.operations,
                    "calls": mech.calls,
                    "errors": mech.errors,
                    "last_seen_ns": mech.last_seen_ns,
                    "evidence": {
                        "functions": mech.functions,
                        "returns": mech.returns.iter().map(|rv| serde_json::json!({
                            "rv": rv,
                            "rv_hex": format!("0x{rv:x}"),
                            "name": crate::semantics_edge::rv_name(*rv),
                        })).collect::<Vec<_>>(),
                        "truncated": mech.truncated,
                    },
                })
            })
            .collect(),
    )
}

/// S1 operation aggregates: separate API-call and operation counts,
/// explicit end states, unknown-origin orphans, bound refusals, and
/// the live machines. `null` exactly when the edge holds no claims.
pub(in crate::inventory) fn operations_json(
    operations: Option<&crate::inventory_present::OperationsView>,
) -> serde_json::Value {
    let Some(operations) = operations else {
        return serde_json::Value::Null;
    };
    serde_json::json!({
        "calls": operations.calls,
        "started": operations.started,
        "completed": operations.completed,
        "cancelled": operations.cancelled,
        "failed": operations.failed,
        "unknown": operations.unknown,
        "orphans": operations.orphans,
        "dropped": operations.dropped,
        "last_seen_ns": operations.last_seen_ns,
        "active": operations.active.iter().map(|op| serde_json::json!({
            "category": op.category,
            "state": op.state,
            "count": op.count,
        })).collect::<Vec<_>>(),
        "evidence": {
            "state_reconciliations": operations.evidence.state_reconciliations,
            "session_cancel_ambiguities": operations.evidence.session_cancel_ambiguities,
            "session_cancel_unknown_flags": operations.evidence.session_cancel_unknown_flags,
            "operation_state_imports": operations.evidence.operation_state_imports,
            "auth_state_ambiguities": operations.evidence.auth_state_ambiguities,
            "semantic_capture_failures": operations.evidence.semantic_capture_failures,
            "async_duplicates": operations.evidence.async_duplicates,
            "async_evictions": operations.evidence.async_evictions,
            "unmatched_closes": operations.evidence.unmatched_closes,
        },
    })
}

/// Stages the scope-level `pid namespace` gap when `/proc` PIDs are not
/// the kernel's (nested observer or foreign `/proc`); it publishes with the
/// first pass, so the snapshot and the event stream carry it alike.
pub(in crate::inventory) fn stage_numbering_gap<S: ProcessSource>(
    coordinator: &mut InventoryCoordinator<S>,
    numbering: &crate::pidns::PidNumbering,
) {
    if let Some((subject, reason)) = crate::pidns::numbering_gap(numbering) {
        coordinator.note_scope_gap(subject.to_string(), reason);
    }
}
