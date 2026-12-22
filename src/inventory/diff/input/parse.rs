//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/diff/input.rs

use super::*;

pub(super) fn parse_caller(o: &Object<'_>) -> Result<Caller> {
    let image = o.object("image")?;
    let exe = if image.value("exe")?.is_null() {
        None
    } else {
        let e = image.object("exe")?;
        Some(Exe {
            dev: e.uint("dev")?,
            ino: e.uint("ino")?,
            mtime_secs: e.int("mtime_secs")?,
            mtime_nanos: e.int("mtime_nanos")?,
            path: e.text_null("path")?,
        })
    };
    Ok(Caller {
        pid: o.uint32("pid")?,
        start_time: o.uint_null("start_time")?,
        start_time_unit: o.text("start_time_unit")?,
        incarnation: o.uint("incarnation")?,
        image: Image {
            authority: image.label("authority", &["native_exact", "scan_pinned"])?,
            task_cookie: image.uint_null("task_cookie")?,
            exec_id: image.uint_null("exec_id")?,
            exe,
            exec_observed: image.boolean("exec_observed")?,
        },
        lifecycle: o.label(
            "lifecycle",
            &["mapped", "exited", "exec_retired", "unknown"],
        )?,
        lifecycle_reason: o.text_null("lifecycle_reason")?,
        first_seen_ns: o.uint("first_seen_ns")?,
        last_seen_ns: o.uint("last_seen_ns")?,
        retired: o.boolean("retired")?,
    })
}
pub(super) fn parse_module(o: &Object<'_>) -> Result<Module> {
    let identity = o.object("identity")?;
    let device = identity.object("device")?;
    let sha256 = identity
        .text_null("sha256")?
        .map(|digest| {
            ensure!(
                digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
                "{}.sha256: expected 64 ASCII hex digits",
                identity.path
            );
            Ok(digest.to_ascii_lowercase())
        })
        .transpose()?;
    let a = o.object("admission")?;
    let history = if a.fields.contains_key("history") {
        Some(
            a.array("history")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let h = Object::new(v, format!("{}.history[{i}]", a.path))?;
                    Ok(AdmissionChange {
                        from: h.label("from", ADMISSION)?,
                        to: h.label("to", ADMISSION)?,
                        at_ns: h.uint("at_ns")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        )
    } else {
        None
    };
    let admission_details = Admission {
        state: a.label("state", ADMISSION)?,
        class: a.text_null("class")?,
        endpoints: a.uint_null("endpoints")?,
        reasons: a.strings("reasons")?,
        note: a.text("note")?,
        history,
    };
    let unbound_use = o
        .optional_object("unbound_use", true)?
        .map(|u| {
            // Captures that predate folded entry counts carry no
            // `entries` key; they read as zero, never as a refusal.
            let entries = if u.fields.contains_key("entries") {
                u.uint("entries")?
            } else {
                0
            };
            // Slice-1 keys, absent in old captures.
            let images = if u.fields.contains_key("images") {
                u.uint("images")?
            } else {
                0
            };
            let images_saturated = if u.fields.contains_key("images_saturated") {
                u.boolean("images_saturated")?
            } else {
                false
            };
            // Part-C keys, absent in old captures.
            let pids = if u.fields.contains_key("pids") {
                u.array("pids")?
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let p = Object::new(v, format!("{}.pids[{i}]", u.path))?;
                        Ok::<_, anyhow::Error>(UnboundPid {
                            pid_host: p.uint32("pid_host")?,
                            first_call_ns: p.uint("first_call_ns")?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            let pids_dropped = if u.fields.contains_key("pids_dropped") {
                u.uint("pids_dropped")?
            } else {
                0
            };
            // Executable names, absent in old captures.
            let executables = if u.fields.contains_key("executables") {
                u.array("executables")?
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let e = Object::new(v, format!("{}.executables[{i}]", u.path))?;
                        // The published `{major, minor}` pair, re-encoded
                        // to the kernel word through the one shared encode
                        // so diff comparisons stay on the join key.
                        let dev = e.object("dev")?;
                        let device = scopekit_procfs::maps::Device {
                            major: u64::from(dev.uint32("major")?),
                            minor: u64::from(dev.uint32("minor")?),
                        };
                        Ok::<_, anyhow::Error>(UnboundExe {
                            exe: e.text_null("exe")?,
                            dev: scopekit_identity::dev::MapsDev::from(device)
                                .to_kernel()
                                .word(),
                            ino: e.uint("ino")?,
                            resolution: e.text("resolution")?,
                            pid_host: e.uint32("pid_host")?,
                            first_call_ns: e.uint("first_call_ns")?,
                            calls_at_least: e.uint("calls_at_least")?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            Ok::<_, anyhow::Error>(UnboundUse {
                first_ns: u.uint("first_ns")?,
                rows: u.uint("rows")?,
                reasons: u.u64_map("reasons")?,
                entries,
                images,
                images_saturated,
                pids,
                pids_dropped,
                executables,
            })
        })
        .transpose()?;
    Ok(Module {
        paths: o.strings("paths")?,
        device_major: device.uint32("major")?,
        device_minor: device.uint32("minor")?,
        inode: identity.uint("inode")?,
        sha256,
        build_id: identity.text_null("build_id")?,
        identity_source: identity.text_null("source")?,
        admission: admission_details,
        lifecycle: o.label("lifecycle", &["mapped", "unloaded", "unknown"])?,
        unloaded_observed: o.boolean("unloaded_observed")?,
        unbound_use,
        departed_use: parse_departed_use(o)?,
    })
}

/// The per-module departed aggregate (additive within v1): absent or
/// null in captures without a fold. Instants are not compared (times
/// are not identity); every count, distribution, breakdown row and
/// named identity is.
pub(super) fn parse_departed_use(o: &Object<'_>) -> Result<Option<DepartedUse>> {
    let Some(d) = o.optional_object("departed_use", true)? else {
        return Ok(None);
    };
    let entries = d.object("entries")?;
    let coverage = entries.object("coverage")?;
    let mapping = d.object("mapping")?;
    let mapping_state = mapping.object("state")?;
    let mapping_evidence = mapping.object("evidence")?;
    let semantics = d.object("semantics")?;
    let mechanisms = match d.fields.get("mechanisms") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(_) => d
            .array("mechanisms")?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let m = Object::new(v, format!("{}.mechanisms[{i}]", d.path))?;
                let evidence = m.object("evidence")?;
                Ok::<_, anyhow::Error>(DepartedMech {
                    mechanism: m.uint("mechanism")?,
                    name: m.text_null("name")?,
                    operations: m.strings("operations")?,
                    calls: m.uint("calls")?,
                    errors: m.uint("errors")?,
                    functions: evidence.strings("functions")?,
                    returns: evidence
                        .array("returns")?
                        .iter()
                        .enumerate()
                        .map(|(j, rv)| {
                            Object::new(rv, format!("{}.returns[{j}]", d.path))?.uint("rv")
                        })
                        .collect::<Result<Vec<_>>>()?,
                    truncated: evidence.boolean("truncated")?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let overflow = d.object("mechanisms_overflow")?;
    let operations = d
        .optional_object("operations", true)?
        .map(|o| {
            let evidence = o.object("evidence")?;
            let mut settled_active = o
                .array("settled_active")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let s = Object::new(v, format!("{}.settled_active[{i}]", d.path))?;
                    Ok::<_, anyhow::Error>(DepartedSettled {
                        category: s.text("category")?,
                        state: s.text("state")?,
                        count: s.uint("count")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            settled_active.sort_by(|a, b| (&a.category, &a.state).cmp(&(&b.category, &b.state)));
            Ok::<_, anyhow::Error>(DepartedOperations {
                calls: o.uint("calls")?,
                started: o.uint("started")?,
                completed: o.uint("completed")?,
                cancelled: o.uint("cancelled")?,
                failed: o.uint("failed")?,
                unknown: o.uint("unknown")?,
                orphans: o.uint("orphans")?,
                dropped: o.uint("dropped")?,
                evidence: evidence.u64_map_fields()?,
                settled_machines: o.uint("settled_machines")?,
                settled_pending: o.uint("settled_pending")?,
                settled_detached: o.uint("settled_detached")?,
                settled_open: o.uint("settled_open")?,
                settled_active,
                settled_active_overflow: o.uint("settled_active_overflow")?,
            })
        })
        .transpose()?;
    let instances = d.object("instances")?;
    let identities = d
        .array("identities")?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let p = Object::new(v, format!("{}.identities[{i}]", d.path))?;
            let (exe_dev, exe_ino, exe_path) = match p.optional_object("exe", true)? {
                None => (None, None, None),
                Some(exe) => (
                    Some(exe.uint("dev")?),
                    Some(exe.uint("ino")?),
                    exe.text_null("path")?,
                ),
            };
            Ok::<_, anyhow::Error>(DepartedIdentity {
                caller: p.text("caller")?,
                pid: p.uint32("pid")?,
                start_time: p.uint_null("start_time")?,
                incarnation: p.uint("incarnation")?,
                exe_dev,
                exe_ino,
                exe_path,
                authority: p.text("authority")?,
                lifecycle: p.text("lifecycle")?,
                lifecycle_reason: p.text_null("lifecycle_reason")?,
                exec_observed: p.boolean("exec_observed")?,
                metadata_status: p.text_null("metadata_status")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(DepartedUse {
        callers: d.uint("callers")?,
        edges: d.uint("edges")?,
        entries: DepartedEntries {
            count: entries.uint("count")?,
            saturated: entries.uint("saturated")?,
            in_flight: entries.uint("in_flight")?,
            logical: entries.uint("logical")?,
            forwarding: entries.uint("forwarding")?,
            observation: entries.u64_map("observation")?,
            counted: coverage.uint("counted")?,
            witnessed: coverage.uint("witnessed")?,
            watched_no_use: coverage.uint("watched_no_use")?,
            lossy: coverage.uint("lossy")?,
            pid_exit: coverage.uint("pid_exit")?,
            unknown: coverage.u64_map("unknown")?,
        },
        mapping: DepartedMapping {
            mapped: mapping_state.uint("mapped")?,
            ended: mapping_state.uint("ended")?,
            uncertain: mapping_state.uint("uncertain")?,
            deep_scan: mapping_evidence.uint("deep_scan")?,
            maps_match: mapping_evidence.uint("maps_match")?,
            interruptions: mapping.uint("interruptions")?,
            reasons: mapping.u64_map("reasons")?,
            reasons_overflow: mapping.uint("reasons_overflow")?,
        },
        semantic_labels: semantics.u64_map("labels")?,
        mechanisms,
        mechs_overflow: overflow.uint("mechs")?,
        mechs_overflow_calls: overflow.uint("calls")?,
        mechs_overflow_errors: overflow.uint("errors")?,
        operations,
        instances: DepartedInstances {
            folded: instances.uint("folded")?,
            observed: instances.uint("observed")?,
            uncertain: instances.uint("uncertain")?,
            retired: instances.uint("retired")?,
            settled_live: instances.uint("settled_live")?,
            reasons: instances.u64_map("reasons")?,
            null_reasons: instances.uint("null_reasons")?,
            api_returns: instances.uint("api_returns")?,
            api_returns_saturated_rows: instances.uint("api_returns_saturated_rows")?,
            historical_only_returns: instances.uint("historical_only_returns")?,
            lossy_rows: instances.uint("lossy_rows")?,
            loss_reasons: instances.u64_map("loss_reasons")?,
        },
        identities,
        identities_saturated: d.boolean("identities_saturated")?,
        identities_dropped: d.uint("identities_dropped")?,
    }))
}
pub(super) fn parse_edge(o: &Object<'_>, caller: usize, module: usize) -> Result<Edge> {
    let m = o.object("mapping")?;
    let e = o.object("entries")?;
    let coverage_details = e
        .optional_object("coverage", false)?
        .map(|c| {
            Ok::<_, anyhow::Error>(Coverage {
                state: c.label(
                    "state",
                    &["counted", "witnessed", "watched_no_use", "unknown"],
                )?,
                since_ns: c.uint_null("since_ns")?,
                until_ns: c.uint_null("until_ns")?,
                first_ns: c.uint_null("first_ns")?,
                lossy: c.bool_null("lossy")?,
                reason: c.label_null("reason", UNKNOWN_REASONS)?,
                detail: c.text_null("detail")?,
            })
        })
        .transpose()?;
    let mechanisms = match o.fields.get("mechanisms") {
        None | Some(Value::Null) => None,
        Some(_) => Some(
            o.array("mechanisms")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    parse_mechanism(&Object::new(v, format!("{}.mechanisms[{i}]", o.path))?)
                })
                .collect::<Result<Vec<_>>>()?,
        ),
    };
    let operations = o
        .optional_object("operations", true)?
        .map(|p| parse_operations(&p))
        .transpose()?;
    Ok(Edge {
        caller,
        module,
        mapping: Mapping {
            state: m.label("state", &["mapped", "ended", "uncertain"])?,
            evidence: m.optional_label("evidence", &["deep_scan", "maps_match"])?,
            reason: m.text_null("reason")?,
            first_seen_ns: m.uint("first_seen_ns")?,
            last_seen_ns: m.uint("last_seen_ns")?,
            interruptions: m.uint("interruptions")?,
        },
        entries: Entries {
            count: e.uint("count")?,
            saturated: e.boolean("saturated")?,
            cap: e.uint("cap")?,
            first_seen_ns: e.uint_null("first_seen_ns")?,
            last_seen_ns: e.uint_null("last_seen_ns")?,
            in_flight: e.boolean("in_flight")?,
            observation: e.label(
                "observation",
                &[
                    "observed",
                    "unknown (not admitted)",
                    "unknown (usage observation unavailable)",
                    "unknown (count unavailable; use witnessed)",
                    "unknown (usage observation lossy)",
                ],
            )?,
        },
        coverage: coverage_details,
        semantics: o.label("semantics", SEMANTICS)?,
        mechanisms,
        operations,
    })
}
pub(super) fn parse_observation(o: &Object<'_>) -> Result<Observation> {
    let attach = o
        .optional_object("attach", false)?
        .map(|a| {
            Ok::<_, anyhow::Error>(Attach {
                selection: a.label("selection", &["auto", "multi", "singles"])?,
                mechanism: a.label("mechanism", &["uprobe-multi", "per-offset"])?,
                fallback: a.text_null("fallback")?,
                scope_filter: a.label_null(
                    "scope_filter",
                    &["kernel-pid+bpf", "perf-task+bpf", "bpf-cgroup"],
                )?,
            })
        })
        .transpose()?;
    let lifecycle = o
        .optional_object("lifecycle", false)?
        .map(|l| {
            Ok::<_, anyhow::Error>(Lifecycle {
                records: l.uint("records")?,
                ring_loss: l.uint("ring_loss")?,
                malformed: l.uint("malformed")?,
                failed_quanta: l.uint("failed_quanta")?,
                recovery_rescans: l.uint("recovery_rescans")?,
            })
        })
        .transpose()?;
    let native_witnesses = o
        .optional_object("native_witnesses", false)?
        .map(|n| {
            let p = n.object("placement")?;
            // Slice-1 keys, absent in old captures.
            let unbound_images = if n.fields.contains_key("unbound_images") {
                n.uint("unbound_images")?
            } else {
                0
            };
            let unbound_images_saturated = if n.fields.contains_key("unbound_images_saturated") {
                n.boolean("unbound_images_saturated")?
            } else {
                false
            };
            let identity_unavailable = if n.fields.contains_key("identity_unavailable") {
                n.uint("identity_unavailable")?
            } else {
                0
            };
            let identity_budget_exhausted = if n.fields.contains_key("identity_budget_exhausted") {
                n.boolean("identity_budget_exhausted")?
            } else {
                false
            };
            Ok::<_, anyhow::Error>(NativeWitnesses {
                rows: n.uint("rows")?,
                bound: n.uint("bound")?,
                unbound: n.uint("unbound")?,
                pending: n.uint("pending")?,
                integrity: n.uint("integrity")?,
                unbound_reasons: n.u64_map("unbound_reasons")?,
                placement: Placement {
                    edge: p.uint("edge")?,
                    module: p.uint("module")?,
                    ambiguous: p.uint("ambiguous")?,
                    unresolved: p.uint("unresolved")?,
                },
                unbound_images,
                unbound_images_saturated,
                identity_unavailable,
                identity_budget_exhausted,
            })
        })
        .transpose()?;
    Ok(Observation {
        started_ns: o.uint("started_ns")?,
        ended_ns: o.uint("ended_ns")?,
        passes: o.uint("passes")?,
        usage_feed: o.boolean("usage_feed")?,
        lane: o.optional_label("lane", &["native"])?,
        settlement: o.optional_label("settlement", &["unsettled"])?,
        retirement: o.optional_label("retirement", &["closed", "unsettled"])?,
        attach,
        lifecycle,
        native_witnesses,
    })
}
pub(super) fn parse_budget(o: &Object<'_>) -> Result<Budget> {
    Ok(Budget {
        limit: o.uint("limit")?,
        occupied: o.uint("occupied")?,
        refused: o.uint("refused")?,
    })
}
pub(super) fn parse_budgets(o: &Object<'_>) -> Result<Budgets> {
    let c = o.object("counters")?;
    let s = o.object("semantic_state")?;
    let r = o.object("retained_history")?;
    let inventory_endpoints = o
        .optional_object("inventory_endpoints", false)?
        .map(|b| {
            Ok::<_, anyhow::Error>(InventoryEndpoints {
                limit: b.uint("limit")?,
                occupied: b.uint("occupied")?,
                refused: if b.fields.contains_key("refused") {
                    Some(b.uint("refused")?)
                } else {
                    None
                },
            })
        })
        .transpose()?;
    let inventory_attach_modules = o
        .optional_object("inventory_attach_modules", false)?
        .map(|b| parse_budget(&b))
        .transpose()?;
    let native_preadmission = o
        .optional_object("native_preadmission", true)?
        .map(|b| {
            Ok::<_, anyhow::Error>(Preadmission {
                limit: b.uint("limit")?,
                occupied: b.uint("occupied")?,
                refused: b.uint("refused")?,
                pruned: b.uint("pruned")?,
            })
        })
        .transpose()?;
    Ok(Budgets {
        callers: parse_budget(&o.object("callers")?)?,
        modules: parse_budget(&o.object("modules")?)?,
        edges: parse_budget(&o.object("edges")?)?,
        endpoints: parse_budget(&o.object("endpoints")?)?,
        inventory_endpoints,
        inventory_attach_modules,
        counters: Counters {
            cap: c.uint("cap")?,
            observed_edges: c.uint("observed_edges")?,
            saturated_edges: c.uint("saturated_edges")?,
        },
        semantic_state: SemanticBudget {
            limit: s.uint("limit")?,
            occupied: s.uint("occupied")?,
            status: s.label("status", &["withheld", "observed"])?,
            unknown_edges: s.uint("unknown_edges")?,
            refused: s.uint("refused")?,
        },
        retained_history: RetainedHistory {
            limit: r.uint("limit")?,
            retained: r.uint("retained")?,
            suppressed: r.uint("suppressed")?,
        },
        native_preadmission,
    })
}
pub(super) fn parse_mechanism(o: &Object<'_>) -> Result<Mechanism> {
    let e = o.object("evidence")?;
    let returns = e
        .array("returns")?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let r = Object::new(v, format!("{}.returns[{i}]", e.path))?;
            Ok(Return {
                rv: r.uint("rv")?,
                rv_hex: r.text("rv_hex")?,
                name: r.text_null("name")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Mechanism {
        mechanism: o.uint("mechanism")?,
        mechanism_hex: o.text("mechanism_hex")?,
        name: o.text_null("name")?,
        operations: o.strings("operations")?,
        calls: o.uint("calls")?,
        errors: o.uint("errors")?,
        last_seen_ns: o.uint("last_seen_ns")?,
        evidence: MechanismEvidence {
            functions: e.strings("functions")?,
            returns,
            truncated: e.boolean("truncated")?,
        },
    })
}
pub(super) fn parse_operations(o: &Object<'_>) -> Result<Operations> {
    let e = o.object("evidence")?;
    let active = o
        .array("active")?
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let a = Object::new(v, format!("{}.active[{i}]", o.path))?;
            Ok(ActiveOperation {
                category: a.text("category")?,
                state: a.label("state", &["initialized", "in_progress"])?,
                count: a.uint("count")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Operations {
        calls: o.uint("calls")?,
        started: o.uint("started")?,
        completed: o.uint("completed")?,
        cancelled: o.uint("cancelled")?,
        failed: o.uint("failed")?,
        unknown: o.uint("unknown")?,
        orphans: o.uint("orphans")?,
        dropped: o.uint("dropped")?,
        last_seen_ns: o.uint("last_seen_ns")?,
        active,
        evidence: OperationEvidence {
            state_reconciliations: e.uint("state_reconciliations")?,
            session_cancel_ambiguities: e.uint("session_cancel_ambiguities")?,
            session_cancel_unknown_flags: e.uint("session_cancel_unknown_flags")?,
            operation_state_imports: e.uint("operation_state_imports")?,
            auth_state_ambiguities: e.uint("auth_state_ambiguities")?,
            semantic_capture_failures: e.uint("semantic_capture_failures")?,
            async_duplicates: e.uint("async_duplicates")?,
            async_evictions: e.uint("async_evictions")?,
            unmatched_closes: e.uint("unmatched_closes")?,
        },
    })
}
