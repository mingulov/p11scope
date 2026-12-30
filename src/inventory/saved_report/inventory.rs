//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The inventory document: every row typed, every required field present.

use anyhow::{Context as _, Result, ensure};
use p11scope_model::UnknownReason;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use super::object::{Object, sha256};
use super::sections;
use super::types::{
    ActiveOperation, Admission, AdmissionChange, Attach, Budget, Budgets, Caller, Clock, Counters,
    Coverage, CryptoFacts, DepartedEntries, DepartedIdentity, DepartedInstances, DepartedMapping,
    DepartedMech, DepartedOperations, DepartedSettled, DepartedSources, DepartedUse, Edge, Entries,
    Exe, Gap, Image, Instance, Lifecycle, Mapping, Mechanism, MechanismEvidence, Module,
    NativeWitnesses, Observation, OperationEvidence, Operations, PidNamespace, Placement,
    Preadmission, Refusal, RetainedHistory, Return, SavedInventory, SemanticBudget, Snapshot,
    UnboundExe, UnboundPid, UnboundUse,
};
use crate::discovery::caller_registry::EntryObservation;
use crate::semantics_edge::EDGE_SEMANTIC_LABELS;

const ADMISSION: &[&str] = &["admitted", "refused", "unresolved"];

/// The one reading of a saved inventory. The caller has already decided that
/// `value` says it is one, and counted its rows.
pub(super) fn convert(value: &Value) -> Result<SavedInventory> {
    let root = Object::new(value, "root")?;
    let mut caller_ids = BTreeMap::new();
    let mut callers = Vec::new();
    for (i, v) in root.array("callers")?.iter().enumerate() {
        let o = Object::new(v, format!("callers[{i}]"))?;
        ensure!(
            caller_ids.insert(o.text("id")?, i).is_none(),
            "callers[{i}]: duplicate caller id"
        );
        callers.push(parse_caller(&o)?);
    }
    let mut module_ids = BTreeMap::new();
    let mut modules = Vec::new();
    let mut provider_info = Vec::new();
    let mut departed = Vec::new();
    for (i, v) in root.array("modules")?.iter().enumerate() {
        let o = Object::new(v, format!("modules[{i}]"))?;
        ensure!(
            module_ids.insert(o.text("id")?, i).is_none(),
            "modules[{i}]: duplicate module id"
        );
        let (module, sources) = parse_module(&o)?;
        modules.push(module);
        departed.push(sources);
        provider_info.push(sections::provider_info(&o)?);
    }
    let mut pairs = BTreeSet::new();
    let mut edges = Vec::new();
    for (i, v) in root.array("edges")?.iter().enumerate() {
        let o = Object::new(v, format!("edges[{i}]"))?;
        let caller = resolve(&o, "caller", &caller_ids)?;
        let module = resolve(&o, "module", &module_ids)?;
        ensure!(
            pairs.insert((caller, module)),
            "edges[{i}]: duplicate edge pair"
        );
        edges.push(parse_edge(&o, caller, module)?);
    }
    let mut gaps = Vec::new();
    for (i, v) in root.array("gaps")?.iter().enumerate() {
        let o = Object::new(v, format!("gaps[{i}]"))?;
        let repeats = o.uint("repeats")?;
        ensure!(repeats >= 1, "gaps[{i}].repeats: expected positive count");
        let budget = o
            .object_null("budget")?
            .map(|b| {
                Ok::<_, anyhow::Error>(Refusal {
                    resource: b.text("resource")?,
                    limit: b.uint("limit")?,
                    requested: b.uint("requested")?,
                })
            })
            .transpose()?;
        let pid = o
            .uint_null("pid")?
            .map(u32::try_from)
            .transpose()
            .with_context(|| format!("gaps[{i}].pid: u32 overflow"))?;
        gaps.push(Gap {
            caller: resolve_null(&o, "caller", &caller_ids)?,
            module: resolve_null(&o, "module", &module_ids)?,
            pid,
            subject: o.text("subject")?,
            reason: o.text("reason")?,
            budget,
            repeats,
        });
    }
    let c = root.object("clock")?;
    let clock = Clock {
        basis: c.text("basis")?,
        unit: c.text("unit")?,
    };
    let mut limitations = Vec::new();
    if clock.basis != "CLOCK_MONOTONIC" {
        limitations.push("unknown_clock_basis".to_owned());
    }
    if clock.unit != "ns" {
        limitations.push("unknown_clock_unit".to_owned());
    }
    if callers
        .iter()
        .any(|c| c.start_time_unit != "clock_ticks_since_boot")
    {
        limitations.push("unknown_start_time_unit".to_owned());
    }
    let p = root.object("pid_namespace")?;
    let pid_namespace = PidNamespace {
        observer: p.label("observer", &["initial", "nested", "unknown"])?,
        kernel_pids: p.label("kernel_pids", &["initial"])?,
        proc_pids: p.label("proc_pids", &["observer", "foreign"])?,
    };
    let ids = Ids {
        callers: &caller_ids,
        modules: &module_ids,
    };
    let sections = sections::read(&root, &ids)?;
    unique_instances(&sections.instances, &departed)?;
    let snapshot = Snapshot {
        scope: root.text("scope")?,
        clock,
        observation: parse_observation(&root.object("observation")?)?,
        budgets: parse_budgets(&root.object("budgets")?)?,
        pid_namespace,
        callers,
        modules,
        edges,
        gaps,
        gaps_suppressed: root.uint("gaps_suppressed")?,
        limitations,
    };
    Ok(SavedInventory {
        snapshot,
        crypto: CryptoFacts {
            caller_ids: labels(caller_ids),
            module_ids: labels(module_ids),
            provider_info,
            departed,
            semantic_edges: sections.semantic_edges,
            instances: sections.instances,
            objects: sections.objects,
            provider_rows: sections.provider_rows,
        },
    })
}

/// An instance id names one instance, whether it still has its own row or was
/// folded into its module: keys are joined to their application through it.
fn unique_instances(live: &[Instance], departed: &[Option<DepartedSources>]) -> Result<()> {
    let mut ids = BTreeSet::new();
    for (i, instance) in live.iter().enumerate() {
        ensure!(
            ids.insert(instance.id.as_str()),
            "root.instances[{i}].id: duplicate instance id"
        );
    }
    for (m, sources) in departed.iter().enumerate() {
        let Some(sources) = sources else { continue };
        for (i, (id, _)) in sources.folded_instances.iter().enumerate() {
            ensure!(
                ids.insert(id.as_str()),
                "root.modules[{m}].departed_use.folded_instances[{i}].id: duplicate instance id"
            );
        }
    }
    Ok(())
}

/// The ids back in row order.
fn labels(ids: BTreeMap<String, usize>) -> Vec<String> {
    let mut rows: Vec<(usize, String)> = ids.into_iter().map(|(id, row)| (row, id)).collect();
    rows.sort_unstable();
    rows.into_iter().map(|(_, id)| id).collect()
}

/// The caller and module ids a row may refer to. Every reference resolves or
/// the document is refused.
pub(super) struct Ids<'a> {
    callers: &'a BTreeMap<String, usize>,
    modules: &'a BTreeMap<String, usize>,
}
impl Ids<'_> {
    pub(super) fn caller(&self, row: &Object<'_>) -> Result<usize> {
        resolve(row, "caller", self.callers)
    }
    pub(super) fn module(&self, row: &Object<'_>) -> Result<usize> {
        resolve(row, "module", self.modules)
    }
}

/// The mechanism rows of an edge; `null` is none attributed.
pub(super) fn mechanisms(row: &Object<'_>) -> Result<Option<Vec<Mechanism>>> {
    if row.value("mechanisms")?.is_null() {
        Ok(None)
    } else {
        row.rows("mechanisms", |m| parse_mechanism(&m)).map(Some)
    }
}

fn parse_caller(o: &Object<'_>) -> Result<Caller> {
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
fn parse_module(o: &Object<'_>) -> Result<(Module, Option<DepartedSources>)> {
    let identity = o.object("identity")?;
    let device = identity.object("device")?;
    let sha256 = sha256(&identity)?;
    let a = o.object("admission")?;
    let history = a
        .array("history")?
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
        .collect::<Result<Vec<_>>>()?;
    let admission_details = Admission {
        state: a.label("state", ADMISSION)?,
        class: a.text_null("class")?,
        endpoints: a.uint_null("endpoints")?,
        reasons: a.strings("reasons")?,
        note: a.text("note")?,
        history,
    };
    let unbound_use = o
        .object_null("unbound_use")?
        .map(|u| {
            let pids = u
                .array("pids")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let p = Object::new(v, format!("{}.pids[{i}]", u.path))?;
                    Ok::<_, anyhow::Error>(UnboundPid {
                        pid_host: p.uint32("pid_host")?,
                        first_call_ns: p.uint("first_call_ns")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let executables = u
                .array("executables")?
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let e = Object::new(v, format!("{}.executables[{i}]", u.path))?;
                    // The published `{major, minor}` pair, re-encoded to
                    // the kernel word through the one shared encode so diff
                    // comparisons stay on the join key.
                    let dev = e.object("dev")?;
                    let device = scopekit_procfs::maps::Device {
                        major: u64::from(dev.uint32("major")?),
                        minor: u64::from(dev.uint32("minor")?),
                    };
                    Ok::<_, anyhow::Error>(UnboundExe {
                        exe: e.text_null("exe")?,
                        dev: scopekit_identity::dev::KernelDev::of_pair(device).word(),
                        ino: e.uint("ino")?,
                        resolution: e.text("resolution")?,
                        pid_host: e.uint32("pid_host")?,
                        first_call_ns: e.uint("first_call_ns")?,
                        calls_at_least: e.uint("calls_at_least")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(UnboundUse {
                first_ns: u.uint("first_ns")?,
                rows: u.uint("rows")?,
                reasons: u.u64_map("reasons")?,
                entries: u.uint("entries")?,
                images: u.uint("images")?,
                images_saturated: u.boolean("images_saturated")?,
                pids,
                pids_dropped: u.uint("pids_dropped")?,
                executables,
            })
        })
        .transpose()?;
    let (departed_use, departed) = match parse_departed_use(o)? {
        Some((use_, sources)) => (Some(use_), Some(sources)),
        None => (None, None),
    };
    let module = Module {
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
        departed_use,
    };
    Ok((module, departed))
}

/// The per-module departed aggregate: null without a fold. Instants are not compared (times
/// are not identity); every count, distribution, breakdown row and
/// named identity is.
fn parse_departed_use(o: &Object<'_>) -> Result<Option<(DepartedUse, DepartedSources)>> {
    let Some(d) = o.object_null("departed_use")? else {
        return Ok(None);
    };
    let entries = d.object("entries")?;
    let coverage = entries.object("coverage")?;
    let mapping = d.object("mapping")?;
    let mapping_state = mapping.object("state")?;
    let mapping_evidence = mapping.object("evidence")?;
    let semantics = d.object("semantics")?;
    let full = if d.value("mechanisms")?.is_null() {
        Vec::new()
    } else {
        d.rows("mechanisms", |m| parse_mechanism(&m))?
    };
    let mechanisms = full
        .iter()
        .map(|m| DepartedMech {
            mechanism: m.mechanism,
            name: m.name.clone(),
            operations: m.operations.clone(),
            calls: m.calls,
            errors: m.errors,
            functions: m.evidence.functions.clone(),
            returns: m.evidence.returns.iter().map(|r| r.rv).collect(),
            truncated: m.evidence.truncated,
        })
        .collect();
    let overflow = d.object("mechanisms_overflow")?;
    let operations = d
        .object_null("operations")?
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
            let (exe_dev, exe_ino, exe_path) = match p.object_null("exe")? {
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
    let sources = DepartedSources {
        mechanisms: full,
        folded_instances: d.rows("folded_instances", |row| {
            Ok((row.text("id")?, row.text("caller")?))
        })?,
        folded_saturated: d.boolean("folded_instances_saturated")?,
        folded_dropped: d.uint("folded_instances_dropped")?,
    };
    let departed = DepartedUse {
        callers: d.uint("callers")?,
        edges: d.uint("edges")?,
        entries: DepartedEntries {
            count: entries.uint("count")?,
            saturated: entries.uint("saturated")?,
            logical: entries.uint("logical")?,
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
            counted_call: (mapping_evidence.fields.contains_key("counted_call"))
                .then(|| mapping_evidence.uint("counted_call"))
                .transpose()?
                .unwrap_or(0),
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
    };
    Ok(Some((departed, sources)))
}
fn parse_edge(o: &Object<'_>, caller: usize, module: usize) -> Result<Edge> {
    let m = o.object("mapping")?;
    let e = o.object("entries")?;
    let c = e.object("coverage")?;
    let coverage = Coverage {
        state: c.label(
            "state",
            &["counted", "witnessed", "watched_no_use", "unknown"],
        )?,
        since_ns: c.uint_null("since_ns")?,
        until_ns: c.uint_null("until_ns")?,
        first_ns: c.uint_null("first_ns")?,
        lossy: c.bool_null("lossy")?,
        reason: c.label_null("reason", UnknownReason::CODES)?,
        detail: c.text_null("detail")?,
    };
    let mechanisms = mechanisms(o)?;
    let operations = o
        .object_null("operations")?
        .map(|p| parse_operations(&p))
        .transpose()?;
    Ok(Edge {
        caller,
        module,
        mapping: Mapping {
            state: m.label("state", &["mapped", "ended", "uncertain"])?,
            evidence: m.label("evidence", &["deep_scan", "maps_match", "counted_call"])?,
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
            observation: e.label("observation", EntryObservation::LABELS)?,
        },
        coverage,
        semantics: o.label("semantics", EDGE_SEMANTIC_LABELS)?,
        mechanisms,
        operations,
    })
}
fn parse_observation(o: &Object<'_>) -> Result<Observation> {
    let attach = o
        .optional_object("attach")?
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
        .optional_object("lifecycle")?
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
    let n = o.object("native_witnesses")?;
    let placement = n.object("placement")?;
    let native_witnesses = NativeWitnesses {
        rows: n.uint("rows")?,
        bound: n.uint("bound")?,
        unbound: n.uint("unbound")?,
        pending: n.uint("pending")?,
        integrity: n.uint("integrity")?,
        unbound_reasons: n.u64_map("unbound_reasons")?,
        placement: Placement {
            edge: placement.uint("edge")?,
            module: placement.uint("module")?,
            ambiguous: placement.uint("ambiguous")?,
            unresolved: placement.uint("unresolved")?,
        },
        unbound_images: n.uint("unbound_images")?,
        unbound_images_saturated: n.boolean("unbound_images_saturated")?,
        identity_unavailable: n.uint("identity_unavailable")?,
        identity_budget_exhausted: n.boolean("identity_budget_exhausted")?,
    };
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
fn parse_budget(o: &Object<'_>) -> Result<Budget> {
    Ok(Budget {
        limit: o.uint("limit")?,
        occupied: o.uint("occupied")?,
        refused: o.uint("refused")?,
    })
}
fn parse_budgets(o: &Object<'_>) -> Result<Budgets> {
    let c = o.object("counters")?;
    let s = o.object("semantic_state")?;
    let r = o.object("retained_history")?;
    let native_preadmission = o
        .object_null("native_preadmission")?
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
        inventory_endpoints: parse_budget(&o.object("inventory_endpoints")?)?,
        inventory_attach_modules: parse_budget(&o.object("inventory_attach_modules")?)?,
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
fn parse_mechanism(o: &Object<'_>) -> Result<Mechanism> {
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
fn parse_operations(o: &Object<'_>) -> Result<Operations> {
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

fn resolve(o: &Object<'_>, key: &str, ids: &BTreeMap<String, usize>) -> Result<usize> {
    ids.get(&o.text(key)?)
        .copied()
        .with_context(|| format!("{}: dangling reference", o.field(key)))
}
fn resolve_null(o: &Object<'_>, key: &str, ids: &BTreeMap<String, usize>) -> Result<Option<usize>> {
    if o.value(key)?.is_null() {
        Ok(None)
    } else {
        resolve(o, key, ids).map(Some)
    }
}
