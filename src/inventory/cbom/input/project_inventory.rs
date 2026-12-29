//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the CBOM says about a saved inventory.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Application, KeyObject, Mechanism, MechanismLimit, Projection, Provider, TOKEN_PIN_STATE_MASK,
    TokenDevice, TokenIdentityKey, add_dependency,
};
use crate::inventory::saved_report::{Established, Mechanism as SavedMechanism, SavedInventory};
use crate::mechanism_names::mechanism_name;
use crate::render::SCHEMA_INVENTORY_V1;

pub(super) fn project_inventory(saved: &SavedInventory) -> Projection {
    let (rows, crypto) = (&saved.snapshot, &saved.crypto);
    let mut out = Projection {
        source_schema: SCHEMA_INVENTORY_V1.to_string(),
        ..Projection::default()
    };
    out.scope_note = Some(rows.scope.clone());
    out.window_note = Some(format!(
        "{}..{} (CLOCK_MONOTONIC ns)",
        rows.observation.started_ns, rows.observation.ended_ns
    ));
    out.passes = Some(rows.observation.passes);
    out.gap_count = rows.gaps.len() as u64;
    out.gaps_suppressed = rows.gaps_suppressed;
    let subjects: BTreeSet<&String> = rows.gaps.iter().map(|gap| &gap.subject).collect();
    out.gap_subjects = subjects.into_iter().cloned().collect();

    // Callers group by executable path; pathless incarnations stay counted.
    let mut app_order: Vec<String> = Vec::new();
    let mut app_incarnations: BTreeMap<String, u64> = BTreeMap::new();
    let mut app_lifecycles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // By caller row, and by caller label for the folded rows.
    let mut caller_app: Vec<Option<String>> = Vec::with_capacity(rows.callers.len());
    let mut caller_path: BTreeMap<&str, String> = BTreeMap::new();
    for (id, caller) in crypto.caller_ids.iter().zip(&rows.callers) {
        let path = caller
            .image
            .exe
            .as_ref()
            .and_then(|exe| exe.path.clone())
            .filter(|path| !path.is_empty());
        caller_app.push(path.clone());
        let Some(path) = path else {
            out.unknowns.callers_unknown_exe += 1;
            continue;
        };
        caller_path.insert(id, path.clone());
        if !app_incarnations.contains_key(&path) {
            app_order.push(path.clone());
        }
        *app_incarnations.entry(path.clone()).or_insert(0) += 1;
        app_lifecycles
            .entry(path)
            .or_default()
            .insert(caller.lifecycle.raw.clone());
    }
    // Folded callers rejoin the same grouping: one component per
    // distinct executable path, incarnations counted, lifecycles
    // unioned. A present-but-unreadable aggregate stays unread, like
    // any unknown additive subtree.
    let mut app_departed: BTreeMap<String, u64> = BTreeMap::new();
    // Folded callers' executable paths by caller label: folded key
    // rows rejoin their application through this, like live rows
    // join through `caller_app`.
    let mut departed_caller_path: BTreeMap<String, String> = BTreeMap::new();
    // One caller folds into every module it touched, so the same
    // caller label repeats across modules; caller labels are never
    // reused, so first sight counts the incarnation once. Pathless
    // sightings keep their own set: the unknown-exe count dedups
    // across modules without consuming the caller's incarnation.
    let mut seen_departed_callers: BTreeSet<String> = BTreeSet::new();
    let mut seen_pathless_departed_callers: BTreeSet<String> = BTreeSet::new();
    for (module, sources) in rows.modules.iter().zip(&crypto.departed) {
        let (Some(departed), Some(sources)) = (&module.departed_use, sources) else {
            continue;
        };
        out.unknowns.departed_identities_dropped = out
            .unknowns
            .departed_identities_dropped
            .saturating_add(departed.identities_dropped);
        if departed.identities_saturated {
            out.unknowns.departed_identities_saturated += 1;
        }
        out.unknowns.departed_folded_instances_dropped = out
            .unknowns
            .departed_folded_instances_dropped
            .saturating_add(sources.folded_dropped);
        if sources.folded_saturated {
            out.unknowns.departed_folded_instances_saturated += 1;
        }
        for identity in &departed.identities {
            let path = identity.exe_path.as_ref().filter(|path| !path.is_empty());
            let Some(path) = path else {
                if seen_pathless_departed_callers.insert(identity.caller.clone()) {
                    out.unknowns.callers_unknown_exe += 1;
                }
                continue;
            };
            if !app_incarnations.contains_key(path) {
                app_order.push(path.clone());
            }
            departed_caller_path
                .entry(identity.caller.clone())
                .or_insert_with(|| path.clone());
            if seen_departed_callers.insert(identity.caller.clone()) {
                *app_incarnations.entry(path.clone()).or_insert(0) += 1;
                *app_departed.entry(path.clone()).or_insert(0) += 1;
            }
            app_lifecycles
                .entry(path.clone())
                .or_default()
                .insert(identity.lifecycle.clone());
        }
    }
    for (index, path) in app_order.iter().enumerate() {
        out.applications.push(Application {
            path: path.clone(),
            incarnations: app_incarnations.get(path).copied().unwrap_or(0),
            departed_incarnations: app_departed.get(path).copied().unwrap_or(0),
            lifecycles: app_lifecycles
                .get(path)
                .map(|set| set.iter().cloned().collect())
                .unwrap_or_default(),
            bom_ref: format!("p11scope:caller:{index}"),
        });
    }
    let app_ref_of = |path: &str| -> Option<String> {
        app_order
            .iter()
            .position(|known| known == path)
            .map(|index| format!("p11scope:caller:{index}"))
    };

    // Modules keep input order; identity fields stay verbatim.
    let mut module_ref: Vec<String> = Vec::with_capacity(rows.modules.len());
    for (index, ((module, id), info)) in rows
        .modules
        .iter()
        .zip(&crypto.module_ids)
        .zip(&crypto.provider_info)
        .enumerate()
    {
        let bom_ref = format!("p11scope:module:{index}");
        module_ref.push(bom_ref.clone());
        let admission = &module.admission;
        out.providers.push(Provider {
            name: module
                .paths
                .first()
                .cloned()
                .unwrap_or_else(|| format!("module {id}")),
            sha256: module.sha256.clone(),
            build_id: module.build_id.clone(),
            admission: Some(format!(
                "{}/{}",
                admission.state.raw,
                admission.class.as_deref().unwrap_or("unknown")
            )),
            lifecycle: Some(module.lifecycle.raw.clone()),
            device: Some(format!("{}:{}", module.device_major, module.device_minor)),
            inode: Some(module.inode),
            endpoints: admission.endpoints,
            // A refused (null) manufacturer omits the supplier.
            supplier: info.as_ref().and_then(|info| info.manufacturer.clone()),
            library_version: info
                .as_ref()
                .map(|info| format!("{}.{}", info.library_major, info.library_minor)),
            bom_ref,
        });
    }

    // Mechanisms union by id across physical and semantic edges.
    #[derive(Default)]
    struct MechAccum {
        name: Option<String>,
        calls: u64,
        errors: u64,
        operations: BTreeSet<String>,
        functions: BTreeSet<String>,
        returns: BTreeSet<String>,
        rows: u64,
        callers: BTreeSet<String>,
        modules: BTreeSet<String>,
    }
    let mut mechs: BTreeMap<u64, MechAccum> = BTreeMap::new();
    let mut edges_seen = 0u64;
    let mut edges_with_mechanisms = 0u64;
    // One mechanism row in the edge-row shape, live or folded: counts
    // sum, categories and provenance union. Attribution stays with the
    // caller: live rows join their edge, folded rows their aggregate.
    let fold_mech_row = |row: &SavedMechanism, entry: &mut MechAccum| {
        entry.rows += 1;
        if entry.name.is_none() {
            entry.name = row.name.clone();
        }
        entry.calls = entry.calls.saturating_add(row.calls);
        entry.errors = entry.errors.saturating_add(row.errors);
        entry.operations.extend(row.operations.iter().cloned());
        entry
            .functions
            .extend(row.evidence.functions.iter().cloned());
        entry.returns.extend(
            row.evidence
                .returns
                .iter()
                .map(|ret| ret.name.clone().unwrap_or_else(|| ret.rv_hex.clone())),
        );
    };
    // Which providers the mechanism calls came from.
    let mut calling = crate::provider_sum::ProviderSum::<String>::default();
    let mut fold_edge =
        |caller: usize,
         module: usize,
         mechanisms: Option<&[SavedMechanism]>,
         out: &mut Projection,
         calling: &mut crate::provider_sum::ProviderSum<String>| {
            edges_seen += 1;
            let app = caller_app[caller].clone();
            let provider = &module_ref[module];
            // The observed mapping itself joins application and provider,
            // even when this edge carries no mechanism claims.
            if let Some(app) = app.as_deref().and_then(app_ref_of) {
                add_dependency(&mut out.dependencies, &app, provider);
            }
            let Some(rows) = mechanisms.filter(|rows| !rows.is_empty()) else {
                return;
            };
            edges_with_mechanisms += 1;
            for row in rows {
                let entry = mechs.entry(row.mechanism).or_default();
                fold_mech_row(row, entry);
                if let Some(app) = &app {
                    entry.callers.insert(app.clone());
                }
                entry.modules.insert(provider.clone());
                calling.add(Some(provider.clone()), row.calls, 0, 0);
            }
        };
    for edge in &rows.edges {
        fold_edge(
            edge.caller,
            edge.module,
            edge.mechanisms.as_deref(),
            &mut out,
            &mut calling,
        );
    }
    for edge in &crypto.semantic_edges {
        fold_edge(
            edge.caller,
            edge.module,
            edge.mechanisms.as_deref(),
            &mut out,
            &mut calling,
        );
    }
    // Folded mechanism rows merge into the same per-id totals: the
    // fold preserves the edge-row shape. Overflow rows past the
    // bounds have no id to merge under, so their sums stay named
    // unknowns instead.
    for (index, (module, sources)) in rows.modules.iter().zip(&crypto.departed).enumerate() {
        let (Some(departed), Some(sources)) = (&module.departed_use, sources) else {
            continue;
        };
        let provider = module_ref[index].clone();
        let unknowns = &mut out.unknowns;
        unknowns.departed_mechs_overflow = unknowns
            .departed_mechs_overflow
            .saturating_add(departed.mechs_overflow);
        unknowns.departed_mechs_overflow_calls = unknowns
            .departed_mechs_overflow_calls
            .saturating_add(departed.mechs_overflow_calls);
        unknowns.departed_mechs_overflow_errors = unknowns
            .departed_mechs_overflow_errors
            .saturating_add(departed.mechs_overflow_errors);
        let mut paths = BTreeSet::new();
        let mut all_named_have_paths = true;
        for identity in &departed.identities {
            match identity.exe_path.as_ref().filter(|path| !path.is_empty()) {
                Some(path) => {
                    paths.insert(path.clone());
                }
                None => all_named_have_paths = false,
            }
        }
        // The folded mapping joins each departed application to this
        // provider, exactly like a live edge with no mechanism claims.
        for path in &paths {
            if let Some(app) = app_ref_of(path) {
                add_dependency(&mut out.dependencies, &app, &provider);
            }
        }
        if sources.mechanisms.is_empty() {
            continue;
        }
        // Per-app mechanism pairs survive the fold only when every
        // folded caller is named and all share one executable path;
        // otherwise the pairs are withheld, never guessed.
        let named = departed.identities.len() as u64;
        let complete = !departed.identities_saturated
            && departed.identities_dropped == 0
            && named > 0
            && named == departed.callers;
        let single_app = if complete && all_named_have_paths && paths.len() == 1 {
            paths.iter().next().cloned()
        } else {
            None
        };
        // Rows are non-empty past the early continue above, so every
        // module without a single proven application withholds pairs.
        if single_app.is_none() {
            out.unknowns.departed_links_withheld += 1;
        }
        for row in &sources.mechanisms {
            let entry = mechs.entry(row.mechanism).or_default();
            fold_mech_row(row, entry);
            if let Some(app) = &single_app {
                entry.callers.insert(app.clone());
            }
            entry.modules.insert(provider.clone());
            calling.add(Some(provider.clone()), row.calls, 0, 0);
        }
    }
    out.calls_note = calling.calls_sentence();
    out.unknowns.edges_without_mechanisms = edges_seen.saturating_sub(edges_with_mechanisms);
    for (id, accum) in &mechs {
        let bom_ref = format!("p11scope:mechanism:0x{id:x}");
        if accum.name.is_none() {
            out.unknowns.mechanisms_unnamed += 1;
        }
        let operations: Vec<String> = accum.operations.iter().cloned().collect();
        out.mechanisms.push(Mechanism {
            id: *id,
            name: accum.name.clone(),
            calls: accum.calls,
            errors: accum.errors,
            operations,
            functions: accum.functions.iter().cloned().collect(),
            returns: accum.returns.iter().cloned().collect(),
            rows: accum.rows,
            limits: Vec::new(),
            limit_only: false,
            bom_ref: bom_ref.clone(),
        });
        for app_path in &accum.callers {
            if let Some(app) = app_ref_of(app_path) {
                add_dependency(&mut out.dependencies, &app, &bom_ref);
            }
        }
        for provider in &accum.modules {
            add_dependency(&mut out.dependencies, provider, &bom_ref);
        }
    }

    // Task 7 provider/token/mechanism rows.
    if let Some(section) = &crypto.provider_rows {
        // One device per (module, slot, token identity): callers
        // reporting the same token share it, while a conflicting
        // identity on the same slot keeps its own device (slot ids
        // are per-process).
        let mut seen_tokens: BTreeSet<TokenIdentityKey> = BTreeSet::new();
        for row in &section.tokens {
            let provider = &module_ref[row.module];
            let slot = row.slot;
            let manufacturer = row.manufacturer.clone();
            let model = row.model.clone();
            let hardware = format!("{}.{}", row.hardware.0, row.hardware.1);
            let firmware = format!("{}.{}", row.firmware.0, row.firmware.1);
            let (flags, pin_min, pin_max) = (row.flags, row.pin_min_len, row.pin_max_len);
            if !seen_tokens.insert((
                crypto.module_ids[row.module].clone(),
                slot,
                manufacturer.clone(),
                model.clone(),
                hardware.clone(),
                firmware.clone(),
                flags & !TOKEN_PIN_STATE_MASK,
                pin_min,
                pin_max,
            )) {
                continue;
            }
            let mut parts = Vec::new();
            if let Some(manufacturer) = &manufacturer {
                parts.push(manufacturer.clone());
            }
            if let Some(model) = &model {
                parts.push(model.clone());
            }
            let name = if parts.is_empty() {
                format!("token slot {slot}")
            } else {
                parts.join(" ")
            };
            let bom_ref = format!("p11scope:token:{}", out.tokens.len());
            add_dependency(&mut out.dependencies, &bom_ref, provider);
            out.tokens.push(TokenDevice {
                name,
                hardware,
                firmware,
                flags,
                pin_min_len: pin_min,
                pin_max_len: pin_max,
                slot,
                bom_ref,
            });
        }
        // Mechanism limits group by id; reporters keep input order
        // here and the renderer sorts them deterministically.
        let mut limits: BTreeMap<u64, Vec<MechanismLimit>> = BTreeMap::new();
        for row in &section.mechanisms {
            limits
                .entry(row.mechanism)
                .or_default()
                .push(MechanismLimit {
                    module: crypto.module_ids[row.module].clone(),
                    caller: crypto.caller_ids[row.caller].clone(),
                    slot: row.slot,
                    min_key_size: row.min_key_size,
                    max_key_size: row.max_key_size,
                    flags: row.flags,
                });
        }
        for (id, reporters) in &limits {
            if let Some(mechanism) = out.mechanisms.iter_mut().find(|row| row.id == *id) {
                mechanism.limits.clone_from(reporters);
            } else {
                // Limit-only: provider-reported support, never
                // observed use. The registered name still fills (so
                // classification works); unregistered ids stay
                // nameless, never guessed.
                out.mechanisms.push(Mechanism {
                    id: *id,
                    name: mechanism_name(*id).map(str::to_string),
                    calls: 0,
                    errors: 0,
                    operations: Vec::new(),
                    functions: Vec::new(),
                    returns: Vec::new(),
                    rows: 0,
                    limits: reporters.clone(),
                    limit_only: true,
                    bom_ref: format!("p11scope:mechanism:0x{id:x}"),
                });
            }
        }
        out.mechanisms.sort_by_key(|mechanism| mechanism.id);
    }

    // Instances join key operations to their caller and module.
    let mut instance_module: BTreeMap<String, String> = BTreeMap::new();
    let mut instance_caller: BTreeMap<String, String> = BTreeMap::new();
    for instance in &crypto.instances {
        instance_module.insert(instance.id.clone(), module_ref[instance.module].clone());
        if let Some(app) = caller_app[instance.caller].as_deref().and_then(app_ref_of) {
            instance_caller.insert(instance.id.clone(), app);
        }
    }
    // Folded instances keep their key joins through the departed
    // aggregate: live rows win (labels are never reused, so the two
    // maps never truly collide).
    for (provider, sources) in module_ref.iter().zip(&crypto.departed) {
        let Some(sources) = sources else {
            continue;
        };
        for (row_id, caller) in &sources.folded_instances {
            instance_module
                .entry(row_id.clone())
                .or_insert_with(|| provider.clone());
            if instance_caller.contains_key(row_id) {
                continue;
            }
            let path = departed_caller_path
                .get(caller)
                .or_else(|| caller_path.get(caller.as_str()));
            if let Some(path) = path
                && let Some(app) = app_ref_of(path)
            {
                instance_caller.insert(row_id.clone(), app);
            }
        }
    }

    // Key objects: established facts only; requested values never qualify.
    out.object_observations = match &crypto.objects {
        None => "absent".to_string(),
        Some(section) if section.status == "populated" => "populated".to_string(),
        Some(section) => format!(
            "{} ({})",
            section.status,
            section.reason.as_deref().unwrap_or("unknown")
        ),
    };
    let mut key_use: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
    if let Some(section) = &crypto.objects {
        for (object, instance) in &section.key_operations {
            key_use.entry(*object).or_default().push(instance);
        }
        for object in &section.objects {
            let id = object.object;
            let class = value_of(&object.class);
            let key_type = value_of(&object.key_type);
            let label = object.label.clone();
            let used_as_key = key_use.contains_key(&id);
            let is_key_class = matches!(class, Some(2..=4));
            if !is_key_class && label.is_none() && !used_as_key {
                out.unknowns.objects_skipped_non_key += 1;
                continue;
            }
            let size_bits = value_of(&object.modulus_bits)
                .or_else(|| value_of(&object.value_len).and_then(|len| len.checked_mul(8)));
            if size_bits.is_none() {
                out.unknowns.keys_unknown_size += 1;
            }
            if !is_key_class {
                out.unknowns.keys_unknown_type += 1;
            }
            let curve = object.ec_params.as_ref().map(|slot| slot.value.clone());
            let token = value_of(&object.token);
            // K4 provenance: tally every qualified slot's source.
            // Qualification itself stays source-agnostic above.
            for source in [
                object.class.as_ref().map(|slot| slot.source),
                object.key_type.as_ref().map(|slot| slot.source),
                object.modulus_bits.as_ref().map(|slot| slot.source),
                object.value_len.as_ref().map(|slot| slot.source),
                object.ec_params.as_ref().map(|slot| slot.source),
                object.token.as_ref().map(|slot| slot.source),
            ]
            .into_iter()
            .flatten()
            {
                out.provenance.tally(source);
            }
            let creation = object.creation.clone();
            let references = object.successful_key_references;
            let bom_ref = format!("p11scope:key:{id}");
            let mut joined = false;
            if let Some(instances) = key_use.get(&id) {
                for instance in instances {
                    if let Some(provider) = instance_module.get(*instance) {
                        add_dependency(&mut out.dependencies, &bom_ref, provider);
                        joined = true;
                    }
                    if let Some(app) = instance_caller.get(*instance) {
                        add_dependency(&mut out.dependencies, &bom_ref, app);
                        joined = true;
                    }
                }
            }
            if !joined {
                out.unknowns.keys_unjoinable += 1;
            }
            out.keys.push(KeyObject {
                object: id,
                label,
                key_type,
                class,
                size_bits,
                curve,
                token,
                creation,
                references,
                bom_ref,
            });
        }
    }

    // Count unknown primitives after the classifier ran.
    // Limit-only mechanisms are provider-reported support, not
    // observed uses without a name, so they stay out of this count.
    for mechanism in &out.mechanisms {
        if mechanism.limit_only {
            continue;
        }
        let operations = mechanism.operations.clone();
        let classified =
            super::super::classify::classify(mechanism.name.as_deref().unwrap_or(""), &operations);
        if classified
            .primitive
            .is_none_or(|primitive| primitive == "unknown")
        {
            out.unknowns.mechanisms_unknown_primitive += 1;
        }
    }

    out.dependencies.sort();
    out.dependencies.dedup();
    out
}

fn value_of(slot: &Option<Established<u64>>) -> Option<u64> {
    slot.as_ref().map(|slot| slot.value)
}
