//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial.rs

use super::*;

impl CaptureFacts {
    /// The fallible surface of `merge_current` as pure checks: every `?`
    /// below runs first, in the same order, in `merge_current` itself, so
    /// this proves exactly what the merge would fail on — without cloning
    /// or walking the history. `preflight_candidate_publication` uses it
    /// instead of a throwaway merge (E25); `merge_current` re-runs it as
    /// its first step and keeps its own interleaved checks, so proof and
    /// merge cannot disagree on current inputs. If a new fallible lookup
    /// is ever added to the merge, it must be added here first, in merge
    /// order — the equivalence tests pin every current failure mode.
    pub(in crate::discovery::engine) fn resolve_merge_inputs(
        &self,
        plan: &plan::AttachPlan,
        pinned: &PinnedObjects,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        manifest_ordinals: &[u32],
    ) -> Result<()> {
        if manifests.len() != manifest_ordinals.len() {
            bail!("accepted manifest history lost its source ordinals");
        }
        for module in modules {
            self.module_id_for_object(pinned, module.object)?;
            pinned
                .owned_timing_key(module.object)
                .ok_or_else(|| anyhow!("scanned provider has no exact opened identity"))?;
            for (table_index, table) in module.scanned.tables.iter().enumerate() {
                let objects = module.entry_objects.get(table_index).ok_or_else(|| {
                    anyhow!("reconciled provider table has no parallel target identities")
                })?;
                if objects.len() != table.entries.len() {
                    bail!("reconciled provider table target identities are incomplete");
                }
                let mut proven = None;
                for object in objects {
                    if proven == Some(*object) {
                        continue;
                    }
                    proven = Some(*object);
                    if !pinned.has_owned_timing_key(*object) {
                        bail!("decoded target object has no exact opened identity");
                    }
                }
            }
        }
        for manifest in manifests {
            let object = manifest_module_object(manifest, pinned).ok_or_else(|| {
                anyhow!(
                    "accepted manifest {} has no exact pinned provider identity",
                    manifest.module_path
                )
            })?;
            self.module_id_for_object(pinned, object)?;
            pinned
                .owned_timing_key(object)
                .ok_or_else(|| anyhow!("manifest provider has no exact opened identity"))?;
        }
        for (object, _) in plan.refused_modules() {
            self.module_id_for_object(pinned, object)?;
        }
        // Pin loss degrades at render, never refuses here: a planned
        // module, slot or manifest-fallback replacement without a pin
        // drops only its own rows into a named gap while the other
        // modules publish, so refusing would freeze renderable
        // publications. (`pinned` still feeds the identity checks
        // above.)
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn merge_current(
        &mut self,
        plan: &plan::AttachPlan,
        pinned: &PinnedObjects,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        manifest_ordinals: &[u32],
        counters: &DiscoveryCounters,
        prearm: &crate::prearm_module::PrearmState,
        learned: &BTreeMap<ObjectKey, render::FirstLoadedBy>,
    ) -> Result<()> {
        // Proves the fallible surface before cloning: same checks, same
        // order, same first failure as the interleaved checks below.
        self.resolve_merge_inputs(plan, pinned, modules, manifests, manifest_ordinals)?;
        let mut history = self.visible_history().clone();
        history.forget_open_tables();
        let live_views: BTreeSet<_> = modules.iter().map(|module| module.scanned.view).collect();
        prune_selection_inventory(&mut history, &live_views);
        let (current, pin_gaps) = discovery_evidence(plan, pinned, counters, prearm, learned);
        for gap in pin_gaps {
            if let Some(provenance) = gap.provenance {
                self.record_pin_omission(
                    plan,
                    provenance,
                    &gap.skip,
                    gap.slot_baseline,
                    gap.dropped_slot,
                );
            }
            history
                .losses
                .entry((gap.skip.subject.clone(), gap.skip.reason.clone()))
                .or_insert(gap.skip);
        }
        self.observe_pin_rejoins(plan, pinned);
        // §4.12 by capture end. Each fresh reading replaces the retained one;
        // a publication with nothing to read keeps what the capture already
        // derived, because a retiring view does not unsay that the scan
        // reached this object. A tombstoned module is skipped outright: a
        // proof a later exact identity collision invalidated is never
        // restored.
        for (object, outcome) in recorroborate_at_capture_end(pinned, modules, manifests, counters)
        {
            let Ok(id) = self.module_id_for_object(pinned, object) else {
                continue;
            };
            if history.corroboration_tombstones.contains(&id) {
                continue;
            }
            // Only a tombstone revokes a standing corroboration. A later
            // publication whose pin set no longer holds the scan's decoded
            // tables — a subprocess exited, its view retired — is less
            // informed, not newer evidence that nothing corroborated this.
            let standing = history.recorroborated.get(&id).copied();
            if standing.is_some_and(corroboration_corroborates)
                && !corroboration_corroborates(outcome)
            {
                continue;
            }
            if outcome == Corroboration::Conflict {
                history.conflicted.insert(id);
            }
            history.recorroborated.insert(id, outcome);
        }

        for mut module in current.modules {
            // A tombstone and a re-derived capture-end outcome are both the
            // final word on this module, not another opinion to union in — so
            // both are applied *after* the merge, and the tombstone wins.
            let settled = if history.corroboration_tombstones.contains(&module.id) {
                Some((false, vec!["uncorroborated"]))
            } else {
                history.recorroborated.get(&module.id).map(|outcome| {
                    (
                        corroboration_corroborates(*outcome),
                        vec![corroboration_label(*outcome)],
                    )
                })
            };
            if let Some((corroborated, corroboration)) = settled.clone() {
                module.corroborated = corroborated;
                module.corroboration = corroboration;
            }
            let id = module.id;
            if let Some(known) = history.modules.get_mut(&id) {
                merge_discovered_module(known, module);
                if let Some((corroborated, corroboration)) = settled {
                    known.corroborated = corroborated;
                    known.corroboration = corroboration;
                }
            } else {
                history.modules.insert(id, module);
            }
        }

        for (module, repeated) in modules.iter().zip(repeated_scans(modules)) {
            let owner = self.module_id_for_object(pinned, module.object)?;
            let provider = pinned
                .owned_timing_key(module.object)
                .ok_or_else(|| anyhow!("scanned provider has no exact opened identity"))?;
            record_view_tables(&mut history, module, &provider);
            // The rest are facts of the file: a scan that repeats an earlier
            // one has nothing to add to them.
            if repeated {
                continue;
            }
            // A trusted manifest that locates this object's C_GetInterface
            // states the same fact as a `.dynsym` export of it (a record a
            // getter hook published names only its own hook).
            let located = manifests
                .iter()
                .any(|manifest| locates_interface_getter_in(manifest, pinned, module.object));
            history.standard_exports.entry(owner).or_default().insert(
                if located
                    || module
                        .scanned
                        .exports
                        .iter()
                        .any(|name| name == "C_GetInterface")
                {
                    StandardExportFact::Present
                } else {
                    StandardExportFact::Absent
                },
            );
            // Decoded-target keys for the occurrence pass below: one
            // vector instead of a per-entry B-tree (no node allocation
            // per entry). Occurrence indices count sorted-key runs,
            // which assigns the same per-key multiset the map did.
            let mut target_entries: Vec<(&'static str, Arc<PinnedTimingKey>, u64)> =
                Vec::with_capacity(
                    module
                        .scanned
                        .tables
                        .iter()
                        .map(|table| table.entries.len())
                        .sum(),
                );
            // One exact opened identity per target object, built once per
            // module instead of once per decoded entry.
            let mut timing_keys: BTreeMap<PinnedObjectId, Arc<PinnedTimingKey>> = BTreeMap::new();
            let mut skips = BTreeMap::new();
            let mut surfaces = BTreeMap::new();
            let mut tables = BTreeMap::new();
            for (table_index, table) in module.scanned.tables.iter().enumerate() {
                if history.was_shown(owner, table) {
                    continue;
                }
                let functions =
                    table.entries.len() + table.null_entries.len() + table.unpinned.len();
                // The same witness `plan::lower_scanned` scores by, so the
                // published linkage and the plan's naming never disagree.
                #[expect(
                    clippy::disallowed_fields,
                    reason = "the numbers of a scan, for the rows of that scan"
                )]
                let exports = ObjectExports {
                    object: module.scanned.key,
                    symbols: &module.exports,
                    getter_present: module.getter_present,
                    witness_fault: module.witness_fault,
                };
                // A proven 68-slot prefix reports a full walk, like the plan.
                // A table an interface record links keeps the raw decoder
                // walk, like the plan: one table never publishes both.
                let walk = published_walk(
                    table_index,
                    &module.scanned.tables,
                    &module.scanned.interfaces,
                    &exports,
                );
                let surface = (table.version, walk.to_string(), functions);
                let surface_occurrence = surfaces.entry(surface.clone()).or_insert(0usize);
                let scan_surface = SurfaceOccurrence::Scan {
                    module: owner,
                    version: surface.0,
                    walk: surface.1.clone(),
                    functions,
                    occurrence: *surface_occurrence,
                };
                history
                    .surfaces
                    .entry(scan_surface.clone())
                    .or_insert_with(|| plan::SurfaceSummary {
                        source: format!(
                            "{} table {}.{}",
                            module.scanned.path, table.version.0, table.version.1
                        ),
                        walk: walk.to_string(),
                        acquisition: "ok".into(),
                        functions,
                    });
                for interface in module
                    .scanned
                    .interfaces
                    .iter()
                    .filter(|interface| interface.table == Some(table_index))
                {
                    let interface_surface = SurfaceOccurrence::Interface {
                        module: owner,
                        index: interface.index,
                        name_class: interface.name_class,
                        version: table.version,
                        walk: table.walk.to_string(),
                        functions,
                    };
                    history
                        .surfaces
                        .entry(interface_surface.clone())
                        .or_insert_with(|| plan::SurfaceSummary {
                            source: format!(
                                "interface[{}] {}",
                                interface.index, interface.name_class
                            ),
                            walk: table.walk.to_string(),
                            acquisition: "ok".into(),
                            functions,
                        });
                }
                let table_fact = (table.version, table.entries.len(), table.file_offset);
                let table_occurrence = tables.entry(table_fact).or_insert(0usize);
                let table_score = table_evidence_score(
                    table_index,
                    &module.scanned.tables,
                    &module.scanned.interfaces,
                    &[],
                    &[],
                    &exports,
                );
                let linkage = table_linkage(&table_score);
                let exports_agreeing = export_agreement(table, &exports).agreeing;
                let table_key = TableOccurrence::Scan {
                    module: owner,
                    version: table_fact.0,
                    entries: table_fact.1,
                    file_offset: table_fact.2,
                    occurrence: *table_occurrence,
                };
                history.note_open_table(table_key.clone(), table);
                history
                    .tables
                    .entry(table_key)
                    .and_modify(|known| {
                        // Publication proof is monotonic: a live return
                        // upgrades the initial heuristic linkage, but a later
                        // less-informed reading — a view retired with its
                        // proof — never downgrades a corroborated one.
                        if known.linkage == "heuristic" && linkage != "heuristic" {
                            known.linkage = linkage;
                        }
                        known.exports_agreeing = known.exports_agreeing.max(Some(exports_agreeing));
                    })
                    .or_insert(plan::TableSummary {
                        version: table_fact.0,
                        entries: table_fact.1,
                        source: "scan",
                        file_offset: table_fact.2,
                        linkage,
                        exports_agreeing: Some(exports_agreeing),
                    });
                *table_occurrence += 1;
                *surface_occurrence += 1;

                let objects = module.entry_objects.get(table_index).ok_or_else(|| {
                    anyhow!("reconciled provider table has no parallel target identities")
                })?;
                if objects.len() != table.entries.len() {
                    bail!("reconciled provider table target identities are incomplete");
                }
                for (entry, object) in table.entries.iter().zip(objects) {
                    let object = match timing_keys.get(object) {
                        Some(key) => key.clone(),
                        None => {
                            let key =
                                Arc::new(pinned.owned_timing_key(*object).ok_or_else(|| {
                                    anyhow!("decoded target object has no exact opened identity")
                                })?);
                            timing_keys.insert(*object, key.clone());
                            key
                        }
                    };
                    target_entries.push((entry.name, object.clone(), entry.file_offset));
                }
                for skipped in table
                    .null_entries
                    .iter()
                    .map(|name| Skipped {
                        subject: (*name).to_string(),
                        reason: "null pointer".into(),
                    })
                    .chain(table.unpinned.iter().cloned())
                {
                    let fact = (skipped.subject.clone(), skipped.reason.clone());
                    let occurrence = skips.entry(fact.clone()).or_insert(0usize);
                    let key = DecodedOccurrence::ScanSkip {
                        module: owner,
                        subject: fact.0,
                        reason: fact.1,
                        occurrence: *occurrence,
                    };
                    history.note_missing(&key, &skipped);
                    history.decoded.insert(key.clone());
                    history.skips.entry(key).or_insert(skipped);
                    *occurrence += 1;
                }
            }
            target_entries.sort_unstable_by(decoded_target_key_cmp);
            let mut occurrence = 0usize;
            for (index, (name, object, file_offset)) in target_entries.iter().enumerate() {
                if index > 0
                    && decoded_target_key_cmp(&target_entries[index - 1], &target_entries[index])
                        == std::cmp::Ordering::Equal
                {
                    occurrence += 1;
                } else {
                    occurrence = 0;
                }
                history.decoded.insert(DecodedOccurrence::Target {
                    module: owner,
                    name: std::borrow::Cow::Borrowed(name),
                    object: object.clone(),
                    file_offset: *file_offset,
                    occurrence,
                });
            }
        }

        // Occurrences of one exact target across every accepted manifest: a
        // repeated claim stays its own occurrence (ordinals remain distinct),
        // while the first one meets the scan's occurrence 0 and merges with it.
        let mut manifest_targets = BTreeMap::new();
        for (manifest, manifest_ordinal) in manifests.iter().zip(manifest_ordinals) {
            let object = manifest_module_object(manifest, pinned).ok_or_else(|| {
                anyhow!(
                    "accepted manifest {} has no exact pinned provider identity",
                    manifest.module_path
                )
            })?;
            let owner = self.module_id_for_object(pinned, object)?;
            let provider = pinned
                .owned_timing_key(object)
                .ok_or_else(|| anyhow!("manifest provider has no exact opened identity"))?;
            // A located C_GetInterface getter is the export fact itself: the
            // manifest names where the getter is, so it is present.
            let located = locates_interface_getter_in(manifest, pinned, object);
            let export = match manifest.selection_evidence.acquisition {
                _ if located => StandardExportFact::Present,
                SelectionAcquisition::Queried => StandardExportFact::Present,
                SelectionAcquisition::ExportAbsent => StandardExportFact::Absent,
                SelectionAcquisition::ExportOutsideModule => StandardExportFact::Outside,
            };
            history
                .standard_exports
                .entry(owner)
                .or_default()
                .insert(export);
            let mut manifest_surface_keys = BTreeMap::new();
            let manifest_surface_candidates: Vec<_> = manifest
                .surfaces
                .iter()
                .enumerate()
                .filter(|(_, surface)| selection_surface_usable(surface))
                .filter_map(|(surface_index, surface)| {
                    manifest_inventory_surface_key(
                        provider.clone(),
                        *manifest_ordinal,
                        surface_index,
                        surface,
                    )
                })
                .collect();
            for surface_key in admit_inventory_keys(&mut history, manifest_surface_candidates) {
                if let Some((ordinal, surface_index)) = surface_key.base.manifest_identity
                    && ordinal == *manifest_ordinal
                {
                    manifest_surface_keys.insert(surface_index as usize, surface_key);
                }
            }
            for (surface_index, surface) in manifest.surfaces.iter().enumerate() {
                let surface_key = SurfaceOccurrence::Manifest {
                    module: owner,
                    manifest: *manifest_ordinal,
                    surface: surface_index,
                };
                history
                    .surfaces
                    .entry(surface_key)
                    .or_insert_with(|| plan::SurfaceSummary {
                        source: plan::source_label(&surface.source),
                        walk: crate::manifest_input::effective_surface_walk(surface),
                        acquisition: manifest_acquisition_label(&surface.acquisition),
                        functions: surface.functions.len(),
                    });
                history
                    .tables
                    .entry(TableOccurrence::Manifest {
                        module: owner,
                        manifest: *manifest_ordinal,
                        surface: surface_index,
                    })
                    .or_insert(plan::TableSummary {
                        version: surface
                            .version
                            .map_or((0, 0), |version| (version.major, version.minor)),
                        entries: surface.functions.len(),
                        source: "manifest",
                        file_offset: None,
                        linkage: "manifest",
                        exports_agreeing: None,
                    });
                for (function_index, function) in surface.functions.iter().enumerate() {
                    let key = DecodedOccurrence::ManifestFunction {
                        module: owner,
                        manifest: *manifest_ordinal,
                        surface: surface_index,
                        function: function_index,
                    };
                    match manifest_function_target(manifest, pinned, &function.resolution) {
                        Some((object, file_offset)) => {
                            let fact = (function.name.clone(), object, file_offset);
                            let occurrence = manifest_targets.entry(fact.clone()).or_insert(0usize);
                            history.decoded.insert(DecodedOccurrence::Target {
                                module: owner,
                                name: std::borrow::Cow::Owned(fact.0),
                                object: Arc::new(fact.1),
                                file_offset: fact.2,
                                occurrence: *occurrence,
                            });
                            *occurrence += 1;
                        }
                        // Nothing the scan can have decoded too: it is counted
                        // under its own manifest-record identity, and skipped.
                        None => {
                            history.decoded.insert(key.clone());
                        }
                    }
                    if let Some(skipped) = manifest_function_skip(
                        manifest,
                        pinned,
                        &function.name,
                        &function.resolution,
                    ) {
                        history.note_manifest_skip(key, &function.resolution, skipped);
                    }
                }
            }
            if history
                .manifest_selection_ordinals
                .insert(*manifest_ordinal)
            {
                if manifest.selection_evidence.selection_truncated {
                    history.selection_truncated = true;
                    history.selection_inventory_truncated = true;
                    insert_selection_loss_for(
                        &mut history,
                        "offline interface selection",
                        OFFLINE_SELECTION_LOSS_REASON,
                    );
                }
                for query in &manifest.selection_evidence.queries {
                    let mut matches = Vec::new();
                    let mut match_loss = false;
                    for found in &query.inventory_matches {
                        let Some(surface) = manifest_surface_keys.get(&found.surface) else {
                            match_loss = true;
                            continue;
                        };
                        matches.push(LiveInventoryMatch {
                            surface: surface.clone(),
                            name_agrees: found.name_agrees,
                            version_agrees: found.version_agrees,
                        });
                    }
                    if query.helper_failure.is_some() || match_loss {
                        history.selection_truncated = true;
                        history.selection_inventory_truncated = true;
                        insert_selection_loss_for(
                            &mut history,
                            "offline interface selection",
                            OFFLINE_SELECTION_LOSS_REASON,
                        );
                    }
                    record_selection_in(
                        &mut history,
                        LiveSelectionTuple {
                            module: owner,
                            request: query.request,
                            rv: query.rv,
                            result: query.result,
                            inventory_matches: matches,
                            authority: query.authority,
                            count: 1,
                        },
                        false,
                    );
                }
            }
        }

        skip_dedup::fold_counter_skips_into_losses(
            &mut history.losses,
            &history.modules,
            &counters.object_skips,
            &plan.modules,
        );
        for (object, refused, refused_kind) in plan.refused_modules_typed() {
            let id = self.module_id_for_object(pinned, object)?;
            // A capacity lowering keeps its own high-water entry, never the
            // refusal entry: the module attached, so the lowering neither
            // replaces nor blocks an omission or refusal for it, in either
            // arrival order. Among lowerings the largest lowered count the
            // capture saw is kept, like every omission above.
            if refused_kind == plan::RefusalKind::CapacityLowering {
                let known = history
                    .lowerings
                    .entry(id)
                    .or_insert_with(|| refused.clone());
                let larger = matches!(
                    (
                        plan::capacity_lowered_count(&known.reason),
                        plan::capacity_lowered_count(&refused.reason),
                    ),
                    (Some(known), Some(current)) if current > known
                );
                if larger {
                    known.clone_from(refused);
                }
                continue;
            }
            // One record per module, a high-water mark like every omission
            // above: a whole refusal stays the capture's record of it and
            // outranks any growth omission (G-03); among growth omissions the
            // largest omitted count the capture saw is kept, so a growth that
            // later shrinks never under-reports what was missed. That count
            // is a lower bound on the endpoints omitted over the capture.
            // Whole capacity refusals rank by what they needed the same way
            // (PD-T6-1); any other whole refusal stays first-wins, except an
            // awaiting-publication gap, which any counted capacity refusal
            // replaces: "nothing published yet" no longer describes a module
            // whose published set names a demand.
            let rank = |reason: &str| {
                (
                    !plan::is_growth_omission(reason),
                    plan::growth_omitted_count(reason).unwrap_or(0),
                )
            };
            let known = history
                .refusals
                .entry(id)
                .or_insert_with(|| (refused.clone(), refused_kind));
            let larger_whole = matches!(
                (
                    plan::whole_refusal_needed_count(&known.0.reason),
                    plan::whole_refusal_needed_count(&refused.reason),
                ),
                (Some(known), Some(refused)) if refused > known
            );
            // PA-5 I1: a later prefix record replaces an earlier whole-refusal
            // record for the same closure module. Without this the report says
            // "not attached" while the prefix is counting calls. JK-22a: the
            // same holds for a later provider-prefix record replacing an
            // earlier whole refusal for the same provider module.
            let prefix_replaces_whole = (plan::is_closure_array_refusal(&known.0.reason)
                && plan::is_closure_array_prefix(&refused.reason))
                || (plan::whole_refusal_needed_count(&known.0.reason).is_some()
                    && plan::is_provider_prefix(&refused.reason));
            // An awaiting-publication record ranks below any counted capacity
            // refusal for the same module: once its published set names a
            // demand, the earlier "nothing published yet" is stale. Never the
            // reverse: the counted refusal is the high-water mark. Keyed on
            // the merge-time kinds, never on the wording.
            let unpublished_replaced_by_counted = known.1 == plan::RefusalKind::AwaitingPublication
                && refused_kind == plan::RefusalKind::CapacityWhole;
            if larger_whole
                || prefix_replaces_whole
                || unpublished_replaced_by_counted
                || (plan::is_growth_omission(&known.0.reason)
                    && rank(&refused.reason) >= rank(&known.0.reason))
            {
                known.0.clone_from(refused);
                known.1 = refused_kind;
            }
        }
        for fallback in current.manifest_object_fallbacks {
            let key = (fallback.manifest, fallback.object);
            if !history.fallback_tombstones.contains(&key) {
                history.fallbacks.entry(key).or_insert(fallback);
            }
        }
        // All three stay pure high-water marks of what the plan reports.
        // What the capture-end re-derivation adds or removes is held in
        // `recorroborated`, and `discovery` combines the two once — a latch
        // that could drop below `current` would let one module's re-derivation
        // absorb another module's tombstone gap. The spill latch below is the
        // separately-kept history `plan.rs` promises: the plan's counter
        // resolves on a live merge, this one never does.
        history.conflicts = history.conflicts.max(current.conflicts);
        history.uncorroborated = history.uncorroborated.max(current.uncorroborated);
        history.uncorroborated_candidates = history
            .uncorroborated_candidates
            .max(plan.uncorroborated_candidates);
        history.scan_unavailable = history.scan_unavailable.take().or(current.scan_unavailable);
        history.scan_ms = history.scan_ms.max(current.scan_ms);
        history.vendor_interfaces = history.vendor_interfaces.max(plan.vendor_interfaces);
        if history.interface_list.is_empty() || history.interface_list == "absent" {
            history.interface_list.clone_from(&plan.interface_list);
        }
        history.drop_shorter_readings();
        self.replace_visible_history(history);
        Ok(())
    }

    pub(in crate::discovery::engine) fn apply_to_plan(&mut self, plan: &mut plan::AttachPlan) {
        let history = self.visible_history();
        plan.entries_seen = history.decoded.len();
        plan.surfaces = history.surfaces.values().cloned().collect();
        // A manifest with no place for a name is no gap when the function has a
        // probe from something else, or when a table covers it.
        let covered = history.covered_by_a_table();
        // The library's own list in the plan says the same as the report's.
        for module in &mut plan.modules {
            let rows: Vec<&Skipped> = (covered.iter())
                .filter(|occurrence| occurrence.module() == module.id)
                .filter_map(|occurrence| history.skips.get(*occurrence))
                .collect();
            module.skipped.retain(|skip| !rows.contains(&skip));
        }
        let planned: BTreeSet<(plan::ModuleId, &str)> = plan
            .slots
            .iter()
            .filter(|slot| plan.is_active(slot.index))
            .flat_map(|slot| {
                (slot.module_ids.iter())
                    .flat_map(|module| slot.names.iter().map(|name| (*module, name.as_str())))
            })
            .collect();
        let skipped: Vec<Skipped> = history
            .skips
            .iter()
            .filter_map(|(occurrence, skip)| {
                if covered.contains(occurrence) {
                    return None;
                }
                let mut skip = skip.clone();
                if matches!(occurrence, DecodedOccurrence::ManifestFunction { .. })
                    && planned.contains(&(occurrence.module(), skip.subject.as_str()))
                {
                    if history.nameless.contains(occurrence) {
                        return None;
                    }
                    // Another place of the name has a hook, this one has none.
                    skip.reason = format!(
                        "a second place of this function is not watched: {}",
                        skip.reason
                    );
                }
                Some(skip)
            })
            .chain(history.losses.values().cloned())
            .collect();
        plan.modules_skipped = history
            .refusals
            .values()
            .map(|(skipped, _)| skipped.clone())
            .chain(history.lowerings.values().cloned())
            .collect();
        plan.vendor_interfaces = history.vendor_interfaces;
        if !history.interface_list.is_empty() {
            plan.interface_list.clone_from(&history.interface_list);
        }
        report_new_gaps(&mut self.told_gaps, &skipped);
        plan.skipped = skipped;
    }
}

/// Keeps which selection surfaces each table of one process can answer. The
/// tables are where this process maps them, so every scan has its own.
fn record_view_tables(
    history: &mut CaptureHistory,
    module: &ReconciledModule,
    provider: &PinnedTimingKey,
) {
    for (table_index, table) in module.scanned.tables.iter().enumerate() {
        let Some(table_file_offset) = table.file_offset else {
            continue;
        };
        let base = |kind, name, flags| InventorySurfaceBase {
            provider: provider.clone(),
            table_file_offset,
            kind,
            name,
            version: SelectionVersionClass::of(table.version.0, table.version.1),
            flags,
            manifest_identity: None,
        };
        let mut bases = vec![base(
            InventorySurfaceKind::Legacy,
            PrivateSelectionName::Legacy,
            0,
        )];
        bases.extend(
            module
                .scanned
                .interfaces
                .iter()
                .filter(|interface| interface.table == Some(table_index))
                .map(|interface| {
                    base(
                        InventorySurfaceKind::Interface,
                        private_selection_name(interface, module.scanned.view),
                        interface.flags,
                    )
                }),
        );
        let admitted = admit_inventory_keys(history, canonical_inventory_keys(bases));
        if !admitted.is_empty() {
            history.selection_inventory.insert(
                ExactSelectionTable {
                    view: module.scanned.view,
                    provider: provider.clone(),
                    address: table.address,
                    file_offset: table_file_offset,
                },
                admitted,
            );
        }
    }
}
