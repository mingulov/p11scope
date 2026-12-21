//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs

use super::*;

impl CaptureFacts {
    /// Records one filed pin-omission gap's window: resolves the
    /// identity baseline and snapshots the module's loss surfaces from
    /// the committing plan plus the visible history. First filing wins
    /// per (history key, object, slot): a re-filed omission keeps its
    /// earliest window (the longest and strictest), while a second
    /// object sharing the path records separately, so their shared
    /// history entry settles only when every object proves out.
    ///
    /// `pin_baseline` is the same-generation live pin timing the filing
    /// site holds, if any (S4/S5: the committed pin; dropped-slot: the
    /// live slot pin): same-generation object lookups are exact, so it
    /// is used directly. Module windows without one resolve through the
    /// stable module registry (S1/S2/S3); orphan slots without one are
    /// unprovable.
    pub(in crate::discovery::engine) fn record_pin_omission(
        &mut self,
        plan: &plan::AttachPlan,
        provenance: PinGapProvenance,
        skip: &Skipped,
        pin_baseline: Option<PinnedTimingKey>,
        dropped_slot: bool,
    ) {
        let history_key = scan_gap_key(skip);
        if self.pin_omission_windows.iter().any(|known| {
            known.history_key == history_key
                && known.provenance.object == provenance.object
                && known.provenance.slot_index == provenance.slot_index
        }) {
            return;
        }
        let baseline = if dropped_slot {
            match (
                pin_baseline,
                self.module_keys.get(&provenance.module_id).cloned(),
            ) {
                (Some(slot), Some(module)) => OmissionBaseline::DroppedSlot { slot, module },
                _ => OmissionBaseline::Unprovable,
            }
        } else if provenance.slot_index.is_some() {
            // Orphan slot: only a same-generation live pin proves the
            // file; the module registry never names slots.
            match pin_baseline {
                Some(identity) => OmissionBaseline::Identity(identity),
                None => OmissionBaseline::Unprovable,
            }
        } else if let Some(identity) = pin_baseline {
            // S4: the committed pin is the freshest pre-omission
            // observation of the file.
            OmissionBaseline::Identity(identity)
        } else {
            // S1/S2/S3-module: the stable module registry's first-seen
            // key. Stable ids are bijective with timing keys
            // (`resolve_module_id` bails on conflict; ids are never
            // reused for another file), so the lookup cannot name the
            // wrong file — at worst a stale one, which fails closed
            // (the rejoin must equal it exactly).
            match self.module_keys.get(&provenance.module_id).cloned() {
                Some(identity) => OmissionBaseline::Identity(identity),
                None => OmissionBaseline::Unprovable,
            }
        };
        let history = self.visible_history();
        let entries_skipped: BTreeSet<(String, String)> = plan
            .modules
            .iter()
            .find(|module| module.id == provenance.module_id)
            .map(|module| {
                module
                    .skipped
                    .iter()
                    .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let history_skips: BTreeMap<DecodedOccurrence, Skipped> = history
            .skips
            .iter()
            .filter(|(occurrence, _)| occurrence.module() == provenance.module_id)
            .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
            .collect();
        let refusal = history.refusals.get(&provenance.module_id).cloned();
        let lowering = history.lowerings.get(&provenance.module_id).cloned();
        self.pin_omission_windows.push(PinOmissionWindow {
            provenance,
            history_key,
            omitted_ns: crate::attach::monotonic_ns().unwrap_or(0),
            baseline,
            entries_skipped: entries_skipped.clone(),
            history_skips,
            refusal,
            lowering,
            loss_moved: false,
            identity_diverged: false,
            rejoined: None,
            module_rejoined: None,
            last_seen_entries_skipped: entries_skipped,
            key_stable: true,
        });
    }

    /// Files one live-candidate omission gap: records its settlement
    /// window and stages the skip. Single filing point for all
    /// live-candidate omission sites, so recording can never drift from
    /// filing between the module and slot loops. `pin_baseline` is the
    /// committed pin timing the Engine site holds (S4/S5).
    pub(in crate::discovery::engine) fn file_pin_omission_gap(
        &mut self,
        plan: &plan::AttachPlan,
        provenance: PinGapProvenance,
        skip: Skipped,
        gaps: &mut Vec<Skipped>,
        pin_baseline: Option<PinnedTimingKey>,
    ) {
        self.record_pin_omission(plan, provenance, &skip, pin_baseline, false);
        gaps.push(skip);
    }

    pub(in crate::discovery::engine) fn invalidate_discovery_proofs(
        &mut self,
        modules: impl IntoIterator<Item = plan::ModuleId>,
        fallbacks: impl IntoIterator<Item = (u32, u32)>,
    ) {
        let mut history = self.visible_history().clone();
        for module in modules {
            let was_corroborated = history
                .modules
                .get(&module)
                .is_some_and(|snapshot| snapshot.corroborated);
            // Revoking a *derived* corroboration is exactly dropping its
            // subtraction: the module is a manifest module the plan reports as
            // uncorroborated, so the latched base already counts it. Only a
            // proof the base never counted — one the plan itself called
            // corroborated — becomes a new gap.
            let derived = history.recorroborated.remove(&module).is_some();
            if history.corroboration_tombstones.insert(module) && was_corroborated && !derived {
                history.uncorroborated_tombstones =
                    history.uncorroborated_tombstones.saturating_add(1);
            }
            if let Some(snapshot) = history.modules.get_mut(&module) {
                snapshot.corroborated = false;
                snapshot.corroboration = vec!["uncorroborated"];
            }
        }
        for fallback in fallbacks {
            history.fallback_tombstones.insert(fallback);
            history.fallbacks.remove(&fallback);
        }
        self.replace_visible_history(history);
    }

    pub(in crate::discovery::engine) fn resolve_module_id(
        &mut self,
        key: &PinnedTimingKey,
    ) -> Result<plan::ModuleId> {
        if let Some(id) = self.module_ids.get(key).copied() {
            if self.module_keys.get(&id) != Some(key) {
                bail!("capture module identity registry is not bijective");
            }
            return Ok(id);
        }
        let id = plan::ModuleId(self.next_module_id);
        let next = self
            .next_module_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("capture module ID space exhausted"))?;
        if self.module_keys.contains_key(&id) {
            bail!("capture module ID {id:?} was already allocated");
        }
        self.module_ids.insert(key.clone(), id);
        self.module_keys.insert(id, key.clone());
        self.next_module_id = next;
        Ok(id)
    }

    pub(in crate::discovery::engine) fn bind_plan_module_ids(
        &mut self,
        candidate: &mut plan::AttachPlan,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
    ) -> Result<Vec<SlotBindingLoss>> {
        let mut stable_by_object = BTreeMap::new();
        for object in modules
            .iter()
            .map(|module| module.object)
            .chain(
                manifests
                    .iter()
                    .filter_map(|manifest| manifest_module_object(manifest, pinned)),
            )
            .chain(candidate.modules.iter().map(|module| module.object))
        {
            let key = pinned.owned_timing_key(object).ok_or_else(|| {
                anyhow!("provider object {object:?} has no exact opened identity")
            })?;
            let id = self.resolve_module_id(&key)?;
            if stable_by_object
                .insert(object, id)
                .is_some_and(|known| known != id)
            {
                bail!("provider object {object:?} resolved to unequal stable module IDs");
            }
        }

        let mut remap = BTreeMap::new();
        let mut stable_ids = BTreeSet::new();
        for module in &candidate.modules {
            let stable = stable_by_object[&module.object];
            if remap
                .insert(module.id, stable)
                .is_some_and(|known| known != stable)
            {
                bail!(
                    "candidate module ID {:?} names unequal providers",
                    module.id
                );
            }
            if !stable_ids.insert(stable) {
                bail!("candidate contains the same exact provider more than once");
            }
        }
        let mut losses = Vec::new();
        let mut remapped_slots = Vec::with_capacity(candidate.slots.len());
        for slot in &candidate.slots {
            if !candidate.is_active(slot.index) {
                remapped_slots.push(slot.clone());
                continue;
            }
            let mut remapped = Vec::with_capacity(slot.module_ids.len());
            let mut has_unknown = false;
            for id in &slot.module_ids {
                match remap.get(id).copied() {
                    Some(stable) => remapped.push(stable),
                    None => has_unknown = true,
                }
            }
            if !has_unknown {
                let mut slot = slot.clone();
                slot.module_ids = remapped;
                remapped_slots.push(slot);
            } else if remapped.is_empty() {
                losses.push(SlotBindingLoss {
                    slot: slot.index,
                    dropped: true,
                });
                remapped_slots.push(slot.clone());
            } else {
                losses.push(SlotBindingLoss {
                    slot: slot.index,
                    dropped: false,
                });
                let mut slot = slot.clone();
                slot.module_ids = remapped;
                remapped_slots.push(slot);
            }
        }
        candidate.rebind_module_ids(remapped_slots, &remap);
        for module in &mut candidate.modules {
            module.id = remap[&module.id];
        }
        for loss in &losses {
            if loss.dropped {
                candidate.deactivate(loss.slot);
            }
        }
        Ok(losses)
    }

    pub(in crate::discovery::engine) fn module_id_for_object(
        &self,
        pinned: &PinnedObjects,
        object: PinnedObjectId,
    ) -> Result<plan::ModuleId> {
        let key = pinned
            .owned_timing_key(object)
            .ok_or_else(|| anyhow!("provider object {object:?} has no exact opened identity"))?;
        self.module_ids
            .get(&key)
            .copied()
            .ok_or_else(|| anyhow!("provider exact identity has no stable module ID"))
    }

    pub(in crate::discovery::engine) fn discovery(
        &self,
        plan: &plan::AttachPlan,
        excluded: &[crate::discovery::scan::ExcludedRecord],
        excludes: &[std::path::PathBuf],
        forwarding: &[std::path::PathBuf],
    ) -> render::DiscoveryEvidence {
        let history = self.visible_history();
        let modules: Vec<render::DiscoveredModule> = history
            .modules
            .values()
            .cloned()
            .map(|mut module| {
                module.tables = history
                    .tables
                    .iter()
                    .filter(|(occurrence, _)| occurrence.module() == module.id)
                    .map(|(_, table)| table.clone())
                    .collect();
                module.skipped = history
                    .skips
                    .iter()
                    .filter(|(occurrence, _)| occurrence.module() == module.id)
                    .map(|(_, skipped)| render::capture_skipped_out(skipped))
                    .collect();
                module
            })
            .collect();
        // The three facts, combined once: the attach-time high-water mark, the
        // corroborations the capture-end §4.12 pass derived out of it, and the
        // revoked proofs it never counted. Kept apart until here so no order of
        // publications can let one cancel another.
        let derived_conflicts = history.conflicted.len() as u64;
        let derived_corroborated = history
            .recorroborated
            .values()
            .filter(|outcome| corroboration_corroborates(**outcome))
            .count() as u64;
        let (excluded_modules, unmatched_excludes) = render::aggregate_excluded(excluded, excludes);
        let module_keys: Vec<(plan::ModuleId, String, (u64, u64), u64)> = modules
            .iter()
            .map(|module| (module.id, module.path.clone(), module.dev, module.ino))
            .collect();
        let (forwarding_declared, unmatched_forwarding) =
            render::match_forwarding_inputs(forwarding, &module_keys);
        render::DiscoveryEvidence {
            modules,
            forwarding_declared,
            unmatched_forwarding,
            conflicts: history.conflicts.saturating_add(derived_conflicts),
            uncorroborated: history
                .uncorroborated
                .saturating_sub(derived_corroborated)
                .saturating_add(history.uncorroborated_tombstones),
            module_ambiguous: plan.module_ambiguous as u64,
            // Lifetime spill exposure: the latched maximum, never below the
            // current plan — projection paths that skip a merge (restore,
            // invalidation) must not hide what the engine holds right now.
            uncorroborated_candidates: history
                .uncorroborated_candidates
                .max(plan.uncorroborated_candidates),
            modules_skipped: history
                .refusals
                .values()
                .map(|(skipped, _)| skipped_out(skipped))
                .chain(history.lowerings.values().map(skipped_out))
                .collect(),
            manifest_object_fallbacks: history.fallbacks.values().cloned().collect(),
            scan_unavailable: history.scan_unavailable.clone(),
            scan_ms: history.scan_ms,
            excluded_modules,
            unmatched_excludes,
            ..render::DiscoveryEvidence::default()
        }
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn module_key(
        &self,
        id: plan::ModuleId,
    ) -> Option<&PinnedTimingKey> {
        self.module_keys.get(&id)
    }
}
