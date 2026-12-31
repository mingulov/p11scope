//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan.rs

use super::*;

impl AttachPlan {
    pub(crate) fn validate_slot_index(&self) -> Result<(), String> {
        if self.counter_consumed_end as usize > self.slots.len() {
            return Err("consumed counter history extends past allocated slots".into());
        }
        if self.counter_consumed_end != 0
            && !matches!(self.admission_policy, AdmissionPolicy::Counters(_))
        {
            return Err("consumed counter history requires counter admission policy".into());
        }
        if self.aggregate_owners.len() != self.slots.len() {
            return Err("aggregate-owner state does not match allocated slots".into());
        }
        self.admission_policy.validate_count(self.slots.len())?;
        let mut active_keys = BTreeSet::new();
        for (position, slot) in self.slots.iter().enumerate() {
            if slot.index as usize != position {
                return Err(format!(
                    "slot index {} does not match its allocated position {position}",
                    slot.index
                ));
            }
            let Some(descriptor) = crate::kinds::DESCRIPTORS.get(slot.descriptor_index as usize)
            else {
                return Err(format!(
                    "slot {} selects descriptor {} outside the fixed inventory",
                    slot.index, slot.descriptor_index
                ));
            };
            if slot.semantics != *descriptor {
                return Err(format!(
                    "slot {} semantics do not match fixed descriptor {}",
                    slot.index, slot.descriptor_index
                ));
            }
            if self.admission_policy.forces_count_only()
                && (slot.descriptor_index != 0
                    || slot.semantics != SlotSemantics::COUNT_ONLY
                    || slot.semantic_authorized)
            {
                return Err(format!(
                    "{} slot {} is not count-only",
                    self.admission_policy.count_only_subject(),
                    slot.index
                ));
            }
            if slot.descriptor_index != 0
                && (!slot.semantic_authorized
                    || slot.semantic_ambiguous
                    || slot.module_ids.len() != 1)
            {
                return Err(format!(
                    "slot {} has a semantic descriptor without one unambiguous authorized owner",
                    slot.index
                ));
            }
            let key = AttachKey::of(slot);
            let indexed = self.slot_by_key.get(&key).copied();
            if self.retired_slots.contains(&position) {
                if indexed == Some(position) {
                    return Err(format!(
                        "retired slot {} remains attach-indexed",
                        slot.index
                    ));
                }
            } else {
                if !active_keys.insert(key) {
                    return Err(format!("duplicate exact target at slot {}", slot.index));
                }
                if indexed != Some(position) {
                    return Err(format!(
                        "slot {} is missing from the exact attach index",
                        slot.index
                    ));
                }
            }
        }
        for (key, position) in &self.slot_by_key {
            if *position >= self.slots.len() {
                return Err("exact attach index points outside the slot vector".into());
            }
            if self.retired_slots.contains(position) {
                return Err("exact attach index points to a retired slot".into());
            }
            if AttachKey::of(&self.slots[*position]) != *key {
                return Err("exact attach index key does not match its slot".into());
            }
        }
        // Structural checks only: `slots` is hand-mutated by legitimate
        // flows, so position, key and shape agreement are re-verified at
        // use (see `reclaim_assignment`), never here. An attach-indexed
        // (active) key may hold its retired other-shape generation.
        for remembered in self.retired_keys.values() {
            if remembered.is_empty() {
                return Err("a retired key remembers no generation".into());
            }
            for position in remembered.iter() {
                if !self.retired_slots.contains(&position) {
                    return Err(format!("retired key at slot {position} is not retired"));
                }
            }
        }
        for (key, remembered) in &self.revivable {
            let Some(known) = self.retired_keys.get(key) else {
                return Err("a revivable key has no retired memory".into());
            };
            for semantic in [true, false] {
                if let Some(position) = remembered.get(semantic)
                    && known.get(semantic) != Some(position)
                {
                    return Err(format!(
                        "revivable key at slot {position} has no retired memory"
                    ));
                }
            }
        }
        for (key, object) in &self.provisional_getters {
            let Some(position) = self.slot_by_key.get(key).copied() else {
                return Err("provisional exact key is missing from attach index".into());
            };
            if self.retired_slots.contains(&position) || !self.is_active(position as u32) {
                return Err("provisional exact key points to a retired slot".into());
            }
            let slot = &self.slots[position];
            if AttachKey::of(slot) != *key {
                return Err("provisional exact key does not match its slot".into());
            }
            if slot.descriptor_index != 0
                || slot.semantics != SlotSemantics::COUNT_ONLY
                || getter_of(&slot.names).is_none()
                || slot.semantic_authorized
                || slot.aliased
                || slot.fork_safe
                || slot.module_ids.len() != 1
            {
                return Err("provisional exact key names a non-provisional slot".into());
            }
            let module_id = slot.module_ids[0];
            let aggregate_ambiguous = match self.aggregate_owners.get(position) {
                Some(AggregateOwner::Sole(owner)) if *owner == module_id => false,
                Some(AggregateOwner::Ambiguous) => true,
                _ => return Err("provisional exact key has no valid aggregate owner".into()),
            };
            if slot.semantic_ambiguous && !aggregate_ambiguous {
                return Err("provisional sole-owner slot is semantically ambiguous".into());
            }
            let mut modules = self.modules.iter().filter(|module| module.id == module_id);
            let Some(module) = modules.next() else {
                return Err("provisional exact key names a missing module".into());
            };
            if modules.next().is_some() {
                return Err("provisional exact key names multiple modules".into());
            }
            if module.object != *object || slot.object != *object {
                return Err("provisional exact key provider object does not match".into());
            }
        }
        Ok(())
    }

    pub(super) fn remap_modules(&self, rebuilt: &mut AttachPlan) -> Result<(), String> {
        let mut objects = BTreeSet::new();
        let mut next = self
            .modules
            .iter()
            .map(|module| module.id.0)
            .chain(
                self.slots
                    .iter()
                    .flat_map(|slot| slot.module_ids.iter().map(|id| id.0)),
            )
            .max()
            .map_or(0, |id| id + 1);
        let rebuilt_objects: BTreeSet<PinnedObjectId> =
            rebuilt.modules.iter().map(|module| module.object).collect();
        let new_identities = rebuilt.object_identities.clone();
        // Live modules keep their ids. Assigning them first means a
        // same-file donation below can never take an id that a module
        // still present in this rebuild owns.
        let mut reserved: BTreeSet<ModuleId> = BTreeSet::new();
        let mut stable_by_source: BTreeMap<ModuleId, ModuleId> = BTreeMap::new();
        for module in &rebuilt.modules {
            if !objects.insert(module.object) {
                return Err(format!("duplicate module object {:?}", module.object));
            }
            if let Some(old) = self.modules.iter().find(|old| old.object == module.object) {
                stable_by_source.insert(module.id, old.id);
                reserved.insert(old.id);
            }
        }
        // Returning objects without a live module: the still-retired slot
        // memory donates the historical id when the exact object returns,
        // when the same verified file identity returns (its identity, digest and
        // path match), or when the same file key+path returns and no
        // still-present module owns that id. One id is donated at most
        // once.
        for module in &rebuilt.modules {
            if stable_by_source.contains_key(&module.id) {
                continue;
            }
            #[expect(
                clippy::disallowed_fields,
                reason = "a path that shows new content goes on as the module that it was"
            )]
            let mut stable = self
                .retired_module_id(module, &reserved, &new_identities)
                .or_else(|| {
                    self.modules
                        .iter()
                        .find(|old| {
                            old.key == module.key
                                && old.path == module.path
                                && !reserved.contains(&old.id)
                                && !rebuilt_objects.contains(&old.object)
                        })
                        .map(|old| old.id)
                });
            if stable.is_some_and(|id| !reserved.insert(id)) {
                stable = None;
            }
            let stable = stable.unwrap_or_else(|| {
                let id = ModuleId(next);
                next += 1;
                reserved.insert(id);
                id
            });
            stable_by_source.insert(module.id, stable);
        }
        let mut source_ids = BTreeMap::new();
        for module in &mut rebuilt.modules {
            let source = module.id;
            let stable = stable_by_source[&source];
            if source_ids.insert(source, stable).is_some() {
                return Err(format!("duplicate rebuilt module id {}", source.0));
            }
            module.id = stable;
        }
        for slot in &mut rebuilt.slots {
            let mut ids = Vec::with_capacity(slot.module_ids.len());
            for source in &slot.module_ids {
                let Some(stable) = source_ids.get(source).copied() else {
                    return Err(format!(
                        "slot {} references missing rebuilt module {}",
                        slot.index, source.0
                    ));
                };
                ids.push(stable);
            }
            ids.sort();
            ids.dedup();
            slot.module_ids = ids;
        }
        Ok(())
    }

    /// Historical module id for a returning provider: a still-retired
    /// slot that named the exact object, or the same verified file
    /// (identity and digest) at the same path, under one module id
    /// donates that id, so the returnee keeps its historical module
    /// identity across pin churn and its reclaimed indices stay owned by
    /// one module (no false ambiguity). Multi-module retired slots cannot
    /// donate (the id for this object is ambiguous there), and an id
    /// already spoken for in this remap is never donated twice.
    pub(super) fn retired_module_id(
        &self,
        module: &ModuleSummary,
        in_use: &BTreeSet<ModuleId>,
        new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    ) -> Option<ModuleId> {
        let retired = |key: &AttachKey, position: &usize| -> Option<&Slot> {
            if !self.retired_slots.contains(position) {
                return None;
            }
            let slot = self.slots.get(*position)?;
            (AttachKey::of(slot) == *key).then_some(slot)
        };
        let donated = |slot: &Slot| -> Option<ModuleId> {
            match slot.module_ids.as_slice() {
                [id] if !in_use.contains(id) => Some(*id),
                _ => None,
            }
        };
        // Same exact pinned object returning.
        let same_object = self
            .retired_keys
            .iter()
            .filter(|(key, _)| key.object == module.object)
            .flat_map(|(key, remembered)| remembered.iter().map(move |position| (key, position)))
            .filter_map(|(key, position)| retired(key, &position))
            .find_map(donated);
        if same_object.is_some() {
            return same_object;
        }
        // Same verified file identity, independent of the pin ID: the
        // positive identity match that also gates cross-ID reclaim. Every
        // same-file retired generation is a donor candidate: a multi-id
        // generation cannot donate, but a later sole-owned one still can,
        // so the scan skips undonatable slots instead of stopping at the
        // first same-file slot.
        let new_identity = new_identities.get(&module.object)?;
        new_identity.sha256.as_ref()?;
        self.retired_keys
            .iter()
            .flat_map(|(key, remembered)| remembered.iter().map(move |position| (key, position)))
            .filter_map(|(key, position)| retired(key, &position))
            .filter(|slot| {
                slot.object_path == module.path
                    && self.object_identities.get(&slot.object) == Some(new_identity)
            })
            .find_map(donated)
    }
}
