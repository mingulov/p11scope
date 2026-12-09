//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

impl AttachPlan {
    pub(super) fn extend_exact_prepared(
        &mut self,
        rebuilt: AttachPlan,
    ) -> Result<AttachDelta, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        rebuilt.validate_slot_index()?;
        let mut rebuilt = rebuilt;
        if let Err(error) = self.validate_extension_capacity(&rebuilt) {
            // Growth omission at true capacity: shed overflowing demand one
            // object at a time — a module with nothing to keep is refused
            // whole, an object that keeps cells keeps them and omits only
            // its fresh cells as a counted growth gap — instead of aborting
            // the capture. Retirement, replacement and every kept/active
            // cell stay. Other policies keep the original error with no
            // repair attempted.
            if !rebuilt.repair_overflowing_extension(self) {
                return Err(error);
            }
            self.validate_extension_capacity(&rebuilt)?;
            debug_assert!(
                rebuilt.validate_slot_index().is_ok(),
                "the fallback repair keeps a clean slot index"
            );
        }

        // Exact reuse assignments, computed once and applied verbatim so
        // merge accounting, capacity validation and allocation agree:
        // migration onto a still-active index first, then the merge's
        // reclaim tickets onto retired indices (one key per position).
        let (migrated, reclaimed, _) = self.reuse_assignments(&rebuilt);
        let mut migrated_by_position: BTreeMap<usize, (AttachKey, usize)> = BTreeMap::new();
        for (new_key, position) in &migrated {
            if let Some(new_index) = rebuilt.slot_by_key.get(new_key) {
                migrated_by_position.insert(*position, (*new_key, *new_index));
            }
        }
        // Old retired keys by position, built once: consuming a reclaimed
        // position never scans the retirement memory per slot.
        let mut retired_by_position: BTreeMap<usize, Vec<AttachKey>> = BTreeMap::new();
        for (old_key, remembered) in &self.retired_keys {
            for position in remembered.iter() {
                retired_by_position
                    .entry(position)
                    .or_default()
                    .push(*old_key);
            }
        }

        let mut slots = self.slots.clone();
        let mut slot_by_key = self.slot_by_key.clone();
        let mut retired_slots = self.retired_slots.clone();
        let mut retired_keys = self.retired_keys.clone();
        let mut revivable = self.revivable.clone();
        let mut aggregate_owners = self.aggregate_owners.clone();
        for (owner, slot) in aggregate_owners.iter_mut().zip(&self.slots) {
            *owner = owner.merge(AggregateOwner::from_module_ids(&slot.module_ids));
        }
        let mut delta = AttachDelta {
            new: vec![],
            replace: vec![],
            retire: vec![],
        };
        // Exact targets whose verified basis carried across an unfinished
        // re-proof instead of replacing (see the carry branch below).
        let mut carried_keys = BTreeSet::new();
        // Semantic endpoints lowered onto reoccupied count-only cells for
        // capacity, by owning object, for the lowering records below.
        let mut lowered: BTreeMap<PinnedObjectId, usize> = BTreeMap::new();

        for (key, position) in &self.slot_by_key {
            if rebuilt.slot_by_key.contains_key(key) {
                continue;
            }
            // Pin migration (coverage): a same-file new pin (same offset,
            // path, names, descriptor and positive file identity on both
            // sides) reuses the still-active index in place with no
            // retire/new delta, so file-based links stay attached and
            // counts continue with no blind gap. The assignment is exact
            // and one-to-one; every mismatch fails closed to retire+admit.
            if let Some((new_key, new_index)) = migrated_by_position.get(position).copied() {
                let new_slot = &rebuilt.slots[new_index];
                let mut updated = new_slot.clone();
                updated.index = *position as u32;
                let previous = aggregate_owners[*position];
                let candidate = if rebuilt.slot_is_module_ambiguous(new_slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&updated.module_ids)
                };
                let merged = previous.reclaim(candidate);
                aggregate_owners[*position] = merged;
                if merged == AggregateOwner::Ambiguous && updated.descriptor_index != 0 {
                    // The gate in `migration_assignment` rejects a migration
                    // that would newly make the owners ambiguous, so this
                    // branch is defensive: it should only be reachable for
                    // an already ambiguous cell. If such a cell ever still
                    // carries a descriptor, replace the link rather than
                    // downgrade the plan silently.
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_ambiguous = true;
                    delta.replace.push(updated.clone());
                }
                if let Some(ordinals) = self.slot_ordinals.remove(key) {
                    self.slot_ordinals
                        .entry(new_key)
                        .or_default()
                        .extend(ordinals);
                }
                // The superseded key's reasons follow the migrated key
                // like its ordinals, so the union below keeps what the
                // old pin's row proved, not just the returning claim.
                // A retired same-key row keeps rendering under the old
                // key, so the entry is copied while any other slot
                // under it remains; only a fully vacated key moves its
                // entry. The end-of-surgery retain drops whatever no
                // remaining row reads.
                let keep_old_key = self
                    .slots
                    .iter()
                    .enumerate()
                    .any(|(index, slot)| index != *position && AttachKey::of(slot) == *key);
                let carried = if keep_old_key {
                    self.slot_unnamed_reasons.get(key).cloned()
                } else {
                    self.slot_unnamed_reasons.remove(key)
                };
                if let Some(reasons) = carried {
                    self.slot_unnamed_reasons
                        .entry(new_key)
                        .or_default()
                        .extend(reasons);
                }
                slots[*position] = updated;
                slot_by_key.remove(key);
                slot_by_key.insert(new_key, *position);
                retired_keys.remove(&new_key);
                revivable.remove(&new_key);
                continue;
            }
            retired_slots.insert(*position);
            let retired_semantic = slots[*position].descriptor_index != 0;
            remember_retired(&mut retired_keys, *key, *position, retired_semantic);
            slot_by_key.remove(key);
            delta.retire.push(slots[*position].clone());
        }

        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            let key = AttachKey::of(slot);
            // Pin-migrated new keys (same-file new pin IDs updated in place
            // in the retire loop above, no delta) read back here like kept
            // keys, so they stay active with no fresh slots and no gap.
            if let Some(position) = slot_by_key.get(&key).copied() {
                let old = slots[position].clone();
                let mut updated = slot.clone();
                updated.index = old.index;
                let previous_owner = aggregate_owners[position];
                let candidate_owner = if rebuilt.slot_is_module_ambiguous(slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&updated.module_ids)
                };
                aggregate_owners[position] = previous_owner.merge(candidate_owner);
                if previous_owner != AggregateOwner::Ambiguous
                    && aggregate_owners[position] == AggregateOwner::Ambiguous
                    && updated.descriptor_index != 0
                {
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_ambiguous = true;
                }
                if aggregate_owners[position] == AggregateOwner::Ambiguous {
                    updated.names.extend(old.names.iter().cloned());
                    updated.names.sort();
                    updated.names.dedup();
                    drop_transparent_unknown(&mut updated.names);
                    updated.aliased |= old.aliased || updated.names.len() >= 2;
                    if old.descriptor_index == 0 || updated.descriptor_index == 0 {
                        updated.semantic_ambiguous = true;
                    }
                } else if updated.names == [UNKNOWN_FUNCTION_NAME] {
                    // A rebuild that learned nothing new about names must not
                    // clobber the last authorized name (an export-derived
                    // provisional seed, an earlier linkage) with `unknown`.
                    updated.names.clone_from(&old.names);
                    updated.aliased = old.aliased;
                }
                if old.descriptor_index != updated.descriptor_index {
                    if old.descriptor_index == 0 {
                        updated.descriptor_index = 0;
                        updated.semantics = SlotSemantics::COUNT_ONLY;
                    } else if updated.descriptor_index != 0 && old.semantics == updated.semantics {
                        updated.descriptor_index = old.descriptor_index;
                    } else {
                        if updated.descriptor_index != 0 {
                            return Err(format!(
                                "slot {} descriptor cannot change from {} to {} after policy freeze",
                                old.index, old.descriptor_index, updated.descriptor_index
                            ));
                        }
                        // Carry across an unfinished re-proof: the same
                        // verified table (same exact target, owners
                        // agreeing, rebuilt names reproduced verbatim,
                        // rebuilt slot unshared) re-proved its layout
                        // except for scan finished-ness — typically
                        // restored tables on a metadata-only loader scan.
                        // The names compared are the rebuilt slot's own,
                        // before the merge restores old names over an
                        // `unknown`: a rename the new evidence cannot
                        // authorize must not inherit old descriptors. The
                        // old descriptors stay; anything else (forged
                        // entries, static rivals, renames, ambiguity,
                        // first sight) still replaces into count-only
                        // below.
                        let carry_verified = self.standard_layout_slots.contains(&old.index)
                            && rebuilt.reproven_unfinished_slots.contains(&slot.index)
                            && aggregate_owners[position] != AggregateOwner::Ambiguous
                            && slot.names == old.names
                            && slot.module_ids.len() < 2;
                        // A count-only slot that only a manifest still
                        // claims, under the same name, after the scanned
                        // table that also held it retired (a getter-only
                        // manifest's getter slot outliving its program's
                        // scanned table) keeps its live descriptor: both
                        // descriptors decode nothing, so a replacement
                        // would detach the probe for nothing. The kept
                        // descriptor keeps its authorization: a descriptor
                        // without its owner is invalid, and the rebuilt
                        // manifest names the same sole owner. A rescan that
                        // still contributes (a forged or rival table)
                        // replaces as before.
                        let sources = |plan: &AttachPlan, ids: &[ModuleId]| -> Vec<&'static str> {
                            ids.iter()
                                .filter_map(|id| plan.modules.iter().find(|m| m.id == *id))
                                .map(|module| module.source)
                                .collect()
                        };
                        let scan_retired = sources(self, &old.module_ids)
                            .iter()
                            .any(|source| source.contains("scan"))
                            && {
                                let rebuilt_sources = sources(&rebuilt, &slot.module_ids);
                                !rebuilt_sources.is_empty()
                                    && rebuilt_sources.iter().all(|source| *source == "manifest")
                            };
                        let count_only_same = scan_retired
                            && old.semantics == SlotSemantics::COUNT_ONLY
                            && updated.semantics == SlotSemantics::COUNT_ONLY
                            && aggregate_owners[position] != AggregateOwner::Ambiguous
                            && slot.names == old.names;
                        if count_only_same {
                            updated.descriptor_index = old.descriptor_index;
                            updated.semantic_authorized = old.semantic_authorized;
                            updated.semantic_ambiguous = old.semantic_ambiguous;
                        } else if carry_verified {
                            updated.descriptor_index = old.descriptor_index;
                            updated.semantics = old.semantics;
                            updated.semantic_authorized = old.semantic_authorized;
                            updated.semantic_ambiguous |= old.semantic_ambiguous;
                            updated.aliased |= old.aliased;
                            carried_keys.insert(key);
                        } else {
                            delta.replace.push(updated.clone());
                        }
                    }
                }
                slots[position] = updated;
            } else if let Some(position) = reclaimed.get(&key).copied() {
                // Merge's revisit ticket: the key is eligible for this
                // retired index under the shared predicate (same target, or
                // a new pin of the same file with a positive identity
                // match), so it reoccupies the old index instead of burning
                // a fresh one. Counts continue in place — revive zeroes
                // nothing. A reclaim that would make a semantic cell
                // ambiguous downgrades it to count-only and reports the
                // ambiguity rather than refusing the slot.
                let mut updated = slot.clone();
                updated.index = position as u32;
                let old_slot = slots[position].clone();
                // A semantic return reoccupying a count-only retired cell
                // only ever reaches this branch at capacity (with room it
                // takes a fresh index instead): count it for the capacity
                // lowering record below.
                if old_slot.descriptor_index == 0 && slot.descriptor_index != 0 {
                    *lowered.entry(slot.object).or_default() += 1;
                }
                // A return onto a count-only retired cell reoccupies it as
                // count-only, the way the kept path keeps a count-only
                // cell's descriptor at zero: the retired cell never regains
                // a descriptor through reclaim. A semantic return only
                // arrives here at capacity (see above); with room it takes
                // a fresh semantic index instead.
                if old_slot.descriptor_index == 0 {
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_authorized = false;
                }
                // A same-key count-only return may carry no names (or only a
                // subset of the retired cell's names). Reoccupy the index the
                // same way the kept path treats `unknown`: keep the old
                // authorized names, stay count-only, and never inherit the
                // retired cell's descriptor (the new link carries none). A
                // retired cell that itself carries no known name has nothing
                // to restore: keep its transparent `unknown` rather than
                // strip the last name and leave the display label empty.
                if slot.descriptor_index == 0
                    && !slot.semantic_authorized
                    && old_slot
                        .names
                        .iter()
                        .any(|name| name != UNKNOWN_FUNCTION_NAME)
                    && slot
                        .names
                        .iter()
                        .all(|name| name == UNKNOWN_FUNCTION_NAME || old_slot.names.contains(name))
                {
                    updated.names.extend(old_slot.names.iter().cloned());
                    updated.names.retain(|name| name != UNKNOWN_FUNCTION_NAME);
                    updated.names.sort();
                    updated.names.dedup();
                    updated.aliased = old_slot.aliased || updated.names.len() >= 2;
                    updated.descriptor_index = 0;
                    updated.semantics = SlotSemantics::COUNT_ONLY;
                    updated.semantic_authorized = false;
                }
                let previous_owner = aggregate_owners[position];
                let candidate_owner = if rebuilt.slot_is_module_ambiguous(slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&updated.module_ids)
                };
                let merged_owner = previous_owner.reclaim(candidate_owner);
                aggregate_owners[position] = merged_owner;
                // Like the kept path, a reclaim that merges ambiguous is
                // marked even when it reoccupies count-only.
                if merged_owner == AggregateOwner::Ambiguous {
                    if updated.descriptor_index != 0 {
                        updated.descriptor_index = 0;
                        updated.semantics = SlotSemantics::COUNT_ONLY;
                        updated.semantic_authorized = false;
                    }
                    updated.semantic_ambiguous = true;
                }
                // The same function of the same file: its capture-lifetime
                // ordinals follow the returning key.
                let old_key = AttachKey::of(&slots[position]);
                if let Some(ordinals) = self.slot_ordinals.remove(&old_key) {
                    self.slot_ordinals.entry(key).or_default().extend(ordinals);
                }
                // A reclaim onto a retired unknown row merges its
                // reasons into the returning key, never replaces them.
                // A retired sibling keeps rendering under the old key,
                // so the entry is copied while any other slot under it
                // remains; only a fully vacated key moves its entry.
                // The end-of-surgery retain drops whatever no remaining
                // row reads.
                let keep_old_key = slots
                    .iter()
                    .enumerate()
                    .any(|(index, slot)| index != position && AttachKey::of(slot) == old_key);
                let carried = if keep_old_key {
                    self.slot_unnamed_reasons.get(&old_key).cloned()
                } else {
                    self.slot_unnamed_reasons.remove(&old_key)
                };
                if let Some(reasons) = carried {
                    self.slot_unnamed_reasons
                        .entry(key)
                        .or_default()
                        .extend(reasons);
                }
                slots[position] = updated.clone();
                slot_by_key.insert(key, position);
                retired_slots.remove(&position);
                // Reclaim consumes the remembered generations at this
                // position — every old retired key naming it (cross-ID: the
                // same position under a different pin ID) and the returning
                // key itself. Generations any of them still holds elsewhere
                // stay for a later exact-shape return.
                for old_key in retired_by_position
                    .get(&position)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
                {
                    forget_memory_at(&mut retired_keys, old_key, position);
                    forget_memory_at(&mut revivable, old_key, position);
                }
                forget_memory_at(&mut retired_keys, &key, position);
                forget_memory_at(&mut revivable, &key, position);
                delta.new.push(updated);
            } else {
                let mut added = slot.clone();
                added.index = slots.len() as u32;
                let owner = if rebuilt.slot_is_module_ambiguous(slot.index) {
                    AggregateOwner::Ambiguous
                } else {
                    AggregateOwner::from_module_ids(&added.module_ids)
                };
                // A fresh index over an unticketed key drops that key's
                // revival memory: the return matched no retired generation.
                // A ticketed key that takes a fresh index instead (a reverse
                // flip with room) keeps its retired generation: the next
                // same-shape return still reoccupies it, which is what caps
                // flip-flopping keys at two generations.
                if !rebuilt.reclaimed.contains_key(&key) {
                    retired_keys.remove(&key);
                    revivable.remove(&key);
                }
                slot_by_key.insert(key, slots.len());
                delta.new.push(added.clone());
                slots.push(added);
                aggregate_owners.push(owner);
            }
        }

        // One counted capacity-lowering record per lowered object: the
        // module attached, but its semantic endpoints were lowered onto
        // reoccupied count-only cells for capacity. Built before the
        // rebuilt plan's fields move below.
        let lowering_records: Vec<(PinnedObjectId, Skipped)> = lowered
            .iter()
            .map(|(object, count)| {
                let subject = rebuilt
                    .modules
                    .iter()
                    .find(|module| module.object == *object)
                    .map(|module| module.path.clone())
                    .unwrap_or_else(|| format!("object {object:?}"));
                let in_use = slots.len();
                let retired = retired_slots.len();
                let reason = capacity_lowering_reason(
                    *count,
                    self.admission_policy,
                    in_use,
                    in_use.saturating_sub(retired),
                    retired,
                );
                (*object, Skipped { subject, reason })
            })
            .collect();

        self.slots = slots;
        // Standard-layout basis follows the exact target across the
        // remap: rebuilt keys take the rebuilt basis, retired keys keep
        // the basis their historical cells were recorded under, and
        // carried keys keep the verified basis the carry branch preserved
        // their descriptors under.
        let merged_standard: BTreeSet<u32> = self
            .slots
            .iter()
            .filter(|slot| slot.semantic_authorized)
            .filter(|slot| {
                let key = AttachKey::of(slot);
                match rebuilt.slot_by_key.get(&key) {
                    Some(position) => {
                        rebuilt.standard_layout_slots.contains(&(*position as u32))
                            || (carried_keys.contains(&key)
                                && self.standard_layout_slots.contains(&slot.index))
                    }
                    None => self.standard_layout_slots.contains(&slot.index),
                }
            })
            .map(|slot| slot.index)
            .collect();
        self.standard_layout_slots = merged_standard;
        // Re-proof permission reflects the freshest lowering only: rebuilt
        // keys take the rebuilt permission, and superseded history —
        // including permissions this merge already consumed by carrying —
        // lapses rather than lingering.
        let merged_reproven: BTreeSet<u32> = self
            .slots
            .iter()
            .filter(|slot| {
                rebuilt
                    .slot_by_key
                    .get(&AttachKey::of(slot))
                    .is_some_and(|position| {
                        rebuilt
                            .reproven_unfinished_slots
                            .contains(&(*position as u32))
                    })
            })
            .map(|slot| slot.index)
            .collect();
        self.reproven_unfinished_slots = merged_reproven;
        self.standard_layout_evidence
            .extend(rebuilt.standard_layout_evidence.iter().copied());
        // Capture-lifetime disclosure: ordinals and identities follow the
        // live cells (a reclaim or migration transfers the old key's
        // ordinals first) and are then bounded to the live and retired
        // slots, so pin churn cannot grow them without bound.
        for (key, ordinals) in rebuilt.slot_ordinals {
            self.slot_ordinals.entry(key).or_default().extend(ordinals);
        }
        // Unnamed reasons follow the final names, not the maps: a slot the
        // surgery left unknown unions the superseded and rebuilt reasons
        // (both proved the key unproven), while a slot the surgery named
        // drops its reasons with `unknown`.
        let mut merged_reasons = std::mem::take(&mut self.slot_unnamed_reasons);
        for (key, reasons) in rebuilt.slot_unnamed_reasons {
            merged_reasons.entry(key).or_default().extend(reasons);
        }
        self.slot_unnamed_reasons = merged_reasons;
        self.retain_readable_unnamed_reasons();
        self.object_identities.extend(rebuilt.object_identities);
        self.modules = rebuilt.modules;
        // The spill count is current-state evidence like `entries_seen`,
        // not a high-water mark (capture history keeps those separately):
        // a live merge that bypasses a spilled table resolves the spill.
        self.uncorroborated_candidates = rebuilt.uncorroborated_candidates;
        self.skipped = rebuilt.skipped;
        self.modules_skipped = rebuilt.modules_skipped;
        self.refused_module_objects = rebuilt.refused_module_objects;
        for (object, record) in lowering_records {
            self.refused_module_objects.push((
                object,
                record.clone(),
                RefusalKind::CapacityLowering,
            ));
            self.modules_skipped.push(record);
        }
        self.entries_seen = rebuilt.entries_seen;
        self.surfaces = rebuilt.surfaces;
        self.vendor_interfaces = rebuilt.vendor_interfaces;
        self.interface_list = rebuilt.interface_list;
        self.slot_by_key = slot_by_key;
        self.provisional_get_function_list = rebuilt.provisional_get_function_list;
        self.retired_slots = retired_slots;
        self.retired_keys = retired_keys;
        self.revivable = revivable;
        self.aggregate_owners = aggregate_owners;
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.reclaimed.clear();
        self.prune_capture_memory();
        Ok(delta)
    }

    pub(super) fn validate_stable_module_ids(rebuilt: &AttachPlan) -> Result<(), String> {
        let mut ids = BTreeSet::new();
        let mut objects = BTreeSet::new();
        for module in &rebuilt.modules {
            if !ids.insert(module.id) {
                return Err(format!("duplicate rebuilt module id {}", module.id.0));
            }
            if !objects.insert(module.object) {
                return Err(format!("duplicate module object {:?}", module.object));
            }
        }
        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            for module in &slot.module_ids {
                if !ids.contains(module) {
                    return Err(format!(
                        "slot {} references missing rebuilt module {}",
                        slot.index, module.0
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_extension_capacity(&self, rebuilt: &AttachPlan) -> Result<(), String> {
        // Additions need a new index except where the exact reuse assignment
        // extend applies reoccupies a live or retired index. Both sides read
        // the same computation, so validation counts exactly what allocation
        // allocates.
        let (_, _, additions) = self.reuse_assignments(rebuilt);
        self.admission_policy
            .checked_required(self.slots.len(), additions)
            .map(|_| ())
            .map_err(|error| format!("{error}; refusing to attach a prefix"))
    }

    pub(super) fn validate_matching_policy(&self, rebuilt: &AttachPlan) -> Result<(), String> {
        if self.admission_policy != rebuilt.admission_policy {
            return Err("rebuilt attach plan admission policy changed during capture".into());
        }
        Ok(())
    }

    /// The one infallible cleanup for a candidate that lost a process
    /// generation after its links were already mutated. Every endpoint whose
    /// exact pinned identity left with that generation stops accepting probes,
    /// and its module and capacity refusal go with it. An endpoint whose
    /// target is still pinned but whose every owning module left loses its
    /// vanished owners; with no owner left it retires like an unpinned one,
    /// and with survivors it stays attached under them. Allocated slot IDs are
    /// never given back. A cell this candidate allocated itself — index at or
    /// past `accepted_slots` — was never accepted by anybody, so it may not
    /// keep a sole provider owner; an already-accepted owner and latched
    /// ambiguity both stay. Returns the endpoints the caller must detach.
    pub(crate) fn retire_unpinned_targets(
        &mut self,
        pinned: &PinnedObjects,
        accepted_slots: usize,
    ) -> Vec<Slot> {
        self.mutations.bump();
        self.modules
            .retain(|module| pinned.summary(module.object).is_some());
        self.refused_module_objects
            .retain(|(object, _, _)| pinned.summary(*object).is_some());
        let surviving: BTreeSet<ModuleId> = self.modules.iter().map(|module| module.id).collect();
        let mut orphaned: Vec<Slot> = Vec::new();
        for (position, slot) in self.slots.iter_mut().enumerate() {
            if self.retired_slots.contains(&position) {
                continue;
            }
            if pinned.summary(slot.object).is_none() {
                continue;
            }
            if slot.module_ids.iter().all(|id| surviving.contains(id)) {
                continue;
            }
            slot.module_ids.retain(|id| surviving.contains(id));
            if slot.module_ids.is_empty() {
                orphaned.push(slot.clone());
            }
        }
        let mut retired: Vec<Slot> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(position, slot)| {
                !self.retired_slots.contains(position) && pinned.summary(slot.object).is_none()
            })
            .map(|(_, slot)| slot.clone())
            .collect();
        retired.extend(orphaned);
        for slot in &retired {
            self.deactivate(slot.index);
            let position = slot.index as usize;
            if position >= accepted_slots
                && matches!(self.aggregate_owners[position], AggregateOwner::Sole(_))
            {
                self.aggregate_owners[position] = AggregateOwner::Unowned;
            }
        }
        retired
    }
}
