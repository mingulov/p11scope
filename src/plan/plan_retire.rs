//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan.rs

use super::*;

impl AttachPlan {
    /// True while this slot still accepts probes. Retired slots remain in
    /// `slots` so their already-collected aggregate-map cells stay stable.
    pub fn is_active(&self, slot: u32) -> bool {
        let position = slot as usize;
        position < self.slots.len() && !self.retired_slots.contains(&position)
    }

    /// Retired slot positions, for the engine's revival refresh.
    pub(crate) fn retired_slots(&self) -> &BTreeSet<usize> {
        &self.retired_slots
    }

    /// Absence-retired exact targets by retired generation, for the
    /// engine's revival refresh.
    pub(crate) fn retired_keys(&self) -> &BTreeMap<AttachKey, RetiredPositions> {
        &self.retired_keys
    }

    /// Retired targets cleared for same-target revival this rebuild.
    /// Test-only: production writes clearance wholesale via
    /// [`Self::set_revivable`] and reads it through merge.
    #[cfg(test)]
    pub(crate) fn revivable(&self) -> &BTreeMap<AttachKey, RetiredPositions> {
        &self.revivable
    }

    /// Replaces the revival clearance wholesale; the engine recomputes
    /// it after every candidate application. A no-op when unchanged, so
    /// the plan fence never trips on an identical clearance.
    pub(crate) fn set_revivable(&mut self, revivable: BTreeMap<AttachKey, RetiredPositions>) {
        if self.revivable == revivable {
            return;
        }
        self.mutations.bump();
        self.revivable = revivable;
    }

    /// Retired-slot memory of this plan, for the shared reclaim predicate.
    pub(super) fn retired_memory(&self) -> RetiredMemory<'_> {
        RetiredMemory {
            revivable: &self.revivable,
            retired_keys: &self.retired_keys,
            retired_slots: &self.retired_slots,
            slots: &self.slots,
            identities: &self.object_identities,
        }
    }

    /// Whether reusing `position` for `slot` would newly merge its aggregate
    /// owner to ambiguous while the slot is semantic. Such a reuse would
    /// lower a linked cell to count-only, so migration refuses it (the old
    /// cell retires and the returning target takes a fresh index) and reclaim
    /// prefers a fresh index unless the fresh charge would be refused.
    pub(super) fn reuse_makes_new_ambiguity(
        &self,
        position: usize,
        rebuilt: &AttachPlan,
        slot: &Slot,
    ) -> bool {
        if slot.descriptor_index == 0 {
            return false;
        }
        let previous = self
            .aggregate_owners
            .get(position)
            .copied()
            .unwrap_or(AggregateOwner::Unowned);
        let candidate = rebuilt.cell_owner(slot);
        previous != AggregateOwner::Ambiguous
            && previous.reclaim(candidate) == AggregateOwner::Ambiguous
    }

    /// The exact retired-index assignment extend will apply. Every ticket is
    /// re-checked against the shared predicate with the rebuilt slot's
    /// actual facts and actual shape, at one position per key and one key
    /// per position, so validation counts exactly what allocation
    /// reoccupies. Returns the assignment and the number of rebuilt active
    /// targets that need a fresh index, computed with the same capacity
    /// check extend uses.
    ///
    /// Keys that migrate onto an active index are excluded (migration takes
    /// precedence: it leaves no retired cell and no detach gap). An
    /// exact-shape reclaim reoccupies directly, as does a count-only return
    /// onto a retired semantic cell (the forward flip loses nothing). A
    /// semantic return onto a retired count-only cell (the reverse flip)
    /// prefers a fresh index that keeps the descriptor while the final
    /// allocation still fits, exactly like a reclaim that would newly make
    /// a semantic cell ambiguous. The mandatory additions are counted
    /// first: a later-merged fresh key (a provider built after this one, a
    /// selection table's new key) has already been charged by merge, so the
    /// preference may only take room beyond `slots + mandatory`. Only when
    /// that fresh charge would be refused does a preferred reclaim
    /// reoccupy the retired index as count-only (still counted, reported
    /// ambiguous, or — for a reverse flip — as a counted capacity
    /// lowering).
    pub(super) fn reclaim_assignment(
        &self,
        rebuilt: &AttachPlan,
        migrated: &BTreeMap<AttachKey, usize>,
    ) -> (BTreeMap<AttachKey, usize>, usize) {
        let revival_allowed = matches!(self.admission_policy, AdmissionPolicy::Detailed(_));
        let memory = self.retired_memory();
        let capacity = self.admission_policy.endpoint_limit();
        let mut assigned = BTreeMap::new();
        let mut claimed_positions = BTreeSet::new();
        let mut mandatory = 0usize;
        let mut preferred: Vec<(AttachKey, usize)> = Vec::new();
        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            let key = AttachKey::of(slot);
            if self.slot_by_key.contains_key(&key) || migrated.contains_key(&key) {
                continue;
            }
            let position = if revival_allowed {
                rebuilt.reclaimed.get(&key).copied()
            } else {
                None
            };
            let Some(position) = position else {
                mandatory += 1;
                continue;
            };
            if claimed_positions.contains(&position) {
                mandatory += 1;
                continue;
            }
            let Some(old_slot) = memory.slots.get(position) else {
                mandatory += 1;
                continue;
            };
            let old_key = AttachKey::of(old_slot);
            let Some((facts, old_semantic)) = memory.facts_at(&old_key, position) else {
                mandatory += 1;
                continue;
            };
            let target = reclaim_target_from_slot(slot, &rebuilt.object_identities);
            let new_semantic = slot.descriptor_index != 0;
            if new_semantic == old_semantic {
                if !reclaimable(&facts, &target) {
                    mandatory += 1;
                    continue;
                }
                claimed_positions.insert(position);
                if self.reuse_makes_new_ambiguity(position, rebuilt, slot) {
                    preferred.push((key, position));
                } else {
                    assigned.insert(key, position);
                }
            } else if !new_semantic {
                // The forward flip: a count-only return onto a retired
                // semantic cell reoccupies it directly (a count-only cell
                // can never newly merge to ambiguous).
                if !reclaimable(&facts, &target) {
                    mandatory += 1;
                    continue;
                }
                claimed_positions.insert(position);
                assigned.insert(key, position);
            } else {
                // The reverse flip: a semantic return onto a retired
                // count-only cell takes a fresh semantic index while the
                // budget has room, and reoccupies as a counted capacity
                // lowering only at capacity.
                if !reclaimable_reverse_flip(&facts, &target) {
                    mandatory += 1;
                    continue;
                }
                claimed_positions.insert(position);
                preferred.push((key, position));
            }
        }
        // Only room the mandatory additions leave may hold a preferred fresh
        // index: `slots + mandatory + preferred < capacity`. Everything else
        // reoccupies its retired index as a counted count-only ambiguity or
        // capacity lowering, so no later-charged addition is ever left
        // without its index.
        let mut preferred_count = 0usize;
        for (key, position) in preferred {
            if self
                .slots
                .len()
                .saturating_add(mandatory)
                .saturating_add(preferred_count)
                < capacity
            {
                preferred_count += 1;
            } else {
                assigned.insert(key, position);
            }
        }
        (assigned, mandatory + preferred_count)
    }

    /// Both exact-reuse assignments and the fresh-addition count extend will
    /// allocate, computed together so capacity validation and allocation
    /// apply one decision.
    pub(super) fn reuse_assignments(
        &self,
        rebuilt: &AttachPlan,
    ) -> (
        BTreeMap<AttachKey, usize>,
        BTreeMap<AttachKey, usize>,
        usize,
    ) {
        let migrated = self.migration_assignment(rebuilt);
        let (reclaimed, additions) = self.reclaim_assignment(rebuilt, &migrated);
        (migrated, reclaimed, additions)
    }

    /// The exact active-index migration assignment extend will apply: a
    /// new pin of the same file reuses the still-active index in place,
    /// with no retire/new delta. One old position per new key and one new
    /// key per old position (first match in rebuilt slot order).
    pub(super) fn migration_assignment(&self, rebuilt: &AttachPlan) -> BTreeMap<AttachKey, usize> {
        let mut index: BTreeMap<(u64, &str), Vec<(AttachKey, &Slot)>> = BTreeMap::new();
        for slot in &rebuilt.slots {
            if !rebuilt.is_active(slot.index) {
                continue;
            }
            index
                .entry((slot.file_offset, slot.object_path.as_str()))
                .or_default()
                .push((AttachKey::of(slot), slot));
        }
        let mut assigned = BTreeMap::new();
        let mut claimed_positions = BTreeSet::new();
        for (old_key, position) in &self.slot_by_key {
            if rebuilt.slot_by_key.contains_key(old_key) || claimed_positions.contains(position) {
                continue;
            }
            let Some(old_slot) = self.slots.get(*position) else {
                continue;
            };
            let Some(candidates) =
                index.get(&(old_slot.file_offset, old_slot.object_path.as_str()))
            else {
                continue;
            };
            for (new_key, new_slot) in candidates {
                if assigned.contains_key(new_key) {
                    continue;
                }
                if !migration_matches(
                    old_slot,
                    self.object_identities.get(&old_slot.object),
                    new_slot,
                    rebuilt.object_identities.get(&new_slot.object),
                ) {
                    continue;
                }
                // A migration that would newly merge the owners to ambiguous
                // would lower a linked semantic cell without replacing its
                // kernel cookie. Refuse it: the old cell retires and the
                // returning target takes a fresh semantic index or an honest
                // counted refusal instead.
                if self.reuse_makes_new_ambiguity(*position, rebuilt, new_slot) {
                    continue;
                }
                assigned.insert(*new_key, *position);
                claimed_positions.insert(*position);
                break;
            }
        }
        assigned
    }

    /// A plan whose functions were read and are only counted now.
    #[cfg(test)]
    pub(crate) fn stop_reading_for_test(&mut self) {
        self.demote_slots_to_count_only();
        self.stopped_reading = self.slots.iter().map(AttachKey::of).collect();
    }

    /// Remembers the functions whose arguments the plan read until now and the
    /// next `slots` only count, so that the report can say so.
    pub(super) fn note_stopped_reading(&mut self, slots: &[Slot], retired: &BTreeSet<usize>) {
        let read: BTreeSet<AttachKey> = self
            .slots
            .iter()
            .filter(|slot| self.argument_reads(slot) != ArgumentReads::Never)
            .map(AttachKey::of)
            .collect();
        for (position, slot) in slots.iter().enumerate() {
            if retired.contains(&position) {
                continue;
            }
            let key = AttachKey::of(slot);
            // A new pin of the same file keeps its place under another key.
            let before = self.slots.get(position).map(AttachKey::of);
            if slot.descriptor_index != 0 {
                self.stopped_reading.remove(&key);
            } else if read.contains(&key) || before.is_some_and(|old| read.contains(&old)) {
                self.stopped_reading.insert(key);
            }
        }
    }

    /// Bounds capture-lifetime metadata to the cells the plan still holds:
    /// only live and retired slots (and live modules) keep ordinals,
    /// unnamed reasons and object identities. A reclaimed position
    /// transfers the old key's ordinals and reasons to the returning key
    /// first, so no history is lost.
    pub(super) fn prune_capture_memory(&mut self) {
        let live_keys: BTreeSet<AttachKey> = self.slots.iter().map(AttachKey::of).collect();
        self.slot_ordinals.retain(|key, _| live_keys.contains(key));
        self.stopped_reading.retain(|key| live_keys.contains(key));
        self.slot_unnamed_reasons
            .retain(|key, _| live_keys.contains(key));
        let live_objects: BTreeSet<PinnedObjectId> = self
            .slots
            .iter()
            .map(|slot| slot.object)
            .chain(self.modules.iter().map(|module| module.object))
            .collect();
        self.object_identities
            .retain(|object, _| live_objects.contains(object));
    }

    /// The slot index for one exact attach target, if this plan holds it
    /// (packet 6.13: the pre-arm arm check maps declared keys to session
    /// links and their stamps).
    pub(crate) fn slot_index_for_key(&self, key: AttachKey) -> Option<u32> {
        self.slot_by_key
            .get(&key)
            .and_then(|position| u32::try_from(*position).ok())
    }

    /// How many allocated slots are still active right now (U-14): the plan's
    /// current active set, not a churn count. It reaches 0 for a scan-only
    /// `--pid` capture once its target has exited (every key an unpinned
    /// object loses retires together), and shrinks independently whenever a
    /// live attach or replacement fails or a process generation is lost.
    /// `self.slots.len() - active_slot_count()` therefore mixes several
    /// causes and must not be read as a restart/replacement count.
    pub fn active_slot_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| self.is_active(slot.index))
            .count()
    }

    /// The capture-lifetime aggregate owner, including an inactive slot, or
    /// `None` when no single module can own that cell's counts.
    pub fn module_of_slot(&self, slot: u32) -> Option<ModuleId> {
        match self.aggregate_owners.get(slot as usize) {
            Some(AggregateOwner::Sole(module)) => Some(*module),
            Some(AggregateOwner::Unowned | AggregateOwner::Ambiguous) | None => None,
        }
    }

    /// The sole owner in the current attachment topology. Inactive slots and
    /// currently shared targets have no active owner.
    pub fn active_module_of_slot(&self, slot: u32) -> Option<ModuleId> {
        if !self.is_active(slot) {
            return None;
        }
        self.slots
            .get(slot as usize)
            .filter(|slot| slot.module_ids.len() == 1)
            .map(|slot| slot.module_ids[0])
    }

    /// Sets `module_ambiguous` again after the cell owners changed.
    pub(super) fn recount_ambiguous(&mut self) {
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
    }

    /// Who `slot`, a row of this plan, gives its cell to.
    pub(super) fn cell_owner(&self, slot: &Slot) -> AggregateOwner {
        if self.slot_is_module_ambiguous(slot.index) {
            AggregateOwner::Ambiguous
        } else {
            AggregateOwner::from_module_ids(&slot.module_ids)
        }
    }

    pub(crate) fn slot_is_module_ambiguous(&self, slot: u32) -> bool {
        matches!(
            self.aggregate_owners.get(slot as usize),
            Some(AggregateOwner::Ambiguous)
        )
    }

    pub(crate) fn refused_modules(&self) -> impl Iterator<Item = (PinnedObjectId, &Skipped)> {
        self.refused_module_objects
            .iter()
            .map(|(object, skipped, _)| (*object, skipped))
    }

    /// The refused records with their merge-time kinds, in `refused_modules`
    /// order. Engine pause and history decisions read the kind; the reason
    /// is display text only.
    pub(crate) fn refused_modules_typed(
        &self,
    ) -> impl Iterator<Item = (PinnedObjectId, &Skipped, RefusalKind)> {
        self.refused_module_objects
            .iter()
            .map(|(object, skipped, kind)| (*object, skipped, *kind))
    }

    /// Whether `object`'s gap is an awaiting-publication closure gap: a
    /// Detailed closure limited to its published tables with none yet. Keyed
    /// on the merge-time kind and the exact object, never on reason wording
    /// or subject paths.
    pub(crate) fn object_awaits_publication(&self, object: PinnedObjectId) -> bool {
        self.refused_module_objects
            .iter()
            .any(|(o, _, kind)| *o == object && *kind == RefusalKind::AwaitingPublication)
    }

    /// Every active exact target, under the object of each module that
    /// currently owns it. A module found here is already admitted: when its
    /// growth does not fit, it keeps these endpoints (G-03).
    pub(super) fn active_keys_by_owner(&self) -> BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> {
        let objects: BTreeMap<ModuleId, PinnedObjectId> = self
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        let mut owned: BTreeMap<PinnedObjectId, BTreeSet<AttachKey>> = BTreeMap::new();
        for (key, position) in &self.slot_by_key {
            let Some(slot) = self.slots.get(*position) else {
                continue;
            };
            for module in &slot.module_ids {
                if let Some(object) = objects.get(module) {
                    owned.entry(*object).or_default().insert(*key);
                }
            }
        }
        owned
    }

    pub(crate) fn effective_semantics(&self, slot: &Slot) -> SlotSemantics {
        if self.slot_is_module_ambiguous(slot.index) {
            SlotSemantics::COUNT_ONLY
        } else {
            slot.semantics
        }
    }

    /// Renames this snapshot's providers, aggregate cells included. Slot
    /// ownership and the aggregate-cell owners name the same modules, so they
    /// are renamed together: leaving the cells on the pre-rename IDs makes the
    /// next [`Self::extend_exact_with_stable_module_ids`] read one provider
    /// under two IDs as two rivals and latch a false `module_ambiguous` on
    /// every one of its cells.
    pub(crate) fn rebind_module_ids(
        &mut self,
        slots: Vec<Slot>,
        remap: &BTreeMap<ModuleId, ModuleId>,
    ) {
        self.mutations.bump();
        for owner in &mut self.aggregate_owners {
            if let AggregateOwner::Sole(id) = owner
                && let Some(stable) = remap.get(id)
            {
                *owner = AggregateOwner::Sole(*stable);
            }
        }
        self.slots = slots;
    }

    /// Retains only the aggregate-cell provenance a fully reconciled candidate
    /// proved about already-active exact targets. Candidate identities and
    /// topology remain local until their transaction commits.
    pub(crate) fn latch_ambiguity_from(&mut self, candidate: &Self) -> bool {
        self.mutations.bump();
        let mut changed = false;
        for (key, candidate_position) in &candidate.slot_by_key {
            if candidate.aggregate_owners.get(*candidate_position)
                != Some(&AggregateOwner::Ambiguous)
            {
                continue;
            }
            if let Some(current_position) = self.slot_by_key.get(key) {
                let owner = &mut self.aggregate_owners[*current_position];
                changed |= *owner != AggregateOwner::Ambiguous;
                *owner = AggregateOwner::Ambiguous;
            }
        }
        self.recount_ambiguous();
        changed
    }

    /// Applies a complete fresh planner snapshot without changing already
    /// allocated slot IDs. Only a semantic downgrade to descriptor zero may
    /// replace an existing exact target; descriptors are frozen before any
    /// attachment and can never be upgraded or otherwise mutated live.
    pub fn extend_exact(&mut self, mut rebuilt: AttachPlan) -> Result<AttachDelta, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        rebuilt.validate_slot_index()?;
        self.validate_matching_policy(&rebuilt)?;
        self.remap_modules(&mut rebuilt)?;
        self.extend_exact_prepared(rebuilt)
    }

    /// Applies an Engine-bound snapshot whose stable module IDs were already
    /// resolved from exact capture-lifetime identity. Unlike [`Self::extend_exact`]
    /// it does not re-donate a retired module's ID: the engine's stable ID is
    /// the capture-lifetime identity, and two live identities for one target
    /// are two real owners (a shared cell). A reclaim that would merge them
    /// prefers a fresh semantic index while the budget allows it, and only at
    /// capacity lowers the cell to count-only and reports the ambiguity;
    /// neither path leaves a linked cell silently downgraded.
    pub(crate) fn extend_exact_with_stable_module_ids(
        &mut self,
        rebuilt: AttachPlan,
    ) -> Result<AttachDelta, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        rebuilt.validate_slot_index()?;
        self.validate_matching_policy(&rebuilt)?;
        Self::validate_stable_module_ids(&rebuilt)?;
        self.extend_exact_prepared(rebuilt)
    }
}
