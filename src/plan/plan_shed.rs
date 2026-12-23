//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

impl AttachPlan {
    /// A failed replacement must not revive the old descriptor or reuse its
    /// cookie. It remains a visible, inactive aggregate slot with finite
    /// attachment evidence owned by the caller.
    pub(crate) fn deactivate(&mut self, slot: u32) {
        self.mutations.bump();
        let position = slot as usize;
        if position >= self.slots.len() {
            return;
        }
        let key = AttachKey::of(&self.slots[position]);
        self.provisional_get_function_list.remove(&key);
        if !self.is_active(slot) {
            return;
        }
        self.retired_slots.insert(position);
        let retired_semantic = self.slots[position].descriptor_index != 0;
        remember_retired(&mut self.retired_keys, key, position, retired_semantic);
        self.slot_by_key.remove(&key);
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
    }

    /// A replacement of this slot is not made: the slot stays as `accepted`
    /// has it, with its link. `false` when it is no longer the same target or
    /// a module that claims it is gone.
    pub(crate) fn keep_unreplaced(&mut self, accepted: &AttachPlan, slot: u32) -> bool {
        let position = slot as usize;
        let (Some(old), Some(new)) = (accepted.slots.get(position), self.slots.get(position))
        else {
            return false;
        };
        let claimed = |id: &ModuleId| self.modules.iter().any(|module| module.id == *id);
        if !accepted.is_active(slot)
            || !self.is_active(slot)
            || AttachKey::of(old) != AttachKey::of(new)
            || !old.module_ids.iter().all(claimed)
        {
            return false;
        }
        self.mutations.bump();
        self.slots[position] = old.clone();
        self.aggregate_owners[position] = accepted.aggregate_owners[position];
        if accepted.standard_layout_slots.contains(&slot) {
            self.standard_layout_slots.insert(slot);
        } else {
            self.standard_layout_slots.remove(&slot);
        }
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        true
    }

    /// Forgets one retired position: a descriptor-replaced slot must
    /// never revive its old descriptor or reuse its cookie, so a failed
    /// replacement leaves no revival memory behind at its index. The
    /// key's generations elsewhere stay: only this position was
    /// replaced.
    pub(crate) fn forget_retired_key(&mut self, slot: u32) {
        self.mutations.bump();
        let position = slot as usize;
        if position >= self.slots.len() {
            return;
        }
        let key = AttachKey::of(&self.slots[position]);
        forget_memory_at(&mut self.retired_keys, &key, position);
        forget_memory_at(&mut self.revivable, &key, position);
    }

    /// Gives back the cells at `accepted..` — every cell this candidate
    /// allocated past the accepted plan — when none of them was ever linked
    /// (PC-1). "Allocated slot IDs are never given back" protects a cell that
    /// a link may have counted into; a candidate whose attach never ran has
    /// no such cell, and keeping them burned the lifetime budget whenever the
    /// same listed-but-inactive endpoints were planned again with additions
    /// closed. Only a wholly inactive tail is withdrawn: an active cell means
    /// a link exists, and then nothing is given back. Counter staging also
    /// consumes positions before links/publication: its history is retained
    /// even when clean rollback left those cells inactive and never published.
    pub(crate) fn withdraw_unlinked_additions(&mut self, accepted: usize) {
        self.mutations.bump();
        let accepted = accepted.max(self.counter_consumed_end as usize);
        if self.slots.len() <= accepted
            || (accepted..self.slots.len()).any(|position| self.is_active(position as u32))
        {
            return;
        }
        self.slots.truncate(accepted);
        self.aggregate_owners.truncate(accepted);
        self.standard_layout_slots
            .retain(|position| (*position as usize) < accepted);
        self.reproven_unfinished_slots
            .retain(|position| (*position as usize) < accepted);
        self.retired_slots.retain(|position| *position < accepted);
        for memory in [&mut self.retired_keys, &mut self.revivable] {
            retain_memory(memory, |position| (position < accepted).then_some(position));
        }
        self.slot_by_key.retain(|_, position| *position < accepted);
        let slot_by_key = &self.slot_by_key;
        self.provisional_get_function_list
            .retain(|key, _| slot_by_key.contains_key(key));
        // Given-back cells take their reason entries with them.
        self.retain_readable_unnamed_reasons();
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.prune_capture_memory();
    }

    /// Excises never-linked tail cells this candidate allocated past
    /// `accepted` — the partial-withhold companion to
    /// [`withdraw_unlinked_additions`](Self::withdraw_unlinked_additions),
    /// which only takes back a wholly inactive tail. A withheld retry's
    /// cell was allocated by this candidate and deactivated before any
    /// link, so giving it back cannot strand a count; keeping it would
    /// burn the capture-lifetime budget on every deferral tick. Only
    /// cells at `accepted..` that are inactive are removed — active cells
    /// and cells below `accepted` or the consumed counter floor are never
    /// touched. Surviving unconsumed tail cells
    /// shift down with their indices, owners, and key/retirement
    /// positions remapped. Returns the old-index → new-index map
    /// (`u32::MAX` for excised cells) so the caller can remap detached
    /// slot clones (delta entries).
    pub(crate) fn excise_unlinked_tail_cells(
        &mut self,
        accepted: usize,
        cells: &BTreeSet<u32>,
    ) -> Vec<u32> {
        self.mutations.bump();
        let accepted = accepted.max(self.counter_consumed_end as usize);
        let old_len = self.slots.len();
        debug_assert_eq!(self.aggregate_owners.len(), old_len);
        let remove: BTreeSet<usize> = cells
            .iter()
            .map(|cell| *cell as usize)
            .filter(|position| {
                *position >= accepted && *position < old_len && !self.is_active(*position as u32)
            })
            .collect();
        let mut old_to_new = vec![u32::MAX; old_len];
        if remove.is_empty() {
            for (position, new) in old_to_new.iter_mut().enumerate() {
                *new = position as u32;
            }
            return old_to_new;
        }
        let mut slots = Vec::with_capacity(old_len - remove.len());
        for (position, mut slot) in self.slots.drain(..).enumerate() {
            if remove.contains(&position) {
                continue;
            }
            slot.index = slots.len() as u32;
            old_to_new[position] = slot.index;
            slots.push(slot);
        }
        let mut owners = Vec::with_capacity(old_len - remove.len());
        for (position, owner) in self.aggregate_owners.drain(..).enumerate() {
            if !remove.contains(&position) {
                owners.push(owner);
            }
        }
        debug_assert_eq!(slots.len(), owners.len());
        self.slots = slots;
        self.aggregate_owners = owners;
        self.retired_slots = self
            .retired_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new.get(*position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            })
            .collect();
        self.standard_layout_slots = self
            .standard_layout_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        self.reproven_unfinished_slots = self
            .reproven_unfinished_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        for memory in [&mut self.retired_keys, &mut self.revivable] {
            retain_memory(memory, |position| {
                let new = old_to_new.get(position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            });
        }
        for position in self.slot_by_key.values_mut() {
            let new = old_to_new.get(*position).copied().unwrap_or(u32::MAX);
            debug_assert!(
                new != u32::MAX,
                "an excised cell must already have left the key index"
            );
            if new != u32::MAX {
                *position = new as usize;
            }
        }
        self.slot_by_key
            .retain(|_, position| *position < self.slots.len());
        let slot_by_key = &self.slot_by_key;
        self.provisional_get_function_list
            .retain(|key, _| slot_by_key.contains_key(key));
        // Excised cells take their reason entries with them.
        self.retain_readable_unnamed_reasons();
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.prune_capture_memory();
        old_to_new
    }

    /// Extension fallback: shed overflowing demand one object at a time, in
    /// reverse admission order, re-validating after each step and stopping
    /// as soon as the extension fits. An object with no kept or reused cell
    /// is refused whole; an object that keeps cells — an existing module's
    /// growth, or a new pin continuing on migrated or reclaimed cells —
    /// keeps its module on those cells and omits only its fresh cells as a
    /// counted growth gap. Retirement, replacement and every kept/active
    /// cell stay. Returns whether the extension fits now; when no module
    /// owns a fresh cell to shed, nothing changes and the caller reports
    /// the original capacity error instead of hiding it.
    pub(super) fn repair_overflowing_extension(&mut self, prior: &Self) -> bool {
        if !matches!(self.admission_policy, AdmissionPolicy::Detailed(_))
            || !matches!(prior.admission_policy, AdmissionPolicy::Detailed(_))
        {
            return false;
        }
        // Fallback diagnostics, fixed at entry: what merge charged against
        // what the extension needs, so a merge/extend disagreement reads as
        // a diagnosed fallback instead of an ordinary refusal.
        let (_, _, extend_additions) = prior.reuse_assignments(self);
        let merge_additions = self
            .slot_by_key
            .keys()
            .filter(|key| !prior.slot_by_key.contains_key(key) && !self.reclaimed.contains_key(key))
            .count();
        let lifetime = prior.slots.len().saturating_add(extend_additions);
        let marker = format!(
            "; extend fallback fired: merge charged {merge_additions} additions in a {}-slot snapshot; \
             extend needs {extend_additions} additions in {lifetime} of {} lifetime slots",
            self.slots.len(),
            prior.admission_policy.endpoint_limit(),
        );
        let pristine = self.clone();
        if !self.shed_until_fits(prior, &marker, &BTreeSet::new()) {
            return false;
        }
        // Re-admit pass: shedding in reverse admission order can
        // over-refuse (a whole new module goes before an existing
        // module's growth, and then the growth goes too). Once the plan
        // fits, every whole-refused victim gets one chance back,
        // earliest-admitted first: re-run the shed from the pristine
        // snapshot with that victim (and every re-admitted one)
        // protected, and keep the trial only when it fits without
        // refusing anything the current plan admits.
        let mut protected = BTreeSet::new();
        let mut attempted = BTreeSet::new();
        loop {
            let candidates = self.whole_refused_in_admission_order(&pristine);
            let Some(victim) = candidates
                .into_iter()
                .find(|victim| !attempted.contains(victim))
            else {
                break;
            };
            attempted.insert(victim);
            let mut trial_protected = protected.clone();
            trial_protected.insert(victim);
            let mut trial = pristine.clone();
            if trial.shed_until_fits(prior, &marker, &trial_protected)
                && !trial.refusal_worse_than(self)
            {
                *self = trial;
                protected.insert(victim);
            }
        }
        true
    }

    /// Sheds overflow victims until the extension fits or no unprotected
    /// module holds a fresh cell. A protection may legitimately hold the
    /// overflow, so a trial that cannot fit around its protections fails
    /// (returns false) instead of asserting.
    pub(super) fn shed_until_fits(
        &mut self,
        prior: &Self,
        marker: &str,
        protected: &BTreeSet<PinnedObjectId>,
    ) -> bool {
        loop {
            if prior.validate_extension_capacity(self).is_ok() {
                return true;
            }
            let Some(victim) = prior.overflow_victim(self, protected) else {
                // Only kept and reused demand without a fresh cell to shed
                // still errors, which cannot fit under any repair.
                if protected.is_empty() {
                    let (_, _, additions) = prior.reuse_assignments(self);
                    debug_assert!(
                        additions == 0,
                        "kept+reused alone exceed capacity: {additions} fresh additions with no owning module to shed"
                    );
                }
                return false;
            };
            self.shed_overflow_victim(prior, victim, marker);
        }
    }

    /// Whole-refused victims of the repair, earliest-admitted first by the
    /// pristine snapshot's module order. Merge-refused modules never
    /// entered the snapshot, so they are not re-admit candidates.
    pub(super) fn whole_refused_in_admission_order(&self, pristine: &Self) -> Vec<PinnedObjectId> {
        let mut order: BTreeMap<PinnedObjectId, (u8, ObjectKey, usize)> = BTreeMap::new();
        for (index, module) in pristine.modules.iter().enumerate() {
            order.entry(module.object).or_insert((
                Self::fallback_class_rank(module.admission_class),
                module.key,
                index,
            ));
        }
        let mut victims: Vec<PinnedObjectId> = self
            .refused_module_objects
            .iter()
            .filter(|(_, _, kind)| *kind == RefusalKind::CapacityWhole)
            .map(|(object, _, _)| *object)
            .filter(|object| order.contains_key(object))
            .collect();
        victims.sort_by(|left, right| order[left].cmp(&order[right]));
        victims
    }

    /// Whether this plan refuses any object worse than `current` does: a
    /// trial re-admission must never displace an already-admitted module.
    /// Kinds rank growth omission below whole refusal; admitted objects
    /// rank lowest. Merge-time kinds are identical on both sides (same
    /// pristine snapshot, and the repair only appends records), so any
    /// consistent rank keeps them equal.
    pub(super) fn refusal_worse_than(&self, current: &Self) -> bool {
        fn rank(kind: RefusalKind) -> u8 {
            match kind {
                RefusalKind::GrowthOmission => 1,
                RefusalKind::CapacityWhole => 2,
                _ => 3,
            }
        }
        let mut current_ranks: BTreeMap<PinnedObjectId, u8> = BTreeMap::new();
        for (object, _, kind) in &current.refused_module_objects {
            let rank = rank(*kind);
            if current_ranks.get(object).copied().unwrap_or(0) < rank {
                current_ranks.insert(*object, rank);
            }
        }
        self.refused_module_objects
            .iter()
            .any(|(object, _, kind)| rank(*kind) > current_ranks.get(object).copied().unwrap_or(0))
    }

    /// The next fallback victim: the last-admitted unprotected object
    /// holding a fresh cell, by admission class (closures and heuristics
    /// decide last), then object key, then snapshot position. The
    /// within-class demand order merge admits by is not retained on the
    /// plan, so key order breaks those ties; equal demands always order by
    /// key.
    pub(super) fn overflow_victim(
        &self,
        rebuilt: &Self,
        protected: &BTreeSet<PinnedObjectId>,
    ) -> Option<PinnedObjectId> {
        let prior_keys: BTreeSet<AttachKey> = self.slot_by_key.keys().copied().collect();
        // Exact reuse assignments the extension will apply: migrated and
        // reclaimed keys cost no fresh cell, so they never count toward
        // what an object must shed. Freshness is counted by ownership —
        // the modules linked to a cell — not by key object, so a module
        // that only co-owns or forwards shared fresh cells still sheds
        // them instead of stranding them ownerless.
        let (migrated, reclaimed, _) = self.reuse_assignments(rebuilt);
        let mut fresh_of: BTreeMap<ModuleId, usize> = BTreeMap::new();
        for (key, position) in &rebuilt.slot_by_key {
            if prior_keys.contains(key) || migrated.contains_key(key) || reclaimed.contains_key(key)
            {
                continue;
            }
            let Some(slot) = rebuilt.slots.get(*position) else {
                continue;
            };
            for id in &slot.module_ids {
                *fresh_of.entry(*id).or_default() += 1;
            }
        }
        rebuilt
            .modules
            .iter()
            .enumerate()
            .filter(|(_, module)| !protected.contains(&module.object))
            .filter(|(_, module)| fresh_of.get(&module.id).copied().unwrap_or(0) > 0)
            .max_by(|(left_position, left), (right_position, right)| {
                (
                    Self::fallback_class_rank(left.admission_class),
                    left.key,
                    left_position,
                )
                    .cmp(&(
                        Self::fallback_class_rank(right.admission_class),
                        right.key,
                        right_position,
                    ))
            })
            .map(|(_, module)| module.object)
    }

    /// Admission-class rank for fallback victim order. Mirrors
    /// [`AdmissionClass`] admission order; unclassified modules shed last.
    pub(super) fn fallback_class_rank(class: Option<&str>) -> u8 {
        if class == Some(AdmissionClass::ClosureArray.label()) {
            3
        } else if class == Some(AdmissionClass::Heuristic.label()) {
            2
        } else if class == Some(AdmissionClass::Corroborated.label()) {
            1
        } else {
            0
        }
    }

    /// Sheds one fallback victim. An object with no kept or reused cell is
    /// dropped whole and refused; an object that keeps cells keeps its
    /// module on them and omits only its fresh cells as a counted growth
    /// gap. Solely-owned fresh cells go back and the snapshot is
    /// renumbered; shared fresh cells stay for their surviving owners
    /// with the victim stripped from them — and re-owned from their
    /// remaining module ids, so a sole survivor reads sole-owned
    /// instead of ambiguous.
    pub(super) fn shed_overflow_victim(
        &mut self,
        prior: &Self,
        object: PinnedObjectId,
        marker: &str,
    ) {
        let prior_keys: BTreeSet<AttachKey> = prior.slot_by_key.keys().copied().collect();
        let (migrated, reclaimed, _) = prior.reuse_assignments(self);
        let victim_ids: BTreeSet<ModuleId> = self
            .modules
            .iter()
            .filter(|module| module.object == object)
            .map(|module| module.id)
            .collect();
        // The victim's demand: owned rebuilt-active cells that are fresh
        // (neither kept nor reused) versus kept-or-reused ones. Solely
        // owned fresh cells are freed; shared ones are disclaimed.
        let mut fresh = 0usize;
        let mut kept = 0usize;
        let mut freed: BTreeSet<usize> = BTreeSet::new();
        let mut disclaimed: BTreeSet<usize> = BTreeSet::new();
        for (key, position) in &self.slot_by_key {
            let Some(slot) = self.slots.get(*position) else {
                continue;
            };
            if !slot.module_ids.iter().any(|id| victim_ids.contains(id)) {
                continue;
            }
            if prior_keys.contains(key) || migrated.contains_key(key) || reclaimed.contains_key(key)
            {
                kept += 1;
                continue;
            }
            fresh += 1;
            if !slot.module_ids.is_empty()
                && slot.module_ids.iter().all(|id| victim_ids.contains(id))
            {
                freed.insert(*position);
            } else {
                disclaimed.insert(*position);
            }
        }
        let capacity = self.admission_policy.endpoint_limit();
        let in_use = prior.slots.len();
        let retired = prior.retired_slots.len();
        let victim_module = self.modules.iter().find(|module| module.object == object);
        let path = victim_module
            .map(|module| module.path.clone())
            .unwrap_or_else(|| format!("object {object:?}"));
        let victim_class = victim_module.and_then(|module| module.admission_class);
        // Refusal holders mirror merge: active endpoints by owner object,
        // never the victim's own.
        let object_of: BTreeMap<ModuleId, PinnedObjectId> = self
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        let mut holding: BTreeMap<PinnedObjectId, usize> = BTreeMap::new();
        for slot in &self.slots {
            if !self.is_active(slot.index) {
                continue;
            }
            // Holders count kept and reused cells only: fresh demand the
            // fallback is about to shed holds no room yet.
            let key = AttachKey::of(slot);
            if !prior_keys.contains(&key)
                && !migrated.contains_key(&key)
                && !reclaimed.contains_key(&key)
            {
                continue;
            }
            for id in &slot.module_ids {
                if let Some(owner) = object_of.get(id) {
                    *holding.entry(*owner).or_default() += 1;
                }
            }
        }
        holding.remove(&object);
        let paths: BTreeMap<PinnedObjectId, &str> = self
            .modules
            .iter()
            .filter(|module| module.object != object)
            .map(|module| (module.object, module.path.as_str()))
            .collect();
        // Reserve mirror of merge's Detailed rule: heuristic and closure
        // victims name the reserve in a shared scope, or once churn has
        // retired slots the snapshot no longer lists.
        let shared = self.admission_scope == AdmissionScope::Shared;
        let churn = prior
            .retired_keys
            .keys()
            .any(|key| !self.slot_by_key.contains_key(key));
        let leaves_reserve = matches!(
            victim_class,
            Some(class)
                if class == AdmissionClass::Heuristic.label()
                    || class == AdmissionClass::ClosureArray.label()
        );
        let reserve = (leaves_reserve && (shared || churn)).then(|| shared_scope_reserve(capacity));
        let mut stripped: Vec<usize> = Vec::new();
        if kept == 0 {
            let holders = slot_holders(&holding, &paths);
            let mut reason = CapacityRefusal {
                policy: self.admission_policy,
                needed: fresh,
                capacity,
                in_use,
                retired,
                holders,
                reserve,
                closure_tables: None,
                aim_hint: shared,
                naming_hint: false,
                counter_hint: self.counter_hint,
                unpublished: false,
                broad_admit: false,
            }
            .reason();
            reason.push_str(marker);
            let skipped = Skipped {
                subject: path,
                reason,
            };
            self.refused_module_objects
                .push((object, skipped.clone(), RefusalKind::CapacityWhole));
            self.modules_skipped.push(skipped);
            for (position, slot) in self.slots.iter_mut().enumerate() {
                if !slot.module_ids.iter().any(|id| victim_ids.contains(id)) {
                    continue;
                }
                slot.module_ids.retain(|id| !victim_ids.contains(id));
                stripped.push(position);
            }
            // Merge-refused groups contribute no skips or surfaces: the
            // victim's own records go with its module. Plan skips
            // partition by contributing module ahead of an orphaned tail;
            // on any other shape the records stay (evidence is kept,
            // never dropped). Scan-table surfaces are attributable by
            // path; interface and manifest surfaces carry none and stay,
            // as does a path a surviving module still owns.
            let merge_skips: Vec<Skipped> = self
                .modules
                .iter()
                .flat_map(|module| module.skipped.iter().cloned())
                .collect();
            let dropped_paths: Vec<String> = self
                .modules
                .iter()
                .filter(|module| module.object == object)
                .map(|module| module.path.clone())
                .collect();
            self.modules.retain(|module| module.object != object);
            debug_assert!(
                self.skipped.starts_with(&merge_skips),
                "plan skips partition by contributing module"
            );
            if self.skipped.starts_with(&merge_skips) {
                let orphaned = self.skipped[merge_skips.len()..].to_vec();
                let mut surviving: Vec<Skipped> = self
                    .modules
                    .iter()
                    .flat_map(|module| module.skipped.iter().cloned())
                    .collect();
                surviving.extend(orphaned);
                self.skipped = surviving;
            }
            let surviving_paths: BTreeSet<String> = self
                .modules
                .iter()
                .map(|module| module.path.clone())
                .collect();
            self.surfaces.retain(|surface| {
                !dropped_paths.iter().any(|path| {
                    !surviving_paths.contains(path)
                        && surface.source.len() > path.len()
                        && surface.source.starts_with(path.as_str())
                        && surface.source[path.len()..].starts_with(" table ")
                })
            });
        } else {
            let is_closure = victim_class == Some(AdmissionClass::ClosureArray.label());
            let holders = slot_holders(&holding, &paths);
            let mut reason = growth_omission_reason(&GrowthOmission {
                omitted: fresh,
                capacity,
                in_use,
                retired,
                kept,
                policy: self.admission_policy,
                holders: &holders,
                provider_remedies: !is_closure,
                counter_hint: self.counter_hint,
            });
            reason.push_str(marker);
            let omission = Skipped {
                subject: path,
                reason,
            };
            self.refused_module_objects.push((
                object,
                omission.clone(),
                RefusalKind::GrowthOmission,
            ));
            self.modules_skipped.push(omission);
            // Disclaim the shared fresh cells; the kept and reused cells
            // keep the module.
            for position in &disclaimed {
                if let Some(slot) = self.slots.get_mut(*position) {
                    if !slot.module_ids.iter().any(|id| victim_ids.contains(id)) {
                        continue;
                    }
                    slot.module_ids.retain(|id| !victim_ids.contains(id));
                    stripped.push(*position);
                }
            }
        }
        // Stripped cells keep the capture topology's owner: a sole
        // survivor owns its counts again instead of reading the
        // ambiguity the shed just removed. A cell owned by one module
        // again, with unaliased names, sheds the ambiguity mark with
        // it: the mark named the removed sharing, not the names. Cells
        // that stay shared, or whose names stay merged, keep it.
        for position in stripped {
            let owner = self
                .slots
                .get(position)
                .map(|slot| AggregateOwner::from_module_ids(&slot.module_ids));
            if let (Some(owner), Some(current)) = (owner, self.aggregate_owners.get_mut(position)) {
                *current = owner;
            }
            let sole = matches!(
                self.aggregate_owners.get(position),
                Some(AggregateOwner::Sole(_))
            );
            if sole
                && let Some(slot) = self.slots.get_mut(position)
                && !slot.aliased
            {
                slot.semantic_ambiguous = false;
            }
        }
        self.excise_freed_cells(&freed);
    }

    /// Gives freed cells back and renumbers the snapshot: slots, owners,
    /// retired and layout sets, revival memory and the attach index all
    /// follow the compaction, and capture memory is pruned to the cells
    /// the snapshot still holds.
    pub(super) fn excise_freed_cells(&mut self, freed: &BTreeSet<usize>) {
        // Give the now-ownerless fresh cells back and renumber the snapshot.
        let old_len = self.slots.len();
        let mut old_to_new = vec![u32::MAX; old_len];
        let mut slots = Vec::with_capacity(old_len.saturating_sub(freed.len()));
        for (position, mut slot) in self.slots.drain(..).enumerate() {
            if freed.contains(&position) {
                continue;
            }
            slot.index = slots.len() as u32;
            old_to_new[position] = slot.index;
            slots.push(slot);
        }
        let mut owners = Vec::with_capacity(slots.len());
        for (position, owner) in self.aggregate_owners.drain(..).enumerate() {
            if !freed.contains(&position) {
                owners.push(owner);
            }
        }
        self.slots = slots;
        self.aggregate_owners = owners;
        self.retired_slots = self
            .retired_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new.get(*position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            })
            .collect();
        self.standard_layout_slots = self
            .standard_layout_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        self.reproven_unfinished_slots = self
            .reproven_unfinished_slots
            .iter()
            .filter_map(|position| {
                let new = old_to_new
                    .get(*position as usize)
                    .copied()
                    .unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new)
            })
            .collect();
        for memory in [&mut self.retired_keys, &mut self.revivable] {
            retain_memory(memory, |position| {
                let new = old_to_new.get(position).copied().unwrap_or(u32::MAX);
                (new != u32::MAX).then_some(new as usize)
            });
        }
        let retired_slots = self.retired_slots.clone();
        self.slot_by_key = self
            .slots
            .iter()
            .enumerate()
            .filter(|(position, _)| !retired_slots.contains(position))
            .map(|(position, slot)| (AttachKey::of(slot), position))
            .collect();
        let slot_by_key = &self.slot_by_key;
        self.provisional_get_function_list
            .retain(|key, _| slot_by_key.contains_key(key));
        self.module_ambiguous = self
            .aggregate_owners
            .iter()
            .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
            .count();
        self.mutations.bump();
        self.prune_capture_memory();
    }
}
