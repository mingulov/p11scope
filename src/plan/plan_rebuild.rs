//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

impl AttachPlan {
    /// Rebuilds the one complete, capacity-aware snapshot a live caller passes
    /// unchanged to [`Self::extend_exact`]. Historical allocations remain
    /// reserved; active exact keys consume no additional slot.
    pub fn rebuild_from_sources(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
    ) -> AttachPlan {
        self.rebuild_from_sources_broad(scanned, manifests, pinned, false)
    }

    /// Test-only rebuild with explicit returning-object identities: the
    /// production path reads them from the pins in hand, while unit tests
    /// inject the same facts directly so the fail-closed cross-ID predicate
    /// is exercised without live pins.
    #[cfg(test)]
    pub(crate) fn rebuild_from_sources_with_identities(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    ) -> AttachPlan {
        let owned = self.active_keys_by_owner();
        let mut rebuilt = build_from_sources_with(
            scanned,
            manifests,
            &[],
            |_, _| None,
            |_, _| false,
            None,
            Some(new_identities),
            ExistingAllocation {
                slots: self.slots.len(),
                active: &self.slot_by_key,
                revivable: &self.revivable,
                retired_keys: &self.retired_keys,
                retired_slots: &self.retired_slots,
                prior_slots: &self.slots,
                prior_identities: &self.object_identities,
                owned: &owned,
                first_plan: Some(&self.first_plan_objects),
                first_plan_had_provider: self.first_plan_had_provider,
            },
            false,
            self.admission_policy,
            self.admission_scope,
            false,
        );
        rebuilt.object_identities.extend(
            new_identities
                .iter()
                .map(|(id, facts)| (*id, facts.clone())),
        );
        rebuilt
    }

    /// Task 1.6 experiment: `broad_admit` lifts the per-object heuristic cap
    /// and refuses a module whole unless every validated table fits. Only the
    /// engine's broad pass sets this; every other caller keeps `false`.
    pub fn rebuild_from_sources_broad(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        pinned: &PinnedObjects,
        broad_admit: bool,
    ) -> AttachPlan {
        self.rebuild_from_sources_broad_with_prearm(
            scanned,
            manifests,
            &[],
            pinned,
            broad_admit,
            false,
        )
    }

    /// [`rebuild_from_sources_broad`] plus resolved `--prearm-module` pieces
    /// (packet 6.13), so live rebuilds keep pre-armed modules. An empty
    /// slice rebuilds exactly the old plan.
    pub fn rebuild_from_sources_broad_with_prearm(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        prearm: &[PrearmPlanPiece],
        pinned: &PinnedObjects,
        broad_admit: bool,
        counter_hint: bool,
    ) -> AttachPlan {
        let (pinned_id, compatible) = pinned_manifest_lookups(pinned);
        let mut rebuilt = self.rebuild_from_sources_with(
            scanned,
            manifests,
            prearm,
            pinned_id,
            compatible,
            Some(pinned),
            broad_admit,
            self.admission_policy,
            counter_hint,
        );
        rebuilt.note_object_identities(pinned);
        rebuilt
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn rebuild_from_sources_with(
        &self,
        scanned: &[ReconciledModule],
        manifests: &[Manifest],
        prearm: &[PrearmPlanPiece],
        pinned_id: impl FnMut(ObjectKey, &str) -> Option<PinnedObjectId>,
        compatible: impl FnMut(PinnedObjectId, PinnedObjectId) -> bool,
        pinned: Option<&PinnedObjects>,
        broad_admit: bool,
        admission_policy: AdmissionPolicy,
        counter_hint: bool,
    ) -> AttachPlan {
        let owned = self.active_keys_by_owner();
        let mut rebuilt = build_from_sources_with(
            scanned,
            manifests,
            prearm,
            pinned_id,
            compatible,
            pinned,
            None,
            ExistingAllocation {
                slots: self.slots.len(),
                active: &self.slot_by_key,
                revivable: &self.revivable,
                retired_keys: &self.retired_keys,
                retired_slots: &self.retired_slots,
                prior_slots: &self.slots,
                prior_identities: &self.object_identities,
                owned: &owned,
                first_plan: Some(&self.first_plan_objects),
                first_plan_had_provider: self.first_plan_had_provider,
            },
            broad_admit,
            admission_policy,
            self.admission_scope,
            counter_hint,
        );
        // Record the returning objects' pinned identities before provisional
        // seeding, so cross-ID seed reclaim can require a positive match on
        // both sides exactly like table reclaim.
        if let Some(pinned) = pinned {
            rebuilt.note_object_identities(pinned);
        }
        for (key, object) in &self.provisional_get_function_list {
            if key.object != *object || rebuilt.slot_by_key.contains_key(key) {
                continue;
            }
            let Some(module_id) = rebuilt
                .modules
                .iter()
                .find(|module| module.object == *object)
                .map(|module| module.id)
            else {
                continue;
            };
            let Some(position) = self.slot_by_key.get(key).copied() else {
                continue;
            };
            let Some(slot) = self.slots.get(position) else {
                continue;
            };
            if rebuilt.slots.len() < admission_policy.endpoint_limit() {
                rebuilt
                    .add_provisional_get_function_list(ProvisionalGetFunctionList {
                        module: module_id,
                        object: *object,
                        object_path: slot.object_path.clone(),
                        file_offset: key.file_offset,
                    })
                    .expect("rebuilt provisional provider must remain valid");
            }
        }
        rebuilt
    }

    /// Provider objects attached only through a count-only
    /// `C_GetFunctionList` seed: their function table is not published yet.
    pub(crate) fn provisional_objects(&self) -> impl Iterator<Item = PinnedObjectId> + '_ {
        self.provisional_get_function_list.values().copied()
    }

    /// Whether `object` is attached to this plan only through count-only
    /// `C_GetFunctionList` seed slots: no published table slot names it.
    /// A seed that survives beside published table slots is the export's
    /// own count-only endpoint row (a factory export outside every table,
    /// such as NSS softokn's dispatch trampoline, never gains a table
    /// slot at its key), not pending publication. Retired table slots
    /// still prove publication: their coverage loss is the retirement
    /// gap's story, never an unpublished table.
    pub(crate) fn object_attached_only_through_seeds(&self, object: PinnedObjectId) -> bool {
        let mut saw_seed = false;
        for slot in &self.slots {
            if slot.object != object {
                continue;
            }
            if self
                .provisional_get_function_list
                .contains_key(&AttachKey::of(slot))
            {
                saw_seed = true;
            } else {
                return false;
            }
        }
        saw_seed
    }

    pub(crate) fn add_provisional_get_function_list(
        &mut self,
        provisional: ProvisionalGetFunctionList,
    ) -> Result<Option<Slot>, String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        let Some(module) = self
            .modules
            .iter()
            .find(|module| module.id == provisional.module)
        else {
            return Err(format!(
                "provisional C_GetFunctionList names missing module {}",
                provisional.module.0
            ));
        };
        if module.object != provisional.object {
            return Err(format!(
                "provisional C_GetFunctionList module {} names object {:?}, got {:?}",
                provisional.module.0, module.object, provisional.object
            ));
        }
        let key = AttachKey {
            object: provisional.object,
            file_offset: provisional.file_offset,
        };
        if let Some(position) = self.slot_by_key.get(&key).copied()
            && self.is_active(position as u32)
        {
            return Ok(None);
        }
        // View-collapse fix8 F1: a retired seed whose key cleared
        // revivable reoccupies its old cell instead of burning a fresh
        // one per retry — the provisional counterpart of merge revival.
        // Same clearance, same predicate as table reclaim: Detailed
        // policy, still retired at the remembered position, count-only
        // seed shape, and — for a new pin of the same file — the same
        // path, offset and a positive identity match on both sides.
        // Every inconsistency fails closed to a fresh slot below.
        let names = ["C_GetFunctionList".to_string()];
        let reuse = if matches!(self.admission_policy, AdmissionPolicy::Detailed(_))
            && !self.slot_by_key.contains_key(&key)
        {
            let memory = self.retired_memory();
            let target = ReclaimTarget {
                key,
                path: &provisional.object_path,
                names: &names,
                descriptor_index: 0,
                semantic_authorized: false,
                identity: self.object_identities.get(&provisional.object),
            };
            // Seeds are count-only: their own count-only generation
            // first, then a forward flip onto their retired semantic
            // generation, then the same across same-file pins.
            let same = [false, true].into_iter().find_map(|semantic| {
                memory
                    .facts(&key, semantic)
                    .filter(|facts| reclaimable(facts, &target))
                    .map(|facts| (facts.position, key))
            });
            same.or_else(|| {
                [false, true].into_iter().find_map(|semantic| {
                    memory.revivable.keys().find_map(|old_key| {
                        let facts = memory.facts(old_key, semantic)?;
                        reclaimable(&facts, &target).then_some((facts.position, *old_key))
                    })
                })
            })
        } else {
            None
        };
        if let Some((position, old_key)) = reuse {
            // Same slot the fresh path below would build, on the old
            // index: like merge revival, the content is the fresh
            // evidence (seeds carry no learned names or descriptors),
            // only the index is reused.
            let updated = Slot {
                index: position as u32,
                descriptor_index: 0,
                object: provisional.object,
                object_path: provisional.object_path.clone(),
                file_offset: provisional.file_offset,
                names: vec!["C_GetFunctionList".into()],
                aliased: false,
                semantics: SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![provisional.module],
            };
            let previous_owner = self.aggregate_owners[position];
            self.aggregate_owners[position] =
                previous_owner.reclaim(AggregateOwner::from_module_ids(&updated.module_ids));
            self.slots[position] = updated.clone();
            self.slot_by_key.insert(key, position);
            self.retired_slots.remove(&position);
            // Cross-ID seed reclaim consumes the old retired key at this
            // position, not just the returning key.
            forget_memory_at(&mut self.retired_keys, &old_key, position);
            forget_memory_at(&mut self.revivable, &old_key, position);
            forget_memory_at(&mut self.retired_keys, &key, position);
            forget_memory_at(&mut self.revivable, &key, position);
            self.provisional_get_function_list
                .insert(key, provisional.object);
            self.module_ambiguous = self
                .aggregate_owners
                .iter()
                .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
                .count();
            return Ok(Some(updated));
        }
        self.admission_policy
            .checked_required(self.slots.len(), 1)
            .map_err(|error| format!("provisional C_GetFunctionList: {error}"))?;
        let slot = Slot {
            index: self.slots.len() as u32,
            descriptor_index: 0,
            object: provisional.object,
            object_path: provisional.object_path,
            file_offset: provisional.file_offset,
            names: vec!["C_GetFunctionList".into()],
            aliased: false,
            semantics: SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![provisional.module],
        };
        self.slot_by_key.insert(key, slot.index as usize);
        // An active key leaves the revival memory (view-collapse fix8
        // F1): a fresh cell over a retired key drops the stale retired
        // position, exactly like merge-fresh allocation — otherwise the
        // key would stay both retired and attach-indexed, which
        // validation refuses. The old position stays retired (an
        // anonymous hole); only the key memory moves.
        self.retired_keys.remove(&key);
        self.revivable.remove(&key);
        self.provisional_get_function_list
            .insert(key, provisional.object);
        self.slots.push(slot.clone());
        self.aggregate_owners
            .push(AggregateOwner::Sole(provisional.module));
        Ok(Some(slot))
    }

    /// Adds one complete selection-only table to a rebuilt candidate. Capacity
    /// is checked against capture-lifetime allocations before any candidate
    /// mutation, so a table either contributes every physical target or none.
    pub(crate) fn add_selection_table(
        &mut self,
        allocated: &Self,
        module: ModuleId,
        targets: impl IntoIterator<Item = SelectionTableTarget>,
    ) -> Result<(), String> {
        self.mutations.bump();
        self.validate_slot_index()?;
        allocated.validate_slot_index()?;
        if self.admission_policy != allocated.admission_policy {
            return Err("selection table admission policy does not match allocated plan".into());
        }
        let Some(provider) = self.modules.iter().find(|known| known.id == module) else {
            return Err(format!("selection table names missing module {}", module.0));
        };
        let mut grouped: BTreeMap<AttachKey, GroupedSelectionClaims> = BTreeMap::new();
        for target in targets {
            if target.provider != provider.object {
                return Err(format!(
                    "selection table module {} names object {:?}, got {:?}",
                    module.0, provider.object, target.object
                ));
            }
            let claims = grouped
                .entry(AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .or_insert_with(|| GroupedSelectionClaims {
                    path: target.object_path.clone(),
                    names: BTreeSet::new(),
                    ordinals: BTreeSet::new(),
                    unproven: BTreeSet::new(),
                });
            if target.object_path < claims.path {
                claims.path = target.object_path;
            }
            claims.names.insert(target.name);
            claims.ordinals.extend(target.ordinal);
            claims.unproven.extend(target.unproven);
        }

        // A key this table names loses the merge reclaim ticket it holds:
        // the selection name changes the slot's shape, so the shared
        // reclaim predicate no longer proves it. Project that loss before
        // charging additions, so the fresh slot the rename forces is
        // counted and the table is refused here as a counted gap instead of
        // leaving an uncharged addition for the extension to reject at
        // capacity. The ticket itself drops only with the applied table, so
        // a refused table leaves the candidate exactly as merge built it.
        let renamed: BTreeSet<AttachKey> = grouped
            .keys()
            .filter(|key| self.reclaimed.contains_key(*key))
            .copied()
            .collect();
        // Ticketed keys whose shape this table leaves alone ride free at
        // extend, so a pending reclaim must not be counted as an addition
        // here: near capacity that would refuse a selection table whose
        // reclaims already hold the needed room.
        let ticketed = |key: &AttachKey| self.reclaimed.contains_key(key) && !renamed.contains(key);
        let candidate_additions = self
            .slot_by_key
            .keys()
            .filter(|key| !allocated.slot_by_key.contains_key(key) && !ticketed(key))
            .count();
        let table_additions = grouped
            .keys()
            .filter(|key| {
                !self.slot_by_key.contains_key(key)
                    && !allocated.slot_by_key.contains_key(key)
                    && !ticketed(key)
            })
            .count();
        let pending = self
            .admission_policy
            .checked_required(allocated.slots.len(), candidate_additions)?;
        if self
            .admission_policy
            .checked_required(pending, table_additions)
            .is_err()
        {
            let capacity = self.admission_policy.endpoint_limit();
            let resource = self.admission_policy.capacity_subject();
            return Err(format!(
                "selection table needs {table_additions} more of the {capacity} {resource}; \
                 {pending} are allocated or pending - refusing to attach a prefix"
            ));
        }

        for key in &renamed {
            self.reclaimed.remove(key);
        }
        for (key, claims) in grouped {
            // Selection tables carry no table location, only positions.
            self.slot_ordinals
                .entry(key)
                .or_default()
                .extend(claims.ordinals.into_iter().map(|ordinal| SlotOrdinal {
                    table_file_offset: None,
                    ordinal,
                }));
            if let Some(position) = self.slot_by_key.get(&key).copied() {
                // This table changes the slot's shape, so the reclaim
                // ticket the key held (if any) was dropped and charged
                // above: extend can no longer prove the shared predicate
                // for it.
                // A retired unknown sibling keeps rendering under this
                // key, so the entry stays for it when one exists; named
                // slots read nothing regardless (see
                // `unnamed_reasons_of`).
                let keep_for_sibling = self.slots.iter().enumerate().any(|(index, slot)| {
                    index != position
                        && AttachKey::of(slot) == key
                        && slot.names.as_slice() == [UNKNOWN_FUNCTION_NAME]
                });
                let slot = &mut self.slots[position];
                slot.names
                    .extend(claims.names.into_iter().map(str::to_string));
                slot.names.sort();
                slot.names.dedup();
                // An available naming witness displaces a prior `unknown`.
                drop_transparent_unknown(&mut slot.names);
                // Reasons follow the same rule: an authorized name
                // displaces them, otherwise the selection reason joins.
                if slot.names.as_slice() == [UNKNOWN_FUNCTION_NAME] {
                    self.slot_unnamed_reasons
                        .entry(key)
                        .or_default()
                        .extend(claims.unproven);
                } else if !keep_for_sibling {
                    self.slot_unnamed_reasons.remove(&key);
                }
                slot.aliased |= slot.names.len() >= 2;
                if !slot.module_ids.contains(&module) {
                    slot.module_ids.push(module);
                    slot.module_ids.sort();
                    let previous = self.aggregate_owners[position];
                    let merged = previous.merge(AggregateOwner::Sole(module));
                    self.aggregate_owners[position] = merged;
                    self.module_ambiguous += usize::from(
                        previous != AggregateOwner::Ambiguous
                            && merged == AggregateOwner::Ambiguous,
                    );
                    slot.descriptor_index = 0;
                    slot.semantics = SlotSemantics::COUNT_ONLY;
                    slot.semantic_authorized = false;
                    slot.semantic_ambiguous = true;
                }
                continue;
            }
            let mut names: Vec<_> = claims.names.into_iter().map(str::to_string).collect();
            drop_transparent_unknown(&mut names);
            if names.as_slice() == [UNKNOWN_FUNCTION_NAME] && !claims.unproven.is_empty() {
                // A retired same-key row keeps rendering, so its
                // reasons union with the fresh claim (like extend
                // surgery) instead of being replaced by it.
                self.slot_unnamed_reasons
                    .entry(key)
                    .or_default()
                    .extend(claims.unproven);
            }
            let slot = Slot {
                index: self.slots.len() as u32,
                descriptor_index: 0,
                object: key.object,
                object_path: claims.path,
                file_offset: key.file_offset,
                aliased: names.len() >= 2,
                names,
                semantics: SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![module],
            };
            self.slot_by_key.insert(key, slot.index as usize);
            self.slots.push(slot);
            self.aggregate_owners.push(AggregateOwner::Sole(module));
        }
        Ok(())
    }
}
