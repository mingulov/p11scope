//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

#[allow(dead_code)]
impl ConservativePlanCursor {
    /// One lowering unit: one source piece through the shared lowering,
    /// converted to owned form. Piece lowering is O(piece) per unit (one
    /// view's single-object decode); every per-row step downstream is
    /// strided.
    pub(super) fn lower_one(
        &mut self,
        source: &ConservativePlanSources<'_>,
    ) -> Result<bool, GraphRefusal> {
        if let Some(module) = source.modules.get(self.lower_source) {
            self.push_piece(own_piece(lower_scanned(module)));
            self.lower_source += 1;
            return Ok(false);
        }
        if let Some(manifest) = source.manifests.get(self.lower_manifest) {
            let (pinned_id, compatible) = pinned_manifest_lookups(source.pins);
            let (piece, orphaned) = lower_manifest(manifest, pinned_id, compatible);
            if let Some(piece) = piece {
                self.push_piece(own_piece(piece));
            }
            // Orphaned manifest skips are rare resolution failures; they move
            // to the plan tail after the group skips, in manifest order.
            self.manifest_orphaned.extend(orphaned);
            self.lower_manifest += 1;
            return Ok(false);
        }
        self.phase = ConservativePlanPhase::DrainKeys;
        Ok(false)
    }

    pub(super) fn push_piece(&mut self, piece: OwnedPiece) {
        let index = self.pieces.len();
        let object = piece.object;
        self.groups
            .entry(object)
            .or_insert_with(|| {
                self.group_order.push(object);
                Vec::new()
            })
            .push(index);
        self.pieces.push(piece);
    }

    /// One live-key unit: one lowered row into the live set.
    pub(super) fn drain_one_key(&mut self) -> Result<bool, GraphRefusal> {
        while let Some(piece) = self.pieces.get(self.drain_piece) {
            let next =
                piece
                    .count_targets
                    .get(self.drain_target)
                    .map(|(_, object, file_offset)| AttachKey {
                        object: *object,
                        file_offset: *file_offset,
                    });
            match next {
                Some(key) => {
                    self.live.insert(key);
                    self.drain_target += 1;
                    return Ok(false);
                }
                None => {
                    self.drain_piece += 1;
                    self.drain_target = 0;
                }
            }
        }
        self.phase = ConservativePlanPhase::RecordModules;
        Ok(false)
    }

    /// One remap-cache unit: one old module's identity triple plus its index
    /// and attribution entries.
    pub(super) fn record_one_module(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        let Some(module) = old.modules.get(self.record_module) else {
            self.phase = ConservativePlanPhase::Replicate;
            return Ok(false);
        };
        self.old_modules.push(OldModuleInfo {
            id: module.id,
            object: module.object,
            path: module.path.clone(),
            admission_class: module.admission_class,
        });
        self.old_id_objects.insert(module.id, module.object);
        self.old_objects.insert(module.object);
        self.old_paths.insert(module.path.clone());
        self.record_module += 1;
        Ok(false)
    }

    /// One replication unit within the current group. Groups replicate in
    /// first-seen order; only already-admitted groups produce summaries (no
    /// growth at Q), while every group feeds the occurrence recount.
    pub(super) fn replicate_one(
        &mut self,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
    ) -> Result<bool, GraphRefusal> {
        let Some(object) = self.group_order.get(self.replicate_group).copied() else {
            // All groups done: orphaned manifest skips tail the plan skips.
            if self.orphan_idx < self.manifest_orphaned.len() {
                let skip = self.manifest_orphaned[self.orphan_idx].clone();
                self.output_skipped.push(skip);
                self.orphan_idx += 1;
                return Ok(false);
            }
            self.phase = ConservativePlanPhase::Derive;
            return Ok(false);
        };
        match self.replicate_step {
            0 => {
                self.counter.clear();
                self.piece_tables.clear();
                self.piece_surfaces.clear();
                self.piece_skip_occurrences.clear();
                if !self.old_objects.contains(&object) {
                    // Growth refused: the group feeds only the recount.
                    self.replicate_count_only = true;
                    self.replicate_step = 5;
                    self.replicate_piece = 0;
                    self.replicate_item = 0;
                    return Ok(false);
                }
                let Some(stable) = stable_id(object) else {
                    return Err(GraphRefusal::Identity);
                };
                self.stable_ids.insert(object, stable);
                let first = self
                    .groups
                    .get(&object)
                    .and_then(|pieces| pieces.first().copied())
                    .ok_or(GraphRefusal::Identity)?;
                let piece = self.pieces.get(first).ok_or(GraphRefusal::Identity)?;
                // The admission class survives with the module: the old plan
                // already classified it, and replication must not drop it.
                let admission_class = self
                    .old_modules
                    .iter()
                    .find(|info| info.object == object)
                    .and_then(|info| info.admission_class);
                self.in_summary = Some(ModuleSummary {
                    id: stable,
                    object,
                    key: piece.key,
                    path: piece.path.clone(),
                    tables: Vec::new(),
                    interfaces: 0,
                    source: piece.source,
                    corroborated: false,
                    skipped: Vec::new(),
                    admission_class,
                });
                self.surviving_paths.insert(piece.path.clone());
                self.replicate_count_only = false;
                self.replicate_step = 1;
                self.replicate_piece = 0;
                self.replicate_item = 0;
                Ok(false)
            }
            1 => self.replicate_tables(object),
            2 => self.replicate_surfaces(object),
            3 => self.replicate_skips(object),
            4 => self.replicate_interfaces(object),
            5 => self.replicate_counts(object),
            _ => {
                self.entries_seen = self
                    .entries_seen
                    .checked_add(self.counter.count())
                    .ok_or(GraphRefusal::Overflow)?;
                if !self.replicate_count_only {
                    let summary = self.in_summary.take().ok_or(GraphRefusal::Identity)?;
                    self.output_modules.push(summary);
                }
                self.in_summary = None;
                self.seen_tables.clear();
                self.seen_surfaces.clear();
                self.seen_skips.clear();
                self.replicate_count_only = false;
                self.replicate_group += 1;
                self.replicate_step = 0;
                self.replicate_piece = 0;
                self.replicate_item = 0;
                Ok(false)
            }
        }
    }

    /// The current group's piece at position, or `None` once exhausted.
    pub(super) fn group_piece(
        &self,
        object: PinnedObjectId,
        position: usize,
    ) -> Result<Option<usize>, GraphRefusal> {
        self.groups
            .get(&object)
            .ok_or(GraphRefusal::Identity)
            .map(|pieces| pieces.get(position).copied())
    }

    /// One table unit: merge's per-piece table dedup, verbatim.
    pub(super) fn replicate_tables(
        &mut self,
        object: PinnedObjectId,
    ) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 2;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        let Some(table) = piece.tables.get(self.replicate_item) else {
            self.piece_tables.clear();
            self.replicate_piece += 1;
            self.replicate_item = 0;
            return Ok(false);
        };
        let (source, table) = (seen_as(piece.source), table.clone());
        let occurrence = self
            .piece_tables
            .iter()
            .filter(|known| *known == &table)
            .count();
        self.piece_tables.push(table.clone());
        if !self
            .seen_tables
            .iter()
            .any(|(known_source, known, known_occurrence)| {
                *known_source == source && known == &table && *known_occurrence == occurrence
            })
        {
            self.seen_tables.push((source, table.clone(), occurrence));
            self.in_summary
                .as_mut()
                .ok_or(GraphRefusal::Identity)?
                .tables
                .push(table);
        }
        self.replicate_item += 1;
        Ok(false)
    }

    /// One surface unit: merge's per-piece surface dedup, verbatim; accepted
    /// surfaces also tail the plan surfaces.
    pub(super) fn replicate_surfaces(
        &mut self,
        object: PinnedObjectId,
    ) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 3;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        let Some(surface) = piece.surfaces.get(self.replicate_item) else {
            self.piece_surfaces.clear();
            self.replicate_piece += 1;
            self.replicate_item = 0;
            return Ok(false);
        };
        let (source, surface) = (seen_as(piece.source), surface.clone());
        let occurrence = self
            .piece_surfaces
            .iter()
            .filter(|known| *known == &surface)
            .count();
        self.piece_surfaces.push(surface.clone());
        if !self
            .seen_surfaces
            .iter()
            .any(|(known_source, known, known_occurrence)| {
                *known_source == source && known == &surface && *known_occurrence == occurrence
            })
        {
            self.seen_surfaces
                .push((source, surface.clone(), occurrence));
            self.output_surfaces.push(surface);
        }
        self.replicate_item += 1;
        Ok(false)
    }

    /// One skip unit: merge's per-piece skip dedup, verbatim; accepted skips
    /// land both in the module summary and at the plan tail.
    pub(super) fn replicate_skips(&mut self, object: PinnedObjectId) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 4;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        let Some(skip) = piece.skipped.get(self.replicate_item) else {
            self.piece_skip_occurrences.clear();
            self.replicate_piece += 1;
            self.replicate_item = 0;
            return Ok(false);
        };
        let (source, skip) = (seen_as(piece.source), skip.clone());
        let record = (skip.subject.clone(), skip.reason.clone());
        let occurrence = *self
            .piece_skip_occurrences
            .entry(record.clone())
            .or_insert(0usize);
        if self
            .seen_skips
            .insert((source, record.0.clone(), record.1.clone(), occurrence))
        {
            self.in_summary
                .as_mut()
                .ok_or(GraphRefusal::Identity)?
                .skipped
                .push(skip.clone());
            self.output_skipped.push(skip);
        }
        *self.piece_skip_occurrences.entry(record).or_insert(0usize) += 1;
        self.replicate_item += 1;
        Ok(false)
    }

    /// One interface unit: the summary keeps the most any one source saw,
    /// never the sum across sources.
    pub(super) fn replicate_interfaces(
        &mut self,
        object: PinnedObjectId,
    ) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 5;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let interfaces = self
            .pieces
            .get(piece_idx)
            .ok_or(GraphRefusal::Identity)?
            .interfaces;
        let summary = self.in_summary.as_mut().ok_or(GraphRefusal::Identity)?;
        summary.interfaces = summary.interfaces.max(interfaces);
        self.replicate_piece += 1;
        Ok(false)
    }

    /// One recount unit: occurrence-deduped decoded counts for the group,
    /// fed through the shared counter.
    pub(super) fn replicate_counts(
        &mut self,
        object: PinnedObjectId,
    ) -> Result<bool, GraphRefusal> {
        let piece_idx = self.group_piece(object, self.replicate_piece)?;
        let Some(piece_idx) = piece_idx else {
            self.replicate_step = 6;
            self.replicate_piece = 0;
            self.replicate_item = 0;
            return Ok(false);
        };
        let piece = self.pieces.get(piece_idx).ok_or(GraphRefusal::Identity)?;
        if let Some((name, target_object, file_offset)) =
            piece.count_targets.get(self.replicate_item)
        {
            let (name, target_object, file_offset) = (name.clone(), *target_object, *file_offset);
            self.counter
                .feed_target(&mut self.within_targets, name, target_object, file_offset);
            self.replicate_item += 1;
            return Ok(false);
        }
        let skip_idx = self.replicate_item - piece.count_targets.len();
        if let Some(skip) = piece.skipped.get(skip_idx) {
            let (source, subject, reason) = (
                seen_as(piece.source),
                skip.subject.clone(),
                skip.reason.clone(),
            );
            self.counter
                .feed_skip(&mut self.within_skips, source, subject, reason);
            self.replicate_item += 1;
            return Ok(false);
        }
        self.within_targets.clear();
        self.within_skips.clear();
        self.replicate_piece += 1;
        self.replicate_item = 0;
        Ok(false)
    }

    /// One derive unit: one old slot. A slot survives exactly when its key
    /// is still yielded by the surviving sources and it was not already
    /// retired, or when it is a retained provisional seed. Surviving slots
    /// keep their content and index with retired claimers remapped away;
    /// retired slots stay in place with unchanged content, exactly like the
    /// reference extend.
    pub(super) fn derive_one_slot(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        let Some(old_slot) = old.slots.get(self.derive_slot) else {
            self.phase = ConservativePlanPhase::CopyMaps;
            return Ok(false);
        };
        let index = self.derive_slot;
        let key = AttachKey::of(old_slot);
        let was_retired = old.retired_slots.contains(&index);
        let retained_provisional = !was_retired
            && old
                .provisional_get_function_list
                .get(&key)
                .is_some_and(|object| self.stable_ids.contains_key(object));
        let live = self.live.contains(&key);
        let owner = old
            .aggregate_owners
            .get(index)
            .copied()
            .ok_or(GraphRefusal::Identity)?;
        if (live || retained_provisional) && !was_retired {
            let mut slot = old_slot.clone();
            let mut ids = Vec::with_capacity(old_slot.module_ids.len());
            for id in &old_slot.module_ids {
                match self
                    .old_id_objects
                    .get(id)
                    .and_then(|object| self.stable_ids.get(object))
                {
                    Some(stable) => ids.push(*stable),
                    None if self.old_id_objects.contains_key(id) => {
                        // Retired claimer: the rebuilt plan lacks it.
                    }
                    None => ids.push(*id),
                }
            }
            slot.module_ids = ids;
            // Extend's two owner merges, verbatim.
            let owner = owner
                .merge(AggregateOwner::from_module_ids(&old_slot.module_ids))
                .merge(AggregateOwner::from_module_ids(&slot.module_ids));
            self.ambiguous_count += usize::from(owner == AggregateOwner::Ambiguous);
            self.output_slot_by_key.insert(key, index);
            self.output_owners.push(owner);
            self.output_slots.push(slot);
        } else {
            let owner = owner.merge(AggregateOwner::from_module_ids(&old_slot.module_ids));
            self.ambiguous_count += usize::from(owner == AggregateOwner::Ambiguous);
            self.output_owners.push(owner);
            self.output_slots.push(old_slot.clone());
            self.output_retired.insert(index);
            if !was_retired {
                self.retired_by_cursor.insert(index);
            }
        }
        self.derive_slot += 1;
        Ok(false)
    }

    /// One carried-map unit. Ordinals and object identities only grow, so the
    /// old maps carry over whole; provisionals and refusals survive exactly
    /// when their object does; historical module skips drop only entries
    /// provably tied to retired modules.
    pub(super) fn copy_one_map_entry(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        match self.copy_stage {
            0 => {
                let next = next_after(&old.slot_ordinals, &self.copy_key);
                let Some((key, ordinals)) = next else {
                    self.copy_stage = 1;
                    self.copy_key = None;
                    return Ok(false);
                };
                self.copy_key = Some(key);
                self.output_ordinals.insert(key, ordinals);
                Ok(false)
            }
            1 => {
                let next = next_after(&old.object_identities, &self.copy_object);
                let Some((object, identity)) = next else {
                    self.copy_stage = 2;
                    self.copy_object = None;
                    return Ok(false);
                };
                self.copy_object = Some(object);
                self.output_identities.insert(object, identity);
                Ok(false)
            }
            2 => {
                let next = next_after(&old.provisional_get_function_list, &self.copy_provisional);
                let Some((key, object)) = next else {
                    self.copy_stage = 3;
                    self.copy_provisional = None;
                    return Ok(false);
                };
                self.copy_provisional = Some(key);
                if self.stable_ids.contains_key(&object) {
                    self.output_provisional.insert(key, object);
                }
                Ok(false)
            }
            3 => {
                let Some((object, skip, kind)) = old.refused_module_objects.get(self.copy_index)
                else {
                    self.copy_stage = 4;
                    self.copy_index = 0;
                    return Ok(false);
                };
                if self.stable_ids.contains_key(object) {
                    self.output_refused.push((*object, skip.clone(), *kind));
                }
                self.copy_index += 1;
                Ok(false)
            }
            4 => {
                let next = next_after(&old.slot_unnamed_reasons, &self.copy_reasons);
                let Some((key, reasons)) = next else {
                    self.copy_stage = 5;
                    self.copy_reasons = None;
                    return Ok(false);
                };
                self.copy_reasons = Some(key);
                self.output_reasons.insert(key, reasons);
                Ok(false)
            }
            _ => {
                let Some(skip) = old.modules_skipped.get(self.copy_index) else {
                    self.phase = ConservativePlanPhase::Retire;
                    self.copy_index = 0;
                    return Ok(false);
                };
                // Only refusals attributable to a retired module drop;
                // unattributed entries are evidence and stay.
                let retired_module = self.old_paths.contains(&skip.subject)
                    && !self.surviving_paths.contains(&skip.subject);
                if !retired_module {
                    self.output_modules_skipped.push(skip.clone());
                }
                self.copy_index += 1;
                Ok(false)
            }
        }
    }

    /// One retire unit: removed indices leave in ascending slot order, delta
    /// retire rows in rebuilt key order.
    pub(super) fn retire_one(&mut self, old: &AttachPlan) -> Result<bool, GraphRefusal> {
        if self.retire_slot < old.slots.len() {
            if self.retired_by_cursor.contains(&self.retire_slot) {
                self.output_removed.push(self.retire_slot as u32);
            }
            self.retire_slot += 1;
            return Ok(false);
        }
        let next = next_after(&old.slot_by_key, &self.retire_key);
        match next {
            Some((key, position)) => {
                self.retire_key = Some(key);
                if self.retired_by_cursor.contains(&position) {
                    let slot = old
                        .slots
                        .get(position)
                        .ok_or(GraphRefusal::Identity)?
                        .clone();
                    self.output_retire.push(slot);
                }
                Ok(false)
            }
            None => {
                self.assemble(old);
                self.phase = ConservativePlanPhase::Ready;
                Ok(true)
            }
        }
    }

    /// Moves the derived pieces into the output plan. All moves are O(1);
    /// scalars come from the old plan or the derivation. Uncorroborated
    /// spill is exact under broad admit (broad never spills, so the rebuilt
    /// count is zero) and carried otherwise; the capture-concurrency
    /// counters, policy and scope are the old plan's, exactly as the
    /// reference extend leaves them.
    pub(super) fn assemble(&mut self, old: &AttachPlan) {
        let mut out = AttachPlan::empty_like(old.admission_policy, old.admission_scope);
        out.slots = std::mem::take(&mut self.output_slots);
        out.modules = std::mem::take(&mut self.output_modules);
        out.skipped = std::mem::take(&mut self.output_skipped);
        out.modules_skipped = std::mem::take(&mut self.output_modules_skipped);
        out.refused_module_objects = std::mem::take(&mut self.output_refused);
        out.surfaces = std::mem::take(&mut self.output_surfaces);
        out.slot_by_key = std::mem::take(&mut self.output_slot_by_key);
        out.provisional_get_function_list = std::mem::take(&mut self.output_provisional);
        out.slot_ordinals = std::mem::take(&mut self.output_ordinals);
        out.slot_unnamed_reasons = std::mem::take(&mut self.output_reasons);
        out.object_identities = std::mem::take(&mut self.output_identities);
        out.retired_slots = std::mem::take(&mut self.output_retired);
        // Mirror extend's retire loop exactly: newly retired positions
        // are remembered, forgotten keys stay forgotten, and the
        // removal-only cursor consumes no clearance.
        out.retired_keys = old.retired_keys.clone();
        for position in out.retired_slots.iter() {
            if !old.retired_slots.contains(position)
                && let Some(slot) = out.slots.get(*position)
            {
                let retired_semantic = slot.descriptor_index != 0;
                remember_retired(
                    &mut out.retired_keys,
                    AttachKey::of(slot),
                    *position,
                    retired_semantic,
                );
            }
        }
        out.revivable = old.revivable.clone();
        // The derive stage copied old slots one-for-one by position,
        // so the position-keyed standard-layout basis carries over
        // unchanged; losing it would read every gated slot as
        // manifest-confirmed after the install.
        out.standard_layout_slots = old.standard_layout_slots.clone();
        out.standard_layout_evidence = old.standard_layout_evidence.clone();
        out.stopped_reading = old.stopped_reading.clone();
        out.aggregate_owners = std::mem::take(&mut self.output_owners);
        out.entries_seen = self.entries_seen;
        out.module_ambiguous = self.ambiguous_count;
        out.vendor_interfaces = old.vendor_interfaces;
        out.interface_list = old.interface_list.clone();
        out.counter_consumed_end = old.counter_consumed_end;
        out.counter_hint = old.counter_hint;
        out.first_plan_objects = old.first_plan_objects.clone();
        out.first_plan_had_provider = old.first_plan_had_provider;
        out.uncorroborated_candidates = if self.broad_admit {
            0
        } else {
            old.uncorroborated_candidates
        };
        self.output = Some(out);
        self.delta = Some(AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: std::mem::take(&mut self.output_retire),
        });
    }
}
