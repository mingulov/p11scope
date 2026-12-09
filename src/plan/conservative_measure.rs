//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

#[allow(dead_code)]
impl ConservativePlanCursor {
    /// One bounded derivation step. Returns `true` exactly when the step
    /// reached `Ready`.
    pub(super) fn advance(
        &mut self,
        old: &AttachPlan,
        source: &ConservativePlanSources<'_>,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
        reserve: &SemanticResourceReserver,
    ) -> Result<bool, GraphRefusal> {
        match self.step(old, source, stable_id, reserve) {
            Ok(ready) => Ok(ready),
            Err(refusal) => {
                // A short pool is retryable: the measured derivation stays in
                // place and the next credit re-attempts the reservation.
                // Every other refusal is terminal for this derivation.
                if !matches!(refusal, GraphRefusal::Storage(_)) {
                    self.phase = ConservativePlanPhase::Refused;
                    self.refusal = Some(refusal);
                }
                Err(refusal)
            }
        }
    }

    pub(super) fn step(
        &mut self,
        old: &AttachPlan,
        source: &ConservativePlanSources<'_>,
        stable_id: &mut dyn FnMut(PinnedObjectId) -> Option<ModuleId>,
        reserve: &SemanticResourceReserver,
    ) -> Result<bool, GraphRefusal> {
        match self.phase {
            ConservativePlanPhase::New => {
                self.broad_admit = source.broad_admit;
                self.measured_slots = old.slots.len();
                self.phase = ConservativePlanPhase::Measure;
                self.measure_one(old, source)
            }
            ConservativePlanPhase::Measure => self.measure_one(old, source),
            ConservativePlanPhase::Measured => self.reserve_one(reserve),
            ConservativePlanPhase::Lower => self.lower_one(source),
            ConservativePlanPhase::DrainKeys => self.drain_one_key(),
            ConservativePlanPhase::RecordModules => self.record_one_module(old),
            ConservativePlanPhase::Replicate => self.replicate_one(stable_id),
            ConservativePlanPhase::Derive => self.derive_one_slot(old),
            ConservativePlanPhase::CopyMaps => self.copy_one_map_entry(old),
            ConservativePlanPhase::Retire => self.retire_one(old),
            ConservativePlanPhase::Ready
            | ConservativePlanPhase::Installed
            | ConservativePlanPhase::Reclaim
            | ConservativePlanPhase::Reclaimed
            | ConservativePlanPhase::Cancelled
            | ConservativePlanPhase::Refused => Err(GraphRefusal::Cancelled),
        }
    }

    /// One measure unit: O(1) lens only, no allocation, no queries. Stage
    /// order is old slots, old modules, source modules (header plus one table
    /// each), manifests (header plus one surface each), the carried maps, then
    /// the fixed tail that publishes the requirement.
    pub(super) fn measure_one(
        &mut self,
        old: &AttachPlan,
        source: &ConservativePlanSources<'_>,
    ) -> Result<bool, GraphRefusal> {
        use std::ops::Bound::{Excluded, Unbounded};
        match self.measure_stage {
            0 => {
                let Some(slot) = old.slots.get(self.measure_slot) else {
                    self.measure_stage = 1;
                    return Ok(false);
                };
                // The output slot clone plus every per-slot structure it may
                // fill: key index, retirement set, aggregate owner, and the
                // removal-only delta rows.
                plan_add(&mut self.measured, plan_bytes_for::<Slot>(1)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&slot.object_path)?)?;
                for name in &slot.names {
                    plan_add(&mut self.measured, plan_text_bytes(name)?)?;
                }
                plan_add(
                    &mut self.measured,
                    plan_bytes_for::<ModuleId>(slot.module_ids.len())?,
                )?;
                plan_add(&mut self.measured, plan_bytes_for::<AggregateOwner>(1)?)?;
                plan_add(&mut self.measured, plan_tree_bytes::<AttachKey, usize>(1)?)?;
                plan_add(&mut self.measured, plan_tree_bytes::<usize, ()>(1)?)?;
                plan_add(&mut self.measured, plan_bytes_for::<u32>(1)?)?;
                self.measure_slot += 1;
                Ok(false)
            }
            1 => {
                let Some(module) = old.modules.get(self.measure_module) else {
                    self.measure_stage = 2;
                    return Ok(false);
                };
                // The remap cache entry plus its index and attribution sets.
                plan_add(&mut self.measured, plan_bytes_for::<OldModuleInfo>(1)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&module.path)?)?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<ModuleId, PinnedObjectId>(1)?,
                )?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<PinnedObjectId, ()>(1)?,
                )?;
                plan_add(&mut self.measured, plan_text_bytes(&module.path)?)?;
                self.measure_module += 1;
                Ok(false)
            }
            2 => {
                let Some(module) = source.modules.get(self.measure_source) else {
                    self.measure_stage = 3;
                    return Ok(false);
                };
                if self.measure_table == 0 {
                    // The owned-piece shell plus one upper-bound entry per
                    // group-level structure this piece may open.
                    plan_add(&mut self.measured, plan_bytes_for::<OwnedPiece>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&module.scanned.path)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<TableSummary>(module.scanned.tables.len())?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<PinnedObjectId, Vec<usize>>(1)?,
                    )?;
                    plan_add(&mut self.measured, plan_bytes_for::<PinnedObjectId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleSummary>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&module.scanned.path)?)?;
                }
                let Some(table) = module.scanned.tables.get(self.measure_table) else {
                    self.measure_source += 1;
                    self.measure_table = 0;
                    return Ok(false);
                };
                // Owned count triples plus the two occurrence structures that
                // clone each name again, the transient lowered targets, and
                // the live-set entry.
                for entry in &table.entries {
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<(String, PinnedObjectId, u64)>(1)?,
                    )?;
                    for _ in 0..3 {
                        plan_add(&mut self.measured, plan_text_bytes(entry.name)?)?;
                    }
                    plan_add(&mut self.measured, plan_bytes_for::<Target<'_>>(1)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<&str>(module.exports.len())?,
                    )?;
                    plan_add(&mut self.measured, plan_tree_bytes::<AttachKey, ()>(1)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<(String, PinnedObjectId, u64, usize), ()>(1)?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<(String, PinnedObjectId, u64), usize>(1)?,
                    )?;
                }
                for skip in &table.unpinned {
                    self.measure_skip_texts(&skip.subject, &skip.reason)?;
                }
                for null in &table.null_entries {
                    self.measure_skip_texts(null, "null pointer")?;
                    // The subject may instead present as `unknown`.
                    for _ in 0..5 {
                        plan_add(&mut self.measured, plan_text_bytes("unknown")?)?;
                    }
                }
                // One table summary plus its surfaces (the table surface and,
                // upper bound, one per interface), each held three times
                // (piece, dedup seen-set, output clone).
                for _ in 0..3 {
                    plan_add(&mut self.measured, plan_bytes_for::<TableSummary>(1)?)?;
                }
                let surfaces = module
                    .scanned
                    .interfaces
                    .len()
                    .checked_add(1)
                    .ok_or(GraphRefusal::Overflow)?;
                for _ in 0..surfaces {
                    for _ in 0..3 {
                        plan_add(&mut self.measured, plan_bytes_for::<SurfaceSummary>(1)?)?;
                        plan_add(&mut self.measured, plan_text_bytes(&module.scanned.path)?)?;
                        plan_add(&mut self.measured, plan_byte_len(32)?)?;
                        plan_add(&mut self.measured, plan_text_bytes(table.walk)?)?;
                        plan_add(&mut self.measured, plan_text_bytes("ok")?)?;
                    }
                }
                self.measure_table += 1;
                Ok(false)
            }
            3 => {
                let Some(manifest) = source.manifests.get(self.measure_manifest) else {
                    self.measure_stage = 4;
                    return Ok(false);
                };
                if self.measure_surface == 0 {
                    plan_add(&mut self.measured, plan_bytes_for::<OwnedPiece>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&manifest.module_path)?)?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<TableSummary>(manifest.surfaces.len())?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_bytes_for::<SurfaceSummary>(manifest.surfaces.len())?,
                    )?;
                    plan_add(
                        &mut self.measured,
                        plan_tree_bytes::<PinnedObjectId, Vec<usize>>(1)?,
                    )?;
                    plan_add(&mut self.measured, plan_bytes_for::<PinnedObjectId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleId>(1)?)?;
                    plan_add(&mut self.measured, plan_bytes_for::<ModuleSummary>(1)?)?;
                    plan_add(&mut self.measured, plan_text_bytes(&manifest.module_path)?)?;
                }
                let Some(surface) = manifest.surfaces.get(self.measure_surface) else {
                    // Located getters lower like function records.
                    for getter in &manifest.getters {
                        measure_manifest_function(
                            &mut self.measured,
                            &getter.name,
                            &getter.resolution,
                            &manifest.module_path,
                        )?;
                    }
                    self.measure_manifest += 1;
                    self.measure_surface = 0;
                    return Ok(false);
                };
                for function in &surface.functions {
                    measure_manifest_function(
                        &mut self.measured,
                        &function.name,
                        &function.resolution,
                        &manifest.module_path,
                    )?;
                }
                // The surface summary, three lives; label bytes from the
                // source records (walk/acquisition details are read, never
                // copied here).
                let (source_len, walk_len, acquisition_len) = manifest_surface_label_bytes(surface);
                for _ in 0..3 {
                    plan_add(&mut self.measured, plan_bytes_for::<SurfaceSummary>(1)?)?;
                    plan_add(&mut self.measured, plan_byte_len(source_len)?)?;
                    plan_add(&mut self.measured, plan_byte_len(walk_len)?)?;
                    plan_add(&mut self.measured, plan_byte_len(acquisition_len)?)?;
                }
                self.measure_surface += 1;
                Ok(false)
            }
            4 => {
                let next = match &self.measure_ordinals_after {
                    Some(after) => old.slot_ordinals.range((Excluded(after), Unbounded)).next(),
                    None => old.slot_ordinals.first_key_value(),
                };
                let Some((key, ordinals)) = next else {
                    self.measure_stage = 5;
                    self.measure_ordinals_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<AttachKey, BTreeSet<SlotOrdinal>>(1)?,
                )?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<SlotOrdinal, ()>(ordinals.len())?,
                )?;
                self.measure_ordinals_after = Some(*key);
                Ok(false)
            }
            5 => {
                let next = match &self.measure_identities_after {
                    Some(after) => old
                        .object_identities
                        .range((Excluded(after), Unbounded))
                        .next(),
                    None => old.object_identities.first_key_value(),
                };
                let Some((object, identity)) = next else {
                    self.measure_stage = 6;
                    self.measure_identities_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<PinnedObjectId, TargetObject>(1)?,
                )?;
                if let Some(sha) = &identity.sha256 {
                    plan_add(&mut self.measured, plan_text_bytes(sha)?)?;
                }
                self.measure_identities_after = Some(*object);
                Ok(false)
            }
            6 => {
                let next = match &self.measure_provisional_after {
                    Some(after) => old
                        .provisional_get_function_list
                        .range((Excluded(after), Unbounded))
                        .next(),
                    None => old.provisional_get_function_list.first_key_value(),
                };
                let Some((key, _)) = next else {
                    self.measure_stage = 7;
                    self.measure_provisional_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<AttachKey, PinnedObjectId>(1)?,
                )?;
                self.measure_provisional_after = Some(*key);
                Ok(false)
            }
            7 => {
                let Some((_, skip, _)) = old.refused_module_objects.get(self.measure_refused)
                else {
                    self.measure_stage = 8;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_bytes_for::<(PinnedObjectId, Skipped, RefusalKind)>(1)?,
                )?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.subject)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.reason)?)?;
                self.measure_refused += 1;
                Ok(false)
            }
            8 => {
                let Some(skip) = old.modules_skipped.get(self.measure_skipped) else {
                    self.measure_stage = 9;
                    return Ok(false);
                };
                plan_add(&mut self.measured, plan_bytes_for::<Skipped>(1)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.subject)?)?;
                plan_add(&mut self.measured, plan_text_bytes(&skip.reason)?)?;
                self.measure_skipped += 1;
                Ok(false)
            }
            9 => {
                let next = match &self.measure_reasons_after {
                    Some(after) => old
                        .slot_unnamed_reasons
                        .range((Excluded(after), Unbounded))
                        .next(),
                    None => old.slot_unnamed_reasons.first_key_value(),
                };
                let Some((key, reasons)) = next else {
                    self.measure_stage = 10;
                    self.measure_reasons_after = None;
                    return Ok(false);
                };
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<AttachKey, BTreeSet<UnprovenNames>>(1)?,
                )?;
                plan_add(
                    &mut self.measured,
                    plan_tree_bytes::<UnprovenNames, ()>(reasons.len())?,
                )?;
                self.measure_reasons_after = Some(*key);
                Ok(false)
            }
            _ => {
                // Fixed tail: stack-resident shells need no charge; every heap
                // byte is covered per element above.
                self.required = Some(self.measured);
                self.phase = ConservativePlanPhase::Measured;
                Ok(false)
            }
        }
    }

    /// One skip's five lives: owned piece, dedup seen-set, occurrence
    /// within-map, module summary, and plan-level output.
    pub(super) fn measure_skip_texts(
        &mut self,
        subject: &str,
        reason: &str,
    ) -> Result<(), GraphRefusal> {
        plan_add(&mut self.measured, plan_bytes_for::<Skipped>(5)?)?;
        for _ in 0..5 {
            plan_add(&mut self.measured, plan_text_bytes(subject)?)?;
            plan_add(&mut self.measured, plan_text_bytes(reason)?)?;
        }
        plan_add(
            &mut self.measured,
            plan_tree_bytes::<(String, String), usize>(1)?,
        )?;
        plan_add(
            &mut self.measured,
            plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
        )?;
        plan_add(
            &mut self.measured,
            plan_tree_bytes::<(&'static str, String, String, usize), ()>(1)?,
        )?;
        Ok(())
    }

    pub(super) fn reserve_one(
        &mut self,
        reserve: &SemanticResourceReserver,
    ) -> Result<bool, GraphRefusal> {
        let required = self.required.expect("measured before reserve");
        match reserve.reserve(required) {
            Ok(lease) => {
                self.storage = Some(lease);
                // The removal index, preallocated from the measure (upper
                // bound: every old slot).
                self.output_removed = Vec::with_capacity(self.measured_slots);
                self.phase = ConservativePlanPhase::Lower;
                Ok(false)
            }
            Err(refusal) => Err(GraphRefusal::Storage(refusal)),
        }
    }
}
