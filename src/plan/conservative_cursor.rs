//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

#[allow(dead_code)]
impl ConservativePlanCursor {
    pub(crate) fn new() -> Self {
        Self {
            phase: ConservativePlanPhase::New,
            fence: None,
            refusal: None,
            broad_admit: false,
            measured: 0,
            measured_slots: 0,
            required: None,
            measure_stage: 0,
            measure_slot: 0,
            measure_module: 0,
            measure_source: 0,
            measure_table: 0,
            measure_manifest: 0,
            measure_surface: 0,
            measure_ordinals_after: None,
            measure_identities_after: None,
            measure_provisional_after: None,
            measure_reasons_after: None,
            measure_refused: 0,
            measure_skipped: 0,
            storage: None,
            live: BTreeSet::new(),
            pieces: Vec::new(),
            groups: BTreeMap::new(),
            group_order: Vec::new(),
            manifest_orphaned: Vec::new(),
            orphan_idx: 0,
            old_modules: Vec::new(),
            old_id_objects: BTreeMap::new(),
            old_objects: BTreeSet::new(),
            old_paths: BTreeSet::new(),
            surviving_paths: BTreeSet::new(),
            stable_ids: BTreeMap::new(),
            lower_source: 0,
            lower_manifest: 0,
            drain_piece: 0,
            drain_target: 0,
            record_module: 0,
            replicate_group: 0,
            replicate_step: 0,
            replicate_piece: 0,
            replicate_item: 0,
            replicate_count_only: false,
            in_summary: None,
            piece_tables: Vec::new(),
            piece_surfaces: Vec::new(),
            piece_skip_occurrences: BTreeMap::new(),
            seen_tables: Vec::new(),
            seen_surfaces: Vec::new(),
            seen_skips: BTreeSet::new(),
            counter: OccurrenceCounter::default(),
            within_targets: BTreeMap::new(),
            within_skips: BTreeMap::new(),
            entries_seen: 0,
            derive_slot: 0,
            output_slots: Vec::new(),
            output_slot_by_key: BTreeMap::new(),
            output_retired: BTreeSet::new(),
            output_owners: Vec::new(),
            retired_by_cursor: BTreeSet::new(),
            ambiguous_count: 0,
            output_modules: Vec::new(),
            output_skipped: Vec::new(),
            output_surfaces: Vec::new(),
            copy_stage: 0,
            copy_key: None,
            copy_object: None,
            copy_provisional: None,
            copy_reasons: None,
            copy_index: 0,
            output_ordinals: BTreeMap::new(),
            output_identities: BTreeMap::new(),
            output_provisional: BTreeMap::new(),
            output_reasons: BTreeMap::new(),
            output_refused: Vec::new(),
            output_modules_skipped: Vec::new(),
            retire_slot: 0,
            retire_key: None,
            output_removed: Vec::new(),
            output_retire: Vec::new(),
            output: None,
            delta: None,
            old: None,
            reclaim_step: 0,
        }
    }

    pub(crate) fn required_bytes(&self) -> Option<usize> {
        self.required
    }

    pub(crate) fn plan(&self) -> Option<&AttachPlan> {
        self.output.as_ref()
    }

    pub(crate) fn delta(&self) -> Option<&AttachDelta> {
        self.delta.as_ref()
    }

    pub(crate) fn removed(&self) -> Option<&[u32]> {
        if self.phase == ConservativePlanPhase::Ready
            || self.phase == ConservativePlanPhase::Installed
        {
            Some(&self.output_removed)
        } else {
            None
        }
    }
}
