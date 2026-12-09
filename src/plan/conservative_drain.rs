//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

impl ConservativePlanCursor {
    pub(super) fn drain_vec<T>(vec: &mut Vec<T>) -> bool {
        vec.pop().is_none()
    }

    pub(super) fn drain_map<K: Ord, V>(map: &mut BTreeMap<K, V>) -> bool {
        map.pop_first().is_none()
    }

    pub(super) fn drain_set<T: Ord>(set: &mut BTreeSet<T>) -> bool {
        set.pop_first().is_none()
    }

    // consumed by T4: installs the Ready output into the canonical plan.
    #[allow(dead_code)]
    pub(crate) fn swap_ready(
        &mut self,
        canonical: &mut AttachPlan,
    ) -> Result<InstalledPlanBacking, GraphRefusal> {
        if self.phase == ConservativePlanPhase::Cancelled {
            return Err(GraphRefusal::Cancelled);
        }
        if self.phase != ConservativePlanPhase::Ready {
            return Err(GraphRefusal::Identity);
        }
        let mut output = self.output.take().ok_or(GraphRefusal::Identity)?;
        std::mem::swap(&mut output, canonical);
        self.old = Some(output);
        self.phase = ConservativePlanPhase::Installed;
        Ok(InstalledPlanBacking {
            output: self.storage.take(),
            header: None,
        })
    }

    // consumed by T4: drops derived leaves one per credit after install or refusal.
    #[allow(dead_code)]
    pub(crate) fn reclaim(&mut self, work: usize) -> Result<GraphStep, GraphRefusal> {
        if work == 0 {
            return Ok(GraphStep::Yielded);
        }
        if self.phase == ConservativePlanPhase::Reclaimed {
            return Ok(GraphStep::Ready);
        }
        self.phase = ConservativePlanPhase::Reclaim;
        for _ in 0..work {
            if self.reclaim_one() {
                self.phase = ConservativePlanPhase::Reclaimed;
                return Ok(GraphStep::Ready);
            }
        }
        Ok(GraphStep::Advanced)
    }

    // consumed by T4: abandons the derivation; drops nothing.
    #[allow(dead_code)]
    pub(crate) fn cancel(&mut self) {
        self.phase = ConservativePlanPhase::Cancelled;
    }

    /// One reclaim leaf. Returns `true` once nothing remains.
    pub(super) fn reclaim_one(&mut self) -> bool {
        match self.reclaim_step {
            0 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.slots),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            1 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.modules),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            2 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.skipped),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            3 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.modules_skipped),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            4 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.surfaces),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            5 => {
                if let Some(plan) = self.output.as_mut().or(self.old.as_mut()) {
                    plan.aggregate_owners = Vec::new();
                }
                self.reclaim_step += 1;
                false
            }
            6 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_map(&mut plan.slot_by_key),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            7 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_set(&mut plan.retired_slots),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            8 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => {
                        Self::drain_map(&mut plan.slot_ordinals)
                            & Self::drain_map(&mut plan.slot_unnamed_reasons)
                    }
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            9 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_map(&mut plan.object_identities),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            10 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_map(&mut plan.provisional_get_function_list),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            11 => {
                let done = match self.output.as_mut().or(self.old.as_mut()) {
                    Some(plan) => Self::drain_vec(&mut plan.refused_module_objects),
                    None => true,
                };
                if done {
                    self.reclaim_step += 1;
                }
                false
            }
            12 => {
                if let Some(plan) = self.output.as_mut().or(self.old.as_mut()) {
                    plan.interface_list = String::new();
                }
                self.output = None;
                self.old = None;
                self.reclaim_step += 1;
                false
            }
            13 => {
                if Self::drain_vec(&mut self.output_slots) {
                    self.reclaim_step += 1;
                }
                false
            }
            14 => {
                if Self::drain_vec(&mut self.output_modules) {
                    self.reclaim_step += 1;
                }
                false
            }
            15 => {
                if Self::drain_vec(&mut self.output_skipped) {
                    self.reclaim_step += 1;
                }
                false
            }
            16 => {
                if Self::drain_vec(&mut self.output_modules_skipped) {
                    self.reclaim_step += 1;
                }
                false
            }
            17 => {
                if Self::drain_vec(&mut self.output_surfaces) {
                    self.reclaim_step += 1;
                }
                false
            }
            18 => {
                self.output_owners = Vec::new();
                self.reclaim_step += 1;
                false
            }
            19 => {
                if Self::drain_map(&mut self.output_slot_by_key) {
                    self.reclaim_step += 1;
                }
                false
            }
            20 => {
                if Self::drain_set(&mut self.output_retired) {
                    self.reclaim_step += 1;
                }
                false
            }
            21 => {
                if Self::drain_map(&mut self.output_ordinals)
                    & Self::drain_map(&mut self.output_reasons)
                {
                    self.reclaim_step += 1;
                }
                false
            }
            22 => {
                if Self::drain_map(&mut self.output_identities) {
                    self.reclaim_step += 1;
                }
                false
            }
            23 => {
                if Self::drain_map(&mut self.output_provisional) {
                    self.reclaim_step += 1;
                }
                false
            }
            24 => {
                if Self::drain_vec(&mut self.output_refused) {
                    self.reclaim_step += 1;
                }
                false
            }
            25 => {
                match self.delta.as_mut() {
                    Some(delta) => {
                        if delta.retire.pop().is_none() {
                            delta.new = Vec::new();
                            delta.replace = Vec::new();
                            self.delta = None;
                            self.reclaim_step += 1;
                        }
                    }
                    None => self.reclaim_step += 1,
                }
                false
            }
            26 => {
                self.output_removed = Vec::new();
                self.reclaim_step += 1;
                false
            }
            27 => {
                if Self::drain_vec(&mut self.output_retire) {
                    self.reclaim_step += 1;
                }
                false
            }
            28 => {
                if Self::drain_set(&mut self.live) {
                    self.reclaim_step += 1;
                }
                false
            }
            29 => {
                if Self::drain_vec(&mut self.pieces) {
                    self.reclaim_step += 1;
                }
                false
            }
            30 => {
                if Self::drain_map(&mut self.groups) {
                    self.reclaim_step += 1;
                }
                false
            }
            31 => {
                self.group_order = Vec::new();
                self.reclaim_step += 1;
                false
            }
            32 => {
                if Self::drain_vec(&mut self.manifest_orphaned) {
                    self.reclaim_step += 1;
                }
                false
            }
            33 => {
                if Self::drain_vec(&mut self.old_modules) {
                    self.reclaim_step += 1;
                }
                false
            }
            34 => {
                if Self::drain_map(&mut self.old_id_objects) {
                    self.reclaim_step += 1;
                }
                false
            }
            35 => {
                if Self::drain_set(&mut self.old_objects) {
                    self.reclaim_step += 1;
                }
                false
            }
            36 => {
                if Self::drain_set(&mut self.old_paths) {
                    self.reclaim_step += 1;
                }
                false
            }
            37 => {
                if Self::drain_set(&mut self.surviving_paths) {
                    self.reclaim_step += 1;
                }
                false
            }
            38 => {
                if Self::drain_map(&mut self.stable_ids) {
                    self.reclaim_step += 1;
                }
                false
            }
            39 => {
                if Self::drain_set(&mut self.retired_by_cursor) {
                    self.reclaim_step += 1;
                }
                false
            }
            40 => {
                let done = match self.in_summary.as_mut() {
                    Some(summary) => {
                        if summary.tables.pop().is_none() {
                            summary.skipped.pop().is_none()
                        } else {
                            false
                        }
                    }
                    None => true,
                };
                if done {
                    self.in_summary = None;
                    self.reclaim_step += 1;
                }
                false
            }
            41 => {
                if Self::drain_vec(&mut self.piece_surfaces) {
                    self.reclaim_step += 1;
                }
                false
            }
            42 => {
                if Self::drain_vec(&mut self.seen_surfaces) {
                    self.reclaim_step += 1;
                }
                false
            }
            43 => {
                self.piece_tables = Vec::new();
                self.seen_tables = Vec::new();
                self.reclaim_step += 1;
                false
            }
            44 => {
                if Self::drain_map(&mut self.piece_skip_occurrences) {
                    self.reclaim_step += 1;
                }
                false
            }
            45 => {
                if Self::drain_set(&mut self.seen_skips) {
                    self.reclaim_step += 1;
                }
                false
            }
            46 => {
                if Self::drain_set(&mut self.counter.targets) {
                    self.reclaim_step += 1;
                }
                false
            }
            47 => {
                if Self::drain_set(&mut self.counter.skips) {
                    self.reclaim_step += 1;
                }
                false
            }
            48 => {
                if Self::drain_map(&mut self.within_targets) {
                    self.reclaim_step += 1;
                }
                false
            }
            49 => {
                if Self::drain_map(&mut self.within_skips) {
                    self.reclaim_step += 1;
                }
                false
            }
            _ => {
                self.storage.take();
                true
            }
        }
    }
}
