//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/publish.rs
//! Changes to the committed pins outside a commit.

use super::*;

impl PublishState {
    /// Joins pins proved elsewhere into the committed ones, returning the
    /// skips of what did not fit.
    pub(in crate::discovery::engine) fn absorb_pins(
        &mut self,
        source: PinnedObjects,
    ) -> Vec<Skipped> {
        let refused = self.pinned.refused_count();
        let skipped = self.pinned.absorb(source);
        if self.pinned.refused_count() != refused {
            // The plan still names objects that have just lost their pin.
            self.note_plan_moved();
        }
        skipped
    }

    /// The next scan may pin the rewritten file under `key` again.
    pub(in crate::discovery::engine) fn admit_rewritten(&mut self, key: ObjectKey) {
        self.pinned.admit_rewritten(key);
        self.note_mutation();
        self.note_plan_moved();
    }

    /// The modules that these objects are published as.
    pub(in crate::discovery::engine) fn known_as_modules(
        &self,
        objects: &BTreeSet<PinnedObjectId>,
    ) -> Vec<plan::ModuleId> {
        let keys = objects
            .iter()
            .filter_map(|id| self.pinned.owned_timing_key(*id));
        keys.filter_map(|key| self.capture_facts.module_ids.get(&key).copied())
            .collect()
    }

    /// The files of these modules have other bytes now, and are read again.
    pub(in crate::discovery::engine) fn note_replaced(
        &mut self,
        modules: BTreeSet<plan::ModuleId>,
    ) {
        let known = &mut self.capture_facts.visible_history_mut().modules;
        for module in modules {
            if let Some(module) = known.get_mut(&module) {
                module.replaced = true;
            }
        }
    }

    /// The rewritten files stay refused, and nobody waits for them any more.
    pub(in crate::discovery::engine) fn leave_rewritten(&mut self) {
        self.pinned.leave_rewritten();
    }

    /// Lets `view` refer to `module`'s objects too, adding at most
    /// `max_new` names; returns how many were refused.
    pub(in crate::discovery::engine) fn alias_module_under(
        &mut self,
        module: &ScannedModule,
        view: ProcessViewId,
        max_new: usize,
    ) -> usize {
        self.pinned
            .alias_scanned_module_under_capped(module, view, max_new)
    }

    /// An evicted view's pin claims leave with it when its end is proved.
    pub(in crate::discovery::engine) fn retire_evicted_view(
        &mut self,
        view: ProcessViewId,
        proof: RetirementProof,
    ) {
        self.pinned.retire_view_only_if_proven_gone(view, proof);
    }

    /// The view's number may be used again: its scan records and refusal
    /// marks must not pass to the next process.
    pub(in crate::discovery::engine) fn forget_scan_records(&mut self, view: ProcessViewId) {
        self.pinned.clear_view_scan_records(view);
    }
}
