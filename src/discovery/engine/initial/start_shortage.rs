//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/initial.rs
//! Descriptors that run out while the first plan is attached.

use super::*;

impl Engine {
    /// The hooks of the first plan that got no descriptor wait for one like
    /// those of a later tick: their cells go inactive, and a later attempt
    /// takes the same cells back. Left active they would pass for hooked.
    pub(in crate::discovery::engine) fn hold_back_unhooked_at_start(
        &mut self,
        session: &mut dyn EngineSession,
    ) {
        let exhausted = session.attach_exhausted_slots();
        let plan = self.publish.plan();
        let short: Vec<plan::Slot> = plan
            .slots
            .iter()
            .filter(|slot| exhausted.contains(&slot.index) && plan.is_active(slot.index))
            .cloned()
            .collect();
        if short.is_empty() {
            return;
        }
        // Only one of the two probes of these got a descriptor.
        let halves: Vec<_> = short
            .iter()
            .filter(|slot| session.has_slot_link(slot.index))
            .cloned()
            .collect();
        let mut stuck = BTreeSet::new();
        if !halves.is_empty() {
            match session.detach_failed_slots(&halves) {
                Ok(report) => self.note_start_rebuild(report),
                Err(_) => {
                    stuck.extend(halves.iter().map(|slot| slot.index));
                    self.mark_partial(
                        "live discovery attach",
                        "a probe without its partner could not be detached; the function stays unhooked",
                    );
                }
            }
            self.sync_physical_gap(session);
        }
        for slot in &short {
            self.publish.deactivate_slot(slot.index);
            if !stuck.contains(&slot.index) {
                self.retire
                    .note_withheld(plan::AttachKey::of(slot), slot.index as usize);
            }
        }
        if stuck.len() < short.len() {
            self.publish.note_hooks_held_back();
            self.mark_partial("live discovery attach", HOOKS_WAIT_FOR_DESCRIPTORS);
        }
        self.refresh_revivable(session);
    }

    /// Detaching some probes of a group attached its others again.
    fn note_start_rebuild(&mut self, report: DetachOutcome) {
        for (slot, _) in &report.rebuild_failures {
            self.publish.deactivate_slot(*slot);
        }
        self.losses.add_rebuild_gaps(report.rebuilt_groups);
        if !report.rebuild_failures.is_empty() {
            self.mark_partial(
                "multi group rebuild",
                "rebuilt-group survivors failed to reattach and were deactivated",
            );
        }
        if report.rebuilt_groups > 0 {
            self.mark_partial(
                "multi group rebuild",
                "one or more groups rebuilt; calls in flight across the rebuild window may pair entry and return across attachment generations",
            );
        }
    }
}
