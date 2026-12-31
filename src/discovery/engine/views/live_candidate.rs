//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/views.rs

use super::*;

impl Engine {
    /// Test-only shorthand: every production rebuild names its tick
    /// events explicitly (`live_candidate_with_events`,
    /// `live_candidate_with_selection`), so the bare form survives only
    /// for unit-test callers. It authorizes every ridden view — exactly
    /// the old bind-everything shape.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn live_candidate(
        &mut self,
        pinned: PinnedObjects,
        raw_modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
    ) -> Result<LiveCandidate> {
        let ridden: BTreeSet<ProcessViewId> =
            raw_modules.iter().map(|module| module.view).collect();
        self.live_candidate_with_pending(
            pinned,
            raw_modules,
            skipped,
            None,
            &BTreeSet::new(),
            &ridden,
            &BTreeSet::new(),
            None,
        )
    }

    /// A rebuild with explicit tick events: `fresh` names unlisted-but-live
    /// views (admitted newcomers, the scanned/observed owner), `retired`
    /// names views retiring on this tick, and `declined` names stale views
    /// with no accepted removal decision (retained view, contexts, claims,
    /// slots). The choke derives the claim authority from these plus the
    /// engine's live views (spec §3); entry points declare tick events,
    /// never suppression sets.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn live_candidate_with_events(
        &mut self,
        pinned: PinnedObjects,
        raw_modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
        declined: &BTreeSet<ProcessViewId>,
        fresh: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
        pre_carriers: Option<&BTreeSet<PinnedObjectId>>,
    ) -> Result<LiveCandidate> {
        self.live_candidate_with_pending(
            pinned,
            raw_modules,
            skipped,
            None,
            declined,
            fresh,
            retired,
            pre_carriers,
        )
    }

    /// Files orphan-slot omission gaps (S5) for committed active slots
    /// the candidate dropped while pinless, published by a kept module
    /// with a live owner. Currently unreachable through
    /// `live_candidate_with_pending`: extend retains every committed
    /// slot (retiring at most), so a committed active index is always
    /// present in the candidate plan. Kept defensive with the
    /// committed-pin baseline so a future extend change that drops
    /// slots files sound windows; tested directly, since unreachable
    /// sites admit no production-path driver.
    pub(in crate::discovery::engine) fn file_live_slot_omissions(
        &mut self,
        candidate_plan: &plan::AttachPlan,
        candidate_pins: &PinnedObjects,
        exited_views: &BTreeSet<ProcessViewId>,
        omission_gaps: &mut Vec<Skipped>,
    ) {
        let mut omitted = Vec::new();
        for slot in self
            .publish
            .plan()
            .slots
            .iter()
            .filter(|slot| self.publish.plan().is_active(slot.index))
        {
            if candidate_plan
                .slots
                .iter()
                .any(|kept| kept.index == slot.index)
            {
                continue;
            }
            if candidate_pins.summary(slot.object).is_some() {
                continue;
            }
            let publisher = slot
                .module_ids
                .iter()
                .find_map(|id| candidate_plan.modules.iter().find(|kept| kept.id == *id));
            let Some(publisher) = publisher else {
                continue;
            };
            #[expect(
                clippy::disallowed_fields,
                reason = "the numbers are kept with the row, and all others of the file are asked for"
            )]
            if !omitted_key_has_live_owner(
                self.view_table.views(),
                candidate_pins,
                exited_views,
                &(self.publish.pinned()).known_keys(publisher.object, publisher.key),
            ) {
                continue;
            }
            let skip = Skipped {
                subject: PLANNED_OBJECT_WITHOUT_PIN_SUBJECT.into(),
                reason: format!(
                    "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
                    crate::render::escape_controls(&slot.object_path),
                ),
            };
            let provenance = PinGapProvenance {
                module_id: publisher.id,
                object: slot.object,
                key: None,
                slot_index: Some(slot.index),
                path: slot.object_path.clone(),
            };
            // The candidate is pinless for this slot (checked above);
            // the committed slot pin it replaces is the baseline.
            let baseline = self.publish.pinned().owned_timing_key(slot.object);
            omitted.push((provenance, skip, baseline));
        }
        for (provenance, skip, baseline) in omitted {
            self.publish
                .open_omission(provenance, skip, omission_gaps, baseline);
        }
    }
}
