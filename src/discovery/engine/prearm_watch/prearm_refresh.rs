//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/prearm_watch.rs

use super::*;

impl Engine {
    /// Re-runs per-object held-fd checks on pre-arm watched objects and
    /// publishes fresh `pinned_object_changed` brackets (R2-D1-8). Returns
    /// the newly changed object ids (sticky: already-reported objects are
    /// not returned again). A failed `fstat` publishes nothing here and
    /// advances no bound: the terminal close rechecks every watched object
    /// and treats a failed recheck as unproven identity.
    pub fn refresh_prearm_object_changes(&mut self) -> Vec<PinnedObjectId> {
        let checks = self.recheck_prearm_identity();
        self.apply_prearm_object_changes(&checks, false)
    }

    /// Re-renders current watch intervals into the discovery records after
    /// a transition. Records whose modules left the plan keep their last
    /// rendered state; attach keys are never touched here (assembly owns
    /// them).
    pub(in crate::discovery::engine) fn rerender_prearm_watches(&mut self) {
        let objects: BTreeMap<plan::ModuleId, PinnedObjectId> = self
            .publish
            .plan
            .modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect();
        for record in &mut self.publish.discovery.modules {
            if let Some(object) = objects.get(&record.id) {
                record.watch = self
                    .prearm_watch
                    .prearm
                    .get(*object)
                    .map(|watch| watch.render());
            }
        }
    }

    /// Whether this capture holds any pre-arm watch (packet 6.13): only
    /// `watch` transitions need one — generic attach/window assembly runs
    /// with or without watches.
    pub(crate) fn has_prearm_watches(&self) -> bool {
        !self.prearm_watch.prearm.is_empty()
    }

    /// Evaluates every pre-arm watch against current link facts: unarmed
    /// watches arm when their declared set links, armed watches verify
    /// their links stay up, and watched objects are change-polled. The
    /// capture-end path drives this; mid-capture tick driving is a
    /// precision follow-up (end evaluation is conservative-correct:
    /// stamps are historical facts, and unverified links truncate at the
    /// arm instant).
    #[cfg(test)]
    pub(crate) fn refresh_prearm_liveness(
        &mut self,
        session: &impl EngineSession,
        now: Option<u64>,
    ) {
        if self.prearm_watch.prearm.is_empty() {
            return;
        }
        // Identity first: a link snapshot advances the verified bound
        // only at an instant whose held-fd recheck proved the object.
        let checks = self.recheck_prearm_identity();
        let ids: Vec<PinnedObjectId> = self.prearm_watch.prearm.watches().keys().copied().collect();
        for id in ids {
            let links = self.declared_links(id, session);
            let proven = crate::prearm_module::IdentityRecheck::proven(checks.get(&id));
            if let Some(watch) = self.prearm_watch.prearm.get_mut(id) {
                watch.evaluate_arm(&links);
                watch.verify_links(&links, if proven { now } else { None });
            }
        }
        self.apply_prearm_object_changes(&checks, false);
        self.rerender_prearm_watches();
    }

    /// Health-gated liveness refresh for terminal close (packet 6.13
    /// round-2, F2): watches whose terminal health is already dirty verify
    /// link presence without advancing `last_verified_ns`, so a later
    /// health truncation closes at the last proven-clean bound instead of
    /// riding a link-only snapshot to the stop. Under an unknown stop
    /// (`now` is `None`) a newly detected object change still ends its
    /// watch with the exact bracket, but the coverage end stays unknown
    /// (round-4, re-audit finding 1).
    pub(in crate::discovery::engine) fn refresh_prearm_liveness_gated(
        &mut self,
        session: &impl EngineSession,
        now: Option<u64>,
        health_clean_by_object: &BTreeMap<PinnedObjectId, bool>,
        global_clean: bool,
        checks: &BTreeMap<PinnedObjectId, crate::prearm_module::IdentityRecheck>,
    ) {
        if self.prearm_watch.prearm.is_empty() {
            return;
        }
        let ids: Vec<PinnedObjectId> = self.prearm_watch.prearm.watches().keys().copied().collect();
        for id in ids {
            let links = self.declared_links(id, session);
            if let Some(watch) = self.prearm_watch.prearm.get_mut(id) {
                watch.evaluate_arm(&links);
                let clean = health_clean_by_object
                    .get(&id)
                    .copied()
                    .unwrap_or(global_clean);
                watch.verify_links(&links, if clean { now } else { None });
            }
        }
        // The caller rechecked identity before computing the gate; apply
        // the changes that recheck detected.
        self.apply_prearm_object_changes(checks, now.is_none());
        self.rerender_prearm_watches();
    }

    /// Finalizes the live witness after a successful start (§6.2): the
    /// driver verdict's slots key to watched objects by pin identity.
    /// Owned `run` sessions drop the witness without a verdict (inert);
    /// no live witness (or a dropped one) is a no-op.
    pub(in crate::discovery::engine) fn finalize_prearm_witness(&mut self, owned_run: bool) {
        let live = self.prearm_watch.prearm_witness_live.take();
        let Some(live) = live else {
            return;
        };
        let Some(verdict) = live.finalize(owned_run) else {
            return;
        };
        self.prearm_watch.prearm_witness = Some(Self::map_verdict_slots_to_objects(
            self.prearm_watch.prearm.watches(),
            &self.publish.pinned,
            &verdict,
        ));
    }
}
