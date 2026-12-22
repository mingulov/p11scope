//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

use super::*;

impl Engine {
    /// Everything a candidate can fail at, proven before its first link
    /// mutation. Post-mutation cleanup only ever drops sources, so a candidate
    /// that passes here still publishes after a conservative retirement.
    pub(in crate::discovery::engine) fn preflight_candidate_publication(
        &self,
        candidate: &LiveCandidate,
    ) -> Result<()> {
        if !candidate_mutation_inputs_are_complete(
            &candidate.modules,
            &candidate.delta,
            &candidate.pinned,
        ) {
            bail!("live candidate mutation inputs lost exact pinned identity before link mutation");
        }
        // A dedicated preflight walk over the merge's fallible surface
        // (E25): proves exactly what `merge_current` would fail on without
        // cloning or walking the history. `merge_current` re-runs the same
        // checks first and keeps its own, so proof and merge agree.
        self.publish.capture_facts.resolve_merge_inputs(
            &candidate.plan,
            &candidate.pinned,
            &candidate.modules,
            &self.inputs.manifests,
            &self.inputs.manifest_ordinals,
        )
    }

    pub(in crate::discovery::engine) fn latch_candidate_ambiguity(
        &mut self,
        candidate: &plan::AttachPlan,
    ) -> bool {
        if !self.publish.plan.latch_ambiguity_from(candidate) {
            return false;
        }
        self.note_facts_mutated();
        // The latch mutates plan state outside commits; the committed plan
        // is no longer rebuild output, so stability must not survive it.
        self.publish.note_plan_moved();
        self.publish.discovery.module_ambiguous = self.publish.plan.module_ambiguous as u64;
        true
    }

    /// Whether every object this view owns still has the pin it was pinned
    /// under: per-view physical-identity revalidation for retaining modules
    /// across an incomplete scan. Budget-free (fstat over already-open
    /// files) and side-effect-free, unlike the sticky capture-wide check.
    /// Manifest objects stay in the subset — a changed manifest fails
    /// closed into replacement.
    pub(in crate::discovery::engine) fn view_pins_unchanged(&self, view: ProcessViewId) -> bool {
        let mut subset = self.publish.pinned.clone();
        for other in self
            .view_table
            .views
            .iter()
            .map(ProcessView::id)
            .filter(|id| *id != view)
        {
            subset = subset.without_view(other);
        }
        subset.check_unchanged().unwrap_or(false)
    }

    /// Whether this view is the owned run child's current view: the one
    /// named generation keeps PID-scope fidelity (loader arming, sync
    /// exec-refresh detach) even under the run-tree cgroup scope, so the
    /// pause and the static links follow its exec chain as they did when
    /// runs were exact-PID captures.
    pub(in crate::discovery::engine) fn owned_run_view(&self, view_id: ProcessViewId) -> bool {
        self.owned_run.owned_run_pid.is_some_and(|owned| {
            self.view_table
                .views
                .iter()
                .any(|view| view.id() == view_id && view.pid() == owned)
        })
    }

    /// Whether a view owns a provider module or pin claim: the
    /// exploration predicate's positive half, shared by the arming
    /// gate below and the owned-child priority deferral in the tick
    /// arm loop.
    pub(in crate::discovery::engine) fn view_owns_provider(&self, view_id: ProcessViewId) -> bool {
        self.publish
            .modules
            .iter()
            .any(|module| module.scanned.view == view_id)
            || self
                .publish
                .pinned
                .view_claims(view_id)
                .is_some_and(|claims| {
                    !(claims.tables.is_empty()
                        && claims.targets.is_empty()
                        && claims.pins.is_empty())
                })
    }

    /// Whether the memory scan found a file-backed function table in one
    /// of `view`'s getter manifest program objects: calls through a table
    /// the process fetched before the capture then reach the scanned
    /// table's hooks, so an unreturned getter loses nothing.
    pub(in crate::discovery::engine) fn view_scan_holds_getter_table(
        &self,
        view: ProcessViewId,
    ) -> bool {
        let mut objects = BTreeSet::new();
        for manifest in &self.inputs.manifests {
            for getter in &manifest.getters {
                let Resolution::Resolved { object, .. } = &getter.resolution else {
                    continue;
                };
                if let Some(id) = capture_manifest_object_key(manifest, *object)
                    .and_then(|(key, path)| self.publish.pinned.id_for_manifest(key, path))
                {
                    objects.insert(id);
                }
            }
        }
        self.publish.modules.iter().any(|module| {
            module.scanned.view == view
                && objects.contains(&module.object)
                && module.scanned.tables.iter().any(|table| !table.live_return)
        })
    }

    #[track_caller]
    pub(in crate::discovery::engine) fn queue_stale_views(
        &mut self,
        stale: &BTreeSet<ProcessViewId>,
        pending_views: &mut PendingViewRetirements,
    ) {
        self.queue_stale_views_within(
            stale,
            pending_views,
            &mut crate::process::leader_exit::LeaderExitReadBudget::for_final_exit_proof(),
        );
    }

    /// [`Self::queue_stale_views`] with one final-exit read budget shared by
    /// the whole batch: a spent budget answers "not ending" and the loss
    /// stays counted.
    #[track_caller]
    pub(in crate::discovery::engine) fn queue_stale_views_within(
        &mut self,
        stale: &BTreeSet<ProcessViewId>,
        pending_views: &mut PendingViewRetirements,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) {
        for view in stale {
            self.queue_retirement_within(
                *view,
                RetirementCause::GenerationLost,
                pending_views,
                work,
            );
        }
    }
}
