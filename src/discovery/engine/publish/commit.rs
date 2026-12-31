//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/publish.rs
//! Every way the committed plan, pins, modules and proofs are replaced.

use super::*;

/// What a rebuild, an accepted candidate or a restored start installs.
pub(in crate::discovery::engine) struct CommittedState {
    pub(in crate::discovery::engine) plan: plan::AttachPlan,
    pub(in crate::discovery::engine) pinned: PinnedObjects,
    pub(in crate::discovery::engine) modules: Vec<ReconciledModule>,
    pub(in crate::discovery::engine) corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    pub(in crate::discovery::engine) manifest_fallbacks: Vec<ManifestFallback>,
}

impl PublishState {
    /// An engine that starts without a rebuild starts from this empty plan.
    pub(in crate::discovery) fn start_from(&mut self, plan: plan::AttachPlan) {
        self.plan = plan;
    }

    /// The first rebuild of a capture installs its complete result.
    pub(in crate::discovery::engine) fn install_initial(
        &mut self,
        plan: plan::AttachPlan,
        pinned: PinnedObjects,
        modules: Vec<ReconciledModule>,
        discovery: render::DiscoveryEvidence,
        counters: DiscoveryCounters,
        identity_mismatches: usize,
    ) {
        self.plan = plan;
        self.pinned = pinned;
        self.modules = modules;
        self.discovery = discovery;
        self.counters = counters;
        self.identity_mismatches = identity_mismatches;
        self.settle_early_notes();
        // Initial discovery bypasses the live rebuild: the first tick's full
        // build re-establishes stability when it commits.
        self.note_plan_moved();
    }

    /// An accepted candidate replaces the committed state. The whole input
    /// set is replaced even when the plan compares equal, so the inputs are
    /// dirty unconditionally.
    pub(in crate::discovery::engine) fn commit(&mut self, next: CommittedState) {
        self.install(next);
        // Commit point for positive rejoin proof: canonical pins and plan now
        // hold exactly what this candidate installed (post-retirement), so a
        // sweep here observes committed truth. A refused, trial or isolation
        // candidate never gets here, so an uncommitted rejoin can never be
        // recorded.
        self.observe_pin_rejoins();
    }

    /// Whether a rebuild from these rows and pins would only repeat what is
    /// committed: the last full rebuild was proved to reproduce itself, and
    /// neither the rows nor the pins bring anything to it. The publication
    /// flags of a table are compared apart, because table equality ignores
    /// them.
    pub(in crate::discovery::engine) fn already_holds(
        &self,
        rows: &[ScannedModule],
        pins: &PinnedObjects,
    ) -> bool {
        self.rebuild_is_stable()
            && rows.len() == self.modules().len()
            && rows.iter().zip(self.modules()).all(|(row, committed)| {
                *row == committed.scanned
                    && row
                        .tables
                        .iter()
                        .zip(&committed.scanned.tables)
                        .all(|(new, old)| {
                            new.live_return == old.live_return
                                && new.manifest_supported == old.manifest_supported
                                && new.extension_impossible == old.extension_impossible
                        })
            })
            && Engine::pins_match_for_stability(pins, self.pinned())
            && pins.ownership_matches(self.pinned())
    }

    /// A failed start attempt puts back the state it was built on. That
    /// state bypasses the rebuild, so it is no longer provably what a rebuild
    /// produces.
    pub(in crate::discovery::engine) fn restore(&mut self, previous: CommittedState) {
        self.install(previous);
        self.note_plan_moved();
    }

    fn install(&mut self, next: CommittedState) {
        self.plan = next.plan;
        self.pinned = next.pinned;
        self.modules = next.modules;
        self.counters.corroboration = next.corroboration;
        self.counters.manifest_fallbacks = next.manifest_fallbacks;
        self.settle_early_notes();
        self.note_mutation();
    }

    /// Swaps in the graph a collected Finish prepared, returning what it
    /// replaced. `None` when a part is not ready.
    pub(in crate::discovery::engine) fn install_graph(
        &mut self,
        pins: &mut PinnedConservativeCursor,
        modules: &mut ScannedRebindCursor,
        plan: &mut plan::ConservativePlanCursor,
    ) -> Option<(
        InstalledPinsBacking,
        InstalledModulesBacking,
        plan::InstalledPlanBacking,
    )> {
        let replaced = (
            pins.install_ready(&mut self.pinned).ok()?,
            modules.install_ready(&mut self.modules).ok()?,
            plan.swap_ready(&mut self.plan).ok()?,
        );
        self.settle_early_notes();
        Some(replaced)
    }

    /// Exchanges the corroboration and fallback proofs with a collected
    /// Finish's prepared ones.
    pub(in crate::discovery::engine) fn exchange_proofs(
        &mut self,
        corroboration: &mut Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
        fallbacks: &mut Vec<ManifestFallback>,
    ) {
        std::mem::swap(corroboration, &mut self.counters.corroboration);
        std::mem::swap(fallbacks, &mut self.counters.manifest_fallbacks);
    }

    /// The endpoint lost its registration: its slot takes no more probes.
    /// `false` when it was not active.
    pub(in crate::discovery::engine) fn deactivate_slot(&mut self, index: u32) -> bool {
        if !self.plan.is_active(index) {
            return false;
        }
        self.plan.deactivate(index);
        self.note_plan_moved();
        true
    }

    /// The watches of these slots ended early: no probe for them attaches
    /// from now on.
    pub(in crate::discovery::engine) fn end_watched_slots(&mut self, indices: Vec<u32>) {
        if !indices.is_empty() {
            self.note_plan_moved();
        }
        for index in indices {
            self.plan.deactivate(index);
        }
    }

    /// The retired positions whose links are proved gone and whose counts are
    /// final: only these may be used again.
    pub(in crate::discovery::engine) fn set_revivable(
        &mut self,
        revivable: BTreeMap<plan::AttachKey, plan::RetiredPositions>,
    ) {
        self.plan.set_revivable(revivable);
    }

    /// Sheds the argument-read authority a counter capture never uses. A
    /// refusal leaves the plan as it was.
    pub(in crate::discovery::engine) fn admit_counters(
        &mut self,
        budget: CounterBudget,
    ) -> Result<()> {
        self.plan
            .admit_counters_under_budget(budget)
            .map_err(|refusal| anyhow!("{refusal}"))?;
        self.note_plan_moved();
        Ok(())
    }

    /// Stages the committed plan's fresh slots into the counter banks.
    pub(in crate::discovery::engine) fn stage_counter_growth(
        &mut self,
        session: &mut dyn EngineSession,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        session.stage_counter_growth(&mut self.plan, &self.pinned, reserve)
    }

    /// Two modules claim one slot in `candidate`: the committed plan names
    /// that too. The latch changes the plan outside a commit.
    pub(in crate::discovery::engine) fn latch_ambiguity_from(
        &mut self,
        candidate: &plan::AttachPlan,
    ) -> bool {
        if !self.plan.latch_ambiguity_from(candidate) {
            return false;
        }
        self.note_mutation();
        self.note_plan_moved();
        self.discovery.module_ambiguous = self.plan.module_ambiguous as u64;
        true
    }
}
