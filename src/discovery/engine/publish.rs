//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of what the capture has published.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(in crate::discovery::engine) struct PublishState {
    pub(in crate::discovery::engine) plan: plan::AttachPlan,
    pub(in crate::discovery::engine) pinned: PinnedObjects,
    pub(in crate::discovery::engine) discovery: render::DiscoveryEvidence,
    /// Host-sized Detailed slot ceiling, computed once at the first
    /// rebuild and reused by every later one: possible CPUs and MemTotal
    /// are boot-constant, and the plan, the loaded STATS map and the
    /// disclosure must agree on one value for the whole capture.
    pub(in crate::discovery::engine) slot_sizing: Option<crate::capacity::SlotSizing>,
    pub(in crate::discovery::engine) capture_facts: CaptureFacts,
    pub(in crate::discovery::engine) modules: Vec<ReconciledModule>,
    pub(in crate::discovery::engine) counters: DiscoveryCounters,
    pub(in crate::discovery::engine) identity_mismatches: usize,
    /// Test-only kill switch for per-commit publication deferral. The
    /// equivalence twin compares both modes engine against engine.
    #[cfg(test)]
    pub(in crate::discovery::engine) disable_publish_deferral_for_test: bool,
    /// Test-only: named/held rebuilds skipped because the committed
    /// candidate carried its rows unchanged, cumulative per engine.
    #[cfg(test)]
    pub(in crate::discovery::engine) held_refresh_skipped_for_test: u64,
    /// Whether the committed plan, modules, pins and evidence equal what a
    /// full rebuild would produce, as verified by comparison at the last
    /// commit. The rebuild reads committed-plan reuse state, so a commit can
    /// move it and the next rebuild may differ; only a commit whose
    /// candidate compares equal establishes this, and every direct write,
    /// loader-context mutation, cached or hand-built commit, withdrawal or
    /// withholding clears it. The unchanged-tick fast path runs only while
    /// it holds.
    pub(in crate::discovery::engine) plan_rebuild_stable: bool,
    pub(in crate::discovery::engine) counter_snapshot: CounterSnapshot,
    /// Publication-input revision: bumped on every live-batch mutation of
    /// plan, pins, modules, corroboration, fallback, skips or scan time.
    pub(in crate::discovery::engine) facts_revision: u64,
    /// The revision whose complete facts were successfully projected publicly.
    /// A staged merge is private and cannot advance this marker.
    pub(in crate::discovery::engine) published_facts_revision: u64,
    /// One stationary full loader transaction's exact pre-projection plan.
    /// Historical public surfaces can differ, so the projected plan is not
    /// a substitute for the next unchanged planner result.
    pub(in crate::discovery::engine) loader_plan_cache: Option<LoaderPlanCache>,
    /// Batch-tail publications executed (counter, not timing: the B1 proof).
    pub(in crate::discovery::engine) tail_publishes: u64,
    /// Batch-tail publications skipped as provably redundant (same proof).
    pub(in crate::discovery::engine) tail_skips: u64,
    /// Test-only one-shot: the next live-candidate build fails, modelling
    /// an internal candidate-construction failure inside per-process work.
    /// Consumed on use. Drives observer-wide fatal coverage: the failure
    /// must stay typed fatal, never degrade to a per-process gap.
    #[cfg(test)]
    pub(in crate::discovery::engine) fail_next_live_candidate_for_test: bool,
    /// Replaces the injected candidate failure's text when set (fail-closed
    /// coverage for unmarked build errors).
    #[cfg(test)]
    pub(in crate::discovery::engine) fail_next_live_candidate_reason_for_test: Option<&'static str>,
}

impl PublishState {
    /// The producer counters as last read.
    pub(in crate::discovery::engine) fn counters(&self) -> &CounterSnapshot {
        &self.counter_snapshot
    }

    /// Takes a new absolute read; `false` when a counter went back, which
    /// keeps the earlier read.
    pub(in crate::discovery::engine) fn absorb_counters(&mut self, next: CounterSnapshot) -> bool {
        self.counter_snapshot.replace_with(next)
    }

    /// The committed plan, or an input the rebuild reads, moved without a
    /// proved rebuild: the unchanged-tick fast path must not run.
    pub(in crate::discovery::engine) fn note_plan_moved(&mut self) {
        self.plan_rebuild_stable = false;
    }

    /// A commit compared its candidate with the committed state.
    pub(in crate::discovery::engine) fn note_commit(&mut self, reproduced: bool) {
        self.plan_rebuild_stable = reproduced;
    }

    /// A rebuild now would reproduce the committed state.
    pub(in crate::discovery::engine) fn rebuild_is_stable(&self) -> bool {
        self.plan_rebuild_stable
    }

    /// The kept planner result no longer matches the inputs.
    pub(in crate::discovery::engine) fn forget_loader_plan(&mut self) {
        self.loader_plan_cache = None;
    }

    /// A publication input changed.
    pub(in crate::discovery::engine) fn note_mutation(&mut self) {
        self.forget_loader_plan();
        self.facts_revision = self.facts_revision.saturating_add(1);
    }

    /// The revision of the publication inputs.
    pub(in crate::discovery::engine) fn revision(&self) -> u64 {
        self.facts_revision
    }

    /// The revision last projected publicly.
    pub(in crate::discovery::engine) fn published_revision(&self) -> u64 {
        self.published_facts_revision
    }

    /// Every input change is published.
    pub(in crate::discovery::engine) fn is_current(&self) -> bool {
        self.facts_revision == self.published_facts_revision
    }

    /// The current inputs were projected publicly.
    pub(in crate::discovery::engine) fn mark_published(&mut self) {
        self.published_facts_revision = self.facts_revision;
    }

    /// A batch tail published, or proved that nothing was left to publish.
    pub(in crate::discovery::engine) fn note_tail(&mut self, published: bool) {
        let count = if published {
            &mut self.tail_publishes
        } else {
            &mut self.tail_skips
        };
        *count = count.saturating_add(1);
    }

    /// Batch tails that published and that skipped.
    pub(in crate::discovery::engine) fn tail_stats(&self) -> (u64, u64) {
        (self.tail_publishes, self.tail_skips)
    }

    /// The planner result kept for exactly the published inputs.
    pub(in crate::discovery::engine) fn loader_plan(
        &self,
        broad_admit: bool,
        counter_hint: bool,
    ) -> Option<plan::AttachPlan> {
        self.loader_plan_cache
            .as_ref()
            .filter(|cache| {
                cache.revision == self.published_facts_revision
                    && cache.broad_admit == broad_admit
                    && cache.counter_hint == counter_hint
            })
            .map(|cache| cache.plan.clone())
    }

    /// An accepted, published loader transaction carries its raw planner
    /// result to the next unchanged one.
    pub(in crate::discovery::engine) fn keep_loader_plan(
        &mut self,
        plan: plan::AttachPlan,
        broad_admit: bool,
        counter_hint: bool,
    ) {
        self.loader_plan_cache = Some(LoaderPlanCache {
            revision: self.published_facts_revision,
            broad_admit,
            counter_hint,
            plan,
        });
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            plan: plan::build_from_reconciled_modules(&[]),
            pinned: PinnedObjects::empty(),
            discovery: render::DiscoveryEvidence::default(),
            slot_sizing: None,
            capture_facts: CaptureFacts::default(),
            modules: Vec::new(),
            counters: DiscoveryCounters::default(),
            identity_mismatches: 0,
            #[cfg(test)]
            disable_publish_deferral_for_test: false,
            #[cfg(test)]
            held_refresh_skipped_for_test: 0,
            plan_rebuild_stable: false,
            counter_snapshot: CounterSnapshot::default(),
            facts_revision: 1,
            published_facts_revision: 0,
            loader_plan_cache: None,
            tail_publishes: 0,
            tail_skips: 0,
            #[cfg(test)]
            fail_next_live_candidate_for_test: false,
            #[cfg(test)]
            fail_next_live_candidate_reason_for_test: None,
        }
    }
}
