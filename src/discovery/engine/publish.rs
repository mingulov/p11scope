//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs
//! Owner of what the capture has published.

// The moved state struct uses the engine's imports.
use super::*;

mod commit;
mod early_notes;
mod evidence;
mod facts;
mod pins;
mod skips;
pub(in crate::discovery::engine) use self::skips::report_new_gaps;
#[cfg(test)]
pub(in crate::discovery::engine) use self::skips::untold_gaps;

pub(in crate::discovery::engine) use self::commit::CommittedState;
use self::early_notes::EarlyNotes;
pub(in crate::discovery::engine) use self::evidence::SeenUse;
pub(in crate::discovery::engine) use self::facts::ProjectionInputs;

/// What the report says about them.
pub(in crate::discovery::engine) const HOOKS_WAIT_FOR_DESCRIPTORS: &str = "no file descriptor was free for some new hooks; calls through them are not counted until a later attempt attaches them";

/// Hooks that wait for a free descriptor.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::engine) struct HeldBackHooks {
    /// Attempts in a row that did not attach them.
    failures: u32,
    /// The last attempt was counted when it began.
    counted: bool,
    /// Ticks without other work since the last attempt.
    idle_ticks: u32,
}

impl HeldBackHooks {
    /// Each failed attempt doubles the ticks until the next one.
    fn is_due(&self) -> bool {
        self.idle_ticks >= 1 << (self.failures - 1).min(4)
    }
}

owned_state! {
    pub(in crate::discovery::engine) struct PublishState {
        plan: plan::AttachPlan,
        pinned: PinnedObjects,
        discovery: render::DiscoveryEvidence,
        /// Files that a program could use before all their functions were
        /// hooked. The rows about it do not say which files they are about.
        used_early: EarlyNotes,
        /// Files with a function table that was never read, so functions of
        /// theirs never got a hook.
        never_hooked: EarlyNotes,
        /// Host-sized Detailed slot ceiling, computed once at the first
        /// rebuild and reused by every later one: possible CPUs and MemTotal
        /// are boot-constant, and the plan, the loaded STATS map and the
        /// disclosure must agree on one value for the whole capture.
        slot_sizing: Option<crate::capacity::SlotSizing>,
        capture_facts: CaptureFacts,
        modules: Vec<ReconciledModule>,
        counters: DiscoveryCounters,
        identity_mismatches: usize,
        /// Test-only kill switch for per-commit publication deferral. The
        /// equivalence twin compares both modes engine against engine.
        #[cfg(test)]
        disable_publish_deferral_for_test: bool,
        /// Test-only: named/held rebuilds skipped because the committed
        /// candidate carried its rows unchanged, cumulative per engine.
        #[cfg(test)]
        held_refresh_skipped_for_test: u64,
        /// Whether the committed plan, modules, pins and evidence equal what a
        /// full rebuild would produce, as verified by comparison at the last
        /// commit. The rebuild reads committed-plan reuse state, so a commit can
        /// move it and the next rebuild may differ; only a commit whose
        /// candidate compares equal establishes this, and every direct write,
        /// loader-context mutation, cached or hand-built commit, withdrawal or
        /// withholding clears it. The unchanged-tick fast path runs only while
        /// it holds.
        plan_rebuild_stable: bool,
        /// The committed plan lacks hooks that were cut out because no
        /// descriptor was free.
        hooks_held_back: Option<HeldBackHooks>,
        counter_snapshot: CounterSnapshot,
        /// Publication-input revision: bumped on every live-batch mutation of
        /// plan, pins, modules, corroboration, fallback, skips or scan time.
        facts_revision: u64,
        /// The revision whose complete facts were successfully projected publicly.
        /// A staged merge is private and cannot advance this marker.
        published_facts_revision: u64,
        /// One stationary full loader transaction's exact pre-projection plan.
        /// Historical public surfaces can differ, so the projected plan is not
        /// a substitute for the next unchanged planner result.
        loader_plan_cache: Option<LoaderPlanCache>,
        /// Batch-tail publications executed (counter, not timing: the B1 proof).
        tail_publishes: u64,
        /// Batch-tail publications skipped as provably redundant (same proof).
        tail_skips: u64,
        /// Test-only one-shot: the next live-candidate build fails, modelling
        /// an internal candidate-construction failure inside per-process work.
        /// Consumed on use. Drives observer-wide fatal coverage: the failure
        /// must stay typed fatal, never degrade to a per-process gap.
        #[cfg(test)]
        fail_next_live_candidate_for_test: bool,
        /// Replaces the injected candidate failure's text when set (fail-closed
        /// coverage for unmarked build errors).
        #[cfg(test)]
        fail_next_live_candidate_reason_for_test: Option<&'static str>,
    }
}

impl PublishState {
    /// The committed attach plan.
    pub(in crate::discovery::engine) fn plan(&self) -> &plan::AttachPlan {
        &self.plan
    }

    /// The committed pins.
    pub(in crate::discovery::engine) fn pinned(&self) -> &PinnedObjects {
        &self.pinned
    }

    /// The committed module rows.
    pub(in crate::discovery::engine) fn modules(&self) -> &[ReconciledModule] {
        &self.modules
    }

    /// The programs that are known to have the file. `CARRIED` stands for those
    /// that ended while others may still have it.
    pub(in crate::discovery::engine) fn users_of(
        &self,
        file: PinnedObjectId,
    ) -> BTreeSet<ProcessViewId> {
        let rows = self.modules.iter().filter(|row| row.object == file);
        rows.filter_map(|row| row.scanned.user()).collect()
    }

    /// The rendered discovery evidence.
    pub(in crate::discovery::engine) fn discovery(&self) -> &render::DiscoveryEvidence {
        &self.discovery
    }

    /// What the scans counted, filed and proved.
    pub(in crate::discovery::engine) fn scan_counters(&self) -> &DiscoveryCounters {
        &self.counters
    }

    /// The published history.
    pub(in crate::discovery::engine) fn capture_facts(&self) -> &CaptureFacts {
        &self.capture_facts
    }

    /// The host-sized Detailed slot ceiling, once a rebuild needed it.
    pub(in crate::discovery::engine) fn slot_sizing(&self) -> Option<crate::capacity::SlotSizing> {
        self.slot_sizing
    }

    /// The ceiling every rebuild of this capture uses: computed once, so the
    /// plan, the loaded STATS map and the disclosure cannot disagree.
    pub(in crate::discovery::engine) fn size_slots(&mut self) -> Result<u32> {
        let sizing = match self.slot_sizing {
            Some(sizing) => sizing,
            None => crate::capacity::sizing_for_host().map_err(|error| anyhow!("{error}"))?,
        };
        self.slot_sizing = Some(sizing);
        Ok(sizing.effective_slots)
    }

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

    /// Hooks were cut out of the candidate that is being applied.
    pub(in crate::discovery::engine) fn note_hooks_held_back(&mut self) {
        let failures = self
            .hooks_held_back
            .map_or(1, |held| held.failures + u32::from(!held.counted));
        self.hooks_held_back = Some(HeldBackHooks {
            failures,
            counted: false,
            idle_ticks: 0,
        });
        self.note_plan_moved();
    }

    /// An attach tried every hook that a full rebuild derives and none lacked
    /// a descriptor, or the rebuild derives none any more.
    pub(in crate::discovery::engine) fn note_no_hook_held_back(&mut self) {
        self.hooks_held_back = None;
    }

    /// Hooks wait for a free descriptor.
    pub(in crate::discovery::engine) fn hooks_are_held_back(&self) -> bool {
        self.hooks_held_back.is_some()
    }

    /// Whether a tick without other work rebuilds the plan to try the hooks
    /// that wait for a free descriptor. Each failed attempt doubles the ticks
    /// until the next one, so a lasting shortage costs little.
    pub(in crate::discovery::engine) fn held_back_attempt_due(&mut self) -> bool {
        self.hooks_held_back.as_mut().is_some_and(|held| {
            held.idle_ticks += 1;
            held.is_due()
        })
    }

    /// The tick goes on to build its plan. A due attempt counts from here, so
    /// one that is refused before it attaches anything waits like the others.
    pub(in crate::discovery::engine) fn begin_held_back_attempt(&mut self) {
        if let Some(held) = self.hooks_held_back.as_mut().filter(|held| held.is_due()) {
            held.failures += 1;
            held.counted = true;
            held.idle_ticks = 0;
        }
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
            used_early: EarlyNotes::default(),
            never_hooked: EarlyNotes::default(),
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
            hooks_held_back: None,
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
