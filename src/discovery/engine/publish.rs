//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of what the capture has published.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(super) struct PublishState {
    /// Test-only: named/held rebuilds skipped because the committed
    /// candidate carried its rows unchanged, cumulative per engine.
    #[cfg(test)]
    pub(super) held_refresh_skipped_for_test: u64,
    /// Whether the committed plan, modules, pins and evidence equal what a
    /// full rebuild would produce, as verified by comparison at the last
    /// commit. The rebuild reads committed-plan reuse state, so a commit can
    /// move it and the next rebuild may differ; only a commit whose
    /// candidate compares equal establishes this, and every direct write,
    /// loader-context mutation, cached or hand-built commit, withdrawal or
    /// withholding clears it. The unchanged-tick fast path runs only while
    /// it holds.
    pub(super) plan_rebuild_stable: bool,
    pub(super) counter_snapshot: CounterSnapshot,
    /// Publication-input revision: bumped on every live-batch mutation of
    /// plan, pins, modules, corroboration, fallback, skips or scan time.
    pub(super) facts_revision: u64,
    /// The revision whose complete facts were successfully projected publicly.
    /// A staged merge is private and cannot advance this marker.
    pub(super) published_facts_revision: u64,
    /// One stationary full loader transaction's exact pre-projection plan.
    /// Historical public surfaces can differ, so the projected plan is not
    /// a substitute for the next unchanged planner result.
    pub(super) loader_plan_cache: Option<LoaderPlanCache>,
    /// Batch-tail publications executed (counter, not timing: the B1 proof).
    pub(super) tail_publishes: u64,
    /// Batch-tail publications skipped as provably redundant (same proof).
    pub(super) tail_skips: u64,
    /// Test-only one-shot: the next live-candidate build fails, modelling
    /// an internal candidate-construction failure inside per-process work.
    /// Consumed on use. Drives observer-wide fatal coverage: the failure
    /// must stay typed fatal, never degrade to a per-process gap.
    #[cfg(test)]
    pub(super) fail_next_live_candidate_for_test: bool,
    /// Replaces the injected candidate failure's text when set (fail-closed
    /// coverage for unmarked build errors).
    #[cfg(test)]
    pub(super) fail_next_live_candidate_reason_for_test: Option<&'static str>,
}
