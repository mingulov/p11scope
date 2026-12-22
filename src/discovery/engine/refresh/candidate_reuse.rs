//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/refresh.rs
//! Whether the engine state a tick's first candidate was built from still
//! stands, so that the first candidate can serve as the final one.

use super::*;

/// The committed state a candidate reads, taken after the first admission.
pub(super) struct CandidateInputState {
    plan: Option<plan::PlanFence>,
    facts: (u32, usize, usize, bool),
    /// The skip rows themselves: an upsert can replace a row's reason
    /// without changing their number.
    counters: (Vec<Skipped>, usize, usize),
}

impl CandidateInputState {
    pub(super) fn of(engine: &Engine) -> Self {
        Self {
            plan: plan::PlanFence::snapshot(engine.publish.plan()).ok(),
            facts: Self::facts(engine),
            counters: Self::counters(engine),
        }
    }

    pub(super) fn is_unchanged(&self, engine: &Engine) -> bool {
        self.plan
            .as_ref()
            .is_some_and(|fence| fence.check(engine.publish.plan()).is_ok())
            && self.facts == Self::facts(engine)
            && self.counters == Self::counters(engine)
    }

    /// The stable module numbers, the scan gaps and whether facts are staged.
    /// The facts revision is not an input: every scan advances it.
    fn facts(engine: &Engine) -> (u32, usize, usize, bool) {
        let facts = engine.publish.capture_facts();
        (
            facts.next_module_id,
            facts.module_ids.len(),
            facts.visible_history().scan_gap_tombstones.len(),
            facts.staged.is_none(),
        )
    }

    fn counters(engine: &Engine) -> (Vec<Skipped>, usize, usize) {
        (
            engine.publish.scan_counters().object_skips.clone(),
            engine.publish.scan_counters().corroboration.len(),
            engine.publish.scan_counters().manifest_fallbacks.len(),
        )
    }
}
