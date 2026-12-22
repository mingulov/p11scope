//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the apply path's test controls.

// The moved state struct uses the engine's imports.
#[allow(unused_imports)]
use super::*;

pub(super) struct ApplyTestKnobs {
    /// Test-only staging: file one typed deferral between the tick's
    /// First and Final candidate builds. Same shape, new counts: the
    /// row count is unchanged, so only a fence comparing rows (not
    /// lengths) sees it. The reuse twin arms this on both engines.
    #[cfg(test)]
    pub(super) restage_deferral_between_builds_for_test:
        Option<(String, skip_dedup::DeferralReason)>,
    /// Test-only one-shot: the next `apply_candidate` fails before any
    /// link mutation, driving the pass-containment path past it.
    #[cfg(test)]
    pub(super) fail_next_apply_for_test: bool,
    /// Replaces the injected apply failure's text when set (fail-closed
    /// coverage for unmarked apply errors).
    #[cfg(test)]
    pub(super) fail_next_apply_reason_for_test: Option<&'static str>,
    /// Test-only arm: every `apply_candidate` entry clones its candidate
    /// into `captured_candidates_for_test` before the currency check or
    /// any mutation, so tests observe discarded (refused) candidates.
    #[cfg(test)]
    pub(super) capture_candidates_for_test: bool,
    /// Test-only pre-mutation candidates, oldest first. Populated only
    /// while `capture_candidates_for_test` is armed.
    #[cfg(test)]
    pub(super) captured_candidates_for_test: Vec<CapturedCandidateForTest>,
    /// Test-only count of `inventory_candidate` calls, for the
    /// pass-containment twins below.
    #[cfg(test)]
    pub(super) inventory_candidate_calls_for_test: u64,
    /// Test-only one-shot: fail the Nth `inventory_candidate` call
    /// (1-based over the capture), driving the pass-containment path.
    #[cfg(test)]
    pub(super) fail_inventory_candidate_call_for_test: Option<u64>,
    /// Test-only persistent poison: every `inventory_candidate` whose
    /// refreshed or newly admitted inputs include this pid fails,
    /// modelling one process whose data breaks the whole-tick
    /// candidate. Stays armed until cleared.
    #[cfg(test)]
    pub(super) fail_candidate_with_pid_for_test: Option<u32>,
    /// Test-only persistent poison: like `fail_candidate_with_pid_for_test`
    /// but failing after the bind, modelling a newcomer whose build
    /// queues pending rejections and then breaks (plan extension can
    /// fail after the bind filled the pending set). Stays armed until
    /// cleared.
    #[cfg(test)]
    pub(super) fail_candidate_with_pid_after_bind_for_test: Option<u32>,
    /// Test-only: every full candidate rebuild fails (the unchanged-tick
    /// fast path is untouched), modelling committed reuse state that a
    /// fresh rebuild cannot use whatever the newcomers.
    #[cfg(test)]
    pub(super) fail_full_candidate_rebuild_for_test: bool,
}
