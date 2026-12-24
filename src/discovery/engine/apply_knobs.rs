//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! The apply path's test controls: this module is not in the shipped build.

use super::*;

pub(in crate::discovery::engine) struct ApplyTestKnobs {
    /// Test-only control for first-candidate reuse. Production always
    /// reuses a proved-identical First candidate; tests default to the
    /// full twin so candidate build-count pins keep their meaning, and
    /// the equivalence twins force either mode per engine (`None`
    /// follows the process-wide environment variable the gate reads).
    pub(crate) candidate_reuse_for_test: Option<bool>,
    /// Test-only loader-arm attempt outcomes, in attempt order (see
    /// [`ArmOutcomeRecord`]). Never in release bytes.
    pub(crate) arm_outcomes: Vec<ArmOutcomeRecord>,
    /// Test-only: force the post-ready initial-arming window to this many
    /// milliseconds. `None` measures the real clock. Scripted completions
    /// arm in microseconds, so the window twin pins a nonzero window
    /// through this seam instead of racing the clock.
    pub(crate) initial_arming_window_ms_for_test: Option<u64>,
    /// Test-only one-shot: the plan as the initial arming leaves it, for a
    /// library found while arming.
    pub(crate) initial_arming_finds_for_test: Option<plan::AttachPlan>,
    /// Test-only staging: file one typed deferral between the tick's
    /// First and Final candidate builds. Same shape, new counts: the
    /// row count is unchanged, so only a fence comparing rows (not
    /// lengths) sees it. The reuse twin arms this on both engines.
    pub(crate) restage_deferral_between_builds_for_test:
        Option<(String, skip_dedup::DeferralReason)>,
    /// Test-only one-shot: the next `apply_candidate` fails before any
    /// link mutation, driving the pass-containment path past it.
    pub(crate) fail_next_apply_for_test: bool,
    /// Kills and reaps this process when the next apply begins: it ends
    /// after the last check of the caller.
    pub(crate) end_pid_at_next_apply_for_test: Option<u32>,
    /// Nothing proves any more what became of this process, from the apply
    /// on that comes after this many others.
    pub(crate) lose_proof_at_apply_for_test: Option<(u32, usize)>,
    /// The kind and time of each record that was dispatched, in order.
    pub(crate) dispatched_for_test: Vec<(u8, u64)>,
    /// Replaces the injected apply failure's text when set (fail-closed
    /// coverage for unmarked apply errors).
    pub(crate) fail_next_apply_reason_for_test: Option<&'static str>,
    /// Test-only arm: every `apply_candidate` entry clones its candidate
    /// into `captured_candidates_for_test` before the currency check or
    /// any mutation, so tests observe discarded (refused) candidates.
    pub(crate) capture_candidates_for_test: bool,
    /// Test-only pre-mutation candidates, oldest first. Populated only
    /// while `capture_candidates_for_test` is armed.
    pub(crate) captured_candidates_for_test: Vec<CapturedCandidateForTest>,
    /// Test-only count of `inventory_candidate` calls, for the
    /// pass-containment twins below.
    pub(crate) inventory_candidate_calls_for_test: u64,
    /// Test-only one-shot: fail the Nth `inventory_candidate` call
    /// (1-based over the capture), driving the pass-containment path.
    pub(crate) fail_inventory_candidate_call_for_test: Option<u64>,
    /// Test-only persistent poison: every `inventory_candidate` whose
    /// refreshed or newly admitted inputs include this pid fails,
    /// modelling one process whose data breaks the whole-tick
    /// candidate. Stays armed until cleared.
    pub(crate) fail_candidate_with_pid_for_test: Option<u32>,
    /// Test-only persistent poison: like `fail_candidate_with_pid_for_test`
    /// but failing after the bind, modelling a newcomer whose build
    /// queues pending rejections and then breaks (plan extension can
    /// fail after the bind filled the pending set). Stays armed until
    /// cleared.
    pub(crate) fail_candidate_with_pid_after_bind_for_test: Option<u32>,
    /// Test-only: every full candidate rebuild fails (the unchanged-tick
    /// fast path is untouched), modelling committed reuse state that a
    /// fresh rebuild cannot use whatever the newcomers.
    pub(crate) fail_full_candidate_rebuild_for_test: bool,
}

impl ApplyTestKnobs {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            candidate_reuse_for_test: None,
            arm_outcomes: Vec::new(),
            initial_arming_window_ms_for_test: None,
            initial_arming_finds_for_test: None,
            restage_deferral_between_builds_for_test: None,
            fail_next_apply_for_test: false,
            end_pid_at_next_apply_for_test: None,
            lose_proof_at_apply_for_test: None,
            dispatched_for_test: Vec::new(),
            fail_next_apply_reason_for_test: None,
            capture_candidates_for_test: false,
            captured_candidates_for_test: Vec::new(),
            inventory_candidate_calls_for_test: 0,
            fail_inventory_candidate_call_for_test: None,
            fail_candidate_with_pid_for_test: None,
            fail_candidate_with_pid_after_bind_for_test: None,
            fail_full_candidate_rebuild_for_test: false,
        }
    }
}
