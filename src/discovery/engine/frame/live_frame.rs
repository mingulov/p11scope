//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/frame.rs

use super::*;

impl Engine {
    /// Books one frame's deferral once (F4). Deferred work is delayed, never
    /// dropped, so it is scheduling evidence, not a loss; a provider it names
    /// is attached a frame later, which its causal timing measures.
    pub(in crate::discovery::engine) fn note_frame_deferral(&mut self) {
        if !self.frame.frame_deferred {
            self.frame.frame_deferred = true;
            self.frame.frame_deferrals = self.frame.frame_deferrals.saturating_add(1);
        }
    }
    /// Runs one live discovery frame under its work budget (H-1).
    pub(in crate::discovery::engine) fn with_live_frame<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        // A nested actual live scope reuses its existing allowance. The trace
        // wrapper alone never activates ordinary discovery or pause deferral.
        if self.trace.trace_active.is_some() && self.frame.frame_deadline_ns.is_some() {
            return work(self);
        }
        let prior_deadline = self.frame.frame_deadline_ns;
        let prior_deferred = self.frame.frame_deferred;
        // Preserve the ordinary disabled clock-failure policy.
        self.frame.frame_deadline_ns =
            Some(self.trace.trace_frame_deadline_ns.unwrap_or_else(|| {
                crate::attach::monotonic_ns().map_or(u64::MAX, |now| {
                    now.saturating_add(self.frame.frame_work_budget_ns)
                })
            }));
        self.frame.frame_deferred = false;
        let result = work(self);
        self.frame.frame_deadline_ns = prior_deadline;
        self.frame.frame_deferred = prior_deferred;
        result
    }
    /// Called when the terminal drain is done: deferred records it still
    /// left undispatched are the one deferral that is a loss (F4). The
    /// end-of-run newcomer sweep runs first, so a pending birth gaps even
    /// when no deferral is owed.
    pub(crate) fn settle_frame_deferrals_at_capture_end(&mut self) {
        let unreturned: Vec<_> = self.getter.getter_unreturned.iter().copied().collect();
        for view in unreturned {
            self.note_getter_unreturned(view);
        }
        self.name_unpaid_skip_debt_at_capture_end();
        self.note_graph_inputs_mutated();
        self.close_remaining_newcomer_gaps_at_finish();
        self.loader.pending_loader_arm_scans.clear();
        if self.pending_discovery_records.is_empty() {
            return;
        }
        self.mark_live_loss("live discovery frame", UNFINISHED_DEFERRAL_LOSS);
        record_object_skips(
            &mut self.plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
    }
    /// Installs one ring triple when the produced snapshot advances, or
    /// retains the entire prior triple when any produced cell regresses.
    /// Returns whether the snapshot was accepted; callers file the
    /// rejection on their own path (live folds it, the seal files it).
    pub(in crate::discovery::engine) fn stash_ring_reading(
        &mut self,
        produced: ProducedSnapshot,
        consumed: crate::ring_accounting::RingConsumed,
        positions: crate::ring_accounting::RingPositions,
    ) -> bool {
        if !self.frame.produced.replace_with(produced) {
            return false;
        }
        self.frame.ring_consumed = consumed;
        self.frame.ring_positions = positions;
        true
    }
    /// The stashed ring triple as raw cross-check inputs: kernel
    /// submitted totals plus userspace consumed totals and queued
    /// remainders derived from ring positions. Shared by
    /// [`Self::capture_facts`] and the terminal skew probe so both read
    /// the same account.
    pub(in crate::discovery::engine) fn stashed_ring_readings(
        &self,
    ) -> crate::ring_accounting::RingReadings {
        crate::ring_accounting::RingReadings {
            discovery: crate::ring_accounting::RingReading {
                produced: self.frame.produced.discovery,
                consumed: self.frame.ring_consumed.discovery,
                dropped: self.publish.counter_snapshot.ring_loss,
                queued: self.frame.ring_positions.discovery.and_then(|positions| {
                    crate::ring_accounting::queued_records(
                        positions,
                        Some(crate::ring_accounting::DISCOVERY_RING_RECORD_BYTES),
                    )
                }),
            },
            events: crate::ring_accounting::RingReading {
                produced: self.frame.produced.events,
                consumed: self.frame.ring_consumed.events,
                // The EVENTS reserve-failure total lives in kernel
                // evidence, which the report merges (see
                // `evidence_for`); the engine never sees it.
                dropped: 0,
                queued: self
                    .frame
                    .ring_positions
                    .events
                    .and_then(|positions| crate::ring_accounting::queued_records(positions, None)),
            },
        }
    }
    /// Capture end: a tick-quantum deferral whose every deferred pid was
    /// rescanned later postponed work that then completed, so its records
    /// are withdrawn. Any view still owed keeps every record.
    pub(crate) fn withdraw_completed_quantum_deferrals(&mut self) {
        if self.tick.quantum_deferral_unsettled || !self.tick.quantum_deferred_views.is_empty() {
            return;
        }
        for record in std::mem::take(&mut self.tick.quantum_deferral_records) {
            self.counters.object_skips.retain(|skip| *skip != record);
            self.plan.skipped.retain(|skip| *skip != record);
            for input in self.scan_inputs.values_mut() {
                input.counters.object_skips.retain(|skip| *skip != record);
            }
            self.capture_facts
                .visible_history_mut()
                .losses
                .remove(&scan_gap_key(&record));
        }
    }
    /// Whether a frame may skip the inventory sweep: no queued work, no
    /// refresh request or request-free arm/getter debt, no staged facts,
    /// and a sweep-driven scope (pid scope's per-tick sweep is the cheap
    /// generation authority). The `/proc` sweep itself is the only
    /// deferred work, bounded by the run loop's periodic forced full frame.
    pub(in crate::discovery::engine) fn discovery_shallow_idle(&self) -> bool {
        !matches!(self.scope, Scope::Pid(_))
            && self.retire.pending_global_retirement.is_none()
            && !self.retire.global_retirement_frame_owed
            && self.pending_discovery_records.is_empty()
            && self.loader.pending_loader_scans.is_empty()
            && self.retire.retirement_intents.is_empty()
            && self.retire.pending_retirements.is_empty()
            && self.retire.pending_rejected_keys.is_empty()
            && self.retire.ready_expected_removals.is_empty()
            && self.expected_exit.expected_target_exit_pending.is_none()
            && self.leader_exit.pending_leader_exit_views.is_empty()
            && self.refresh_queue.is_empty()
            && !self.owes_request_free_pass()
            && self.capture_facts.staged.is_none()
            && !self.learn.learned_unapplied
            && self.learn.pending_learned.is_empty()
    }
}
