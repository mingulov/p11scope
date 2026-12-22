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
        if self.trace.is_active() && self.frame.frame_deadline_ns.is_some() {
            return work(self);
        }
        let prior_deadline = self.frame.frame_deadline_ns;
        let prior_deferred = self.frame.frame_deferred;
        // Preserve the ordinary disabled clock-failure policy.
        self.frame.frame_deadline_ns = Some(self.trace.frame_deadline().unwrap_or_else(|| {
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
        for view in self.getter.unreturned() {
            self.note_getter_unreturned(view);
        }
        self.name_unpaid_skip_debt_at_capture_end();
        self.note_graph_inputs_mutated();
        self.close_remaining_newcomer_gaps_at_finish();
        self.loader.clear_arm_scans();
        if self.intake.pending_discovery_records.is_empty() {
            return;
        }
        self.mark_live_loss("live discovery frame", UNFINISHED_DEFERRAL_LOSS);
        record_object_skips(
            &mut self.publish.plan,
            &self.publish.counters.object_skips,
            &mut self
                .publish
                .capture_facts
                .visible_history_mut()
                .scan_gap_tombstones,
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
                dropped: self.publish.counters().ring_loss,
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
        for record in self.tick.take_completed_deferrals() {
            self.publish
                .counters
                .object_skips
                .retain(|skip| *skip != record);
            self.publish.plan.skipped.retain(|skip| *skip != record);
            for input in self.view_table.scan_inputs.values_mut() {
                input.counters.object_skips.retain(|skip| *skip != record);
            }
            self.publish
                .capture_facts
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
        !matches!(self.inputs.scope, Scope::Pid(_))
            && !self.retire.barrier_pending()
            && !self.retire.frame_owed()
            && self.intake.pending_discovery_records.is_empty()
            && !self.loader.scans_pending()
            && self.retire.intents().is_empty()
            && self.retire.queued().is_empty()
            && self.retire.rejected_keys().is_empty()
            && self.retire.no_proven_removals()
            && !self.expected_exit.waiting()
            && self.leader_exit.pending().is_empty()
            && self.refresh_queue.is_empty()
            && !self.owes_request_free_pass()
            && self.publish.capture_facts.staged.is_none()
            && self.learn.is_idle()
    }
}
