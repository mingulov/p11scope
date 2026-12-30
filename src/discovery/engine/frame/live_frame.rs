//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
        let whole = self
            .stage_timings
            .begin_whole(crate::attach::monotonic_ns());
        let result = work(self);
        self.stage_timings
            .end_whole(whole, crate::attach::monotonic_ns());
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
        self.file_owed_table_gaps();
        self.note_graph_inputs_mutated();
        self.count_unread_at_finish();
        self.name_last_look();
        self.name_owed_arm_scans();
        self.name_owed_arms();
        if self.intake.pending().is_empty() {
            return;
        }
        self.mark_live_loss("live discovery frame", UNFINISHED_DEFERRAL_LOSS);
        self.publish.fold_skips();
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
        if self.tick.all_cuts_redone() && self.none_waits() {
            self.withdraw_redone_cuts();
        }
        for record in self.tick.take_completed_deferrals() {
            self.view_table.withdraw_scan_skip(&record);
            self.publish.withdraw_skip(&record);
        }
        let views = self.view_table.views();
        if self.retire.doubts_answered(|doubted, admission| {
            views
                .iter()
                .find(|view| {
                    view.id() == doubted && view.view_admission().same_allocation(admission)
                })
                .is_some_and(|view| view.still_the_same() || view.original_exited() == Ok(true))
        }) {
            let [subject, reason] = UNCONFIRMED_STALE.map(String::from);
            let record = Skipped { subject, reason };
            self.view_table.withdraw_scan_skip(&record);
            self.publish.withdraw_skip(&record);
        }
        let mut records = Vec::new();
        // Processes that ended unseen have their own count.
        if self.none_waits() {
            records.extend(NEW_PROCESSES_DEFERRED.map(new_processes_deferred));
        }
        if self.all_unread_answered() {
            records.push(Skipped {
                subject: UNREADABLE_MEMBER_SUBJECT.into(),
                reason: UNREADABLE_MEMBER_REASON.into(),
            });
        }
        for record in records {
            self.cgroup.withdraw_base_skip(&record);
            self.view_table.withdraw_scan_skip(&record);
            self.publish.withdraw_skip(&record);
        }
    }
    /// Whether a frame may skip the inventory sweep: no queued work, no
    /// refresh request or request-free arm/getter debt, no staged facts,
    /// no staged file without hooks, and a sweep-driven scope (pid scope's
    /// per-tick sweep is the cheap generation authority). The `/proc`
    /// sweep itself is the only deferred work, bounded by the run loop's
    /// periodic forced full frame.
    pub(in crate::discovery::engine) fn discovery_shallow_idle(&self) -> bool {
        !matches!(self.inputs.scope(), Scope::Pid(_))
            && !self.retire.barrier_pending()
            && !self.retire.frame_owed()
            && self.intake.pending().is_empty()
            && !self.loader.scans_pending()
            && !self.loader.arm_scans_pending()
            && !self.tick.startup_deferral_waits()
            && self.retire.intents().is_empty()
            && self.retire.queued().is_empty()
            && self.retire.rejected_keys().is_empty()
            && self.retire.no_proven_removals()
            && !self.expected_exit.waiting()
            && self.leader_exit.pending().is_empty()
            && self.refresh_queue.is_empty()
            && !self.owes_request_free_pass()
            && self.publish.capture_facts().staged.is_none()
            && !self.publish.hooks_are_held_back()
            && self.learn.is_idle()
            && !self.a_rewritten_file_is_due()
            && self.unhooked_staged_files().is_empty()
    }
}
