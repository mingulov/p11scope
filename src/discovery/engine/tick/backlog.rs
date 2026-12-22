//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/tick.rs

use super::*;

impl Engine {
    /// Takes the frame's fresh-blocked flag for the scheduler: a set flag
    /// schedules backlog service instead of a full sleep, then clears.
    pub(crate) fn take_frame_fresh_blocked(&mut self) -> bool {
        std::mem::replace(&mut self.frame.frame_fresh_blocked, false)
    }

    /// Notes the current held occupancy (pending plus terminal plus the
    /// batch's in-flight records) into the diagnostic high-water mark.
    pub(in crate::discovery::engine) fn note_discovery_held_high_water(
        &mut self,
        in_flight: usize,
    ) {
        let held = self.discovery_held_len().saturating_add(in_flight);
        self.frame.discovery_held_high_water = self.frame.discovery_held_high_water.max(held);
    }

    pub(crate) fn service_backlog_quantum(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<BacklogOutcome> {
        self.note_graph_inputs_mutated();
        self.with_live_frame(|engine| engine.service_backlog_quantum_inner(session))
    }

    pub(in crate::discovery::engine) fn service_backlog_quantum_inner(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<BacklogOutcome> {
        if self.module_only_active() {
            // Module-only backlog service is a quiet no-op: nothing is
            // pulled, dispatched or scanned between frames. The next
            // frame batch drains and drops whatever staged instead.
            return Ok(BacklogOutcome {
                changed: false,
                progressed: false,
                pending: false,
            });
        }
        // The backlog quantum owns its pass budget like a batch: its record
        // dispatch scans loader views, so a quantum after a spent tick files
        // false loud gaps without this reset.
        self.begin_teardown_pass();
        if self.retire.pending_global_retirement.is_some()
            || self.retire.global_retirement_frame_owed
        {
            // Deferring mutation does not defer absolute producer-loss reads.
            self.update_counter_snapshot(session)?;
            let outcome = self
                .poll_global_retirement_barrier(session)
                .map(|(_, outcome)| outcome)
                .unwrap_or(BacklogOutcome {
                    changed: false,
                    progressed: false,
                    pending: true,
                });
            self.publish_batch_tail(false)?;
            return Ok(outcome);
        }
        let passes_before = self.pressure.pressure_service_passes;
        let staged_before = session.staged_discovery_len();
        let retained_before = self
            .pending_discovery_records
            .len()
            .saturating_add(staged_before);
        // The frame's fresh-blocked latch is one backlog opportunity, not
        // a standing order: take it now so a later pending check reads
        // the queues, and the pass below re-latches nothing. A pass that
        // re-armed on every non-empty pull would zero-sleep against a
        // sustained producer instead of returning to the readiness wait.
        let fresh_was_blocked = self.take_frame_fresh_blocked();
        // Retained FIFO first: pending records, then staged transfers
        // plus fresh room. Nothing to do is a quiet outcome, not work.
        if !fresh_was_blocked
            && !self.pressure.pressure_rotation_pending
            && self.pending_discovery_records.is_empty()
            && staged_before == 0
        {
            return Ok(BacklogOutcome {
                changed: false,
                progressed: false,
                pending: false,
            });
        }
        let mut malformed = 0u64;
        // Work charges accrue only at an item's first accounting boundary:
        // a pending-take replay was charged by its original batch, so only
        // a fresh pull (staged transfers plus new ring reads, neither
        // charged before) charges here.
        let mut fresh_records = 0usize;
        let queued: Vec<QueuedDiscoveryRecord> = if self.pending_discovery_records.is_empty() {
            // Staged transfers plus fresh room: staged pops move their
            // permits without reserving, and only fresh ring reads
            // consume the shared allowance. A latch-only pass pulls
            // fresh room the frame could not reach; an empty pull is a
            // quiet pass, not a re-latch.
            let budget = Cell::new(self.shared_allowance_remaining(session, 0));
            // Never-stop: a transport failure applies the pulled prefix
            // with a gap instead of aborting the backlog pass.
            let (pulled, pulled_malformed) = match Self::collect_discovery_records_budgeted(
                session,
                &budget,
                LIVE_DISCOVERY_DRAIN_QUANTUM,
            ) {
                Ok((pulled, pulled_malformed, _)) => (pulled, pulled_malformed),
                Err(error) => {
                    let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                    let pulled = incomplete.records;
                    let pulled_malformed = incomplete.malformed;
                    self.mark_deferral(
                        "live discovery transport",
                        skip_dedup::DeferralReason::TransportUnavailable {
                            records: pulled.len(),
                            malformed: pulled_malformed,
                        },
                    );
                    (pulled, pulled_malformed)
                }
            };
            malformed = pulled_malformed;
            fresh_records = pulled.len();
            pulled
                .into_iter()
                .map(|record| QueuedDiscoveryRecord {
                    record,
                    terminal_owner: None,
                    terminal_exports: Vec::new(),
                })
                .collect()
        } else {
            let take = self
                .pending_discovery_records
                .len()
                .min(LIVE_DISCOVERY_DRAIN_QUANTUM);
            self.pending_discovery_records.drain(..take).collect()
        };
        self.charge_discovery_drain(fresh_records, malformed);
        // A backlog pass is never pause-owned: nothing here was handed to
        // a pause stop, and no stale pause-held set survives into it.
        self.frame.held_records = BTreeSet::new();
        self.record_malformed_discovery(malformed);
        let rest_len = self.pending_discovery_records.len();
        let mut queued = match begin_discovery_batch(queued, self.update_counter_snapshot(session))
        {
            Ok(records) => records,
            Err((error, records)) => {
                // Counter authority failed: the quantum waits at the head
                // of the queue, in order, for the next opportunity.
                self.prepend_pending_records(records);
                return Err(error);
            }
        };
        let retained_pids: BTreeSet<_> = self.views.iter().map(ProcessView::pid).collect();
        self.prune_group_last_records(&retained_pids);
        self.note_session_probe_scope(session);
        // hg#2: seed the full in-hand vec before the extraction below
        // splits it; inline retained-pid exits never join the deferred
        // subset, so seeding after the split would miss them.
        self.preseed_exit_order_ledger(&queued);
        let mut deferred_exits = Vec::new();
        if self.admits_generations() {
            deferred_exits.extend(queued.extract_if(.., |queued| {
                let record = &queued.record;
                // 6.14 Option A: kind 7 defers like kind 6, so
                // admission and coalescing see it in the same pass.
                matches!(
                    record.kind,
                    DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
                ) && !retained_pids.contains(&((record.pid_tgid >> 32) as u32))
            }));
        }
        // The deferred exits above stay owned beside the queue while the
        // nested pulls run: they count against the budget they share.
        let nested_budget = Cell::new(self.shared_allowance_remaining(
            session,
            queued.len().saturating_add(deferred_exits.len()),
        ));
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        let mut additions_allowed = true;
        let mut closure = PauseClosure::new(malformed == 0);
        let mut pending_views = PendingViewRetirements::new();
        let leader_exit_assessments = self.leader_exit.pending_leader_exit_views.clone();
        self.settle_leader_exit_assessments(
            &leader_exit_assessments,
            &mut pending_views,
            &mut additions_allowed,
            &mut closure,
        );
        let mut changed = self.process_discovery_records(
            session,
            &mut queued,
            &mut pending_views,
            &mut additions_allowed,
            &mut collect,
            &mut closure,
        )?;
        // Leftovers rejoin ahead of the unserviced rest (they were pulled
        // earlier), except behind a held prefix the rotation restores
        // below: the diverted stash stays adjacent to its parked prefix
        // (episode atomicity, as in frames) with the rest after it.
        let mut front_inserted = 0usize;
        if self.pressure.pressure_service_passes != passes_before {
            // One selected transaction per opportunity: the deferred tail
            // waits for the next one instead of running a second pass.
            queued.extend(deferred_exits);
            if self.pressure.pressure_rotation_pending || self.frame.frame_deferred {
                self.pending_discovery_records.extend(queued);
            } else {
                front_inserted = queued.len();
                self.prepend_pending_records(queued);
            }
        } else {
            queued.extend(deferred_exits);
            if !queued.is_empty() {
                changed |= self.process_discovery_records(
                    session,
                    &mut queued,
                    &mut pending_views,
                    &mut additions_allowed,
                    &mut collect,
                    &mut closure,
                )?;
            }
            front_inserted = queued.len();
            self.prepend_pending_records(queued);
        }
        // A re-park or a frame deferral appended behind the rest of the
        // queue; restore FIFO order with the held prefix first.
        if self.pressure.pressure_rotation_pending
            || self.frame.frame_deferred
            || self.retire.pending_global_retirement.is_some()
        {
            let mut held = self
                .pending_discovery_records
                .split_off(rest_len.saturating_add(front_inserted));
            held.extend(std::mem::take(&mut self.pending_discovery_records));
            self.pending_discovery_records = held;
        }
        // Publish exactly like a frame batch: an accepted plan change
        // resyncs consumers synchronously; a quiet pass only bumps the
        // tail-skip counter. Retirement intents queued above persist in
        // engine state for the next frame's ordinary tick — the pass
        // yields instead of running it.
        self.publish_batch_tail(changed)?;
        // Forward movement only: fresh acquisition, retained shrinkage
        // through dispatch, a selected attempt, or a state change. A take
        // or pull shed back whole shrinks nothing and acquires nothing
        // settled, so it correctly reports no progress.
        let retained_after = self
            .pending_discovery_records
            .len()
            .saturating_add(session.staged_discovery_len());
        let progressed = changed
            || self.pressure.pressure_service_passes != passes_before
            || fresh_records != 0
            || malformed != 0
            || retained_after < retained_before;
        Ok(BacklogOutcome {
            changed,
            progressed,
            pending: self.discovery_backlog_pending(session.staged_discovery_len()),
        })
    }
}
