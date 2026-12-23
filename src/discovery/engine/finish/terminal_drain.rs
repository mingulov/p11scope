//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/finish.rs

use super::*;

const NO_FINAL_LOOK: &str = "the terminal drain ended without its look at all processes; a process that started or ended shortly before may be missing from the report";

impl Engine {
    /// The capture was asked to run for `rest` from now on. A tick that is
    /// under way then begins no further scan and names what it left out.
    pub(crate) fn capture_ends_in(&mut self, rest: Option<std::time::Duration>) {
        let end = rest.zip(crate::attach::monotonic_ns()).map(|(rest, now)| {
            now.saturating_add(u64::try_from(rest.as_nanos()).unwrap_or(u64::MAX))
        });
        self.scheduler.end_capture_at(end);
    }

    /// The capture is over. Only the last part of its records is followed by a
    /// look at all processes, the one that the report is made from.
    fn begin_final_part(&mut self, more_follows: bool) {
        self.scheduler.end_capture_at(None);
        self.tick.note_final_drain(if more_follows {
            FinalDrain::MoreFollows
        } else {
            FinalDrain::LastPart
        });
    }

    /// The terminal drain ended, in whatever way. A report without the look
    /// at all processes says so: one that started or ended since the last
    /// live tick may be missing. Module-only never looks at processes.
    fn name_missing_final_look(&mut self) {
        if self.tick.missed_final_look() && !self.module_only_active() {
            self.mark_partial("terminal discovery drain", NO_FINAL_LOOK);
        }
    }

    /// Drains the detached discovery ring to an observed empty read. Every
    /// quantum is applied before collecting the next one, so each exact prefix
    /// remains accounted for and producer counters are refreshed per batch.
    pub fn drain_discovery_terminal(&mut self, session: &mut Session) -> Result<bool> {
        self.note_graph_inputs_mutated();
        self.drain_discovery_terminal_from(session)
    }

    /// Drains one discovery quantum after a failed producer detach. The exact
    /// prefix is applied without admitting new static or dynamic producers;
    /// any remaining records stay queued for bounded terminal evidence.
    /// Test-only since quiesce-then-publish detached after publication: the
    /// terminal drain takes the full or Q-bounded path instead.
    #[cfg(test)]
    pub(crate) fn drain_discovery_terminal_bounded_from(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let nested_budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let (records, malformed, failure) = match Self::collect_discovery_records_budgeted(
            session,
            &nested_budget,
            LIVE_DISCOVERY_DRAIN_QUANTUM,
        ) {
            Ok((records, malformed, _)) => (records, malformed, None),
            Err(error) => {
                let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                self.account_unvalidated_discovery(incomplete.unvalidated_records);
                (
                    incomplete.records,
                    incomplete.malformed,
                    Some(anyhow::Error::msg(incomplete.cause)),
                )
            }
        };
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        let outcome = self.apply_discovery_batch_with(
            session,
            records,
            malformed,
            false,
            false,
            &mut collect,
            None,
        )?;
        if let Some(failure) = failure {
            return Err(failure);
        }
        Ok(outcome.changed)
    }

    /// Drains the discovery ring to the producer `stop` position read at
    /// Q, in bounded quanta, applying each exact prefix without admitting
    /// producers. Sets `post_q_record` when the producer moved past `stop` —
    /// the post-Q invariant violation.
    pub(crate) fn drain_discovery_terminal_to_position(
        &mut self,
        session: &mut dyn EngineSession,
        stop: usize,
        post_q_record: &mut bool,
    ) -> Result<bool> {
        self.drain_discovery_terminal_to_position_observed(
            session,
            stop,
            post_q_record,
            &mut |_: &DiscoveryRecord| {},
            &mut |_: u64| {},
        )
    }

    /// The Q-bounded terminal drain with K0 tail observation: the outer
    /// Q-bounded records ride to the observer, as do the follow-up
    /// nested pulls. The outer malformed count rides too — the
    /// Q-bounded poll bypasses the PID tap, so the tail is its only
    /// witness — as does nested malformed.
    pub(crate) fn drain_discovery_terminal_to_position_observed<F, G>(
        &mut self,
        session: &mut dyn EngineSession,
        stop: usize,
        post_q_record: &mut bool,
        mut observe_record: F,
        mut observe_malformed: G,
    ) -> Result<bool>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        self.note_graph_inputs_mutated();
        let wall_start = crate::attach::monotonic_ns();
        let totals_before = self.stage_timings.totals_ns();
        self.tick.owe_final_look();
        let result = self.drain_discovery_terminal_to_position_inner(
            session,
            stop,
            post_q_record,
            &mut observe_record,
            &mut observe_malformed,
        );
        self.name_missing_final_look();
        self.span_terminal_overhead("terminal_q_overhead", wall_start, &totals_before);
        result
    }

    pub(in crate::discovery::engine) fn drain_discovery_terminal_to_position_inner<F, G>(
        &mut self,
        session: &mut dyn EngineSession,
        stop: usize,
        post_q_record: &mut bool,
        observe_record: &mut F,
        observe_malformed: &mut G,
    ) -> Result<bool>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        let mut changed = false;
        loop {
            // Bounded by the shared allowance: each quantum pulls staged
            // transfers (free) plus fresh room, one work quantum at most.
            // Pulling nothing with the Q unreached is the stuck state —
            // nothing staged to transfer, no room to read — recorded with
            // explicit unfinished evidence instead of spinning past it.
            let remaining = self.shared_allowance_remaining(session, 0);
            let staged_before = session.staged_discovery_len();
            let quantum = staged_before
                .saturating_add(remaining)
                .min(LIVE_DISCOVERY_DRAIN_QUANTUM);
            let (records, malformed, post_q, backlog) =
                session.collect_discovery_to_position(stop, quantum)?;
            *post_q_record |= post_q;
            for record in &records {
                observe_record(record);
            }
            if malformed > 0 {
                observe_malformed(malformed);
            }
            if backlog && records.is_empty() && malformed == 0 {
                debug_assert_eq!(quantum, 0, "only a zero quantum pulls nothing with backlog");
                self.note_terminal_capacity_backlog();
                return Ok(changed);
            }
            // Staged pops are credit transfers, not fresh acquisitions:
            // only ring reads consume the nested pulls' share.
            let transfers = staged_before.saturating_sub(session.staged_discovery_len());
            let fresh = records
                .len()
                .saturating_add(malformed as usize)
                .saturating_sub(transfers);
            let nested_budget = Cell::new(remaining.saturating_sub(fresh));
            let mut collect = |session: &mut dyn EngineSession| {
                Self::nested_pull_capped_observed(
                    session,
                    &nested_budget,
                    observe_record,
                    observe_malformed,
                )
            };
            self.begin_final_part(backlog);
            let outcome = self.apply_discovery_batch_with(
                &mut *session,
                records,
                malformed,
                false,
                false,
                &mut collect,
                None,
            )?;
            changed |= outcome.changed;
            if !backlog {
                self.settle_frame_deferrals_at_capture_end();
                return Ok(changed);
            }
        }
    }

    pub(crate) fn drain_discovery_terminal_from(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let wall_start = crate::attach::monotonic_ns();
        let totals_before = self.stage_timings.totals_ns();
        self.tick.owe_final_look();
        let result = self.drain_discovery_terminal_from_inner(session);
        self.name_missing_final_look();
        self.span_terminal_overhead("terminal_overhead", wall_start, &totals_before);
        result
    }

    pub(in crate::discovery::engine) fn drain_discovery_terminal_from_inner(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<bool> {
        let mut changed = false;
        loop {
            // Bounded by the shared allowance: staged transfers are free
            // and fresh reads share one budget per quantum. Pulling
            // nothing without observing empty is the stuck state —
            // nothing staged to transfer, no room to read — recorded with
            // explicit unfinished evidence instead of spinning past it.
            let remaining = self.shared_allowance_remaining(session, 0);
            let nested_budget = Cell::new(remaining);
            let (records, malformed, complete, failure) =
                match Self::collect_discovery_records_budgeted(
                    session,
                    &nested_budget,
                    LIVE_DISCOVERY_DRAIN_QUANTUM,
                ) {
                    Ok((records, malformed, true)) => (records, malformed, true, None),
                    Ok((records, malformed, false)) => (records, malformed, false, None),
                    Err(error) => {
                        let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                        self.account_unvalidated_discovery(incomplete.unvalidated_records);
                        (
                            incomplete.records,
                            incomplete.malformed,
                            true,
                            Some(anyhow::Error::msg(incomplete.cause)),
                        )
                    }
                };
            if !complete && records.is_empty() && malformed == 0 {
                self.note_terminal_capacity_backlog();
                return Ok(changed);
            }
            let mut collect =
                |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
            self.begin_final_part(!complete);
            let outcome = self.apply_discovery_batch_with(
                session,
                records,
                malformed,
                false,
                false,
                &mut collect,
                None,
            )?;
            changed |= outcome.changed;
            if let Some(failure) = failure {
                return Err(failure);
            }
            if complete {
                self.settle_frame_deferrals_at_capture_end();
                return Ok(changed);
            }
        }
    }

    /// Records the terminal dispatch's *exclusive* cleanup span: wall time
    /// minus the scan/pin/bind/plan/merge/projection/attach spans the
    /// terminal batches recorded inside it. Exclusive, so stages never
    /// overlap; the per-stage totals stay complete (terminal work included).
    pub(in crate::discovery::engine) fn span_terminal_overhead(
        &mut self,
        op: &'static str,
        wall_start: Option<u64>,
        totals_before: &[u64; crate::timing::STAGE_COUNT],
    ) {
        let wall = match (wall_start, crate::attach::monotonic_ns()) {
            (Some(start), Some(end)) => end.saturating_sub(start),
            _ => {
                self.stage_timings
                    .span_known(crate::timing::StageKind::Cleanup, op, None);
                return;
            }
        };
        let totals_after = self.stage_timings.totals_ns();
        let mut inner = 0u64;
        for (slot, before) in totals_before.iter().enumerate() {
            inner = inner.saturating_add(totals_after[slot].saturating_sub(*before));
        }
        self.stage_timings.span_known(
            crate::timing::StageKind::Cleanup,
            op,
            Some(wall.saturating_sub(inner)),
        );
    }
}
