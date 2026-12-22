//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/records.rs

use super::*;

impl Engine {
    /// A framed discovery pass: the ring always drains, and any records,
    /// malformed items, queued work, or pid scope upgrades to the full
    /// pass same-frame — loader events are never delayed. Only a quiet
    /// sweep-driven frame skips the inventory, unless `force_full`
    /// (the run loop's periodic full frame) says otherwise.
    pub fn drain_discovery_shallow(
        &mut self,
        session: &mut Session,
        force_full: bool,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        self.drain_discovery_shallow_from(session, force_full)
    }
    pub(crate) fn drain_discovery_shallow_from(
        &mut self,
        session: &mut dyn EngineSession,
        force_full: bool,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let (records, malformed, _fresh_blocked) = self.collect_frame_discovery(session)?;
        if force_full || !records.is_empty() || malformed != 0 || !self.discovery_shallow_idle() {
            return self.with_live_frame(|engine| {
                engine.apply_discovery_batch(session, records, malformed)
            });
        }
        Ok(false)
    }

    /// Applies discovery records staged during stop-gate quiescence: the
    /// exact prefix, without admitting new producers. Follow-up collects
    /// drain the ring as today; anything they take is pre-Q (or the
    /// terminal Q-drain flags it).
    pub(crate) fn apply_quiesced_discovery(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
    ) -> Result<bool> {
        self.apply_quiesced_discovery_observed(
            session,
            records,
            malformed,
            &mut |_: &DiscoveryRecord| {},
            &mut |_: u64| {},
        )
    }

    /// The quiesced apply with K0 tail observation: the follow-up
    /// nested pulls ride to the observer (the staged prefix is the
    /// caller's — it already holds those records).
    pub(crate) fn apply_quiesced_discovery_observed<F, G>(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        mut observe_record: F,
        mut observe_malformed: G,
    ) -> Result<bool>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        self.note_graph_inputs_mutated();
        let nested_budget =
            Cell::new(self.shared_allowance_remaining(
                session,
                records.len().saturating_add(malformed as usize),
            ));
        let mut collect = |session: &mut dyn EngineSession| {
            Self::nested_pull_capped_observed(
                session,
                &nested_budget,
                &mut observe_record,
                &mut observe_malformed,
            )
        };
        Ok(self
            .apply_discovery_batch_with(
                session,
                records,
                malformed,
                false,
                false,
                &mut collect,
                None,
            )?
            .changed)
    }

    /// A quantum stop is backlog, not failure: the exact prefix is applied now
    /// and the rest stays on the ring for the next tick, which the run loop's
    /// duration/signal checks precede. Overflow in between is the producer's
    /// `ring_loss`, read with every batch.
    pub(crate) fn drain_discovery_from(&mut self, session: &mut dyn EngineSession) -> Result<bool> {
        self.note_graph_inputs_mutated();
        let (records, malformed, _fresh_blocked) = self.collect_frame_discovery(session)?;
        self.with_live_frame(|engine| engine.apply_discovery_batch(session, records, malformed))
    }

    /// One nested pull through the shared allowance: at most one work
    /// quantum and never past `budget`, which the caller seeds from
    /// `shared_allowance_remaining` and every nested pull consumes from.
    /// An empty observation is genuine (the pull reached the queue end);
    /// a quantum stop with allowance left is backlog; an allowance stop
    /// is capacity-blocked. All three keep their exact prefix; none is
    /// ever complete evidence.
    pub(in crate::discovery::engine) fn nested_pull_capped(
        session: &mut dyn EngineSession,
        budget: &Cell<usize>,
    ) -> Result<(Vec<DiscoveryRecord>, u64)> {
        match Self::collect_discovery_records_budgeted(
            session,
            budget,
            LIVE_DISCOVERY_DRAIN_QUANTUM,
        ) {
            Ok((records, malformed, true)) => Ok((records, malformed)),
            Ok((records, malformed, false)) => {
                // A full quantum with more pullable (budget or staged
                // transfers left) is backlog; anything else stopped at
                // the allowance with the queue not observed empty.
                let pulled_full_quantum = records.len().saturating_add(malformed as usize)
                    >= LIVE_DISCOVERY_DRAIN_QUANTUM;
                if pulled_full_quantum && (budget.get() > 0 || session.staged_discovery_len() > 0) {
                    Err(IncompleteTerminalDrain::backlog(records, malformed).into())
                } else {
                    Err(IncompleteTerminalDrain::capacity_blocked(records, malformed, 0).into())
                }
            }
            Err(error) => Err(error),
        }
    }

    /// One nested pull with K0 tail observation: the pulled records and
    /// malformed count ride to the observer before the caller sees them.
    /// Err prefixes (backlog/capacity/failure) are observed too — they
    /// are already off the ring — then re-wrapped unchanged.
    pub(in crate::discovery::engine) fn nested_pull_capped_observed<F, G>(
        session: &mut dyn EngineSession,
        budget: &Cell<usize>,
        observe_record: &mut F,
        observe_malformed: &mut G,
    ) -> Result<(Vec<DiscoveryRecord>, u64)>
    where
        F: FnMut(&DiscoveryRecord),
        G: FnMut(u64),
    {
        match Self::nested_pull_capped(session, budget) {
            Ok((records, malformed)) => {
                for record in &records {
                    observe_record(record);
                }
                if malformed > 0 {
                    observe_malformed(malformed);
                }
                Ok((records, malformed))
            }
            Err(error) => match error.downcast::<IncompleteTerminalDrain>() {
                Ok(incomplete) => {
                    for record in &incomplete.records {
                        observe_record(record);
                    }
                    if incomplete.malformed > 0 {
                        observe_malformed(incomplete.malformed);
                    }
                    Err(anyhow::Error::new(incomplete))
                }
                Err(error) => Err(error),
            },
        }
    }

    /// One between-frames backlog opportunity: at most one 256-item
    /// ordinary dispatch quantum from the retained FIFO (pending first,
    /// then staged transfers plus fresh room) or one selected
    /// pressure-service transaction. A backlog pass never rearms or
    /// claims an owned pause, never touches the frame clock or counter,
    /// never reads aggregate maps or renders, and never runs an ordinary
    /// whole-scope tick. It reuses the frame's 200 ms work budget and
    /// checkpoints, scoped to the opportunity.
    /// Restore records at the head of the pending FIFO in their original
    /// order with one bulk move instead of one front insertion per record
    /// (each insertion memmoves the whole queue).
    pub(in crate::discovery::engine) fn prepend_pending_records(
        &mut self,
        front: Vec<QueuedDiscoveryRecord>,
    ) {
        prepend_queued_records(&mut self.intake.pending_discovery_records, front);
    }
    pub(crate) fn apply_discovery_batch(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
    ) -> Result<bool> {
        self.note_graph_inputs_mutated();
        // Every nested pull in this batch shares one budget seeded from
        // the shared allowance beside the batch-local records.
        let nested_budget =
            Cell::new(self.shared_allowance_remaining(
                session,
                records.len().saturating_add(malformed as usize),
            ));
        let mut collect =
            |session: &mut dyn EngineSession| Self::nested_pull_capped(session, &nested_budget);
        self.apply_discovery_batch_with(
            session,
            records,
            malformed,
            true,
            false,
            &mut collect,
            None,
        )
        .map(|outcome| outcome.changed)
    }
}
