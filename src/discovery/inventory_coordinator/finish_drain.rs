//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// The collected-Finish drain: its last progress answer and the promotion route.
    pub(crate) struct FinishDrain {
        /// Whether the last collected-Finish service call progressed the
        /// Engine. The Joint discovery loop reads it to distinguish graph
        /// progress without records from an idle credit.
        collected_finish_progressed: bool,
        /// Promotion Finish (OD-11): drain and discard instead of servicing the
        /// shared Engine. Set for exactly one coordinator before its Finish.
        promotion_finish: bool,
        /// Records discarded by the promotion route (diagnostics).
        promotion_records_discarded: u64,
        /// Calls into `service_collected_finish_records_with` (test count).
        #[cfg(test)]
        engine_collected_finish_calls: u64,
    }
}

impl FinishDrain {
    pub(crate) fn new() -> Self {
        Self {
            collected_finish_progressed: false,
            promotion_finish: false,
            promotion_records_discarded: 0,
            #[cfg(test)]
            engine_collected_finish_calls: 0,
        }
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Fixture transport replacement only: processing still uses this
    /// coordinator's actual Engine and its original retained queue.
    #[cfg(test)]
    pub(crate) fn service_collected_finish_discovery<S: crate::events::BoundedRecordSource>(
        &mut self,
        q: &crate::attach::CollectedFinishQ,
        producers: &crate::attach::SessionDrainProducers,
        discovery: &mut crate::events::DiscoveryDrain<S>,
        staged: &mut crate::attach::DiscoveryStage,
        work: usize,
    ) -> Result<
        crate::inventory_semantics::LaneDrainOutcome,
        crate::inventory_semantics::SemanticRefusal,
    > {
        use crate::inventory_semantics::{LaneDrainOutcome, SemanticRefusal};
        if !q.matches_discovery_drain(producers, discovery) {
            return Err(SemanticRefusal::Unavailable);
        }
        let positions = crate::events::discovery_drain_positions(discovery);
        if positions.producer != q.discovery_stop() || positions.consumer > q.discovery_stop() {
            return Err(SemanticRefusal::Unavailable);
        }
        if work == 0 {
            self.finish_drain.collected_finish_progressed = false;
            return Ok(LaneDrainOutcome {
                backlog: positions.consumer != q.discovery_stop()
                    || self.engine.collected_finish_backlog_pending(staged.len()),
                ..Default::default()
            });
        }
        if self.finish_drain.promotion_finish {
            // OD-11: a promotion Finish drains to Q and drops the records
            // without entering the shared Engine (today's classic promotion
            // drain). No records, assessment, graph or actions; post_q still
            // fails.
            let quantum = work.min(crate::discovery::engine::GRAPH_STRIDE);
            let (records, malformed, post_q, ring_pending) =
                crate::attach::collect_staged_discovery_to_position(
                    staged,
                    discovery,
                    q.discovery_stop(),
                    quantum,
                )
                .map_err(|_| SemanticRefusal::Unavailable)?;
            let drained = records.len() as u64 + malformed;
            self.engine
                .note_dropped_discovery_intake(records.len(), malformed);
            drop(records);
            self.finish_drain.promotion_records_discarded = self
                .finish_drain
                .promotion_records_discarded
                .saturating_add(drained);
            self.finish_drain.collected_finish_progressed = drained > 0;
            let after = crate::events::discovery_drain_positions(discovery);
            return Ok(LaneDrainOutcome {
                records: drained,
                post_q: post_q
                    || after.producer != q.discovery_stop()
                    || after.consumer > q.discovery_stop(),
                backlog: ring_pending || staged.len() != 0 || after.consumer != q.discovery_stop(),
                failed: false,
            });
        }
        let held = self.engine.discovery_held_len();
        // One transfer avoids losing a partially collected Vec if a later
        // BUSY/error is encountered; subsequent originals retain their cursor.
        let quantum = work
            .min(1)
            .min(crate::attach::DiscoveryStage::CAPACITY.saturating_sub(held));
        let (records, malformed, post_q, ring_pending) =
            if self.engine.collected_finish_transport_blocked() {
                (
                    Vec::new(),
                    0,
                    false,
                    positions.consumer != q.discovery_stop() || staged.len() != 0,
                )
            } else {
                crate::attach::collect_staged_discovery_to_position(
                    staged,
                    discovery,
                    q.discovery_stop(),
                    quantum,
                )
                .map_err(|_| SemanticRefusal::Unavailable)?
            };
        let mut count = records.len() as u64 + malformed;
        let mut post_q = post_q;
        let mut ring_pending = ring_pending;
        // A terminal journal owns a still-unread suffix. Continue it through
        // the SAME retained drain/Q even though that journal counts as Engine
        // backlog. Each callback transfers at most one original; an allowance
        // stop is an incomplete prefix, never a fabricated empty observation.
        // Transport is at Q when the ring reached the stop with nothing staged.
        let transport_at_q = !ring_pending && staged.len() == 0;
        let mut collect = |_session: &mut dyn crate::discovery::engine::EngineSession| {
            use crate::discovery::engine::IncompleteTerminalDrain;
            if quantum == 0 {
                return Err(IncompleteTerminalDrain::capacity_blocked(Vec::new(), 0, 0).into());
            }
            let (records, malformed, beyond, pending) =
                crate::attach::collect_staged_discovery_to_position(
                    staged,
                    discovery,
                    q.discovery_stop(),
                    quantum,
                )?;
            count += records.len() as u64 + malformed;
            post_q |= beyond;
            ring_pending = pending;
            if beyond {
                return Err(IncompleteTerminalDrain::new(
                    records,
                    malformed,
                    0,
                    anyhow!("discovery advanced beyond its original Q"),
                )
                .into());
            }
            if pending {
                Err(IncompleteTerminalDrain::backlog(records, malformed).into())
            } else {
                Ok((records, malformed))
            }
        };
        // Only native/counter leaves are substituted. Dispatch and the
        // lifecycle consequence observed by the test remain real Engine work.
        let mut session = crate::discovery::engine::session_fixture::ScriptedSession::default();
        let reserve = self.engine.collected_graph_reserver();
        #[cfg(test)]
        {
            self.finish_drain.engine_collected_finish_calls = self
                .finish_drain
                .engine_collected_finish_calls
                .saturating_add(1);
        }
        let progress = self
            .engine
            .service_collected_finish_records_with(
                &mut session,
                None,
                &reserve,
                records,
                malformed,
                work,
                transport_at_q,
                &mut collect,
            )
            .map_err(|_| SemanticRefusal::Unavailable)?;
        self.finish_drain.collected_finish_progressed = progress.progressed;
        let after = crate::events::discovery_drain_positions(discovery);
        Ok(LaneDrainOutcome {
            records: count,
            post_q: post_q
                || after.producer != q.discovery_stop()
                || after.consumer > q.discovery_stop(),
            backlog: ring_pending
                || progress.pending
                || staged.len() != 0
                || after.consumer != q.discovery_stop(),
            failed: self.engine.collected_graph_refused().is_some(),
        })
    }

    /// One real Session/Q continuation. Acquiring transport and dispatching
    /// retained Engine work are separate bounded opportunities.
    #[allow(dead_code)] // The private collected machine is not selected by ordinary inventory.
    pub(crate) fn service_collected_finish_session(
        &mut self,
        session: &mut Session,
        q: &crate::attach::CollectedFinishQ,
        work: usize,
    ) -> Result<
        crate::inventory_semantics::LaneDrainOutcome,
        crate::inventory_semantics::SemanticRefusal,
    > {
        use crate::inventory_semantics::{LaneDrainOutcome, SemanticRefusal};
        session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let positions = session
            .discovery_positions()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        if work == 0 {
            self.finish_drain.collected_finish_progressed = false;
            return Ok(LaneDrainOutcome {
                backlog: positions.consumer != q.discovery_stop()
                    || self
                        .engine
                        .collected_finish_backlog_pending(session.staged_discovery_len()),
                ..Default::default()
            });
        }
        if self.finish_drain.promotion_finish {
            // OD-11: a promotion Finish drains to Q and drops the records
            // without entering the shared Engine (today's classic promotion
            // drain). No records, assessment, graph or actions; post_q still
            // fails.
            let quantum = work.min(crate::discovery::engine::GRAPH_STRIDE);
            let (records, malformed, post_q, ring_pending) = session
                .collect_discovery_to_position(q.discovery_stop(), quantum)
                .map_err(|_| SemanticRefusal::Unavailable)?;
            let drained = records.len() as u64 + malformed;
            self.engine
                .note_dropped_discovery_intake(records.len(), malformed);
            drop(records);
            self.finish_drain.promotion_records_discarded = self
                .finish_drain
                .promotion_records_discarded
                .saturating_add(drained);
            self.finish_drain.collected_finish_progressed = drained > 0;
            let after = session
                .discovery_positions()
                .map_err(|_| SemanticRefusal::Unavailable)?;
            return Ok(LaneDrainOutcome {
                records: drained,
                post_q: post_q
                    || after.producer != q.discovery_stop()
                    || after.consumer > q.discovery_stop(),
                backlog: ring_pending
                    || session.staged_discovery_len() != 0
                    || after.consumer != q.discovery_stop(),
                failed: false,
            });
        }
        let quantum = work.min(1).min(
            crate::attach::DiscoveryStage::CAPACITY
                .saturating_sub(self.engine.discovery_held_len()),
        );
        let (records, malformed, post_q, ring_pending) =
            if self.engine.collected_finish_transport_blocked() {
                (
                    Vec::new(),
                    0,
                    false,
                    positions.consumer != q.discovery_stop() || session.staged_discovery_len() != 0,
                )
            } else {
                session
                    .collect_discovery_to_position(q.discovery_stop(), quantum)
                    .map_err(|_| SemanticRefusal::Unavailable)?
            };
        let mut count = records.len() as u64 + malformed;
        let mut post_q = post_q;
        let mut ring_pending = ring_pending;
        // Transport is at Q when the Session ring reached the stop with
        // nothing staged (B1).
        let transport_at_q = !ring_pending && session.staged_discovery_len() == 0;
        let mut collect = |native: &mut dyn crate::discovery::engine::EngineSession| {
            use crate::discovery::engine::IncompleteTerminalDrain;
            if quantum == 0 {
                return Err(IncompleteTerminalDrain::capacity_blocked(Vec::new(), 0, 0).into());
            }
            let (records, malformed, beyond, pending) =
                native.collect_collected_finish_discovery(q, quantum)?;
            count += records.len() as u64 + malformed;
            post_q |= beyond;
            ring_pending = pending;
            if beyond {
                return Err(IncompleteTerminalDrain::new(
                    records,
                    malformed,
                    0,
                    anyhow!("discovery advanced beyond its original Q"),
                )
                .into());
            }
            if pending {
                Err(IncompleteTerminalDrain::backlog(records, malformed).into())
            } else {
                Ok((records, malformed))
            }
        };
        let reserve = self.engine.collected_graph_reserver();
        #[cfg(test)]
        {
            self.finish_drain.engine_collected_finish_calls = self
                .finish_drain
                .engine_collected_finish_calls
                .saturating_add(1);
        }
        let progress = self
            .engine
            .service_collected_finish_records_with(
                session,
                Some(q),
                &reserve,
                records,
                malformed,
                work,
                transport_at_q,
                &mut collect,
            )
            .map_err(|_| SemanticRefusal::Unavailable)?;
        self.finish_drain.collected_finish_progressed = progress.progressed;
        session
            .collected_finish_discovery_domain(q)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let after = session
            .discovery_positions()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        Ok(LaneDrainOutcome {
            records: count,
            post_q,
            backlog: ring_pending
                || progress.pending
                || session.staged_discovery_len() != 0
                || after.consumer != q.discovery_stop(),
            failed: self.engine.collected_graph_refused().is_some(),
        })
    }

    pub(crate) fn collected_finish_discovery_pending(&self, staged: usize) -> bool {
        // R-26 N2: a promotion Finish never sees the shared Engine's
        // backlog; only staged items block it.
        if self.finish_drain.promotion_finish {
            staged != 0
        } else {
            self.engine.collected_finish_backlog_pending(staged)
        }
    }

    /// Whether the last collected-Finish service call progressed the Engine.
    pub(crate) fn collected_finish_progressed(&self) -> bool {
        self.finish_drain.collected_finish_progressed
    }

    /// Arms or disarms the promotion-Finish drain (OD-11). Set for exactly
    /// one coordinator before its Finish; the coordinator is consumed after.
    #[allow(dead_code)] // Consumed by T12c.
    pub(crate) fn set_promotion_finish(&mut self, on: bool) {
        self.finish_drain.promotion_finish = on;
    }

    /// Whether the promotion-Finish drain is armed.
    #[allow(dead_code)] // Consumed by T12c.
    pub(crate) fn promotion_finish(&self) -> bool {
        self.finish_drain.promotion_finish
    }

    /// Calls into `service_collected_finish_records_with` (test count).
    #[cfg(test)]
    #[allow(dead_code)] // Consumed by T12c.
    pub(crate) fn engine_collected_finish_calls(&self) -> u64 {
        self.finish_drain.engine_collected_finish_calls
    }

    /// Test seam seeding one retirement intent plus one pending leader-exit
    /// assessment in the coordinator's Engine (R-26 N2 twin, T12c).
    #[cfg(test)]
    #[allow(dead_code)] // Consumed by T12c.
    pub(crate) fn seed_collected_finish_work_for_test(&mut self, view: ProcessViewId) {
        self.engine.seed_collected_finish_work_for_test(view);
    }

    /// The terminal graph refusal the Engine recorded, if any (§1.9):
    /// the retained consumer abandons with this reason when present.
    pub(crate) fn collected_graph_refused(&self) -> Option<&'static str> {
        self.engine.collected_graph_refused()
    }

    /// Test seam seeding the terminal graph refusal where the Engine
    /// leaves it. The refusal-setting itself is engine-tested (G6);
    /// consumers read it through [`Self::collected_graph_refused`].
    #[cfg(test)]
    pub(crate) fn seed_collected_graph_refusal_for_test(&mut self, reason: &'static str) {
        self.engine.graph.collected_graph_refusal = Some(reason);
    }

    /// Existing retained Engine work and actual Session FIFO occupancy only.
    #[cfg(test)]
    pub(crate) fn reference_collected_finish_discovery_backlog(
        &self,
        staged: usize,
    ) -> (usize, bool) {
        (
            self.engine.discovery_held_len(),
            self.engine.collected_finish_backlog_pending(staged),
        )
    }

    /// Move this decoded fixture input through actual exhausted-frame
    /// ingestion. No queue entry or successful processing fact is scripted.
    #[cfg(test)]
    pub(crate) fn reference_defer_finish_discovery_for_test(
        &mut self,
        record: p11scope_ebpf_common::DiscoveryRecord,
    ) -> Result<()> {
        self.engine.defer_finish_discovery_for_test(record)
    }

    #[cfg(test)]
    pub(crate) fn reference_collected_finish_discovery_head_for_test(
        &self,
    ) -> Option<(u32, u64, u8)> {
        self.engine.finish_discovery_head_for_test()
    }

    #[cfg(test)]
    pub(crate) fn reference_finish_exit_subject_for_test(
        &self,
        pid: u32,
        at: u64,
    ) -> (bool, bool, bool) {
        self.engine.finish_exit_subject_for_test(pid, at)
    }

    #[cfg(test)]
    pub(crate) fn reference_unmatched_finish_exit_for_test(&self, pid: u32, at: u64) -> bool {
        self.engine.unmatched_finish_exit_for_test(pid, at)
    }

    /// Records discarded by the promotion route (diagnostics).
    #[allow(dead_code)] // Consumed by T12c.
    pub(crate) fn promotion_records_discarded(&self) -> u64 {
        self.finish_drain.promotion_records_discarded
    }

    /// Closes up to `max` retired graph files (§1.8); `true` when the
    /// chain is empty. The lane calls this while opening the next graph
    /// batch so no synchronous close joins a graph credit.
    // consumed by T12a: called when the next graph batch opens.
    #[allow(dead_code)]
    pub(crate) fn close_retired_graph_files(&mut self, max: usize) -> bool {
        self.engine.close_retired_files(max)
    }
}
