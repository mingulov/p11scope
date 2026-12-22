//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

mod graph_consume;
mod graph_copy;
mod graph_handoff;
mod graph_install;
mod graph_plan;
mod graph_reclaim;
mod graph_steps;

owned_state! {
    pub(in crate::discovery::engine) struct GraphState {
        /// A collected-Finish service call spends this at actual dispatch or
        /// retirement boundaries. Ordinary frames leave it unset.
        collected_finish_actions: Option<usize>,
        /// Round-robin position among the original, still-owned exit assessments.
        collected_finish_assessment_after: Option<ProcessViewId>,
        /// Lap tracker for pending leader-exit assessments at Q (R-26 N1).
        collected_assessment_lap: AssessmentLap,
        /// Publication-input generation counter for the terminal graph fence (§1.3).
        #[allow(dead_code)] // Consumed by T4a (the epoch compare reads it).
        graph_inputs_epoch: u64,
        /// A collected-Finish credit requested the bounded terminal graph (§1.4).
        collected_graph_requested: bool,
        /// The live bounded terminal graph, boxed on the dedicated graph pool (§1.5).
        collected_graph: Option<Box<CollectedGraph>>,
        /// Dedicated accounting pool for the collected graph (box, copies,
        /// preflight, installed backing). One pool per Engine, so per capture;
        /// the graph never charges the registry pool.
        collected_graph_pool: SemanticResourcePool,
        /// Installed backing of the last completed graph (T4b Install step 4).
        #[allow(dead_code)] // Consumed by T4b.
        graph_backing: Option<Box<GraphBacking>>,
        /// Retired-file handoff chain awaiting the joined terminal detach (T4b).
        retired_files: Option<Box<RetiredFileHandoff>>,
        /// First terminal-graph refusal reason, if any (§1.9).
        #[allow(dead_code)] // Consumed by T4b (the `failed` flag reads it).
        collected_graph_refusal: Option<&'static str>,
        /// Refused graphs retained instead of reclaimed (item 19, T4b).
        #[allow(dead_code)] // Consumed by T4b.
        collected_graph_reclaim_forgotten: u32,
        /// Graphs created by the barrier (test count, G12/G20/G22/G23).
        #[cfg(test)]
        collected_graphs_created: u32,
        /// Intents Intake visited (test count, G23).
        #[cfg(test)]
        collected_intake_intents: u32,
        /// Authority items the terminal rebind path visited since the test
        /// last reset it: the live-list scans behind one Rebind credit, or
        /// one strided authority-build credit. The bound twin resets it
        /// before every credit and asserts it never exceeds one stride.
        #[cfg(test)]
        graph_authority_visits: usize,
        /// Test-only semantic pool behind `service_collected_finish_records` (D1.2).
        #[cfg(test)]
        collected_test_pool: SemanticResourcePool,
        /// Test-only transport block for `service_collected_finish_records` (G25).
        #[cfg(test)]
        collected_test_transport_pending: bool,
    }
}

impl GraphState {
    /// The capture is in its collected finish: work runs on counted actions.
    pub(in crate::discovery::engine) fn finishing(&self) -> bool {
        self.collected_finish_actions.is_some()
    }

    /// The collected finish has no action left in this credit.
    pub(in crate::discovery::engine) fn finish_actions_spent(&self) -> bool {
        self.collected_finish_actions == Some(0)
    }

    /// Asks the barrier for one bounded terminal graph.
    pub(in crate::discovery::engine) fn request(&mut self) {
        self.collected_graph_requested = true;
    }

    /// A bounded terminal graph is live.
    pub(in crate::discovery::engine) fn is_live(&self) -> bool {
        self.collected_graph.is_some()
    }

    /// A leader-exit assessment was queued: the current lap is dirty and
    /// the clean-pass count restarts.
    pub(in crate::discovery::engine) fn note_assessment_queued(&mut self) {
        self.collected_assessment_lap.dirty = true;
        self.collected_assessment_lap.clean = 0;
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            collected_finish_actions: None,
            collected_finish_assessment_after: None,
            collected_assessment_lap: AssessmentLap::default(),
            graph_inputs_epoch: 0,
            collected_graph_requested: false,
            collected_graph: None,
            collected_graph_pool: SemanticResourcePool::with_limit(COLLECTED_GRAPH_POOL_BYTES),
            graph_backing: None,
            retired_files: None,
            collected_graph_refusal: None,
            collected_graph_reclaim_forgotten: 0,
            #[cfg(test)]
            collected_graphs_created: 0,
            #[cfg(test)]
            collected_intake_intents: 0,
            #[cfg(test)]
            graph_authority_visits: 0,
            #[cfg(test)]
            collected_test_pool: SemanticResourcePool::with_limit(COLLECTED_GRAPH_POOL_BYTES),
            #[cfg(test)]
            collected_test_transport_pending: false,
        }
    }
}

impl Engine {
    /// Closes up to `max` retired graph files (§1.8); `true` when the
    /// chain is empty. The retired-file debt lives beyond the graph on
    /// the Engine chain so no synchronous close joins a graph credit.
    pub(crate) fn close_retired_files(&mut self, max: usize) -> bool {
        match self.graph.retired_files.as_mut() {
            Some(handoff) => handoff.close_some(max),
            None => true,
        }
    }
    /// First terminal-graph refusal reason, if any (§1.9).
    #[allow(dead_code)] // Consumed by T4b (the `failed` flag reads it).
    pub(crate) fn collected_graph_refused(&self) -> Option<&'static str> {
        self.graph.collected_graph_refusal
    }

    /// Reservation handle on the Engine's dedicated collected-graph pool.
    /// The coordinator pays the graph box, the graph phases and the native
    /// preflight from this reserver; no graph lease comes from the registry.
    pub(crate) fn collected_graph_reserver(&self) -> SemanticResourceReserver {
        self.graph.collected_graph_pool.reserver()
    }

    /// Test read of the graph-input generation counter (§1.3).
    #[cfg(test)]
    pub(crate) fn graph_inputs_epoch_for_test(&self) -> u64 {
        self.graph.graph_inputs_epoch
    }

    /// Marks the publication inputs dirty (§1.3): every `&mut self` entry
    /// point that can write the views, modules, plan, pins, scan inputs,
    /// ended-PID retirement, selection keys or capture facts calls this
    /// first. Counters, coverage, timings and terminal batches never bump.
    pub(super) fn note_graph_inputs_mutated(&mut self) {
        self.graph.graph_inputs_epoch = self.graph.graph_inputs_epoch.wrapping_add(1);
    }

    /// No leader-exit assessment still pending: resolved, or written off
    /// after two clean passes (R-26 N1). Laps are finite: records end at Q.
    pub(super) fn collected_assessments_passed(&self) -> bool {
        self.leader_exit.pending().is_empty()
    }

    /// Test seam behind the coordinator's `seed_collected_finish_work_for_test`
    /// (R-26 N2): one retirement intent plus one pending leader-exit
    /// assessment.
    #[cfg(test)]
    #[allow(dead_code)] // Consumed by T12c.
    pub(crate) fn seed_collected_finish_work_for_test(&mut self, view: ProcessViewId) {
        assert!(
            self.retire
                .retirement_intents
                .insert(view, RetirementCause::ExpectedRemoval)
                .is_none(),
            "seed view starts idle"
        );
        self.queue_leader_exit_assessment(view, None);
    }

    /// Finish must also retain deferred lifecycle work. A vacant transport
    /// cursor alone cannot discharge an original already held by the Engine.
    pub(crate) fn collected_finish_backlog_pending(&self, staged_len: usize) -> bool {
        self.discovery_backlog_pending(staged_len)
            || !self.retire.intents().is_empty()
            || !self.retire.queued().is_empty()
            || !self.retire.rejected_keys().is_empty()
            || !self.leader_exit.pending().is_empty()
            || !self.terminal.is_clear()
            || self.graph.collected_graph.is_some()
            || self.graph.collected_graph_requested
    }

    pub(super) fn take_collected_finish_action(&mut self) -> bool {
        let Some(left) = self.graph.collected_finish_actions.as_mut() else {
            return true;
        };
        if *left == 0 {
            return false;
        }
        *left -= 1;
        true
    }

    /// Test native substitution only. The production entry below receives a
    /// collector tied to the SAME retained Session/Q by the coordinator.
    #[cfg(test)]
    pub(crate) fn service_collected_finish_records(
        &mut self,
        session: &mut dyn EngineSession,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        work: usize,
    ) -> Result<BacklogOutcome> {
        let mut collect = |session: &mut dyn EngineSession| {
            let (records, malformed, complete) =
                Self::collect_discovery_records_budgeted(session, &Cell::new(1), 1)?;
            if complete {
                Ok((records, malformed))
            } else {
                Err(IncompleteTerminalDrain::backlog(records, malformed).into())
            }
        };
        let reserve = self.graph.collected_test_pool.reserver();
        let transport_at_q = !self.graph.collected_test_transport_pending;
        self.service_collected_finish_records_with(
            session,
            None,
            &reserve,
            records,
            malformed,
            work,
            transport_at_q,
            &mut collect,
        )
    }

    /// One graph credit that did work but changed no publication input.
    pub(super) fn graph_idle(progressed: bool) -> GraphService {
        GraphService {
            changed: false,
            progressed,
            named_generation_lost: false,
        }
    }

    /// Cancels the phase's active cursor after a pre-mutation refusal
    /// (§1.9): the rebind and plan cursors mark cancelled; every other
    /// phase holds no cancellable cursor (pins copies are inert until
    /// polled, engine-side walks hold no cursor).
    pub(super) fn cancel_graph_cursor(graph: &mut CollectedGraph) {
        match graph.phase {
            GraphPhase::Rebind => graph.rebind.cancel(),
            GraphPhase::Plan => graph.plan.cancel(),
            _ => {}
        }
    }

    /// Records a pre-native refusal (§1.9 row 1): cancels the active
    /// cursor, keeps every original owner and lease, names the reason
    /// once. No disclosure: the coordinator's `failed` flag takes the
    /// finite I2 exit with this reason.
    pub(super) fn refuse_graph_before_native(&mut self, graph: &mut CollectedGraph) {
        Self::cancel_graph_cursor(graph);
        graph.verdict = Some(Verdict::RefusedUntouched);
        self.graph
            .collected_graph_refusal
            .get_or_insert("terminal graph refused before native mutation");
    }

    /// Whether a scanned row survives into the raw copy: its view is not
    /// retired and its key is not rejected by the graph selection.
    pub(super) fn graph_module_retained(graph: &CollectedGraph, source: &ScannedModule) -> bool {
        graph.selection.as_ref().is_some_and(|selection| {
            !selection.retired().contains(&source.view)
                && !selection.rejected().contains(&source.key)
        })
    }

    /// Records a pre-mutation native refusal (§1.9): the input is back
    /// with the graph, the reason is named once, the disclosure ships once.
    pub(super) fn refuse_graph_native_untouched(&mut self, graph: &mut CollectedGraph) {
        graph.verdict = Some(Verdict::RefusedUntouched);
        self.graph
            .collected_graph_refusal
            .get_or_insert("terminal graph refused before native mutation");
        self.mark_partial(
            "collected native retirement",
            "the original removal was refused before native mutation; originals remain owned",
        );
    }

    /// Records a post-mutation native refusal (§1.9): the first error
    /// text is kept, the G4 disclosure ships, replacement stays blocked.
    pub(super) fn refuse_graph_native_retained(
        &mut self,
        graph: &mut CollectedGraph,
        error: String,
    ) {
        if graph.first_error.is_none() {
            graph.first_error = Some(error);
        }
        graph.verdict = Some(Verdict::RefusedRetained);
        self.graph
            .collected_graph_refusal
            .get_or_insert("native ownership uncertain");
        self.mark_partial(
            "global native retirement",
            "original static ownership remains uncertain; replacement admission is blocked",
        );
    }

    /// Defensive post-Closed refusal (§1.9 row 7 shape): no Install, no
    /// restart, no refund, no extra disclosure. Unreachable by phase
    /// order: every sink is Ready and every buffer is reserved.
    pub(super) fn refuse_graph_after_closed(&mut self, graph: &mut CollectedGraph) {
        graph.verdict = Some(Verdict::RefusedRetained);
        self.graph
            .collected_graph_refusal
            .get_or_insert("native ownership uncertain");
    }

    /// Reserve `bytes` for a Facts buffer, refusing untouched on a short
    /// pool or an overflowed measure. Facts runs before native mutation.
    pub(super) fn facts_reserve(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
        bytes: Option<usize>,
    ) -> Option<ResourceLease> {
        let bytes = bytes?;
        match reserve.reserve(bytes) {
            Ok(lease) => Some(lease),
            Err(_) => {
                self.refuse_graph_before_native(graph);
                None
            }
        }
    }

    /// Fallback proof check over indexed plan state, replicating
    /// `fallback_proof_in_plan` without its linear scans: module
    /// uniqueness from the object index, required targets from the slot
    /// index, table counts by nested scan (no allocation per entry).
    /// Module tables come from the old plan: surviving modules keep the
    /// same derived tables across the removal-only rebuild (G11 guards
    /// the equivalence against the twin's rebuilt read).
    pub(super) fn facts_proof_in_plan(
        proof: &BoundFallbackProof,
        old_modules: &[plan::ModuleSummary],
        cursor: &plan::AttachPlan,
        module_by_object: &BTreeMap<PinnedObjectId, (usize, u8)>,
        slot_index: &BTreeMap<plan::AttachKey, usize>,
    ) -> bool {
        for (left, table) in proof.tables.iter().enumerate() {
            if proof.tables[..left]
                .iter()
                .any(|known| known.address == table.address)
            {
                return false;
            }
        }
        let Some((index, count)) = module_by_object.get(&proof.module) else {
            return false;
        };
        if *count != 1 {
            return false;
        }
        let Some(module) = old_modules.get(*index) else {
            return false;
        };
        if module.object != proof.module {
            return false;
        }
        for table in &proof.tables {
            let required = proof
                .tables
                .iter()
                .filter(|known| known.version == table.version && known.entries == table.entries)
                .count();
            let available = module
                .tables
                .iter()
                .filter(|known| known.source == "scan")
                .filter(|known| known.version == table.version && known.entries == table.entries)
                .count();
            if available < required {
                return false;
            }
        }
        proof.required_targets.keys().all(|required| {
            let key = plan::AttachKey {
                object: required.object,
                file_offset: required.file_offset,
            };
            slot_index
                .get(&key)
                .and_then(|position| cursor.slots.get(*position))
                .is_some_and(|slot| {
                    slot.names.iter().any(|name| name == &required.name)
                        && slot.module_ids.contains(&module.id)
                })
        })
    }

    /// Clone the cursor plan into the lowering scratch if absent,
    /// reserving the cursor's measured derivation bound for it.
    pub(super) fn facts_ensure_scratch(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> bool {
        if graph.facts.scratch.is_some() {
            return true;
        }
        if graph.plan.plan().is_none() || graph.plan.required_bytes().is_none() {
            self.refuse_graph_before_native(graph);
            return false;
        }
        let required = graph.plan.required_bytes();
        let Some(lease) = self.facts_reserve(graph, reserve, required) else {
            return false;
        };
        let clone = graph.plan.plan().cloned();
        let Some(clone) = clone else {
            self.refuse_graph_before_native(graph);
            return false;
        };
        graph.facts.scratch_storage = Some(lease);
        graph.facts.scratch = Some(clone);
        true
    }

    /// Whether the plan slot at `position` is removed by the graph: its
    /// index is in the plan cursor's ascending removed list.
    pub(super) fn graph_slot_removed(
        graph: &CollectedGraph,
        position: usize,
        slots: &[plan::Slot],
    ) -> bool {
        match (graph.plan.removed(), slots.get(position)) {
            (Some(removed), Some(slot)) => removed.binary_search(&slot.index).is_ok(),
            _ => false,
        }
    }

    /// Whether a no-witness native wait has run past the shared wedge
    /// deadline: stamps the first quiet credit, trips once the whole
    /// deadline observed no release. One constant, one clock for the
    /// NativePoll wait and the owed-cancel wait (§1.9).
    pub(super) fn native_wedge_tripped(since: &mut Option<std::time::Instant>) -> bool {
        let since = *since.get_or_insert_with(std::time::Instant::now);
        since.elapsed() >= GRAPH_NATIVE_POLL_WEDGE_DEADLINE
    }

    /// A Consume row error (§1.9): the graph stays at its Consume
    /// position with intents and pending retirements kept; the first
    /// error text is recorded with the post-install reason. A deferred
    /// batch is re-installed first (defensive: the collected collector
    /// never produces one); when that refuses, the boxed error is kept
    /// with the graph instead of dropped.
    pub(super) fn fail_graph_consume_row(
        &mut self,
        graph: &mut CollectedGraph,
        error: anyhow::Error,
    ) {
        if graph.first_error.is_none() {
            graph.first_error = Some(error.to_string());
        }
        if let Ok(mut deferred) = error.downcast::<DeferredDiscoveryItem>()
            && let Some(batch) = deferred.terminal_batch.take()
            && self.install_terminal_batch(batch, []).is_err()
        {
            graph.retained_error = Some(deferred.into());
        }
        graph.verdict = Some(Verdict::RefusedRetained);
        self.graph
            .collected_graph_refusal
            .get_or_insert("terminal graph disposition failed after install");
    }

    /// A Reclaim refusal (§1.9): the first error text is kept, the
    /// disclosure ships once per Engine, the handoff moves to the Engine
    /// chain, the forgotten counter bumps, and the graph is marked for
    /// process-lifetime retention while Finish continues (not a refusal).
    pub(super) fn forget_graph_reclaim(&mut self, graph: &mut CollectedGraph, error: String) {
        if graph.first_error.is_none() {
            graph.first_error = Some(error);
        }
        self.mark_partial(
            "collected graph reclamation",
            "a retired graph buffer could not be proven reclaimable; it is retained until process exit",
        );
        if let Some(mut handoff) = graph.handoff.take() {
            handoff.prev = self.graph.retired_files.take();
            self.graph.retired_files = Some(handoff);
        }
        self.graph.collected_graph_reclaim_forgotten = self
            .graph
            .collected_graph_reclaim_forgotten
            .saturating_add(1);
        graph.reclaim_forgotten = true;
    }

    /// One bounded service of originals already transferred from the actual
    /// Q-bounded transport. Acquisition, original dispatch, exit assessment,
    /// and context cleanup are separate opportunities, even with work > 1.
    /// This deliberately does not run an ordinary inventory/admission frame.
    // Contract-pinned D1.2 signature (+transport_at_q); T4b keeps the arity.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn service_collected_finish_records_with(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        reserve: &SemanticResourceReserver,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        work: usize,
        transport_at_q: bool,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<BacklogOutcome> {
        if work == 0 {
            debug_assert!(records.is_empty() && malformed == 0);
            return Ok(BacklogOutcome {
                changed: false,
                progressed: false,
                pending: self.collected_finish_backlog_pending(session.staged_discovery_len()),
            });
        }
        let previous = self.graph.collected_finish_actions.replace(1);
        let result = self.with_live_frame(|engine| {
            engine.service_collected_finish_records_inner(
                session,
                q,
                reserve,
                records,
                malformed,
                transport_at_q,
                collect,
            )
        });
        self.graph.collected_finish_actions = previous;
        result
    }

    // Mirrors the contract-pinned D1.2 arity above; T4b keeps it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn service_collected_finish_records_inner(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        reserve: &SemanticResourceReserver,
        records: Vec<DiscoveryRecord>,
        malformed: u64,
        transport_at_q: bool,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<BacklogOutcome> {
        // The finish pass owns its budget on both drains below (record
        // dispatch and terminal batch): their loader scans inherit the
        // previous tick's spent budget without this reset.
        self.begin_teardown_pass();
        let fresh = records.len().saturating_add(malformed as usize);
        self.charge_discovery_drain(records.len(), malformed);
        self.record_malformed_discovery(malformed);
        self.intake
            .pending_discovery_records
            .extend(records.into_iter().map(|record| QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }));
        self.note_discovery_held_high_water(0);
        // Keep every transferred original before the native preflight. Refusal
        // neither drops inputs nor polls a ticket/advances an assessment.
        self.update_counter_snapshot(session)?;
        if self.retire.barrier_pending() {
            let (poll, mut outcome) = self
                .poll_global_retirement_barrier(session)
                .expect("the original pending ticket was just checked");
            if poll == RetirementPoll::Refused {
                // Refusal is terminal for Finish, never proof of native
                // closure. Original records, ticket and ownership stay held.
                bail!(
                    "ordinary native retirement failed to prove completion; original static ownership remains uncertain; replacement admission is blocked"
                );
            }
            // Ordinary polling intentionally has narrower readiness. Finish
            // must still account for journals, assessments and retained graph.
            outcome.pending = self.collected_finish_backlog_pending(session.staged_discovery_len());
            return Ok(outcome);
        }
        if self.retire.frame_owed() {
            self.dispose_collected_finish_recovery_hint();
            return Ok(BacklogOutcome {
                changed: false,
                progressed: true,
                pending: self.collected_finish_backlog_pending(session.staged_discovery_len()),
            });
        }
        // Barrier (§1.5): a live graph fences records, assessments and the
        // journal; below, a request creates one graph on the first credit
        // with an empty queue, no pending assessment and no open
        // journal/batch, at transport Q and with no fresh records.
        let create = self.graph.collected_graph.is_none()
            && self.graph.collected_graph_requested
            && transport_at_q
            && fresh == 0
            && self.intake.pending_discovery_records.is_empty()
            && self.collected_assessments_passed()
            && self.terminal.is_clear();
        if self.graph.collected_graph.is_some() || create {
            if create {
                match reserve.reserve(size_of::<CollectedGraph>() + OWNED_ALLOCATION_PADDING) {
                    Ok(storage) => {
                        // A fresh graph starts at the current input
                        // generation: the constructor zero would
                        // false-mismatch the Freeze epoch check after any
                        // earlier graph mutated the inputs (Install step 9),
                        // refusing and stalling every later graph at Freeze.
                        let mut graph = Box::new(CollectedGraph::new(storage));
                        graph.epoch = self.graph.graph_inputs_epoch;
                        self.graph.collected_graph = Some(graph);
                        self.graph.collected_graph_requested = false;
                        #[cfg(test)]
                        {
                            self.graph.collected_graphs_created =
                                self.graph.collected_graphs_created.saturating_add(1);
                        }
                    }
                    Err(_) => {
                        // OD-8: the box could not be paid. Clear the request
                        // (never a retry loop); the debt stays pending and
                        // T4b's `failed` flag takes the finite I2 stop.
                        self.graph.collected_graph_requested = false;
                        self.graph
                            .collected_graph_refusal
                            .get_or_insert("terminal graph refused before native mutation");
                        self.mark_partial(
                            "live discovery transaction",
                            "the bounded terminal graph could not be paid; its originals remain owned",
                        );
                        return Ok(BacklogOutcome {
                            changed: false,
                            progressed: false,
                            pending: self
                                .collected_finish_backlog_pending(session.staged_discovery_len()),
                        });
                    }
                }
            }
            let step = self.step_collected_graph(session, q, reserve, collect);
            if step.changed {
                self.publish_batch_tail(true)?;
            }
            if step.named_generation_lost {
                // Same text as the dispatch-path bail: one generation guard.
                let witness = self
                    .publish.scan_counters()
                    .object_skips
                    .iter()
                    .find(|skip| {
                        skip.subject == "live discovery generation"
                            && skip.reason.starts_with(
                                "a retained process generation changed and was scheduled for conservative cleanup;",
                            )
                    })
                    .map_or("enqueue witness unavailable", |skip| skip.reason.as_str());
                bail!(
                    "the named process generation changed during live discovery; {witness}; cancel_now={} mutation_stopped={}",
                    self.cancellation_requested(),
                    session.mutation_stopped(),
                );
            }
            return Ok(BacklogOutcome {
                changed: step.changed,
                progressed: step.progressed,
                pending: self.collected_finish_backlog_pending(session.staged_discovery_len()),
            });
        }
        let mut additions = false;
        let mut closure = PauseClosure::new(false);
        let mut pending_views = PendingViewRetirements::new();
        if self.terminal.draining() {
            let before = self.terminal.batch_progress();
            if self.terminal.batch().is_some_and(|batch| !batch.complete) {
                // An incomplete journal owns its suffix. The supplied collector
                // continues the actual Q/FIFO instead of waiting for the Engine
                // backlog to become empty (which this journal itself prevents).
                match self.collect_terminal_batch(session, collect)? {
                    Ok(()) => {}
                    Err(error) => match error.downcast::<IncompleteTerminalDrain>() {
                        Ok(incomplete) if incomplete.backlog || incomplete.capacity_blocked => {}
                        Ok(incomplete) => return Err(incomplete.into()),
                        Err(error) => return Err(error),
                    },
                }
                return Ok(BacklogOutcome {
                    changed: false,
                    progressed: before != self.terminal.batch_progress(),
                    pending: true,
                });
            }
            let changed = self
                .dispatch_terminal_batch(session, &mut additions, &mut pending_views, &mut closure)?
                .unwrap_or(false);
            if changed {
                self.publish_batch_tail(true)?;
            }
            return Ok(BacklogOutcome {
                changed,
                progressed: changed
                    || self.graph.collected_finish_actions == Some(0)
                    || before != self.terminal.batch_progress(),
                pending: self.collected_finish_backlog_pending(session.staged_discovery_len()),
            });
        }
        self.take_frame_fresh_blocked();
        if self.intake.pending_discovery_records.is_empty()
            && !self.leader_exit.pending().is_empty()
        {
            if self.graph.collected_assessment_lap.clean < 2
                && let Some(view) = self.next_collected_finish_assessment(transport_at_q)
            {
                self.settle_leader_exit_assessment(
                    view,
                    &mut pending_views,
                    &mut additions,
                    &mut closure,
                );
                return Ok(BacklogOutcome {
                    changed: false,
                    // A lap step is work; laps end (§1.5).
                    progressed: true,
                    pending: self.collected_finish_backlog_pending(session.staged_discovery_len()),
                });
            }
            if self.graph.collected_assessment_lap.clean >= 2 && self.leader_exit.write_off_first()
            {
                // R-26 N1 / OD-12: after two consecutive clean passes at Q,
                // one still-pending view is written off by the terminal rule.
                return Ok(BacklogOutcome {
                    changed: false,
                    progressed: true,
                    pending: self.collected_finish_backlog_pending(session.staged_discovery_len()),
                });
            }
            // Otherwise fall through to dispatch.
        }
        let before = self.intake.pending_discovery_records.len();
        let mut queued = self
            .intake
            .pending_discovery_records
            .drain(..before.min(1))
            .collect();
        let suffix = self.intake.pending_discovery_records.len();
        let requested_before = self.graph.collected_graph_requested;
        let result = self.process_discovery_records(
            session,
            &mut queued,
            &mut pending_views,
            &mut additions,
            collect,
            &mut closure,
        );
        self.intake.pending_discovery_records.extend(queued);
        // Re-parked originals preceded the untouched suffix, even on error.
        let returned = self
            .intake
            .pending_discovery_records
            .len()
            .saturating_sub(suffix);
        if returned != 0 {
            self.intake.pending_discovery_records.rotate_right(returned);
        }
        let changed = result?;
        if changed {
            self.publish_batch_tail(true)?;
        }
        Ok(BacklogOutcome {
            changed,
            progressed: changed
                || fresh != 0
                || self.intake.pending_discovery_records.len() < before
                || (self.graph.collected_graph_requested && !requested_before),
            pending: self.collected_finish_backlog_pending(session.staged_discovery_len()),
        })
    }

    pub(super) fn next_collected_finish_assessment(
        &mut self,
        transport_at_q: bool,
    ) -> Option<ProcessViewId> {
        use std::ops::Bound::{Excluded, Unbounded};
        let lap_ended = match self.graph.collected_finish_assessment_after {
            None => true,
            Some(after) => self
                .leader_exit
                .pending()
                .range((Excluded(after), Unbounded))
                .next()
                .is_none(),
        };
        if lap_ended {
            if self.graph.collected_finish_assessment_after.is_some() {
                // A lap just ended: clean iff it queued nothing new and ran
                // at Q throughout. Each call folds its transport into exactly
                // the lap whose view it returns.
                if !self.graph.collected_assessment_lap.dirty
                    && self.graph.collected_assessment_lap.at_q
                {
                    self.graph.collected_assessment_lap.clean =
                        self.graph.collected_assessment_lap.clean.saturating_add(1);
                } else {
                    self.graph.collected_assessment_lap.clean = 0;
                }
                if self.graph.collected_assessment_lap.clean >= 2 {
                    return None;
                }
            }
            // Start the next (or first) lap.
            self.graph.collected_assessment_lap.dirty = false;
            self.graph.collected_assessment_lap.at_q = true;
        }
        self.graph.collected_assessment_lap.at_q &= transport_at_q;
        let next = self
            .graph
            .collected_finish_assessment_after
            .and_then(|after| {
                self.leader_exit
                    .pending()
                    .range((Excluded(after), Unbounded))
                    .next()
                    .copied()
            })
            .or_else(|| self.leader_exit.pending().first().copied());
        self.graph.collected_finish_assessment_after = next;
        next
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BoundFallbackProof {
    pub(super) module: PinnedObjectId,
    pub(super) tables: Vec<BoundTableProof>,
    pub(super) required_targets: BTreeMap<RequiredTarget, usize>,
}
