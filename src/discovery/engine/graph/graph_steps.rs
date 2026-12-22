//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/graph.rs

use super::*;

impl Engine {
    /// One live frame's records: fresh pulls up to the shared allowance
    /// minus staged, Engine-held and already-pulled items, in collector
    /// quanta of at most `LIVE_DISCOVERY_DRAIN_QUANTUM`, stopping at the
    /// first that empties the queue or at the allowance. Pulled malformed
    /// items hold credits like records until the batch accounts them. A
    /// quantum stop is backlog, never failure; excess records stay unread
    /// in ring order for the next frame, and any overflow they cause is the
    /// producer's `ring_loss`. A real dequeue failure applies the pulled
    /// prefix, records a transport gap, and continues to the next tick
    /// (never-stop). `fresh_blocked` reports stopping for capacity without
    /// observing an empty queue — capacity-blocked, never empty — and is
    /// also latched sticky so the scheduler services backlog instead of a
    /// full sleep.
    pub(in crate::discovery::engine) fn collect_frame_discovery(
        &mut self,
        session: &mut dyn EngineSession,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool)> {
        let budget = Cell::new(self.shared_allowance_remaining(session, 0));
        let mut records = Vec::new();
        let mut malformed = 0u64;
        let mut observed_empty = false;
        for _ in 0..LIVE_DISCOVERY_FRAME_QUANTA {
            match Self::collect_discovery_records_budgeted(
                session,
                &budget,
                LIVE_DISCOVERY_DRAIN_QUANTUM,
            ) {
                Ok((drained, drained_malformed, empty)) => {
                    if empty {
                        observed_empty = true;
                        records.extend(drained);
                        malformed = malformed.saturating_add(drained_malformed);
                        break;
                    }
                    if drained.is_empty() && drained_malformed == 0 {
                        // No credit and nothing staged to transfer: the
                        // queue stays unobserved past the allowance.
                        break;
                    }
                    records.extend(drained);
                    malformed = malformed.saturating_add(drained_malformed);
                }
                // Never-stop: a transport failure applies the pulled
                // prefix, records a transport gap, and continues to the
                // next tick — never an abort that drops the prefix.
                Err(error) => {
                    let incomplete = error.downcast::<IncompleteTerminalDrain>()?;
                    records.extend(incomplete.records);
                    malformed = malformed.saturating_add(incomplete.malformed);
                    self.mark_deferral(
                        "live discovery transport",
                        skip_dedup::DeferralReason::TransportUnavailable {
                            records: records.len(),
                            malformed,
                        },
                    );
                    self.frame.frame_fresh_blocked = false;
                    return Ok((records, malformed, false));
                }
            }
        }
        let fresh_blocked = !observed_empty;
        self.frame.frame_fresh_blocked = fresh_blocked;
        Ok((records, malformed, fresh_blocked))
    }
    /// One graph credit (§1.6, §1.9): takes the boxed graph, steps exactly
    /// one phase, and restores it on every path. A refused graph stays boxed
    /// at its phase; later credits report no work while the debt keeps
    /// Finish pending. Never fails: no `?` between take and restore.
    pub(in crate::discovery::engine) fn step_collected_graph(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        reserve: &SemanticResourceReserver,
        collect: &mut DiscoveryCollector<'_>,
    ) -> GraphService {
        let mut graph = self
            .graph
            .collected_graph
            .take()
            .expect("a collected graph is stepped only while boxed");
        // A refused graph stays boxed at its phase; later credits report
        // no work while the debt keeps Finish pending. Closed is a
        // progress verdict: the graph continues through Install.
        if matches!(
            graph.verdict,
            Some(Verdict::RefusedUntouched | Verdict::RefusedRetained)
        ) {
            self.graph.collected_graph = Some(graph);
            return GraphService::default();
        }
        let service = self.step_graph_inner(session, q, reserve, collect, &mut graph);
        if graph.reclaim_forgotten {
            // Reclaim refusal (§1.9): the handoff already moved to the
            // Engine chain; the unprovable graph stays process-lifetime
            // (never dropped) while Finish continues with its install.
            let installed = graph.installed;
            std::mem::forget(graph);
            return GraphService {
                changed: installed,
                progressed: true,
                named_generation_lost: false,
            };
        }
        if matches!(graph.phase, GraphPhase::Done) {
            // Done (item 13): chain the handoff without allocating, drop the
            // graph, and report `changed` only after Install.
            let installed = graph.installed;
            if let Some(mut handoff) = graph.handoff.take() {
                handoff.prev = self.graph.retired_files.take();
                self.graph.retired_files = Some(handoff);
            }
            GraphService {
                changed: installed,
                progressed: true,
                named_generation_lost: false,
            }
        } else {
            self.graph.collected_graph = Some(graph);
            service
        }
    }
    /// One phase step: T4's Intake, T4a's Freeze..Plan, T4b's
    /// Handoff..Done with native success mapping. Facts content and
    /// Install steps 6-8 are T5's stubs.
    pub(in crate::discovery::engine) fn step_graph_inner(
        &mut self,
        session: &mut dyn EngineSession,
        q: Option<&CollectedFinishQ>,
        reserve: &SemanticResourceReserver,
        collect: &mut DiscoveryCollector<'_>,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        // Epoch rule (finding 2): from Freeze through NativePoll, every
        // credit first compares the graph-input epoch. A mismatch before
        // native mutation refuses untouched; after mutation the native
        // debt is retained. Install revalidates with its own scalars.
        if matches!(
            graph.phase,
            GraphPhase::Freeze
                | GraphPhase::Selection
                | GraphPhase::Pins
                | GraphPhase::RawCopy
                | GraphPhase::RebindAuth
                | GraphPhase::Rebind
                | GraphPhase::Plan
                | GraphPhase::Facts
                | GraphPhase::Handoff
                | GraphPhase::RemovedCopy
                | GraphPhase::NativePrepare
                | GraphPhase::NativeBegin
                | GraphPhase::NativePoll
        ) && self.graph.graph_inputs_epoch != graph.epoch
        {
            if graph.mutated {
                graph.verdict = Some(Verdict::RefusedRetained);
                self.graph
                    .collected_graph_refusal
                    .get_or_insert("native ownership uncertain");
            } else {
                self.refuse_graph_before_native(graph);
            }
            return Self::graph_idle(true);
        }
        match graph.phase {
            GraphPhase::Intake => self.step_graph_intake(graph),
            GraphPhase::Freeze => {
                graph.epoch = self.graph.graph_inputs_epoch;
                graph.pins_revision = self.pinned.revision();
                graph.plan_slots = self.plan.slots.len();
                graph.phase = GraphPhase::Selection;
                Self::graph_idle(true)
            }
            GraphPhase::Selection => self.step_graph_selection(graph, reserve),
            GraphPhase::Pins => self.step_graph_pins(graph, reserve),
            GraphPhase::RawCopy => self.step_graph_raw_copy(graph, reserve),
            GraphPhase::RebindAuth => self.step_graph_rebind_auth(graph, reserve),
            GraphPhase::Rebind => self.step_graph_rebind(graph, reserve),
            GraphPhase::Plan => self.step_graph_plan(graph, reserve),
            GraphPhase::Facts => self.step_graph_facts(graph, reserve),
            GraphPhase::Handoff => self.step_graph_handoff(graph, reserve),
            GraphPhase::RemovedCopy => self.step_graph_removed_copy(session, graph, reserve),
            GraphPhase::NativePrepare => self.step_graph_native_prepare(session, q, reserve, graph),
            GraphPhase::NativeBegin => self.step_graph_native_begin(session, q, graph),
            GraphPhase::NativePoll => self.step_graph_native_poll(session, q, graph),
            GraphPhase::Install => self.step_graph_install(graph),
            GraphPhase::Consume => self.step_graph_consume(session, collect, graph),
            GraphPhase::Reclaim => self.step_graph_reclaim(graph, reserve),
            GraphPhase::Done => GraphService::default(),
        }
    }
    /// Intake (§1.4): one intent per credit over `retirement_intents`.
    /// The cursor never wraps: an exhausted range finalizes to Freeze.
    pub(in crate::discovery::engine) fn step_graph_intake(
        &mut self,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        let next = match graph.intake_after {
            None => self.retire.retirement_intents.keys().next().copied(),
            Some(after) => self
                .retire
                .retirement_intents
                .range((Excluded(after), Unbounded))
                .next()
                .map(|(view, _)| *view),
        };
        let idle = GraphService {
            changed: false,
            progressed: true,
            named_generation_lost: false,
        };
        let Some(view) = next else {
            // After the last key: disclose the unproven count once (R-24),
            // then Freeze.
            if graph.unproven > 0 {
                self.mark_partial(
                    "live discovery lifecycle",
                    &format!(
                        "{} retirements not proven at the terminal stop were not performed; their originals stay attached until Session cleanup",
                        graph.unproven
                    ),
                );
            }
            graph.phase = GraphPhase::Freeze;
            return idle;
        };
        graph.intake_after = Some(view);
        #[cfg(test)]
        {
            self.graph.collected_intake_intents =
                self.graph.collected_intake_intents.saturating_add(1);
        }
        let Some(cause) = self.retire.retirement_intents.get(&view).copied() else {
            // Unreachable: the barrier fences dispatch while a graph exists,
            // so intents only leave through Intake and Consume.
            return idle;
        };
        if self.views.iter().all(|owner| owner.id() != view) {
            // No ProcessView: drop the intent now; no ID release at Q.
            self.retire.retirement_intents.remove(&view);
            self.retire.ready_expected_removals.remove(&view);
            return idle;
        }
        if cause == RetirementCause::ExecRefresh {
            // OD-3: an exec refresh observed before the terminal stop is not
            // rescanned. The view stays.
            self.retire.retirement_intents.remove(&view);
            self.mark_partial(
                "live discovery lifecycle",
                "an exec refresh observed before the terminal stop was not rescanned",
            );
            return idle;
        }
        let retained = self
            .views
            .iter()
            .find(|owner| owner.id() == view)
            .expect("view presence checked above");
        let ready = if self.retire.ready_expected_removals.contains(&view)
            && cause == RetirementCause::ExpectedRemoval
        {
            Ok(true)
        } else {
            retirement_ready(cause, retained)
        };
        self.settle_intake_ready(graph, view, ready);
        idle
    }
    /// Selection (§1.6): count through the after-cursors, reserve,
    /// then insert — one key per credit, retirements first, then rejected
    /// keys. An empty selection finishes at Done with no copy and no
    /// publish; otherwise the sets seal into a `ConservativePinSelection`
    /// (the Engine sets stay the owners). A refused reservation inserts
    /// nothing; a seal refusal keeps the takes for Reclaim.
    pub(in crate::discovery::engine) fn step_graph_selection(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.sel_storage.is_none() {
            // Count pass: walk both sets without inserting.
            if let Some(next) = match graph.sel_after_view {
                None => self.retire.pending_retirements.first().copied(),
                Some(after) => self
                    .retire
                    .pending_retirements
                    .range((Excluded(after), Unbounded))
                    .next()
                    .copied(),
            } {
                graph.sel_after_view = Some(next);
                graph.sel_count.0 = graph.sel_count.0.saturating_add(1);
                return Self::graph_idle(true);
            }
            if let Some(next) = match graph.sel_after_key {
                None => self.retire.pending_rejected_keys.first().copied(),
                Some(after) => self
                    .retire
                    .pending_rejected_keys
                    .range((Excluded(after), Unbounded))
                    .next()
                    .copied(),
            } {
                graph.sel_after_key = Some(next);
                graph.sel_count.1 = graph.sel_count.1.saturating_add(1);
                return Self::graph_idle(true);
            }
            if graph.sel_count == (0, 0) {
                graph.phase = GraphPhase::Done;
                return Self::graph_idle(true);
            }
            let storage =
                ConservativePinSelection::storage_bound(graph.sel_count.0, graph.sel_count.1)
                    .and_then(|bytes| reserve.reserve(bytes).ok());
            let Some(storage) = storage else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            graph.sel_storage = Some(storage);
            graph.sel_after_view = None;
            graph.sel_after_key = None;
            return Self::graph_idle(true);
        }
        // Insert pass: the reservation precedes every insert.
        if let Some(next) = match graph.sel_after_view {
            None => self.retire.pending_retirements.first().copied(),
            Some(after) => self
                .retire
                .pending_retirements
                .range((Excluded(after), Unbounded))
                .next()
                .copied(),
        } {
            graph.sel_after_view = Some(next);
            graph.sel_retired.insert(next);
            return Self::graph_idle(true);
        }
        if let Some(next) = match graph.sel_after_key {
            None => self.retire.pending_rejected_keys.first().copied(),
            Some(after) => self
                .retire
                .pending_rejected_keys
                .range((Excluded(after), Unbounded))
                .next()
                .copied(),
        } {
            graph.sel_after_key = Some(next);
            graph.sel_rejected.insert(next);
            return Self::graph_idle(true);
        }
        let storage = graph.sel_storage.take().expect("reserved above");
        let retired = std::mem::take(&mut graph.sel_retired);
        let rejected = std::mem::take(&mut graph.sel_rejected);
        match ConservativePinSelection::from_reserved_originals(retired, rejected, storage, reserve)
        {
            Ok(selection) => {
                graph.selection = Some(selection);
                graph.phase = GraphPhase::Pins;
            }
            Err(refusal) => {
                let (retired, rejected, storage) = refusal.into_originals();
                graph.sel_retired = retired;
                graph.sel_rejected = rejected;
                graph.sel_storage = Some(storage);
                self.refuse_graph_before_native(graph);
            }
        }
        Self::graph_idle(true)
    }
    /// Pins (§1.6): one strided conservative copy credit. Ready advances
    /// to RawCopy; any refusal keeps the originals.
    pub(in crate::discovery::engine) fn step_graph_pins(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let Some(selection) = graph.selection.as_ref() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        match self
            .pinned
            .poll_conservative_copy(&mut graph.pins, selection, reserve, GRAPH_STRIDE)
        {
            Ok(GraphStep::Ready) => {
                graph.phase = GraphPhase::RawCopy;
                Self::graph_idle(true)
            }
            Ok(GraphStep::Advanced) => Self::graph_idle(true),
            Ok(GraphStep::Yielded) => Self::graph_idle(false),
            Err(_) => {
                self.refuse_graph_before_native(graph);
                Self::graph_idle(true)
            }
        }
    }
}
