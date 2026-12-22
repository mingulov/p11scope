//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/graph.rs

use super::*;

impl Engine {
    /// Handoff (§1.6): reserves the retired-file handoff and the installed
    /// backing-lease storage. No files arrive from anywhere else; on a
    /// backing refusal the empty handoff drops as a lease refund.
    pub(in crate::discovery::engine) fn step_graph_handoff(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let Some(files) = graph.pins.retired_entry_count() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        let handoff = match RetiredFileHandoff::reserve(files, reserve) {
            Ok(handoff) => handoff,
            Err(_) => {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            }
        };
        match reserve.reserve(std::mem::size_of::<GraphBacking>() + OWNED_ALLOCATION_PADDING) {
            Ok(storage) => {
                graph.handoff = Some(handoff);
                graph.backing_storage = Some(storage);
                graph.phase = GraphPhase::RemovedCopy;
            }
            Err(_) => {
                drop(handoff);
                self.refuse_graph_before_native(graph);
            }
        }
        Self::graph_idle(true)
    }

    /// RemovedCopy (§1.6): removed plan slots are measured with
    /// `RetainedInputMeasure`, reserved, cloned exact by `SlotCopy` into
    /// an exactly preallocated `removed_rows`, and sealed into
    /// `RetainedRetirementInput`. An empty removal list, or a logical
    /// (Singles) leaf, closes without any copy or native call.
    pub(in crate::discovery::engine) fn step_graph_removed_copy(
        &mut self,
        session: &mut dyn EngineSession,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        let Some(removed) = graph.plan.removed() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        if removed.is_empty() {
            graph.verdict = Some(Verdict::Closed);
            graph.phase = GraphPhase::Install;
            return Self::graph_idle(true);
        }
        if !session.collected_retirement_is_physical() {
            graph.verdict = Some(Verdict::Closed);
            graph.phase = GraphPhase::Install;
            self.mark_partial(
                "global native retirement",
                "retired links on this kernel are closed by the Session's terminal detach",
            );
            return Self::graph_idle(true);
        }
        if graph.removed_measure.is_none() {
            match RetainedInputMeasure::new(self.publish.plan().slots.len()) {
                Ok(measure) => {
                    graph.removed_measure = Some(measure);
                    graph.removed_index = 0;
                    graph.removed_included = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                    return Self::graph_idle(true);
                }
            }
        }
        if graph.removed_storage.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.publish.plan().slots.get(graph.removed_index) else {
                    break;
                };
                if Self::graph_slot_removed(graph, graph.removed_index, &self.publish.plan().slots)
                {
                    let done = match graph
                        .removed_measure
                        .as_mut()
                        .expect("the measure is seeded above")
                        .step(source)
                    {
                        Ok(done) => done,
                        Err(_) => {
                            self.refuse_graph_before_native(graph);
                            return Self::graph_idle(true);
                        }
                    };
                    if done {
                        graph.removed_included += 1;
                        graph.removed_index += 1;
                    }
                } else {
                    graph.removed_index += 1;
                }
                leaves += 1;
            }
            if graph.removed_index < self.publish.plan().slots.len() {
                return Self::graph_idle(true);
            }
            let bytes = graph
                .removed_measure
                .as_ref()
                .expect("the measure is seeded above")
                .bytes();
            match reserve.reserve(bytes) {
                Ok(storage) => {
                    graph.removed_storage = Some(storage);
                    graph.removed_rows = Vec::with_capacity(graph.removed_included);
                    graph.removed_copy = Some(SlotCopy::new());
                    graph.removed_index = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        if graph.removed.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.publish.plan().slots.get(graph.removed_index) else {
                    break;
                };
                if Self::graph_slot_removed(graph, graph.removed_index, &self.publish.plan().slots)
                {
                    let cursor = graph.removed_copy.as_mut().expect("the copy opens at seal");
                    if cursor.step(source, &mut graph.removed_rows) {
                        graph.removed_index += 1;
                    }
                } else {
                    graph.removed_index += 1;
                }
                leaves += 1;
            }
            if graph.removed_index < self.publish.plan().slots.len() {
                return Self::graph_idle(true);
            }
            let rows = std::mem::take(&mut graph.removed_rows);
            let storage = graph
                .removed_storage
                .take()
                .expect("the storage is reserved above");
            debug_assert_eq!(
                rows.capacity(),
                rows.len(),
                "removed rows are preallocated exact"
            );
            match RetainedRetirementInput::from_reserved_removed(rows, storage) {
                Ok(removed) => {
                    graph.removed = Some(removed);
                    graph.phase = GraphPhase::NativePrepare;
                }
                Err(refusal) => {
                    let (rows, storage) = refusal.into_removed();
                    graph.removed_rows = rows;
                    graph.removed_storage = Some(storage);
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        graph.phase = GraphPhase::NativePrepare;
        Self::graph_idle(true)
    }

    /// Owed ticket cancel (§1.9 Prepare/Begin row): one cancel credit
    /// per service credit until the release answers untouched (the input
    /// comes back) or retained. Shared by NativePrepare and NativeBegin;
    /// the caller stays in its phase while the cancel is owed. An interim
    /// cancel claims no progress; a run that observes no release for the
    /// whole wedge deadline falls through to the post-take incomplete stop.
    pub(in crate::discovery::engine) fn step_native_cancel_owed(
        &mut self,
        session: &mut dyn EngineSession,
        graph: &mut CollectedGraph,
    ) -> GraphService {
        match session.cancel_collected_static_retirement(None, graph.ticket.as_ref(), 1) {
            Ok(progress) => match progress.state {
                CollectedRetirementState::RefusedUntouched(input) => {
                    graph.removed = Some(input);
                    graph.native_cancel_owed = false;
                    self.refuse_graph_native_untouched(graph);
                    Self::graph_idle(true)
                }
                CollectedRetirementState::RefusedRetained => {
                    graph.native_cancel_owed = false;
                    self.refuse_graph_native_retained(
                        graph,
                        "the post-take cancel retained native ownership".into(),
                    );
                    Self::graph_idle(true)
                }
                // Preparing or any other interim state: stay owed without
                // claiming progress. The cancel result carries no
                // release-advancement witness (`used` is unconditionally 1
                // here and the dispose/release sub-phase never surfaces), so
                // no progress was observed. The bound is wall-time: a worker
                // that releases nothing for the whole deadline is wedged, and
                // the run falls through to the existing finite incomplete stop
                // instead of spinning forever.
                _ => {
                    if Self::native_wedge_tripped(&mut graph.native_cancel_since) {
                        // The take happened but the input never came back, so
                        // the cancel failure keeps the Err row below: native
                        // ownership is uncertain, never untouched.
                        graph.native_cancel_owed = false;
                        self.refuse_graph_native_retained(
                            graph,
                            format!(
                                "native cancel observed no release for {}s",
                                GRAPH_NATIVE_POLL_WEDGE_DEADLINE.as_secs()
                            ),
                        );
                        return Self::graph_idle(true);
                    }
                    Self::graph_idle(false)
                }
            },
            Err(error) => {
                graph.native_cancel_owed = false;
                self.refuse_graph_native_retained(graph, error.to_string());
                Self::graph_idle(true)
            }
        }
    }
}
