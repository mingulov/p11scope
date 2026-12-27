//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/graph.rs

use super::*;

impl Engine {
    /// Reclaim (§1.6): the plan cursor, then the rebind cursor against the
    /// installed pins and the pins cursor, which hand files to the closing
    /// thread `GRAPH_STRIDE` per credit, then everything else at once. A
    /// cursor refusal forgets the unprovable graph (§1.9) while Finish
    /// continues.
    pub(in crate::discovery::engine) fn step_graph_reclaim(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        match graph.reclaim_step {
            0 => {
                graph.plan.reclaim();
                graph.reclaim_step = 1;
                Self::graph_idle(true)
            }
            1 => {
                let handoff = match graph.handoff.as_mut() {
                    Some(handoff) => handoff,
                    None => {
                        self.forget_graph_reclaim(
                            graph,
                            "reclaim without a retired-file handoff".into(),
                        );
                        return Self::graph_idle(true);
                    }
                };
                match graph.rebind.reclaim_installed(
                    &mut graph.pins,
                    self.publish.pinned(),
                    handoff,
                    reserve,
                    GRAPH_STRIDE,
                ) {
                    Ok(GraphStep::Ready) => {
                        graph.reclaim_step = 2;
                        Self::graph_idle(true)
                    }
                    Ok(GraphStep::Advanced) => Self::graph_idle(true),
                    Ok(GraphStep::Yielded) => Self::graph_idle(false),
                    Err(error) => {
                        self.forget_graph_reclaim(graph, format!("{error:?}"));
                        Self::graph_idle(true)
                    }
                }
            }
            2 => {
                let handoff = match graph.handoff.as_mut() {
                    Some(handoff) => handoff,
                    None => {
                        self.forget_graph_reclaim(
                            graph,
                            "reclaim without a retired-file handoff".into(),
                        );
                        return Self::graph_idle(true);
                    }
                };
                let selection = match graph.selection.as_ref() {
                    Some(selection) => selection,
                    None => {
                        self.forget_graph_reclaim(
                            graph,
                            "reclaim without a sealed selection".into(),
                        );
                        return Self::graph_idle(true);
                    }
                };
                match graph.pins.reclaim_installed(
                    self.publish.pinned(),
                    selection,
                    handoff,
                    reserve,
                    GRAPH_STRIDE,
                ) {
                    Ok(GraphStep::Ready) => {
                        graph.reclaim_step = 3;
                        Self::graph_idle(true)
                    }
                    Ok(GraphStep::Advanced) => Self::graph_idle(true),
                    Ok(GraphStep::Yielded) => Self::graph_idle(false),
                    Err(error) => {
                        self.forget_graph_reclaim(graph, format!("{error:?}"));
                        Self::graph_idle(true)
                    }
                }
            }
            // Plain memory and leases only from here: dropped whole.
            // The swapped-out claims, tables, corroboration and
            // fallbacks are paid for by the retired backing, so they
            // go before it; the rest goes with the graph at Done.
            _ => {
                graph.old_claims = BTreeMap::new();
                graph.old_tables = BTreeMap::new();
                graph.old_corroboration = Vec::new();
                graph.old_fallbacks = Vec::new();
                drop(graph.retired_backing.take());
                graph.phase = GraphPhase::Done;
                Self::graph_idle(true)
            }
        }
    }
}
