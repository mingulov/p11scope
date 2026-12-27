//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/graph.rs

use super::*;

/// A collection the reclaim empties one leaf at a time, so that no single
/// step frees more than a stride.
trait Leaves {
    fn is_drained(&self) -> bool;
    /// Drops one leaf; false when there was none.
    fn drop_one(&mut self) -> bool;
}

impl<T> Leaves for Vec<T> {
    fn is_drained(&self) -> bool {
        self.is_empty()
    }
    fn drop_one(&mut self) -> bool {
        self.pop().is_some()
    }
}

impl<T: Ord> Leaves for BTreeSet<T> {
    fn is_drained(&self) -> bool {
        self.is_empty()
    }
    fn drop_one(&mut self) -> bool {
        self.pop_first().is_some()
    }
}

impl<K: Ord, V> Leaves for BTreeMap<K, V> {
    fn is_drained(&self) -> bool {
        self.is_empty()
    }
    fn drop_one(&mut self) -> bool {
        self.pop_first().is_some()
    }
}

impl Engine {
    /// Reclaim (§1.6): one sub-stage per credit, each up to `GRAPH_STRIDE`
    /// leaves: the plan cursor, the rebind cursor against the installed
    /// pins, the pins cursor, the removed/claim/table/raw leftovers, and
    /// finally the retired backing — then Done. A cursor refusal forgets
    /// the unprovable graph (§1.9) while Finish continues.
    pub(in crate::discovery::engine) fn step_graph_reclaim(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        loop {
            match graph.reclaim_step {
                0 => match graph.plan.reclaim(GRAPH_STRIDE) {
                    GraphStep::Ready => {
                        graph.reclaim_step = 1;
                        return Self::graph_idle(true);
                    }
                    GraphStep::Advanced => return Self::graph_idle(true),
                    GraphStep::Yielded => return Self::graph_idle(false),
                },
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
                            return Self::graph_idle(true);
                        }
                        Ok(GraphStep::Advanced) => return Self::graph_idle(true),
                        Ok(GraphStep::Yielded) => return Self::graph_idle(false),
                        Err(error) => {
                            self.forget_graph_reclaim(graph, format!("{error:?}"));
                            return Self::graph_idle(true);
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
                            return Self::graph_idle(true);
                        }
                        Ok(GraphStep::Advanced) => return Self::graph_idle(true),
                        Ok(GraphStep::Yielded) => return Self::graph_idle(false),
                        Err(error) => {
                            self.forget_graph_reclaim(graph, format!("{error:?}"));
                            return Self::graph_idle(true);
                        }
                    }
                }
                // Leaves dropped a stride per credit: the swapped-out rows,
                // claims and tables, then the Facts indexes and dedup sets.
                3..=17 => {
                    let leaves: &mut dyn Leaves = match graph.reclaim_step {
                        3 => &mut graph.removed_rows,
                        4 => &mut graph.old_claims,
                        5 => &mut graph.old_tables,
                        6 => &mut graph.raw_rows,
                        7 => &mut graph.old_corroboration,
                        8 => &mut graph.old_fallbacks,
                        9 => &mut graph.facts.dedup,
                        10 => &mut graph.facts.plan_dedup,
                        11 => &mut graph.facts.module_by_object,
                        12 => &mut graph.facts.module_objects,
                        13 => &mut graph.facts.live_views,
                        14 => &mut graph.facts.module_provider_objects,
                        15 => &mut graph.facts.slot_index,
                        16 => &mut graph.facts.active_keys,
                        _ => &mut graph.facts.drop_tables,
                    };
                    if leaves.is_drained() {
                        graph.reclaim_step += 1;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if !leaves.drop_one() {
                            break;
                        }
                    }
                    if leaves.is_drained() {
                        graph.reclaim_step += 1;
                    }
                    return Self::graph_idle(true);
                }
                // The sealed selection is dead after the pins reclaim
                // (step 2); it drops in its own step instead of whole at
                // Done. Strided draining needs a selection drain API.
                18 => {
                    graph.selection = None;
                    graph.reclaim_step = 19;
                    return Self::graph_idle(true);
                }
                _ => {
                    drop(graph.retired_backing.take());
                    graph.phase = GraphPhase::Done;
                    return Self::graph_idle(true);
                }
            }
        }
    }
}
