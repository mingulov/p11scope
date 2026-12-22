//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/graph.rs

use super::*;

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
                    Ok(GraphStep::Ready) => {
                        graph.reclaim_step = 1;
                        return Self::graph_idle(true);
                    }
                    Ok(GraphStep::Advanced) => return Self::graph_idle(true),
                    Ok(GraphStep::Yielded) => return Self::graph_idle(false),
                    Err(error) => {
                        self.forget_graph_reclaim(graph, format!("{error:?}"));
                        return Self::graph_idle(true);
                    }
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
                3 => {
                    if graph.removed_rows.is_empty() {
                        graph.reclaim_step = 4;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.removed_rows.pop().is_none() {
                            break;
                        }
                    }
                    if graph.removed_rows.is_empty() {
                        graph.reclaim_step = 4;
                    }
                    return Self::graph_idle(true);
                }
                4 => {
                    if graph.old_claims.is_empty() {
                        graph.reclaim_step = 5;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_claims.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.old_claims.is_empty() {
                        graph.reclaim_step = 5;
                    }
                    return Self::graph_idle(true);
                }
                5 => {
                    if graph.old_tables.is_empty() {
                        graph.reclaim_step = 6;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_tables.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.old_tables.is_empty() {
                        graph.reclaim_step = 6;
                    }
                    return Self::graph_idle(true);
                }
                6 => {
                    if graph.raw_rows.is_empty() {
                        graph.reclaim_step = 7;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.raw_rows.pop().is_none() {
                            break;
                        }
                    }
                    if graph.raw_rows.is_empty() {
                        graph.reclaim_step = 7;
                    }
                    return Self::graph_idle(true);
                }
                // T5 leaves: swapped-out corroboration/fallbacks plus the
                // Facts index and dedup sets, one stride per credit.
                7 => {
                    if graph.old_corroboration.is_empty() {
                        graph.reclaim_step = 8;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_corroboration.pop().is_none() {
                            break;
                        }
                    }
                    if graph.old_corroboration.is_empty() {
                        graph.reclaim_step = 8;
                    }
                    return Self::graph_idle(true);
                }
                8 => {
                    if graph.old_fallbacks.is_empty() {
                        graph.reclaim_step = 9;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.old_fallbacks.pop().is_none() {
                            break;
                        }
                    }
                    if graph.old_fallbacks.is_empty() {
                        graph.reclaim_step = 9;
                    }
                    return Self::graph_idle(true);
                }
                9 => {
                    if graph.facts.dedup.is_empty() {
                        graph.reclaim_step = 10;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.dedup.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.dedup.is_empty() {
                        graph.reclaim_step = 10;
                    }
                    return Self::graph_idle(true);
                }
                10 => {
                    if graph.facts.plan_dedup.is_empty() {
                        graph.reclaim_step = 11;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.plan_dedup.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.plan_dedup.is_empty() {
                        graph.reclaim_step = 11;
                    }
                    return Self::graph_idle(true);
                }
                11 => {
                    if graph.facts.module_by_object.is_empty() {
                        graph.reclaim_step = 12;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.module_by_object.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.module_by_object.is_empty() {
                        graph.reclaim_step = 12;
                    }
                    return Self::graph_idle(true);
                }
                12 => {
                    if graph.facts.module_objects.is_empty() {
                        graph.reclaim_step = 13;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.module_objects.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.module_objects.is_empty() {
                        graph.reclaim_step = 13;
                    }
                    return Self::graph_idle(true);
                }
                13 => {
                    if graph.facts.live_views.is_empty() {
                        graph.reclaim_step = 14;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.live_views.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.live_views.is_empty() {
                        graph.reclaim_step = 14;
                    }
                    return Self::graph_idle(true);
                }
                14 => {
                    if graph.facts.module_provider_objects.is_empty() {
                        graph.reclaim_step = 15;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.module_provider_objects.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.module_provider_objects.is_empty() {
                        graph.reclaim_step = 15;
                    }
                    return Self::graph_idle(true);
                }
                15 => {
                    if graph.facts.slot_index.is_empty() {
                        graph.reclaim_step = 16;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.slot_index.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.slot_index.is_empty() {
                        graph.reclaim_step = 16;
                    }
                    return Self::graph_idle(true);
                }
                16 => {
                    if graph.facts.active_keys.is_empty() {
                        graph.reclaim_step = 17;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.active_keys.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.active_keys.is_empty() {
                        graph.reclaim_step = 17;
                    }
                    return Self::graph_idle(true);
                }
                17 => {
                    if graph.facts.drop_tables.is_empty() {
                        graph.reclaim_step = 18;
                        continue;
                    }
                    for _ in 0..GRAPH_STRIDE {
                        if graph.facts.drop_tables.pop_first().is_none() {
                            break;
                        }
                    }
                    if graph.facts.drop_tables.is_empty() {
                        graph.reclaim_step = 18;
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
