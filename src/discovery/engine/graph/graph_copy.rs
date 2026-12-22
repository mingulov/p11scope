//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/graph.rs

use super::*;

impl Engine {
    /// RawCopy (§1.6): surviving scanned rows (view not retired, key not
    /// rejected) are measured with `ScannedInputMeasure`, reserved, then
    /// cloned exact by `ScannedModuleCopy` into an exactly preallocated
    /// `raw_rows`, and sealed into `RetainedScannedInputs`. Each module
    /// visit costs one leaf; measure and copy steps cost one leaf each,
    /// up to `GRAPH_STRIDE` per credit.
    pub(in crate::discovery::engine) fn step_graph_raw_copy(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        if graph.selection.is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if graph.raw_measure.is_none() {
            match ScannedInputMeasure::new(self.publish.modules().len()) {
                Ok(measure) => {
                    graph.raw_measure = Some(measure);
                    graph.raw_index = 0;
                    graph.raw_included = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                    return Self::graph_idle(true);
                }
            }
        }
        if graph.raw_storage.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.publish.modules().get(graph.raw_index) else {
                    break;
                };
                if Self::graph_module_retained(graph, &source.scanned) {
                    let done = match graph
                        .raw_measure
                        .as_mut()
                        .expect("the measure is seeded above")
                        .step(&source.scanned)
                    {
                        Ok(done) => done,
                        Err(_) => {
                            self.refuse_graph_before_native(graph);
                            return Self::graph_idle(true);
                        }
                    };
                    if done {
                        graph.raw_included += 1;
                        graph.raw_index += 1;
                    }
                } else {
                    graph.raw_index += 1;
                }
                leaves += 1;
            }
            if graph.raw_index < self.publish.modules().len() {
                return Self::graph_idle(true);
            }
            let bytes = graph
                .raw_measure
                .as_ref()
                .expect("the measure is seeded above")
                .bytes();
            match reserve.reserve(bytes) {
                Ok(storage) => {
                    graph.raw_storage = Some(storage);
                    graph.raw_rows = Vec::with_capacity(graph.raw_included);
                    graph.raw_copy = Some(ScannedModuleCopy::new());
                    graph.raw_index = 0;
                }
                Err(_) => {
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        if graph.raw.is_none() {
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let Some(source) = self.publish.modules().get(graph.raw_index) else {
                    break;
                };
                if Self::graph_module_retained(graph, &source.scanned) {
                    let cursor = graph.raw_copy.as_mut().expect("the copy opens at seal");
                    if cursor.step(&source.scanned, &mut graph.raw_rows) {
                        graph.raw_index += 1;
                    }
                } else {
                    graph.raw_index += 1;
                }
                leaves += 1;
            }
            if graph.raw_index < self.publish.modules().len() {
                return Self::graph_idle(true);
            }
            let rows = std::mem::take(&mut graph.raw_rows);
            let storage = graph
                .raw_storage
                .take()
                .expect("the storage is reserved above");
            debug_assert_eq!(
                rows.capacity(),
                rows.len(),
                "raw rows are preallocated exact"
            );
            match RetainedScannedInputs::from_reserved_originals(rows, storage) {
                Ok(raw) => {
                    graph.raw = Some(raw);
                    graph.phase = GraphPhase::RebindAuth;
                }
                Err(refusal) => {
                    let (rows, storage) = refusal.into_originals();
                    graph.raw_rows = rows;
                    graph.raw_storage = Some(storage);
                    self.refuse_graph_before_native(graph);
                }
            }
            return Self::graph_idle(true);
        }
        graph.phase = GraphPhase::RebindAuth;
        Self::graph_idle(true)
    }

    /// RebindAuth (§1.6, spec §7 E13): one strided build credit for the
    /// sealed terminal authority — the live views minus this
    /// transaction's retirements — under the graph epoch and a
    /// reservation taken up front. Each credit inserts or subtracts at
    /// most `GRAPH_STRIDE` views; every Rebind credit then reuses the
    /// sealed set with no scan. Any reservation or custody failure
    /// refuses before native mutation, exactly like the Selection build.
    pub(in crate::discovery::engine) fn step_graph_rebind_auth(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        use std::ops::Bound::{Excluded, Unbounded};
        if graph.selection.is_none() {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        if graph.auth_storage.is_none() {
            let storage = ClaimAuthority::storage_bound(self.view_table.views().len())
                .and_then(|bytes| reserve.reserve(bytes).ok());
            let Some(storage) = storage else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            graph.auth_storage = Some(storage);
            graph.auth_index = 0;
            graph.auth_retired_after = None;
            return Self::graph_idle(true);
        }
        // Insert pass: up to one stride of live views per credit. The
        // epoch fence freezes the live list while this runs: any
        // view-set mutation refuses the next credit before it reads.
        if graph.auth_index < self.view_table.views().len() {
            let until = self
                .view_table
                .views()
                .len()
                .min(graph.auth_index.saturating_add(GRAPH_STRIDE));
            for position in graph.auth_index..until {
                graph
                    .auth_set
                    .insert(self.view_table.views()[position].id());
                #[cfg(test)]
                {
                    self.graph.graph_authority_visits =
                        self.graph.graph_authority_visits.saturating_add(1);
                }
            }
            graph.auth_index = until;
            return Self::graph_idle(true);
        }
        // Subtract pass: up to one stride of retirements per credit.
        let subtracted = {
            let Some(selection) = graph.selection.as_ref() else {
                self.refuse_graph_before_native(graph);
                return Self::graph_idle(true);
            };
            let mut finished = false;
            let mut leaves = 0;
            while leaves < GRAPH_STRIDE {
                let next = match graph.auth_retired_after {
                    None => selection.retired().first().copied(),
                    Some(after) => selection
                        .retired()
                        .range((Excluded(after), Unbounded))
                        .next()
                        .copied(),
                };
                let Some(next) = next else {
                    finished = true;
                    break;
                };
                graph.auth_retired_after = Some(next);
                graph.auth_set.remove(&next);
                #[cfg(test)]
                {
                    self.graph.graph_authority_visits =
                        self.graph.graph_authority_visits.saturating_add(1);
                }
                leaves += 1;
            }
            finished
        };
        if !subtracted {
            return Self::graph_idle(true);
        }
        // Seal: the set only shrank since the reservation, so the
        // live-count reservation covers it; refuse closed otherwise.
        let set = std::mem::take(&mut graph.auth_set);
        let sealed = ClaimAuthority::storage_bound(set.len()).is_some_and(|bytes| {
            graph
                .auth_storage
                .as_ref()
                .is_some_and(|storage| reserve.covers(storage, bytes))
        });
        if !sealed {
            graph.auth_set = set;
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        }
        graph.rebind_authority = Some(ClaimAuthority::Views(set));
        graph.phase = GraphPhase::Rebind;
        Self::graph_idle(true)
    }

    /// Rebind (§1.6): one strided scanned-rebind credit over the sealed
    /// raw inputs. Ready advances to Plan; any refusal keeps the
    /// originals and cancels the rebind cursor.
    pub(in crate::discovery::engine) fn step_graph_rebind(
        &mut self,
        graph: &mut CollectedGraph,
        reserve: &SemanticResourceReserver,
    ) -> GraphService {
        // Terminal ownership (merge-ownership spec §7 E13): the rebind
        // files claims only for live views outside this transaction's
        // retirements. Carried rows still reconcile (their exact attached
        // targets ride into the terminal plan) but own nothing — the
        // sealed authority the RebindAuth phase built once under this
        // graph's epoch, reused by every credit with no scan.
        let Some(authority) = graph.rebind_authority.as_ref() else {
            self.refuse_graph_before_native(graph);
            return Self::graph_idle(true);
        };
        match graph.pins.poll_scanned_rebind(
            &mut graph.raw,
            &mut graph.rebind,
            reserve,
            GRAPH_STRIDE,
            authority,
        ) {
            Ok(GraphStep::Ready) => {
                graph.phase = GraphPhase::Plan;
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
